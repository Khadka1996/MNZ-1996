//! Where each host's sequence numbers were first logged, for recognising
//! an exact re-send.
//!
//! A host's accepted events have rising sequence numbers, so its (seq,
//! event index) pairs arrive in order. They are kept in blocks of [`PER`]:
//! full blocks go to a scratch file (see [`Spill`]), and memory holds the
//! first sequence number of each block and the host's unfinished block,
//! under one byte per event plus at most one block per host. A pair out of
//! order (only in a log that was tampered with, re-read on opening) goes to
//! a plain map.

use crate::spill::Spill;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

/// Pairs per block.
const PER: usize = 32;
const BLOCK: usize = PER * 16;

#[derive(Default)]
struct Host {
    /// first sequence number of each full block, and where the block is
    firsts: Vec<u64>,
    blocks: Vec<u64>,
    /// pairs not yet in a full block
    tail: Vec<(u64, u64)>,
    last: Option<u64>,
}

#[derive(Default)]
pub(crate) struct Seen {
    blocks: Spill<BLOCK>,
    /// whose each block is, and its first sequence number (host, seq), so
    /// that the hosts' lists can be rebuilt from a saved index
    dir: Spill<12>,
    hosts: HashMap<u32, Host>,
    odd: HashMap<(u32, u64), usize>,
}

/// A host's unfinished block and last seq: (host, pairs, last).
type HostSaved = (u32, Vec<(u64, u64)>, Option<u64>);

/// What [`Seen`] keeps in memory only, for a saved index; the full blocks
/// are in its files.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SeenSaved {
    blocks: usize,
    hosts: Vec<HostSaved>,
    odd: Vec<((u32, u64), usize)>,
}

impl Seen {
    pub(crate) fn on_disk(dir: &Path) -> Self {
        Self {
            blocks: Spill::on_disk(dir).unwrap_or_default(),
            dir: Spill::on_disk(dir).unwrap_or_default(),
            ..Self::default()
        }
    }

    /// An empty index kept in the files `blocks` and `dir`.
    pub(crate) fn create(blocks: &Path, dir: &Path) -> Result<Self, String> {
        Ok(Self {
            blocks: Spill::create(blocks)?,
            dir: Spill::create(dir)?,
            ..Self::default()
        })
    }

    /// Write the blocks to their files and return the rest.
    pub(crate) fn save(&self) -> Result<SeenSaved, String> {
        let blocks = self.blocks.save()?;
        if self.dir.save()? != blocks {
            return Err("the re-send index's files differ in length".into());
        }
        let mut hosts: Vec<_> = self
            .hosts
            .iter()
            .map(|(h, x)| (*h, x.tail.clone(), x.last))
            .collect();
        hosts.sort_unstable_by_key(|h| h.0);
        let mut odd: Vec<_> = self.odd.iter().map(|(k, v)| (*k, *v)).collect();
        odd.sort_unstable();
        Ok(SeenSaved { blocks, hosts, odd })
    }

    /// The index saved by [`Seen::save`] (see [`Spill::restore`] for
    /// `write` and `scratch`).
    pub(crate) fn restore(
        blocks: &Path,
        dir: &Path,
        saved: SeenSaved,
        write: bool,
        scratch: &Path,
    ) -> Result<Self, String> {
        let mut s = Self {
            blocks: Spill::restore(blocks, saved.blocks, write, scratch)?,
            dir: Spill::restore(dir, saved.blocks, write, scratch)?,
            ..Self::default()
        };
        for (k, e) in s.dir.read(0, saved.blocks)?.iter().enumerate() {
            let h = u32::from_be_bytes(e[..4].try_into().expect("4 bytes"));
            let first = u64::from_be_bytes(e[4..].try_into().expect("8 bytes"));
            let host = s.hosts.entry(h).or_default();
            host.firsts.push(first);
            host.blocks.push(k as u64);
        }
        for (h, tail, last) in saved.hosts {
            if tail.len() >= PER {
                return Err("a saved unfinished block is full".into());
            }
            let host = s.hosts.entry(h).or_default();
            (host.tail, host.last) = (tail, last);
        }
        s.odd = saved.odd.into_iter().collect();
        Ok(s)
    }

    /// Record that host `h` logged `seq` as event `index`, unless it
    /// already had (the first one is kept).
    pub(crate) fn insert(&mut self, h: u32, seq: u64, index: usize) {
        let host = self.hosts.entry(h).or_default();
        if host.last.is_some_and(|l| seq <= l) {
            // an earlier pair with this seq, if any, is in order and is
            // found first by `get`
            self.odd.entry((h, seq)).or_insert(index);
            return;
        }
        host.last = Some(seq);
        host.tail.push((seq, index as u64));
        if host.tail.len() == PER {
            let mut b = [0u8; BLOCK];
            for (k, (s, i)) in host.tail.iter().enumerate() {
                b[k * 16..k * 16 + 8].copy_from_slice(&s.to_be_bytes());
                b[k * 16 + 8..k * 16 + 16].copy_from_slice(&i.to_be_bytes());
            }
            host.firsts.push(host.tail[0].0);
            host.blocks.push(self.blocks.len() as u64);
            let mut d = [0u8; 12];
            d[..4].copy_from_slice(&h.to_be_bytes());
            d[4..].copy_from_slice(&host.tail[0].0.to_be_bytes());
            host.tail.clear();
            self.blocks.push(b);
            self.blocks.spill();
            self.dir.push(d);
            self.dir.spill();
        }
    }

    /// The event index at which host `h` first logged `seq`.
    pub(crate) fn get(&self, h: u32, seq: u64) -> Result<Option<usize>, String> {
        if let Some(host) = self.hosts.get(&h) {
            if host.tail.first().is_some_and(|&(s, _)| s <= seq) {
                if let Ok(k) = host.tail.binary_search_by_key(&seq, |&(s, _)| s) {
                    return Ok(Some(host.tail[k].1 as usize));
                }
            } else if let Some(k) = host.firsts.partition_point(|&f| f <= seq).checked_sub(1) {
                let b = self.blocks.get(host.blocks[k] as usize)?;
                let pairs = b.as_chunks::<16>().0;
                let at = |p: &[u8; 16], r: std::ops::Range<usize>| {
                    u64::from_be_bytes(p[r].try_into().expect("8 bytes"))
                };
                if let Ok(k) = pairs.binary_search_by_key(&seq, |p| at(p, 0..8)) {
                    return Ok(Some(at(&pairs[k], 8..16) as usize));
                }
            }
        }
        Ok(self.odd.get(&(h, seq)).copied())
    }

    /// Bytes held in memory for the pairs (not counting the map's own).
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.blocks.held() * BLOCK
            + self
                .hosts
                .values()
                .map(|h| h.tail.capacity() * 16 + h.firsts.capacity() * 16)
                .sum::<usize>()
            + self.odd.len() * 24
    }

    /// Every (host, seq) and its first index, in order: for tests.
    #[cfg(test)]
    pub(crate) fn entries(&self) -> Vec<((u32, u64), usize)> {
        let mut keys: Vec<(u32, u64)> = self.odd.keys().copied().collect();
        for (&h, host) in &self.hosts {
            for &b in &host.blocks {
                let b = self.blocks.get(b as usize).unwrap();
                for p in b.as_chunks::<16>().0 {
                    keys.push((h, u64::from_be_bytes(p[..8].try_into().unwrap())));
                }
            }
            keys.extend(host.tail.iter().map(|&(s, _)| (h, s)));
        }
        keys.sort_unstable();
        keys.dedup();
        keys.into_iter()
            .map(|(h, s)| ((h, s), self.get(h, s).unwrap().unwrap()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against a plain map with the same first-one-wins rule, for hosts in
    /// order, with gaps, and out of order.
    #[test]
    fn answers_as_a_map_would() {
        let dir = std::env::temp_dir().join(format!("mnz-seen-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = Seen::on_disk(&dir);
        let mut want: HashMap<(u32, u64), usize> = HashMap::new();
        let mut index = 0;
        let mut add = |s: &mut Seen, h: u32, seq: u64| {
            s.insert(h, seq, index);
            want.entry((h, seq)).or_insert(index);
            index += 1;
        };
        for k in 0..6000u64 {
            add(&mut s, 1, k); // in order
            add(&mut s, 2, 3 * k + 7); // with gaps
            if k % 97 == 0 {
                add(&mut s, 1, k / 2); // behind: a re-send or a replay
                add(&mut s, 3, 6000 - k); // only going down
            }
        }
        add(&mut s, 2, 7); // the first one stays
        for h in 0..4 {
            for seq in 0..18100 {
                assert_eq!(
                    s.get(h, seq).unwrap(),
                    want.get(&(h, seq)).copied(),
                    "{h} {seq}"
                );
            }
        }
        let mut all: Vec<_> = want.into_iter().collect();
        all.sort_unstable();
        assert_eq!(s.entries(), all);
        // saved and restored, by a reader and by the writer
        let saved = dir.join("saved");
        std::fs::create_dir_all(&saved).unwrap();
        let (bp, dp) = (saved.join("blocks"), saved.join("dir"));
        let mut w = Seen::create(&bp, &dp).unwrap();
        let mut pairs: Vec<_> = s.entries();
        pairs.sort_by_key(|&(_, i)| i);
        for &((h, seq), i) in &pairs {
            w.insert(h, seq, i);
        }
        let state = serde_json::to_string(&w.save().unwrap()).unwrap();
        for write in [false, true] {
            let r = Seen::restore(&bp, &dp, serde_json::from_str(&state).unwrap(), write, &dir)
                .unwrap();
            assert_eq!(r.entries(), s.entries(), "write {write}");
        }
        // 12,000 pairs in order: all but the newest 256 blocks are on disk
        assert!(s.blocks.spilled() >= 256);
        assert!(
            s.held() < 256 * BLOCK + 1000 * 24 + 3 * PER * 16 * 2,
            "{}",
            s.held()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
