//! An append-only Merkle tree that keeps its node hashes, so roots and
//! proofs for ANY earlier size cost O(log² n) hash lookups instead of
//! rehashing the whole log (O(n)).
//!
//! `levels[l][k]` is the root of the perfect subtree over leaves
//! `k·2^l .. (k+1)·2^l`; it exists once all of those leaves do. Appending a
//! leaf adds it to level 0 and carries upward like a binary counter: O(1)
//! amortized, about 2n hashes stored in total.
//!
//! The algorithms are the RFC 6962 recursions of `merkle_root_t`,
//! `inclusion_proof_t` and `consistency_proof_t` in lib.rs, with every
//! subtree root looked up instead of recomputed, so the output is the same
//! by construction; the tests below check it against those functions
//! for every size, index and old size up to 70 leaves.

use crate::spill::{Spill, CHUNK};
use crate::{largest_pow2_below, Hash, TreeHash};
use std::marker::PhantomData;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Levels below this one are kept in memory only for the leaves not yet
/// in the file; a node there is recomputed from at most 2^LOW leaves.
const LOW: usize = CHUNK.trailing_zeros() as usize;

pub(crate) struct Tree<T: TreeHash> {
    /// level 0
    leaves: Spill<32>,
    /// `up[l - 1]` holds level `l`; below [`LOW`] only the nodes over
    /// leaves still in memory: from index `leaves.spilled() >> l`
    up: Vec<Vec<Hash>>,
    /// levels `0..LOW` of the tiles last read from a file (already checked
    /// against their roots): a proof asks for several nodes of one tile
    cache: Mutex<Vec<(usize, TileLevels)>>,
    _t: PhantomData<T>,
}

/// Levels `0..LOW` of one tile, shared with whoever asked for them.
type TileLevels = Arc<Vec<Vec<Hash>>>;

/// Tiles kept in [`Tree::cache`]: a consistency proof touches two.
const CACHED: usize = 2;

impl<T: TreeHash> Default for Tree<T> {
    fn default() -> Self {
        Self {
            leaves: Spill::default(),
            up: Vec::new(),
            cache: Mutex::default(),
            _t: PhantomData,
        }
    }
}

impl<T: TreeHash> Tree<T> {
    /// A tree whose full tiles of leaves live in a scratch file in `dir`
    /// (see [`Spill`]): about 0.25 hashes per leaf stay in memory.
    pub(crate) fn on_disk(dir: &Path) -> Result<Self, String> {
        Ok(Self {
            leaves: Spill::on_disk(dir)?,
            ..Self::default()
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.leaves.len()
    }

    /// Hashes held in memory.
    pub(crate) fn held(&self) -> usize {
        self.leaves.held() + self.up.iter().map(Vec::len).sum::<usize>()
    }

    /// Every leaf. Panics if leaves are in a file: in-memory trees only.
    pub(crate) fn leaves(&self) -> &[Hash] {
        self.leaves
            .in_memory()
            .expect("leaves of a tree kept in memory")
    }

    /// Stored nodes at `level`: roots of the complete subtrees of
    /// 2^level leaves, in order (empty above the top). In-memory trees
    /// only (see [`Tree::leaves`]).
    pub(crate) fn level(&self, level: usize) -> &[Hash] {
        if level == 0 {
            return self.leaves();
        }
        assert!(
            self.leaves.spilled() == 0,
            "a level of a tree kept in memory"
        );
        self.up.get(level - 1).map_or(&[], Vec::as_slice)
    }

    /// Index of the first node of `level` held in memory.
    fn base(&self, level: usize) -> usize {
        if level >= LOW {
            0
        } else {
            self.leaves.spilled() >> level
        }
    }

    pub(crate) fn push(&mut self, leaf: Hash) {
        let mut i = self.len();
        let mut node = leaf;
        self.leaves.push(leaf);
        let mut l = 0;
        // an odd index completes a pair, whose left half is still in memory
        while i % 2 == 1 {
            let left = if l == 0 {
                *self.leaves.held_item(i - 1).expect("the left leaf is held")
            } else {
                self.up[l - 1][i - 1 - self.base(l)]
            };
            node = T::node(&left, &node);
            l += 1;
            i /= 2;
            if self.up.len() < l {
                self.up.push(Vec::new());
            }
            self.up[l - 1].push(node);
        }
        let before = self.leaves.spilled();
        if self.leaves.spill() > 0 {
            let after = self.leaves.spilled();
            for l in 1..LOW.min(self.up.len() + 1) {
                let gone = (after >> l) - (before >> l);
                self.up[l - 1].drain(..gone);
            }
        }
    }

    /// Node `k` of `level`: the root of leaves `k·2^level .. (k+1)·2^level`.
    fn node(&self, level: usize, k: usize) -> Result<Hash, String> {
        if level < LOW && k < self.base(level) {
            // over leaves in a file
            let t = (k << level) / CHUNK;
            return Ok(self.tile(t)?[level][k - t * (CHUNK >> level)]);
        }
        if level == 0 {
            return self.leaves.get(k);
        }
        let base = self.base(level);
        if k >= base {
            return self
                .up
                .get(level - 1)
                .and_then(|v| v.get(k - base))
                .copied()
                .ok_or_else(|| format!("no node {k} at level {level}"));
        }
        unreachable!("a node below LOW over leaves in a file is taken from its tile")
    }

    /// Levels `0..LOW` of complete tile `t`, read from the file, hashed up
    /// and checked against the tile's root.
    fn tile(&self, t: usize) -> Result<TileLevels, String> {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, lv)) = cache.iter().find(|(n, _)| *n == t) {
            return Ok(lv.clone());
        }
        let mut lv = vec![self.leaves.read(t * CHUNK, (t + 1) * CHUNK)?];
        for l in 1..=LOW {
            let next = lv[l - 1]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[a, b]| T::node(a, b))
                .collect();
            lv.push(next);
        }
        let root = lv.pop().expect("level LOW");
        if self.tiles().get(t) != root.first() {
            return Err(format!(
                "the store's index is damaged: leaves {}..{} do not match their tile",
                t * CHUNK,
                (t + 1) * CHUNK
            ));
        }
        let lv = Arc::new(lv);
        if cache.len() == CACHED {
            cache.remove(0);
        }
        cache.push((t, lv.clone()));
        Ok(lv)
    }

    /// The root of a perfect subtree over these leaves.
    fn hash_up(mut v: Vec<Hash>) -> Hash {
        while v.len() > 1 {
            v = v
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[l, r]| T::node(l, r))
                .collect();
        }
        v[0]
    }

    /// Leaves `lo..hi`. Those read from a file are read a whole tile at a
    /// time and checked against the tile's root, which is in memory: a
    /// damaged or edited index file is an error, never a wrong answer.
    fn leaves_checked(&self, lo: usize, hi: usize) -> Result<Vec<Hash>, String> {
        let spilled = self.leaves.spilled();
        if lo >= spilled || lo >= hi {
            return self.leaves.read(lo, hi);
        }
        let a = lo / CHUNK * CHUNK;
        let b = if hi <= spilled {
            hi.div_ceil(CHUNK) * CHUNK
        } else {
            hi
        };
        let v = self.leaves.read(a, b)?;
        let tiles = self.up.get(LOW - 1).map_or(&[][..], Vec::as_slice);
        for (t, tile) in v.chunks(CHUNK).enumerate() {
            let n = a / CHUNK + t;
            if (n + 1) * CHUNK > spilled {
                break;
            }
            if tiles.get(n) != Some(&Self::hash_up(tile.to_vec())) {
                return Err(format!(
                    "the store's index is damaged: leaves {}..{} do not match their tile",
                    n * CHUNK,
                    (n + 1) * CHUNK
                ));
            }
        }
        Ok(v[lo - a..hi - a].to_vec())
    }

    /// Nodes `from..to` of `level`.
    pub(crate) fn nodes(&self, level: usize, from: usize, to: usize) -> Result<Vec<Hash>, String> {
        if level == 0 {
            return self.leaves_checked(from, to);
        }
        (from..to).map(|k| self.node(level, k)).collect()
    }

    /// The roots of the complete tiles (level 8), all held in memory.
    pub(crate) fn tiles(&self) -> &[Hash] {
        self.up.get(LOW - 1).map_or(&[], Vec::as_slice)
    }

    #[cfg(feature = "tools")]
    /// An empty tree whose leaves are kept in the file at `path`.
    pub(crate) fn create(path: &Path) -> Result<Self, String> {
        Ok(Self {
            leaves: Spill::create(path)?,
            ..Self::default()
        })
    }

    #[cfg(feature = "tools")]
    /// Write the leaves to their file (see [`Spill::save`]).
    pub(crate) fn save(&self) -> Result<usize, String> {
        self.leaves.save()
    }

    #[cfg(feature = "tools")]
    /// A tree from its restored leaves and the roots of their complete
    /// tiles; the levels above and the unfinished tile are hashed again.
    /// Check its root before trusting it.
    pub(crate) fn restore(leaves: Spill<32>, tiles: Vec<Hash>) -> Result<Self, String> {
        let full = leaves.len() / CHUNK;
        if tiles.len() != full || leaves.spilled() != full * CHUNK {
            return Err("the saved tiles do not match the saved leaves".into());
        }
        let mut v: Vec<Hash> = (leaves.spilled()..leaves.len())
            .filter_map(|i| leaves.held_item(i).copied())
            .collect();
        let mut up = Vec::new();
        for _ in 1..LOW {
            v = v
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[l, r]| T::node(l, r))
                .collect();
            up.push(v.clone());
        }
        let mut v = tiles;
        loop {
            let next: Vec<Hash> = v
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[l, r]| T::node(l, r))
                .collect();
            up.push(v);
            if next.is_empty() {
                break;
            }
            v = next;
        }
        Ok(Self {
            leaves,
            up,
            cache: Mutex::default(),
            _t: PhantomData,
        })
    }

    /// Merkle Tree Hash of the `n` leaves starting at `lo`.
    fn range(&self, lo: usize, n: usize) -> Result<Hash, String> {
        if n.is_power_of_two() && lo.is_multiple_of(n) {
            // a stored perfect subtree
            return self.node(n.trailing_zeros() as usize, lo / n);
        }
        let k = largest_pow2_below(n);
        Ok(T::node(&self.range(lo, k)?, &self.range(lo + k, n - k)?))
    }

    /// Root of the tree over the first `size` leaves.
    pub(crate) fn try_root(&self, size: usize) -> Result<Hash, String> {
        assert!(size <= self.len(), "tree size out of range");
        if size == 0 {
            Ok(T::empty())
        } else {
            self.range(0, size)
        }
    }

    /// Audit path for leaf `i` in the tree of the first `size` leaves.
    pub(crate) fn try_inclusion_proof(&self, i: usize, size: usize) -> Result<Vec<Hash>, String> {
        assert!(size <= self.len(), "tree size out of range");
        assert!(i < size, "leaf index out of range");
        let mut out = Vec::new();
        self.path(0, size, i, &mut out)?;
        Ok(out)
    }

    fn path(&self, lo: usize, n: usize, i: usize, out: &mut Vec<Hash>) -> Result<(), String> {
        if n == 1 {
            return Ok(());
        }
        let k = largest_pow2_below(n);
        if i < k {
            self.path(lo, k, i, out)?;
            out.push(self.range(lo + k, n - k)?);
        } else {
            self.path(lo + k, n - k, i - k, out)?;
            out.push(self.range(lo, k)?);
        }
        Ok(())
    }

    /// `PROOF(m, D[n])` between the first `m` and the first `n` leaves.
    pub(crate) fn try_consistency_proof(&self, m: usize, n: usize) -> Result<Vec<Hash>, String> {
        assert!(n <= self.len(), "tree size out of range");
        assert!(m <= n, "old size out of range");
        let mut out = Vec::new();
        if m != 0 && m != n {
            self.subproof(m, 0, n, true, &mut out)?;
        }
        Ok(out)
    }

    fn subproof(
        &self,
        m: usize,
        lo: usize,
        n: usize,
        b: bool,
        out: &mut Vec<Hash>,
    ) -> Result<(), String> {
        if m == n {
            if !b {
                out.push(self.range(lo, n)?);
            }
            return Ok(());
        }
        let k = largest_pow2_below(n);
        if m <= k {
            self.subproof(m, lo, k, b, out)?;
            out.push(self.range(lo + k, n - k)?);
        } else {
            self.subproof(m - k, lo + k, n - k, false, out)?;
            out.push(self.range(lo, k)?);
        }
        Ok(())
    }

    // For trees kept in memory, which cannot fail to read.

    pub(crate) fn root(&self, size: usize) -> Hash {
        self.try_root(size).expect("tree read")
    }

    pub(crate) fn inclusion_proof(&self, i: usize, size: usize) -> Vec<Hash> {
        self.try_inclusion_proof(i, size).expect("tree read")
    }

    pub(crate) fn consistency_proof(&self, m: usize, n: usize) -> Vec<Hash> {
        self.try_consistency_proof(m, n).expect("tree read")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{c2sp::Rfc6962, consistency_proof_t, inclusion_proof_t, merkle_root_t, Sha3Tree};

    fn same_as_reference<T: TreeHash>(max: usize) {
        let leaves: Vec<Hash> = (0..max as u32)
            .map(|i| crate::sha3(&[b"leaf", &i.to_be_bytes()]))
            .collect();
        let mut t = Tree::<T>::default();
        assert_eq!(t.root(0), merkle_root_t::<T>(&[]));
        for (j, leaf) in leaves.iter().enumerate() {
            t.push(*leaf);
            assert_eq!(t.len(), j + 1);
        }
        // every earlier size from the one full tree, as the store asks
        for n in 0..=max {
            let l = &leaves[..n];
            assert_eq!(t.root(n), merkle_root_t::<T>(l), "root {n}");
            for i in 0..n {
                assert_eq!(
                    t.inclusion_proof(i, n),
                    inclusion_proof_t::<T>(l, i),
                    "incl {i}/{n}"
                );
            }
            for m in 0..=n {
                assert_eq!(
                    t.consistency_proof(m, n),
                    consistency_proof_t::<T>(l, m),
                    "cons {m}/{n}"
                );
            }
        }
    }

    #[test]
    fn matches_the_reference_sha3_tree() {
        same_as_reference::<Sha3Tree>(70);
    }

    #[test]
    fn matches_the_reference_rfc6962_tree() {
        same_as_reference::<Rfc6962>(70);
    }

    #[test]
    fn stores_about_two_hashes_per_leaf() {
        let mut t = Tree::<Sha3Tree>::default();
        for i in 0..1000u32 {
            t.push(crate::sha3(&[&i.to_be_bytes()]));
        }
        assert!(t.held() < 2 * 1000, "{}", t.held());
    }

    /// A tree whose full tiles are on disk answers exactly as one kept in
    /// memory, for every size, across several tiles and a partial one.
    #[test]
    fn a_tree_on_disk_answers_as_one_in_memory() {
        let dir = std::env::temp_dir().join(format!("mnz-tree-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut mem = Tree::<Sha3Tree>::default();
        let mut disk = Tree::<Sha3Tree>::on_disk(&dir).unwrap();
        // the file is already gone from the directory
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let n = 3 * 256 + 77;
        for i in 0..n as u32 {
            let leaf = crate::sha3(&[&i.to_be_bytes()]);
            mem.push(leaf);
            disk.push(leaf);
        }
        assert!(disk.held() < 2 * 256 + 16, "{}", disk.held());
        for size in [1, 2, 255, 256, 257, 511, 512, 700, n] {
            assert_eq!(disk.try_root(size).unwrap(), mem.root(size), "root {size}");
            for i in [0, 1, size / 2, size - 1].into_iter().filter(|&i| i < size) {
                assert_eq!(
                    disk.try_inclusion_proof(i, size).unwrap(),
                    mem.inclusion_proof(i, size),
                    "incl {i}/{size}"
                );
            }
            for m in [0, 1, 100, 256, 300, size] {
                if m <= size {
                    assert_eq!(
                        disk.try_consistency_proof(m, size).unwrap(),
                        mem.consistency_proof(m, size),
                        "cons {m}/{size}"
                    );
                }
            }
        }
        for level in [0, 8] {
            let want = mem.level(level);
            assert_eq!(
                disk.nodes(level, 0, want.len()).unwrap(),
                want,
                "level {level}"
            );
            assert_eq!(
                disk.nodes(level, 1, 3).unwrap(),
                want[1..3],
                "level {level}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "tools")]
    /// A saved tree restored by the writer (which goes on adding leaves)
    /// or by a reader answers as one never saved; a damaged leaf file
    /// gives an error, not a wrong proof.
    #[test]
    fn a_saved_tree_is_restored_and_checked() {
        use crate::spill::Spill;
        let dir = std::env::temp_dir().join(format!("mnz-tree-save-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("leaves");
        let leaf = |i: usize| crate::sha3(&[&(i as u32).to_be_bytes()]);
        let mut mem = Tree::<Sha3Tree>::default();
        let mut t = Tree::<Sha3Tree>::create(&path).unwrap();
        let n = 3 * 256 + 77;
        for i in 0..n {
            mem.push(leaf(i));
            t.push(leaf(i));
        }
        assert_eq!(t.save().unwrap(), n);
        let tiles = t.tiles().to_vec();
        assert_eq!(tiles.len(), 3);
        drop(t);
        let same = |t: &Tree<Sha3Tree>, mem: &Tree<Sha3Tree>| {
            for size in [1, 256, 300, 700, t.len()] {
                assert_eq!(t.try_root(size).unwrap(), mem.root(size), "root {size}");
                assert_eq!(
                    t.try_inclusion_proof(size / 3, size).unwrap(),
                    mem.inclusion_proof(size / 3, size)
                );
                assert_eq!(
                    t.try_consistency_proof(size / 2, size).unwrap(),
                    mem.consistency_proof(size / 2, size)
                );
            }
            assert_eq!(t.nodes(0, 0, t.len()).unwrap(), mem.level(0));
        };
        let reader = |tiles: Vec<Hash>| {
            Tree::<Sha3Tree>::restore(Spill::restore(&path, n, false, &dir).unwrap(), tiles)
        };
        let r = reader(tiles.clone()).unwrap();
        same(&r, &mem);
        assert!(reader(tiles[..2].to_vec()).is_err());

        let mut w =
            Tree::<Sha3Tree>::restore(Spill::restore(&path, n, true, &dir).unwrap(), tiles.clone())
                .unwrap();
        for i in n..n + 600 {
            mem.push(leaf(i));
            w.push(leaf(i));
        }
        same(&w, &mem);

        // one byte of a leaf in the second tile changed on disk
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[(256 + 5) * 32] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        let r = reader(tiles).unwrap();
        let e = r.try_inclusion_proof(300, n).unwrap_err();
        assert!(e.contains("damaged"), "{e}");
        assert!(r.nodes(0, 256, 512).is_err());
        assert_eq!(
            r.try_root(n).unwrap(),
            mem.root(n),
            "the root needs no leaf"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_tree_in_memory_holds_every_node() {
        let mut t = Tree::<Sha3Tree>::default();
        for i in 0..1000u32 {
            t.push(crate::sha3(&[&i.to_be_bytes()]));
        }
        assert!(t.held() > 1900, "{}", t.held());
    }

    #[test]
    #[should_panic(expected = "tree size out of range")]
    fn refuses_a_size_beyond_the_tree() {
        Tree::<Sha3Tree>::default().root(1);
    }
}
