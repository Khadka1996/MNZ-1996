//! Agent state (used by `mnz-agent`).
//!
//! The agent turns log lines into signed [`Submission`]s:
//!
//! * **forward-secure epoch keys**: every `epoch_events` events the seed is
//!   ratcheted (`ratchet_seed_fresh`) and the old seed is overwritten on
//!   disk. The new public key is announced in an `agent.key` event signed by
//!   the old key, so the ledger follows the chain from the enrolled key.
//!   Someone who steals the current seed cannot sign as an earlier epoch;
//!   and since fresh randomness goes into every new seed, nor as a later
//!   one once the agent has moved on (a copied state file stops working at
//!   the agent's next key);
//! * **persist, then send**: the state (next sequence number, file offset) is
//!   saved before an event is emitted. A crash can lose at most the event in
//!   flight, and the loss shows up in the ledger as a sequence gap; it can
//!   never cause a silent duplicate;
//! * the latest key announcement is kept and re-sent on restart until a
//!   later event is persisted, so a crash mid-rotation cannot strand the
//!   agent on a key the ledger never heard about (the ledger treats an
//!   exact re-send as a no-op);
//! * **sealed by a TPM** (optional, [`Agent::init_sealed`], [`Agent::seal`]):
//!   the state file holds the seed sealed by this machine's TPM instead of
//!   the seed, sealed again at every new epoch, so a copied state file signs
//!   nothing elsewhere (see [`crate::tpm`]);
//! * **ML-DSA-44 beside Ed25519** (optional, [`Agent::init_hybrid`],
//!   [`Agent::add_mldsa44`]): from a given epoch on every event carries an
//!   ML-DSA-44 (FIPS 204) signature too, by a key derived from the same
//!   epoch seed, so the ratchet and the TPM cover it as well. The ledger
//!   then wants both. It costs about 4.9 KB per event.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::bundle::{from_hex, to_hex};
use crate::fsutil::{atomic_write, create_secret, now_secs, random32, read_secret};
use crate::store::{AgentKeyPayload, Submission, WireAuth, MAX_PAYLOAD};
use crate::tpm::{self, Sealed};
use crate::{
    agent_mldsa44_public_key, agent_public_key, agent_sign, agent_sign_mldsa44, ratchet_seed_fresh,
    Event, AGENT_KEY_EVENT,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateFile {
    version: u64,
    tenant_id: String,
    host_id: String,
    epoch: u64,
    /// The seed, hex; empty when the TPM holds it sealed (`tpm`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    seed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tpm: Option<Sealed>,
    next_seq: u64,
    offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<String>,
    /// Events signed with this epoch's key so far.
    #[serde(default)]
    events_in_epoch: u64,
    /// Which file `offset` is a position in (see `Agent::file_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file_id: Option<String>,
    /// Where the events come from: "file", "journal" or "syslog".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    /// The journal entry last logged (`journalctl --after-cursor`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    /// That entry's `__SEQNUM_ID` and `__SEQNUM`, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    journal_seq: Option<(String, u64)>,
    /// Entries logged since that one whose number was not found.
    #[serde(default)]
    journal_unnumbered: u64,
    /// The first epoch whose key has an ML-DSA-44 half.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mldsa44_from: Option<u64>,
}

impl Drop for StateFile {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl StateFile {
    /// The file's JSON, wiped on drop. The buffer is made large enough at
    /// once: growing it would leave copies of the seed in freed memory.
    fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        // JSON escapes a byte to at most 6 ("\u0000")
        let text = self.tenant_id.len()
            + self.host_id.len()
            + self.seed.len()
            + self.file_id.as_ref().map_or(0, String::len)
            + self.source.as_ref().map_or(0, String::len)
            + self.cursor.as_ref().map_or(0, String::len)
            + self.journal_seq.as_ref().map_or(0, |(id, _)| id.len() + 20)
            + self.tpm.as_ref().map_or(0, |t| {
                t.public.len() + t.private.len() + t.tcti.as_ref().map_or(0, String::len) + 128
            });
        let size = 6 * (text + self.pending.as_ref().map_or(0, String::len)) + 512;
        let mut b = Zeroizing::new(Vec::with_capacity(size));
        serde_json::to_writer(&mut *b, self).map_err(|e| e.to_string())?;
        debug_assert!(b.len() <= size);
        Ok(b)
    }
}

pub struct Agent {
    path: PathBuf,
    pub tenant_id: String,
    pub host_id: String,
    pub epoch: u64,
    seed: Zeroizing<[u8; 32]>,
    /// The seed as this machine's TPM sealed it, when it is kept so.
    tpm: Option<Sealed>,
    pub next_seq: u64,
    /// bytes of the watched file already turned into events
    pub offset: u64,
    pending: Option<String>,
    events_in_epoch: u64,
    /// The watched file itself, not its name: another file under the same
    /// name (log rotation) must be read from its start. Saved with the next
    /// event.
    pub file_id: Option<String>,
    /// Where the events come from, once a run has said so.
    source: Option<String>,
    /// The journal entry last turned into an event.
    pub cursor: Option<String>,
    /// The place in journald's numbering of the last entry whose number
    /// was found, to find entries gone unread.
    pub journal_seq: Option<(String, u64)>,
    /// Entries logged since then whose number was not found: read, not
    /// gone. Saved with the next event.
    pub journal_unnumbered: u64,
    /// The first epoch that signs with ML-DSA-44 as well, if any.
    mldsa44_from: Option<u64>,
}

/// A key as `mnz-ledger register-host` takes it.
fn key_string(ed25519: &[u8; 32], mldsa44: Option<&[u8]>) -> String {
    match mldsa44 {
        Some(ml) => format!("{}+{}", to_hex(ed25519), to_hex(ml)),
        None => to_hex(ed25519),
    }
}

/// Cut a payload to the ledger's limit at a character boundary.
pub fn clip_payload(s: &str) -> String {
    let limit = MAX_PAYLOAD - 64;
    if s.len() <= limit {
        return s.to_string();
    }
    let mut cut = limit;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{} [truncated {} bytes]", &s[..cut], s.len() - cut)
}

impl Agent {
    /// Create a new agent state with a fresh epoch-0 key. Returns the public
    /// key to enrol with `mnz-ledger register-host`.
    pub fn init(path: &Path, tenant: &str, host: &str) -> Result<[u8; 32], String> {
        Self::create(path, tenant, host, None, false).map(|(pk, _)| pk)
    }

    /// [`Agent::init`] for an agent that signs with ML-DSA-44 too, from its
    /// first event (sealed by the TPM if `tpm` says so, as in
    /// [`Agent::init_sealed`]). Returns `ED25519+MLDSA44`, what to enrol.
    pub fn init_hybrid(
        path: &Path,
        tenant: &str,
        host: &str,
        tpm: Option<(&[u8], Option<&str>)>,
    ) -> Result<String, String> {
        let (pk, ml) = Self::create(path, tenant, host, tpm, true)?;
        Ok(key_string(&pk, ml.as_deref()))
    }

    /// [`Agent::init`], the seed sealed by this machine's TPM (bound to
    /// `pcrs` too, if any; reached through `tcti`, else the tools' default).
    pub fn init_sealed(
        path: &Path,
        tenant: &str,
        host: &str,
        pcrs: &[u8],
        tcti: Option<&str>,
    ) -> Result<[u8; 32], String> {
        Self::create(path, tenant, host, Some((pcrs, tcti)), false).map(|(pk, _)| pk)
    }

    fn create(
        path: &Path,
        tenant: &str,
        host: &str,
        tpm: Option<(&[u8], Option<&str>)>,
        mldsa44: bool,
    ) -> Result<([u8; 32], Option<Vec<u8>>), String> {
        if tenant.is_empty() || host.is_empty() || tenant.starts_with('@') || host.starts_with('@')
        {
            return Err("tenant and host must be non-empty and must not start with '@'".into());
        }
        if path.exists() {
            return Err(format!("{} already exists", path.display()));
        }
        let seed = random32()?;
        let sealed = match tpm {
            Some((pcrs, tcti)) => Some(tpm::seal(&seed, pcrs, tcti)?),
            None => None,
        };
        let st = StateFile {
            version: 1,
            tenant_id: tenant.into(),
            host_id: host.into(),
            epoch: 0,
            seed: if sealed.is_some() {
                String::new()
            } else {
                to_hex(&seed[..])
            },
            tpm: sealed,
            next_seq: 0,
            offset: 0,
            pending: None,
            events_in_epoch: 0,
            file_id: None,
            source: None,
            cursor: None,
            journal_seq: None,
            journal_unnumbered: 0,
            mldsa44_from: mldsa44.then_some(0),
        };
        create_secret(path, &st.to_json()?)?;
        Ok((
            agent_public_key(&seed),
            mldsa44.then(|| agent_mldsa44_public_key(&seed)),
        ))
    }

    pub fn open(path: &Path) -> Result<Agent, String> {
        if matches!(std::fs::metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
            return Err(format!(
                "{}: no agent state here. If it was lost, its keys are gone with it: \
                 make a new one (mnz-agent init) and enrol the host again \
                 (mnz-ledger revoke-host, then register-host with the new key)",
                path.display()
            ));
        }
        let text = read_secret(path)?;
        let mut st: StateFile =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if st.version != 1 {
            return Err("unsupported agent state version".into());
        }
        let seed = match &st.tpm {
            Some(_) if !st.seed.is_empty() => {
                return Err(format!(
                    "{}: holds both a seed and a sealed seed",
                    path.display()
                ))
            }
            Some(t) => tpm::unseal(t).map_err(|e| format!("{}: {e}", path.display()))?,
            None => {
                let v = Zeroizing::new(from_hex(&st.seed)?);
                if v.len() != 32 {
                    return Err("agent seed must be 32 bytes".into());
                }
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(&v);
                seed
            }
        };
        Ok(Agent {
            path: path.to_path_buf(),
            tenant_id: std::mem::take(&mut st.tenant_id),
            host_id: std::mem::take(&mut st.host_id),
            epoch: st.epoch,
            seed,
            tpm: st.tpm.take(),
            next_seq: st.next_seq,
            offset: st.offset,
            pending: st.pending.take(),
            events_in_epoch: st.events_in_epoch,
            file_id: st.file_id.take(),
            source: st.source.take(),
            cursor: st.cursor.take(),
            journal_seq: st.journal_seq.take(),
            journal_unnumbered: st.journal_unnumbered,
            mldsa44_from: st.mldsa44_from,
        })
    }

    fn save(&self) -> Result<(), String> {
        let st = StateFile {
            version: 1,
            tenant_id: self.tenant_id.clone(),
            host_id: self.host_id.clone(),
            epoch: self.epoch,
            seed: if self.tpm.is_some() {
                String::new()
            } else {
                to_hex(&self.seed[..])
            },
            tpm: self.tpm.clone(),
            next_seq: self.next_seq,
            offset: self.offset,
            pending: self.pending.clone(),
            events_in_epoch: self.events_in_epoch,
            file_id: self.file_id.clone(),
            source: self.source.clone(),
            cursor: self.cursor.clone(),
            journal_seq: self.journal_seq.clone(),
            journal_unnumbered: self.journal_unnumbered,
            mldsa44_from: self.mldsa44_from,
        };
        atomic_write(&self.path, &st.to_json()?, true)
    }

    /// Bind this state to one source ("file", "journal" or "syslog"): a
    /// file offset or a journal cursor means nothing to another source, and
    /// one agent's sequence numbers cannot serve two. A state from before
    /// sources were saved belongs to the source its position says.
    pub fn claim_source(&mut self, source: &str) -> Result<(), String> {
        let had = match &self.source {
            Some(s) => s.clone(),
            None if self.cursor.is_some() => "journal".into(),
            None if self.offset > 0 || self.file_id.is_some() => "file".into(),
            None => {
                self.source = Some(source.into());
                return self.save();
            }
        };
        if had != source {
            return Err(format!(
                "{}: this agent reads the {had}, not the {source}: \
                 give each source its own agent (mnz-agent init) and host name",
                self.path.display()
            ));
        }
        if self.source.is_none() {
            self.source = Some(had);
            self.save()?;
        }
        Ok(())
    }

    /// Have this machine's TPM seal the seed, and keep it only so from now
    /// on (see [`Agent::init_sealed`]). Refused if it is sealed already.
    pub fn seal(&mut self, pcrs: &[u8], tcti: Option<&str>) -> Result<(), String> {
        if self.tpm.is_some() {
            return Err(format!(
                "{}: the seed is sealed by a TPM already",
                self.path.display()
            ));
        }
        self.tpm = Some(tpm::seal(&self.seed, pcrs, tcti)?);
        self.save()
    }

    /// Whether the TPM holds the seed.
    pub fn sealed(&self) -> bool {
        self.tpm.is_some()
    }

    /// Current epoch public key.
    pub fn public_key(&self) -> [u8; 32] {
        agent_public_key(&self.seed)
    }

    /// Whether epoch `epoch`'s key has an ML-DSA-44 half.
    fn hybrid_at(&self, epoch: u64) -> bool {
        self.mldsa44_from.is_some_and(|f| epoch >= f)
    }

    /// Current epoch key as `mnz-ledger register-host` takes it: Ed25519
    /// hex, `ED25519+MLDSA44` if it signs with both.
    pub fn key(&self) -> String {
        let ml = self
            .hybrid_at(self.epoch)
            .then(|| agent_mldsa44_public_key(&self.seed));
        key_string(&self.public_key(), ml.as_deref())
    }

    /// Sign with ML-DSA-44 too from the next epoch on: its key, announced
    /// by the current one at the next rotation, has an ML-DSA-44 half.
    /// Returns that epoch. Refused if the agent does so already.
    pub fn add_mldsa44(&mut self) -> Result<u64, String> {
        if let Some(f) = self.mldsa44_from {
            return Err(format!(
                "{}: signs with ML-DSA-44 already (from epoch {f})",
                self.path.display()
            ));
        }
        let from = self.epoch.checked_add(1).ok_or("epoch exhausted")?;
        self.mldsa44_from = Some(from);
        self.save()?;
        Ok(from)
    }

    /// Lines to send first after a restart (an unconfirmed key announcement).
    pub fn startup_lines(&self) -> Vec<String> {
        self.pending.iter().cloned().collect()
    }

    fn sign_line(
        &self,
        seq: u64,
        typ: &str,
        severity: &str,
        payload: &str,
    ) -> Result<String, String> {
        let e = Event {
            version: 1,
            tenant_id: self.tenant_id.clone(),
            host_id: self.host_id.clone(),
            seq_no: seq,
            agent_time: now_secs(),
            ingest_time: 0, // set by the ledger; not signed
            event_type: typ.into(),
            severity: severity.into(),
            payload: clip_payload(payload),
        };
        let mldsa44 = if self.hybrid_at(self.epoch) {
            Some(to_hex(&agent_sign_mldsa44(&self.seed, &e, self.epoch)?))
        } else {
            None
        };
        let auth = WireAuth {
            epoch: self.epoch,
            sig: to_hex(&agent_sign(&self.seed, &e, self.epoch)),
            mldsa44,
        };
        serde_json::to_string(&Submission::from_event(&e, Some(auth))).map_err(|e| e.to_string())
    }

    /// Move to the next epoch key. Returns the announcement (signed by the
    /// old key). The old seed is gone from memory and disk afterwards.
    pub fn rotate(&mut self) -> Result<String, String> {
        // fresh randomness: a copy of this state cannot follow to the next key
        let next = Zeroizing::new(ratchet_seed_fresh(&self.seed, &*random32()?));
        let next_epoch = self.epoch.checked_add(1).ok_or("epoch exhausted")?;
        let payload = serde_json::to_string(&AgentKeyPayload {
            epoch: next_epoch,
            ed25519: to_hex(&agent_public_key(&next)),
            mldsa44: self
                .hybrid_at(next_epoch)
                .then(|| to_hex(&agent_mldsa44_public_key(&next))),
        })
        .map_err(|e| e.to_string())?;
        let ann = self.sign_line(self.next_seq, AGENT_KEY_EVENT, "info", &payload)?;
        // sealed before anything changes: a TPM failure changes nothing
        let sealed = match &self.tpm {
            Some(t) => Some(tpm::seal(&next, &t.pcrs, t.tcti.as_deref())?),
            None => None,
        };
        self.next_seq = self.next_seq.checked_add(1).ok_or("sequence exhausted")?;
        *self.seed = *next;
        if sealed.is_some() {
            self.tpm = sealed;
        }
        self.epoch = next_epoch;
        self.pending = Some(ann.clone());
        self.events_in_epoch = 0;
        self.save()?;
        Ok(ann)
    }

    /// Make one signed event, consuming `consumed` bytes of the watched file.
    /// Rotates first if the epoch is full (`epoch_events` > 0). The state is
    /// saved before the lines are returned; emit them in order.
    pub fn event(
        &mut self,
        typ: &str,
        severity: &str,
        payload: &str,
        consumed: u64,
        epoch_events: u64,
    ) -> Result<Vec<String>, String> {
        self.record(typ, severity, payload, consumed, None, epoch_events)
    }

    /// Make one signed event for the journal entry at `cursor`, which is
    /// saved with it (see [`Agent::event`]), as is its place in journald's
    /// numbering. An entry whose number is not known (`None`) is counted,
    /// and the last number known kept.
    pub fn journal_event(
        &mut self,
        typ: &str,
        severity: &str,
        payload: &str,
        cursor: &str,
        seq: Option<(String, u64)>,
        epoch_events: u64,
    ) -> Result<Vec<String>, String> {
        self.record(typ, severity, payload, 0, Some((cursor, seq)), epoch_events)
    }

    /// Stop comparing journal entries with the last number known (a run
    /// for one unit, whose entries are not numbered one by one). Saved with
    /// the next event.
    pub fn forget_journal_numbers(&mut self) {
        self.journal_seq = None;
        self.journal_unnumbered = 0;
    }

    fn record(
        &mut self,
        typ: &str,
        severity: &str,
        payload: &str,
        consumed: u64,
        journal: Option<(&str, Option<(String, u64)>)>,
        epoch_events: u64,
    ) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        if epoch_events > 0 && self.events_in_epoch >= epoch_events {
            out.push(self.rotate()?);
        }
        let line = self.sign_line(self.next_seq, typ, severity, payload)?;
        self.next_seq = self.next_seq.checked_add(1).ok_or("sequence exhausted")?;
        self.offset = self.offset.saturating_add(consumed);
        if let Some((c, seq)) = journal {
            self.cursor = Some(c.into());
            match seq {
                Some(s) => {
                    self.journal_seq = Some(s);
                    self.journal_unnumbered = 0;
                }
                None if self.journal_seq.is_some() => {
                    self.journal_unnumbered = self.journal_unnumbered.saturating_add(1);
                }
                None => {}
            }
        }
        if out.is_empty() {
            self.pending = None; // a later event is persisted: announcement settled
        }
        self.events_in_epoch += 1;
        self.save()?;
        out.push(line);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Outcome, Store};

    /// A state holds its seed, or a TPM's sealed seed: one, never both,
    /// never neither. (Sealing itself is tested against a TPM in tests/tpm.rs.)
    #[test]
    fn a_state_holds_its_seed_or_a_sealed_seed() {
        let base = crate::fsutil::test_dir("agent-sealed");
        let st = base.join("agent.json");
        Agent::init(&st, "acme", "web-1").unwrap();
        let plain: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&st).unwrap()).unwrap();
        let sealed = serde_json::json!({"public": "00", "private": "00"});
        let write = |v: &serde_json::Value| {
            let f = base.join("other.json");
            let _ = std::fs::remove_file(&f);
            crate::fsutil::create_secret(&f, &serde_json::to_vec(v).unwrap()).unwrap();
            f
        };
        let mut both = plain.clone();
        both["tpm"] = sealed.clone();
        let e = Agent::open(&write(&both)).err().unwrap();
        assert!(e.contains("both"), "{e}");
        let mut neither = plain.clone();
        neither.as_object_mut().unwrap().remove("seed");
        assert!(Agent::open(&write(&neither)).is_err());
        // a sealed state needs its TPM: a clean error without one
        let mut sealed_only = plain.clone();
        sealed_only.as_object_mut().unwrap().remove("seed");
        sealed_only["tpm"] = serde_json::json!({
            "public": "00", "private": "00", "tcti": "swtpm:host=127.0.0.1,port=1"
        });
        let e = Agent::open(&write(&sealed_only)).err().unwrap();
        assert!(e.contains("TPM"), "{e}");
        // an agent already sealed is not sealed again
        assert!(Agent::open(&st).is_ok());
    }

    #[test]
    fn agent_events_are_accepted_through_rotations_and_restarts() {
        let base = crate::fsutil::test_dir("agent");
        let st = base.join("agent.json");
        let store = base.join("store");
        let pk = Agent::init(&st, "acme", "web-1").unwrap();
        assert!(Agent::init(&st, "acme", "web-1").is_err()); // never overwrite
        Store::init(&store).unwrap();
        let mut s = Store::open(&store, true).unwrap();
        s.register_host("acme", "web-1", &to_hex(&pk)).unwrap();

        let mut a = Agent::open(&st).unwrap();
        let mut sent = 0;
        for i in 0..10 {
            for line in a
                .event("log.line", "info", &format!("line {i}"), 7, 3)
                .unwrap()
            {
                assert_eq!(
                    s.submit(&line, true).unwrap(),
                    Outcome::Accepted { gap: None }
                );
                sent += 1;
            }
        }
        assert_eq!(a.epoch, 3); // rotated after 3, 6, 9 events
        assert_eq!(sent, 13);
        assert_eq!(a.offset, 70);
        // crash right after a rotation: the announcement is re-sent on restart
        let ann = a.rotate().unwrap();
        drop(a);
        let a = Agent::open(&st).unwrap();
        assert_eq!(a.startup_lines(), vec![ann.clone()]);
        assert_eq!(
            s.submit(&ann, true).unwrap(),
            Outcome::Accepted { gap: None }
        );
        // and re-sent again after a second restart: harmless no-op
        assert_eq!(s.submit(&ann, true).unwrap(), Outcome::AlreadyLogged);
        let mut a = Agent::open(&st).unwrap();
        for line in a.event("agent.heartbeat", "info", "{}", 0, 3).unwrap() {
            assert_eq!(
                s.submit(&line, true).unwrap(),
                Outcome::Accepted { gap: None }
            );
        }
        assert!(Agent::open(&st).unwrap().startup_lines().is_empty());
        // a lost event (crash between save and send) becomes a visible gap
        a.event("log.line", "info", "lost", 1, 0).unwrap();
        let after = a.event("log.line", "info", "next", 1, 0).unwrap();
        assert!(matches!(
            s.submit(&after[0], true).unwrap(),
            Outcome::Accepted { gap: Some(_) }
        ));
        s.checkpoint().unwrap();
        assert!(s.verify().problems.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Every line of `lines` is accepted; returns them.
    fn ship(s: &mut Store, lines: Vec<String>) -> Vec<String> {
        for l in &lines {
            assert_eq!(
                s.submit(l, true).unwrap(),
                Outcome::Accepted { gap: None },
                "{l}"
            );
        }
        lines
    }

    fn mldsa_of(line: &str) -> Option<String> {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        v["auth"]["mldsa44"].as_str().map(String::from)
    }

    /// Someone copies an agent's state file (a backup, a disk image). Once
    /// the real agent has moved to its next key, the copy signs nothing:
    /// fresh randomness goes into every new seed, so the copy's next key is
    /// another one.
    #[test]
    fn a_copied_state_signs_nothing_after_the_next_key() {
        let base = crate::fsutil::test_dir("agent-copied");
        let (st, store) = (base.join("agent.json"), base.join("store"));
        let pk = Agent::init(&st, "acme", "web-1").unwrap();
        Store::init(&store).unwrap();
        let mut s = Store::open(&store, true).unwrap();
        s.register_host("acme", "web-1", &to_hex(&pk)).unwrap();
        let mut a = Agent::open(&st).unwrap();
        ship(&mut s, a.event("log.line", "info", "a", 1, 2).unwrap());
        ship(&mut s, a.event("log.line", "info", "b", 1, 2).unwrap());
        // the copy, taken before the third event moves the agent to epoch 1
        let stolen = base.join("stolen.json");
        std::fs::copy(&st, &stolen).unwrap();
        let l = ship(&mut s, a.event("log.line", "info", "c", 1, 2).unwrap());
        assert_eq!((l.len(), a.epoch), (2, 1));
        // the thief's copy makes the same step: its own announcement and
        // event (numbers already taken), then a number still free
        let mut t = Agent::open(&stolen).unwrap();
        for l in t.event("log.line", "info", "forged", 1, 2).unwrap() {
            let o = s.submit(&l, true).unwrap();
            assert!(!matches!(o, Outcome::Accepted { .. }), "{o:?}");
        }
        assert_eq!(t.epoch, 1);
        assert_ne!(t.public_key(), a.public_key());
        let l = t.event("log.line", "info", "forged", 1, 2).unwrap();
        match s.submit(&l[0], true).unwrap() {
            Outcome::Rejected(r) => assert!(r.contains("does not verify"), "{r}"),
            other => panic!("a copied seed still signs: {other:?}"),
        }
        // and the real agent goes on
        ship(&mut s, a.event("log.line", "info", "d", 1, 2).unwrap());
        s.checkpoint().unwrap();
        assert!(s.verify().problems.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_hybrid_agent_signs_with_both_through_rotations() {
        let base = crate::fsutil::test_dir("agent-hybrid");
        let (st, store) = (base.join("agent.json"), base.join("store"));
        let key = Agent::init_hybrid(&st, "acme", "web-1", None).unwrap();
        let (ed, ml) = key.split_once('+').unwrap();
        assert_eq!((ed.len(), ml.len()), (64, 2 * 1312));
        Store::init(&store).unwrap();
        let mut s = Store::open(&store, true).unwrap();
        s.register_host("acme", "web-1", &key).unwrap();
        let mut a = Agent::open(&st).unwrap();
        assert_eq!(a.key(), key);
        for i in 0..7 {
            for l in ship(
                &mut s,
                a.event("log.line", "info", &format!("{i}"), 1, 3).unwrap(),
            ) {
                assert_eq!(mldsa_of(&l).unwrap().len(), 2 * 2420);
            }
        }
        assert_eq!(a.epoch, 2);
        assert_ne!(a.key(), key);
        assert!(a.key().contains('+'));
        // it keeps signing with both after a restart
        let mut a = Agent::open(&st).unwrap();
        let l = ship(&mut s, a.event("log.line", "info", "x", 1, 0).unwrap());
        assert!(mldsa_of(&l[0]).is_some());
        assert!(a.add_mldsa44().is_err());
        s.checkpoint().unwrap();
        assert!(s.verify().problems.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_agent_takes_on_ml_dsa_from_its_next_key() {
        let base = crate::fsutil::test_dir("agent-add-mldsa");
        let (st, store) = (base.join("agent.json"), base.join("store"));
        let pk = Agent::init(&st, "acme", "web-1").unwrap();
        Store::init(&store).unwrap();
        let mut s = Store::open(&store, true).unwrap();
        s.register_host("acme", "web-1", &to_hex(&pk)).unwrap();
        let mut a = Agent::open(&st).unwrap();
        assert_eq!(a.key(), to_hex(&pk));
        let l = ship(&mut s, a.event("log.line", "info", "a", 1, 2).unwrap());
        assert!(mldsa_of(&l[0]).is_none());
        assert_eq!(a.add_mldsa44().unwrap(), 1);
        assert!(a.add_mldsa44().is_err());
        // still Ed25519 alone in this epoch, and the choice survives a restart
        let mut a = Agent::open(&st).unwrap();
        assert!(!a.key().contains('+'));
        let l = ship(&mut s, a.event("log.line", "info", "b", 1, 2).unwrap());
        assert!(mldsa_of(&l[0]).is_none());
        // the rotation announces a key with both halves, signed by Ed25519
        let l = ship(&mut s, a.event("log.line", "info", "c", 1, 2).unwrap());
        assert_eq!(l.len(), 2);
        assert!(mldsa_of(&l[0]).is_none());
        assert!(l[0].contains("mldsa44"));
        assert!(mldsa_of(&l[1]).is_some());
        assert!(a.key().contains('+'));
        s.checkpoint().unwrap();
        assert!(s.verify().problems.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An agent run from cron handles a few events per run; its key must still
    /// move on after `epoch_events` of them.
    #[test]
    fn restarts_do_not_postpone_the_key_ratchet() {
        let base = crate::fsutil::test_dir("agent-epoch");
        let st = base.join("agent.json");
        Agent::init(&st, "acme", "web-1").unwrap();
        for _ in 0..7 {
            let mut a = Agent::open(&st).unwrap();
            a.event("log.line", "info", "x", 1, 3).unwrap();
        }
        assert_eq!(Agent::open(&st).unwrap().epoch, 2); // after 3 and 6 events
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_journal_cursor_is_saved_with_its_event() {
        let base = crate::fsutil::test_dir("agent-cursor");
        let st = base.join("agent.json");
        Agent::init(&st, "acme", "web-1").unwrap();
        let mut a = Agent::open(&st).unwrap();
        a.claim_source("journal").unwrap();
        assert_eq!(a.cursor, None);
        for (i, c) in ["s=1;i=5", "s=1;i=6", "s=1;i=7"].iter().enumerate() {
            let lines = a
                .journal_event("journal.entry", "err", "{}", c, None, 2)
                .unwrap();
            assert_eq!(lines.len(), if i == 2 { 2 } else { 1 }); // rotated before the third
            let b = Agent::open(&st).unwrap();
            assert_eq!(b.cursor.as_deref(), Some(*c));
            assert_eq!(b.next_seq, a.next_seq);
        }
        assert_eq!(a.offset, 0);
        // the journal's sequence number goes with the cursor
        assert_eq!(a.journal_seq, None);
        let seq = Some(("ab".to_string(), 8));
        a.journal_event("journal.entry", "info", "{}", "s=1;i=8", seq.clone(), 0)
            .unwrap();
        let b = Agent::open(&st).unwrap();
        assert_eq!(b.journal_seq, seq);
        assert_eq!(b.cursor.as_deref(), Some("s=1;i=8"));
        // an entry whose number is not known is counted, and the last
        // number known kept, across a restart (its cursor is passed)
        a.journal_event("journal.entry", "info", "{}", "s=1;i=9", None, 0)
            .unwrap();
        a.journal_event("journal.entry", "info", "{}", "s=1;i=10", None, 0)
            .unwrap();
        let b = Agent::open(&st).unwrap();
        assert_eq!(
            (b.journal_seq.clone(), b.journal_unnumbered),
            (seq.clone(), 2)
        );
        // a numbered entry starts the count again
        let seq = Some(("ab".to_string(), 11));
        a.journal_event("journal.entry", "info", "{}", "s=1;i=11", seq.clone(), 0)
            .unwrap();
        let b = Agent::open(&st).unwrap();
        assert_eq!((b.journal_seq.clone(), b.journal_unnumbered), (seq, 0));
        // forgotten (a run for one unit), it is saved with the next event
        a.forget_journal_numbers();
        a.journal_event("journal.entry", "info", "{}", "s=1;i=12", None, 0)
            .unwrap();
        let b = Agent::open(&st).unwrap();
        assert_eq!((b.journal_seq.clone(), b.journal_unnumbered), (None, 0));
        // a state that follows one source is not used for another
        let mut a = Agent::open(&st).unwrap();
        assert!(a.claim_source("file").unwrap_err().contains("journal"));
        assert!(a.claim_source("syslog").is_err());
        a.claim_source("journal").unwrap();
        // a state from before sources were saved, that read a file
        let old = base.join("old.json");
        Agent::init(&old, "acme", "web-2").unwrap();
        let mut a = Agent::open(&old).unwrap();
        a.event("log.line", "info", "x", 5, 0).unwrap();
        let mut a = Agent::open(&old).unwrap();
        assert!(a.claim_source("journal").is_err());
        a.claim_source("file").unwrap();
        assert!(Agent::open(&old).unwrap().claim_source("syslog").is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn payload_clipping_respects_char_boundaries() {
        let long = "é".repeat(MAX_PAYLOAD);
        let c = clip_payload(&long);
        assert!(c.len() <= MAX_PAYLOAD);
        assert!(c.ends_with("bytes]"));
        assert_eq!(clip_payload("short"), "short");
    }

    // ---- gaps found by cargo-mutants ----

    #[test]
    fn clip_payload_exact_boundaries() {
        let limit = MAX_PAYLOAD - 64;
        let exact = "a".repeat(limit);
        assert_eq!(clip_payload(&exact), exact);
        let over = "a".repeat(limit + 1);
        assert_eq!(
            clip_payload(&over),
            format!("{} [truncated 1 bytes]", "a".repeat(limit))
        );
        // the cut lands inside a 2-byte char: must move back, not forward
        let odd = format!("a{}", "é".repeat(limit));
        let c = clip_payload(&odd);
        let kept = c.split(" [truncated").next().unwrap();
        assert!(kept.len() <= limit);
        assert_eq!(kept.len(), limit - 1);
    }

    #[test]
    fn init_validates_ids_and_reports_its_key() {
        let base = crate::fsutil::test_dir("agent-init");
        for (t, h) in [("", "h"), ("t", ""), ("@t", "h"), ("t", "@h")] {
            assert!(
                Agent::init(&base.join(format!("{t}-{h}.json")), t, h).is_err(),
                "{t}/{h}"
            );
        }
        let pk = Agent::init(&base.join("ok.json"), "t", "h").unwrap();
        let a = Agent::open(&base.join("ok.json")).unwrap();
        assert_eq!(a.public_key(), pk);
        // two agents never share a key (fresh OS randomness)
        let pk2 = Agent::init(&base.join("ok2.json"), "t", "h").unwrap();
        assert_ne!(pk, pk2);
        let _ = std::fs::remove_dir_all(&base);
    }
}
