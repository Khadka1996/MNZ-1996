//! Witness (used by `mnz-witness`).
//!
//! A witness is run by someone other than the log operator. It pins the log's
//! key-ID, remembers the last checkpoint it accepted, and countersigns a new
//! checkpoint only if it **extends** that one (a valid consistency proof from
//! the remembered tree, a higher counter, no time reversal). A log that shows
//! the witness two incompatible signed histories produces **evidence**: two
//! checkpoints signed by the log's own key that cannot both be honest. Anyone
//! can check that evidence offline (`check_evidence`).
//!
//! Directory layout: `witness.key` (seed or PKCS#11 token reference, mode
//! 0600), `config.json` (pinned log key-ID), `state.json` (last accepted
//! checkpoint), `history.jsonl` (every accepted checkpoint).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::bundle::{from_hex, hash32, to_hex, Bundle, WireCosignature};
use crate::fsutil::{atomic_write, create_secret, read_secret, Lock};
use crate::keys::{generate_pkcs11, new_seed_hex, parse_seed, KeySource, LazyKey, Pkcs11Ref};
use crate::store::{StoredCheckpoint, StoredCosig};
use crate::{check_progression, witness_signing_bytes, Checkpoint, Ed25519Signer, Hash};

/// `witness.key`. Version 1: a seed. Version 2: a key in a PKCS#11 token.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessKey {
    version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pkcs11: Option<Pkcs11Ref>,
}

impl WitnessKey {
    fn source(&self) -> Result<KeySource, String> {
        match (self.version, &self.seed, &self.pkcs11) {
            (1, Some(seed), None) => Ok(KeySource::Seed(parse_seed(seed)?)),
            (2, None, Some(r)) => Ok(KeySource::Pkcs11(r.clone())),
            (1 | 2, _, _) => Err("version and key fields do not match".into()),
            _ => Err("unsupported version".into()),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessConfig {
    version: u64,
    log_key_id: String,
}

/// Two checkpoints signed by the same log key that cannot both be honest.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub kind: String,
    pub log_key_id: String,
    pub previous: StoredCheckpoint,
    pub conflicting: StoredCheckpoint,
}

/// Why a witness did not countersign.
#[derive(Debug)]
pub enum ObserveError {
    /// Not acceptable (bad signature, wrong key, stale, missing or bad proof).
    Rejected(String),
    /// Provable log misbehaviour; the evidence convicts the log by itself.
    Misbehaviour(Box<Evidence>),
}

/// If two checkpoints signed by the same key contradict each other, name the
/// contradiction. Order does not matter.
pub fn contradiction(a: &Checkpoint, b: &Checkpoint) -> Option<&'static str> {
    if a.key_id != b.key_id {
        return None;
    }
    let (lo, hi) = if a.counter <= b.counter {
        (a, b)
    } else {
        (b, a)
    };
    if lo.counter == hi.counter && lo != hi {
        return Some("equivocation"); // two different checkpoints with one number
    }
    if lo.size == hi.size && (lo.root != hi.root || lo.chain_tip != hi.chain_tip) {
        return Some("fork"); // two different trees of the same size
    }
    if hi.size < lo.size {
        return Some("truncation"); // a later checkpoint over a smaller tree
    }
    if hi.timestamp < lo.timestamp {
        return Some("time-reversal");
    }
    None
}

/// Check evidence offline: both checkpoints carry valid signatures by the
/// named log key, and they contradict each other. Returns the kind.
pub fn check_evidence(e: &Evidence) -> Result<&'static str, String> {
    let kid = hash32(&e.log_key_id)?;
    let a = e.previous.verified()?.checkpoint;
    let b = e.conflicting.verified()?.checkpoint;
    if a.key_id != kid || b.key_id != kid {
        return Err("a checkpoint is not signed by the named log key".into());
    }
    let kind = contradiction(&a, &b).ok_or("the two checkpoints do not contradict each other")?;
    if kind != e.kind {
        return Err(format!("evidence claims '{}' but shows '{kind}'", e.kind));
    }
    Ok(kind)
}

pub struct Witness {
    dir: PathBuf,
    key: LazyKey,
    pub log_key_id: Hash,
    pub state: Option<StoredCheckpoint>,
    /// every checkpoint this witness ever accepted, oldest first
    history: Vec<StoredCheckpoint>,
    _lock: Lock,
}

/// A witness's signed statement "this is the latest checkpoint I accepted",
/// exchanged between witnesses (and auditors) to compare views.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WitnessHead {
    pub witness_key: String,
    pub checkpoint: StoredCheckpoint,
    /// the witness's cosignature over the checkpoint
    pub signature: String,
}

/// Check a head: the log's signatures, the pinned log key, and the
/// witness's own signature. Returns the checkpoint.
pub fn verify_head(h: &WitnessHead, log_key_id: &Hash) -> Result<Checkpoint, String> {
    let cp = h.checkpoint.verified()?.checkpoint;
    if cp.key_id != *log_key_id {
        return Err("the head is for a different log".into());
    }
    let ok = match (from_hex(&h.witness_key), from_hex(&h.signature)) {
        (Ok(pk), Ok(sig)) => crate::verify_witness_sig(&pk, &cp, &sig),
        _ => false,
    };
    if !ok {
        return Err("the witness signature on the head does not verify".into());
    }
    Ok(cp)
}

/// Result of comparing this witness's view with a peer's head.
#[derive(Debug)]
pub enum Gossip {
    /// Same checkpoint, or one this witness already accepted.
    Consistent(String),
    /// Peer was ahead; with the log's proof this witness advanced to it.
    Advanced(StoredCosig),
    /// A consistency proof from the log is needed:
    /// `mnz-ledger prove --counter COUNTER --from-size FROM_SIZE`.
    NeedProof { counter: u64, from_size: u64 },
    /// Two checkpoints signed by the log contradict each other: proven.
    Misbehaviour(Box<Evidence>),
    /// The log's proof does not connect the two views: suspected split view
    /// (not provable from the two checkpoints alone).
    SuspectedSplitView(String),
}

impl Witness {
    /// Create a witness for the log with this key-ID. Returns its public key.
    pub fn init(dir: &Path, log_key_id: &Hash) -> Result<[u8; 32], String> {
        Self::init_key(dir, log_key_id, None)
    }

    /// Like [`init`](Self::init), with the witness key generated inside a
    /// PKCS#11 token.
    pub fn init_with_pkcs11(
        dir: &Path,
        log_key_id: &Hash,
        module: &str,
        token: &str,
        key: &str,
    ) -> Result<[u8; 32], String> {
        Self::init_key(dir, log_key_id, Some((module, token, key)))
    }

    fn init_key(
        dir: &Path,
        log_key_id: &Hash,
        hsm: Option<(&str, &str, &str)>,
    ) -> Result<[u8; 32], String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if dir.join("witness.key").exists() {
            return Err(format!("{} already contains a witness", dir.display()));
        }
        let k = match hsm {
            None => WitnessKey {
                version: 1,
                seed: Some(new_seed_hex()?.to_string()),
                pkcs11: None,
            },
            Some((module, token, key)) => WitnessKey {
                version: 2,
                seed: None,
                pkcs11: Some(generate_pkcs11(module, token, key)?),
            },
        };
        let public = LazyKey::new(k.source()?)?.public_key();
        let text = zeroize::Zeroizing::new(serde_json::to_string(&k).map_err(|e| e.to_string())?);
        if let Some(seed) = k.seed {
            drop(zeroize::Zeroizing::new(seed));
        }
        create_secret(&dir.join("witness.key"), text.as_bytes())?;
        let cfg = serde_json::to_string(&WitnessConfig {
            version: 1,
            log_key_id: to_hex(log_key_id),
        })
        .map_err(|e| e.to_string())?;
        atomic_write(&dir.join("config.json"), cfg.as_bytes(), false)?;
        Ok(public)
    }

    pub fn open(dir: &Path) -> Result<Witness, String> {
        let lock = Lock::acquire(dir)?;
        let k: WitnessKey = serde_json::from_str(&read_secret(&dir.join("witness.key"))?)
            .map_err(|e| format!("witness.key: {e}"))?;
        let key = LazyKey::new(k.source().map_err(|e| format!("witness.key: {e}"))?)?;
        if let Some(seed) = k.seed {
            drop(zeroize::Zeroizing::new(seed));
        }
        let cfg_text = std::fs::read_to_string(dir.join("config.json"))
            .map_err(|e| format!("config.json: {e}"))?;
        let cfg: WitnessConfig =
            serde_json::from_str(&cfg_text).map_err(|e| format!("config.json: {e}"))?;
        let state = match std::fs::read_to_string(dir.join("state.json")) {
            Ok(s) => {
                let sc: StoredCheckpoint =
                    serde_json::from_str(&s).map_err(|e| format!("state.json: {e}"))?;
                // our own state must still verify (detects local tampering)
                sc.verified().map_err(|e| format!("state.json: {e}"))?;
                Some(sc)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("state.json: {e}")),
        };
        let mut history = Vec::new();
        let lines = crate::fsutil::read_lines(&dir.join("history.jsonl"), crate::store::MAX_LINE)?;
        for (i, l) in lines.lines.iter().enumerate() {
            let sc: StoredCheckpoint = serde_json::from_str(l)
                .map_err(|e| format!("history.jsonl line {}: {e}", i + 1))?;
            sc.verified()
                .map_err(|e| format!("history.jsonl line {}: {e}", i + 1))?;
            history.push(sc);
        }
        if let Some(st) = &state {
            if history.last() != Some(st) {
                history.push(st.clone()); // state written, history line lost in a crash
            }
        }
        Ok(Witness {
            dir: dir.to_path_buf(),
            key,
            log_key_id: hash32(&cfg.log_key_id)?,
            state,
            history,
            _lock: lock,
        })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.public_key()
    }

    /// Where the witness key lives, for messages.
    pub fn key_location(&self) -> String {
        self.key.describe()
    }

    fn sign(&self, cp: &Checkpoint) -> Result<String, String> {
        let sig = self
            .key
            .sign(&witness_signing_bytes(cp))
            .map_err(|e| format!("cannot countersign: {e}"))?;
        Ok(to_hex(&sig))
    }

    /// (size, root) of the last accepted checkpoint; (0, empty root) if none.
    pub fn size_root(&self) -> (u64, Hash) {
        match self
            .state
            .as_ref()
            .and_then(|s| s.checkpoint.to_checkpoint().ok())
        {
            Some(c) => (c.size, c.root),
            None => (0, crate::merkle_root(&[])),
        }
    }

    fn cosign(&self, cp: &Checkpoint) -> Result<StoredCosig, String> {
        Ok(StoredCosig {
            counter: cp.counter,
            cosignature: WireCosignature {
                witness_key: to_hex(&self.public_key()),
                signature: self.sign(cp)?,
            },
        })
    }

    /// Consider a bundle from the log. On success the checkpoint becomes the
    /// new state and its countersignature is returned.
    pub fn observe(&mut self, b: &Bundle) -> Result<StoredCosig, ObserveError> {
        use ObserveError::*;
        let sc = StoredCheckpoint {
            checkpoint: b.checkpoint.clone(),
            signatures: b.signatures.clone(),
        };
        let cp = sc.verified().map_err(Rejected)?.checkpoint;
        if cp.key_id != self.log_key_id {
            return Err(Rejected(
                "checkpoint is not signed by the pinned log key".into(),
            ));
        }
        if let Some(prev_sc) = &self.state {
            let prev = prev_sc
                .verified()
                .map_err(|e| Rejected(format!("own state: {e}")))?
                .checkpoint;
            if prev == cp {
                return self.cosign(&cp).map_err(Rejected); // already accepted: cosign again
            }
            // against everything ever accepted, not only the latest: a log
            // that re-signs an old counter differently is caught too
            if let Some(ev) = self.find_contradiction(&cp, &sc) {
                return Err(Misbehaviour(Box::new(ev)));
            }
            if cp.counter < prev.counter {
                return Err(Rejected(format!(
                    "stale checkpoint: counter {} is older than {} (rollback?)",
                    cp.counter, prev.counter
                )));
            }
            let c = b.consistency.as_ref().ok_or_else(|| {
                Rejected(format!(
                    "a consistency proof from size {} is required",
                    prev.size
                ))
            })?;
            if c.old_size != prev.size || hash32(&c.old_root).ok() != Some(prev.root) {
                return Err(Rejected(format!(
                    "the consistency proof must start from my last tree (size {})",
                    prev.size
                )));
            }
            let proof: Vec<Hash> = c
                .proof
                .iter()
                .map(|h| hash32(h))
                .collect::<Result<_, _>>()
                .map_err(Rejected)?;
            check_progression(&prev, &cp, &proof).map_err(|e| {
                Rejected(format!(
                    "{e:?}: the new checkpoint is not proven to extend the one I hold; \
                     if a correct proof cannot be obtained, the log may have forked"
                ))
            })?;
        }
        // sign before anything is recorded: if the key (token) fails, the
        // witness has not moved
        let cosig = self.cosign(&cp).map_err(Rejected)?;
        let line = serde_json::to_string(&sc).map_err(|e| Rejected(e.to_string()))?;
        crate::fsutil::append_line(&self.dir.join("history.jsonl"), &line).map_err(Rejected)?;
        let text = serde_json::to_string_pretty(&sc).map_err(|e| Rejected(e.to_string()))?;
        atomic_write(&self.dir.join("state.json"), text.as_bytes(), false).map_err(Rejected)?;
        self.history.push(sc.clone());
        self.state = Some(sc);
        Ok(cosig)
    }

    fn find_contradiction(&self, cp: &Checkpoint, sc: &StoredCheckpoint) -> Option<Evidence> {
        self.history.iter().find_map(|mine| {
            let m = mine.to_hybrid().ok()?.checkpoint;
            contradiction(&m, cp).map(|kind| Evidence {
                kind: kind.into(),
                log_key_id: to_hex(&self.log_key_id),
                previous: mine.clone(),
                conflicting: sc.clone(),
            })
        })
    }

    /// Every checkpoint this witness has accepted, oldest first.
    pub fn history(&self) -> &[StoredCheckpoint] {
        &self.history
    }

    /// This witness's signed latest view, for gossip. An error before the
    /// first accepted checkpoint, or if the key cannot sign.
    pub fn head(&self) -> Result<WitnessHead, String> {
        let sc = self.state.as_ref().ok_or("no checkpoint accepted yet")?;
        let cp = sc.to_hybrid()?.checkpoint;
        Ok(WitnessHead {
            witness_key: to_hex(&self.public_key()),
            checkpoint: sc.clone(),
            signature: self.sign(&cp)?,
        })
    }

    /// Compare a peer's head with this witness's view. `proof` is a bundle
    /// from the log connecting the two trees, when one is needed (see
    /// [`Gossip::NeedProof`]). An invalid head or a proof for the wrong
    /// checkpoints is an `Err`.
    pub fn gossip(&mut self, peer: &WitnessHead, proof: Option<&Bundle>) -> Result<Gossip, String> {
        let pc = verify_head(peer, &self.log_key_id)?;
        if let Some(ev) = self.find_contradiction(&pc, &peer.checkpoint) {
            return Ok(Gossip::Misbehaviour(Box::new(ev)));
        }
        let Some(mine_sc) = self.state.clone() else {
            return Ok(match proof {
                None => Gossip::NeedProof {
                    counter: pc.counter,
                    from_size: 0,
                },
                Some(b) => self.advance_to(peer, &pc, b)?,
            });
        };
        let mine = mine_sc.to_hybrid()?.checkpoint;
        if self
            .history
            .iter()
            .any(|h| h.checkpoint == peer.checkpoint.checkpoint)
        {
            return Ok(Gossip::Consistent(format!(
                "checkpoint {} is one I accepted too",
                pc.counter
            )));
        }
        if pc.counter > mine.counter {
            // peer is ahead: the log must prove my tree is a prefix of theirs
            return Ok(match proof {
                None => Gossip::NeedProof {
                    counter: pc.counter,
                    from_size: mine.size,
                },
                Some(b) => self.advance_to(peer, &pc, b)?,
            });
        }
        // peer is behind: the log must prove their tree is a prefix of mine
        let Some(b) = proof else {
            return Ok(Gossip::NeedProof {
                counter: mine.counter,
                from_size: pc.size,
            });
        };
        if b.checkpoint != mine_sc.checkpoint {
            return Err(format!(
                "the proof must be for my checkpoint {}",
                mine.counter
            ));
        }
        let c = b
            .consistency
            .as_ref()
            .ok_or("the proof bundle has no consistency proof")?;
        if c.old_size != pc.size || hash32(&c.old_root)? != pc.root {
            return Err(format!(
                "the proof must start from the peer's tree (size {})",
                pc.size
            ));
        }
        let hashes: Vec<Hash> = c
            .proof
            .iter()
            .map(|h| hash32(h))
            .collect::<Result<_, _>>()?;
        let (Ok(m), Ok(n)) = (usize::try_from(pc.size), usize::try_from(mine.size)) else {
            return Ok(Gossip::SuspectedSplitView("sizes out of range".into()));
        };
        Ok(
            if crate::verify_consistency(m, n, &pc.root, &mine.root, &hashes) {
                Gossip::Consistent(format!(
                    "peer's checkpoint {} is a proven prefix of mine ({})",
                    pc.counter, mine.counter
                ))
            } else {
                Gossip::SuspectedSplitView(format!(
                "the log's proof does not show the peer's tree (size {}) is a prefix of mine (size {})",
                pc.size, mine.size
            ))
            },
        )
    }

    fn advance_to(
        &mut self,
        peer: &WitnessHead,
        pc: &Checkpoint,
        b: &Bundle,
    ) -> Result<Gossip, String> {
        if b.checkpoint != peer.checkpoint.checkpoint {
            return Err(format!(
                "the proof must be for the peer's checkpoint {}",
                pc.counter
            ));
        }
        let (my_size, _) = self.size_root();
        if self.state.is_some() && b.consistency.as_ref().map(|c| c.old_size) != Some(my_size) {
            return Err(format!(
                "the proof must start from my tree (size {my_size})"
            ));
        }
        Ok(match self.observe(b) {
            Ok(c) => Gossip::Advanced(c),
            Err(ObserveError::Misbehaviour(ev)) => Gossip::Misbehaviour(ev),
            Err(ObserveError::Rejected(r)) => Gossip::SuspectedSplitView(r),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HybridCheckpointSigner, Ledger};

    fn evt(i: u64, p: &str) -> crate::Event {
        crate::Event {
            version: 1,
            tenant_id: "t".into(),
            host_id: "h".into(),
            seq_no: i,
            agent_time: i,
            ingest_time: i,
            event_type: "x".into(),
            severity: "info".into(),
            payload: p.into(),
        }
    }

    fn bundle_for(
        led: &Ledger,
        signer: &HybridCheckpointSigner,
        counter: u64,
        ts: u64,
        from: Option<usize>,
    ) -> Bundle {
        let sc = StoredCheckpoint::from_hybrid(&signer.sign(led.checkpoint_hybrid(counter, ts)));
        let leaves = led.leaves();
        Bundle {
            checkpoint: sc.checkpoint,
            signatures: sc.signatures,
            inclusion: None,
            consistency: from.map(|m| crate::bundle::WireConsistency {
                old_size: m as u64,
                old_root: to_hex(&crate::merkle_root(&leaves[..m])),
                proof: led.consistency_proof(m).iter().map(|h| to_hex(h)).collect(),
            }),
            trusted_keys: None,
            witness_cosignatures: vec![],
            trusted_witnesses: None,
        }
    }

    #[test]
    fn witness_accepts_growth_and_convicts_forks() {
        let d = crate::fsutil::test_dir("witness").join("w");
        let signer = HybridCheckpointSigner::from_seeds(&[1; 32], &[2; 32]);
        Witness::init(&d, &signer.key_id()).unwrap();
        let mut w = Witness::open(&d).unwrap();

        let mut led = Ledger::new();
        for i in 0..3 {
            led.append(evt(i, "a"));
        }
        let b1 = bundle_for(&led, &signer, 1, 10, None);
        let c1 = w.observe(&b1).unwrap();
        // idempotent
        assert_eq!(w.observe(&b1).unwrap(), c1);
        led.append(evt(3, "b"));
        // growth without a proof is refused, with the proof accepted
        assert!(matches!(
            w.observe(&bundle_for(&led, &signer, 2, 11, None)),
            Err(ObserveError::Rejected(_))
        ));
        assert!(matches!(
            w.observe(&bundle_for(&led, &signer, 2, 11, Some(2))),
            Err(ObserveError::Rejected(_))
        ));
        w.observe(&bundle_for(&led, &signer, 2, 11, Some(3)))
            .unwrap();

        // rollback to the old checkpoint is refused
        assert!(matches!(w.observe(&b1), Err(ObserveError::Rejected(_))));

        // the log rewrites event 1 and signs the same size again: a fork
        let mut forked = Ledger::new();
        for i in 0..4 {
            forked.append(evt(
                i,
                if i == 1 {
                    "rewritten"
                } else if i == 3 {
                    "b"
                } else {
                    "a"
                },
            ));
        }
        let fb = bundle_for(&forked, &signer, 3, 12, Some(4));
        let Err(ObserveError::Misbehaviour(ev)) = w.observe(&fb) else {
            panic!("fork must be convicted");
        };
        assert_eq!(check_evidence(&ev).unwrap(), "fork");
        // rewritten and grown: not provable from two checkpoints, but refused
        forked.append(evt(4, "c"));
        assert!(matches!(
            w.observe(&bundle_for(&forked, &signer, 3, 12, Some(4))),
            Err(ObserveError::Rejected(_))
        ));
        // equivocation: same counter, different content
        let eq = bundle_for(&forked, &signer, 2, 11, Some(4));
        let Err(ObserveError::Misbehaviour(ev)) = w.observe(&eq) else {
            panic!("equivocation must be convicted");
        };
        assert_eq!(check_evidence(&ev).unwrap(), "equivocation");
        // tampered evidence does not convict
        let mut fake = (*ev).clone();
        fake.conflicting.checkpoint.size += 1;
        assert!(check_evidence(&fake).is_err());
        let mut wrong_kind = (*ev).clone();
        wrong_kind.kind = "fork".into();
        assert!(check_evidence(&wrong_kind).is_err());

        // another log's key is refused
        let other = HybridCheckpointSigner::from_seeds(&[3; 32], &[4; 32]);
        assert!(matches!(
            w.observe(&bundle_for(&led, &other, 9, 99, Some(4))),
            Err(ObserveError::Rejected(_))
        ));

        // state survives a restart
        drop(w);
        let w = Witness::open(&d).unwrap();
        assert_eq!(w.size_root().0, 4);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn contradiction_kinds() {
        let led = {
            let mut l = Ledger::new();
            l.append(evt(0, "a"));
            l.append(evt(1, "a"));
            l
        };
        let base = led.checkpoint_hybrid(5, 100);
        let mut t = base.clone();
        t.counter = 6;
        t.size = 1;
        assert_eq!(contradiction(&base, &t), Some("truncation"));
        let mut tr = base.clone();
        tr.counter = 6;
        tr.timestamp = 99;
        assert_eq!(contradiction(&base, &tr), Some("time-reversal"));
        let mut ok = base.clone();
        ok.counter = 6;
        assert_eq!(contradiction(&base, &ok), None);
        let mut k = t.clone();
        k.key_id = [9; 32];
        assert_eq!(contradiction(&base, &k), None);
    }

    // ---- gaps found by cargo-mutants ----

    #[test]
    fn witness_refusals_name_the_reason() {
        let d = crate::fsutil::test_dir("witness2").join("w");
        let signer = HybridCheckpointSigner::from_seeds(&[1; 32], &[2; 32]);
        Witness::init(&d, &signer.key_id()).unwrap();
        let mut w = Witness::open(&d).unwrap();
        let mut led = Ledger::new();
        for i in 0..3 {
            led.append(evt(i, "a"));
        }
        let old = bundle_for(&led, &signer, 1, 10, None);
        w.observe(&old).unwrap();
        led.append(evt(3, "b"));
        w.observe(&bundle_for(&led, &signer, 2, 11, Some(3)))
            .unwrap();
        let reason = |r: Result<StoredCosig, ObserveError>| match r {
            Err(ObserveError::Rejected(m)) => m,
            other => panic!("expected refusal, got {other:?}"),
        };
        assert!(reason(w.observe(&old)).contains("stale"));
        // right old size, wrong old root
        led.append(evt(4, "c"));
        let mut b = bundle_for(&led, &signer, 3, 12, Some(4));
        b.consistency.as_mut().unwrap().old_root = to_hex(&[7u8; 32]);
        assert!(reason(w.observe(&b)).contains("must start from my last tree"));
        // wrong old size, right root
        let mut b = bundle_for(&led, &signer, 3, 12, Some(4));
        b.consistency.as_mut().unwrap().old_size = 3;
        assert!(reason(w.observe(&b)).contains("must start from my last tree"));
        w.observe(&bundle_for(&led, &signer, 3, 12, Some(4)))
            .unwrap();
        drop(w);
        // a corrupt (unreadable) state is an error, not "no state"
        std::fs::remove_file(d.join("state.json")).unwrap();
        std::fs::create_dir(d.join("state.json")).unwrap();
        assert!(Witness::open(&d).is_err());
    }

    #[test]
    fn chain_tip_only_difference_is_a_fork_and_evidence_needs_the_named_key() {
        let led = {
            let mut l = Ledger::new();
            l.append(evt(0, "a"));
            l
        };
        let a = led.checkpoint_hybrid(1, 1);
        let mut b = a.clone();
        b.counter = 2;
        b.chain_tip = [9; 32];
        assert_eq!(contradiction(&a, &b), Some("fork"));

        let signer = HybridCheckpointSigner::from_seeds(&[1; 32], &[2; 32]);
        let other = HybridCheckpointSigner::from_seeds(&[3; 32], &[4; 32]);
        let sa = StoredCheckpoint::from_hybrid(&signer.sign(a.clone()));
        let sb = StoredCheckpoint::from_hybrid(&signer.sign(b.clone()));
        let ok = Evidence {
            kind: "fork".into(),
            log_key_id: to_hex(&signer.key_id()),
            previous: sa.clone(),
            conflicting: sb.clone(),
        };
        assert_eq!(check_evidence(&ok).unwrap(), "fork");
        // one checkpoint by a different key: no conviction of the named log
        for (p, c) in [
            (
                sa.clone(),
                StoredCheckpoint::from_hybrid(&other.sign(b.clone())),
            ),
            (
                StoredCheckpoint::from_hybrid(&other.sign(a.clone())),
                sb.clone(),
            ),
        ] {
            let e = Evidence {
                previous: p,
                conflicting: c,
                ..ok.clone()
            };
            assert!(check_evidence(&e).is_err());
        }
    }

    // ------------------------------- gossip -------------------------------

    fn led_with(payloads: &[&str]) -> Ledger {
        let mut l = Ledger::new();
        for (i, p) in payloads.iter().enumerate() {
            l.append(evt(i as u64, p));
        }
        l
    }

    fn witness(name: &str, signer: &HybridCheckpointSigner) -> Witness {
        let d = crate::fsutil::test_dir(name).join("w");
        Witness::init(&d, &signer.key_id()).unwrap();
        Witness::open(&d).unwrap()
    }

    #[test]
    fn honest_witnesses_agree_and_catch_up_through_gossip() {
        let signer = HybridCheckpointSigner::from_seeds(&[1; 32], &[2; 32]);
        let mut a = witness("g-a", &signer);
        let mut b = witness("g-b", &signer);
        let l3 = led_with(&["x", "y", "z"]);
        let l5 = led_with(&["x", "y", "z", "u", "v"]);
        let c1 = bundle_for(&l3, &signer, 1, 10, None);
        a.observe(&c1).unwrap();
        b.observe(&c1).unwrap();
        assert!(matches!(
            b.gossip(&a.head().unwrap(), None).unwrap(),
            Gossip::Consistent(_)
        ));

        // a moves ahead; b needs the log's proof from its own size
        a.observe(&bundle_for(&l5, &signer, 5, 20, Some(3)))
            .unwrap();
        let ha = a.head().unwrap();
        match b.gossip(&ha, None).unwrap() {
            Gossip::NeedProof { counter, from_size } => assert_eq!((counter, from_size), (5, 3)),
            g => panic!("{g:?}"),
        }
        // a proof for the wrong checkpoint or from the wrong size is an error
        assert!(b
            .gossip(&ha, Some(&bundle_for(&l5, &signer, 6, 21, Some(3))))
            .is_err());
        assert!(b
            .gossip(&ha, Some(&bundle_for(&l5, &signer, 5, 20, Some(2))))
            .is_err());
        let mut proof = bundle_for(&l5, &signer, 5, 20, Some(3));
        proof.checkpoint = ha.checkpoint.checkpoint.clone();
        proof.signatures = ha.checkpoint.signatures.clone();
        assert!(matches!(
            b.gossip(&ha, Some(&proof)).unwrap(),
            Gossip::Advanced(_)
        ));
        assert_eq!(b.size_root().0, 5);

        // a witness that is behind is checked the other way round
        let mut c = witness("g-c", &signer);
        c.observe(&c1).unwrap();
        let hc = c.head().unwrap();
        match a.gossip(&hc, None).unwrap() {
            Gossip::Consistent(_) => {} // a accepted checkpoint 1 itself
            g => panic!("{g:?}"),
        }
        let mut d = witness("g-d", &signer);
        let l4 = led_with(&["x", "y", "z", "u"]);
        d.observe(&bundle_for(&l4, &signer, 3, 15, None)).unwrap(); // a checkpoint a never saw
        let hd = d.head().unwrap();
        match a.gossip(&hd, None).unwrap() {
            Gossip::NeedProof { counter, from_size } => assert_eq!((counter, from_size), (5, 4)),
            g => panic!("{g:?}"),
        }
        let mut back = bundle_for(&l5, &signer, 5, 20, Some(4));
        back.checkpoint = a.state.clone().unwrap().checkpoint;
        back.signatures = a.state.clone().unwrap().signatures;
        // a proof that does not start from the peer's tree is refused
        let mut wrong = back.clone();
        wrong.consistency.as_mut().unwrap().old_root = to_hex(&[7u8; 32]); // right size, wrong root
        assert!(a.gossip(&hd, Some(&wrong)).is_err());
        let mut wrong = back.clone();
        wrong.consistency.as_mut().unwrap().old_size = 3; // wrong size
        assert!(a.gossip(&hd, Some(&wrong)).is_err());
        let mut wrong = back.clone();
        wrong.consistency = None;
        assert!(a.gossip(&hd, Some(&wrong)).is_err());
        assert!(matches!(
            a.gossip(&hd, Some(&back)).unwrap(),
            Gossip::Consistent(_)
        ));
    }

    #[test]
    fn gossip_convicts_a_log_that_showed_witnesses_different_histories() {
        let signer = HybridCheckpointSigner::from_seeds(&[1; 32], &[2; 32]);
        let mut a = witness("s-a", &signer);
        let mut b = witness("s-b", &signer);
        let base = led_with(&["x", "y"]);
        let c1 = bundle_for(&base, &signer, 1, 10, None);
        a.observe(&c1).unwrap();
        b.observe(&c1).unwrap();
        let honest = led_with(&["x", "y", "z"]);
        let forked = led_with(&["x", "y", "EVIL"]);
        a.observe(&bundle_for(&honest, &signer, 2, 11, Some(2)))
            .unwrap();
        b.observe(&bundle_for(&forked, &signer, 2, 11, Some(2)))
            .unwrap();
        // each witness alone saw a valid, growing log; comparing heads convicts
        match a.gossip(&b.head().unwrap(), None).unwrap() {
            Gossip::Misbehaviour(ev) => assert_eq!(check_evidence(&ev).unwrap(), "equivocation"),
            g => panic!("{g:?}"),
        }
    }

    #[test]
    fn split_view_without_a_shared_counter_is_flagged() {
        let signer = HybridCheckpointSigner::from_seeds(&[1; 32], &[2; 32]);
        let mut a = witness("n-a", &signer);
        let mut b = witness("n-b", &signer);
        let base = led_with(&["x", "y"]);
        let c1 = bundle_for(&base, &signer, 1, 10, None);
        a.observe(&c1).unwrap();
        b.observe(&c1).unwrap();
        let honest = led_with(&["x", "y", "z"]);
        let forked = led_with(&["x", "y", "EVIL", "w"]);
        a.observe(&bundle_for(&honest, &signer, 2, 11, Some(2)))
            .unwrap();
        let fb = bundle_for(&forked, &signer, 3, 12, Some(2));
        b.observe(&fb).unwrap();
        let hb = b.head().unwrap();
        // a must ask the log to connect its tree (size 3) to b's (size 4)
        let Gossip::NeedProof { from_size, .. } = a.gossip(&hb, None).unwrap() else {
            panic!("expected NeedProof");
        };
        assert_eq!(from_size, 3);
        // the (forked) log can only offer a proof from ITS size-3 tree
        let mut p = bundle_for(&forked, &signer, 3, 12, Some(3));
        p.checkpoint = hb.checkpoint.checkpoint.clone();
        p.signatures = hb.checkpoint.signatures.clone();
        match a.gossip(&hb, Some(&p)).unwrap() {
            Gossip::SuspectedSplitView(_) => {}
            g => panic!("{g:?}"),
        }
        assert_eq!(a.size_root().0, 3); // a did not move to the forked view
    }

    #[test]
    fn forged_heads_are_refused() {
        let signer = HybridCheckpointSigner::from_seeds(&[1; 32], &[2; 32]);
        let other = HybridCheckpointSigner::from_seeds(&[3; 32], &[4; 32]);
        let mut a = witness("f-a", &signer);
        let mut b = witness("f-b", &signer);
        let l = led_with(&["x"]);
        b.observe(&bundle_for(&l, &signer, 1, 1, None)).unwrap();
        let good = b.head().unwrap();
        assert!(verify_head(&good, &signer.key_id()).is_ok());
        let mut h = good.clone();
        h.signature = to_hex(&[0u8; 64]);
        assert!(a.gossip(&h, None).is_err());
        let mut h = good.clone();
        h.witness_key = to_hex(&crate::agent_public_key(&[9; 32]));
        assert!(a.gossip(&h, None).is_err());
        let mut h = good.clone();
        h.checkpoint.checkpoint.size += 1;
        assert!(a.gossip(&h, None).is_err());
        // a head about a different log
        let mut x = witness("f-x", &other);
        x.observe(&bundle_for(&l, &other, 1, 1, None)).unwrap();
        assert!(a.gossip(&x.head().unwrap(), None).is_err());
        // no state yet: an empty witness has no head
        assert!(a.head().is_err());
    }

    #[test]
    fn history_survives_restart_and_catches_resigned_old_counters() {
        let signer = HybridCheckpointSigner::from_seeds(&[1; 32], &[2; 32]);
        let d = crate::fsutil::test_dir("hist").join("w");
        Witness::init(&d, &signer.key_id()).unwrap();
        let mut w = Witness::open(&d).unwrap();
        let l2 = led_with(&["x", "y"]);
        let l4 = led_with(&["x", "y", "z", "u"]);
        w.observe(&bundle_for(&l2, &signer, 1, 10, None)).unwrap();
        w.observe(&bundle_for(&l4, &signer, 2, 11, Some(2)))
            .unwrap();
        drop(w);
        let mut w = Witness::open(&d).unwrap();
        assert_eq!(w.history().len(), 2);
        // the log re-signs counter 1 over different content, later in time
        let other = led_with(&["x", "Y", "z", "u", "v"]);
        let b = bundle_for(&other, &signer, 1, 12, Some(4));
        match w.observe(&b) {
            Err(ObserveError::Misbehaviour(ev)) => {
                assert_eq!(ev.kind, "equivocation");
                assert_eq!(ev.previous.checkpoint.counter, 1);
            }
            r => panic!("{r:?}"),
        }
        // a corrupted history line is detected on open
        drop(w);
        let h = d.join("history.jsonl");
        let t = std::fs::read_to_string(&h).unwrap();
        std::fs::write(&h, t.replacen("\"size\":2", "\"size\":3", 1)).unwrap();
        assert!(Witness::open(&d).is_err());
    }

    #[test]
    fn a_witness_whose_token_fails_does_not_move() {
        let signer = HybridCheckpointSigner::from_seeds(&[1; 32], &[2; 32]);
        let d = crate::fsutil::test_dir("tokenfail").join("w");
        Witness::init(&d, &signer.key_id()).unwrap();
        // swap the seed for a reference to a token that cannot be reached
        let k = d.join("witness.key");
        let pk = Witness::open(&d).unwrap().public_key();
        std::fs::remove_file(&k).unwrap();
        let v2 = serde_json::json!({
            "version": 2,
            "pkcs11": {
                "module": "/nonexistent/libtoken.so",
                "token": "t",
                "key": "k",
                "public_key": to_hex(&pk),
            }
        });
        crate::fsutil::create_secret(&k, v2.to_string().as_bytes()).unwrap();
        let mut w = Witness::open(&d).unwrap();
        assert_eq!(w.public_key(), pk); // known without the token
        assert!(w.key_location().contains("PKCS#11"));
        std::env::set_var("MNZ_PKCS11_PIN", "0000");
        let led = led_with(&["x", "y"]);
        match w.observe(&bundle_for(&led, &signer, 1, 10, None)) {
            Err(ObserveError::Rejected(m)) => assert!(m.contains("cannot countersign"), "{m}"),
            r => panic!("{r:?}"),
        }
        // nothing recorded: no state, no history, nothing on disk
        assert!(w.state.is_none() && w.history().is_empty());
        assert!(!d.join("state.json").exists());
        assert!(std::fs::read_to_string(d.join("history.jsonl")).map_or(true, |t| t.is_empty()));
        assert!(w.head().is_err());
        // a key file with mismatched version and fields is refused
        drop(w);
        std::fs::remove_file(&k).unwrap();
        let bad = serde_json::json!({ "version": 1, "pkcs11": v2["pkcs11"] });
        crate::fsutil::create_secret(&k, bad.to_string().as_bytes()).unwrap();
        assert!(Witness::open(&d).err().unwrap().contains("do not match"));
        std::fs::remove_file(&k).unwrap();
        let v9 = serde_json::json!({ "version": 9, "pkcs11": v2["pkcs11"] });
        crate::fsutil::create_secret(&k, v9.to_string().as_bytes()).unwrap();
        assert!(Witness::open(&d).err().unwrap().contains("unsupported"));
    }
}
