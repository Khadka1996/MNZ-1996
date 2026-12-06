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
//! Directory layout: `witness.key` (seed, mode 0600), `config.json` (pinned
//! log key-ID), `state.json` (last accepted checkpoint).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::bundle::{from_hex, hash32, to_hex, Bundle, WireCosignature};
use crate::fsutil::{atomic_write, create_secret, random32, read_secret, Lock};
use crate::store::{StoredCheckpoint, StoredCosig};
use crate::{agent_public_key, check_progression, witness_sign, Checkpoint, Hash};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessKey {
    version: u64,
    seed: String,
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
    seed: zeroize::Zeroizing<[u8; 32]>,
    pub log_key_id: Hash,
    pub state: Option<StoredCheckpoint>,
    _lock: Lock,
}

impl Witness {
    /// Create a witness for the log with this key-ID. Returns its public key.
    pub fn init(dir: &Path, log_key_id: &Hash) -> Result<[u8; 32], String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if dir.join("witness.key").exists() {
            return Err(format!("{} already contains a witness", dir.display()));
        }
        let seed = random32()?;
        let key = zeroize::Zeroizing::new(
            serde_json::to_string(&WitnessKey {
                version: 1,
                seed: to_hex(&seed[..]),
            })
            .map_err(|e| e.to_string())?,
        );
        create_secret(&dir.join("witness.key"), key.as_bytes())?;
        let cfg = serde_json::to_string(&WitnessConfig {
            version: 1,
            log_key_id: to_hex(log_key_id),
        })
        .map_err(|e| e.to_string())?;
        atomic_write(&dir.join("config.json"), cfg.as_bytes(), false)?;
        Ok(agent_public_key(&seed))
    }

    pub fn open(dir: &Path) -> Result<Witness, String> {
        let lock = Lock::acquire(dir)?;
        let k: WitnessKey = serde_json::from_str(&read_secret(&dir.join("witness.key"))?)
            .map_err(|e| format!("witness.key: {e}"))?;
        let v = zeroize::Zeroizing::new(from_hex(&k.seed)?);
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        if v.len() != 32 {
            return Err("witness.key: seed must be 32 bytes".into());
        }
        seed.copy_from_slice(&v);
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
        Ok(Witness {
            dir: dir.to_path_buf(),
            seed,
            log_key_id: hash32(&cfg.log_key_id)?,
            state,
            _lock: lock,
        })
    }

    pub fn public_key(&self) -> [u8; 32] {
        agent_public_key(&self.seed)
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

    fn cosign(&self, cp: &Checkpoint) -> StoredCosig {
        StoredCosig {
            counter: cp.counter,
            cosignature: WireCosignature {
                witness_key: to_hex(&self.public_key()),
                signature: to_hex(&witness_sign(&self.seed, cp)),
            },
        }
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
                return Ok(self.cosign(&cp)); // already accepted: cosign again
            }
            if let Some(kind) = contradiction(&prev, &cp) {
                return Err(Misbehaviour(Box::new(Evidence {
                    kind: kind.into(),
                    log_key_id: to_hex(&self.log_key_id),
                    previous: prev_sc.clone(),
                    conflicting: sc,
                })));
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
        let text = serde_json::to_string_pretty(&sc).map_err(|e| Rejected(e.to_string()))?;
        atomic_write(&self.dir.join("state.json"), text.as_bytes(), false).map_err(Rejected)?;
        self.state = Some(sc);
        Ok(self.cosign(&cp))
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
}
