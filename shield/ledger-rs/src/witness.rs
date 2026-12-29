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
//! The log key may rotate: a bundle carries the log's key rotations, and the
//! witness follows them from the key it pinned. A retired key signing after
//! its own handover, or one key handing over to two different successors,
//! is evidence too.
//!
//! Directory layout: `witness.key` (seed or PKCS#11 token reference, mode
//! 0600), `config.json` (pinned log key-ID), `state.json` (last accepted
//! checkpoint), `history.jsonl` (every accepted checkpoint; made empty by
//! `init`, so a missing one means the record was lost, and the witness
//! refuses to start; a lost `state.json` is rebuilt from it),
//! `never-countersigned` (from `init` until the first countersignature,
//! removed before it is released: the only case in which a witness starts
//! with no record), `rotations.jsonl` (every log key rotation followed).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::bundle::{from_hex, hash32, to_hex, Bundle, WireCosignature, WireKeyRotation};
use crate::fsutil::{atomic_write, create_secret, read_secret, Lock};
use crate::keys::{generate_pkcs11, new_seed_hex, parse_seed, KeySource, LazyKey, Pkcs11Ref};
use crate::store::{StoredCheckpoint, StoredCosig};
use crate::{
    check_progression_with, witness_signing_bytes, Checkpoint, Ed25519Signer, Hash, KeyRotation,
    KeySchedule,
};

/// `witness.key`. Version 1: a seed. Version 2: a key in a PKCS#11 token.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessKey {
    version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pkcs11: Option<Pkcs11Ref>,
    /// the seed of its ML-DSA-44 key (hex), for a hybrid witness
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mldsa44: Option<String>,
}

impl Drop for WitnessKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(s) = &mut self.seed {
            s.zeroize();
        }
        if let Some(s) = &mut self.mldsa44 {
            s.zeroize();
        }
    }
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

/// Signed statements by one log key that cannot all be honest:
///
/// * `previous` + `conflicting`: two checkpoints that contradict each other
///   (equivocation, fork, truncation, time-reversal);
/// * `rotation` + `conflicting`: the key retired itself after checkpoint
///   H, then signed a later one (retired-key-use);
/// * `rotation` + `other_rotation`: the key handed over to two different
///   successors, or at two different points (conflicting-rotation).
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub kind: String,
    pub log_key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<StoredCheckpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflicting: Option<StoredCheckpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<WireKeyRotation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_rotation: Option<WireKeyRotation>,
}

/// Why a witness did not countersign.
#[derive(Debug)]
pub enum ObserveError {
    /// Not acceptable (bad signature, wrong key, stale, missing or bad proof).
    Rejected(String),
    /// Provable log misbehaviour; the evidence convicts the log by itself.
    Misbehaviour(Box<Evidence>),
}

pub use crate::contradiction;

/// Check evidence offline: every statement carries valid signatures by the
/// named log key, and they contradict each other. Returns the kind.
pub fn check_evidence(e: &Evidence) -> Result<&'static str, String> {
    let kid = hash32(&e.log_key_id)?;
    let rotation_by_key = |w: &WireKeyRotation| -> Result<KeyRotation, String> {
        let r = w.verified()?;
        if r.old_key_id() != kid {
            return Err("the key rotation is not by the named log key".into());
        }
        Ok(r)
    };
    let checkpoint_by_key = |sc: &StoredCheckpoint| -> Result<Checkpoint, String> {
        let c = sc.verified()?.checkpoint;
        if c.key_id != kid {
            return Err("a checkpoint is not signed by the named log key".into());
        }
        Ok(c)
    };
    let kind =
        match (&e.previous, &e.conflicting, &e.rotation, &e.other_rotation) {
            (Some(p), Some(c), None, None) => {
                let (a, b) = (checkpoint_by_key(p)?, checkpoint_by_key(c)?);
                contradiction(&a, &b).ok_or("the two checkpoints do not contradict each other")?
            }
            (None, Some(c), Some(r), None) => {
                let r = rotation_by_key(r)?;
                let c = checkpoint_by_key(c)?;
                if c.counter <= r.handover_counter {
                    return Err(format!(
                        "checkpoint {} is within the key's lifetime (it retired after {})",
                        c.counter, r.handover_counter
                    ));
                }
                "retired-key-use"
            }
            (None, None, Some(a), Some(b)) => {
                let (a, b) = (rotation_by_key(a)?, rotation_by_key(b)?);
                if a.same_statement(&b) {
                    return Err("the two key rotations are the same statement".into());
                }
                "conflicting-rotation"
            }
            _ => return Err(
                "evidence must hold two checkpoints, a rotation and a checkpoint, or two rotations"
                    .into(),
            ),
        };
    if kind != e.kind {
        return Err(format!("evidence claims '{}' but shows '{kind}'", e.kind));
    }
    Ok(kind)
}

/// The witness's latest signed head, rewritten after every accepted
/// checkpoint, for `mnz-gossip serve-head`.
pub const HEAD_FILE: &str = "head.json";

pub struct Witness {
    dir: PathBuf,
    key: LazyKey,
    /// the seed of its ML-DSA-44 key, for a hybrid witness
    mldsa44: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// the log key this witness pinned at init
    pub log_key_id: Hash,
    /// the pinned key and every rotation followed since
    schedule: KeySchedule,
    rotations: Vec<WireKeyRotation>,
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
    /// the log key rotations this witness followed (each is signed by the
    /// log's keys, so it needs no signature from the witness)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_rotations: Vec<WireKeyRotation>,
}

/// Check a head: the log's signatures, the pinned log key, and the
/// witness's own signature. Returns the checkpoint.
pub fn verify_head(h: &WitnessHead, log_key_id: &Hash) -> Result<Checkpoint, String> {
    let cp = verify_head_signatures(h)?;
    if cp.key_id != *log_key_id {
        return Err("the head is for a different log".into());
    }
    Ok(cp)
}

/// The log's and the witness's signatures on a head, without deciding
/// which log key is acceptable.
fn verify_head_signatures(h: &WitnessHead) -> Result<Checkpoint, String> {
    let cp = h.checkpoint.verified()?.checkpoint;
    let ok = match (from_hex(&h.witness_key), from_hex(&h.signature)) {
        (Ok(pk), Ok(sig)) => crate::verify_witness_sig(&pk, &cp, &sig),
        _ => false,
    };
    if !ok {
        return Err("the witness signature on the head does not verify".into());
    }
    Ok(cp)
}

/// In a witness folder from `init` until its first countersignature: the
/// only case in which the witness may start with no record.
const NEVER_COUNTERSIGNED: &str = "never-countersigned";

/// Why a witness without its record does not start.
fn lost_record(history: &str, how: &str) -> String {
    format!(
        "{history}: {how}: this witness has lost its record of what it countersigned. \
         It could no longer tell a rewritten log, and would put its key on one. Put its \
         folder back from a backup; if that is gone, make a new witness (mnz-witness \
         init: a new key) and give auditors its key. (A witness made by v0.1.1 that \
         never countersigned anything: make it again in a new folder.)"
    )
}

/// How a log's own checkpoints stand against a witness's signed head.
#[derive(Debug, PartialEq, Eq)]
pub enum HeadCheck {
    /// The log holds the very checkpoint the witness countersigned.
    Holds { counter: u64, size: u64 },
    /// The log ends before it: a restored backup, missing what the witness
    /// saw. `last` is the log's own last checkpoint (counter, size).
    Older {
        last: Option<(u64, u64)>,
        head: (u64, u64),
    },
    /// The log has a checkpoint with that counter, but another one.
    Differs { counter: u64 },
}

/// Compare a log's checkpoints with a witness's head (`mnz-witness head`),
/// whose signatures, the log's and the witness's, must verify: after a
/// restore, before anything writes, so that a store older than what a
/// witness countersigned is not made to contradict it. The witness key is
/// not pinned here: the operator gives the head of their own witness.
pub fn compare_head(h: &WitnessHead, log: &[StoredCheckpoint]) -> Result<HeadCheck, String> {
    verify_head_signatures(h)?;
    let want = &h.checkpoint.checkpoint;
    let head = (want.counter, want.size);
    if let Some(have) = log.iter().find(|c| c.checkpoint.counter == want.counter) {
        return Ok(if have.checkpoint == *want {
            HeadCheck::Holds {
                counter: want.counter,
                size: want.size,
            }
        } else {
            HeadCheck::Differs {
                counter: want.counter,
            }
        });
    }
    let last = log
        .iter()
        .map(|c| (c.checkpoint.counter, c.checkpoint.size))
        .max();
    Ok(match last {
        // a gap where the head's checkpoint should be: not this log
        Some((n, _)) if n > want.counter => HeadCheck::Differs {
            counter: want.counter,
        },
        _ => HeadCheck::Older { last, head },
    })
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
        Self::init_key(dir, log_key_id, None, false).map(|(pk, _)| pk)
    }

    /// [`init`](Self::init) for a witness that countersigns with ML-DSA-44
    /// as well (its Ed25519 key in a PKCS#11 token if `hsm` says so; the
    /// ML-DSA seed is kept in `witness.key`). Returns the key auditors pin,
    /// `ED25519+MLDSA44`.
    pub fn init_hybrid(
        dir: &Path,
        log_key_id: &Hash,
        hsm: Option<(&str, &str, &str)>,
    ) -> Result<String, String> {
        let (pk, ml) = Self::init_key(dir, log_key_id, hsm, true)?;
        Ok(format!(
            "{}+{}",
            to_hex(&pk),
            to_hex(&ml.unwrap_or_default())
        ))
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
        Self::init_key(dir, log_key_id, Some((module, token, key)), false).map(|(pk, _)| pk)
    }

    fn init_key(
        dir: &Path,
        log_key_id: &Hash,
        hsm: Option<(&str, &str, &str)>,
        mldsa44: bool,
    ) -> Result<([u8; 32], Option<Vec<u8>>), String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if dir.join("witness.key").exists() {
            return Err(format!("{} already contains a witness", dir.display()));
        }
        let ml = if mldsa44 {
            Some(new_seed_hex()?.to_string())
        } else {
            None
        };
        let k = match hsm {
            None => WitnessKey {
                version: 1,
                seed: Some(new_seed_hex()?.to_string()),
                pkcs11: None,
                mldsa44: ml,
            },
            Some((module, token, key)) => WitnessKey {
                version: 2,
                seed: None,
                pkcs11: Some(generate_pkcs11(module, token, key)?),
                mldsa44: ml,
            },
        };
        let public = LazyKey::new(k.source()?)?.public_key();
        let ml_public = match &k.mldsa44 {
            Some(s) => Some(crate::witness_mldsa44_public_key(&*parse_seed(s)?)),
            None => None,
        };
        let text = zeroize::Zeroizing::new(serde_json::to_string(&k).map_err(|e| e.to_string())?);
        create_secret(&dir.join("witness.key"), text.as_bytes())?;
        let cfg = serde_json::to_string(&WitnessConfig {
            version: 1,
            log_key_id: to_hex(log_key_id),
        })
        .map_err(|e| e.to_string())?;
        atomic_write(&dir.join("config.json"), cfg.as_bytes(), false)?;
        // the record of what this witness countersigned: from now on, its
        // absence means it was lost (see `open`)
        let history = dir.join("history.jsonl");
        if !history.exists() {
            atomic_write(&history, b"", false)?;
        }
        // the only way to start from no record at all; removed before the
        // first countersignature is written or released (see `observe`)
        atomic_write(
            &dir.join(NEVER_COUNTERSIGNED),
            b"this witness has countersigned nothing yet\n",
            false,
        )?;
        Ok((public, ml_public))
    }

    pub fn open(dir: &Path) -> Result<Witness, String> {
        let lock = Lock::acquire(dir)?;
        let k: WitnessKey = serde_json::from_str(&read_secret(&dir.join("witness.key"))?)
            .map_err(|e| format!("witness.key: {e}"))?;
        let key = LazyKey::new(k.source().map_err(|e| format!("witness.key: {e}"))?)?;
        let mldsa44 = match &k.mldsa44 {
            Some(s) => Some(parse_seed(s).map_err(|e| format!("witness.key: ML-DSA-44 {e}"))?),
            None => None,
        };
        drop(k);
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
        let record = dir.join("history.jsonl");
        if matches!(std::fs::metadata(&record), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(lost_record(&record.display().to_string(), "missing"));
        }
        let lines = crate::fsutil::read_lines(&record, crate::store::MAX_LINE)?;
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
        // state.json lost: the newest checkpoint in the history is the state
        let state = state.or_else(|| history.last().cloned());
        // no record at all: only a witness that never countersigned
        if state.is_none() && !dir.join(NEVER_COUNTERSIGNED).exists() {
            return Err(lost_record(
                &record.display().to_string(),
                "empty, and this witness has countersigned before",
            ));
        }
        let log_key_id = hash32(&cfg.log_key_id)?;
        let mut schedule = KeySchedule::new(log_key_id);
        let mut rotations = Vec::new();
        let lines =
            crate::fsutil::read_lines(&dir.join("rotations.jsonl"), crate::store::MAX_LINE)?;
        for (i, l) in lines.lines.iter().enumerate() {
            let at = |e: String| format!("rotations.jsonl line {}: {e}", i + 1);
            let w: WireKeyRotation = serde_json::from_str(l).map_err(|e| at(e.to_string()))?;
            schedule.push(&w.to_rotation().map_err(at)?).map_err(at)?;
            rotations.push(w);
        }
        Ok(Witness {
            dir: dir.to_path_buf(),
            key,
            mldsa44,
            log_key_id,
            schedule,
            rotations,
            state,
            history,
            _lock: lock,
        })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.public_key()
    }

    /// The key auditors pin: Ed25519 hex, `ED25519+MLDSA44` for a hybrid
    /// witness.
    pub fn key_string(&self) -> String {
        match &self.mldsa44 {
            Some(s) => format!(
                "{}+{}",
                to_hex(&self.public_key()),
                to_hex(&crate::witness_mldsa44_public_key(s))
            ),
            None => to_hex(&self.public_key()),
        }
    }

    /// Countersign with ML-DSA-44 as well from now on: a new ML-DSA seed in
    /// `witness.key`. Returns the key to give auditors. Refused if the
    /// witness has one already.
    pub fn add_mldsa44(&mut self) -> Result<String, String> {
        if self.mldsa44.is_some() {
            return Err("this witness countersigns with ML-DSA-44 already".into());
        }
        let path = self.dir.join("witness.key");
        let mut k: WitnessKey =
            serde_json::from_str(&read_secret(&path)?).map_err(|e| format!("witness.key: {e}"))?;
        let seed = new_seed_hex()?;
        let parsed = parse_seed(&seed)?;
        k.mldsa44 = Some(seed.to_string());
        let text = zeroize::Zeroizing::new(serde_json::to_string(&k).map_err(|e| e.to_string())?);
        atomic_write(&path, text.as_bytes(), true)?;
        self.mldsa44 = Some(parsed);
        Ok(self.key_string())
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
                mldsa44: match &self.mldsa44 {
                    Some(s) => Some(crate::bundle::WireMlDsa {
                        public_key: to_hex(&crate::witness_mldsa44_public_key(s)),
                        signature: to_hex(&crate::witness_sign_mldsa44(s, cp)?),
                    }),
                    None => None,
                },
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
        let (schedule, added) = self.follow_rotations(&b.key_rotations)?;
        self.check_key(&schedule, &cp, &sc)?;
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
            check_progression_with(&schedule, &prev, &cp, &proof).map_err(|e| {
                Rejected(format!(
                    "{e:?}: the new checkpoint is not proven to extend the one I hold; \
                     if a correct proof cannot be obtained, the log may have forked"
                ))
            })?;
        }
        // sign before anything is recorded: if the key (token) fails, the
        // witness has not moved
        let cosig = self.cosign(&cp).map_err(Rejected)?;
        // from now on this witness has a record to lose: the marker goes
        // first, so no crash leaves a witness that may start from nothing
        // after countersigning
        let never = self.dir.join(NEVER_COUNTERSIGNED);
        match std::fs::remove_file(&never) {
            Ok(()) => crate::fsutil::sync_parent(&never),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Rejected(format!("{}: {e}", never.display()))),
        }
        for (w, _) in &added {
            let line = serde_json::to_string(w).map_err(|e| Rejected(e.to_string()))?;
            crate::fsutil::append_line(&self.dir.join("rotations.jsonl"), &line)
                .map_err(Rejected)?;
        }
        self.rotations.extend(added.into_iter().map(|(w, _)| w));
        self.schedule = schedule;
        let line = serde_json::to_string(&sc).map_err(|e| Rejected(e.to_string()))?;
        crate::fsutil::append_line(&self.dir.join("history.jsonl"), &line).map_err(Rejected)?;
        let text = serde_json::to_string_pretty(&sc).map_err(|e| Rejected(e.to_string()))?;
        atomic_write(&self.dir.join("state.json"), text.as_bytes(), false).map_err(Rejected)?;
        self.history.push(sc.clone());
        self.state = Some(sc.clone());
        // publish the new head for gossip (`mnz-gossip serve-head`); the
        // cosignature is the head's signature, so no second signing. If it
        // cannot be written, remove the old one rather than serve it.
        let head = WitnessHead {
            witness_key: cosig.cosignature.witness_key.clone(),
            checkpoint: sc,
            signature: cosig.cosignature.signature.clone(),
            key_rotations: self.rotations.clone(),
        };
        let path = self.dir.join(HEAD_FILE);
        let written = serde_json::to_string(&head)
            .map_err(|e| e.to_string())
            .and_then(|t| atomic_write(&path, t.as_bytes(), false));
        if written.is_err() {
            let _ = std::fs::remove_file(&path);
        }
        Ok(cosig)
    }

    fn find_contradiction(&self, cp: &Checkpoint, sc: &StoredCheckpoint) -> Option<Evidence> {
        self.history.iter().find_map(|mine| {
            let m = mine.to_hybrid().ok()?.checkpoint;
            contradiction(&m, cp).map(|kind| Evidence {
                kind: kind.into(),
                log_key_id: to_hex(&cp.key_id),
                previous: Some(mine.clone()),
                conflicting: Some(sc.clone()),
                rotation: None,
                other_rotation: None,
            })
        })
    }

    /// The schedule extended by the rotations a bundle offers. A rotation
    /// this witness already follows must be the same statement (else: two
    /// successors, proven). Rotations from keys before the pinned one are
    /// ignored; anything else must chain from the current key.
    fn follow_rotations(
        &self,
        offered: &[WireKeyRotation],
    ) -> Result<(KeySchedule, Vec<(WireKeyRotation, KeyRotation)>), ObserveError> {
        use ObserveError::*;
        let mut schedule = self.schedule.clone();
        let mut added: Vec<(WireKeyRotation, KeyRotation)> = Vec::new();
        for w in offered {
            let r = w.to_rotation().map_err(Rejected)?;
            let known = self
                .rotations
                .iter()
                .chain(added.iter().map(|(w, _)| w))
                .find(|k| {
                    k.to_rotation()
                        .is_ok_and(|k| k.old_key_id() == r.old_key_id())
                });
            if let Some(k) = known {
                let kr = k.to_rotation().map_err(Rejected)?;
                if !kr.same_statement(&r) {
                    if !r.verify() {
                        return Err(Rejected("a key rotation does not verify".into()));
                    }
                    return Err(Misbehaviour(Box::new(Evidence {
                        kind: "conflicting-rotation".into(),
                        log_key_id: to_hex(&r.old_key_id()),
                        previous: None,
                        conflicting: None,
                        rotation: Some(k.clone()),
                        other_rotation: Some(w.clone()),
                    })));
                }
                continue;
            }
            if r.old_key_id() != schedule.current() {
                continue; // before the key this witness pinned
            }
            schedule
                .push(&r)
                .map_err(|e| Rejected(format!("key rotation: {e}")))?;
            // the key retires after checkpoint H, yet I hold a later one it signed
            let late = self.history.iter().find(|h| {
                h.to_hybrid().is_ok_and(|h| {
                    h.checkpoint.key_id == r.old_key_id()
                        && h.checkpoint.counter > r.handover_counter
                })
            });
            if let Some(late) = late {
                return Err(Misbehaviour(Box::new(Evidence {
                    kind: "retired-key-use".into(),
                    log_key_id: to_hex(&r.old_key_id()),
                    previous: None,
                    conflicting: Some(late.clone()),
                    rotation: Some(w.clone()),
                    other_rotation: None,
                })));
            }
            added.push((w.clone(), r));
        }
        Ok((schedule, added))
    }

    /// The checkpoint must be signed by the key in force at its counter. A
    /// retired key signing after its handover is proven misuse.
    fn check_key(
        &self,
        schedule: &KeySchedule,
        cp: &Checkpoint,
        sc: &StoredCheckpoint,
    ) -> Result<(), ObserveError> {
        if schedule.key_at(cp.counter) == cp.key_id {
            return Ok(());
        }
        if let Some(h) = schedule.retired_after(&cp.key_id) {
            if cp.counter > h {
                let rotation = self
                    .rotations
                    .iter()
                    .find(|w| w.to_rotation().is_ok_and(|r| r.old_key_id() == cp.key_id))
                    .cloned();
                if let Some(rotation) = rotation {
                    return Err(ObserveError::Misbehaviour(Box::new(Evidence {
                        kind: "retired-key-use".into(),
                        log_key_id: to_hex(&cp.key_id),
                        previous: None,
                        conflicting: Some(sc.clone()),
                        rotation: Some(rotation),
                        other_rotation: None,
                    })));
                }
                return Err(ObserveError::Rejected(format!(
                    "checkpoint {} is signed by a key retired after checkpoint {h}",
                    cp.counter
                )));
            }
        }
        Err(ObserveError::Rejected(
            "checkpoint is not signed by the pinned log key (or a key it rotated to)".into(),
        ))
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
            key_rotations: self.rotations.clone(),
        })
    }

    /// Sign and write [`HEAD_FILE`] now (it is also rewritten after every
    /// accepted checkpoint). Returns the head.
    pub fn publish_head(&self) -> Result<WitnessHead, String> {
        let h = self.head()?;
        let text = serde_json::to_string(&h).map_err(|e| e.to_string())?;
        atomic_write(&self.dir.join(HEAD_FILE), text.as_bytes(), false)?;
        Ok(h)
    }

    /// Compare a peer's head with this witness's view. `proof` is a bundle
    /// from the log connecting the two trees, when one is needed (see
    /// [`Gossip::NeedProof`]). An invalid head or a proof for the wrong
    /// checkpoints is an `Err`.
    pub fn gossip(&mut self, peer: &WitnessHead, proof: Option<&Bundle>) -> Result<Gossip, String> {
        let pc = verify_head_signatures(peer)?;
        // the peer may have followed a key rotation this witness has not
        // seen yet: its head and the log's proof bundle carry them
        let mut offered = peer.key_rotations.clone();
        if let Some(b) = proof {
            offered.extend(b.key_rotations.iter().cloned());
        }
        let schedule = match self.follow_rotations(&offered) {
            Ok((s, _)) => s,
            Err(ObserveError::Misbehaviour(ev)) => return Ok(Gossip::Misbehaviour(ev)),
            Err(ObserveError::Rejected(r)) => return Err(r),
        };
        match self.check_key(&schedule, &pc, &peer.checkpoint) {
            Ok(()) => {}
            Err(ObserveError::Misbehaviour(ev)) => return Ok(Gossip::Misbehaviour(ev)),
            Err(ObserveError::Rejected(_)) => {
                return Err("the head is for a different log (or a key it never rotated to)".into())
            }
        }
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
            witness_cosignatures: vec![],
            key_rotations: Vec::new(),
            anchors: Vec::new(),
        }
    }

    #[test]
    fn a_hybrid_witness_countersigns_with_both() {
        let base = crate::fsutil::test_dir("witness-hybrid");
        let signer = HybridCheckpointSigner::from_seeds(&[1; 32], &[2; 32]);
        let mut led = Ledger::new();
        led.append(evt(0, "a"));
        let b1 = bundle_for(&led, &signer, 1, 10, None);
        let cp1 = b1.checkpoint.to_checkpoint().unwrap();
        // made hybrid
        let d = base.join("w1");
        let key = Witness::init_hybrid(&d, &signer.key_id(), None).unwrap();
        let mut w = Witness::open(&d).unwrap();
        assert_eq!(w.key_string(), key);
        let c = w.observe(&b1).unwrap().cosignature;
        let m = c.mldsa44.clone().unwrap();
        assert_eq!(format!("{}+{}", c.witness_key, m.public_key), key);
        assert!(c.verifies(&cp1));
        assert!(w.add_mldsa44().is_err());
        drop(w);
        // an Ed25519 witness takes it on, and keeps it after a restart
        let d = base.join("w2");
        let pk = Witness::init(&d, &signer.key_id()).unwrap();
        let mut w = Witness::open(&d).unwrap();
        assert_eq!(w.key_string(), to_hex(&pk));
        assert!(w.observe(&b1).unwrap().cosignature.mldsa44.is_none());
        let key = w.add_mldsa44().unwrap();
        assert!(key.starts_with(&format!("{}+", to_hex(&pk))));
        assert!(w.add_mldsa44().is_err());
        drop(w);
        let mut w = Witness::open(&d).unwrap();
        assert_eq!(w.key_string(), key);
        led.append(evt(1, "b"));
        let b2 = bundle_for(&led, &signer, 2, 11, Some(1));
        let c = w.observe(&b2).unwrap().cosignature;
        assert!(c.verifies(&b2.checkpoint.to_checkpoint().unwrap()));
        assert!(key.ends_with(&c.mldsa44.unwrap().public_key));
        let _ = std::fs::remove_dir_all(&base);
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
        fake.conflicting.as_mut().unwrap().checkpoint.size += 1;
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
            previous: Some(sa.clone()),
            conflicting: Some(sb.clone()),
            rotation: None,
            other_rotation: None,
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
                previous: Some(p),
                conflicting: Some(c),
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
                assert_eq!(ev.previous.as_ref().unwrap().checkpoint.counter, 1);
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

    fn hy(n: u8) -> HybridCheckpointSigner {
        HybridCheckpointSigner::from_seeds(&[n; 32], &[n.wrapping_add(100); 32])
    }

    fn rot(a: &HybridCheckpointSigner, b: &HybridCheckpointSigner, h: u64) -> WireKeyRotation {
        WireKeyRotation::from_rotation(&a.sign_rotation(b, h).unwrap())
    }

    fn with_rots(mut b: Bundle, r: &[WireKeyRotation]) -> Bundle {
        b.key_rotations = r.to_vec();
        b
    }

    #[test]
    fn witnesses_follow_log_key_rotations() {
        let (a, b, c) = (hy(1), hy(2), hy(3));
        let d = crate::fsutil::test_dir("rot").join("w");
        Witness::init(&d, &a.key_id()).unwrap();
        let mut w = Witness::open(&d).unwrap();
        let l1 = led_with(&["x"]);
        let l3 = led_with(&["x", "y", "z"]);
        let l4 = led_with(&["x", "y", "z", "u"]);
        w.observe(&bundle_for(&l1, &a, 1, 1, None)).unwrap();
        let r_ab = rot(&a, &b, 2);
        // the new key without its rotation: refused
        let b3 = bundle_for(&l3, &b, 3, 3, Some(1));
        assert!(matches!(w.observe(&b3), Err(ObserveError::Rejected(_))));
        // a tampered rotation: refused, nothing followed
        let mut bad = r_ab.clone();
        bad.handover_counter = 1;
        assert!(matches!(
            w.observe(&with_rots(b3.clone(), &[bad])),
            Err(ObserveError::Rejected(_))
        ));
        assert!(w.rotations.is_empty());
        // with it (the handover checkpoint 2 itself was never seen): followed
        w.observe(&with_rots(b3.clone(), std::slice::from_ref(&r_ab)))
            .unwrap();
        assert_eq!(w.schedule.current(), b.key_id());
        // the rotation is remembered across a restart
        drop(w);
        let mut w = Witness::open(&d).unwrap();
        assert_eq!((w.schedule.rotations(), w.rotations.len()), (1, 1));
        w.observe(&bundle_for(&l4, &b, 4, 4, Some(3))).unwrap();
        // the same rotation offered again (fresh ML-DSA signatures) is fine
        let again = with_rots(bundle_for(&l4, &b, 4, 4, Some(3)), &[rot(&a, &b, 2)]);
        w.observe(&again).unwrap();
        assert_eq!(w.rotations.len(), 1);

        // the retired key signs after its handover: proven
        let late = bundle_for(&l4, &a, 5, 5, Some(4));
        let ev = match w.observe(&late) {
            Err(ObserveError::Misbehaviour(ev)) => ev,
            r => panic!("{r:?}"),
        };
        assert_eq!(ev.kind, "retired-key-use");
        assert_eq!(check_evidence(&ev).unwrap(), "retired-key-use");
        // a key with no rotation to it is simply refused
        assert!(matches!(
            w.observe(&bundle_for(&l4, &c, 5, 5, Some(4))),
            Err(ObserveError::Rejected(_))
        ));

        // the old key hands over to a second successor: proven
        let fork = with_rots(bundle_for(&l4, &b, 4, 4, Some(3)), &[rot(&a, &c, 2)]);
        let ev = match w.observe(&fork) {
            Err(ObserveError::Misbehaviour(ev)) => ev,
            r => panic!("{r:?}"),
        };
        assert_eq!(check_evidence(&ev).unwrap(), "conflicting-rotation");
        // ... or to the same successor at another point
        let moved = with_rots(bundle_for(&l4, &b, 4, 4, Some(3)), &[rot(&a, &b, 3)]);
        assert!(matches!(
            w.observe(&moved),
            Err(ObserveError::Misbehaviour(_))
        ));

        // a second rotation chains on
        let l5 = led_with(&["x", "y", "z", "u", "v"]);
        let r_bc = rot(&b, &c, 4);
        w.observe(&with_rots(
            bundle_for(&l5, &c, 5, 5, Some(4)),
            &[r_ab.clone(), r_bc],
        ))
        .unwrap();
        assert_eq!(w.schedule.current(), c.key_id());
        let ev = match w.observe(&bundle_for(&l5, &b, 6, 6, Some(5))) {
            Err(ObserveError::Misbehaviour(ev)) => ev,
            r => panic!("{r:?}"),
        };
        assert_eq!(
            (ev.kind.as_str(), check_evidence(&ev).unwrap()),
            ("retired-key-use", "retired-key-use")
        );
    }

    #[test]
    fn a_rotation_that_retires_a_key_before_checkpoints_i_hold_convicts_it() {
        let (a, b) = (hy(1), hy(2));
        let mut w = witness("rot-late", &a);
        let l2 = led_with(&["x", "y"]);
        let l3 = led_with(&["x", "y", "z"]);
        w.observe(&bundle_for(&l2, &a, 4, 4, None)).unwrap();
        // the old key says it retired after 2, but I hold its checkpoint 4
        let b5 = with_rots(bundle_for(&l3, &b, 5, 5, Some(2)), &[rot(&a, &b, 2)]);
        let ev = match w.observe(&b5) {
            Err(ObserveError::Misbehaviour(ev)) => ev,
            r => panic!("{r:?}"),
        };
        assert_eq!(check_evidence(&ev).unwrap(), "retired-key-use");
        assert_eq!(ev.conflicting.as_ref().unwrap().checkpoint.counter, 4);
        assert!(w.rotations.is_empty());
    }

    #[test]
    fn gossip_crosses_key_rotations() {
        let (a, b) = (hy(1), hy(2));
        let mut x = witness("rg-x", &a);
        let mut y = witness("rg-y", &a);
        let l1 = led_with(&["x"]);
        let l3 = led_with(&["x", "y", "z"]);
        for w in [&mut x, &mut y] {
            w.observe(&bundle_for(&l1, &a, 1, 1, None)).unwrap();
        }
        let r_ab = rot(&a, &b, 2);
        y.observe(&with_rots(
            bundle_for(&l3, &b, 3, 3, Some(1)),
            std::slice::from_ref(&r_ab),
        ))
        .unwrap();
        let head = y.head().unwrap();
        assert_eq!(head.key_rotations.len(), 1);
        // y's head carries the rotation, so x knows the key and asks for a proof
        match x.gossip(&head, None).unwrap() {
            Gossip::NeedProof { counter, from_size } => assert_eq!((counter, from_size), (3, 1)),
            g => panic!("{g:?}"),
        }
        // without the rotation the head looks like another log
        let mut bare = head.clone();
        bare.key_rotations.clear();
        assert!(x.gossip(&bare, None).is_err());
        // the log's proof (which carries the rotation too) moves x forward
        let proof = with_rots(
            bundle_for(&l3, &b, 3, 3, Some(1)),
            std::slice::from_ref(&r_ab),
        );
        assert!(matches!(
            x.gossip(&head, Some(&proof)).unwrap(),
            Gossip::Advanced(_)
        ));
        assert_eq!(x.schedule.current(), b.key_id());
        // now x's view and y's agree
        assert!(matches!(
            y.gossip(&x.head().unwrap(), None).unwrap(),
            Gossip::Consistent(_)
        ));
        // a peer that followed a different successor: proven
        let c = hy(3);
        let mut z = witness("rg-z", &a);
        z.observe(&bundle_for(&l1, &a, 1, 1, None)).unwrap();
        z.observe(&with_rots(
            bundle_for(&l3, &c, 3, 3, Some(1)),
            &[rot(&a, &c, 2)],
        ))
        .unwrap();
        match x.gossip(&z.head().unwrap(), None).unwrap() {
            Gossip::Misbehaviour(ev) => {
                assert_eq!(check_evidence(&ev).unwrap(), "conflicting-rotation")
            }
            g => panic!("{g:?}"),
        }
    }

    #[test]
    fn rotation_evidence_is_checked_strictly() {
        let (a, b, c) = (hy(1), hy(2), hy(3));
        let l = led_with(&["x"]);
        let sc = |s: &HybridCheckpointSigner, n| {
            StoredCheckpoint::from_hybrid(&s.sign(l.checkpoint_hybrid(n, n)))
        };
        let e = Evidence {
            kind: "retired-key-use".into(),
            log_key_id: to_hex(&a.key_id()),
            previous: None,
            conflicting: Some(sc(&a, 3)),
            rotation: Some(rot(&a, &b, 2)),
            other_rotation: None,
        };
        assert_eq!(check_evidence(&e).unwrap(), "retired-key-use");
        // within the key's lifetime: not misuse
        let mut x = e.clone();
        x.conflicting = Some(sc(&a, 2));
        assert!(check_evidence(&x).unwrap_err().contains("lifetime"));
        // a checkpoint or rotation by another key does not convict this one
        let mut x = e.clone();
        x.conflicting = Some(sc(&b, 3));
        assert!(check_evidence(&x).is_err());
        let mut x = e.clone();
        x.rotation = Some(rot(&b, &c, 2));
        assert!(check_evidence(&x).is_err());
        // a broken rotation proves nothing
        let mut x = e.clone();
        x.rotation.as_mut().unwrap().handover_counter = 1;
        assert!(check_evidence(&x).is_err());
        // the claimed kind must be what is shown
        let mut x = e.clone();
        x.kind = "conflicting-rotation".into();
        assert!(check_evidence(&x).is_err());

        let two = Evidence {
            kind: "conflicting-rotation".into(),
            log_key_id: to_hex(&a.key_id()),
            previous: None,
            conflicting: None,
            rotation: Some(rot(&a, &b, 2)),
            other_rotation: Some(rot(&a, &c, 2)),
        };
        assert_eq!(check_evidence(&two).unwrap(), "conflicting-rotation");
        let mut x = two.clone();
        x.other_rotation = Some(rot(&a, &b, 5));
        assert_eq!(check_evidence(&x).unwrap(), "conflicting-rotation");
        // the same statement signed twice is not a conflict
        x.other_rotation = Some(rot(&a, &b, 2));
        assert!(check_evidence(&x).unwrap_err().contains("same statement"));
        let mut x = two.clone();
        x.other_rotation = Some(rot(&b, &c, 2));
        assert!(check_evidence(&x).is_err());
        // shapes that hold nothing provable
        for (p, cf, r, o) in [
            (false, false, false, false),
            (true, false, false, false),
            (false, true, false, false),
            (true, true, true, false),
            (false, true, true, true),
            (true, false, true, false),
        ] {
            let x = Evidence {
                kind: "fork".into(),
                log_key_id: to_hex(&a.key_id()),
                previous: p.then(|| sc(&a, 1)),
                conflicting: cf.then(|| sc(&a, 3)),
                rotation: r.then(|| rot(&a, &b, 2)),
                other_rotation: o.then(|| rot(&a, &c, 2)),
            };
            assert!(
                check_evidence(&x).unwrap_err().contains("must hold"),
                "{p} {cf} {r} {o}"
            );
        }
        // the old file format still parses
        let old = serde_json::json!({
            "kind": "x", "log_key_id": to_hex(&a.key_id()),
            "previous": sc(&a, 1), "conflicting": sc(&a, 1),
        });
        let parsed: Evidence = serde_json::from_value(old).unwrap();
        assert!(parsed.rotation.is_none() && parsed.previous.is_some());
    }

    #[test]
    fn a_damaged_rotations_file_stops_the_witness() {
        let (a, b) = (hy(1), hy(2));
        let d = crate::fsutil::test_dir("rot-file").join("w");
        Witness::init(&d, &a.key_id()).unwrap();
        let f = d.join("rotations.jsonl");
        // a rotation that does not start from the pinned key
        let mut r = serde_json::to_string(&rot(&b, &hy(3), 2)).unwrap();
        r.push('\n');
        std::fs::write(&f, &r).unwrap();
        assert!(Witness::open(&d)
            .err()
            .unwrap()
            .contains("rotations.jsonl line 1"));
        let mut bad = rot(&a, &b, 2);
        bad.handover_counter = 3;
        std::fs::write(&f, serde_json::to_string(&bad).unwrap() + "\n").unwrap();
        assert!(Witness::open(&d)
            .err()
            .unwrap()
            .contains("rotations.jsonl line 1"));
        std::fs::write(&f, "{}\n").unwrap();
        assert!(Witness::open(&d)
            .err()
            .unwrap()
            .contains("rotations.jsonl line 1"));
    }

    #[test]
    fn a_witness_that_cannot_give_up_its_fresh_start_does_not_countersign() {
        let signer = HybridCheckpointSigner::from_seeds(&[1; 32], &[2; 32]);
        let d = crate::fsutil::test_dir("stuck-marker").join("w");
        Witness::init(&d, &signer.key_id()).unwrap();
        // the marker cannot be removed (here: it is a folder)
        let marker = d.join(NEVER_COUNTERSIGNED);
        std::fs::remove_file(&marker).unwrap();
        std::fs::create_dir(&marker).unwrap();
        let mut w = Witness::open(&d).unwrap();
        let led = led_with(&["x", "y"]);
        match w.observe(&bundle_for(&led, &signer, 1, 10, None)) {
            Err(ObserveError::Rejected(m)) => assert!(m.contains(NEVER_COUNTERSIGNED), "{m}"),
            r => panic!("{r:?}"),
        }
        assert!(w.state.is_none() && w.history().is_empty());
        assert!(!d.join("state.json").exists());
    }
}
