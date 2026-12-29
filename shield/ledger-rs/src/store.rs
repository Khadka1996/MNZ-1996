//! Persistent, append-only ledger store (used by `mnz-ledger`).
//!
//! A store is a directory:
//!
//! | file | contents |
//! |---|---|
//! | `public.json` | the log's public keys: all that reading, checking and proving need |
//! | `keys.json` | the log's ML-DSA seed and its Ed25519 seed or PKCS#11 token reference (mode 0600) |
//! | `keys.next.json` | only during a key rotation: the successor key (mode 0600) |
//! | `events.jsonl` | one [`Record`] per line: the event + the agent's signature |
//! | `checkpoints.jsonl` | one signed hybrid checkpoint per line |
//! | `cosigs.jsonl` | witness countersignatures |
//! | `anchors.jsonl` | RFC 3161 time-stamp tokens over checkpoints (external anchors, added by `mnz-anchor`) |
//! | `replayed.json` | [`Replayed`]: the log's signed note of how many events it has fully checked; safe to delete, opening is then slower once |
//! | `c2sp.json` | optional: the log's C2SP origin and keys (Ed25519 seed or PKCS#11 reference, ML-DSA-44 seed; mode 0600) |
//! | `c2sp-checkpoints.jsonl` | with `c2sp.json`: the same checkpoints as standard C2SP signed notes over the RFC 6962 tree |
//!
//! Every line is written with one `write` and `fsync`ed before the call
//! returns. Nothing is ever rewritten in place. Anyone with write access to
//! the directory can still edit these files; that is **detected** (by
//! `verify`, and by witnesses holding earlier checkpoints), not prevented.
//!
//! Event admission rules ([`Store::submit`]):
//! * events from a **registered** host must carry a valid signature by the
//!   host's current epoch key; `agent.key` events move the host to its next
//!   epoch key (forward security, see `agent_sign`);
//! * a sequence number that does not advance is rejected (replay/reorder),
//!   except an exact re-send of the last event, which is a no-op;
//! * a sequence number that jumps forward is accepted and stays visible as
//!   a gap (`Ledger::seq_anomalies`);
//! * every rejection is itself logged as a `ledger.rejected` event.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::admin::AdminRequest;
use crate::approval::{AdminAction, Checked, Roster, Signed};
use crate::bundle::{
    from_hex, hash32, to_hex, Bundle, WireAnchor, WireCheckpoint, WireConsistency, WireCosignature,
    WireEd25519, WireEvent, WireInclusion, WireKeyRotation, WireMlDsa, WireSignatures,
    WireTrustedKeys,
};
use crate::c2sp::{self, LogSigner, Vkey};
use crate::decoy::{self, Decoy, Kind, MAX_DECOYS};
use crate::events::EventFiles;
use crate::fsutil::{
    append_line, append_line_with, atomic_write, create_secret, for_each_line_from, now_secs,
    read_lines, read_secret, sync_file, truncate_to, Lock,
};
use crate::keys::{generate_pkcs11, new_seed_hex, parse_seed, KeySource, LazyKey, Pkcs11Ref};
use crate::sealed::{Opened, Vault};
use crate::seen::{Seen, SeenSaved};
use crate::spill::Spill;
use crate::{
    agent_signing_bytes, check_progression_with, genesis_tip, sha3, verify_agent_mldsa44_sig,
    verify_agent_sig, verify_replayed, verify_snapshot, Checkpoint, Event, Hash,
    HybridCheckpointSigner, HybridSignedCheckpoint, KeyRotation, KeySchedule, LogIndex, SeqAnomaly,
    SeqAnomalyKind, SeqChecker, AGENT_KEY_EVENT, ALG_HYBRID_ED25519_MLDSA65,
};

/// Tenant and host id of events the ledger writes itself. Ids starting
/// with `@` are reserved; agents cannot use them.
pub const LEDGER_ID: &str = "@ledger";
/// Longest accepted input line.
pub const MAX_LINE: usize = 1 << 20;
/// Longest accepted event payload: 63 KiB, so that even the largest event
/// fits in one C2SP tlog-tiles entry (at most 65 535 bytes, see
/// `largest_event_fits_one_c2sp_entry`).
pub const MAX_PAYLOAD: usize = 63 * 1024;
const MAX_ID: usize = 128;
const MAX_TYPE: usize = 64;

pub const EV_HOST_REGISTERED: &str = "ledger.host-registered";
pub const EV_REJECTED: &str = "ledger.rejected";
/// A host's enrolment was revoked (key compromised, host retired). Its
/// events are refused until it is enrolled again with a new key.
pub const EV_HOST_REVOKED: &str = "ledger.host-revoked";
pub const EV_TORN_WRITE: &str = "ledger.recovered-torn-write";
/// A standby's copy of the store took over from its primary.
pub const EV_PROMOTED: &str = "ledger.promoted";
/// From the next event on, payloads are stored sealed (see
/// [`crate::sealed`]).
pub const EV_SEALING: &str = "ledger.sealing";
/// Keys destroyed: what they sealed can no longer be read.
pub const EV_ERASED: &str = "ledger.erased";
/// The log key handed over to a successor; the payload is a
/// [`WireKeyRotation`] signed by both keys.
pub const EV_KEY_ROTATED: &str = "ledger.key-rotated";
/// A decoy was made ([`crate::decoy`]); the payload commits to it.
pub const EV_DECOY_REGISTERED: &str = "ledger.decoy-registered";
/// An event mentions a decoy: somebody used what nobody should know.
pub const EV_DECOY_TOUCHED: &str = "ledger.decoy-touched";
/// Named administrators approved an action ([`crate::approval`]); the
/// payload is the [`Signed`] proposal. An action that logs its own event
/// logs it right after this one.
pub const EV_ADMIN_APPROVED: &str = "ledger.admin-approved";
/// After an approved join token, a host may join until the token's time is
/// up, give or take this much (the token's clock started a moment later).
const JOIN_SLACK_SECS: u64 = 60;
/// After a touch, the same host touching the same decoy is not logged again
/// for this long. (Its own events are, all of them.)
const TOUCH_QUIET_SECS: u64 = 3600;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecoyRegisteredPayload {
    decoy: String,
    commitment: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecoyTouchedPayload {
    decoy: String,
    /// the event that mentions it
    event: usize,
    tenant: String,
    host: String,
    seq: u64,
}

struct OwedAlert {
    log: DecoyTouchedPayload,
    /// the decoy, as the operator named it
    name: String,
    /// whether the operator has heard
    told: bool,
}

/// The touches of one decoy from one host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecoyTouches {
    /// the decoy, as the operator named it
    pub decoy: String,
    pub tenant_id: String,
    pub host_id: String,
    pub events: u64,
    pub first: usize,
}

// ------------------------------- wire formats -------------------------------

/// An agent's signature over an event (see `agent_signing_bytes`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WireAuth {
    pub epoch: u64,
    pub sig: String,
    /// the agent's ML-DSA-44 signature (hex), for a host whose key has one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa44: Option<String>,
}

/// One line of `events.jsonl`.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub event: WireEvent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<WireAuth>,
}

/// What an agent sends: an event without `ingest_time` (the ledger sets it).
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub version: u64,
    pub tenant_id: String,
    pub host_id: String,
    pub seq_no: u64,
    pub agent_time: u64,
    #[serde(rename = "type")]
    pub event_type: String,
    pub severity: String,
    pub payload: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<WireAuth>,
}

impl Submission {
    pub fn event(&self, ingest_time: u64) -> Event {
        Event {
            version: self.version,
            tenant_id: self.tenant_id.clone(),
            host_id: self.host_id.clone(),
            seq_no: self.seq_no,
            agent_time: self.agent_time,
            ingest_time,
            event_type: self.event_type.clone(),
            severity: self.severity.clone(),
            payload: self.payload.clone(),
        }
    }

    pub fn from_event(e: &Event, auth: Option<WireAuth>) -> Self {
        Submission {
            version: e.version,
            tenant_id: e.tenant_id.clone(),
            host_id: e.host_id.clone(),
            seq_no: e.seq_no,
            agent_time: e.agent_time,
            event_type: e.event_type.clone(),
            severity: e.severity.clone(),
            payload: e.payload.clone(),
            auth,
        }
    }
}

/// Payload of a `ledger.erased` event.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct ErasedPayload {
    tenant: String,
    host: String,
    /// the keys of the days before this date (`YYYY-MM-DD`)
    before: String,
    keys: Vec<ErasedKey>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct ErasedKey {
    id: String,
    day: u64,
}

/// Payload of an `agent.key` event: the host's next epoch key.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AgentKeyPayload {
    pub epoch: u64,
    pub ed25519: String,
    /// its ML-DSA-44 half (hex): once a host has one, every next key does
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa44: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct HostRevokedPayload {
    tenant: String,
    host: String,
    reason: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostRegisteredPayload {
    tenant: String,
    host: String,
    ed25519: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mldsa44: Option<String>,
}

/// What [`Store::compress_archive`] did: files compressed, their bytes
/// before and after.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Compressed {
    pub files: usize,
    pub before: u64,
    pub after: u64,
}

/// What a registered host has sent ([`Store::host_activity`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostActivity {
    pub tenant: String,
    pub host: String,
    /// The ledger's time of its last event, or of its registration.
    pub last_seen: Option<u64>,
    /// The highest sequence number it sent.
    pub last_seq: Option<u64>,
}

/// A signed hybrid checkpoint as stored (and as a witness keeps it).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StoredCheckpoint {
    pub checkpoint: WireCheckpoint,
    pub signatures: WireSignatures,
}

impl StoredCheckpoint {
    pub fn from_hybrid(h: &HybridSignedCheckpoint) -> Self {
        StoredCheckpoint {
            checkpoint: WireCheckpoint::from_checkpoint(&h.checkpoint),
            signatures: WireSignatures {
                ed25519: Some(WireEd25519 {
                    public_key: to_hex(&h.ed25519_pub),
                    signature: to_hex(&h.ed25519_sig),
                }),
                mldsa: Some(WireMlDsa {
                    public_key: to_hex(&h.mldsa_pub),
                    signature: to_hex(&h.mldsa_sig),
                }),
            },
        }
    }

    pub fn to_hybrid(&self) -> Result<HybridSignedCheckpoint, String> {
        let checkpoint = self.checkpoint.to_checkpoint()?;
        let ed = self
            .signatures
            .ed25519
            .as_ref()
            .ok_or("missing Ed25519 signature")?;
        let ml = self
            .signatures
            .mldsa
            .as_ref()
            .ok_or("missing ML-DSA signature")?;
        let ed25519_sig: [u8; 64] = from_hex(&ed.signature)?
            .try_into()
            .map_err(|_| "Ed25519 signature must be 64 bytes".to_string())?;
        Ok(HybridSignedCheckpoint {
            checkpoint,
            ed25519_pub: hash32(&ed.public_key)?,
            ed25519_sig,
            mldsa_pub: from_hex(&ml.public_key)?,
            mldsa_sig: from_hex(&ml.signature)?,
        })
    }

    /// Parse and verify: hybrid alg, key-ID, and both signatures.
    pub fn verified(&self) -> Result<HybridSignedCheckpoint, String> {
        let h = self.to_hybrid()?;
        if h.checkpoint.alg != ALG_HYBRID_ED25519_MLDSA65 {
            return Err(format!("unsupported checkpoint alg '{}'", h.checkpoint.alg));
        }
        if !h.verify() {
            return Err("checkpoint signature or key-ID does not verify".into());
        }
        Ok(h)
    }
}

/// One line of `cosigs.jsonl`: a witness countersignature for checkpoint
/// number `counter`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StoredCosig {
    pub counter: u64,
    pub cosignature: WireCosignature,
}

/// One line of `anchors.jsonl`: an RFC 3161 time-stamp token (DER, hex)
/// over checkpoint number `counter`. `mnz-anchor` verifies it against the
/// TSA's root before adding it; auditors check it again with their own
/// pinned roots.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StoredAnchor {
    pub counter: u64,
    pub token: String,
    /// CRLs (DER, hex) kept with it as revocation evidence
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crls: Vec<String>,
}

/// `keys.json`. Version 1: both halves are seeds. Version 2: the Ed25519
/// half lives in a PKCS#11 token (HSM).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysFile {
    version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ed25519_seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ed25519_pkcs11: Option<Pkcs11Ref>,
    mldsa_seed: String,
}

impl KeysFile {
    fn ed25519_source(&self) -> Result<KeySource, String> {
        match (self.version, &self.ed25519_seed, &self.ed25519_pkcs11) {
            (1, Some(seed), None) => Ok(KeySource::Seed(parse_seed(seed)?)),
            (2, None, Some(r)) => Ok(KeySource::Pkcs11(r.clone())),
            (1 | 2, _, _) => Err("keys.json: version and key fields do not match".into()),
            _ => Err("keys.json: unsupported version".into()),
        }
    }

    /// Fresh random keys; with `hsm`, the Ed25519 key is generated inside
    /// that PKCS#11 token (module, token label, key label).
    fn generate(hsm: Option<(&str, &str, &str)>) -> Result<KeysFile, String> {
        let mldsa_seed = new_seed_hex()?;
        Ok(match hsm {
            None => KeysFile {
                version: 1,
                ed25519_seed: Some(new_seed_hex()?.to_string()),
                ed25519_pkcs11: None,
                mldsa_seed: mldsa_seed.to_string(),
            },
            Some((module, token, key)) => KeysFile {
                version: 2,
                ed25519_seed: None,
                ed25519_pkcs11: Some(generate_pkcs11(module, token, key)?),
                mldsa_seed: mldsa_seed.to_string(),
            },
        })
    }

    /// Write as a new secret file (mode 0600, refuses to overwrite), then
    /// erase the seeds from memory.
    fn write_new(self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string(&self).map_err(|e| e.to_string());
        self.erase();
        let text = zeroize::Zeroizing::new(text?);
        create_secret(path, text.as_bytes())
    }

    fn erase(self) {
        if let Some(seed) = self.ed25519_seed {
            drop(zeroize::Zeroizing::new(seed));
        }
        drop(zeroize::Zeroizing::new(self.mldsa_seed));
    }

    /// Load a keys file: the signer and where its Ed25519 key lives. The
    /// token (if any) is not opened until the first signature.
    fn load(path: &Path) -> Result<(HybridCheckpointSigner, String), String> {
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let text = read_secret(path)?;
        let keys: KeysFile = serde_json::from_str(&text).map_err(|e| format!("{name}: {e}"))?;
        let loaded: Result<(HybridCheckpointSigner, String), String> = (|| {
            let ed = LazyKey::new(keys.ed25519_source()?)?;
            let location = ed.describe();
            let ml = parse_seed(&keys.mldsa_seed)?;
            Ok((
                HybridCheckpointSigner::with_ed25519(Box::new(ed), &ml),
                location,
            ))
        })();
        keys.erase();
        loaded.map_err(|e| {
            if e.starts_with("keys.json") {
                e.replacen("keys.json", &name, 1)
            } else {
                format!("{name}: {e}")
            }
        })
    }
}

// ------------------------------- C2SP identity -------------------------------

/// `c2sp.json`: the log's C2SP origin and the keys of its C2SP checkpoints.
/// Separate from `keys.json`, so a rotation of the MNZ-1996 key does not
/// change the vkeys C2SP clients have configured, and no key signs in both
/// formats. Version 1: Ed25519 seed. Version 2: Ed25519 key in a PKCS#11
/// token. The ML-DSA-44 key is always a seed.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct C2spKeysFile {
    version: u64,
    origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ed25519_seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ed25519_pkcs11: Option<Pkcs11Ref>,
    mldsa44_seed: String,
}

impl C2spKeysFile {
    fn generate(origin: &str, hsm: Option<(&str, &str, &str)>) -> Result<Self, String> {
        if !c2sp::valid_name(origin) {
            return Err(format!(
                "invalid origin {origin:?}: 1 to 255 bytes, no spaces, '+' or control characters \
                 (a schema-less URL such as example.com/log is recommended)"
            ));
        }
        let (version, ed25519_seed, ed25519_pkcs11) = match hsm {
            None => (1, Some(new_seed_hex()?.to_string()), None),
            Some((m, t, k)) => (2, None, Some(generate_pkcs11(m, t, k)?)),
        };
        Ok(C2spKeysFile {
            version,
            origin: origin.to_string(),
            ed25519_seed,
            ed25519_pkcs11,
            mldsa44_seed: new_seed_hex()?.to_string(),
        })
    }

    fn write_new(self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string(&self).map_err(|e| e.to_string());
        self.erase();
        let text = zeroize::Zeroizing::new(text?);
        create_secret(path, text.as_bytes())
    }

    fn erase(self) {
        if let Some(seed) = self.ed25519_seed {
            drop(zeroize::Zeroizing::new(seed));
        }
        drop(zeroize::Zeroizing::new(self.mldsa44_seed));
    }

    fn load(path: &Path) -> Result<LogSigner, String> {
        let text = read_secret(path)?;
        let keys: C2spKeysFile =
            serde_json::from_str(&text).map_err(|e| format!("c2sp.json: {e}"))?;
        let loaded = (|| {
            let ed = match (keys.version, &keys.ed25519_seed, &keys.ed25519_pkcs11) {
                (1, Some(seed), None) => KeySource::Seed(parse_seed(seed)?),
                (2, None, Some(r)) => KeySource::Pkcs11(r.clone()),
                (1 | 2, _, _) => return Err("version and key fields do not match".to_string()),
                _ => return Err("unsupported version".to_string()),
            };
            let ml = parse_seed(&keys.mldsa44_seed)?;
            LogSigner::new(&keys.origin, Box::new(LazyKey::new(ed)?), &ml)
        })();
        keys.erase();
        loaded.map_err(|e| format!("c2sp.json: {e}"))
    }
}

/// `public.json`: the log's public keys, so that reading, checking and
/// proving never touch the secret files. Written by whoever holds
/// `keys.json`. It says which keys this store claims, not whose log it is:
/// an auditor compares the key ID with the one they were given.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicFile {
    version: u64,
    ed25519: String,
    mldsa: String,
    /// the two C2SP verifier keys, if the log has a C2SP identity
    #[serde(default, skip_serializing_if = "Option::is_none")]
    c2sp: Option<[String; 2]>,
}

#[derive(Clone, PartialEq, Eq)]
struct PublicKeys {
    ed25519: [u8; 32],
    mldsa: Vec<u8>,
    c2sp: Option<[Vkey; 2]>,
}

impl PublicKeys {
    fn of(signer: &HybridCheckpointSigner, c2sp: Option<[Vkey; 2]>) -> Self {
        PublicKeys {
            ed25519: signer.ed25519_public_key(),
            mldsa: signer.mldsa_public_key(),
            c2sp,
        }
    }

    fn key_id(&self) -> Hash {
        crate::key_id(ALG_HYBRID_ED25519_MLDSA65, &self.ed25519, &self.mldsa)
    }

    /// `None` if there is no such file (an older version wrote the store).
    fn load(path: &Path) -> Result<Option<Self>, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let parse = || -> Result<Self, String> {
            let f: PublicFile = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            if f.version != 1 {
                return Err("unsupported version".into());
            }
            Ok(PublicKeys {
                ed25519: hash32(&f.ed25519)?,
                mldsa: from_hex(&f.mldsa)?,
                c2sp: match &f.c2sp {
                    Some([a, b]) => Some([Vkey::parse(a)?, Vkey::parse(b)?]),
                    None => None,
                },
            })
        };
        parse()
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    fn save(&self, path: &Path) -> Result<(), String> {
        let f = PublicFile {
            version: 1,
            ed25519: to_hex(&self.ed25519),
            mldsa: to_hex(&self.mldsa),
            c2sp: self.c2sp.as_ref().map(|[a, b]| [a.encode(), b.encode()]),
        };
        let text = serde_json::to_string(&f).map_err(|e| e.to_string())?;
        atomic_write(path, text.as_bytes(), false)
    }
}

/// A checkpoint as a C2SP signed note (one line of `c2sp-checkpoints.jsonl`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredC2sp {
    /// the MNZ-1996 checkpoint it was signed with (same size, same time)
    pub counter: u64,
    /// the signed note, exactly as served to C2SP clients
    pub note: String,
}

/// The log's signed note to itself (`replayed.json`): "the first `size`
/// events, with this root, passed every admission rule, agent signatures
/// included". Checking those signatures again is 90% of the work of opening
/// a store, so [`Store::open`] skips it for events this note covers.
///
/// A checkpoint does not say that much: a log can sign one over a store that
/// was tampered with before it was opened. The note is written with a
/// checkpoint, only if the store has no such problem. It is never trusted
/// for anything else: the events are still read, hashed and judged by every
/// other rule, their root must be the note's, and [`Store::verify`] checks
/// every signature again.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Replayed {
    version: u64,
    size: u64,
    root: String,
    mldsa_sig: String,
}

/// The writer's saved index (`index/`): the files beside `snapshot.json`
/// (both trees' leaves and tile roots, the event offsets, the re-send
/// index) hold the first `size` events' index, and this the rest of the
/// state the admission rules built from them. Opening starts from it and
/// reads only the events after `events_len`, so it takes time for what is
/// new, not for the size of the log.
///
/// It is signed with the log's ML-DSA key, like [`Replayed`], and used only
/// if its roots match the trees rebuilt from its files (they cover every
/// tile root, and each tile is checked against its root whenever its leaves
/// are read) and events.jsonl still holds the last event it covers where it
/// says. Edits to older events are not looked for when opening: an event is
/// checked against its leaf whenever it is read, so a changed one is never
/// served, and [`Store::verify`] reads and checks the whole log.
///
/// Readers read the files but never write them (new leaves go to scratch
/// files); the writer cuts them back to what the snapshot it opened says
/// before going on, and makes them anew, not in place, for a full replay.
#[derive(Serialize)]
struct SnapshotOut<'a> {
    version: u64,
    size: usize,
    events_len: u64,
    tip: Hash,
    root: Hash,
    rfc6962_root: Hash,
    tracker: &'a Tracker,
    seen: SeenSaved,
    tips_at: Vec<(usize, Hash)>,
    seq_anomalies: &'a [SeqAnomaly],
    replay_problems: &'a [String],
    touched: Vec<(&'a (String, HostId), &'a u64)>,
}

/// [`SnapshotOut`] as read back.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotIn {
    version: u64,
    size: usize,
    events_len: u64,
    tip: Hash,
    root: Hash,
    rfc6962_root: Hash,
    tracker: Tracker,
    seen: SeenSaved,
    tips_at: Vec<(usize, Hash)>,
    seq_anomalies: Vec<SeqAnomaly>,
    replay_problems: Vec<String>,
    touched: Vec<((String, HostId), u64)>,
}

/// `index/snapshot.json`: the body and the log's ML-DSA signature over its
/// SHA3-256 digest.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotFile {
    version: u64,
    body: String,
    mldsa_sig: String,
}

// ----------------------------- admission rules -----------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct HostKey {
    epoch: u64,
    pubkey: [u8; 32],
    /// its ML-DSA-44 half (hex), if it has one: then both sign every event
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mldsa44: Option<String>,
}

type HostId = (String, String);

/// The state the admission rules need, rebuilt by replaying the log, or
/// read from a saved index ([`Snapshot`]; `seen` is saved apart).
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tracker {
    #[serde(with = "crate::pairs")]
    hosts: HashMap<HostId, HostKey>,
    /// highest seq seen per host, and the digest of that event
    #[serde(with = "crate::pairs")]
    last: HashMap<HostId, (u64, Hash)>,
    /// last ingest time per host (for silence detection)
    #[serde(with = "crate::pairs")]
    last_seen: HashMap<HostId, u64>,
    /// the first logged event for each host and sequence number, as an
    /// index into the log, so an exact re-send (agent restart, network
    /// retry) is recognised by comparing it with that event on disk. Hosts
    /// are numbered in `host_ids`; the pairs are mostly in a scratch file
    /// (see [`Seen`]).
    #[serde(skip)]
    seen: Seen,
    /// one number per enrolment: a host enrolled again after a revocation
    /// gets a new one, so its new agent's sequence is its own
    #[serde(with = "crate::pairs")]
    host_ids: HashMap<HostId, u32>,
    next_host_id: u32,
    /// finds the sequence anomalies `verify` reports
    seq: SeqChecker,
    /// hosts whose enrolment was revoked (and not renewed)
    revoked: std::collections::HashSet<HostId>,
    /// log index of the registration of each enrolled host: certificates
    /// mnz-ingest issued belong to one enrolment
    #[serde(default, with = "crate::pairs")]
    enrolment: HashMap<HostId, u64>,
    /// every agent key any host has used: a key is never enrolled twice
    keys_used: std::collections::HashSet<[u8; 32]>,
    ledger_seq: u64,
    /// the log-key schedule from the logged rotations (None: never rotated)
    schedule: Option<KeySchedule>,
    /// the commitment to each decoy, by its id
    decoys: HashMap<String, Hash>,
    /// logged key rotations and the index of the event that carries each
    rotations: Vec<(usize, WireKeyRotation)>,
    /// the roster of named administrators in force (None: there is none)
    #[serde(default)]
    roster: Option<Roster>,
    /// the log the first roster was approved for (hex)
    #[serde(default)]
    roster_log: Option<String>,
    /// the nonce of every approved action: none is applied twice
    #[serde(default)]
    nonces: std::collections::HashSet<[u8; 16]>,
    /// an approved action whose own event must come next: the index of its
    /// approval, the request, and who approved it
    #[serde(default)]
    pending_admin: Option<(usize, AdminRequest, Vec<String>)>,
    /// approved join tokens: until when a host may join, and who approved
    #[serde(default, with = "crate::pairs")]
    joins: HashMap<HostId, (u64, Vec<String>)>,
    /// every admin action, with the people who approved it
    #[serde(default)]
    admin_log: Vec<AdminAction>,
    /// the index of the `ledger.sealing` event: later events are sealed
    #[serde(default)]
    sealing_from: Option<usize>,
    /// keys whose erasure is logged, and the index of its event
    #[serde(default)]
    erased: std::collections::BTreeMap<String, usize>,
}

/// What lets a ledger event count.
enum Grant {
    /// not an admin event
    Free,
    /// an admin event from before there was a roster: nobody is named
    Unnamed,
    /// an approval, checked
    Approval(Checked),
    /// the own event of the action approved just before it
    Approved,
    /// a host joining with an approved token, and who approved it
    Join(Vec<String>),
}

/// Events that record an admin action.
fn is_admin_event(typ: &str) -> bool {
    matches!(
        typ,
        EV_HOST_REGISTERED
            | EV_HOST_REVOKED
            | EV_KEY_ROTATED
            | EV_DECOY_REGISTERED
            | EV_SEALING
            | EV_ERASED
    )
}

/// The event an action logs itself, if any.
fn own_event(req: &AdminRequest) -> Option<&'static str> {
    match req {
        AdminRequest::RegisterHost { .. } => Some(EV_HOST_REGISTERED),
        AdminRequest::RevokeHost { .. } => Some(EV_HOST_REVOKED),
        AdminRequest::RotateKey { .. } => Some(EV_KEY_ROTATED),
        AdminRequest::NewDecoy { .. } | AdminRequest::SealedDecoy { .. } => {
            Some(EV_DECOY_REGISTERED)
        }
        AdminRequest::SealRecords {} => Some(EV_SEALING),
        AdminRequest::Erase { .. } => Some(EV_ERASED),
        _ => None,
    }
}

/// The key a host registration logged, as [`host_key`] reads it.
fn logged_key(p: &HostRegisteredPayload) -> Result<([u8; 32], Option<String>), String> {
    let ml = p.mldsa44.as_deref().map(mldsa44_hex).transpose()?;
    Ok((hash32(&p.ed25519)?, ml))
}

/// Is `e` what `req` asked for?
fn does(req: &AdminRequest, e: &Event) -> bool {
    match req {
        AdminRequest::RegisterHost { tenant, host, key } => {
            serde_json::from_str::<HostRegisteredPayload>(&e.payload).is_ok_and(|p| {
                e.event_type == EV_HOST_REGISTERED
                    && p.tenant == *tenant
                    && p.host == *host
                    && logged_key(&p).is_ok_and(|k| host_key(key) == Ok(k))
            })
        }
        AdminRequest::RevokeHost {
            tenant,
            host,
            reason,
        } => serde_json::from_str::<HostRevokedPayload>(&e.payload).is_ok_and(|p| {
            e.event_type == EV_HOST_REVOKED
                && p.tenant == *tenant
                && p.host == *host
                && p.reason == *reason
        }),
        AdminRequest::Erase {
            tenant,
            host,
            before,
        } => serde_json::from_str::<ErasedPayload>(&e.payload).is_ok_and(|p| {
            e.event_type == EV_ERASED
                && p.tenant == *tenant
                && p.host == *host
                && p.before == *before
        }),
        other => own_event(other) == Some(e.event_type.as_str()),
    }
}

impl Tracker {
    /// With the re-send index's full blocks in a scratch file in `dir`.
    fn on_disk(dir: &Path) -> Self {
        Self {
            seen: Seen::on_disk(dir),
            ..Self::default()
        }
    }
}

/// Outcome of offering an event to the admission rules.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Accept { gap: Option<(u64, u64)> },
    AlreadyLogged,
    Reject(String),
}

fn event_digest(e: &Event, auth: Option<&WireAuth>) -> Hash {
    let mut b = agent_signing_bytes(e, auth.map_or(u64::MAX, |a| a.epoch));
    if let Some(a) = auth {
        b.extend_from_slice(a.sig.to_ascii_lowercase().as_bytes());
        if let Some(m) = &a.mldsa44 {
            b.extend_from_slice(b"\0mldsa44:");
            b.extend_from_slice(m.to_ascii_lowercase().as_bytes());
        }
    }
    Sha3_256::digest(&b).into()
}

fn check_id(what: &str, v: &str) -> Result<(), String> {
    if v.is_empty() || v.len() > MAX_ID {
        return Err(format!("{what} must be 1..={MAX_ID} bytes"));
    }
    if v.starts_with('@') {
        return Err(format!("{what} '{v}' is reserved (starts with '@')"));
    }
    if v.chars().any(char::is_control) {
        return Err(format!("{what} contains control characters"));
    }
    Ok(())
}

fn check_fields(e: &Event) -> Result<(), String> {
    if e.version != 1 {
        return Err(format!("unsupported event version {}", e.version));
    }
    check_id("tenant_id", &e.tenant_id)?;
    check_id("host_id", &e.host_id)?;
    if e.event_type.is_empty() || e.event_type.len() > MAX_TYPE {
        return Err(format!("type must be 1..={MAX_TYPE} bytes"));
    }
    if e.event_type.starts_with("ledger.") {
        return Err("event types 'ledger.*' are reserved for the ledger".into());
    }
    if e.severity.is_empty() || e.severity.len() > MAX_TYPE {
        return Err(format!("severity must be 1..={MAX_TYPE} bytes"));
    }
    if e.payload.len() > MAX_PAYLOAD {
        return Err(format!("payload longer than {MAX_PAYLOAD} bytes"));
    }
    Ok(())
}

impl Tracker {
    /// Run the admission rules over stored event `i` and take it into
    /// account. Returns what is wrong with it, if anything. `check_sig` is
    /// false only for events the log's own [`Replayed`] note covers.
    fn replay(
        &mut self,
        i: usize,
        e: &Event,
        auth: Option<&WireAuth>,
        check_sig: bool,
        stored: &dyn Fn(usize) -> Option<Hash>,
        kept: Option<&Event>,
    ) -> Option<String> {
        if e.tenant_id == LEDGER_ID && e.host_id == LEDGER_ID {
            let r = self.apply_ledger_event(e, i);
            return r.err().map(|p| format!("event {i}: {p}"));
        }
        let verdict = self.judge(e, auth, false, check_sig, stored);
        // a sealed event is kept in its sealed form: nothing taken from its
        // payload or signature stays in the index
        let (k, a) = match kept {
            Some(k) => (k, None),
            None => (e, auth),
        };
        self.apply(k, a, matches!(verdict, Verdict::Accept { .. }), i);
        match verdict {
            Verdict::Accept { .. } => None,
            Verdict::AlreadyLogged => Some(format!("event {i}: the same event is logged twice")),
            Verdict::Reject(r) => Some(format!(
                "event {i} ({}/{} seq {}): {r}",
                e.tenant_id, e.host_id, e.seq_no
            )),
        }
    }

    /// `stored(i)`: the digest of logged event `i` (read from disk).
    fn judge(
        &self,
        e: &Event,
        auth: Option<&WireAuth>,
        require_auth: bool,
        check_sig: bool,
        stored: &dyn Fn(usize) -> Option<Hash>,
    ) -> Verdict {
        if let Err(r) = check_fields(e) {
            return Verdict::Reject(r);
        }
        // the stored form of a sealed payload, sent as a payload: refused,
        // so that no event the log keeps readable looks sealed
        if crate::envelope::envelope(&e.payload).is_ok() {
            return Verdict::Reject("a payload in the form of a sealed one".into());
        }
        let key = (e.tenant_id.clone(), e.host_id.clone());
        if self.revoked.contains(&key) {
            return Verdict::Reject(format!(
                "host {}/{} is revoked; enrol it again with a new key",
                key.0, key.1
            ));
        }
        let last = self.last.get(&key).copied();
        // An exact re-send of an event already logged (agent restart, network
        // retry) is harmless: report it, do not log it twice. Anything else
        // reusing a sequence number is a replay and is rejected below.
        let first = self
            .host_ids
            .get(&key)
            .and_then(|h| self.seen.get(*h, e.seq_no).ok().flatten());
        if let Some(i) = first {
            if stored(i) == Some(event_digest(e, auth)) {
                return Verdict::AlreadyLogged;
            }
        }
        match (self.hosts.get(&key), auth) {
            (Some(k), Some(a)) => {
                if a.epoch != k.epoch {
                    let why = if a.epoch > k.epoch {
                        ": the host is ahead of this log (its earlier events never arrived, \
                         or the store was restored from an older backup)"
                    } else {
                        ""
                    };
                    return Verdict::Reject(format!(
                        "signed with epoch {} but the host is at epoch {}{why}",
                        a.epoch, k.epoch
                    ));
                }
                let ok = || {
                    from_hex(&a.sig)
                        .map(|sig| verify_agent_sig(&k.pubkey, e, a.epoch, &sig))
                        .unwrap_or(false)
                };
                if check_sig && !ok() {
                    return Verdict::Reject("agent signature does not verify".into());
                }
                // both halves of a hybrid key sign; neither stands in for the
                // other (not checked where signatures are not: an erased one)
                if check_sig {
                    match (&k.mldsa44, &a.mldsa44) {
                        (Some(pk), Some(sig)) => {
                            let ok = from_hex(pk).ok().zip(from_hex(sig).ok()).is_some_and(
                                |(pk, sig)| verify_agent_mldsa44_sig(&pk, e, a.epoch, &sig),
                            );
                            if !ok {
                                return Verdict::Reject(
                                    "agent ML-DSA-44 signature does not verify".into(),
                                );
                            }
                        }
                        (Some(_), None) => {
                            return Verdict::Reject(
                                "the host's key has an ML-DSA-44 half: its ML-DSA-44 signature \
                                 is missing"
                                    .into(),
                            )
                        }
                        (None, Some(_)) => {
                            return Verdict::Reject(
                                "an ML-DSA-44 signature from a host with no ML-DSA-44 key".into(),
                            )
                        }
                        (None, None) => {}
                    }
                }
                if e.event_type == AGENT_KEY_EVENT {
                    if let Err(r) = parse_key_payload(&e.payload, k.epoch) {
                        return Verdict::Reject(r);
                    }
                    match announced_mldsa44(&e.payload) {
                        Err(r) => return Verdict::Reject(r),
                        Ok(None) if k.mldsa44.is_some() => {
                            return Verdict::Reject(
                                "the next key drops the host's ML-DSA-44 half: refused".into(),
                            )
                        }
                        Ok(_) => {}
                    }
                }
            }
            (Some(_), None) => {
                return Verdict::Reject("host is registered; unsigned events are refused".into())
            }
            (None, Some(_)) => {
                return Verdict::Reject("signed event from a host that is not registered".into())
            }
            (None, None) => {
                if require_auth {
                    return Verdict::Reject("host is not registered (--require-auth)".into());
                }
                if e.event_type == AGENT_KEY_EVENT {
                    return Verdict::Reject("key announcement from an unregistered host".into());
                }
            }
        }
        match last {
            Some((ls, _)) if e.seq_no == ls => {
                Verdict::Reject(format!("duplicate sequence number {} (replay)", e.seq_no))
            }
            Some((ls, _)) if e.seq_no < ls => Verdict::Reject(format!(
                "sequence number {} is behind {} (replay or reorder)",
                e.seq_no, ls
            )),
            Some((ls, _)) if e.seq_no > ls + 1 => Verdict::Accept {
                gap: Some((ls + 1, e.seq_no)),
            },
            None if e.seq_no > 0 => Verdict::Accept {
                gap: Some((0, e.seq_no)),
            },
            _ => Verdict::Accept { gap: None },
        }
    }

    /// Record an accepted agent event. `key_change` applies an `agent.key`
    /// rotation (only for events that passed `judge`).
    fn apply(&mut self, e: &Event, auth: Option<&WireAuth>, key_change: bool, index: usize) {
        let key = (e.tenant_id.clone(), e.host_id.clone());
        let high = self
            .last
            .get(&key)
            .map_or(e.seq_no, |(ls, _)| (*ls).max(e.seq_no));
        if high == e.seq_no {
            self.last
                .insert(key.clone(), (e.seq_no, event_digest(e, auth)));
        }
        self.last_seen.insert(key.clone(), e.ingest_time);
        let h = *self.host_ids.entry(key.clone()).or_insert_with(|| {
            self.next_host_id += 1;
            self.next_host_id
        });
        self.seen.insert(h, e.seq_no, index);
        if key_change && e.event_type == AGENT_KEY_EVENT {
            if let Some(k) = self.hosts.get(&key).cloned() {
                if let (Ok(pk), Ok(mldsa44)) = (
                    parse_key_payload(&e.payload, k.epoch),
                    announced_mldsa44(&e.payload),
                ) {
                    self.keys_used.insert(pk);
                    self.hosts.insert(
                        key,
                        HostKey {
                            epoch: k.epoch + 1,
                            pubkey: pk,
                            mldsa44,
                        },
                    );
                }
            }
        }
    }

    /// May ledger event `e`, at log index `index`, count? With a roster, an
    /// admin event counts only if the people it names approved it.
    fn authorize(&self, e: &Event, index: usize) -> Result<Grant, String> {
        let typ = e.event_type.as_str();
        if typ == EV_ADMIN_APPROVED {
            let signed: Signed = serde_json::from_str(&e.payload)
                .map_err(|err| format!("bad admin approval: {err}"))?;
            let log = self.roster_log.as_deref().map(hash32).transpose()?;
            let c = crate::approval::check(
                self.roster.as_ref(),
                log.as_ref(),
                &self.nonces,
                e.ingest_time,
                &signed,
            )
            .map_err(|err| format!("admin approval not valid: {err}"))?;
            return Ok(Grant::Approval(c));
        }
        if !is_admin_event(typ) {
            return Ok(Grant::Free);
        }
        if self.roster.is_none() {
            return Ok(Grant::Unnamed);
        }
        if let Some((at, req, _)) = &self.pending_admin {
            if at.checked_add(1) == Some(index) && does(req, e) {
                return Ok(Grant::Approved);
            }
        }
        if typ == EV_HOST_REGISTERED {
            if let Ok(p) = serde_json::from_str::<HostRegisteredPayload>(&e.payload) {
                if let Some((until, names)) = self.joins.get(&(p.tenant, p.host)) {
                    if e.ingest_time <= *until {
                        return Ok(Grant::Join(names.clone()));
                    }
                }
            }
        }
        Err(format!(
            "{typ} was not approved: with a roster, it needs an approved request"
        ))
    }

    /// Take a valid approval into account.
    fn take_approval(&mut self, c: &Checked, index: usize, time: u64) -> Result<(), String> {
        self.nonces
            .insert(crate::approval::nonce_bytes(&c.proposal)?);
        match &c.proposal.request {
            AdminRequest::SetRoster { roster } => {
                self.roster_log.get_or_insert(c.proposal.log.clone());
                self.roster = Some(roster.clone());
            }
            AdminRequest::JoinToken {
                tenant,
                host,
                minutes,
            } => {
                let until = time
                    .saturating_add(minutes.saturating_mul(60))
                    .saturating_add(JOIN_SLACK_SECS);
                self.joins
                    .insert((tenant.clone(), host.clone()), (until, c.names.clone()));
            }
            AdminRequest::CancelJoin { tenant, host } => {
                self.joins.remove(&(tenant.clone(), host.clone()));
            }
            r if own_event(r).is_some() => {
                self.pending_admin = Some((index, r.clone(), c.names.clone()));
            }
            _ => {}
        }
        Ok(())
    }

    /// Add an admin action to the list.
    fn note_admin(&mut self, grant: Grant, e: &Event, index: usize) {
        let (action, names) = match grant {
            Grant::Free | Grant::Approved => return,
            Grant::Unnamed => (
                match e.event_type.as_str() {
                    EV_HOST_REGISTERED => "register-host",
                    EV_HOST_REVOKED => "revoke-host",
                    EV_KEY_ROTATED => "rotate-key",
                    EV_SEALING => "seal-records",
                    EV_ERASED => "erase",
                    _ => "new-decoy",
                }
                .to_string(),
                Vec::new(),
            ),
            Grant::Approval(c) => (
                crate::approval::op_name(&c.proposal.request).to_string(),
                c.names,
            ),
            Grant::Join(names) => ("join".to_string(), names),
        };
        self.admin_log.push(AdminAction {
            index: index as u64,
            time: e.ingest_time,
            action,
            names,
        });
    }

    /// Apply an event the ledger wrote itself. Returns a problem if it is not
    /// a well-formed ledger event in sequence, or an admin event a roster
    /// did not approve (such an event does not count).
    fn apply_ledger_event(&mut self, e: &Event, index: usize) -> Result<(), String> {
        let mut problem = None;
        if e.seq_no != self.ledger_seq {
            problem = Some(format!(
                "ledger event seq {} where {} was expected",
                e.seq_no, self.ledger_seq
            ));
        }
        self.ledger_seq = e.seq_no.saturating_add(1);
        let grant = self.authorize(e, index);
        // an approved action's own event comes next, or never
        self.pending_admin = None;
        let grant = grant?;
        match e.event_type.as_str() {
            EV_HOST_REGISTERED => {
                let p: HostRegisteredPayload = serde_json::from_str(&e.payload)
                    .map_err(|err| format!("bad host registration: {err}"))?;
                let pk = hash32(&p.ed25519)?;
                let mldsa44 = p.mldsa44.as_deref().map(mldsa44_hex).transpose()?;
                let key = (p.tenant, p.host);
                if self.hosts.contains_key(&key) {
                    return Err(format!("host {}/{} registered twice", key.0, key.1));
                }
                if self.revoked.remove(&key) {
                    // re-enrolment after revocation: a new agent, a new
                    // sequence; the old key can no longer sign for the host
                    self.last.remove(&key);
                    self.host_ids.remove(&key);
                    self.seq.restart(&key.0, &key.1);
                }
                self.keys_used.insert(pk);
                self.last_seen.insert(key.clone(), e.ingest_time);
                self.enrolment.insert(key.clone(), index as u64);
                // a join token approved for it is spent
                self.joins.remove(&key);
                self.hosts.insert(
                    key,
                    HostKey {
                        epoch: 0,
                        pubkey: pk,
                        mldsa44,
                    },
                );
            }
            EV_HOST_REVOKED => {
                let p: HostRevokedPayload = serde_json::from_str(&e.payload)
                    .map_err(|err| format!("bad host revocation: {err}"))?;
                let key = (p.tenant, p.host);
                if self.hosts.remove(&key).is_none() {
                    return Err(format!(
                        "revocation of {}/{}, which is not enrolled",
                        key.0, key.1
                    ));
                }
                self.enrolment.remove(&key);
                // a join approved before is no longer for this host's case
                self.joins.remove(&key);
                self.revoked.insert(key);
            }
            EV_KEY_ROTATED => {
                let w: WireKeyRotation = serde_json::from_str(&e.payload)
                    .map_err(|err| format!("bad key rotation: {err}"))?;
                let r = w.to_rotation()?;
                let s = self
                    .schedule
                    .get_or_insert_with(|| KeySchedule::new(r.old_key_id()));
                s.push(&r)?;
                self.rotations.push((index, w));
            }
            EV_DECOY_REGISTERED => {
                let p: DecoyRegisteredPayload = serde_json::from_str(&e.payload)
                    .map_err(|err| format!("bad decoy registration: {err}"))?;
                let c = hash32(&p.commitment)?;
                if self.decoys.contains_key(&p.decoy) {
                    return Err(format!("decoy {} registered twice", p.decoy));
                }
                self.decoys.insert(p.decoy, c);
            }
            EV_DECOY_TOUCHED => {
                let p: DecoyTouchedPayload = serde_json::from_str(&e.payload)
                    .map_err(|err| format!("bad decoy alert: {err}"))?;
                if !self.decoys.contains_key(&p.decoy) || p.event >= index {
                    return Err(format!(
                        "alert for decoy {} and event {}, which were not there",
                        p.decoy, p.event
                    ));
                }
            }
            EV_ADMIN_APPROVED => {
                if let Grant::Approval(c) = &grant {
                    self.take_approval(c, index, e.ingest_time)?;
                }
            }
            EV_SEALING => {
                if let Some(at) = self.sealing_from {
                    return Err(format!(
                        "sealing begins a second time (it began at event {at})"
                    ));
                }
                self.sealing_from = Some(index);
            }
            EV_ERASED => {
                let p: ErasedPayload = serde_json::from_str(&e.payload)
                    .map_err(|err| format!("bad erasure: {err}"))?;
                if self.sealing_from.is_none() {
                    return Err("an erasure in a log that does not seal".into());
                }
                let end = crate::sealed::day_of(&p.before)?;
                for k in &p.keys {
                    if k.day >= end || crate::sealed::key_id(&p.tenant, &p.host, k.day) != k.id {
                        return Err(format!(
                            "erasure of key {}, which is not {}/{}'s for a day before {}",
                            k.id, p.tenant, p.host, p.before
                        ));
                    }
                }
                for k in p.keys {
                    self.erased.entry(k.id).or_insert(index);
                }
            }
            EV_REJECTED | EV_TORN_WRITE | EV_PROMOTED => {}
            other => return Err(format!("unknown ledger event type '{other}'")),
        }
        self.note_admin(grant, e, index);
        problem.map_or(Ok(()), Err)
    }
}

/// The ML-DSA-44 half of an announced key (lowercase hex), if it has one.
fn announced_mldsa44(payload: &str) -> Result<Option<String>, String> {
    let p: AgentKeyPayload =
        serde_json::from_str(payload).map_err(|e| format!("bad key announcement: {e}"))?;
    p.mldsa44.as_deref().map(mldsa44_hex).transpose()
}

/// A valid ML-DSA-44 public key, as lowercase hex.
fn mldsa44_hex(hex: &str) -> Result<String, String> {
    crate::approval::mldsa44_key(hex)
        .map(|k| to_hex(&k))
        .map_err(|e| format!("ML-DSA-44 key: {e}"))
}

/// An agent key as `mnz-agent pubkey` prints it, `ED25519HEX` or
/// `ED25519HEX+MLDSA44HEX`: the Ed25519 key and the ML-DSA-44 half in
/// lowercase hex.
fn host_key(key: &str) -> Result<([u8; 32], Option<String>), String> {
    let (ed, ml) = match key.split_once('+') {
        Some((ed, ml)) => (ed, Some(mldsa44_hex(ml)?)),
        None => (key, None),
    };
    Ok((hash32(ed)?, ml))
}

fn parse_key_payload(payload: &str, current_epoch: u64) -> Result<[u8; 32], String> {
    let p: AgentKeyPayload =
        serde_json::from_str(payload).map_err(|e| format!("bad key announcement: {e}"))?;
    if Some(p.epoch) != current_epoch.checked_add(1) {
        return Err(format!(
            "key announcement for epoch {} but the next epoch is {}",
            p.epoch,
            current_epoch.saturating_add(1)
        ));
    }
    let pk = hash32(&p.ed25519)?;
    // reject keys a strict verifier would refuse anyway (small/mixed order)
    let ok = ed25519_dalek::VerifyingKey::from_bytes(&pk)
        .map(|vk| vk.to_edwards().is_torsion_free() && !vk.is_weak())
        .unwrap_or(false);
    if !ok {
        return Err("announced key is not a valid Ed25519 public key".into());
    }
    Ok(pk)
}

// ---------------------------------- clocks ---------------------------------

/// What is wrong with a clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClockFault {
    /// the event claims a time after the ledger received it
    Ahead,
    /// the event reached the ledger long after the time it claims: a clock
    /// that is behind, or events held back
    Late,
    /// the event's time is before the previous one's
    Back,
}

/// One kind of clock fault of one host, over all its events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockReport {
    pub tenant_id: String,
    pub host_id: String,
    pub fault: ClockFault,
    pub events: u64,
    /// the first event with this fault
    pub first: usize,
    /// the largest difference, in seconds
    pub worst: u64,
}

/// Compares the two clocks every event carries: the agent's, which a
/// compromised host controls, and the ledger's. Neither is trusted alone.
#[derive(Default)]
struct ClockCheck {
    max_skew: u64,
    max_delay: u64,
    /// the previous event's agent time, per host
    last: HashMap<HostId, u64>,
    /// the previous event's ingest time: the ledger's own clock
    ledger: Option<u64>,
    faults: std::collections::BTreeMap<(HostId, ClockFault), ClockReport>,
}

impl ClockCheck {
    fn event(&mut self, i: usize, e: &Event) {
        // the ledger stamps every event, so one log shows its clock too
        let ledger = (LEDGER_ID.to_string(), LEDGER_ID.to_string());
        let before = self.ledger.replace(e.ingest_time).unwrap_or(0);
        let off = before.saturating_sub(e.ingest_time);
        self.note(i, &ledger, ClockFault::Back, off, self.max_skew);
        let host = (e.tenant_id.clone(), e.host_id.clone());
        if host == ledger {
            return; // both its times are the ledger's
        }
        let before = self.last.insert(host.clone(), e.agent_time).unwrap_or(0);
        let off = before.saturating_sub(e.agent_time);
        self.note(i, &host, ClockFault::Back, off, self.max_skew);
        let off = e.agent_time.saturating_sub(e.ingest_time);
        self.note(i, &host, ClockFault::Ahead, off, self.max_skew);
        let off = e.ingest_time.saturating_sub(e.agent_time);
        self.note(i, &host, ClockFault::Late, off, self.max_delay);
    }

    fn note(&mut self, i: usize, host: &HostId, fault: ClockFault, off: u64, limit: u64) {
        if off <= limit {
            return;
        }
        let key = (host.clone(), fault);
        let r = self.faults.entry(key).or_insert_with(|| ClockReport {
            tenant_id: host.0.clone(),
            host_id: host.1.clone(),
            fault,
            events: 0,
            first: i,
            worst: 0,
        });
        r.events += 1;
        r.worst = r.worst.max(off);
    }
}

// ---------------------------------- store ----------------------------------

/// What happened to one submitted line.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted { gap: Option<(u64, u64)> },
    AlreadyLogged,
    Rejected(String),
}

/// Result of [`Store::verify`].
#[derive(Debug, Default)]
pub struct StoreReport {
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
    pub events: usize,
    pub checkpoints: usize,
}

/// Called with the lines a new checkpoint adds to the store's files (file
/// name, line with its newline) before they are written; an error and the
/// checkpoint is not written. See [`Store::set_before_publishing`].
pub type BeforePublishing = Box<dyn FnMut(&[(&str, &[u8])]) -> Result<(), String> + Send>;

/// The hook as a store keeps it: the same one across [`Store::reopen`].
type Hook = std::sync::Arc<std::sync::Mutex<BeforePublishing>>;

pub struct Store {
    dir: PathBuf,
    before_publishing: Option<Hook>,
    /// the keys of sealed records
    vault: Vault,
    /// for tests: the time events are logged at
    #[cfg(test)]
    clock: Option<u64>,
    /// `None` when opened for reading: the secret files are left alone
    signer: Option<HybridCheckpointSigner>,
    public: PublicKeys,
    key_location: String,
    /// The trees and chain tip; the events stay on disk.
    pub ledger: LogIndex,
    /// where each event's line starts (big-endian), as a position in the
    /// log: see [`EventFiles`]
    offsets: Spill<8>,
    /// events.jsonl, and the events archived from it
    events: std::sync::Arc<EventFiles>,
    /// where the events end (the position of the next event)
    events_len: u64,
    /// how much of each other file has been read (for [`Store::refresh`])
    taken: HashMap<&'static str, u64>,
    /// chain tip at each size a checkpoint covers (for verify-store)
    tips_at: HashMap<usize, Hash>,
    seq_anomalies: Vec<SeqAnomaly>,
    checkpoints: Vec<StoredCheckpoint>,
    cosigs: Vec<StoredCosig>,
    anchors: Vec<StoredAnchor>,
    c2sp: Option<LogSigner>,
    c2sp_checkpoints: Vec<StoredC2sp>,
    tracker: Tracker,
    /// the decoys every event is compared with, each with its commitment
    decoys: Vec<(Hash, Decoy)>,
    /// what is wrong with decoys.json, compared with the log
    decoy_notes: Vec<String>,
    /// when a (decoy, host) was last reported
    touched: HashMap<(String, HostId), u64>,
    /// touches whose alert is not logged yet
    owed: std::collections::BTreeMap<(String, HostId), OwedAlert>,
    /// touches nobody has been told about yet
    alerts: Vec<String>,
    /// what the admission rules said when the store was opened
    replay_problems: Vec<String>,
    /// agent signatures of the first events not checked at opening, because
    /// the log's [`Replayed`] note covers them
    unchecked: usize,
    torn: Vec<String>,
    /// while a batch is open: how long events.jsonl was when it began
    batch: Option<u64>,
    /// why the store must be opened again before it is written to
    broken: Option<String>,
    /// the writer's saved index (`index/`), kept up to date; `None` for a
    /// reader, which never writes there
    index: Option<PathBuf>,
    /// tile roots already in the saved index's files
    tiles_saved: usize,
    /// events the saved index covered when the store was opened: they were
    /// not read again ([`Store::verify`] reads them)
    from_snapshot: usize,
    /// events the saved index covers now
    saved_at: usize,
    /// a checkpoint saves the index once this many events are new
    save_every: usize,
    _lock: Option<Lock>,
}

/// A writer closed normally saves its index, so the next opening reads
/// nothing again (not after a failed batch, nor with a batch open).
impl Drop for Store {
    fn drop(&mut self) {
        if self.ledger.size() != self.saved_at {
            let _ = self.save_snapshot();
        }
    }
}

fn read_record(ev: &EventFiles, offsets: &Spill<8>, i: usize) -> Result<Record, String> {
    if i >= offsets.len() {
        return Err(format!("no event {i}"));
    }
    let offset = u64::from_be_bytes(offsets.get(i)?);
    let line = ev.read_line_at(offset, MAX_LINE)?;
    serde_json::from_str(&line).map_err(|e| format!("event {i}: {e}"))
}

fn stored_digest(
    ev: &EventFiles,
    offsets: &Spill<8>,
    vault: &Vault,
    sealing_from: Option<usize>,
    i: usize,
) -> Option<Hash> {
    digest_of(vault, sealing_from, i, &read_record(ev, offsets, i).ok()?)
}

/// The digest of logged event `i` as the agent sent it (a re-send of it is
/// recognised by it); `None` for one whose key is erased.
fn digest_of(vault: &Vault, sealing_from: Option<usize>, i: usize, r: &Record) -> Option<Hash> {
    let e: Event = (&r.event).into();
    if !sealed_slot(sealing_from, i, &e) {
        return Some(event_digest(&e, r.auth.as_ref()));
    }
    match read_sealed(vault, &e) {
        Read::Opened(p, a) => Some(event_digest(&p, a.as_ref())),
        _ => None,
    }
}

/// Is event `e`, at index `i`, stored sealed in a log that seals after
/// index `from`? All but the log's own events and agents' key
/// announcements, which it must read.
fn sealed_slot(from: Option<usize>, i: usize, e: &Event) -> bool {
    from.is_some_and(|f| i > f) && crate::envelope::sealable(e)
}

/// A stored event that is sealed, as the admission rules see it.
enum Read {
    /// the event as the agent sent it, and its signature
    Opened(Event, Option<WireAuth>),
    /// its key (named) is erased: the event without its payload, and the
    /// epoch it was signed in (the signature cannot be checked any more)
    Erased(Event, Option<WireAuth>, String),
    /// what is wrong
    Unreadable(String),
}

fn read_sealed(vault: &Vault, e: &Event) -> Read {
    let bare = |payload: String| Event {
        payload,
        ..e.clone()
    };
    match vault.open(e) {
        Ok(Opened::Open { payload, auth }) => Read::Opened(bare(payload), auth),
        Ok(Opened::NoKey { erased: true, key }) => {
            let epoch = crate::sealed::envelope(&e.payload)
                .ok()
                .and_then(|v| v.epoch);
            let auth = epoch.map(|epoch| WireAuth {
                epoch,
                sig: String::new(),
                mldsa44: None,
            });
            Read::Erased(bare(String::new()), auth, key)
        }
        Ok(Opened::NoKey { key, erased: false }) => Read::Unreadable(format!(
            "its key {key} is not in {} and was not erased: the payload cannot be read",
            crate::sealed::VAULT
        )),
        Err(err) => Read::Unreadable(format!("sealed payload: {err}")),
    }
}

/// The admission rules over stored event `i` (`e` as the log holds it):
/// a sealed one is judged as the agent sent it, opened. Returns what is
/// wrong, and the event as sent (without its payload if that cannot be read).
fn judge(
    tracker: &mut Tracker,
    vault: &Vault,
    i: usize,
    e: &Event,
    auth: Option<&WireAuth>,
    check_sig: bool,
    stored: &dyn Fn(usize) -> Option<Hash>,
) -> (Vec<String>, Event) {
    if !sealed_slot(tracker.sealing_from, i, e) {
        let problem = tracker.replay(i, e, auth, check_sig, stored, None);
        return (problem.into_iter().collect(), e.clone());
    }
    let mut problems = Vec::new();
    if auth.is_some() {
        problems.push(format!(
            "event {i}: sealed, but its signature is stored outside its envelope"
        ));
    }
    let (plain, auth, check_sig) = match read_sealed(vault, e) {
        Read::Opened(p, a) => (p, a, check_sig),
        // the log's checkpoints covered it; its signature is gone
        Read::Erased(p, a, key) => {
            // sealed after its key's erasure was logged: not by this log
            if let Some(at) = tracker.erased.get(&key) {
                problems.push(format!(
                    "event {i}: sealed with key {key}, whose erasure was logged before it \
                     (event {at})"
                ));
            }
            (p, a, false)
        }
        Read::Unreadable(why) => {
            problems.push(format!("event {i}: {why}"));
            let epoch = crate::sealed::envelope(&e.payload)
                .ok()
                .and_then(|v| v.epoch);
            let a = epoch.map(|epoch| WireAuth {
                epoch,
                sig: String::new(),
                mldsa44: None,
            });
            (
                Event {
                    payload: String::new(),
                    ..e.clone()
                },
                a,
                false,
            )
        }
    };
    problems.extend(tracker.replay(i, &plain, auth.as_ref(), check_sig, stored, Some(e)));
    (problems, plain)
}

/// What [`Store::events_opened`] shows of an event's payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payload<'a> {
    /// stored as it is
    Plain,
    /// stored sealed as `sealed` (what the log's tree holds), opened
    Opened { sealed: &'a str },
    /// stored sealed as `sealed`, its key erased: the payload is gone
    Erased { sealed: &'a str },
}

/// What [`Store::archive`] moved: events `first..end`, `bytes` of
/// events.jsonl, now in `file`.
#[derive(Debug)]
pub struct Archived {
    pub first: usize,
    pub end: usize,
    pub file: PathBuf,
    pub bytes: u64,
}

impl Store {
    const KEYS: &'static str = "keys.json";
    const PUBLIC: &'static str = "public.json";
    const NEXT_KEYS: &'static str = "keys.next.json";
    const EVENTS: &'static str = crate::events::LIVE;
    const CHECKPOINTS: &'static str = "checkpoints.jsonl";
    const COSIGS: &'static str = "cosigs.jsonl";
    const ANCHORS: &'static str = "anchors.jsonl";
    const REPLAYED: &'static str = "replayed.json";
    /// the saved index (see [`SnapshotIn`])
    const INDEX: &'static str = "index";
    const SNAPSHOT: &'static str = "snapshot.json";
    /// Events after which a checkpoint saves the index again: opening reads
    /// at most about this many (about a second's work); saving costs some
    /// 60 ms on a SATA SSD, mostly syncing files.
    const SAVE_EVERY: usize = 65_536;
    const OFFSETS: &'static str = "offsets";
    const SEEN_BLOCKS: &'static str = "seen.blocks";
    const SEEN_DIR: &'static str = "seen.dir";
    const DECOYS: &'static str = "decoys.json";
    const C2SP_KEYS: &'static str = "c2sp.json";
    const C2SP_CHECKPOINTS: &'static str = "c2sp-checkpoints.jsonl";

    /// Create a new store with fresh random keys. Refuses to touch an
    /// existing store.
    pub fn init(dir: &Path) -> Result<(), String> {
        Self::init_keys(dir, None)
    }

    /// Like [`init`](Self::init), but the Ed25519 key is generated inside a
    /// PKCS#11 token (label `key` in token `token`) and never leaves it.
    pub fn init_with_pkcs11(
        dir: &Path,
        module: &str,
        token: &str,
        key: &str,
    ) -> Result<(), String> {
        Self::init_keys(dir, Some((module, token, key)))
    }

    fn init_keys(dir: &Path, hsm: Option<(&str, &str, &str)>) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if dir.join(Self::KEYS).exists() {
            return Err(format!("{} already contains a store", dir.display()));
        }
        KeysFile::generate(hsm)?.write_new(&dir.join(Self::KEYS))?;
        let (signer, _) = KeysFile::load(&dir.join(Self::KEYS))?;
        PublicKeys::of(&signer, None).save(&dir.join(Self::PUBLIC))
    }

    /// The store's directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// How many events the log holds.
    pub fn size(&self) -> u64 {
        self.ledger.size() as u64
    }

    /// Every sequence-number anomaly (gap, repeat, step back), oldest first.
    pub fn seq_anomalies(&self) -> &[crate::SeqAnomaly] {
        &self.seq_anomalies
    }

    /// Events `from..` up to the size this store was opened or refreshed
    /// at, in order, each checked against the log's leaf: an event changed
    /// on disk is an error, never handed on.
    pub fn events_from(&self, from: usize, f: impl FnMut(usize, &Event)) -> Result<(), String> {
        self.events_between(from, self.ledger.size(), f)
    }

    /// [`Store::events_from`], stopping before event `end` (or at the size
    /// the store was opened or refreshed at, if that is sooner).
    pub fn events_between(
        &self,
        from: usize,
        end: usize,
        mut f: impl FnMut(usize, &Event),
    ) -> Result<(), String> {
        let size = self.ledger.size().min(end);
        if from >= size {
            return Ok(());
        }
        let mut i = from;
        let start = u64::from_be_bytes(self.offsets.get(from)?);
        // reading stops at `size`: the callback's error ends it, and this
        // flag says that error was the stop
        let mut stopped = false;
        let read = self.events.for_each_from(start, MAX_LINE, |_, l| {
            if i == size {
                stopped = true; // later events, or written since this store was opened
                return Err(String::new());
            }
            let rec: Record =
                serde_json::from_str(l).map_err(|e| format!("{} event {i}: {e}", Self::EVENTS))?;
            let e = Event::from(&rec.event);
            if e.leaf_hash() != self.ledger.try_leaf(i)? {
                return Err(format!(
                    "event {i} in {} is not the event the log holds there (changed after it \
                     was logged?): run verify-store",
                    Self::EVENTS
                ));
            }
            f(i, &e);
            i += 1;
            Ok(())
        });
        if !stopped {
            read?;
        }
        if i < size {
            return Err(format!("{} ends before event {i}", Self::EVENTS));
        }
        Ok(())
    }

    /// [`Store::events_between`], each payload opened: a sealed one shown
    /// as the agent sent it, or (its key erased) empty. An event whose key
    /// is missing, without having been erased, is an error.
    pub fn events_opened(
        &self,
        from: usize,
        end: usize,
        mut f: impl FnMut(usize, &Event, Payload<'_>),
    ) -> Result<(), String> {
        let sealing = self.tracker.sealing_from;
        let mut failed = None;
        self.events_between(from, end, |i, e| {
            if failed.is_some() {
                return;
            }
            if !sealed_slot(sealing, i, e) {
                return f(i, e, Payload::Plain);
            }
            match read_sealed(&self.vault, e) {
                Read::Opened(p, _) => f(i, &p, Payload::Opened { sealed: &e.payload }),
                Read::Erased(p, ..) => f(i, &p, Payload::Erased { sealed: &e.payload }),
                Read::Unreadable(why) => failed = Some(format!("event {i}: {why}")),
            }
        })?;
        failed.map_or(Ok(()), Err)
    }

    /// How many bytes events.jsonl holds.
    pub fn stored_bytes(&self) -> u64 {
        self.events_len
    }

    /// Where the log's Ed25519 key lives, for messages.
    pub fn key_location(&self) -> String {
        self.key_location.clone()
    }

    /// Open a store. `write` takes the directory lock and repairs a final
    /// line cut off by a crash (and logs that it did). Without `write` the
    /// secret files are not read: the keys come from `public.json` (a
    /// store last written by an older version has none and needs `keys.json`).
    pub fn open(dir: &Path, write: bool) -> Result<Store, String> {
        let lock = if write {
            let lock = Lock::acquire(dir)?;
            Self::not_a_standby_copy(dir)?;
            Some(lock)
        } else {
            None
        };
        Self::open_with(dir, lock, true, None)
    }

    /// A standby's copy is written to only once promoted: it may hold a
    /// copy received whole but not applied yet, and it has not been
    /// verified. Its folder for copies is the mark, which only
    /// [`crate::standby::promote`] removes, last.
    fn not_a_standby_copy(dir: &Path) -> Result<(), String> {
        if dir.join(crate::standby::STAGING).is_dir() {
            return Err(format!(
                "{} is a standby's copy, not promoted: run `mnz-ingest promote --store {}` \
                 first (only once its server is gone for good)",
                dir.display(),
                dir.display()
            ));
        }
        Ok(())
    }

    /// [`Store::open`] for writing a standby's copy, for
    /// [`crate::standby::promote`] only.
    pub(crate) fn open_promoting(dir: &Path) -> Result<Store, String> {
        let lock = Lock::acquire(dir)?;
        Self::open_with(dir, Some(lock), true, None)
    }

    /// [`Store::open`] for writing, with `hook` seeing every checkpoint
    /// before it is written (see [`Store::set_before_publishing`]) from the
    /// start: opening itself signs one when it finishes a key rotation.
    pub fn open_publishing(dir: &Path, hook: BeforePublishing) -> Result<Store, String> {
        let lock = Lock::acquire(dir)?;
        Self::not_a_standby_copy(dir)?;
        let hook = std::sync::Arc::new(std::sync::Mutex::new(hook));
        Self::open_with(dir, Some(lock), true, Some(hook))
    }

    /// Open the store again from its files, keeping its lock: after a
    /// failed batch, the only way to go on.
    pub fn reopen(&mut self) -> Result<(), String> {
        // the old store, dropped once the new one is open, must not save
        // over the files the new one has taken on
        self.index = None;
        let lock = match self._lock.take() {
            Some(l) => l,
            None => Lock::acquire(&self.dir)?,
        };
        // the hook stays with this store if opening fails
        let hook = self.before_publishing.clone();
        *self = Self::open_with(&self.dir.clone(), Some(lock), true, hook)?;
        Ok(())
    }

    /// Begin a batch: events are written as usual but synced to disk only by
    /// [`commit_batch`](Self::commit_batch), all at once. Tell no sender that
    /// its event was accepted before then. If a write fails, the whole batch
    /// is removed from the file, and the store must be opened again.
    pub fn begin_batch(&mut self) -> Result<(), String> {
        self.usable()?;
        if self.batch.is_some() {
            return Err("a batch is open already".into());
        }
        self.batch = Some(self.events_len);
        Ok(())
    }

    /// Make the batch's events durable with one sync.
    pub fn commit_batch(&mut self) -> Result<(), String> {
        self.usable()?;
        let start = self.batch.take().ok_or("no batch is open")?;
        sync_file(&self.events.live_path()).map_err(|e| self.fail_batch(start, e))
    }

    /// Remove a failed batch from the file; the store stops taking writes.
    fn fail_batch(&mut self, start: u64, why: String) -> String {
        let undo = (self.events.base())
            .and_then(|base| truncate_to(&self.events.live_path(), start - base));
        let why = match undo {
            Ok(()) => format!("{why}; the batch was removed"),
            Err(u) => format!("{why}; removing the batch failed too: {u}"),
        };
        self.broken = Some(why.clone());
        why
    }

    fn usable(&self) -> Result<(), String> {
        match &self.broken {
            Some(why) => Err(format!("the store must be opened again: {why}")),
            None => Ok(()),
        }
    }

    /// `use_index`: start from the saved index, if it checks out.
    fn open_with(
        dir: &Path,
        lock: Option<Lock>,
        use_index: bool,
        before_publishing: Option<Hook>,
    ) -> Result<Store, String> {
        let write = lock.is_some();
        let (signer, key_location, c2sp, public) = match PublicKeys::load(&dir.join(Self::PUBLIC))?
        {
            Some(public) if !write => (None, "not read".to_string(), None, public),
            readable => {
                let keys = dir.join(Self::KEYS);
                let gone = matches!(std::fs::metadata(&keys),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound);
                // a store is there (not a mistyped --store), without its key
                if gone && (readable.is_some() || dir.join(Self::CHECKPOINTS).exists()) {
                    let still = if readable.is_some() {
                        "this store can still be read, checked and proven from, but it "
                    } else {
                        "this store "
                    };
                    return Err(format!(
                        "{}: the log's signing key is missing: {still}cannot take events \
                         or sign checkpoints. Put keys.json back from its offline backup \
                         (it cannot be made again); if it is lost for good, see \
                         FAILURE-CASES.md",
                        keys.display()
                    ));
                }
                let (signer, at) = KeysFile::load(&keys)?;
                let c2sp = match dir.join(Self::C2SP_KEYS) {
                    p if p.exists() => Some(C2spKeysFile::load(&p)?),
                    _ => None,
                };
                let public = PublicKeys::of(&signer, c2sp.as_ref().map(LogSigner::vkeys));
                (Some(signer), at, c2sp, public)
            }
        };
        if write {
            EventFiles::recover(dir)?;
        }
        let events = std::sync::Arc::new(EventFiles::load(dir)?);
        let mut taken = HashMap::new();
        let mut torn = Vec::new();
        let mut read = |name: &'static str| -> Result<Vec<String>, String> {
            let path = dir.join(name);
            let l = read_lines(&path, MAX_LINE)?;
            taken.insert(name, l.complete_len);
            if l.torn_bytes > 0 {
                if write {
                    truncate_to(&path, l.complete_len)?;
                }
                torn.push(format!(
                    "{name}: incomplete final line of {} bytes{}",
                    l.torn_bytes,
                    if write { " removed" } else { "" }
                ));
            }
            Ok(l.lines)
        };
        // Checkpoints first, then events: a writer appends events before the
        // checkpoint that covers them, so a concurrent reader never sees a
        // checkpoint for events it has not read.
        let c2_lines = read(Self::C2SP_CHECKPOINTS)?;
        let an_lines = read(Self::ANCHORS)?;
        let cs_lines = read(Self::COSIGS)?;
        let cp_lines = read(Self::CHECKPOINTS)?;

        let parse =
            |name: &str, i: usize, e: serde_json::Error| format!("{name} line {}: {e}", i + 1);
        let mut s = Store {
            dir: dir.to_path_buf(),
            signer,
            public,
            key_location,
            taken,
            ledger: LogIndex::on_disk(dir),
            offsets: Spill::on_disk(dir).unwrap_or_default(),
            events: events.clone(),
            events_len: 0,
            tips_at: HashMap::new(),
            seq_anomalies: Vec::new(),
            checkpoints: Vec::new(),
            cosigs: Vec::new(),
            anchors: Vec::new(),
            c2sp,
            c2sp_checkpoints: Vec::new(),
            tracker: Tracker::on_disk(dir),
            decoys: Vec::new(),
            decoy_notes: Vec::new(),
            touched: HashMap::new(),
            owed: Default::default(),
            alerts: Vec::new(),
            replay_problems: Vec::new(),
            unchecked: 0,
            torn,
            batch: None,
            broken: None,
            index: None,
            tiles_saved: 0,
            from_snapshot: 0,
            saved_at: 0,
            save_every: Self::SAVE_EVERY,
            _lock: lock,
            before_publishing,
            vault: Vault::new(dir),
            #[cfg(test)]
            clock: None,
        };
        for (i, l) in cp_lines.iter().enumerate() {
            s.checkpoints
                .push(serde_json::from_str(l).map_err(|e| parse(Self::CHECKPOINTS, i, e))?);
        }
        // events last, streamed: only the index stays in memory. The chain
        // tip is kept at every size a checkpoint covers.
        let want: std::collections::HashSet<usize> = s
            .checkpoints
            .iter()
            .filter_map(|c| usize::try_from(c.checkpoint.size).ok())
            .collect();
        if want.contains(&0) {
            s.tips_at.insert(0, genesis_tip());
        }
        // decoys are secrets too: whoever only reads may not be let at them
        let decoys = dir.join(Self::DECOYS);
        let denied = !write
            && std::fs::File::open(&decoys)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        let loaded = if denied {
            Vec::new()
        } else {
            decoy::load(&decoys)?
        };
        for d in loaded {
            s.decoys.push((d.commitment()?, d));
        }
        let restored = use_index && s.restore_snapshot(write).is_ok();
        let (complete, torn_bytes) = if restored {
            // only what was logged after the saved index
            let n = s.ledger.size();
            if want.contains(&n) {
                s.tips_at.insert(n, s.ledger.chain_tip());
            }
            events.for_each_from(s.events_len, MAX_LINE, |offset, l| {
                let i = s.offsets.len();
                let rec: Record = serde_json::from_str(l).map_err(|e| parse(Self::EVENTS, i, e))?;
                s.replay(i, rec, offset, true);
                if want.contains(&s.ledger.size()) {
                    s.tips_at.insert(s.ledger.size(), s.ledger.chain_tip());
                }
                Ok(())
            })?
        } else {
            // not a step without every archived file
            events.all_here()?;
            s.empty_indexes(write)?;
            let mut note = s.replayed();
            loop {
                let covered = note.map_or(0, |(n, _)| n);
                let mut differs = false;
                let read = events.for_each_from(0, MAX_LINE, |offset, l| {
                    let i = s.offsets.len();
                    let rec: Record =
                        serde_json::from_str(l).map_err(|e| parse(Self::EVENTS, i, e))?;
                    s.replay(i, rec, offset, i >= covered);
                    if want.contains(&s.ledger.size()) {
                        s.tips_at.insert(s.ledger.size(), s.ledger.chain_tip());
                    }
                    if note
                        .is_some_and(|(n, root)| n == i + 1 && s.ledger.try_root_at(n) != Ok(root))
                    {
                        differs = true;
                        return Err("not the events the note covers".into());
                    }
                    Ok(())
                });
                if differs || (read.is_ok() && s.ledger.size() < covered) {
                    // not the events the note is about: check everything
                    note = None;
                    s.empty_indexes(write)?;
                    s.tips_at.retain(|n, _| *n == 0);
                    s.seq_anomalies.clear();
                    s.replay_problems.clear();
                    s.touched.clear();
                    s.owed.clear();
                    continue;
                }
                s.unchecked = covered;
                break read?;
            }
        };
        s.events_len = complete;
        if torn_bytes > 0 {
            if write {
                truncate_to(&events.live_path(), complete - events.base()?)?;
            }
            s.torn.push(format!(
                "{}: incomplete final line of {torn_bytes} bytes{}",
                Self::EVENTS,
                if write { " removed" } else { "" }
            ));
        }
        s.check_decoys();
        for (i, l) in cs_lines.iter().enumerate() {
            s.cosigs
                .push(serde_json::from_str(l).map_err(|e| parse(Self::COSIGS, i, e))?);
        }
        for (i, l) in c2_lines.iter().enumerate() {
            s.c2sp_checkpoints
                .push(serde_json::from_str(l).map_err(|e| parse(Self::C2SP_CHECKPOINTS, i, e))?);
        }
        for (i, l) in an_lines.iter().enumerate() {
            s.anchors
                .push(serde_json::from_str(l).map_err(|e| parse(Self::ANCHORS, i, e))?);
        }
        if write {
            for t in s.torn.clone() {
                s.append_ledger_event(
                    EV_TORN_WRITE,
                    "warn",
                    &serde_json::json!({ "detail": t }).to_string(),
                )?;
            }
            s.log_owed_alerts()?;
            s.finish_erasures()?;
            s.finish_rotation()?;
            s.publish_keys()?;
            if !restored || s.ledger.size() > s.from_snapshot {
                // not being able to only costs time at the next opening
                let _ = s.save_snapshot();
            }
        }
        Ok(s)
    }

    /// Keep `public.json` in step with the secret files. A public key that
    /// does not belong to the secret one means that one of the two files was
    /// replaced: refuse to go on rather than pick one.
    fn publish_keys(&mut self) -> Result<(), String> {
        let path = self.dir.join(Self::PUBLIC);
        if let Some(p) = PublicKeys::load(&path)? {
            let clash = |what: &str| {
                format!(
                    "public.json does not match {what}: one of them was replaced \
                     (restore the right one, or delete public.json if {what} is right)"
                )
            };
            if p.key_id() != self.key_id() {
                return Err(clash(Self::KEYS));
            }
            match (&p.c2sp, &self.public.c2sp) {
                (Some(a), Some(b)) if a != b => return Err(clash(Self::C2SP_KEYS)),
                // c2sp.json is gone; verify still knows the keys
                (Some(a), None) => self.public.c2sp = Some(a.clone()),
                _ => {}
            }
            if p == self.public {
                return Ok(());
            }
        }
        self.public.save(&path)
    }

    /// Take in what was logged since this store was opened for reading, at a
    /// cost that depends on what is new, not on the size of the log. New
    /// decoys are not taken in. After an error, open the store again.
    pub fn refresh(&mut self) -> Result<(), String> {
        if let Some(p) = PublicKeys::load(&self.dir.join(Self::PUBLIC))? {
            self.public = p;
        }
        // the same order as in `open`, for the same reason
        let c2: Vec<StoredC2sp> = self.new_lines(Self::C2SP_CHECKPOINTS)?;
        let anchors: Vec<StoredAnchor> = self.new_lines(Self::ANCHORS)?;
        let cosigs: Vec<StoredCosig> = self.new_lines(Self::COSIGS)?;
        let checkpoints: Vec<StoredCheckpoint> = self.new_lines(Self::CHECKPOINTS)?;
        let want: std::collections::HashSet<usize> = checkpoints
            .iter()
            .filter_map(|c| usize::try_from(c.checkpoint.size).ok())
            .collect();
        if want.contains(&self.ledger.size()) {
            self.tips_at
                .insert(self.ledger.size(), self.ledger.chain_tip());
        }
        let events = self.events.clone();
        let (end, _) = events.for_each_from(self.events_len, MAX_LINE, |offset, l| {
            let i = self.ledger.size();
            let rec: Record =
                serde_json::from_str(l).map_err(|e| format!("{} event {i}: {e}", Self::EVENTS))?;
            self.replay(i, rec, offset, true);
            if want.contains(&self.ledger.size()) {
                self.tips_at
                    .insert(self.ledger.size(), self.ledger.chain_tip());
            }
            Ok(())
        })?;
        self.events_len = end;
        // these are still the files that were opened, not others in their place
        if let Some(c) = checkpoints.last() {
            let n = usize::try_from(c.checkpoint.size).map_err(|_| "size overflow")?;
            if n > self.ledger.size() || to_hex(&self.ledger.try_root_at(n)?) != c.checkpoint.root {
                return Err("the new checkpoint is not over the events read before it".into());
            }
        }
        self.c2sp_checkpoints.extend(c2);
        self.anchors.extend(anchors);
        self.cosigs.extend(cosigs);
        self.checkpoints.extend(checkpoints);
        Ok(())
    }

    /// The complete lines added to a file since it was last read.
    fn new_lines<T: serde::de::DeserializeOwned>(
        &mut self,
        name: &'static str,
    ) -> Result<Vec<T>, String> {
        let from = self.taken.get(name).copied().unwrap_or(0);
        let mut out = Vec::new();
        let (end, _) = for_each_line_from(&self.dir.join(name), from, MAX_LINE, |at, l| {
            out.push(serde_json::from_str(l).map_err(|e| format!("{name} at byte {at}: {e}"))?);
            Ok(())
        })?;
        self.taken.insert(name, end);
        Ok(out)
    }

    /// The signing keys; only a store opened for writing has them.
    fn signer(&self) -> Result<&HybridCheckpointSigner, String> {
        self.signer
            .as_ref()
            .ok_or_else(|| "open the store for writing to sign".into())
    }

    /// Complete a key rotation interrupted by a crash (`keys.next.json`
    /// present). If the rotation was logged, the old key signs its handover
    /// checkpoint (if it has not yet) and the new key takes over. If it was
    /// not logged, the new key was never used or published: it is removed.
    fn finish_rotation(&mut self) -> Result<(), String> {
        let next_path = self.dir.join(Self::NEXT_KEYS);
        if !next_path.exists() {
            return Ok(());
        }
        let (next, location) = KeysFile::load(&next_path)?;
        let logged = self
            .tracker
            .rotations
            .last()
            .map(|(_, w)| w.to_rotation())
            .transpose()?
            .filter(|r| r.new_key_id() == next.key_id());
        let Some(r) = logged else {
            std::fs::remove_file(&next_path)
                .map_err(|e| format!("{}: {e}", next_path.display()))?;
            crate::fsutil::sync_parent(&next_path);
            return Ok(());
        };
        if r.old_key_id() != self.key_id() {
            return Err("keys.next.json: the logged rotation does not start from keys.json".into());
        }
        if !self
            .checkpoints
            .iter()
            .any(|c| c.checkpoint.counter == r.handover_counter)
        {
            self.checkpoint()?;
        }
        self.promote(next, location)
    }

    /// Make the successor key the log key: `keys.next.json` replaces
    /// `keys.json` in one rename (the old seeds are gone with it).
    fn promote(&mut self, next: HybridCheckpointSigner, location: String) -> Result<(), String> {
        let from = self.dir.join(Self::NEXT_KEYS);
        let to = self.dir.join(Self::KEYS);
        // the public half first: after a crash in between, this is done again
        let public = PublicKeys::of(&next, self.public.c2sp.clone());
        public.save(&self.dir.join(Self::PUBLIC))?;
        std::fs::rename(&from, &to).map_err(|e| format!("{}: {e}", to.display()))?;
        crate::fsutil::sync_parent(&to);
        self.signer = Some(next);
        self.public = public;
        self.key_location = location;
        self.note_replayed(); // the old key's note no longer counts
        let _ = self.save_snapshot(); // nor its saved index
        Ok(())
    }

    /// The [`Replayed`] note, if it is this log's: size and root. Anything
    /// wrong with it only means that everything is checked again.
    fn replayed(&self) -> Option<(usize, Hash)> {
        let text = std::fs::read(self.dir.join(Self::REPLAYED)).ok()?;
        let r: Replayed = serde_json::from_slice(&text).ok()?;
        let (root, sig) = (hash32(&r.root).ok()?, from_hex(&r.mldsa_sig).ok()?);
        let ok = r.version == 1
            && r.size > 0
            && verify_replayed(&self.public.mldsa, r.size, &root, &sig);
        ok.then_some((usize::try_from(r.size).ok()?, root))
    }

    /// Write the [`Replayed`] note for everything logged so far, unless an
    /// event failed the admission rules. The events it covers were checked
    /// when they were submitted, when the store was opened, or before the
    /// previous note. Not being able to write it only costs time later.
    fn note_replayed(&self) {
        if !self.replay_problems.is_empty() {
            return;
        }
        let size = self.ledger.size() as u64;
        let Ok(root) = self.ledger.try_root_at(self.ledger.size()) else {
            return;
        };
        let _ = self
            .signer()
            .and_then(|s| s.sign_replayed(size, &root))
            .and_then(|sig| {
                let note = Replayed {
                    version: 1,
                    size,
                    root: to_hex(&root),
                    mldsa_sig: to_hex(&sig),
                };
                let text = serde_json::to_string(&note).map_err(|e| e.to_string())?;
                atomic_write(&self.dir.join(Self::REPLAYED), text.as_bytes(), false)
            });
    }

    /// Empty indexes for a full replay: the writer's saved index, made
    /// anew (the old saved index is removed first, and its files are
    /// replaced, not emptied, so readers using them are not disturbed), or
    /// a reader's scratch files.
    fn empty_indexes(&mut self, write: bool) -> Result<(), String> {
        if !write {
            self.ledger = LogIndex::on_disk(&self.dir);
            self.offsets = Spill::on_disk(&self.dir).unwrap_or_default();
            self.tracker = Tracker::on_disk(&self.dir);
            return Ok(());
        }
        let d = self.dir.join(Self::INDEX);
        std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        match std::fs::remove_file(d.join(Self::SNAPSHOT)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}: {e}", d.join(Self::SNAPSHOT).display()))
            }
            _ => {}
        }
        self.ledger = LogIndex::create(&d)?;
        self.offsets = Spill::create(&d.join(Self::OFFSETS))?;
        self.tracker = Tracker {
            seen: Seen::create(&d.join(Self::SEEN_BLOCKS), &d.join(Self::SEEN_DIR))?,
            ..Tracker::default()
        };
        self.tiles_saved = 0;
        self.index = Some(d);
        Ok(())
    }

    /// Save the index for what is logged now (see [`SnapshotIn`]): the
    /// writer's files are synced, then the signed snapshot replaces the old
    /// one. Not while a batch is open, nor while a decoy alert is owed
    /// (what the decoys found is not kept in the saved index, which every
    /// reader may read). A failure only costs time at the next opening: the
    /// old snapshot still describes a prefix of the files.
    fn save_snapshot(&mut self) -> Result<(), String> {
        let Some(dir) = self.index.clone() else {
            return Ok(());
        };
        if self.batch.is_some() || self.broken.is_some() || !self.owed.is_empty() {
            return Ok(());
        }
        let size = self.ledger.size();
        self.tiles_saved = self.ledger.save(&dir, self.tiles_saved)?;
        if self.offsets.save()? != size {
            return Err("the offsets do not match the tree".into());
        }
        let mut tips_at: Vec<(usize, Hash)> = self.tips_at.iter().map(|(n, t)| (*n, *t)).collect();
        tips_at.sort_unstable();
        let mut touched: Vec<_> = self.touched.iter().collect();
        touched.sort_unstable();
        let body = serde_json::to_string(&SnapshotOut {
            version: 1,
            size,
            events_len: self.events_len,
            tip: self.ledger.chain_tip(),
            root: self.ledger.try_root_at(size)?,
            rfc6962_root: self.ledger.try_rfc6962_root_at(size)?,
            tracker: &self.tracker,
            seen: self.tracker.seen.save()?,
            tips_at,
            seq_anomalies: &self.seq_anomalies,
            replay_problems: &self.replay_problems,
            touched,
        })
        .map_err(|e| e.to_string())?;
        let sig = self.signer()?.sign_snapshot(&sha3(&[body.as_bytes()]))?;
        let file = serde_json::to_string(&SnapshotFile {
            version: 1,
            body,
            mldsa_sig: to_hex(&sig),
        })
        .map_err(|e| e.to_string())?;
        atomic_write(&dir.join(Self::SNAPSHOT), file.as_bytes(), false)?;
        self.saved_at = size;
        Ok(())
    }

    /// Take the state from the saved index, if it is signed by this log's
    /// key, its files hold what it says (its roots cover every tile and
    /// root read), and events.jsonl still holds its last event where it
    /// says. Otherwise nothing is taken and the log is read in full.
    fn restore_snapshot(&mut self, write: bool) -> Result<(), String> {
        let d = self.dir.join(Self::INDEX);
        let text = std::fs::read(d.join(Self::SNAPSHOT)).map_err(|e| e.to_string())?;
        let f: SnapshotFile = serde_json::from_slice(&text).map_err(|e| e.to_string())?;
        let sig = from_hex(&f.mldsa_sig)?;
        if f.version != 1 || !verify_snapshot(&self.public.mldsa, &sha3(&[f.body.as_bytes()]), &sig)
        {
            return Err("the saved index is not signed by this log's key".into());
        }
        let sn: SnapshotIn = serde_json::from_str(&f.body).map_err(|e| e.to_string())?;
        let ev_len = self.events.end()?;
        if sn.version != 1 || ev_len < sn.events_len {
            return Err("events.jsonl is shorter than the saved index".into());
        }
        let scratch = self.dir.clone();
        let ledger = LogIndex::restore(&d, sn.size, sn.tip, write, &scratch)?;
        if ledger.try_root_at(sn.size)? != sn.root
            || ledger.try_rfc6962_root_at(sn.size)? != sn.rfc6962_root
        {
            return Err("the saved index's trees do not match its roots".into());
        }
        let offsets = Spill::restore(&d.join(Self::OFFSETS), sn.size, write, &scratch)?;
        let seen = Seen::restore(
            &d.join(Self::SEEN_BLOCKS),
            &d.join(Self::SEEN_DIR),
            sn.seen,
            write,
            &scratch,
        )?;
        if let Some(last) = sn.size.checked_sub(1) {
            let at = u64::from_be_bytes(offsets.get(last)?);
            let line = self.events.read_line_at(at, MAX_LINE)?;
            let rec: Record = serde_json::from_str(&line).map_err(|e| e.to_string())?;
            if at + line.len() as u64 + 1 != sn.events_len
                || Event::from(&rec.event).leaf_hash() != ledger.try_leaf(last)?
            {
                return Err("events.jsonl does not hold the saved index's last event".into());
            }
        } else if sn.events_len != 0 {
            return Err("an empty saved index past the start of events.jsonl".into());
        }
        self.ledger = ledger;
        self.offsets = offsets;
        self.tracker = sn.tracker;
        self.tracker.seen = seen;
        self.tips_at = sn.tips_at.into_iter().collect();
        self.seq_anomalies = sn.seq_anomalies;
        self.replay_problems = sn.replay_problems;
        self.touched = sn.touched.into_iter().collect();
        self.events_len = sn.events_len;
        self.tiles_saved = sn.size / crate::spill::CHUNK;
        self.from_snapshot = sn.size;
        self.saved_at = sn.size;
        self.unchecked = sn.size;
        self.index = write.then_some(d);
        Ok(())
    }

    /// What the admission rules say about every stored event, with every
    /// agent signature checked.
    fn admission_problems(&self) -> Vec<String> {
        if self.unchecked == 0 {
            return self.replay_problems.clone();
        }
        let (mut tracker, mut i, mut out) = (Tracker::on_disk(&self.dir), 0, Vec::new());
        let (events, offsets, vault) = (&self.events, &self.offsets, &self.vault);
        let read = self.events.for_each_from(0, MAX_LINE, |_, l| {
            if i < self.ledger.size() {
                let rec: Record = serde_json::from_str(l).map_err(|e| e.to_string())?;
                let e: Event = (&rec.event).into();
                let sealing = tracker.sealing_from;
                let stored = |j: usize| stored_digest(events, offsets, vault, sealing, j);
                let (problems, _) =
                    judge(&mut tracker, vault, i, &e, rec.auth.as_ref(), true, &stored);
                out.extend(problems);
                i += 1;
            }
            Ok(())
        });
        if read.is_err() || i < self.ledger.size() {
            out.push(format!(
                "{} changed while it was being verified",
                Self::EVENTS
            ));
        }
        out
    }

    /// Rotate the log key. The old key and a new one (fresh seeds, or with
    /// `hsm` a new key inside that PKCS#11 token) both sign a
    /// [`KeyRotation`]; it is logged; the old key signs one last checkpoint
    /// covering it; then the new key replaces the old one in `keys.json`.
    /// A crash at any point is completed (or undone, if nothing was logged
    /// yet) the next time the store is opened for writing.
    pub fn rotate_key(&mut self, hsm: Option<(&str, &str, &str)>) -> Result<KeyRotation, String> {
        if self._lock.is_none() {
            return Err("open the store for writing to rotate its key".into());
        }
        let next_path = self.dir.join(Self::NEXT_KEYS);
        if next_path.exists() {
            return Err("a key rotation is already in progress".into());
        }
        self.may_log(EV_KEY_ROTATED)?;
        let handover = match self.checkpoints.last() {
            Some(c) => c
                .checkpoint
                .counter
                .checked_add(1)
                .ok_or("checkpoint counter exhausted")?,
            None => 1,
        };
        if self.schedule().key_at(handover) != self.key_id() {
            return Err("keys.json does not hold the log key in force".into());
        }
        KeysFile::generate(hsm)?.write_new(&next_path)?;
        let prepared = KeysFile::load(&next_path).and_then(|(next, location)| {
            let r = self.signer()?.sign_rotation(&next, handover)?;
            Ok((next, location, r))
        });
        let (next, location, r) = match prepared {
            Ok(x) => x,
            Err(e) => {
                // nothing was logged: the new key was never used
                let _ = std::fs::remove_file(&next_path);
                return Err(e);
            }
        };
        let payload = serde_json::to_string(&WireKeyRotation::from_rotation(&r))
            .map_err(|e| e.to_string())?;
        self.append_ledger_event(EV_KEY_ROTATED, "warn", &payload)?;
        self.checkpoint()?;
        self.promote(next, location)?;
        Ok(r)
    }

    /// Which key must sign each checkpoint: the first key, then each
    /// logged successor after its handover.
    pub fn schedule(&self) -> KeySchedule {
        self.tracker
            .schedule
            .clone()
            .unwrap_or_else(|| KeySchedule::new(self.key_id()))
    }

    /// Every logged key rotation, oldest first.
    pub fn key_rotations(&self) -> Vec<WireKeyRotation> {
        self.tracker
            .rotations
            .iter()
            .map(|(_, w)| w.clone())
            .collect()
    }

    /// Re-run the admission rules over a stored record.
    fn replay(&mut self, i: usize, rec: Record, offset: u64, check_sig: bool) {
        let e: Event = (&rec.event).into();
        let sealing = self.tracker.sealing_from;
        let (events, offsets, vault) = (&self.events, &self.offsets, &self.vault);
        let stored = |j: usize| stored_digest(events, offsets, vault, sealing, j);
        let (problems, plain) = judge(
            &mut self.tracker,
            vault,
            i,
            &e,
            rec.auth.as_ref(),
            check_sig,
            &stored,
        );
        self.replay_problems.extend(problems);
        self.index_event(&e, &plain, offset);
    }

    /// Add an event (already on disk at `offset`, as `stored`) to the
    /// in-memory index; `plain` is it as the agent sent it.
    fn index_event(&mut self, stored: &Event, plain: &Event, offset: u64) {
        let i = self.ledger.size();
        if let Some(a) = self.tracker.seq.check(i, plain) {
            self.seq_anomalies.push(a);
        }
        self.ledger.append(stored);
        self.offsets.push(offset.to_be_bytes());
        self.offsets.spill();
        self.watch_decoys(i, plain);
    }

    /// Logged event `i`, read back from events.jsonl.
    /// It must be the event the log's tree holds: an event changed on disk
    /// after it was logged is an error, never served.
    fn read_record(&self, i: usize) -> Result<Record, String> {
        let r = read_record(&self.events, &self.offsets, i)?;
        if Event::from(&r.event).leaf_hash() != self.ledger.try_leaf(i)? {
            return Err(format!(
                "event {i} in {} is not the event the log holds there (changed after it was \
                 logged?): run verify-store",
                Self::EVENTS
            ));
        }
        Ok(r)
    }

    /// Digest of logged event `i` as stored (for re-send detection), only
    /// if it is the event the log's tree holds: a changed one never
    /// vouches for a re-send (which is then judged as a replay).
    fn stored_digest(&self, i: usize) -> Option<Hash> {
        let r = self.read_record(i).ok()?;
        digest_of(&self.vault, self.tracker.sealing_from, i, &r)
    }

    fn write_record(&mut self, rec: Record) -> Result<(), String> {
        self.usable()?;
        let plain: Event = (&rec.event).into();
        let i = self.ledger.size();
        let rec = if sealed_slot(self.tracker.sealing_from, i, &plain) {
            let payload = self.vault.seal(&plain, rec.auth.as_ref())?;
            Record {
                event: WireEvent::from(&Event {
                    payload,
                    ..plain.clone()
                }),
                auth: None,
            }
        } else {
            rec
        };
        let line = serde_json::to_string(&rec).map_err(|e| e.to_string())?;
        let path = self.events.live_path();
        let live_len = self.events_len - self.events.base()?;
        if let Err(e) = append_line_with(&path, Some(live_len), &line, self.batch.is_none()) {
            return Err(match self.batch.take() {
                Some(start) => self.fail_batch(start, e),
                None => e,
            });
        }
        let offset = self.events_len;
        self.events_len += line.len() as u64 + 1;
        let e: Event = (&rec.event).into();
        if e.tenant_id == LEDGER_ID {
            self.tracker.apply_ledger_event(&e, i)?;
        } else {
            self.tracker.apply(&e, rec.auth.as_ref(), true, i);
        }
        self.index_event(&e, &plain, offset);
        Ok(())
    }

    fn append_ledger_event(
        &mut self,
        typ: &str,
        severity: &str,
        payload: &str,
    ) -> Result<(), String> {
        let now = now_secs();
        let e = Event {
            version: 1,
            tenant_id: LEDGER_ID.into(),
            host_id: LEDGER_ID.into(),
            seq_no: self.tracker.ledger_seq,
            agent_time: now,
            ingest_time: now,
            event_type: typ.into(),
            severity: severity.into(),
            payload: payload.into(),
        };
        // refused before it is written: a roster's approval comes first
        self.tracker.authorize(&e, self.ledger.size())?;
        self.write_record(Record {
            event: WireEvent::from(&e),
            auth: None,
        })
    }

    /// Offer one submitted line (a JSON [`Submission`]). I/O errors are
    /// `Err`; a refused event is `Ok(Outcome::Rejected)` and is logged.
    pub fn submit(&mut self, line: &str, require_auth: bool) -> Result<Outcome, String> {
        self.submit_with(line, require_auth, &|_| Ok(()))
    }

    /// Like [`Store::submit`], with an extra admission check supplied by the
    /// caller (network ingest uses it to bind events to the client
    /// certificate's identity). A refusal is logged like any other.
    pub fn submit_with(
        &mut self,
        line: &str,
        require_auth: bool,
        check: &dyn Fn(&Submission) -> Result<(), String>,
    ) -> Result<Outcome, String> {
        self.usable()?;
        let parsed = if line.len() > MAX_LINE {
            Err(format!("line longer than {MAX_LINE} bytes"))
        } else {
            serde_json::from_str::<Submission>(line)
                .map_err(|e| format!("malformed submission: {e}"))
        };
        // from a touch whose alert could not be written
        self.log_owed_alerts()?;
        let (verdict, who) = match &parsed {
            Ok(sub) => {
                let e = sub.event(self.now());
                let v = match check(sub) {
                    Err(r) => Verdict::Reject(r),
                    Ok(()) => self
                        .tracker
                        .judge(&e, sub.auth.as_ref(), require_auth, true, &|j| {
                            self.stored_digest(j)
                        }),
                };
                if let Verdict::Accept { .. } = v {
                    self.write_record(Record {
                        event: WireEvent::from(&e),
                        auth: sub.auth.clone(),
                    })?;
                    self.log_owed_alerts()?;
                }
                (
                    v,
                    Some((sub.tenant_id.clone(), sub.host_id.clone(), sub.seq_no)),
                )
            }
            Err(r) => (Verdict::Reject(r.clone()), None),
        };
        Ok(match verdict {
            Verdict::Accept { gap } => Outcome::Accepted { gap },
            Verdict::AlreadyLogged => Outcome::AlreadyLogged,
            Verdict::Reject(reason) => {
                let digest: Hash = Sha3_256::digest(line.as_bytes()).into();
                // char-based cut: reasons can quote attacker-supplied text, and
                // String::truncate panics inside a multi-byte character
                let reason_short: String = reason.chars().take(300).collect();
                let mut p = serde_json::json!({
                    "reason": reason_short,
                    "line_sha3": to_hex(&digest),
                });
                if let Some((t, h, s)) = who {
                    let cut = |x: String| x.chars().take(MAX_ID).collect::<String>();
                    p["tenant"] = cut(t).into();
                    p["host"] = cut(h).into();
                    p["seq"] = s.into();
                }
                self.append_ledger_event(EV_REJECTED, "warn", &p.to_string())?;
                Outcome::Rejected(reason)
            }
        })
    }

    /// Compare decoys.json with the log. Only decoys the log has a
    /// commitment to are watched: an alert for any other proves nothing.
    fn check_decoys(&mut self) {
        let (logged, notes) = (&self.tracker.decoys, &mut self.decoy_notes);
        self.decoys.retain(|(c, d)| {
            let why = match logged.get(&d.id) {
                Some(l) if l == c => return true,
                Some(_) => "was changed after it was logged",
                // a crash between writing the file and the log
                None => "is not in the log",
            };
            notes.push(format!("decoy {} {why}: not watched", d.id));
            false
        });
        for id in logged.keys() {
            if !self.decoys.iter().any(|(_, d)| d.id == *id) {
                notes.push(format!(
                    "decoy {id} is in the log but not watched: {} was changed, or is not at hand",
                    Self::DECOYS
                ));
            }
        }
        notes.sort();
    }

    /// The decoys being watched.
    pub fn decoys(&self) -> Vec<&Decoy> {
        self.decoys.iter().map(|(_, d)| d).collect()
    }

    /// Decoys that should be watched but are not, and why.
    pub fn decoy_notes(&self) -> &[String] {
        &self.decoy_notes
    }

    /// Make a decoy and watch it from now on. Returns it and the text to
    /// plant, which is not shown again.
    pub fn new_decoy(
        &mut self,
        kind: Kind,
        label: &str,
        value: Option<&str>,
    ) -> Result<(Decoy, String), String> {
        if self.decoys.len() >= MAX_DECOYS {
            return Err(format!("there are {MAX_DECOYS} decoys already"));
        }
        self.may_log(EV_DECOY_REGISTERED)?;
        let (d, plant) = Decoy::new(kind, label, value)?;
        let c = d.commitment()?;
        let p = serde_json::to_string(&DecoyRegisteredPayload {
            decoy: d.id.clone(),
            commitment: to_hex(&c),
        })
        .map_err(|e| e.to_string())?;
        // the file first: a commitment nobody can open would be no use
        let mut all = self.decoys();
        all.push(&d);
        decoy::save(&self.dir.join(Self::DECOYS), &all)?;
        self.append_ledger_event(EV_DECOY_REGISTERED, "info", &p)?;
        self.decoys.push((c, d.clone()));
        Ok((d, plant))
    }

    /// Take event `i` into account, when it is written and when the log is
    /// read again: a mention of a decoy is owed an alert, unless the last one
    /// for this decoy and host is recent; an alert settles it.
    fn watch_decoys(&mut self, i: usize, e: &Event) {
        if e.tenant_id == LEDGER_ID {
            if e.event_type == EV_DECOY_TOUCHED {
                if let Ok(p) = serde_json::from_str::<DecoyTouchedPayload>(&e.payload) {
                    let key = (p.decoy, (p.tenant, p.host));
                    self.owed.remove(&key);
                    self.touched.insert(key, e.ingest_time);
                }
            }
            return;
        }
        if self.decoys.is_empty() {
            return;
        }
        let forms = decoy::forms(&e.payload);
        for (c, d) in &self.decoys {
            // only from when it was made
            if self.tracker.decoys.get(&d.id) != Some(c) || !d.found_in_any(&forms) {
                continue;
            }
            let key = (d.id.clone(), (e.tenant_id.clone(), e.host_id.clone()));
            let last = self.touched.get(&key);
            if last.is_some_and(|t| e.ingest_time.abs_diff(*t) < TOUCH_QUIET_SECS) {
                continue;
            }
            self.owed.entry(key).or_insert_with(|| OwedAlert {
                log: DecoyTouchedPayload {
                    decoy: d.id.clone(),
                    event: i,
                    tenant: e.tenant_id.clone(),
                    host: e.host_id.clone(),
                    seq: e.seq_no,
                },
                name: d.to_string(),
                told: false,
            });
        }
    }

    /// Tell the operator and log the alerts still owed. One that cannot be
    /// written stays owed, also across a restart.
    fn log_owed_alerts(&mut self) -> Result<(), String> {
        for a in self.owed.values_mut().filter(|a| !a.told) {
            a.told = true;
            self.alerts.push(format!(
                "DECOY TOUCHED: {}: event {} from {}/{}",
                a.name, a.log.event, a.log.tenant, a.log.host
            ));
        }
        while let Some(a) = self.owed.values().next() {
            let p = serde_json::to_string(&a.log).map_err(|e| e.to_string())?;
            // settles it, through `watch_decoys`
            self.append_ledger_event(EV_DECOY_TOUCHED, "critical", &p)?;
        }
        Ok(())
    }

    /// Touches since the last call, for the operator (never for the sender).
    pub fn take_alerts(&mut self) -> Vec<String> {
        std::mem::take(&mut self.alerts)
    }

    /// Every mention of a watched decoy in the whole log, by decoy and host;
    /// for decoys no longer watched, the alerts the log holds.
    pub fn decoy_touches(&self) -> Result<Vec<DecoyTouches>, String> {
        let mut found = std::collections::BTreeMap::<(String, HostId), DecoyTouches>::new();
        let mut add = |id: &str, name: String, tenant: &str, host: &str, event: usize| {
            found
                .entry((id.into(), (tenant.into(), host.into())))
                .or_insert_with(|| DecoyTouches {
                    decoy: name,
                    tenant_id: tenant.into(),
                    host_id: host.into(),
                    events: 0,
                    first: event,
                })
                .events += 1;
        };
        // events whose key is erased: their payload is gone, so a touch in
        // one is known only from the alert the log holds for it
        let mut erased = std::collections::BTreeSet::new();
        self.events_opened(0, usize::MAX, |i, e, p| {
            if e.tenant_id == LEDGER_ID {
                if e.event_type == EV_DECOY_TOUCHED {
                    if let Ok(p) = serde_json::from_str::<DecoyTouchedPayload>(&e.payload) {
                        match self.decoys.iter().find(|(_, d)| d.id == p.decoy) {
                            None => {
                                let name = format!("{} (not watched any more)", p.decoy);
                                add(&p.decoy, name, &p.tenant, &p.host, p.event);
                            }
                            Some((_, d)) if erased.contains(&p.event) => {
                                add(&d.id, d.to_string(), &p.tenant, &p.host, p.event);
                            }
                            Some(_) => {}
                        }
                    }
                }
                return;
            }
            if let Payload::Erased { .. } = p {
                erased.insert(i);
                return;
            }
            let forms = decoy::forms(&e.payload);
            for (_, d) in &self.decoys {
                if d.found_in_any(&forms) {
                    add(&d.id, d.to_string(), &e.tenant_id, &e.host_id, i);
                }
            }
        })?;
        Ok(found.into_values().collect())
    }

    /// Read the events from disk, up to the size this store was opened at.
    fn for_each_event(&self, mut f: impl FnMut(usize, &Event)) -> Result<(), String> {
        let mut i = 0;
        self.events.for_each_from(0, MAX_LINE, |_, l| {
            if i == self.ledger.size() {
                return Ok(()); // written since this store was opened
            }
            let rec: Record =
                serde_json::from_str(l).map_err(|e| format!("{} event {i}: {e}", Self::EVENTS))?;
            f(i, &(&rec.event).into());
            i += 1;
            Ok(())
        })?;
        Ok(())
    }

    /// Move the events before the newest `keep` into a finished file in
    /// `archive/` (one more each time), so events.jsonl holds only the
    /// newer ones. Nothing is deleted, and nothing changes for proofs,
    /// checkpoints and new events: the saved index, saved first, covers the
    /// archived events. The archived file may then be moved elsewhere; it
    /// is needed again only to read its events, to verify the whole log,
    /// and to open without the saved index. `None` if no event is old
    /// enough.
    pub fn archive(&mut self, keep: usize) -> Result<Option<Archived>, String> {
        if self._lock.is_none() {
            return Err("open the store for writing to archive events".into());
        }
        self.usable()?;
        if self.batch.is_some() {
            return Err("a batch is open".into());
        }
        let size = self.ledger.size();
        let first = usize::try_from(self.events.archived()?).map_err(|_| "size overflow")?;
        let end = size.saturating_sub(keep);
        if end <= first {
            return Ok(None);
        }
        self.save_snapshot()?;
        if self.saved_at != size || self.index.is_none() {
            return Err(
                "the index could not be saved now (decoy alerts waiting to be \
                        logged?): nothing was archived; try again"
                    .into(),
            );
        }
        let cut = if end == size {
            self.events_len
        } else {
            u64::from_be_bytes(self.offsets.get(end)?)
        };
        let (file, bytes) = self.events.archive(first as u64, end as u64, cut)?;
        Ok(Some(Archived {
            first,
            end,
            file,
            bytes,
        }))
    }

    /// Make a gzip copy of each archived file not yet compressed, beside
    /// it, and check it holds the same bytes. Changes nothing the store
    /// uses, and needs no lock. How many were made.
    pub fn prepare_compressed(dir: &Path) -> Result<usize, String> {
        crate::events::prepare_compressed(dir)
    }

    /// Put the copies [`Store::prepare_compressed`] made in the place of
    /// their originals, and remove those. Only the writer.
    pub fn compress_archive(&mut self) -> Result<Compressed, String> {
        if self._lock.is_none() {
            return Err("open the store for writing to compress archived events".into());
        }
        self.usable()?;
        let (files, before, after) = self.events.commit_compressed()?;
        Ok(Compressed {
            files,
            before,
            after,
        })
    }

    /// Enrol a host and its epoch-0 public key (from `mnz-agent init`):
    /// Ed25519 hex, or `ED25519+MLDSA44` hex for a hybrid agent.
    pub fn register_host(&mut self, tenant: &str, host: &str, key: &str) -> Result<(), String> {
        check_id("tenant", tenant)?;
        check_id("host", host)?;
        let (pk, mldsa44) = host_key(key)?;
        parse_key_payload(
            &serde_json::json!({ "epoch": 1, "ed25519": to_hex(&pk) }).to_string(),
            0,
        )?;
        if self
            .tracker
            .hosts
            .contains_key(&(tenant.to_string(), host.to_string()))
        {
            return Err(format!(
                "host {tenant}/{host} is already registered; to give it a new key \
                 (its agent state was lost or stolen), revoke it first: \
                 mnz-ledger revoke-host --tenant {tenant} --host {host} --reason TEXT"
            ));
        }
        if self.tracker.keys_used.contains(&pk) {
            return Err(
                "this agent key was already enrolled once; make a new one (mnz-agent init)".into(),
            );
        }
        let p = serde_json::to_string(&HostRegisteredPayload {
            tenant: tenant.into(),
            host: host.into(),
            ed25519: to_hex(&pk),
            mldsa44,
        })
        .map_err(|e| e.to_string())?;
        self.append_ledger_event(EV_HOST_REGISTERED, "info", &p)
    }

    /// Revoke a host's enrolment (its key is compromised, or the host is
    /// retired). The revocation is itself a logged, checkpointed event; from
    /// then on the host's events are refused. Enrol it again with a NEW key
    /// (`register_host`) to resume.
    pub fn revoke_host(&mut self, tenant: &str, host: &str, reason: &str) -> Result<(), String> {
        if reason.is_empty() || reason.chars().count() > 300 || reason.chars().any(char::is_control)
        {
            return Err("reason must be 1..=300 printable characters".into());
        }
        if !self
            .tracker
            .hosts
            .contains_key(&(tenant.to_string(), host.to_string()))
        {
            return Err(format!("host {tenant}/{host} is not enrolled"));
        }
        let p = serde_json::to_string(&HostRevokedPayload {
            tenant: tenant.into(),
            host: host.into(),
            reason: reason.into(),
        })
        .map_err(|e| e.to_string())?;
        self.append_ledger_event(EV_HOST_REVOKED, "warn", &p)
    }

    /// The id of this log: its first log key's id. Proposals name it, so an
    /// approval for one log does nothing on another.
    pub fn log_id(&self) -> Hash {
        self.schedule().first()
    }

    /// The roster of named administrators in force, if one was set.
    pub fn admin_roster(&self) -> Option<&Roster> {
        self.tracker.roster.as_ref()
    }

    /// Every admin action the log records, oldest first, with the people
    /// who approved it.
    pub fn admin_actions(&self) -> &[AdminAction] {
        &self.tracker.admin_log
    }

    /// Log an approved action, after checking it against the roster in
    /// force. The action itself is then up to the caller
    /// ([`crate::admin::apply`]); if it logs an event, that must be the
    /// next one.
    pub fn approve_admin(&mut self, signed: &Signed) -> Result<Checked, String> {
        if self._lock.is_none() {
            return Err("open the store for writing to apply an approved action".into());
        }
        let c = crate::approval::check(
            self.tracker.roster.as_ref(),
            Some(&self.log_id()),
            &self.tracker.nonces,
            now_secs(),
            signed,
        )?;
        // a sealed decoy's opening holds its secrets: never logged
        let logged = Signed {
            opening: None,
            ..signed.clone()
        };
        let payload = serde_json::to_string(&logged).map_err(|e| e.to_string())?;
        if payload.len() > MAX_PAYLOAD {
            return Err(format!(
                "the approved proposal is {} bytes; at most {MAX_PAYLOAD} fit in the log \
                 (fewer approvals, or a smaller roster change)",
                payload.len()
            ));
        }
        self.append_ledger_event(EV_ADMIN_APPROVED, "info", &payload)?;
        Ok(c)
    }

    /// May `tenant`/`host` join now? Without a roster, any valid token
    /// will do; with one, its token must have been approved.
    pub fn may_join(&self, tenant: &str, host: &str, now: u64) -> Result<(), String> {
        if self.tracker.roster.is_none() {
            return Ok(());
        }
        match self
            .tracker
            .joins
            .get(&(tenant.to_string(), host.to_string()))
        {
            Some((until, _)) if now <= *until => Ok(()),
            _ => Err(format!(
                "joining {tenant}/{host} was not approved: with a roster, its join token \
                 must be approved (join-token --propose)"
            )),
        }
    }

    /// Would an event of type `typ` be allowed next? For actions that
    /// prepare files before they log it.
    fn may_log(&self, typ: &str) -> Result<(), String> {
        let e = Event {
            version: 1,
            tenant_id: LEDGER_ID.into(),
            host_id: LEDGER_ID.into(),
            seq_no: self.tracker.ledger_seq,
            agent_time: 0,
            ingest_time: 0,
            event_type: typ.into(),
            severity: String::new(),
            payload: String::new(),
        };
        self.tracker.authorize(&e, self.ledger.size()).map(|_| ())
    }

    /// Is `tenant`/`host` enrolled now (registered, and not revoked since)?
    pub fn is_enrolled(&self, tenant: &str, host: &str) -> bool {
        self.tracker
            .hosts
            .contains_key(&(tenant.to_string(), host.to_string()))
    }

    /// Which enrolment of `tenant`/`host` is current: the log index of its
    /// registration; `None` if it is not enrolled. 0 for a host enrolled
    /// before this was kept.
    pub fn enrolment(&self, tenant: &str, host: &str) -> Option<u64> {
        let k = (tenant.to_string(), host.to_string());
        self.tracker
            .hosts
            .contains_key(&k)
            .then(|| self.tracker.enrolment.get(&k).copied().unwrap_or(0))
    }

    /// Hosts whose enrolment is revoked.
    pub fn revoked_hosts(&self) -> Vec<(String, String)> {
        let mut v: Vec<_> = self.tracker.revoked.iter().cloned().collect();
        v.sort();
        v
    }

    pub fn key_id(&self) -> Hash {
        self.public.key_id()
    }

    /// The log's public keys, in the form auditors pin (`log_keys` in a trust policy).
    pub fn public_keys(&self) -> (Hash, WireTrustedKeys) {
        (
            self.key_id(),
            WireTrustedKeys {
                ed25519: Some(to_hex(&self.public.ed25519)),
                mldsa: Some(to_hex(&self.public.mldsa)),
            },
        )
    }

    /// Every timestamp anchor stored, in the order added.
    pub fn anchors(&self) -> &[StoredAnchor] {
        &self.anchors
    }

    pub fn checkpoints(&self) -> &[StoredCheckpoint] {
        &self.checkpoints
    }

    /// Have `f` see each new checkpoint before it is written here (a
    /// standby copy gets it first, see [`crate::standby`]): if `f` fails,
    /// the checkpoint is not written.
    pub fn set_before_publishing(&mut self, f: Option<BeforePublishing>) {
        self.before_publishing = f.map(|f| std::sync::Arc::new(std::sync::Mutex::new(f)));
    }

    /// The time events are logged at now.
    fn now(&self) -> u64 {
        #[cfg(test)]
        if let Some(t) = self.clock {
            return t;
        }
        now_secs()
    }

    /// From now on, store each event's payload sealed (see
    /// [`crate::sealed`]). Returns the index of the first sealed event.
    /// There is no going back.
    pub fn seal_records(&mut self) -> Result<usize, String> {
        if let Some(at) = self.tracker.sealing_from {
            return Err(format!("this store seals already, from event {}", at + 1));
        }
        self.may_log(EV_SEALING)?;
        let p = serde_json::json!({
            "cipher": "XChaCha20-Poly1305",
            "keys": "one per tenant, host and UTC day",
        });
        self.append_ledger_event(EV_SEALING, "info", &p.to_string())?;
        Ok(self.ledger.size())
    }

    /// Whether this store seals, and from which event on.
    pub fn sealing_from(&self) -> Option<usize> {
        self.tracker.sealing_from.map(|at| at + 1)
    }

    /// Erase what `tenant`/`host` logged on the days (UTC) before `before`
    /// (`YYYY-MM-DD`, at most today): log which keys go, then destroy them.
    /// Their events stay in the log, their payloads unreadable by anyone.
    pub fn erase(
        &mut self,
        tenant: &str,
        host: &str,
        before: &str,
    ) -> Result<Vec<crate::sealed::KeyInfo>, String> {
        if self.tracker.sealing_from.is_none() {
            return Err(
                "this store does not seal its records (seal-records): nothing in it can be erased"
                    .into(),
            );
        }
        let end = crate::sealed::day_of(before)?;
        if end > self.now() / crate::sealed::DAY {
            return Err(format!(
                "{before} is after today: only days that are over are erased"
            ));
        }
        let (keys, _) = self.vault.keys()?;
        let gone: Vec<_> = keys
            .into_iter()
            .filter(|k| k.tenant == tenant && k.host == host && k.day < end)
            .collect();
        if gone.is_empty() {
            return Err(format!(
                "{tenant}/{host} has no key for a day before {before}"
            ));
        }
        let p = ErasedPayload {
            tenant: tenant.into(),
            host: host.into(),
            before: before.into(),
            keys: gone
                .iter()
                .map(|k| ErasedKey {
                    id: k.id.clone(),
                    day: k.day,
                })
                .collect(),
        };
        let p = serde_json::to_string(&p).map_err(|e| e.to_string())?;
        // logged first: after a crash in between, opening finishes it. With a
        // roster this is refused unless exactly this erasure was approved.
        self.append_ledger_event(EV_ERASED, "warn", &p)?;
        let ids: Vec<String> = gone.iter().map(|k| k.id.clone()).collect();
        self.vault.erase(&ids)?;
        Ok(gone)
    }

    /// Destroy the keys whose erasure is logged and that are still there
    /// (a crash came between).
    fn finish_erasures(&mut self) -> Result<(), String> {
        // from the log's list, without reading what is left of the files
        let ids: Vec<String> = self.tracker.erased.keys().cloned().collect();
        self.vault.erase(&ids)
    }

    /// For tests: log events at time `t` from now on.
    #[cfg(test)]
    pub(crate) fn set_clock(&mut self, t: u64) {
        self.clock = Some(t);
    }

    /// This store, a standby's copy, takes over from its primary: log that
    /// (`ledger.promoted`) and sign a checkpoint over it.
    pub fn take_over(&mut self) -> Result<StoredCheckpoint, String> {
        let p = serde_json::json!({
            "events": self.ledger.size(),
            "last_checkpoint": self.checkpoints.last().map(|c| c.checkpoint.counter),
        });
        self.append_ledger_event(EV_PROMOTED, "warn", &p.to_string())?;
        self.checkpoint()
    }

    /// Sign a new checkpoint over everything logged so far. The counter is
    /// one more than the last, the time never goes backwards, and the new
    /// checkpoint must pass `check_progression` against the previous one.
    pub fn checkpoint(&mut self) -> Result<StoredCheckpoint, String> {
        self.usable()?;
        if self.batch.is_some() {
            return Err("a batch is open: commit it before signing a checkpoint".into());
        }
        let prev: Option<Checkpoint> = match self.checkpoints.last() {
            Some(sc) => Some(sc.verified()?.checkpoint),
            None => None,
        };
        let counter = prev
            .as_ref()
            .map_or(Some(1), |p| p.counter.checked_add(1))
            .ok_or("checkpoint counter exhausted")?;
        let ts = prev
            .as_ref()
            .map_or(now_secs(), |p| p.timestamp.max(now_secs()));
        let schedule = self.schedule();
        if schedule.key_at(counter) != self.key_id() {
            return Err(format!(
                "checkpoint {counter} must be signed by key {}, but keys.json holds {}: \
                 a key rotation is unfinished (open the store for writing to finish it)",
                to_hex(&schedule.key_at(counter)),
                to_hex(&self.key_id())
            ));
        }
        let signed = self
            .signer()?
            .try_sign(self.ledger.try_checkpoint_hybrid(counter, ts)?)
            .map_err(|e| format!("signing with the {} failed: {e}", self.key_location))?;
        if let Some(p) = &prev {
            let size = usize::try_from(p.size).map_err(|_| "size overflow")?;
            if size > self.ledger.size() {
                return Err("the store is shorter than its last checkpoint (truncated?)".into());
            }
            check_progression_with(
                &schedule,
                p,
                &signed.checkpoint,
                &self
                    .ledger
                    .try_consistency_proof_between(size, self.ledger.size())?,
            )
            .map_err(|e| format!("refusing to sign: {e:?} against the previous checkpoint"))?;
        }
        // the C2SP copy is signed before anything is written, so a signing
        // failure (e.g. an unreachable token) leaves no half-done checkpoint
        let c2 = match &self.c2sp {
            Some(log) => {
                let n = usize::try_from(signed.checkpoint.size).map_err(|_| "size overflow")?;
                let root = self.ledger.try_rfc6962_root_at(n)?;
                let note = log
                    .sign(signed.checkpoint.size, root, ts)
                    .map_err(|e| format!("signing the C2SP checkpoint failed: {e}"))?;
                Some(StoredC2sp { counter, note })
            }
            None => None,
        };
        let sc = StoredCheckpoint::from_hybrid(&signed);
        let line = serde_json::to_string(&sc).map_err(|e| e.to_string())?;
        let c2_line = match &c2 {
            Some(c2) => Some(serde_json::to_string(c2).map_err(|e| e.to_string())?),
            None => None,
        };
        if let Some(f) = &self.before_publishing {
            let mut f = f.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let with_nl = |l: &str| [l.as_bytes(), b"\n"].concat();
            let (a, b) = (with_nl(&line), c2_line.as_deref().map(with_nl));
            let mut lines = vec![(Self::CHECKPOINTS, a.as_slice())];
            if let Some(b) = &b {
                lines.push((Self::C2SP_CHECKPOINTS, b.as_slice()));
            }
            (*f)(&lines).map_err(|e| format!("checkpoint {counter} not signed: {e}"))?;
        }
        append_line(&self.dir.join(Self::CHECKPOINTS), &line)?;
        if let Ok(n) = usize::try_from(sc.checkpoint.size) {
            if n == self.ledger.size() {
                self.tips_at.insert(n, self.ledger.chain_tip());
            }
        }
        self.checkpoints.push(sc.clone());
        if let (Some(c2), Some(line)) = (c2, c2_line) {
            append_line(&self.dir.join(Self::C2SP_CHECKPOINTS), &line)?;
            self.c2sp_checkpoints.push(c2);
        }
        self.note_replayed();
        if self.ledger.size() - self.saved_at >= self.save_every {
            let _ = self.save_snapshot();
        }
        Ok(sc)
    }

    /// Give the log a C2SP identity: `origin` (its name in C2SP checkpoints,
    /// e.g. `example.com/log`) and fresh keys in `c2sp.json`. From the next
    /// checkpoint on, every checkpoint is also signed as a C2SP note. With
    /// `hsm`, the Ed25519 key is generated inside that PKCS#11 token.
    /// Refuses if the log already has one. Returns the two vkeys.
    pub fn c2sp_init(
        dir: &Path,
        origin: &str,
        hsm: Option<(&str, &str, &str)>,
    ) -> Result<[Vkey; 2], String> {
        if !dir.join(Self::KEYS).exists() {
            return Err(format!("{} is not a store (run init first)", dir.display()));
        }
        // the writer lock: a running mnz-ingest would not pick the new keys up
        let _lock = Lock::acquire(dir).map_err(|e| format!("{e} (stop mnz-ingest first)"))?;
        let path = dir.join(Self::C2SP_KEYS);
        let public = PublicKeys::load(&dir.join(Self::PUBLIC))?;
        if path.exists() || public.as_ref().is_some_and(|p| p.c2sp.is_some()) {
            return Err(format!("{} already has a C2SP identity", dir.display()));
        }
        C2spKeysFile::generate(origin, hsm)?.write_new(&path)?;
        let vkeys = C2spKeysFile::load(&path)?.vkeys();
        if let Some(mut p) = public {
            p.c2sp = Some(vkeys.clone());
            p.save(&dir.join(Self::PUBLIC))?;
        }
        Ok(vkeys)
    }

    /// The log's C2SP verifier keys (Ed25519 log key, ML-DSA-44 cosigner
    /// key), if it has a C2SP identity.
    pub fn c2sp_vkeys(&self) -> Option<[Vkey; 2]> {
        self.public.c2sp.clone()
    }

    /// RFC 6962 consistency proof between two sizes of this log's C2SP
    /// tree, for a C2SP witness (`old` <= `new` <= the number of entries).
    pub fn c2sp_consistency_proof(&self, old: u64, new: u64) -> Result<Vec<Hash>, String> {
        let entries = self.ledger.size();
        let (Ok(m), Ok(n)) = (usize::try_from(old), usize::try_from(new)) else {
            return Err("tree size out of range".into());
        };
        if m > n || n > entries {
            return Err(format!(
                "no consistency proof from size {old} to {new}: the log has {entries} entries"
            ));
        }
        self.ledger.try_rfc6962_consistency_proof(m, n)
    }

    /// Every C2SP checkpoint, oldest first.
    pub fn c2sp_checkpoints(&self) -> &[StoredC2sp] {
        &self.c2sp_checkpoints
    }

    /// Every tile and entry bundle of c2sp.org/tlog-tiles for the trees of
    /// these sizes, each path once: the full tiles of the largest, and the
    /// partial tiles of each. The same files as [`c2sp::tlog_tiles`] for
    /// each size, but Merkle tiles come from the stored tree levels (level
    /// L holds the tree's level 8L) and entry bundles from one pass over
    /// events.jsonl, so memory does not grow with the log.
    fn each_tile(
        &self,
        sizes: &[usize],
        f: &mut dyn FnMut(String, Vec<u8>) -> Result<(), String>,
    ) -> Result<(), String> {
        use c2sp::{tile_path, MAX_ENTRY, TILE_WIDTH as W};
        let Some(&max) = sizes.iter().max() else {
            return Ok(());
        };
        if max > self.ledger.size() {
            return Err(format!(
                "tree size {max} but only {} entries",
                self.ledger.size()
            ));
        }
        // Merkle tiles
        for level in 0u8.. {
            let shift = 8 * u32::from(level);
            let Some(count) = max.checked_shr(shift).filter(|&c| c > 0) else {
                break;
            };
            let nodes = |from: usize, to: usize| {
                self.ledger
                    .rfc6962_nodes(shift as usize, from, to)
                    .map(|h| h.concat())
            };
            for n in 0..count / W {
                f(
                    tile_path(Some(level), n as u64, W),
                    nodes(n * W, (n + 1) * W)?,
                )?;
            }
            let partial: std::collections::BTreeSet<usize> = sizes
                .iter()
                .map(|s| s >> shift)
                .filter(|c| !c.is_multiple_of(W))
                .collect();
            for c in partial {
                let n = c / W;
                f(tile_path(Some(level), n as u64, c % W), nodes(n * W, c)?)?;
            }
        }
        // entry bundles, in one pass: emitted at each full bundle and at
        // each size that ends inside one
        let want: std::collections::HashSet<usize> = sizes.iter().copied().collect();
        let mut bundle = Vec::new();
        let mut i = 0usize;
        self.events.for_each_from(0, MAX_LINE, |_, line| {
            if i >= max {
                return Ok(());
            }
            let rec: Record = serde_json::from_str(line).map_err(|e| format!("event {i}: {e}"))?;
            let entry = Event::from(&rec.event).canonical();
            if entry.len() > MAX_ENTRY {
                return Err(format!("entry {i} is longer than {MAX_ENTRY} bytes"));
            }
            bundle.extend_from_slice(&(entry.len() as u16).to_be_bytes());
            bundle.extend_from_slice(&entry);
            i += 1;
            let n = ((i - 1) / W) as u64;
            if i.is_multiple_of(W) {
                f(tile_path(None, n, W), std::mem::take(&mut bundle))?;
            } else if want.contains(&i) {
                f(tile_path(None, n, i % W), bundle.clone())?;
            }
            Ok(())
        })?;
        if i < max {
            return Err(format!("events.jsonl holds {i} events, the tree {max}"));
        }
        Ok(())
    }

    /// Publish the log as C2SP tlog-tiles under `out`: `checkpoint` (the
    /// latest C2SP checkpoint), every tile and entry bundle, and the partial
    /// tiles of every C2SP checkpoint size. Serve `out` with any static web
    /// server. Refuses, changing nothing, if the store does not verify, if a
    /// tile already in `out` has different contents (tiles are immutable),
    /// or if `out/checkpoint` is from another log or a tree this one does
    /// not extend. Returns (files written, files already up to date).
    pub fn c2sp_export(&self, out: &Path) -> Result<(usize, usize), String> {
        let latest = self
            .c2sp_checkpoints
            .last()
            .ok_or("no C2SP checkpoints yet (c2sp-init, then checkpoint)")?;
        let vkeys = self.c2sp_vkeys().ok_or("this store has no C2SP identity")?;
        let problems = self.verify().problems;
        if !problems.is_empty() {
            return Err(format!(
                "refusing to publish a log that does not verify: {}",
                problems.join("; ")
            ));
        }
        // an existing checkpoint must be this log's, at a size it extends
        let cp_path = out.join("checkpoint");
        if cp_path.exists() {
            let old = std::fs::read(&cp_path).map_err(|e| format!("{}: {e}", cp_path.display()))?;
            let (cp, _) = c2sp::open_checkpoint(&old, &vkeys).map_err(|e| {
                format!("{} is not a checkpoint of this log: {e}", cp_path.display())
            })?;
            let n = usize::try_from(cp.size).unwrap_or(usize::MAX);
            if n > self.ledger.size() || self.ledger.try_rfc6962_root_at(n)? != cp.root {
                return Err(format!(
                    "{} holds a tree of size {} that this log does not contain: refusing to overwrite it",
                    cp_path.display(),
                    cp.size
                ));
            }
        }
        let mut sizes = Vec::new();
        for c2 in &self.c2sp_checkpoints {
            let (cp, _) = c2sp::open_checkpoint(c2.note.as_bytes(), &vkeys)?;
            sizes.push(usize::try_from(cp.size).map_err(|_| "size overflow")?);
        }
        // tiles never change: check every one before writing any, then
        // write the missing ones. Generated twice rather than held in
        // memory (they are about as large as the log).
        self.each_tile(&sizes, &mut |path, bytes| {
            let f = out.join(&path);
            if f.exists() && std::fs::read(&f).map_err(|e| format!("{}: {e}", f.display()))? != bytes
            {
                return Err(format!(
                    "{} already exists with different contents: tiles never change, so another log was \
                     published here or the file was edited",
                    f.display()
                ));
            }
            Ok(())
        })?;
        let (mut written, mut unchanged) = (0, 0);
        self.each_tile(&sizes, &mut |path, bytes| {
            let f = out.join(&path);
            if f.exists() {
                unchanged += 1;
                return Ok(());
            }
            if let Some(parent) = f.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("{}: {e}", parent.display()))?;
            }
            crate::fsutil::atomic_write(&f, &bytes, false)?;
            written += 1;
            Ok(())
        })?;
        // the mutable checkpoint goes last: it never names tiles not yet there
        if std::fs::read(&cp_path).ok().as_deref() == Some(latest.note.as_bytes()) {
            unchanged += 1;
        } else {
            std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
            crate::fsutil::atomic_write(&cp_path, latest.note.as_bytes(), false)?;
            written += 1;
        }
        Ok((written, unchanged))
    }

    /// Build a verification bundle for checkpoint `counter` (default: the
    /// latest), with an inclusion proof for event `index` and/or a
    /// consistency proof from tree size `from_size`, plus any witness
    /// cosignatures held for that checkpoint.
    pub fn prove(
        &self,
        counter: Option<u64>,
        index: Option<u64>,
        from_size: Option<u64>,
    ) -> Result<Bundle, String> {
        let sc = match counter {
            None => self
                .checkpoints
                .last()
                .ok_or("no checkpoint yet; run checkpoint first")?,
            Some(c) => self
                .checkpoints
                .iter()
                .find(|s| s.checkpoint.counter == c)
                .ok_or_else(|| format!("no checkpoint with counter {c}"))?,
        };
        let size = usize::try_from(sc.checkpoint.size).map_err(|_| "size overflow")?;
        if size > self.ledger.size() {
            return Err("the store is shorter than the checkpoint (truncated?)".into());
        }
        let inclusion = match index {
            None => None,
            Some(i) => {
                let i = usize::try_from(i).map_err(|_| "index overflow")?;
                if i >= size {
                    return Err(format!(
                        "index {i} is not covered by a checkpoint of size {size}"
                    ));
                }
                Some(WireInclusion {
                    index: i,
                    tree_size: size,
                    event: Some(self.read_record(i)?.event),
                    leaf: None,
                    proof: self
                        .ledger
                        .try_inclusion_proof_at(i, size)?
                        .iter()
                        .map(|h| to_hex(h))
                        .collect(),
                })
            }
        };
        let consistency = match from_size {
            None => None,
            Some(m) => {
                let m = usize::try_from(m).map_err(|_| "size overflow")?;
                if m > size {
                    return Err(format!(
                        "--from-size {m} is larger than the checkpoint ({size})"
                    ));
                }
                Some(WireConsistency {
                    old_size: m as u64,
                    old_root: to_hex(&self.ledger.try_root_at(m)?),
                    proof: self
                        .ledger
                        .try_consistency_proof_between(m, size)?
                        .iter()
                        .map(|h| to_hex(h))
                        .collect(),
                })
            }
        };
        Ok(Bundle {
            checkpoint: sc.checkpoint.clone(),
            signatures: sc.signatures.clone(),
            inclusion,
            consistency,
            witness_cosignatures: self
                .cosigs
                .iter()
                .filter(|c| c.counter == sc.checkpoint.counter)
                .map(|c| c.cosignature.clone())
                .collect(),
            key_rotations: self.key_rotations(),
            anchors: self
                .anchors
                .iter()
                .filter(|a| a.counter == sc.checkpoint.counter)
                .map(|a| WireAnchor {
                    token: a.token.clone(),
                    crls: a.crls.clone(),
                })
                .collect(),
        })
    }

    /// Open read-only, holding only the cosignature lock: lets witness rounds
    /// run while `mnz-ingest` holds the main lock (it never writes cosigs).
    pub fn open_for_cosigs(dir: &Path) -> Result<Store, String> {
        let lock = Lock::acquire_named(dir, "cosigs.lock")?;
        let mut s = Store::open(dir, false)?;
        s._lock = Some(lock);
        Ok(s)
    }

    /// Store a witness countersignature after checking it.
    /// Returns false if this witness already cosigned that checkpoint.
    pub fn add_cosig(&mut self, c: StoredCosig) -> Result<bool, String> {
        let sc = self
            .checkpoints
            .iter()
            .find(|s| s.checkpoint.counter == c.counter)
            .ok_or_else(|| format!("no checkpoint with counter {}", c.counter))?;
        let cp = sc.checkpoint.to_checkpoint()?;
        if !c.cosignature.verifies(&cp) {
            return Err("witness cosignature does not verify for that checkpoint".into());
        }
        // the same signer is the same Ed25519 key with the same ML-DSA-44
        // half (or none): a copy with its ML-DSA half stripped, stored
        // first, does not keep the whole cosignature out
        let signer = |w: &WireCosignature| {
            (
                w.witness_key.to_ascii_lowercase(),
                w.mldsa44
                    .as_ref()
                    .map(|m| m.public_key.to_ascii_lowercase()),
            )
        };
        let key = signer(&c.cosignature);
        if self
            .cosigs
            .iter()
            .any(|x| x.counter == c.counter && signer(&x.cosignature) == key)
        {
            return Ok(false);
        }
        let line = serde_json::to_string(&c).map_err(|e| e.to_string())?;
        append_line(&self.dir.join(Self::COSIGS), &line)?;
        self.cosigs.push(c);
        Ok(true)
    }

    /// Store a time-stamp token for a checkpoint. The caller has verified it
    /// (`mnz-anchor add`); this checks only that the checkpoint exists and
    /// that the token is hex. Returns false if it is already stored.
    pub fn add_anchor(&mut self, a: StoredAnchor) -> Result<bool, String> {
        if !self
            .checkpoints
            .iter()
            .any(|s| s.checkpoint.counter == a.counter)
        {
            return Err(format!("no checkpoint with counter {}", a.counter));
        }
        let token = to_hex(&from_hex(&a.token)?);
        let crls = a
            .crls
            .iter()
            .map(|c| from_hex(c).map(|c| to_hex(&c)))
            .collect::<Result<Vec<_>, _>>()?;
        let a = StoredAnchor {
            counter: a.counter,
            token,
            crls,
        };
        if self.anchors.contains(&a) {
            return Ok(false);
        }
        let line = serde_json::to_string(&a).map_err(|e| e.to_string())?;
        // a longer line would be written and then refused when the store
        // is opened
        if line.len() > MAX_LINE {
            return Err(format!(
                "anchor too large to store: {} bytes, at most {MAX_LINE}",
                line.len()
            ));
        }
        append_line(&self.dir.join(Self::ANCHORS), &line)?;
        self.anchors.push(a);
        Ok(true)
    }

    /// Registered hosts that have sent nothing (not even a heartbeat) for
    /// more than `max_silence` seconds, judged by the ledger's own clock.
    /// Returns (tenant, host, seconds silent).
    pub fn silent_hosts(&self, max_silence: u64, now: u64) -> Vec<(String, String, u64)> {
        let mut out: Vec<_> = self
            .tracker
            .hosts
            .keys()
            .filter_map(|k| {
                let last = self.tracker.last_seen.get(k).copied().unwrap_or(0);
                let age = now.saturating_sub(last);
                (age > max_silence).then(|| (k.0.clone(), k.1.clone(), age))
            })
            .collect();
        out.sort();
        out
    }

    /// Every registered host, with the ledger's time of its last event (of
    /// its registration, before it sent any: silence counts from then) and
    /// the highest sequence number it sent, if it sent any; by tenant and
    /// host.
    pub fn host_activity(&self) -> Vec<HostActivity> {
        let mut out: Vec<_> = self
            .tracker
            .hosts
            .keys()
            .map(|k| HostActivity {
                tenant: k.0.clone(),
                host: k.1.clone(),
                last_seen: self.tracker.last_seen.get(k).copied(),
                last_seq: self.tracker.last.get(k).map(|(seq, _)| *seq),
            })
            .collect();
        out.sort_by(|a, b| (&a.tenant, &a.host).cmp(&(&b.tenant, &b.host)));
        out
    }

    /// Hosts whose clock disagrees with the ledger's, or with itself, by host
    /// and fault. `max_skew`: seconds a clock may be ahead or jump back;
    /// `max_delay`: seconds an event may take to arrive. The ledger's own clock
    /// being set back is reported as host `@ledger`.
    pub fn clock_faults(&self, max_skew: u64, max_delay: u64) -> Result<Vec<ClockReport>, String> {
        let mut c = ClockCheck {
            max_skew,
            max_delay,
            ..Default::default()
        };
        self.for_each_event(|i, e| c.event(i, e))?;
        Ok(c.faults.into_values().collect())
    }

    /// Key rotations: keys.json holds the key in force, and each rotation is
    /// covered by its handover checkpoint (the old key's last) once the new
    /// key has signed anything.
    fn verify_rotations(&self, ev: &Store, schedule: &KeySchedule, r: &mut StoreReport) {
        let pending = self.dir.join(Self::NEXT_KEYS).exists();
        if schedule.current() != self.key_id() {
            if pending {
                r.warnings.push(
                    "a key rotation is unfinished (keys.next.json); open the store for writing to finish it"
                        .into(),
                );
            } else {
                r.problems.push(
                    "keys.json does not hold the log key that the logged rotations put in force"
                        .into(),
                );
            }
        } else if pending {
            r.warnings.push(
                "keys.next.json is present: an interrupted key rotation is finished or undone when the store is opened for writing"
                    .into(),
            );
        }
        for (idx, w) in &ev.tracker.rotations {
            let h = w.handover_counter;
            if !self.checkpoints.iter().any(|c| c.checkpoint.counter > h) {
                continue; // the new key has not signed yet
            }
            let sealed = self
                .checkpoints
                .iter()
                .any(|c| c.checkpoint.counter == h && c.checkpoint.size > *idx as u64);
            if !sealed {
                r.problems.push(format!(
                    "the key rotation logged as event {idx} is not covered by checkpoint {h}, the old key's last"
                ));
            }
        }
    }

    /// Check the whole store: every record against the admission rules,
    /// every checkpoint's signatures, key, prefix root and chain tip, the
    /// progression between consecutive checkpoints, and every cosignature.
    /// A store opened from its saved index is read again in full for this,
    /// and the saved index must match what that finds.
    pub fn verify(&self) -> StoreReport {
        if self.from_snapshot == 0 {
            return self.verify_with(self);
        }
        let full = match Self::open_with(&self.dir, None, false, None) {
            Ok(full) => full,
            Err(e) => {
                return StoreReport {
                    problems: vec![format!("reading the whole store: {e}")],
                    ..Default::default()
                }
            }
        };
        let mut r = self.verify_with(&full);
        let n = self.ledger.size();
        let differs = full.ledger.size() < n
            || full.ledger.try_root_at(n) != self.ledger.try_root_at(n)
            || full.ledger.try_rfc6962_root_at(n) != self.ledger.try_rfc6962_root_at(n);
        if differs {
            r.problems.push(format!(
                "the saved index ({}/) does not match {}: logged events were changed, \
                 removed or reordered",
                Self::INDEX,
                Self::EVENTS
            ));
        }
        r
    }

    /// [`Store::verify`] of this store's keys and files, with what `ev` (this
    /// store, or one that read the whole log) found in the events.
    fn verify_with(&self, ev: &Store) -> StoreReport {
        let mut r = StoreReport {
            events: ev.ledger.size(),
            checkpoints: self.checkpoints.len(),
            ..Default::default()
        };
        r.problems.extend(ev.admission_problems());
        match self.vault.keys() {
            Err(e) => r.problems.push(format!("{}: {e}", crate::sealed::VAULT)),
            Ok((keys, stones)) => {
                for id in stones
                    .iter()
                    .filter(|id| !ev.tracker.erased.contains_key(*id))
                {
                    r.problems.push(format!(
                        "key {id} is erased, but the log has no erasure of it"
                    ));
                }
                for k in keys
                    .iter()
                    .filter(|k| ev.tracker.erased.contains_key(&k.id))
                {
                    r.warnings.push(format!(
                        "key {} ({}/{}, {}) is logged as erased but still there: opening the \
                         store to write destroys it",
                        k.id,
                        k.tenant,
                        k.host,
                        crate::sealed::date_of(k.day)
                    ));
                }
            }
        }
        if let Some(l) = &ev.tracker.roster_log {
            if *l != to_hex(&self.log_id()) {
                r.problems.push(format!(
                    "the roster in this log was approved for another log ({l})"
                ));
            }
        }
        r.warnings.extend(self.torn.iter().cloned());
        r.warnings.extend(ev.decoy_notes.iter().cloned());
        r.warnings.extend(ev.owed.values().map(|a| {
            format!(
                "event {} touches a decoy ({}) and no alert was logged",
                a.log.event, a.name
            )
        }));
        let entries = ev.ledger.size();
        let schedule = ev.schedule();
        let mut prev: Option<Checkpoint> = None;
        for sc in &self.checkpoints {
            let c = sc.checkpoint.counter;
            let cp = match sc.verified() {
                Ok(h) => h.checkpoint,
                Err(e) => {
                    r.problems.push(format!("checkpoint {c}: {e}"));
                    continue;
                }
            };
            if cp.key_id != schedule.key_at(cp.counter) {
                r.problems.push(format!(
                    "checkpoint {c}: signed by a key that is not this store's key at that counter"
                ));
            }
            match usize::try_from(cp.size) {
                Ok(n) if n <= entries => {
                    let root = ev.ledger.try_root_at(n);
                    if let Err(e) = &root {
                        r.problems.push(format!("checkpoint {c}: {e}"));
                    } else if root != Ok(cp.root) {
                        r.problems.push(format!(
                            "checkpoint {c}: the first {n} stored events do not match its root (events edited, removed or reordered)"
                        ));
                    } else if ev.tips_at.get(&n) != Some(&cp.chain_tip) {
                        r.problems
                            .push(format!("checkpoint {c}: chain tip does not match"));
                    }
                }
                _ => r.problems.push(format!(
                    "checkpoint {c} covers {} events but only {entries} are stored (truncated)",
                    cp.size
                )),
            }
            if let Some(p) = &prev {
                let proof = match (usize::try_from(p.size), usize::try_from(cp.size)) {
                    (Ok(m), Ok(n)) if m <= n && n <= entries => self
                        .ledger
                        .try_consistency_proof_between(m, n)
                        .unwrap_or_else(|e| {
                            r.problems.push(format!("checkpoint {c}: {e}"));
                            Vec::new()
                        }),
                    _ => Vec::new(),
                };
                if let Err(e) = check_progression_with(&schedule, p, &cp, &proof) {
                    r.problems.push(format!(
                        "checkpoint {c} does not follow checkpoint {}: {e:?}",
                        p.counter
                    ));
                }
            }
            prev = Some(cp);
        }
        self.verify_rotations(ev, &schedule, &mut r);
        self.verify_c2sp(ev, &mut r);
        for a in &self.anchors {
            if !self
                .checkpoints
                .iter()
                .any(|s| s.checkpoint.counter == a.counter)
            {
                r.problems.push(format!(
                    "timestamp anchor for checkpoint {}, which does not exist",
                    a.counter
                ));
            }
        }
        for cs in &self.cosigs {
            let ok = self
                .checkpoints
                .iter()
                .find(|s| s.checkpoint.counter == cs.counter)
                .and_then(|s| s.checkpoint.to_checkpoint().ok())
                .is_some_and(|cp| cs.cosignature.verifies(&cp));
            if !ok {
                r.problems.push(format!(
                    "cosignature for checkpoint {} by {} does not verify",
                    cs.counter, cs.cosignature.witness_key
                ));
            }
        }
        for a in &ev.seq_anomalies {
            let what = match a.kind {
                SeqAnomalyKind::Gap => "gap (events missing before they were logged)",
                SeqAnomalyKind::Duplicate => "duplicate",
                SeqAnomalyKind::Backwards => "backwards",
            };
            r.warnings.push(format!(
                "event {}: {}/{} sequence {what}: expected {}, got {}",
                a.index, a.tenant_id, a.host_id, a.expected, a.got
            ));
        }
        let covered = prev.as_ref().map_or(0, |p| p.size);
        if (ev.ledger.size() as u64) > covered {
            r.warnings.push(format!(
                "{} event(s) not yet covered by a checkpoint",
                ev.ledger.size() as u64 - covered
            ));
        }
        r
    }
}

impl Store {
    /// Every C2SP checkpoint must be signed by both of the log's C2SP keys,
    /// name the log's origin, match the MNZ-1996 checkpoint it was signed
    /// with (same size), and have the RFC 6962 root of exactly the stored
    /// events it covers; sizes never decrease.
    fn verify_c2sp(&self, ev: &Store, r: &mut StoreReport) {
        if self.c2sp_checkpoints.is_empty() {
            return;
        }
        if self.signer.is_some() && self.c2sp.is_none() {
            r.problems
                .push("c2sp-checkpoints.jsonl exists but c2sp.json does not".into());
        }
        let Some(vkeys) = self.c2sp_vkeys() else {
            r.problems.push(
                "there are C2SP checkpoints but public.json names no C2SP keys: they cannot be checked"
                    .into(),
            );
            return;
        };
        let origin = &vkeys[0].name;
        let entries = ev.ledger.size();
        let mut prev: Option<(u64, u64)> = None; // (counter, size)
        for c2 in &self.c2sp_checkpoints {
            let c = c2.counter;
            let (cp, verified) = match c2sp::open_checkpoint(c2.note.as_bytes(), &vkeys) {
                Ok(x) => x,
                Err(e) => {
                    r.problems.push(format!("C2SP checkpoint {c}: {e}"));
                    continue;
                }
            };
            if verified.len() != 2 {
                r.problems
                    .push(format!("C2SP checkpoint {c}: not signed by both C2SP keys"));
            }
            if cp.origin != *origin {
                r.problems.push(format!(
                    "C2SP checkpoint {c}: origin {:?} is not the log's origin {:?}",
                    cp.origin, origin
                ));
            }
            match self.checkpoints.iter().find(|s| s.checkpoint.counter == c) {
                Some(s) if s.checkpoint.size == cp.size => {}
                Some(_) => r.problems.push(format!(
                    "C2SP checkpoint {c}: its size {} differs from checkpoint {c}",
                    cp.size
                )),
                None => r
                    .problems
                    .push(format!("C2SP checkpoint {c}: there is no checkpoint {c}")),
            }
            match usize::try_from(cp.size) {
                Ok(n) if n <= entries => {
                    let root = ev.ledger.try_rfc6962_root_at(n);
                    if let Err(e) = &root {
                        r.problems.push(format!("C2SP checkpoint {c}: {e}"));
                    } else if root != Ok(cp.root) {
                        r.problems.push(format!(
                            "C2SP checkpoint {c}: the first {n} stored events do not match its RFC 6962 root"
                        ));
                    }
                }
                _ => r.problems.push(format!(
                    "C2SP checkpoint {c} covers {} events but only {entries} are stored (truncated)",
                    cp.size
                )),
            }
            if let Some((pc, ps)) = prev {
                if c <= pc || cp.size < ps {
                    r.problems.push(format!(
                        "C2SP checkpoint {c} does not follow C2SP checkpoint {pc} (counter or size went back)"
                    ));
                }
            }
            prev = Some((c, cp.size));
        }
        let latest = self.checkpoints.last().map(|s| s.checkpoint.counter);
        if latest.is_some_and(|l| prev.is_some_and(|(pc, _)| pc < l)) {
            r.warnings.push(
                "the latest checkpoint has no C2SP copy (interrupted? the next checkpoint will have one)"
                    .into(),
            );
        }
    }
}

#[cfg(test)]
impl Store {
    /// A key rotation logged, its handover checkpoint (number `handover`)
    /// not signed yet: as a crash leaves it.
    pub(crate) fn leave_rotation_unfinished(&mut self, handover: u64) {
        let next_path = self.dir.join(Self::NEXT_KEYS);
        KeysFile::generate(None)
            .unwrap()
            .write_new(&next_path)
            .unwrap();
        let (next, _) = KeysFile::load(&next_path).unwrap();
        let r = self
            .signer()
            .unwrap()
            .sign_rotation(&next, handover)
            .unwrap();
        let p = serde_json::to_string(&WireKeyRotation::from_rotation(&r)).unwrap();
        self.append_ledger_event(EV_KEY_ROTATED, "warn", &p)
            .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{agent_public_key, agent_sign};

    fn tmpdir(name: &str) -> PathBuf {
        crate::fsutil::test_dir(name).join("store")
    }

    fn signed_line(seed: &[u8; 32], epoch: u64, seq: u64, typ: &str, payload: &str) -> String {
        let e = Event {
            version: 1,
            tenant_id: "acme".into(),
            host_id: "web-1".into(),
            seq_no: seq,
            agent_time: 100 + seq,
            ingest_time: 0,
            event_type: typ.into(),
            severity: "info".into(),
            payload: payload.into(),
        };
        let auth = WireAuth {
            epoch,
            sig: to_hex(&agent_sign(seed, &e, epoch)),
            mldsa44: None,
        };
        serde_json::to_string(&Submission::from_event(&e, Some(auth))).unwrap()
    }

    #[test]
    fn admission_rules_and_key_rotation() {
        let d = tmpdir("admission");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let s0 = [5u8; 32];
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&s0)))
            .unwrap();
        assert!(s
            .register_host("acme", "web-1", &to_hex(&agent_public_key(&s0)))
            .is_err());

        let l0 = signed_line(&s0, 0, 0, "log.line", "hello");
        assert_eq!(
            s.submit(&l0, true).unwrap(),
            Outcome::Accepted { gap: None }
        );
        // exact re-send: no-op
        assert_eq!(s.submit(&l0, true).unwrap(), Outcome::AlreadyLogged);
        // same seq, different content: replay/forgery
        let l0b = signed_line(&s0, 0, 0, "log.line", "evil");
        assert!(matches!(
            s.submit(&l0b, true).unwrap(),
            Outcome::Rejected(_)
        ));
        // forged by another key
        let bad = signed_line(&[6u8; 32], 0, 1, "log.line", "x");
        assert!(matches!(
            s.submit(&bad, true).unwrap(),
            Outcome::Rejected(_)
        ));
        // unsigned from a registered host
        let mut unsigned: Submission =
            serde_json::from_str(&signed_line(&s0, 0, 1, "t", "x")).unwrap();
        unsigned.auth = None;
        let u = serde_json::to_string(&unsigned).unwrap();
        assert!(matches!(s.submit(&u, true).unwrap(), Outcome::Rejected(_)));

        // rotate to epoch 1
        let s1 = crate::ratchet_seed(&s0);
        let ann =
            serde_json::json!({"epoch": 1, "ed25519": to_hex(&agent_public_key(&s1))}).to_string();
        let k = signed_line(&s0, 0, 1, AGENT_KEY_EVENT, &ann);
        assert_eq!(s.submit(&k, true).unwrap(), Outcome::Accepted { gap: None });
        // re-sent announcement after the epoch moved on is still a no-op
        assert_eq!(s.submit(&k, true).unwrap(), Outcome::AlreadyLogged);
        // old epoch key no longer accepted
        let old = signed_line(&s0, 0, 2, "log.line", "x");
        assert!(matches!(
            s.submit(&old, true).unwrap(),
            Outcome::Rejected(_)
        ));
        // new key works; a jump forward is accepted as a visible gap
        let n = signed_line(&s1, 1, 5, "log.line", "after gap");
        assert_eq!(
            s.submit(&n, true).unwrap(),
            Outcome::Accepted { gap: Some((2, 5)) }
        );
        // garbage and reserved names
        assert!(matches!(
            s.submit("{not json", true).unwrap(),
            Outcome::Rejected(_)
        ));
        let mut res: Submission = serde_json::from_str(&n).unwrap();
        res.host_id = LEDGER_ID.into();
        assert!(matches!(
            s.submit(&serde_json::to_string(&res).unwrap(), false)
                .unwrap(),
            Outcome::Rejected(_)
        ));
        // unregistered host: refused only with require_auth
        let mut other: Submission = serde_json::from_str(&n).unwrap();
        other.host_id = "db-9".into();
        other.auth = None;
        other.seq_no = 0;
        let o = serde_json::to_string(&other).unwrap();
        assert!(matches!(s.submit(&o, true).unwrap(), Outcome::Rejected(_)));
        assert_eq!(
            s.submit(&o, false).unwrap(),
            Outcome::Accepted { gap: None }
        );

        s.checkpoint().unwrap();
        let rep = s.verify();
        assert!(rep.problems.is_empty(), "{:?}", rep.problems);
        drop(s);
        // reopen: replay rebuilds identical state, rejections were logged
        let s = Store::open(&d, false).unwrap();
        assert!(s.verify().problems.is_empty());
        let rejected = (0..s.ledger.size())
            .filter(|&i| s.read_record(i).unwrap().event.event_type == EV_REJECTED)
            .count();
        assert_eq!(rejected, 7);
        assert_eq!(s.tracker.hosts[&("acme".into(), "web-1".into())].epoch, 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn announced_key_must_be_valid_and_next_epoch() {
        assert!(parse_key_payload(
            &serde_json::json!({"epoch": 2, "ed25519": to_hex(&agent_public_key(&[1;32]))})
                .to_string(),
            0
        )
        .is_err());
        // identity point: small order
        let mut ident = [0u8; 32];
        ident[0] = 1;
        assert!(parse_key_payload(
            &serde_json::json!({"epoch": 1, "ed25519": to_hex(&ident)}).to_string(),
            0
        )
        .is_err());
        assert!(parse_key_payload("{}", 0).is_err());
        assert!(parse_key_payload(
            &serde_json::json!({"epoch": 1, "ed25519": to_hex(&agent_public_key(&[1;32]))})
                .to_string(),
            u64::MAX
        )
        .is_err());
        assert!(parse_key_payload(
            &serde_json::json!({"epoch": 1, "ed25519": to_hex(&agent_public_key(&[1;32]))})
                .to_string(),
            0
        )
        .is_ok());
    }

    // ---- gaps found by cargo-mutants ----

    fn base_event() -> Event {
        Event {
            version: 1,
            tenant_id: "acme".into(),
            host_id: "web-1".into(),
            seq_no: 0,
            agent_time: 1,
            ingest_time: 1,
            event_type: "log.line".into(),
            severity: "info".into(),
            payload: "p".into(),
        }
    }

    fn rejected(t: &Tracker, e: &Event) -> bool {
        matches!(t.judge(e, None, false, true, &|_| None), Verdict::Reject(_))
    }

    #[test]
    fn every_field_limit_is_enforced_exactly() {
        let t = Tracker::default();
        assert!(!rejected(&t, &base_event()));
        type Edit = Box<dyn Fn(&mut Event)>;
        let cases: Vec<(&str, Edit, bool)> = vec![
            ("version", Box::new(|e| e.version = 2), true),
            ("tenant empty", Box::new(|e| e.tenant_id.clear()), true),
            (
                "tenant 128",
                Box::new(|e| e.tenant_id = "t".repeat(128)),
                false,
            ),
            (
                "tenant 129",
                Box::new(|e| e.tenant_id = "t".repeat(129)),
                true,
            ),
            ("host empty", Box::new(|e| e.host_id.clear()), true),
            ("host 128", Box::new(|e| e.host_id = "h".repeat(128)), false),
            ("host 129", Box::new(|e| e.host_id = "h".repeat(129)), true),
            (
                "reserved tenant",
                Box::new(|e| e.tenant_id = "@x".into()),
                true,
            ),
            (
                "reserved host",
                Box::new(|e| e.host_id = LEDGER_ID.into()),
                true,
            ),
            (
                "control char",
                Box::new(|e| e.host_id = "a\u{7}b".into()),
                true,
            ),
            ("type empty", Box::new(|e| e.event_type.clear()), true),
            (
                "type 64",
                Box::new(|e| e.event_type = "y".repeat(64)),
                false,
            ),
            ("type 65", Box::new(|e| e.event_type = "y".repeat(65)), true),
            (
                "type reserved",
                Box::new(|e| e.event_type = "ledger.rejected".into()),
                true,
            ),
            ("severity empty", Box::new(|e| e.severity.clear()), true),
            (
                "severity 64",
                Box::new(|e| e.severity = "s".repeat(64)),
                false,
            ),
            (
                "severity 65",
                Box::new(|e| e.severity = "s".repeat(65)),
                true,
            ),
            (
                "payload max",
                Box::new(|e| e.payload = "p".repeat(MAX_PAYLOAD)),
                false,
            ),
            (
                "payload max+1",
                Box::new(|e| e.payload = "p".repeat(MAX_PAYLOAD + 1)),
                true,
            ),
        ];
        for (name, f, want_reject) in cases {
            let mut e = base_event();
            f(&mut e);
            assert_eq!(rejected(&t, &e), want_reject, "{name}");
        }
    }

    #[test]
    fn validly_signed_old_event_replayed_out_of_order_is_rejected() {
        let d = tmpdir("backwards");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let k = [5u8; 32];
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&k)))
            .unwrap();
        for i in 0..3 {
            let l = signed_line(&k, 0, i, "log.line", "x");
            assert_eq!(s.submit(&l, true).unwrap(), Outcome::Accepted { gap: None });
        }
        // genuinely signed by the right key, but seq 1 is behind 2
        let old = signed_line(&k, 0, 1, "log.line", "different");
        match s.submit(&old, true).unwrap() {
            Outcome::Rejected(r) => assert!(r.contains("behind"), "{r}"),
            o => panic!("backwards event accepted: {o:?}"),
        }
        let dup = signed_line(&k, 0, 2, "log.line", "different");
        match s.submit(&dup, true).unwrap() {
            Outcome::Rejected(r) => assert!(r.contains("duplicate"), "{r}"),
            o => panic!("duplicate accepted: {o:?}"),
        }
        // a host whose very first event is not 0 shows a gap from 0
        let mut first: Submission = serde_json::from_str(&signed_line(&k, 0, 3, "t", "x")).unwrap();
        first.host_id = "new-host".into();
        first.auth = None;
        assert_eq!(
            s.submit(&serde_json::to_string(&first).unwrap(), false)
                .unwrap(),
            Outcome::Accepted { gap: Some((0, 3)) }
        );
    }

    #[test]
    fn only_agent_key_events_rotate_keys() {
        let mut t = Tracker::default();
        let key = ("acme".to_string(), "web-1".to_string());
        let pk0 = agent_public_key(&[1u8; 32]);
        t.hosts.insert(
            key.clone(),
            HostKey {
                epoch: 0,
                pubkey: pk0,
                mldsa44: None,
            },
        );
        let mut e = base_event();
        // a log line whose payload *looks like* a key announcement
        e.payload =
            serde_json::json!({"epoch": 1, "ed25519": to_hex(&agent_public_key(&[2u8; 32]))})
                .to_string();
        t.apply(&e, None, true, 0);
        assert_eq!(
            t.hosts[&key],
            HostKey {
                epoch: 0,
                pubkey: pk0,
                mldsa44: None,
            }
        );
        // the same payload as a real agent.key event does rotate
        e.event_type = AGENT_KEY_EVENT.into();
        e.seq_no = 1;
        t.apply(&e, None, true, 1);
        assert_eq!(t.hosts[&key].epoch, 1);
        // but not when the caller says the event was not admitted
        let mut e2 = e.clone();
        e2.seq_no = 2;
        e2.payload =
            serde_json::json!({"epoch": 2, "ed25519": to_hex(&agent_public_key(&[3u8; 32]))})
                .to_string();
        t.apply(&e2, None, false, 2);
        assert_eq!(t.hosts[&key].epoch, 1);
    }

    #[test]
    fn injected_reserved_records_are_reported() {
        let d = tmpdir("reserved");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.submit(
            &serde_json::to_string(&Submission::from_event(&base_event(), None)).unwrap(),
            false,
        )
        .unwrap();
        drop(s);
        // an attacker appends a record claiming to be from '@ledger' tenant on another host
        let mut e = base_event();
        e.tenant_id = LEDGER_ID.into();
        let rec = Record {
            event: WireEvent::from(&e),
            auth: None,
        };
        crate::fsutil::append_line(
            &d.join("events.jsonl"),
            &serde_json::to_string(&rec).unwrap(),
        )
        .unwrap();
        let s = Store::open(&d, false).unwrap();
        let rep = s.verify();
        assert!(
            rep.problems.iter().any(|p| p.contains("reserved")),
            "{:?}",
            rep.problems
        );
    }

    #[test]
    fn oversized_lines_are_rejected_and_logged() {
        let d = tmpdir("bigline");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let big = "x".repeat(MAX_LINE + 1);
        match s.submit(&big, false).unwrap() {
            Outcome::Rejected(r) => assert!(r.contains("longer than"), "{r}"),
            o => panic!("{o:?}"),
        }
        let at_limit = "x".repeat(MAX_LINE);
        match s.submit(&at_limit, false).unwrap() {
            Outcome::Rejected(r) => assert!(r.contains("malformed"), "{r}"),
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn proofs_cosigs_silence_and_report_boundaries() {
        let d = tmpdir("bounds");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let k = [5u8; 32];
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&k)))
            .unwrap();
        for i in 0..3 {
            s.submit(&signed_line(&k, 0, i, "t", "x"), true).unwrap();
        }
        let rep = s.verify();
        assert!(rep.warnings.iter().any(|w| w.contains("not yet covered")));
        assert!(s.prove(None, None, None).is_err()); // no checkpoint yet
        s.checkpoint().unwrap();
        assert_eq!(s.checkpoints().len(), 1);
        let rep = s.verify();
        assert_eq!((rep.events, rep.checkpoints), (4, 1));
        assert!(
            !rep.warnings.iter().any(|w| w.contains("not yet covered")),
            "{:?}",
            rep.warnings
        );

        // proof bounds: size is 4
        assert!(s.prove(None, Some(3), None).is_ok());
        assert!(s.prove(None, Some(4), None).is_err());
        assert!(s.prove(None, None, Some(4)).is_ok());
        assert!(s.prove(None, None, Some(5)).is_err());
        assert!(s.prove(Some(9), None, None).is_err());
        assert!(s.prove(Some(1), None, None).is_ok());

        // cosignatures: valid added once per witness, invalid refused
        let cp = s.checkpoints()[0].checkpoint.to_checkpoint().unwrap();
        let cos = |seed: u8| StoredCosig {
            counter: 1,
            cosignature: WireCosignature {
                witness_key: to_hex(&agent_public_key(&[seed; 32])),
                signature: to_hex(&crate::witness_sign(&[seed; 32], &cp)),
                mldsa44: None,
            },
        };
        assert!(s.add_cosig(cos(1)).unwrap());
        assert!(!s.add_cosig(cos(1)).unwrap());
        assert!(s.add_cosig(cos(2)).unwrap());
        let mut bad = cos(3);
        bad.cosignature.signature = cos(4).cosignature.signature;
        assert!(s.add_cosig(bad).is_err());
        let mut wrong = cos(5);
        wrong.counter = 2;
        assert!(s.add_cosig(wrong).is_err());
        assert_eq!(
            s.prove(None, None, None)
                .unwrap()
                .witness_cosignatures
                .len(),
            2
        );

        // silence: exactly max is fine, one second more is silent
        let last = *s.tracker.last_seen.values().max().unwrap();
        assert!(s.silent_hosts(10, last + 10).is_empty());
        assert_eq!(s.silent_hosts(10, last + 11).len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A store with a C2SP identity, two events and two checkpoints.
    fn c2sp_store(name: &str) -> (PathBuf, [Vkey; 2]) {
        let d = tmpdir(name);
        Store::init(&d).unwrap();
        let vkeys = Store::c2sp_init(&d, "mnz.example/test-log", None).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&[5; 32])))
            .unwrap();
        s.submit(&signed_line(&[5; 32], 0, 0, "log.line", "one"), true)
            .unwrap();
        s.checkpoint().unwrap();
        s.submit(&signed_line(&[5; 32], 0, 1, "log.line", "two"), true)
            .unwrap();
        s.checkpoint().unwrap();
        (d, vkeys)
    }

    #[test]
    fn every_checkpoint_is_also_a_c2sp_checkpoint() {
        let (d, vkeys) = c2sp_store("c2sp-basic");
        let s = Store::open(&d, false).unwrap();
        assert_eq!(s.c2sp_vkeys(), Some(vkeys.clone()));
        assert_eq!(s.c2sp_checkpoints().len(), 2);
        let leaves = s.ledger.rfc6962_nodes(0, 0, s.ledger.size()).unwrap();
        for (c2, sc) in s.c2sp_checkpoints().iter().zip(s.checkpoints()) {
            assert_eq!(c2.counter, sc.checkpoint.counter);
            // any C2SP client with the two vkeys accepts it
            let (cp, v) = c2sp::open_checkpoint(c2.note.as_bytes(), &vkeys).unwrap();
            assert_eq!(v.len(), 2);
            assert_eq!(cp.origin, "mnz.example/test-log");
            assert_eq!(cp.size, sc.checkpoint.size);
            let n = cp.size as usize;
            assert_eq!(cp.root, c2sp::merkle_root(&leaves[..n]));
        }
        let r = s.verify();
        assert!(r.problems.is_empty() && r.warnings.is_empty(), "{r:?}");
        // the vkeys survive a reopen and do not change
        drop(s);
        assert_eq!(Store::open(&d, false).unwrap().c2sp_vkeys(), Some(vkeys));
    }

    #[test]
    fn c2sp_identity_is_created_once_and_checked() {
        let d = tmpdir("c2sp-init");
        let e = Store::c2sp_init(&d, "a.example/log", None).unwrap_err();
        assert!(e.contains("not a store"), "{e}");
        Store::init(&d).unwrap();
        for bad in ["", "has space", "a+b", "tab\there", &"x".repeat(256)] {
            assert!(Store::c2sp_init(&d, bad, None).is_err(), "accepted {bad:?}");
        }
        assert!(!d.join(Store::C2SP_KEYS).exists());
        Store::c2sp_init(&d, "a.example/log", None).unwrap();
        let e = Store::c2sp_init(&d, "a.example/log", None).unwrap_err();
        assert!(e.contains("already has"), "{e}");
        // a store without C2SP signs no C2SP checkpoints
        let d2 = tmpdir("c2sp-none");
        Store::init(&d2).unwrap();
        let mut s = Store::open(&d2, true).unwrap();
        s.checkpoint().unwrap();
        assert!(s.c2sp_vkeys().is_none() && s.c2sp_checkpoints().is_empty());
        assert!(!d2.join(Store::C2SP_CHECKPOINTS).exists());
    }

    #[test]
    fn c2sp_checkpoints_catch_tampering() {
        // an edited event: both trees' roots stop matching
        let (d, _) = c2sp_store("c2sp-tamper-event");
        let ev = d.join(Store::EVENTS);
        let text = std::fs::read_to_string(&ev).unwrap();
        std::fs::write(&ev, text.replacen("\"one\"", "\"0ne\"", 1)).unwrap();
        let p = Store::open(&d, false).unwrap().verify().problems;
        assert!(p.iter().any(|x| x.contains("RFC 6962 root")), "{p:?}");

        // a note whose size line is edited: its signatures fail
        let (d, _) = c2sp_store("c2sp-tamper-note");
        let f = d.join(Store::C2SP_CHECKPOINTS);
        let text = std::fs::read_to_string(&f).unwrap();
        // (the first checkpoint covers 2 events: the host registration and "one")
        let edited = text.replacen("\\n2\\n", "\\n3\\n", 1);
        assert_ne!(edited, text);
        std::fs::write(&f, edited).unwrap();
        let p = Store::open(&d, false).unwrap().verify().problems;
        assert!(p.iter().any(|x| x.contains("invalid signature")), "{p:?}");

        // C2SP checkpoints swapped in order
        let (d, _) = c2sp_store("c2sp-tamper-order");
        let f = d.join(Store::C2SP_CHECKPOINTS);
        let text = std::fs::read_to_string(&f).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        std::fs::write(&f, format!("{}\n{}\n", lines[1], lines[0])).unwrap();
        let p = Store::open(&d, false).unwrap().verify().problems;
        assert!(p.iter().any(|x| x.contains("does not follow")), "{p:?}");

        // a C2SP checkpoint attached to the wrong MNZ checkpoint
        let (d, _) = c2sp_store("c2sp-tamper-counter");
        let f = d.join(Store::C2SP_CHECKPOINTS);
        let text = std::fs::read_to_string(&f).unwrap();
        std::fs::write(&f, text.replacen("{\"counter\":1,", "{\"counter\":2,", 1)).unwrap();
        let p = Store::open(&d, false).unwrap().verify().problems;
        assert!(
            p.iter().any(|x| x.contains("differs from checkpoint 2")),
            "{p:?}"
        );

        // the C2SP keys replaced by other keys: every note fails
        let (d, _) = c2sp_store("c2sp-tamper-keys");
        std::fs::remove_file(d.join(Store::C2SP_KEYS)).unwrap();
        assert!(Store::c2sp_init(&d, "mnz.example/test-log", None).is_err());
        assert!(Store::open(&d, false).unwrap().verify().problems.is_empty());
        // a reader who is not told the C2SP keys must not pass them over
        let public = std::fs::read(d.join(Store::PUBLIC)).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&public).unwrap();
        v.as_object_mut().unwrap().remove("c2sp");
        std::fs::write(d.join(Store::PUBLIC), v.to_string()).unwrap();
        let p = Store::open(&d, false).unwrap().verify().problems;
        assert!(p.iter().any(|x| x.contains("no C2SP keys")), "{p:?}");
        std::fs::write(d.join(Store::PUBLIC), &public).unwrap();
        let p = Store::open(&d, true).unwrap().verify().problems;
        assert!(p.iter().any(|x| x.contains("c2sp.json does not")), "{p:?}");
        std::fs::remove_file(d.join(Store::PUBLIC)).unwrap();
        Store::c2sp_init(&d, "mnz.example/test-log", None).unwrap();
        let p = Store::open(&d, false).unwrap().verify().problems;
        assert!(
            p.iter().any(|x| x.contains("no verifiable signatures")),
            "{p:?}"
        );

        // the last C2SP line lost (crash between the two writes): a warning
        let (d, _) = c2sp_store("c2sp-lost-line");
        let f = d.join(Store::C2SP_CHECKPOINTS);
        let text = std::fs::read_to_string(&f).unwrap();
        std::fs::write(&f, format!("{}\n", text.lines().next().unwrap())).unwrap();
        let r = Store::open(&d, false).unwrap().verify();
        assert!(r.problems.is_empty(), "{r:?}");
        assert!(
            r.warnings.iter().any(|w| w.contains("no C2SP copy")),
            "{r:?}"
        );
    }

    /// The streamed export writes exactly the files of the reference
    /// `c2sp::tlog_tiles` for every checkpoint size, across tile and
    /// bundle boundaries, and nothing else.
    #[test]
    fn export_matches_the_reference_tiles_across_boundaries() {
        let d = tmpdir("c2sp-export-reference");
        Store::init(&d).unwrap();
        Store::c2sp_init(&d, "mnz.example/test-log", None).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let sizes = [1usize, 255, 256, 257, 513, 600];
        for i in 0..600u64 {
            let line = format!(
                r#"{{"version":1,"tenant_id":"acme","host_id":"web-1","seq_no":{i},"agent_time":{i},"type":"log.line","severity":"info","payload":"entry {i}"}}"#
            );
            s.submit(&line, false).unwrap();
            if sizes.contains(&s.ledger.size()) {
                s.checkpoint().unwrap();
            }
        }
        assert_eq!(s.c2sp_checkpoints().len(), sizes.len());
        let out = d.parent().unwrap().join("www");
        s.c2sp_export(&out).unwrap();

        let canon: Vec<Vec<u8>> = (0..s.ledger.size())
            .map(|i| Event::from(&s.read_record(i).unwrap().event).canonical())
            .collect();
        let entries: Vec<&[u8]> = canon.iter().map(Vec::as_slice).collect();
        let mut want = std::collections::BTreeMap::new();
        for &n in &sizes {
            for (path, bytes) in c2sp::tlog_tiles(&entries, n).unwrap() {
                want.insert(path, bytes);
            }
        }
        let mut got = std::collections::BTreeMap::new();
        let mut stack = vec![out.join("tile")];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    let rel = p.strip_prefix(&out).unwrap().to_str().unwrap().to_string();
                    got.insert(rel, std::fs::read(&p).unwrap());
                }
            }
        }
        assert_eq!(got.len(), want.len());
        for (path, bytes) in &want {
            assert_eq!(got.get(path), Some(bytes), "{path}");
        }
        let _ = std::fs::remove_dir_all(d.parent().unwrap());
    }

    #[test]
    fn the_log_is_published_as_c2sp_tiles() {
        let (d, vkeys) = c2sp_store("c2sp-export");
        let out = d.parent().unwrap().join("www");
        let s = Store::open(&d, false).unwrap();
        let (w, u) = s.c2sp_export(&out).unwrap();
        assert!(w > 0 && u == 0);
        let note = std::fs::read(out.join("checkpoint")).unwrap();
        let (cp, _) = c2sp::open_checkpoint(&note, &vkeys).unwrap();
        assert_eq!(cp.size, 3);
        // both checkpoint sizes (2 and 3) have their partial tiles
        for p in [
            "tile/0/000.p/2",
            "tile/0/000.p/3",
            "tile/entries/000.p/2",
            "tile/entries/000.p/3",
        ] {
            assert!(out.join(p).is_file(), "{p}");
        }
        let tile = std::fs::read(out.join("tile/0/000.p/3")).unwrap();
        let leaves = s.ledger.rfc6962_nodes(0, 0, s.ledger.size()).unwrap();
        assert_eq!(tile, leaves.concat());
        // again: nothing to write
        assert_eq!(s.c2sp_export(&out).unwrap(), (0, w));
        drop(s);

        // the log grows: new partial tiles, a new checkpoint, old files kept
        let mut s = Store::open(&d, true).unwrap();
        s.submit(&signed_line(&[5; 32], 0, 2, "log.line", "three"), true)
            .unwrap();
        s.checkpoint().unwrap();
        let (w2, u2) = s.c2sp_export(&out).unwrap();
        assert_eq!(
            u2,
            w - 1,
            "every old tile kept; only the checkpoint replaced"
        );
        assert!(w2 >= 3);
        assert!(out.join("tile/0/000.p/4").is_file());

        // an edited tile in the output is refused, nothing written
        std::fs::write(out.join("tile/0/000.p/2"), b"forged").unwrap();
        let e = s.c2sp_export(&out).unwrap_err();
        assert!(e.contains("different contents"), "{e}");

        // another log's directory is never overwritten
        let (d2, _) = c2sp_store("c2sp-export-other");
        let e = Store::open(&d2, false)
            .unwrap()
            .c2sp_export(&out)
            .unwrap_err();
        assert!(e.contains("not a checkpoint of this log"), "{e}");

        // a store that fails verification is never published
        let (d3, _) = c2sp_store("c2sp-export-bad");
        let ev = d3.join(Store::EVENTS);
        let text = std::fs::read_to_string(&ev).unwrap();
        std::fs::write(&ev, text.replacen("\"one\"", "\"0ne\"", 1)).unwrap();
        let out3 = d3.parent().unwrap().join("www");
        let e = Store::open(&d3, false)
            .unwrap()
            .c2sp_export(&out3)
            .unwrap_err();
        assert!(e.contains("does not verify"), "{e}");
        assert!(!out3.exists());
    }

    #[test]
    fn anchors_attach_only_to_existing_checkpoints() {
        let d = tmpdir("anchors");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.checkpoint().unwrap();
        s.checkpoint().unwrap();
        let a = |counter: u64, token: &str| StoredAnchor {
            counter,
            token: token.into(),
            crls: Vec::new(),
        };
        // no checkpoint 3 (two others exist): refused, nothing stored
        let e = s.add_anchor(a(3, "3000")).unwrap_err();
        assert!(e.contains("no checkpoint"), "{e}");
        assert!(s.add_anchor(a(1, "zz")).is_err(), "not hex");
        // too large for a line of the store: refused, never written, so
        // the store still opens
        let mut big = a(2, "30AB");
        big.crls = vec!["ab".repeat(MAX_LINE / 2)];
        let e = s.add_anchor(big).unwrap_err();
        assert!(e.contains("too large"), "{e}");
        assert!(!d.join(Store::ANCHORS).exists());
        assert_eq!(s.add_anchor(a(2, "30AB")), Ok(true));
        // the same token again (any hex case) is not stored twice
        assert_eq!(s.add_anchor(a(2, "30ab")), Ok(false));
        drop(s);
        let s = Store::open(&d, false).unwrap();
        assert_eq!(s.anchors, vec![a(2, "30ab")]);
        assert!(s.verify().problems.is_empty(), "{:?}", s.verify().problems);
        // an anchor for a missing checkpoint written into the file by hand
        // is reported by verify
        drop(s);
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(d.join(Store::ANCHORS))
            .unwrap();
        std::io::Write::write_all(
            &mut f,
            format!("{}\n", serde_json::to_string(&a(9, "3000")).unwrap()).as_bytes(),
        )
        .unwrap();
        drop(f);
        let s = Store::open(&d, false).unwrap();
        let p = s.verify().problems;
        assert!(
            p.iter()
                .any(|x| x.contains("checkpoint 9, which does not exist")),
            "{p:?}"
        );
    }

    #[test]
    fn verify_survives_truncation_below_several_checkpoints() {
        let d = tmpdir("trunc2");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let k = [5u8; 32];
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&k)))
            .unwrap();
        s.submit(&signed_line(&k, 0, 0, "t", "x"), true).unwrap();
        s.checkpoint().unwrap();
        s.submit(&signed_line(&k, 0, 1, "t", "x"), true).unwrap();
        s.checkpoint().unwrap();
        drop(s);
        let ev = d.join("events.jsonl");
        let text = std::fs::read_to_string(&ev).unwrap();
        let first: Vec<&str> = text.lines().take(1).collect();
        std::fs::write(&ev, first.join("\n") + "\n").unwrap();
        let s = Store::open(&d, false).unwrap();
        let rep = s.verify(); // must not panic
        assert!(
            rep.problems
                .iter()
                .filter(|p| p.contains("truncated"))
                .count()
                >= 2,
            "{:?}",
            rep.problems
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn long_non_ascii_rejection_reason_does_not_panic() {
        let d = tmpdir("utf8reason");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        // serde quotes the unknown field name in its error message
        let line = format!("{{\"{}\": 1}}", "é".repeat(400));
        assert!(matches!(
            s.submit(&line, false).unwrap(),
            Outcome::Rejected(_)
        ));
        let mut odd = String::from("x");
        odd.push_str(&"é".repeat(400));
        assert!(matches!(
            s.submit(&format!("{{\"{odd}\": 1}}"), false).unwrap(),
            Outcome::Rejected(_)
        ));
    }

    #[test]
    fn any_exact_resend_is_a_no_op_and_custom_checks_are_logged() {
        let d = tmpdir("resend");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let k = [5u8; 32];
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&k)))
            .unwrap();
        let lines: Vec<String> = (0..4).map(|i| signed_line(&k, 0, i, "t", "x")).collect();
        for l in &lines {
            assert_eq!(s.submit(l, true).unwrap(), Outcome::Accepted { gap: None });
        }
        // a network retry re-sends older, already-logged events
        for l in &lines {
            assert_eq!(s.submit(l, true).unwrap(), Outcome::AlreadyLogged);
        }
        let deny = |_: &Submission| Err("certificate is for another host".to_string());
        let next = signed_line(&k, 0, 4, "t", "x");
        match s.submit_with(&next, true, &deny).unwrap() {
            Outcome::Rejected(r) => assert!(r.contains("another host")),
            o => panic!("{o:?}"),
        }
        assert_eq!(
            s.submit(&next, true).unwrap(),
            Outcome::Accepted { gap: None }
        );
        drop(s);
        let s = Store::open(&d, false).unwrap();
        assert!(s.verify().problems.is_empty());
    }

    #[test]
    fn largest_event_fits_one_c2sp_entry() {
        // every field at its limit: the encoding must fit tlog-tiles' uint16
        let e = Event {
            version: 1,
            tenant_id: "t".repeat(MAX_ID),
            host_id: "h".repeat(MAX_ID),
            seq_no: u64::MAX,
            agent_time: u64::MAX,
            ingest_time: u64::MAX,
            event_type: "x".repeat(MAX_TYPE),
            severity: "s".repeat(MAX_TYPE),
            payload: "p".repeat(MAX_PAYLOAD),
        };
        assert!(check_fields(&e).is_ok());
        assert!(
            e.canonical().len() <= crate::c2sp::MAX_ENTRY,
            "{}",
            e.canonical().len()
        );
    }

    #[test]
    fn published_limits_are_what_the_docs_say() {
        assert_eq!(MAX_PAYLOAD, 64_512);
        assert_eq!(MAX_LINE, 1_048_576);
        assert_eq!((MAX_ID, MAX_TYPE), (128, 64));
    }

    /// Regression (found by tests/prop_store.rs): the store remembered the
    /// revoked agent's sequence numbers, so after a new enrolment it refused
    /// the NEW agent's re-sent events as replays, and acknowledged the old
    /// agent's.
    #[test]
    fn resends_after_a_new_enrolment_are_judged_by_that_enrolment() {
        let d = tmpdir("reenrol-resend");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let (old, new) = ([5u8; 32], [6u8; 32]);
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&old)))
            .unwrap();
        let old_line = signed_line(&old, 0, 0, "log.line", "old");
        s.submit(&old_line, true).unwrap();
        accepted(&mut s, &old, 1);
        s.revoke_host("acme", "web-1", "stolen").unwrap();
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&new)))
            .unwrap();
        let line = signed_line(&new, 0, 0, "log.line", "new");
        assert_eq!(
            s.submit(&line, true).unwrap(),
            Outcome::Accepted { gap: None }
        );
        for reopen in [false, true] {
            if reopen {
                drop(s);
                s = Store::open(&d, true).unwrap();
                assert!(s.verify().problems.is_empty());
            }
            assert_eq!(s.submit(&line, true).unwrap(), Outcome::AlreadyLogged);
            assert!(matches!(
                s.submit(&old_line, true).unwrap(),
                Outcome::Rejected(_)
            ));
        }
    }

    #[test]
    fn clock_faults_are_found_per_host() {
        use ClockFault::*;
        let ev = |host: &str, agent_time: u64, ingest_time: u64| Event {
            version: 1,
            tenant_id: "t".into(),
            host_id: host.into(),
            seq_no: 0,
            agent_time,
            ingest_time,
            event_type: "x".into(),
            severity: "info".into(),
            payload: String::new(),
        };
        // at most 10 s ahead or back, at most 60 s under way
        let found = |evs: &[Event]| -> Vec<(String, ClockFault, u64, usize, u64)> {
            let mut c = ClockCheck {
                max_skew: 10,
                max_delay: 60,
                ..Default::default()
            };
            for (i, e) in evs.iter().enumerate() {
                c.event(i, e);
            }
            c.faults
                .into_values()
                .map(|r| (r.host_id, r.fault, r.events, r.first, r.worst))
                .collect()
        };
        // exactly at each limit: nothing
        let fine = [
            ev("a", 1010, 1000),
            ev("a", 1000, 1060),
            ev("b", 1050, 1050),
        ];
        assert_eq!(found(&fine), vec![]);
        // one second past each
        let ahead = [
            ev("a", 1011, 1000),
            ev("a", 1030, 1001),
            ev("b", 1000, 1000),
        ];
        assert_eq!(found(&ahead), vec![("a".into(), Ahead, 2, 0, 29)]);
        let late = [ev("b", 1000, 1000), ev("a", 1000, 1061)];
        assert_eq!(found(&late), vec![("a".into(), Late, 1, 1, 61)]);
        let back = [ev("a", 1000, 1000), ev("a", 989, 1000), ev("a", 990, 1000)];
        assert_eq!(found(&back), vec![("a".into(), Back, 1, 1, 11)]);
        // the ledger's own clock: whichever host the events come from
        let own = [ev("a", 1000, 1000), ev("b", 989, 989), ev("a", 990, 990)];
        assert_eq!(found(&own), vec![(LEDGER_ID.into(), Back, 1, 1, 11)]);
        // one absurd time is reported, and does not hide or accuse the rest
        let max = [
            ev("a", u64::MAX, 1000),
            ev("a", 1000, 1000),
            ev("a", 1001, 1001),
        ];
        assert_eq!(
            found(&max),
            vec![
                ("a".into(), Ahead, 1, 0, u64::MAX - 1000),
                ("a".into(), Back, 1, 1, u64::MAX - 1000)
            ]
        );
    }

    #[test]
    fn only_accepted_events_end_a_silence() {
        let (d, k) = (tmpdir("alive"), [5u8; 32]);
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&k)))
            .unwrap();
        accepted(&mut s, &k, 0);
        let host = ("acme".to_string(), "web-1".to_string());
        // quiet since long ago, in the server's memory
        s.tracker.last_seen.insert(host.clone(), 1);
        let forged = signed_line(&[6; 32], 0, 1, crate::AGENT_HEARTBEAT_EVENT, "{}");
        let resent = signed_line(&k, 0, 0, "log.line", "x");
        for (line, want) in [(forged, "Rejected"), (resent, "AlreadyLogged")] {
            let got = format!("{:?}", s.submit(&line, true).unwrap());
            assert!(got.starts_with(want), "{got}");
            assert_eq!(s.tracker.last_seen[&host], 1, "{want} counted as alive");
        }
        let beat = signed_line(&k, 0, 1, crate::AGENT_HEARTBEAT_EVENT, "{}");
        s.submit(&beat, true).unwrap();
        assert!(s.tracker.last_seen[&host] > 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn touched_decoys_are_logged_once_an_hour_per_host() {
        let d = tmpdir("decoy");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let (a, b) = ([5u8; 32], [6u8; 32]);
        for (h, k) in [("web-1", &a), ("web-2", &b)] {
            s.register_host("acme", h, &to_hex(&agent_public_key(k)))
                .unwrap();
        }
        let line = |h: &str, k: &[u8; 32], seq, text: &str| {
            let e = Event {
                version: 1,
                tenant_id: "acme".into(),
                host_id: h.into(),
                seq_no: seq,
                agent_time: 7,
                ingest_time: 0,
                event_type: "log.line".into(),
                severity: "info".into(),
                payload: text.into(),
            };
            let auth = WireAuth {
                epoch: 0,
                sig: to_hex(&crate::agent_sign(k, &e, 0)),
                mldsa44: None,
            };
            serde_json::to_string(&Submission::from_event(&e, Some(auth))).unwrap()
        };
        // mentioned before it existed: no alert, but the scan finds it
        s.submit(&line("web-1", &a, 0, "bait-000001"), true)
            .unwrap();
        let (decoy, plant) = s
            .new_decoy(Kind::ApiKey, "wiki", Some("bait-000001"))
            .unwrap();
        assert_eq!(plant, "bait-000001\n");
        let alerts = |s: &mut Store| s.take_alerts().len();
        for (h, k, seq, text, want) in [
            ("web-1", &a, 1, "GET /?k=bait-000002", 0),
            ("web-1", &a, 2, "GET /?k=bait-000001", 1),
            ("web-1", &a, 3, "GET /?k=bait-000001", 0), // again, same host
            ("web-2", &b, 0, "GET /?k=bait-000001", 1),
        ] {
            let o = s.submit(&line(h, k, seq, text), true).unwrap();
            assert_eq!(o, Outcome::Accepted { gap: None }); // nothing told
            assert_eq!(alerts(&mut s), want, "{h} {seq}");
        }
        // an hour later it is news again
        for t in s.touched.values_mut() {
            *t -= TOUCH_QUIET_SECS;
        }
        s.submit(&line("web-1", &a, 4, "bait-000001"), true)
            .unwrap();
        assert_eq!(alerts(&mut s), 1);
        // a refused line is not an event, and touches nothing
        s.submit(&line("web-1", &b, 5, "bait-000001"), true)
            .unwrap();
        assert_eq!(alerts(&mut s), 0);

        // after a restart it is still watched; alerts are part of the log
        drop(s);
        let mut s = Store::open(&d, true).unwrap();
        assert!(s.decoys() == [&decoy]);
        let t = s.decoy_touches().unwrap();
        let got: Vec<_> = t
            .iter()
            .map(|t| (t.host_id.as_str(), t.events, t.first))
            .collect();
        assert_eq!(got, [("web-1", 4, 2), ("web-2", 1, 8)]);
        s.checkpoint().unwrap();
        let r = s.verify();
        assert_eq!((r.problems, r.warnings), (vec![], vec![]));
        drop(s);

        // quietly changing or removing decoys shows
        let f = d.join(Store::DECOYS);
        let was = std::fs::read_to_string(&f).unwrap();
        for (now, note) in [
            (was.replace("bait-000001", "bait-000009"), "was changed"),
            (was.replace("wiki", "blog"), "was changed"),
            (was.replace(&decoy.id, "d-0"), "is not in the log"),
            ("[]".into(), "but not watched"),
        ] {
            atomic_write(&f, now.as_bytes(), true).unwrap();
            let s = Store::open(&d, false).unwrap();
            assert!(s.decoys().is_empty());
            let w = s.verify().warnings;
            assert!(w.iter().any(|w| w.contains(note)), "{note}: {w:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn mentions_from_before_a_decoy_was_made_stay_quiet() {
        let (d, k) = (tmpdir("decoy-early"), [5u8; 32]);
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&k)))
            .unwrap();
        s.submit(&signed_line(&k, 0, 0, "t", "early-bait"), true)
            .unwrap();
        s.new_decoy(Kind::ApiKey, "x", Some("early-bait")).unwrap();
        drop(s);
        let mut s = Store::open(&d, true).unwrap();
        assert_eq!((s.take_alerts().len(), s.ledger.size()), (0, 3));
        // the operator can still find it
        assert_eq!(s.decoy_touches().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The program died between logging an event and logging the alert.
    #[test]
    fn an_alert_lost_in_a_crash_is_made_up_for() {
        let (d, k) = (tmpdir("decoy-crash"), [5u8; 32]);
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&k)))
            .unwrap();
        s.new_decoy(Kind::ApiKey, "x", Some("log.line-bait"))
            .unwrap();
        let touch = signed_line(&k, 0, 0, "t", "log.line-bait");
        s.submit(&touch, true).unwrap();
        drop(s);
        let f = d.join(Store::EVENTS);
        let log = std::fs::read_to_string(&f).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert!(lines[3].contains(EV_DECOY_TOUCHED));
        std::fs::write(&f, lines[..3].join("\n") + "\n").unwrap();

        // whoever only reads the store is told
        let s = Store::open(&d, false).unwrap();
        let w = s.verify().warnings.join("\n");
        assert!(w.contains("event 2 touches a decoy"), "{w}");
        drop(s);
        // whoever opens it for writing logs the alert, once
        for alerts in [1, 0] {
            let mut s = Store::open(&d, true).unwrap();
            assert_eq!(s.take_alerts().len(), alerts);
            // a re-send does not bring another one
            assert_eq!(s.submit(&touch, true).unwrap(), Outcome::AlreadyLogged);
            assert_eq!(s.take_alerts().len(), 0);
            assert_eq!(s.ledger.size(), 4);
            let w = s.verify().warnings.join("\n");
            assert!(!w.contains("touches a decoy"), "{w}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn decoy_events_in_the_log_must_make_sense() {
        let mut t = Tracker::default();
        let mut seq = 0;
        let mut ev = |typ: &str, p: String, index| {
            let e = Event {
                version: 1,
                tenant_id: LEDGER_ID.into(),
                host_id: LEDGER_ID.into(),
                seq_no: seq,
                agent_time: 1,
                ingest_time: 1,
                event_type: typ.into(),
                severity: "info".into(),
                payload: p,
            };
            seq += 1;
            t.apply_ledger_event(&e, index).is_ok()
        };
        let made = |id: &str| format!(r#"{{"decoy":"{id}","commitment":"{}"}}"#, "11".repeat(32));
        let touch = |id: &str, n: usize| {
            format!(r#"{{"decoy":"{id}","event":{n},"tenant":"a","host":"b","seq":0}}"#)
        };
        assert!(!ev(EV_DECOY_TOUCHED, touch("d-1", 0), 3));
        assert!(ev(EV_DECOY_REGISTERED, made("d-1"), 4));
        assert!(!ev(EV_DECOY_REGISTERED, made("d-1"), 5));
        assert!(ev(EV_DECOY_TOUCHED, touch("d-1", 5), 6));
        assert!(!ev(EV_DECOY_TOUCHED, touch("d-1", 7), 7));
        assert!(!ev(EV_DECOY_TOUCHED, touch("d-2", 5), 8));
        assert!(!ev(EV_DECOY_REGISTERED, "{}".into(), 9));
    }

    #[test]
    fn a_store_holds_a_hundred_decoys() {
        let d = tmpdir("many-decoys");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        for _ in 0..MAX_DECOYS {
            s.new_decoy(Kind::DbRecord, "x", None).unwrap();
        }
        assert!(s.new_decoy(Kind::DbRecord, "x", None).is_err());
        drop(s);
        assert_eq!(Store::open(&d, false).unwrap().decoys().len(), MAX_DECOYS);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A store with an enrolled host, three signed events and a checkpoint.
    fn checked_store(tag: &str, seed: &[u8; 32]) -> PathBuf {
        let d = tmpdir(tag);
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(seed)))
            .unwrap();
        for q in 0..3 {
            accepted(&mut s, seed, q);
        }
        s.checkpoint().unwrap();
        d
    }

    /// Open without the saved index: the whole log is read, as when there
    /// is none (the `replayed.json` note is about such openings).
    fn open_full(d: &Path, write: bool) -> Result<Store, String> {
        let lock = write.then(|| Lock::acquire(d).unwrap());
        Store::open_with(d, lock, false, None)
    }

    /// Replace `from` by `to` in line `n` of a store's file.
    fn edit_line(d: &Path, file: &str, n: usize, from: &str, to: &str) {
        let text = std::fs::read_to_string(d.join(file)).unwrap();
        let mut lines: Vec<String> = text.lines().map(String::from).collect();
        assert!(lines[n].contains(from), "{}", lines[n]);
        lines[n] = lines[n].replacen(from, to, 1);
        std::fs::write(d.join(file), lines.join("\n") + "\n").unwrap();
    }

    #[test]
    fn opening_skips_only_signatures_the_note_covers() {
        let seed = [5u8; 32];
        let d = checked_store("note", &seed);
        let note = d.join(Store::REPLAYED);
        // all four events are covered: their signatures are not checked again
        let mut s = open_full(&d, true).unwrap();
        assert_eq!((s.unchecked, s.ledger.size()), (4, 4));
        // later ones are
        accepted(&mut s, &seed, 3);
        drop(s);
        let s = open_full(&d, false).unwrap();
        assert_eq!((s.unchecked, s.ledger.size()), (4, 5));
        assert!(s.verify().problems.is_empty());
        // the state is the one a full check gives
        let hosts = s.tracker.hosts.clone();
        std::fs::remove_file(&note).unwrap();
        let full = open_full(&d, false).unwrap();
        assert_eq!(full.unchecked, 0);
        assert_eq!(full.ledger.root(), s.ledger.root());
        assert_eq!(full.tips_at, s.tips_at);
        assert_eq!(
            full.offsets.read(0, full.offsets.len()),
            s.offsets.read(0, s.offsets.len())
        );
        assert_eq!(full.tracker.hosts, hosts);
        assert_eq!(full.tracker.seen.entries(), s.tracker.seen.entries());
    }

    #[test]
    fn a_note_that_is_not_for_these_events_is_ignored() {
        let d = checked_store("note-bad", &[5; 32]);
        let file = d.join(Store::REPLAYED);
        let genuine = std::fs::read_to_string(&file).unwrap();
        let unchecked = || open_full(&d, false).unwrap().unchecked;
        assert_eq!(unchecked(), 4);
        let mut v: serde_json::Value = serde_json::from_str(&genuine).unwrap();
        // not signed for this size or root, another version, not a note
        v["size"] = 3.into();
        std::fs::write(&file, v.to_string()).unwrap();
        assert_eq!(unchecked(), 0);
        for (from, to) in [("\"version\":1", "\"version\":2"), ("{", "")] {
            std::fs::write(&file, genuine.replacen(from, to, 1)).unwrap();
            assert_eq!(unchecked(), 0, "{to:?}");
        }
        // another log's note, properly signed by that log
        let other = checked_store("note-other", &[5; 32]);
        std::fs::copy(other.join(Store::REPLAYED), &file).unwrap();
        assert_eq!(unchecked(), 0);
        // this log's note, but the store is now shorter, or different
        std::fs::write(&file, &genuine).unwrap();
        let ev = d.join(Store::EVENTS);
        let events = std::fs::read_to_string(&ev).unwrap();
        let three: String = events.split_inclusive('\n').take(3).collect();
        std::fs::write(&ev, three).unwrap();
        let s = open_full(&d, false).unwrap();
        assert_eq!((s.unchecked, s.ledger.size()), (0, 3));
        assert_eq!(s.tracker.seen.entries().len(), 2);
        std::fs::write(&ev, events).unwrap();
        edit_line(
            &d,
            Store::EVENTS,
            2,
            "\"payload\":\"x\"",
            "\"payload\":\"y\"",
        );
        let s = open_full(&d, false).unwrap();
        assert_eq!((s.unchecked, s.ledger.size()), (0, 4));
        assert_eq!(s.replay_problems.len(), 1, "{:?}", s.replay_problems);
        assert!(s.replay_problems[0].contains("does not verify"));
    }

    #[test]
    fn verify_checks_the_signatures_opening_skipped() {
        let d = checked_store("note-verify", &[5; 32]);
        // a changed agent signature does not change the tree
        let text = std::fs::read_to_string(d.join(Store::EVENTS)).unwrap();
        let rec: Record = serde_json::from_str(text.lines().nth(2).unwrap()).unwrap();
        let sig = rec.auth.unwrap().sig;
        edit_line(&d, Store::EVENTS, 2, &sig, &"0".repeat(128));
        let s = open_full(&d, false).unwrap();
        assert_eq!((s.unchecked, s.replay_problems.len()), (4, 0));
        let fast = s.verify().problems;
        assert_eq!(fast.len(), 1, "{fast:?}");
        assert!(fast[0].starts_with("event 2 ") && fast[0].contains("does not verify"));
        std::fs::remove_file(d.join(Store::REPLAYED)).unwrap();
        assert_eq!(open_full(&d, false).unwrap().verify().problems, fast);
        // events removed while a store is open
        std::fs::write(d.join(Store::EVENTS), "").unwrap();
        assert!(s.verify().problems[0].contains("changed while"));
    }

    /// Someone who can write to the store appends a key change for a host,
    /// to their own key, without its signature. The log then signs a
    /// checkpoint over it. That must not make the key change count.
    #[test]
    fn a_checkpoint_over_a_forged_event_does_not_make_it_trusted() {
        let (seed, thief) = ([5u8; 32], [66u8; 32]);
        let d = checked_store("note-forged", &seed);
        let note = std::fs::read(d.join(Store::REPLAYED)).unwrap();
        let payload = serde_json::json!({
            "epoch": 1,
            "ed25519": to_hex(&agent_public_key(&thief)),
        });
        let line = signed_line(&thief, 0, 3, AGENT_KEY_EVENT, &payload.to_string());
        let sub: Submission = serde_json::from_str(&line).unwrap();
        let rec = Record {
            event: WireEvent::from(&sub.event(1)),
            auth: sub.auth.clone(),
        };
        append_line(
            &d.join(Store::EVENTS),
            &serde_json::to_string(&rec).unwrap(),
        )
        .unwrap();
        let mut s = open_full(&d, true).unwrap();
        assert_eq!(s.replay_problems.len(), 1);
        s.checkpoint().unwrap();
        drop(s);
        // no note covers the forged event, so it is found every time
        assert_eq!(std::fs::read(d.join(Store::REPLAYED)).unwrap(), note);
        let s = open_full(&d, false).unwrap();
        // nor does a note of the right size and root by any other key
        let (size, root) = (s.ledger.size() as u64, s.ledger.root());
        let other = HybridCheckpointSigner::from_seeds(&thief, &thief);
        let forged = Replayed {
            version: 1,
            size,
            root: to_hex(&root),
            mldsa_sig: to_hex(&other.sign_replayed(size, &root).unwrap()),
        };
        let forged = serde_json::to_string(&forged).unwrap();
        std::fs::write(d.join(Store::REPLAYED), forged).unwrap();
        let s = open_full(&d, false).unwrap();
        assert_eq!((s.unchecked, s.replay_problems.len()), (0, 1));
        std::fs::write(d.join(Store::REPLAYED), note).unwrap();
        let mut s = open_full(&d, true).unwrap();
        assert_eq!((s.unchecked, s.replay_problems.len()), (4, 1));
        assert_eq!(s.verify().problems.len(), 1);
        let stolen = s.submit(&signed_line(&thief, 1, 4, "log.line", "x"), true);
        assert!(matches!(stolen.unwrap(), Outcome::Rejected(_)));
        accepted(&mut s, &seed, 4);
    }

    #[test]
    fn a_rotated_log_key_writes_its_own_note() {
        let d = checked_store("note-rotate", &[5; 32]);
        let mut s = Store::open(&d, true).unwrap();
        s.rotate_key(None).unwrap();
        let n = s.ledger.size();
        drop(s);
        let s = Store::open(&d, false).unwrap();
        assert_eq!(s.unchecked, n);
        assert!(s.verify().problems.is_empty());
    }

    /// Sequence warnings of `verify` after web-1 logged 0..=2, was revoked
    /// and enrolled again, and its new agent logged `then`.
    fn sequence_warnings_after_a_new_enrolment(tag: &str, then: &[u64]) -> Vec<String> {
        let d = tmpdir(tag);
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let (old, new) = ([5u8; 32], [6u8; 32]);
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&old)))
            .unwrap();
        for q in 0..3 {
            accepted(&mut s, &old, q);
        }
        s.revoke_host("acme", "web-1", "stolen").unwrap();
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&new)))
            .unwrap();
        for q in then {
            let line = signed_line(&new, 0, *q, "log.line", "x");
            let r = s.submit(&line, true).unwrap();
            assert!(matches!(r, Outcome::Accepted { .. }), "{r:?}");
        }
        s.checkpoint().unwrap();
        let live = s.verify();
        drop(s);
        let reopened = Store::open(&d, false).unwrap().verify();
        assert!(live.problems.is_empty(), "{live:?}");
        assert_eq!(live.warnings, reopened.warnings);
        live.warnings
    }

    #[test]
    fn a_new_enrolment_starts_a_new_sequence_in_verify() {
        let w = sequence_warnings_after_a_new_enrolment("reenrol-clean", &[0, 1, 2, 3]);
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn events_lost_at_the_start_of_a_new_enrolment_are_reported() {
        // 3 follows the old agent's 2, but the new agent's 0..=2 are missing
        let w = sequence_warnings_after_a_new_enrolment("reenrol-gap", &[3]);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("gap") && w[0].ends_with("expected 0, got 3"),
            "{w:?}"
        );
    }

    #[test]
    fn revoked_hosts_are_refused_until_enrolled_with_a_new_key() {
        let d = tmpdir("revoke");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let old = [5u8; 32];
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&old)))
            .unwrap();
        assert_eq!(
            s.submit(&signed_line(&old, 0, 0, "log.line", "a"), true)
                .unwrap(),
            Outcome::Accepted { gap: None }
        );
        // reasons are checked; unknown hosts cannot be revoked
        assert!(s.revoke_host("acme", "web-1", "").is_err());
        assert!(s.revoke_host("acme", "web-1", "bad\nreason").is_err());
        assert!(s.revoke_host("acme", "web-1", &"x".repeat(301)).is_err());
        assert!(s.revoke_host("acme", "nope", "lost").is_err());
        // exactly 300 characters is allowed, counted as characters, not bytes
        s.revoke_host("acme", "web-1", &"é".repeat(300)).unwrap();
        assert_eq!(s.revoked_hosts(), vec![("acme".into(), "web-1".into())]);
        assert!(s.revoke_host("acme", "web-1", "again").is_err());
        // the stolen key can no longer log anything, signed or not
        let r = s
            .submit(&signed_line(&old, 0, 1, "log.line", "b"), true)
            .unwrap();
        assert!(
            matches!(&r, Outcome::Rejected(m) if m.contains("revoked")),
            "{r:?}"
        );
        let mut unsigned: Submission =
            serde_json::from_str(&signed_line(&old, 0, 2, "log.line", "c")).unwrap();
        unsigned.auth = None;
        let r = s
            .submit(&serde_json::to_string(&unsigned).unwrap(), false)
            .unwrap();
        assert!(matches!(r, Outcome::Rejected(_)));
        // a revoked host is not reported as silent
        assert!(s.silent_hosts(0, u64::MAX).is_empty());
        // re-enrolment needs a key never used before
        assert!(s
            .register_host("acme", "web-1", &to_hex(&agent_public_key(&old)))
            .unwrap_err()
            .contains("already enrolled once"));
        let new = [7u8; 32];
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&new)))
            .unwrap();
        assert!(s.revoked_hosts().is_empty());
        // the new agent starts its own sequence at 0
        assert_eq!(
            s.submit(&signed_line(&new, 0, 0, "log.line", "fresh"), true)
                .unwrap(),
            Outcome::Accepted { gap: None }
        );
        // and the old key still cannot sign for the host
        assert!(matches!(
            s.submit(&signed_line(&old, 0, 1, "log.line", "d"), true)
                .unwrap(),
            Outcome::Rejected(_)
        ));
        s.checkpoint().unwrap();
        // everything replays: a fresh open reaches the same state, verify passes
        drop(s);
        let s = Store::open(&d, false).unwrap();
        let rep = s.verify();
        assert!(rep.problems.is_empty(), "{:?}", rep.problems);
        assert!(s.revoked_hosts().is_empty());
        let mut s = Store::open(&d, true).unwrap();
        s.revoke_host("acme", "web-1", "retired").unwrap();
        drop(s);
        let s = Store::open(&d, false).unwrap();
        assert_eq!(s.revoked_hosts().len(), 1);
    }

    fn plain(seq: u64, payload: &str) -> String {
        format!(
            "{{\"version\":1,\"tenant_id\":\"t\",\"host_id\":\"h\",\"seq_no\":{seq},\
             \"agent_time\":1,\"type\":\"x\",\"severity\":\"info\",\"payload\":\"{payload}\"}}"
        )
    }

    /// With the tree's full tiles and the event offsets in scratch files,
    /// a log of several tiles gives the same roots, proofs and C2SP tiles
    /// as one kept in memory, and memory holds only a tile or so.
    #[test]
    fn a_long_log_answers_from_disk_as_from_memory() {
        let d = tmpdir("long");
        Store::init(&d).unwrap();
        Store::c2sp_init(&d, "mnz.example/test-log", None).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let n = 3 * 256 + 41;
        for i in 0..n as u64 {
            s.submit(&plain(i, &format!("e{i}")), false).unwrap();
            if i == 299 {
                s.checkpoint().unwrap();
            }
        }
        s.checkpoint().unwrap();
        assert!(
            s.ledger.held_hashes() < 2 * (2 * 256 + 16),
            "{}",
            s.ledger.held_hashes()
        );
        assert!(s.offsets.held() < 256, "{}", s.offsets.held());
        assert!(
            s.tracker.seen.held() < 256 * 512 + 4096,
            "{}",
            s.tracker.seen.held()
        );
        // an early event sent again is still recognised, a changed one is not
        assert_eq!(
            s.submit(&plain(5, "e5"), false).unwrap(),
            Outcome::AlreadyLogged
        );
        assert!(matches!(
            s.submit(&plain(5, "changed"), false).unwrap(),
            Outcome::Rejected(_)
        ));
        let n = n + 1; // the rejection is logged too

        let events: Vec<Event> = (0..n)
            .map(|i| (&s.read_record(i).unwrap().event).into())
            .collect();
        let mut mem = LogIndex::new();
        for e in &events {
            mem.append(e);
        }
        for size in [1, 255, 256, 300, 513, n] {
            assert_eq!(s.ledger.try_root_at(size).unwrap(), mem.root_at(size));
            assert_eq!(
                s.ledger.try_rfc6962_root_at(size).unwrap(),
                mem.rfc6962_root_at(size)
            );
            assert_eq!(
                s.ledger.try_inclusion_proof_at(size / 3, size).unwrap(),
                mem.inclusion_proof_at(size / 3, size)
            );
            assert_eq!(
                s.ledger
                    .try_consistency_proof_between(size / 2, size)
                    .unwrap(),
                mem.consistency_proof_between(size / 2, size)
            );
        }
        let entries: Vec<Vec<u8>> = events.iter().map(Event::canonical).collect();
        let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        let mut want = std::collections::BTreeMap::new();
        for size in [300, n] {
            want.extend(c2sp::tlog_tiles(&refs, size).unwrap());
        }
        let mut got = std::collections::BTreeMap::new();
        s.each_tile(&[300, n], &mut |p, b| {
            got.insert(p, b);
            Ok(())
        })
        .unwrap();
        assert_eq!(got, want);

        drop(s);
        let r = Store::open(&d, false).unwrap().verify();
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!((r.events, r.checkpoints), (n, 2));
    }

    /// An event of host `h` (several hosts, so the re-send index has many).
    fn of_host(h: u64, seq: u64) -> String {
        format!(
            "{{\"version\":1,\"tenant_id\":\"t\",\"host_id\":\"h{h}\",\"seq_no\":{seq},\
             \"agent_time\":1,\"type\":\"x\",\"severity\":\"info\",\"payload\":\"p{seq}\"}}"
        )
    }

    /// The state opening built, compared with what reading everything gives.
    fn same_as_full(s: &Store) {
        let full = open_full(&s.dir, false).unwrap();
        let n = full.ledger.size();
        assert_eq!(s.ledger.size(), n);
        assert_eq!(s.ledger.try_root_at(n), full.ledger.try_root_at(n));
        assert_eq!(
            s.ledger.try_rfc6962_root_at(n),
            full.ledger.try_rfc6962_root_at(n)
        );
        assert_eq!(s.ledger.chain_tip(), full.ledger.chain_tip());
        assert_eq!(s.events_len, full.events_len);
        assert_eq!(s.tips_at, full.tips_at);
        assert_eq!(s.offsets.read(0, n), full.offsets.read(0, n));
        assert_eq!(s.tracker.seen.entries(), full.tracker.seen.entries());
        let t = (&s.tracker, &full.tracker);
        assert_eq!(t.0.hosts, t.1.hosts);
        assert_eq!(t.0.last, t.1.last);
        assert_eq!(t.0.last_seen, t.1.last_seen);
        assert_eq!(t.0.host_ids, t.1.host_ids);
        assert_eq!(t.0.revoked, t.1.revoked);
        assert_eq!(t.0.keys_used, t.1.keys_used);
        assert_eq!(t.0.ledger_seq, t.1.ledger_seq);
        assert_eq!(t.0.schedule, t.1.schedule);
        assert_eq!(t.0.rotations, t.1.rotations);
        assert_eq!(s.seq_anomalies, full.seq_anomalies);
        assert_eq!(s.replay_problems, full.replay_problems);
        for i in [0, n / 2, n - 1] {
            let json = |s: &Store| serde_json::to_string(&s.read_record(i).unwrap()).unwrap();
            assert_eq!(json(s), json(&full));
        }
    }

    /// A store of several hosts, with gaps, a replay, more than one tile and
    /// checkpoints; returns it open for writing.
    fn indexed_store(name: &str) -> Store {
        let d = tmpdir(name);
        Store::init(&d).unwrap();
        Store::c2sp_init(&d, "mnz.example/test-log", None).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.save_every = 1; // at every checkpoint
        for k in 0..300u64 {
            for h in 0..3 {
                let seq = if h == 2 { 2 * k } else { k };
                s.submit(&of_host(h, seq), false).unwrap();
            }
            if k == 100 {
                s.submit(&of_host(0, 50), false).unwrap(); // a replay
                s.checkpoint().unwrap();
            }
        }
        s.checkpoint().unwrap();
        s
    }

    #[test]
    fn opening_starts_from_the_saved_index() {
        let mut s = indexed_store("index");
        let d = s.dir.clone();
        let n = s.ledger.size();
        // more after the last saved index, never saved (as in a crash):
        // read on opening
        for k in 300..400u64 {
            s.submit(&of_host(1, k), false).unwrap();
        }
        s.index = None;
        drop(s);
        let r = Store::open(&d, false).unwrap();
        assert_eq!(r.from_snapshot, n);
        same_as_full(&r);
        assert!(r.verify().problems.is_empty(), "{:?}", r.verify().problems);
        // a re-send of an early event is still known
        let mut w = Store::open(&d, true).unwrap();
        assert_eq!(w.from_snapshot, n);
        same_as_full(&w);
        assert_eq!(
            w.submit(&of_host(0, 3), false).unwrap(),
            Outcome::AlreadyLogged
        );
        assert!(matches!(
            w.submit(&of_host(0, 3).replace("p3", "other"), false)
                .unwrap(),
            Outcome::Rejected(_)
        ));
        drop(w);
        // the writer saved again when it closed: nothing is left to read
        let w = Store::open(&d, true).unwrap();
        assert_eq!(w.from_snapshot, w.ledger.size());
        same_as_full(&w);
        assert!(w.verify().problems.is_empty());
    }

    /// Anything wrong with the saved index: it is not used, and the whole
    /// log is read instead.
    #[test]
    fn a_saved_index_that_does_not_check_out_is_not_used() {
        let s = indexed_store("index-bad");
        let d = s.dir.clone();
        let n = s.ledger.size();
        drop(s);
        let idx = d.join(Store::INDEX);
        let snap = idx.join(Store::SNAPSHOT);
        let genuine = std::fs::read_to_string(&snap).unwrap();
        let used = || {
            let s = Store::open(&d, false).unwrap();
            same_as_full(&s);
            s.from_snapshot
        };
        assert_eq!(used(), n);
        let file: SnapshotFile = serde_json::from_str(&genuine).unwrap();
        // the body changed, or signed by another key
        let changed = SnapshotFile {
            body: file
                .body
                .replacen("\"ledger_seq\":0", "\"ledger_seq\":1", 1),
            ..serde_json::from_str(&genuine).unwrap()
        };
        assert_ne!(changed.body, file.body);
        std::fs::write(&snap, serde_json::to_string(&changed).unwrap()).unwrap();
        assert_eq!(used(), 0);
        let other = HybridCheckpointSigner::from_seeds(&[7; 32], &[7; 32]);
        let sig = other.sign_snapshot(&sha3(&[file.body.as_bytes()])).unwrap();
        let forged = SnapshotFile {
            mldsa_sig: to_hex(&sig),
            ..serde_json::from_str(&genuine).unwrap()
        };
        std::fs::write(&snap, serde_json::to_string(&forged).unwrap()).unwrap();
        assert_eq!(used(), 0);
        std::fs::write(&snap, &genuine).unwrap();
        assert_eq!(used(), n);
        // its files damaged or cut short
        for (name, at) in [
            ("sha3.tiles", 40),
            ("rfc6962.tiles", 0),
            ("sha3.leaves", 32 * (n - 1)),
            ("rfc6962.leaves", 32 * (n - 3)),
        ] {
            let f = idx.join(name);
            let good = std::fs::read(&f).unwrap();
            let mut bad = good.clone();
            bad[at] ^= 1;
            std::fs::write(&f, &bad).unwrap();
            assert_eq!(used(), 0, "{name}");
            std::fs::write(&f, &good[..good.len() - 32]).unwrap();
            assert_eq!(used(), 0, "{name} cut");
            std::fs::write(&f, &good).unwrap();
        }
        let f = idx.join(Store::OFFSETS);
        let good = std::fs::read(&f).unwrap();
        let mut bad = good.clone();
        bad[good.len() - 1] ^= 1;
        std::fs::write(&f, &bad).unwrap();
        assert_eq!(used(), 0, "offsets");
        std::fs::write(&f, &good).unwrap();
        assert_eq!(used(), n);
        // events.jsonl cut short, or its last saved event changed
        let ev = d.join(Store::EVENTS);
        let events = std::fs::read_to_string(&ev).unwrap();
        let fewer: String = events.split_inclusive('\n').take(n - 1).collect();
        std::fs::write(&ev, fewer).unwrap();
        assert_eq!(used(), 0, "shorter");
        std::fs::write(&ev, &events).unwrap();
        edit_line(
            &d,
            Store::EVENTS,
            n - 1,
            "\"payload\":\"p",
            "\"payload\":\"q",
        );
        assert_eq!(used(), 0, "last changed");
        std::fs::write(&ev, &events).unwrap();
        assert_eq!(used(), n);
        // the writer that read everything saves a good one again
        std::fs::remove_file(&snap).unwrap();
        drop(Store::open(&d, true).unwrap());
        assert_eq!(used(), n);
    }

    /// The index is saved by a checkpoint once `save_every` events are new,
    /// and when the writer closes; not by a store given up for a new one.
    #[test]
    fn the_index_is_saved_now_and_then_and_on_closing() {
        let d = tmpdir("index-when");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.save_every = 10;
        let mut seq = 0;
        let mut add = |s: &mut Store, n: usize| {
            for _ in 0..n {
                s.submit(&of_host(0, seq), false).unwrap();
                seq += 1;
            }
            s.checkpoint().unwrap();
        };
        add(&mut s, 5);
        assert_eq!(s.saved_at, 0);
        add(&mut s, 5);
        assert_eq!(s.saved_at, 10);
        add(&mut s, 3);
        assert_eq!(s.saved_at, 10);
        // a failed batch: the store is opened again, the old one saves nothing
        s.begin_batch().unwrap();
        s.submit(&of_host(0, seq), false).unwrap();
        s.broken = Some("test".into());
        s.reopen().unwrap();
        assert_eq!((s.from_snapshot, s.ledger.size()), (10, 14));
        drop(s);
        let s = Store::open(&d, false).unwrap();
        assert_eq!(s.from_snapshot, 14);
        same_as_full(&s);
    }

    /// `verify` compares both trees of the saved index with the log: one
    /// wrong tree is enough to report it.
    #[test]
    fn verify_finds_either_tree_of_the_saved_index_wrong() {
        let w = indexed_store("index-trees");
        let d = w.dir.clone();
        let n = w.ledger.size();
        drop(w);
        let mut other = LogIndex::new();
        let mut e = crate::bundle::sample_events().remove(0);
        for k in 0..n as u64 {
            e.seq_no = k;
            other.append(&e);
        }
        let blamed = |s: &Store| {
            s.verify()
                .problems
                .iter()
                .any(|p| p.contains("saved index"))
        };
        let mut s = Store::open(&d, false).unwrap();
        assert_eq!(s.from_snapshot, n);
        assert!(!blamed(&s));
        std::mem::swap(&mut s.ledger.sha3, &mut other.sha3);
        assert!(blamed(&s), "only the SHA3-256 tree is wrong");
        std::mem::swap(&mut s.ledger.sha3, &mut other.sha3);
        assert!(!blamed(&s));
        std::mem::swap(&mut s.ledger.rfc6962, &mut other.rfc6962);
        assert!(blamed(&s), "only the RFC 6962 tree is wrong");
    }

    /// Events logged after a reader opened the store are no sign that its
    /// saved index is wrong.
    #[test]
    fn events_logged_meanwhile_do_not_make_the_saved_index_wrong() {
        let mut w = indexed_store("index-meanwhile");
        let r = Store::open(&w.dir, false).unwrap();
        assert!(r.from_snapshot > 0);
        w.submit(&of_host(1, 1000), false).unwrap();
        assert_eq!(w.ledger.size(), r.ledger.size() + 1);
        assert!(r.verify().problems.is_empty(), "{:?}", r.verify().problems);
    }

    /// An event changed in events.jsonl after the index was saved: opening
    /// does not read it, but it is never served, and verify finds it.
    #[test]
    fn an_event_changed_after_it_was_saved_is_never_served() {
        let s = indexed_store("index-edit");
        let d = s.dir.clone();
        let n = s.ledger.size();
        drop(s);
        edit_line(&d, Store::EVENTS, 10, "\"payload\":\"p", "\"payload\":\"q");
        let s = Store::open(&d, false).unwrap();
        assert_eq!(s.from_snapshot, n);
        let e = s.prove(None, Some(10), None).err().unwrap();
        assert!(e.contains("not the event the log holds"), "{e}");
        assert!(s.prove(None, Some(11), None).is_ok());
        let p = s.verify().problems;
        assert!(p.iter().any(|x| x.contains("saved index")), "{p:?}");
        assert!(
            p.iter().any(|x| x.contains("do not match its root")),
            "{p:?}"
        );
    }

    /// A reader starts from the writer's saved index, never writes to its
    /// files, and goes on with what the writer adds.
    #[test]
    fn readers_never_write_the_writers_index() {
        let mut w = indexed_store("index-readers");
        let d = w.dir.clone();
        let idx = d.join(Store::INDEX);
        let files = || -> Vec<(String, Vec<u8>)> {
            let mut v: Vec<_> = std::fs::read_dir(&idx)
                .unwrap()
                .map(|e| e.unwrap())
                .map(|e| {
                    (
                        e.file_name().into_string().unwrap(),
                        std::fs::read(e.path()).unwrap(),
                    )
                })
                .collect();
            v.sort();
            v
        };
        let mut r = Store::open(&d, false).unwrap();
        assert!(r.from_snapshot > 0);
        let before = files();
        for k in 300..700u64 {
            w.submit(&of_host(0, k), false).unwrap();
        }
        let at_writer = files();
        r.refresh().unwrap();
        assert_eq!(files(), at_writer, "the reader wrote");
        same_as_full(&r);
        assert_ne!(before, at_writer);
        // the writer opened again cuts back to its saved index and goes on
        drop(w);
        let mut w = Store::open(&d, true).unwrap();
        w.submit(&of_host(0, 700), false).unwrap();
        w.checkpoint().unwrap();
        r.refresh().unwrap();
        same_as_full(&r);
        same_as_full(&w);
        assert!(r.verify().problems.is_empty());
    }

    /// Events written in one batch are judged one after another as usual,
    /// and reach the disk with one sync.
    #[test]
    fn a_batch_is_judged_in_order_and_kept() {
        let d = tmpdir("batch");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.submit(&plain(0, "a"), false).unwrap();
        s.begin_batch().unwrap();
        assert!(s.begin_batch().is_err(), "one batch at a time");
        let got: Vec<Outcome> = [plain(1, "b"), plain(1, "b"), plain(5, "c"), plain(2, "x")]
            .iter()
            .map(|l| s.submit(l, false).unwrap())
            .collect();
        assert_eq!(
            got,
            [
                Outcome::Accepted { gap: None },
                Outcome::AlreadyLogged,
                Outcome::Accepted { gap: Some((2, 5)) },
                Outcome::Rejected("sequence number 2 is behind 5 (replay or reorder)".into()),
            ]
        );
        // nothing unsynced may be covered by a checkpoint
        assert!(s.checkpoint().unwrap_err().contains("batch"));
        s.commit_batch().unwrap();
        assert!(s.commit_batch().is_err(), "no batch open");
        s.checkpoint().unwrap();
        drop(s);
        let r = Store::open(&d, false).unwrap().verify();
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!(r.events, 4); // three accepted, and the record of the refusal
    }

    /// A store kept open and refreshed answers like one opened afresh.
    #[test]
    fn a_refreshed_store_equals_a_fresh_one() {
        let d = tmpdir("refresh");
        Store::init(&d).unwrap();
        Store::c2sp_init(&d, "log.example/r", None).unwrap();
        let mut w = Store::open(&d, true).unwrap();
        let mut kept = Store::open(&d, false).unwrap();
        for round in 0..6u64 {
            for i in 0..round {
                let seq = round * 10 + i;
                let l = format!(
                    "{{\"version\":1,\"tenant_id\":\"t\",\"host_id\":\"h\",\"seq_no\":{seq},\
                     \"agent_time\":1,\"type\":\"x\",\"severity\":\"info\",\"payload\":\"p\"}}"
                );
                w.submit(&l, false).unwrap();
            }
            if round == 4 {
                w.rotate_key(None).unwrap();
            }
            w.checkpoint().unwrap();
            // and something the checkpoint does not cover
            w.append_ledger_event(EV_REJECTED, "warn", "x").unwrap();
            kept.refresh().unwrap();
            let fresh = Store::open(&d, false).unwrap();
            let (a, b) = (kept.verify(), fresh.verify());
            assert_eq!(a.problems, b.problems);
            assert_eq!((a.warnings, a.events), (b.warnings, b.events));
            assert!(a.problems.is_empty(), "{:?}", a.problems);
            assert_eq!(kept.key_id(), w.key_id());
            for c in fresh.checkpoints() {
                let c = Some(c.checkpoint.counter);
                assert_eq!(
                    kept.prove(c, Some(0), Some(1)).map(|b| b.to_json()),
                    fresh.prove(c, Some(0), Some(1)).map(|b| b.to_json())
                );
            }
        }
        // a torn final line waits; a file that went back is an error
        let ev = d.join(Store::EVENTS);
        let len = std::fs::metadata(&ev).unwrap().len();
        let mut f = std::fs::OpenOptions::new().append(true).open(&ev).unwrap();
        std::io::Write::write_all(&mut f, b"{\"half").unwrap();
        let n = kept.ledger.size();
        kept.refresh().unwrap();
        assert_eq!(kept.ledger.size(), n);
        f.set_len(len - 5).unwrap();
        assert!(kept.refresh().unwrap_err().contains("shorter"));
    }

    /// A store put in place of the one that was opened is noticed.
    #[test]
    fn refresh_does_not_mix_two_stores() {
        let d = tmpdir("refresh-other");
        let line = |p: &str, seq: u64| {
            format!(
                "{{\"version\":1,\"tenant_id\":\"t\",\"host_id\":\"h\",\"seq_no\":{seq},\
                 \"agent_time\":1,\"type\":\"x\",\"severity\":\"info\",\"payload\":\"{p}\"}}"
            )
        };
        Store::init(&d).unwrap();
        let mut w = Store::open(&d, true).unwrap();
        w.submit(&line("aaa", 0), false).unwrap();
        let mut kept = Store::open(&d, false).unwrap();
        let ev = d.join(Store::EVENTS);
        drop(w);
        let text = std::fs::read_to_string(&ev).unwrap();
        std::fs::write(&ev, text.replace("aaa", "bbb")).unwrap();
        let mut w = Store::open(&d, true).unwrap();
        w.submit(&line("ccc", 1), false).unwrap();
        w.checkpoint().unwrap();
        assert!(kept.refresh().is_err());
    }

    #[test]
    fn keys_file_versions_are_strict() {
        let d = tmpdir("keysv");
        Store::init(&d).unwrap();
        let k = d.join("keys.json");
        let text = std::fs::read_to_string(&k).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let put = |v: &serde_json::Value| {
            std::fs::remove_file(&k).unwrap();
            crate::fsutil::create_secret(&k, v.to_string().as_bytes()).unwrap();
        };
        // version 2 needs a token reference, not a seed
        v["version"] = 2.into();
        put(&v);
        assert!(Store::open(&d, true)
            .err()
            .unwrap()
            .contains("do not match"));
        v["version"] = 3.into();
        put(&v);
        assert!(Store::open(&d, true).err().unwrap().contains("unsupported"));
        // a version-2 file with a token reference opens WITHOUT the token
        // (read-only use never needs it) and fails cleanly only on signing
        v["version"] = 2.into();
        let seed = v["ed25519_seed"].take();
        v.as_object_mut().unwrap().remove("ed25519_seed");
        let pk = crate::Ed25519Signer::public_key(&crate::SeedSigner::new(
            &parse_seed(seed.as_str().unwrap()).unwrap(),
        ));
        v["ed25519_pkcs11"] = serde_json::json!({
            "module": "/nonexistent/libtoken.so",
            "token": "t",
            "key": "k",
            "public_key": to_hex(&pk),
        });
        put(&v);
        let s = Store::open(&d, true).unwrap();
        assert!(s.key_location().contains("PKCS#11"));
        assert!(s.verify().problems.is_empty());
        drop(s);
        let mut s = Store::open(&d, true).unwrap();
        std::env::set_var("MNZ_PKCS11_PIN", "0000");
        let e = s.checkpoint().unwrap_err();
        assert!(e.contains("PKCS#11"), "{e}");
        assert!(s.checkpoints().is_empty()); // nothing half-written
    }

    fn accepted(s: &mut Store, seed: &[u8; 32], seq: u64) {
        assert_eq!(
            s.submit(&signed_line(seed, 0, seq, "log.line", "x"), true)
                .unwrap(),
            Outcome::Accepted { gap: None }
        );
    }

    /// An auditor's policy that trusts exactly these log keys.
    fn pinned(keys: WireTrustedKeys) -> crate::bundle::TrustPolicy {
        crate::bundle::TrustPolicy {
            log_keys: keys,
            ..Default::default()
        }
    }

    fn rotation_payload(r: &KeyRotation) -> String {
        serde_json::to_string(&WireKeyRotation::from_rotation(r)).unwrap()
    }

    #[test]
    fn log_key_rotation_end_to_end() {
        use crate::bundle::TrustPolicy;
        #[allow(unused_assignments)]
        let mut tp = TrustPolicy::default();
        use crate::bundle::verify_bundle;
        let d = tmpdir("rotate");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let agent = [5u8; 32];
        s.register_host("acme", "web-1", &to_hex(&agent_public_key(&agent)))
            .unwrap();
        accepted(&mut s, &agent, 0);
        let c1 = s.checkpoint().unwrap();
        let (k1, pin1) = s.public_keys();
        let (old, _) = KeysFile::load(&d.join("keys.json")).unwrap();
        let r = s.rotate_key(None).unwrap();
        assert_eq!((r.handover_counter, r.old_key_id()), (2, k1));
        assert_eq!(r.new_key_id(), s.key_id());
        assert!(!d.join("keys.next.json").exists());
        // checkpoint 2 is the old key's last, and it covers the rotation
        let c2 = s.checkpoints()[1].clone();
        assert_eq!(
            (c2.checkpoint.counter, c2.checkpoint.key_id),
            (2, to_hex(&k1))
        );
        assert_eq!(c2.checkpoint.size as usize, s.ledger.size());
        accepted(&mut s, &agent, 1);
        let c3 = s.checkpoint().unwrap();
        assert_eq!(c3.checkpoint.key_id, to_hex(&s.key_id()));
        let rep = s.verify();
        assert!(
            rep.problems.is_empty() && rep.warnings.is_empty(),
            "{rep:?}"
        );

        // an auditor that pinned the first key follows the rotation
        let b = s.prove(None, Some(1), Some(c1.checkpoint.size)).unwrap();
        assert_eq!(b.key_rotations.len(), 1);
        tp = pinned(pin1.clone());
        let v = verify_bundle(&b, &tp);
        assert!(v.overall_ok, "{v:?}");
        assert_eq!(
            (v.rotations_ok, v.key_pin_ok, v.rotations_followed),
            (Some(true), Some(true), 1)
        );
        // a hybrid log's identity needs both halves pinned: either alone
        // follows the chain but does not authenticate the signer
        for (e, m) in [(true, false), (false, true)] {
            let half = pinned(WireTrustedKeys {
                ed25519: pin1.ed25519.clone().filter(|_| e),
                mldsa: pin1.mldsa.clone().filter(|_| m),
            });
            let v = verify_bundle(&b, &half);
            assert!(v.signature_valid && !v.identity_authenticated && !v.overall_ok);
        }
        // without the rotations, the old pin does not match
        let mut x = b.clone();
        x.key_rotations.clear();
        let v = verify_bundle(&x, &tp);
        assert!(!v.overall_ok && v.key_pin_ok == Some(false) && v.rotations_ok.is_none());
        // a tampered rotation fails the bundle, pinned or not
        let mut x = b.clone();
        x.key_rotations[0].handover_counter = 3;
        let v = verify_bundle(&x, &tp);
        assert!(!v.overall_ok && v.rotations_ok == Some(false), "{v:?}");
        tp = TrustPolicy::default();
        let v = verify_bundle(&x, &tp);
        assert!(!v.overall_ok && v.rotations_ok == Some(false), "{v:?}");
        // a pin outside the chain fails, and says which half
        let x = b.clone();
        tp = pinned(WireTrustedKeys {
            ed25519: Some(to_hex(&[9u8; 32])),
            mldsa: None,
        });
        let v = verify_bundle(&x, &tp);
        assert!(!v.overall_ok && v.key_pin_ok == Some(false));
        assert!(v
            .notes
            .iter()
            .any(|n| n.contains("ed25519 public key does not match")));
        assert!(!v
            .notes
            .iter()
            .any(|n| n.contains("ML-DSA public key does not match")));
        // the old key's own checkpoints verify under the old pin
        let x = s.prove(Some(2), None, None).unwrap();
        tp = pinned(pin1.clone());
        let v = verify_bundle(&x, &tp);
        assert!(v.overall_ok && v.rotations_followed == 0, "{v:?}");
        // the new key's pin does not vouch for them
        tp = pinned(s.public_keys().1);
        assert!(!verify_bundle(&x, &tp).overall_ok);

        // the retired key signs after its handover: bundles and verify fail
        let late = old
            .try_sign(s.ledger.checkpoint_hybrid(4, now_secs()))
            .unwrap();
        let late = StoredCheckpoint::from_hybrid(&late);
        let mut x = b.clone();
        x.checkpoint = late.checkpoint.clone();
        x.signatures = late.signatures.clone();
        (x.inclusion, x.consistency) = (None, None);
        let v = verify_bundle(&x, &tp);
        assert!(!v.overall_ok && v.rotations_ok == Some(false), "{v:?}");
        append_line(
            &d.join("checkpoints.jsonl"),
            &serde_json::to_string(&late).unwrap(),
        )
        .unwrap();
        drop(s);
        let rep = Store::open(&d, false).unwrap().verify();
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("checkpoint 4: signed by a key that is not this store's key")),
            "{rep:?}"
        );
    }

    #[test]
    fn rotations_chain_and_survive_reopening() {
        use crate::bundle::TrustPolicy;
        #[allow(unused_assignments)]
        let mut tp = TrustPolicy::default();
        let d = tmpdir("rotate2");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        let (k1, pin1) = s.public_keys();
        // before any checkpoint, the handover is checkpoint 1
        assert_eq!(s.rotate_key(None).unwrap().handover_counter, 1);
        let (_, pin2) = s.public_keys();
        s.checkpoint().unwrap();
        assert_eq!(s.rotate_key(None).unwrap().handover_counter, 3);
        s.checkpoint().unwrap();
        drop(s);
        let mut s = Store::open(&d, false).unwrap();
        let sched = s.schedule();
        assert_eq!(
            (sched.first(), sched.rotations(), sched.current()),
            (k1, 2, s.key_id())
        );
        assert_eq!(s.key_rotations().len(), 2);
        assert!(s.verify().problems.is_empty());
        let b = s.prove(None, None, None).unwrap();
        tp = pinned(pin1.clone());
        let v = crate::bundle::verify_bundle(&b, &tp);
        assert!(v.overall_ok && v.rotations_followed == 2, "{v:?}");
        // checkpoint 3 is the second key's last (its handover): from the
        // first key that is exactly one rotation, not two
        let b = s.prove(Some(3), None, None).unwrap();
        tp = pinned(pin1);
        let v = crate::bundle::verify_bundle(&b, &tp);
        assert!(v.overall_ok && v.rotations_followed == 1, "{v:?}");
        // pinned to the middle key, the latest checkpoint is one rotation on
        let b = s.prove(None, None, None).unwrap();
        tp = pinned(pin2);
        let v = crate::bundle::verify_bundle(&b, &tp);
        assert!(v.overall_ok && v.rotations_followed == 1, "{v:?}");
        // read-only stores cannot rotate
        assert!(s.rotate_key(None).unwrap_err().contains("for writing"));
    }

    #[test]
    fn interrupted_rotations_are_finished_or_undone() {
        // (a) crashed before the rotation was logged: the unused key goes
        let d = tmpdir("rot-crash-a");
        Store::init(&d).unwrap();
        let next_path = d.join("keys.next.json");
        let k1 = Store::open(&d, false).unwrap().key_id();
        KeysFile::generate(None)
            .unwrap()
            .write_new(&next_path)
            .unwrap();
        let rep = Store::open(&d, false).unwrap().verify();
        assert!(rep
            .warnings
            .iter()
            .any(|w| w.contains("interrupted key rotation")));
        assert!(rep.problems.is_empty());
        let s = Store::open(&d, true).unwrap();
        assert!(!next_path.exists());
        assert_eq!(s.key_id(), k1);
        drop(s);

        // (b) crashed after logging it, before the handover checkpoint
        let d = tmpdir("rot-crash-b");
        Store::init(&d).unwrap();
        let next_path = d.join("keys.next.json");
        let mut s = Store::open(&d, true).unwrap();
        s.checkpoint().unwrap();
        let k1 = s.key_id();
        KeysFile::generate(None)
            .unwrap()
            .write_new(&next_path)
            .unwrap();
        let (next, _) = KeysFile::load(&next_path).unwrap();
        let k2 = next.key_id();
        let r = s.signer().unwrap().sign_rotation(&next, 2).unwrap();
        s.append_ledger_event(EV_KEY_ROTATED, "warn", &rotation_payload(&r))
            .unwrap();
        drop(s);
        let rep = Store::open(&d, false).unwrap().verify();
        assert!(rep.problems.is_empty(), "{rep:?}");
        assert!(rep.warnings.iter().any(|w| w.contains("unfinished")));
        let mut s = Store::open(&d, true).unwrap();
        assert_eq!(s.key_id(), k2);
        assert!(!next_path.exists());
        assert_eq!(s.checkpoints().len(), 2);
        assert_eq!(s.checkpoints()[1].checkpoint.key_id, to_hex(&k1));
        s.checkpoint().unwrap();
        assert!(s.verify().problems.is_empty());
        drop(s);

        // (c) crashed after the handover checkpoint, before keys.json moved
        let d = tmpdir("rot-crash-c");
        Store::init(&d).unwrap();
        let next_path = d.join("keys.next.json");
        let mut s = Store::open(&d, true).unwrap();
        KeysFile::generate(None)
            .unwrap()
            .write_new(&next_path)
            .unwrap();
        let (next, _) = KeysFile::load(&next_path).unwrap();
        let k2 = next.key_id();
        let r = s.signer().unwrap().sign_rotation(&next, 1).unwrap();
        s.append_ledger_event(EV_KEY_ROTATED, "warn", &rotation_payload(&r))
            .unwrap();
        s.checkpoint().unwrap();
        // the next checkpoint needs the new key, which keys.json lacks
        let e = s.checkpoint().unwrap_err();
        assert!(e.contains("unfinished"), "{e}");
        drop(s);
        let mut s = Store::open(&d, true).unwrap();
        assert_eq!((s.key_id(), s.checkpoints().len()), (k2, 1));
        s.checkpoint().unwrap();
        assert!(s.verify().problems.is_empty());
        // one rotation at a time
        KeysFile::generate(None)
            .unwrap()
            .write_new(&next_path)
            .unwrap();
        assert!(s.rotate_key(None).unwrap_err().contains("in progress"));
    }

    #[test]
    fn a_rotation_finished_on_opening_is_shown_to_the_hook_before_it_is_signed() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        use std::sync::{Arc, Mutex};
        let interrupt = |s: &mut Store, at: u64| s.leave_rotation_unfinished(at);
        let d = tmpdir("rot-hook");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.checkpoint().unwrap();
        interrupt(&mut s, 2);
        drop(s);
        let cps = std::fs::read(d.join(Store::CHECKPOINTS)).unwrap();
        let (seen, fail) = (Arc::new(Mutex::new(0)), Arc::new(AtomicBool::new(true)));
        let hook = || -> BeforePublishing {
            let (seen, fail) = (seen.clone(), fail.clone());
            Box::new(move |_| {
                *seen.lock().unwrap() += 1;
                if fail.load(SeqCst) {
                    Err("the standby is away".into())
                } else {
                    Ok(())
                }
            })
        };
        // the standby is away: nothing is signed here
        let e = Store::open_publishing(&d, hook()).err().unwrap();
        assert!(e.contains("the standby is away"), "{e}");
        assert_eq!(std::fs::read(d.join(Store::CHECKPOINTS)).unwrap(), cps);
        assert!(d.join(Store::NEXT_KEYS).exists());
        fail.store(false, SeqCst);
        let mut s = Store::open_publishing(&d, hook()).unwrap();
        assert_eq!(*seen.lock().unwrap(), 2);
        assert_eq!(s.checkpoints().len(), 2);
        // opened again: a failure keeps the hook for the next try
        interrupt(&mut s, 3);
        fail.store(true, SeqCst);
        assert!(s.reopen().is_err());
        fail.store(false, SeqCst);
        s.reopen().unwrap();
        assert_eq!(*seen.lock().unwrap(), 4);
        assert_eq!(s.checkpoints().len(), 3);
        assert!(s.verify().problems.is_empty());
    }

    /// Opening for writing keeps `public.json` true: it never drops the C2SP
    /// keys, adds them if they are not there, and stops if they are others.
    #[test]
    fn the_published_c2sp_keys_are_kept_added_or_refused() {
        let (d, _) = c2sp_store("c2sp-public");
        let (path, secret) = (d.join(Store::PUBLIC), d.join(Store::C2SP_KEYS));
        let genuine = std::fs::read(&path).unwrap();
        // not there: added
        let mut v: serde_json::Value = serde_json::from_slice(&genuine).unwrap();
        v.as_object_mut().unwrap().remove("c2sp");
        std::fs::write(&path, v.to_string()).unwrap();
        drop(Store::open(&d, true).unwrap());
        assert!(std::fs::read(&path).unwrap() == genuine, "not added");
        // the secret file is gone: kept, so that verify still knows them
        let away = d.join("c2sp.away");
        std::fs::rename(&secret, &away).unwrap();
        drop(Store::open(&d, true).unwrap());
        assert!(std::fs::read(&path).unwrap() == genuine, "dropped");
        // the keys of another log
        let (other, _) = c2sp_store("c2sp-public-other");
        std::fs::copy(other.join(Store::C2SP_KEYS), &secret).unwrap();
        let e = Store::open(&d, true).err().unwrap();
        assert!(e.contains("public.json does not match c2sp.json"), "{e}");
        assert!(std::fs::read(&path).unwrap() == genuine, "replaced");
    }

    #[test]
    fn verify_catches_bad_rotations_and_a_swapped_key_file() {
        // the handover checkpoint was signed before the rotation was logged
        let d = tmpdir("rot-unsealed");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.checkpoint().unwrap();
        let next_path = d.join("keys.next.json");
        KeysFile::generate(None)
            .unwrap()
            .write_new(&next_path)
            .unwrap();
        let (next, loc) = KeysFile::load(&next_path).unwrap();
        let r = s.signer().unwrap().sign_rotation(&next, 1).unwrap();
        s.append_ledger_event(EV_KEY_ROTATED, "warn", &rotation_payload(&r))
            .unwrap();
        s.promote(next, loc).unwrap();
        // not yet a problem: the new key has signed nothing
        assert!(s.verify().problems.is_empty());
        s.checkpoint().unwrap();
        let rep = s.verify();
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("is not covered by checkpoint 1")),
            "{rep:?}"
        );
        drop(s);

        // keys.json replaced by an unrelated key after a rotation
        let d = tmpdir("rot-swapped");
        Store::init(&d).unwrap();
        Store::open(&d, true).unwrap().rotate_key(None).unwrap();
        std::fs::remove_file(d.join("keys.json")).unwrap();
        KeysFile::generate(None)
            .unwrap()
            .write_new(&d.join("keys.json"))
            .unwrap();
        let before = std::fs::read(d.join(Store::PUBLIC)).unwrap();
        let e = Store::open(&d, true).err().unwrap();
        assert!(e.contains("public.json does not match keys.json"), "{e}");
        assert_eq!(std::fs::read(d.join(Store::PUBLIC)).unwrap(), before);
        // a reader is not affected: the public key still fits the log
        let rep = Store::open(&d, false).unwrap().verify();
        assert!(rep.problems.is_empty(), "{rep:?}");
        // without public.json (an older store) the log itself gives it away
        std::fs::remove_file(d.join(Store::PUBLIC)).unwrap();
        let rep = Store::open(&d, false).unwrap().verify();
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("keys.json does not hold")),
            "{rep:?}"
        );

        // a rotation between two keys this log never had
        let d = tmpdir("rot-foreign");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.checkpoint().unwrap();
        let x = HybridCheckpointSigner::from_seeds(&[7; 32], &[8; 32]);
        let y = HybridCheckpointSigner::from_seeds(&[9; 32], &[10; 32]);
        let r = x.sign_rotation(&y, 5).unwrap();
        s.append_ledger_event(EV_KEY_ROTATED, "warn", &rotation_payload(&r))
            .unwrap();
        assert!(s
            .checkpoint()
            .unwrap_err()
            .contains("must be signed by key"));
        let rep = s.verify();
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("checkpoint 1: signed by a key")),
            "{rep:?}"
        );
        assert!(rep
            .problems
            .iter()
            .any(|p| p.contains("keys.json does not hold")));
        // a second rotation must chain from the first
        let r = x.sign_rotation(&y, 6).unwrap();
        assert!(s
            .append_ledger_event(EV_KEY_ROTATED, "warn", &rotation_payload(&r))
            .unwrap_err()
            .contains("does not start from the current"));
        drop(s);

        // a malformed rotation event is reported on replay
        let d = tmpdir("rot-garbage");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        assert!(s.append_ledger_event(EV_KEY_ROTATED, "warn", "{}").is_err());
        drop(s);
        let rep = Store::open(&d, false).unwrap().verify();
        assert!(
            rep.problems.iter().any(|p| p.contains("bad key rotation")),
            "{rep:?}"
        );
    }

    /// Old events moved to archive/: the store reads, proves and verifies
    /// as before, from the saved index or reading everything, and a reader
    /// opened before goes on as if nothing happened.
    #[test]
    fn events_are_read_from_any_position_and_checked() {
        let mut s = indexed_store("events-from");
        let n = s.ledger.size();
        let got = |s: &Store, from| {
            let mut v = Vec::new();
            s.events_from(from, |i, e| v.push((i, e.payload.clone())))
                .unwrap();
            v
        };
        let all = got(&s, 0);
        assert_eq!(all.len(), n);
        assert_eq!(
            all.iter().map(|x| x.0).collect::<Vec<_>>(),
            (0..n).collect::<Vec<_>>()
        );
        let tail = got(&s, n - 5);
        assert_eq!(tail, all[n - 5..]);
        assert!(got(&s, n).is_empty());
        assert!(got(&s, n + 10).is_empty());
        // across archived events too
        s.archive(50).unwrap().unwrap();
        assert_eq!(got(&s, 3), all[3..]);
        // an event changed on disk is never handed on
        let ev = s.dir.join(Store::EVENTS);
        let text = std::fs::read_to_string(&ev).unwrap();
        let last = all[n - 1].1.clone();
        std::fs::write(&ev, text.replacen(&format!("\"{last}\""), "\"pX\"", 1)).unwrap();
        let mut seen = 0;
        let r = s.events_from(n - 3, |_, _| seen += 1);
        assert!(r.unwrap_err().contains("verify-store"));
        assert_eq!(seen, 2);
        let _ = std::fs::remove_dir_all(&s.dir);
    }

    #[test]
    fn archived_events_are_still_read_and_proven() {
        let mut s = indexed_store("archive");
        let d = s.dir.clone();
        let n = s.ledger.size();
        let mut reader = Store::open(&d, false).unwrap();
        let ev = d.join(Store::EVENTS);
        let before = std::fs::metadata(&ev).unwrap().len();
        let a = s.archive(100).unwrap().unwrap();
        assert_eq!((a.first, a.end), (0, n - 100));
        let live = std::fs::metadata(&ev).unwrap().len();
        assert!(live > 0 && live < before / 5, "{live} of {before}");
        assert_eq!(std::fs::metadata(&a.file).unwrap().len() + live, before);
        assert_eq!(a.bytes + live, before);
        // nothing old enough is left
        assert!(s.archive(100).unwrap().is_none());
        for k in 400..450u64 {
            s.submit(&of_host(1, k), false).unwrap();
        }
        s.checkpoint().unwrap();
        same_as_full(&s);
        let b = s.prove(None, Some(5), Some(10)).unwrap();
        assert!(b.inclusion.unwrap().event.is_some());
        // the reader: old events, and what was logged after
        let json = |s: &Store, i| serde_json::to_string(&s.read_record(i).unwrap()).unwrap();
        assert_eq!(json(&reader, 3), json(&s, 3));
        assert_eq!(json(&reader, n - 1), json(&s, n - 1));
        reader.refresh().unwrap();
        same_as_full(&reader);
        // a second file, after the first
        let a2 = s.archive(10).unwrap().unwrap();
        assert_eq!(a2.first, n - 100);
        assert_ne!(a2.file, a.file);
        reader.refresh().unwrap();
        same_as_full(&reader);
        drop(s);
        for write in [false, true] {
            let r = Store::open(&d, write).unwrap();
            same_as_full(&r);
            assert!(r.verify().problems.is_empty(), "{:?}", r.verify().problems);
        }
        let r = open_full(&d, false).unwrap();
        same_as_full(&r);
        assert!(r.verify().problems.is_empty(), "{:?}", r.verify().problems);
    }

    /// Archived files moved elsewhere: only the old events are missing, and
    /// every message says which file to put back.
    #[test]
    fn without_the_archived_files_only_old_events_are_missing() {
        let mut s = indexed_store("archive-moved");
        let d = s.dir.clone();
        let n = s.ledger.size();
        let a = s.archive(100).unwrap().unwrap();
        drop(s);
        let name = a.file.file_name().unwrap().to_str().unwrap().to_string();
        let away = d.with_file_name("away.jsonl");
        std::fs::rename(&a.file, &away).unwrap();
        let mut w = Store::open(&d, true).unwrap();
        w.submit(&of_host(1, 1000), false).unwrap();
        w.checkpoint().unwrap();
        assert!(w.read_record(n - 50).is_ok());
        let e = w.read_record(5).err().unwrap();
        assert!(e.contains(&name), "{e}");
        assert!(w.prove(None, None, Some(5)).is_ok());
        assert!(w.prove(None, Some(n as u64 - 50), None).is_ok());
        let r = w.verify();
        assert!(r.problems.iter().any(|p| p.contains(&name)), "{r:?}");
        drop(w);
        // without its saved index the store cannot be opened, and says why
        let snap = d.join(Store::INDEX).join(Store::SNAPSHOT);
        std::fs::remove_file(&snap).unwrap();
        for write in [false, true] {
            let e = Store::open(&d, write).err().unwrap();
            assert!(e.contains(&name), "{e}");
        }
        // put back: all of it again
        std::fs::rename(&away, &a.file).unwrap();
        let r = Store::open(&d, false).unwrap();
        same_as_full(&r);
        assert!(r.verify().problems.is_empty(), "{:?}", r.verify().problems);
    }

    /// An event counts as an approved action only if it is that action, on
    /// what was approved: the type and every field.
    #[test]
    fn an_approval_covers_exactly_the_event_it_names() {
        use serde_json::json;
        let (ed, other) = ("ab".repeat(32), "cd".repeat(32));
        let (t, h) = ("acme".to_string(), "web-1".to_string());
        let cases = [
            (
                AdminRequest::RevokeHost {
                    tenant: t.clone(),
                    host: h.clone(),
                    reason: "gone".into(),
                },
                EV_HOST_REVOKED,
                json!({"tenant": "acme", "host": "web-1", "reason": "gone"}),
                vec!["tenant", "host", "reason"],
            ),
            (
                AdminRequest::Erase {
                    tenant: t.clone(),
                    host: h.clone(),
                    before: "2026-01-01".into(),
                },
                EV_ERASED,
                json!({"tenant": "acme", "host": "web-1", "before": "2026-01-01", "keys": []}),
                vec!["tenant", "host", "before"],
            ),
            (
                AdminRequest::RegisterHost {
                    tenant: t,
                    host: h,
                    key: ed.clone(),
                },
                EV_HOST_REGISTERED,
                json!({"tenant": "acme", "host": "web-1", "ed25519": ed}),
                vec!["tenant", "host", "ed25519"],
            ),
        ];
        let event = |typ: &str, p: &serde_json::Value| Event {
            event_type: typ.into(),
            payload: p.to_string(),
            ..base_event()
        };
        for (req, typ, payload, fields) in &cases {
            assert!(does(req, &event(typ, payload)), "{typ}");
            assert!(!does(req, &event(EV_SEALING, payload)), "{typ}");
            for f in fields {
                let mut p = payload.clone();
                p[*f] = json!(other);
                assert!(!does(req, &event(typ, &p)), "{typ}: another {f}");
            }
        }
        assert!(does(
            &AdminRequest::SealRecords {},
            &event(EV_SEALING, &json!({}))
        ));
        assert!(!does(
            &AdminRequest::SealRecords {},
            &event(EV_ERASED, &json!({}))
        ));
    }

    #[test]
    fn a_consistency_proof_is_only_given_within_the_log() {
        let (d, _) = c2sp_store("c2sp-proof-bounds");
        let s = Store::open(&d, false).unwrap();
        let n = s.ledger.size() as u64;
        for (old, new) in [(1, n), (n, n), (n - 1, n), (1, 1)] {
            s.c2sp_consistency_proof(old, new).unwrap();
        }
        for (old, new) in [(2, 1), (n, n - 1), (1, n + 1), (1, n + 2), (n + 1, n + 1)] {
            let e = s.c2sp_consistency_proof(old, new).unwrap_err();
            assert!(e.contains("no consistency proof"), "{old}..{new}: {e}");
        }
    }

    #[test]
    fn a_c2sp_key_file_must_say_where_its_key_is() {
        let d = crate::fsutil::test_dir("c2sp-key-file");
        let seed = "11".repeat(32);
        let public = agent_public_key(&[1; 32]);
        let token = serde_json::json!({
            "module": "/nonexistent/libtoken.so",
            "token": "t",
            "key": "k",
            "public_key": to_hex(&public),
        });
        let mut n = 0;
        let mut load = |version: u64, with: &[(&str, serde_json::Value)]| {
            let mut v = serde_json::json!({
                "version": version,
                "origin": "a.example/log",
                "mldsa44_seed": seed,
            });
            for (k, x) in with {
                v[*k] = x.clone();
            }
            n += 1;
            let p = d.join(format!("{n}.json"));
            create_secret(&p, v.to_string().as_bytes()).unwrap();
            C2spKeysFile::load(&p)
        };
        let ed = ("ed25519_seed", serde_json::json!(seed));
        let tk = ("ed25519_pkcs11", token);
        assert!(load(1, std::slice::from_ref(&ed)).is_ok());
        // the public key is known without the token
        let s = load(2, std::slice::from_ref(&tk)).unwrap();
        assert_eq!(s.vkeys()[0].public_key, public);
        for (version, with) in [
            (1, vec![]),
            (1, vec![tk.clone()]),
            (2, vec![ed.clone()]),
            (2, vec![ed.clone(), tk.clone()]),
        ] {
            let e = load(version, &with).err().unwrap();
            assert!(e.contains("do not match"), "{e}");
        }
        let e = load(3, &[ed]).err().unwrap();
        assert!(e.contains("unsupported version"), "{e}");
    }

    /// A file that is there but cannot be read is an error, never taken for
    /// one that is not there.
    #[test]
    fn a_file_that_cannot_be_read_is_not_a_missing_one() {
        use std::os::unix::fs::PermissionsExt;
        let mut s = indexed_store("no-access");
        let d = s.dir.clone();
        let a = s.archive(100).unwrap().unwrap();
        drop(s);
        let mode = |p: &Path, m| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        // the log itself
        let list = a.file.parent().unwrap().join("archived.json");
        assert!(list.exists(), "{}", list.display());
        for p in [
            d.join(Store::PUBLIC),
            d.join(Store::EVENTS),
            a.file.clone(),
            list,
        ] {
            mode(&p, 0o000);
            // (root reads it all the same)
            let root = std::fs::File::open(&p).is_ok();
            let e = open_full(&d, false).err();
            mode(&p, 0o600);
            if !root {
                let e = e.unwrap_or_else(|| panic!("{}: opened", p.display()));
                assert!(e.contains("ermission denied"), "{}: {e}", p.display());
            }
        }
        assert!(open_full(&d, false).is_ok());
    }

    /// A writer that needs an archived file that is not there stops before it
    /// touches the saved index, even one it cannot use.
    #[test]
    fn a_missing_archived_file_stops_the_writer_before_it_changes_anything() {
        let mut s = indexed_store("archive-untouched");
        let d = s.dir.clone();
        let a = s.archive(100).unwrap().unwrap();
        drop(s);
        std::fs::rename(&a.file, d.with_file_name("untouched-away.jsonl")).unwrap();
        let idx = d.join(Store::INDEX);
        std::fs::write(idx.join(Store::SNAPSHOT), "damaged").unwrap();
        let files = || {
            let mut all: Vec<(PathBuf, Vec<u8>)> = std::fs::read_dir(&idx)
                .unwrap()
                .map(|f| f.unwrap().path())
                .map(|p| (p.clone(), std::fs::read(p).unwrap()))
                .collect();
            all.sort();
            all
        };
        let before = files();
        let e = Store::open(&d, true).err().unwrap();
        assert!(e.contains("which is not there"), "{e}");
        assert!(files() == before, "the saved index was changed");
    }

    fn gunzip(p: &Path) -> Vec<u8> {
        let mut out = Vec::new();
        std::io::Read::read_to_end(
            &mut flate2::read::MultiGzDecoder::new(std::fs::File::open(p).unwrap()),
            &mut out,
        )
        .unwrap();
        out
    }

    /// `data` compressed in blocks as the store does, put in `gz`, with the
    /// list of archived files saying where its blocks start.
    fn put_blocked(d: &Path, gz: &Path, data: &[u8]) {
        let (mut z, mut blocks) = (Vec::new(), Vec::new());
        for c in data.chunks(4096) {
            blocks.push(z.len() as u64);
            z.extend(gzip(c));
        }
        std::fs::write(gz, z).unwrap();
        set_blocks(d, &blocks);
    }

    fn set_blocks(d: &Path, blocks: &[u64]) {
        let list = d.join(crate::events::ARCHIVE).join(crate::events::LIST);
        let mut m: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&list).unwrap()).unwrap();
        m["segments"][0]["blocks"] = serde_json::json!(blocks);
        std::fs::write(&list, serde_json::to_vec(&m).unwrap()).unwrap();
    }

    fn blocks_listed(d: &Path) -> Vec<u64> {
        let list = d.join(crate::events::ARCHIVE).join(crate::events::LIST);
        let m: serde_json::Value = serde_json::from_slice(&std::fs::read(&list).unwrap()).unwrap();
        serde_json::from_value(m["segments"][0]["blocks"].clone()).unwrap()
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut e, data).unwrap();
        e.finish().unwrap()
    }

    /// Archived files compressed (gzip, as `zcat` reads it): every event is
    /// read and proven as before, by a reader that was already open too.
    #[test]
    fn archived_files_are_compressed_and_still_read() {
        let mut s = indexed_store("compress");
        let d = s.dir.clone();
        let n = s.ledger.size();
        let a = s.archive(100).unwrap().unwrap();
        let original = std::fs::read(&a.file).unwrap();
        let mut reader = Store::open(&d, false).unwrap();
        let json = |s: &Store, i| serde_json::to_string(&s.read_record(i).unwrap()).unwrap();
        let old = json(&s, 3);
        // made beside the original first, with nothing changed yet
        assert_eq!(Store::prepare_compressed(&d).unwrap(), 1);
        let gz = a.file.with_file_name(format!(
            "{}.gz",
            a.file.file_name().unwrap().to_str().unwrap()
        ));
        assert_eq!(gunzip(&gz), original);
        assert!(a.file.exists());
        same_as_full(&s);
        // then put in its place, by the writer only
        assert!(Store::open(&d, false).unwrap().compress_archive().is_err());
        assert!(a.file.exists());
        let c = s.compress_archive().unwrap();
        assert_eq!((c.files, c.before), (1, original.len() as u64));
        assert_eq!(c.after, std::fs::metadata(&gz).unwrap().len());
        assert!(c.after * 3 < c.before, "{c:?}");
        assert!(!a.file.exists());
        assert_eq!(json(&s, 3), old);
        assert_eq!(json(&reader, 3), old);
        assert_eq!(json(&reader, n - 1), json(&s, n - 1));
        reader.refresh().unwrap();
        same_as_full(&reader);
        same_as_full(&s);
        assert!(s
            .prove(None, Some(5), Some(10))
            .unwrap()
            .inclusion
            .unwrap()
            .event
            .is_some());
        // nothing more to do; and a later archive is compressed on its own
        assert_eq!(Store::prepare_compressed(&d).unwrap(), 0);
        assert_eq!(s.compress_archive().unwrap().files, 0);
        for k in 400..450u64 {
            s.submit(&of_host(1, k), false).unwrap();
        }
        s.archive(10).unwrap().unwrap();
        assert_eq!(Store::prepare_compressed(&d).unwrap(), 1);
        assert_eq!(s.compress_archive().unwrap().files, 1);
        drop(s);
        for write in [false, true] {
            let r = Store::open(&d, write).unwrap();
            same_as_full(&r);
            assert!(r.verify().problems.is_empty(), "{:?}", r.verify().problems);
        }
        let r = open_full(&d, false).unwrap();
        same_as_full(&r);
        assert!(r.verify().problems.is_empty(), "{:?}", r.verify().problems);
    }

    /// A crash while compressing: a prepared file not yet in the list is
    /// not used (and is used by the next run); after the list changed, the
    /// original left behind is removed by the writer.
    #[test]
    fn a_compression_cut_short_by_a_crash_is_safe() {
        let mut s = indexed_store("compress-crash");
        let d = s.dir.clone();
        let a = s.archive(100).unwrap().unwrap();
        let original = std::fs::read(&a.file).unwrap();
        let gz = d.join(crate::events::ARCHIVE).join(format!(
            "{}.gz",
            a.file.file_name().unwrap().to_str().unwrap()
        ));
        let tmp = gz.with_extension("gz.tmp");
        // a temporary file of a run cut short is cleared away
        std::fs::write(&tmp, b"half").unwrap();
        Store::prepare_compressed(&d).unwrap();
        assert!(!tmp.exists());
        drop(s);
        // prepared, not in the list: the original is read
        let r = Store::open(&d, false).unwrap();
        same_as_full(&r);
        assert!(r.verify().problems.is_empty());
        drop(r);
        // in the list, the original still there: the writer removes it
        let mut w = Store::open(&d, true).unwrap();
        assert_eq!(w.compress_archive().unwrap().files, 1);
        drop(w);
        std::fs::write(&a.file, &original).unwrap();
        let r = Store::open(&d, false).unwrap();
        same_as_full(&r);
        drop(r);
        drop(Store::open(&d, true).unwrap());
        assert!(!a.file.exists());
        assert!(gz.exists());
        let r = Store::open(&d, false).unwrap();
        same_as_full(&r);
        assert!(r.verify().problems.is_empty());
        drop(r);
        // a listed copy that is not the original: both kept
        let committed = std::fs::read(&gz).unwrap();
        std::fs::write(&gz, gzip(b"not the events\n")).unwrap();
        std::fs::write(&a.file, &original).unwrap();
        drop(Store::open(&d, true).unwrap());
        assert!(a.file.exists());
        std::fs::write(&gz, &committed).unwrap();
        // the same bytes, but not where the list says its blocks are: kept
        let good = blocks_listed(&d);
        let mut moved = good.clone();
        moved[1] += 1;
        set_blocks(&d, &moved);
        drop(Store::open(&d, true).unwrap());
        assert!(a.file.exists());
        set_blocks(&d, &good);
        drop(Store::open(&d, true).unwrap());
        assert!(!a.file.exists());
        // the compressed file gone and the original put back: kept
        let moved = gz.with_extension("away");
        std::fs::rename(&gz, &moved).unwrap();
        std::fs::write(&a.file, &original).unwrap();
        drop(Store::open(&d, true).unwrap());
        assert!(a.file.exists());
        let e = Store::open(&d, false)
            .unwrap()
            .events_from(0, |_, _| {})
            .unwrap_err();
        assert!(e.contains("which is not there"), "{e}");
        std::fs::rename(&moved, &gz).unwrap();
        drop(Store::open(&d, true).unwrap());
        assert!(!a.file.exists());
        same_as_full(&Store::open(&d, false).unwrap());
    }

    /// One event in a compressed file is read without the rest of the file
    /// (it is compressed in blocks): not even a re-sent event, checked
    /// before its signature, can make the writer decompress a whole file.
    #[test]
    fn one_compressed_event_is_read_without_the_rest_of_its_file() {
        let mut s = indexed_store("compress-blocks");
        let d = s.dir.clone();
        s.archive(100).unwrap().unwrap();
        Store::prepare_compressed(&d).unwrap();
        s.compress_archive().unwrap();
        let list = d.join(crate::events::ARCHIVE).join(crate::events::LIST);
        let good = std::fs::read_to_string(&list).unwrap();
        let m: serde_json::Value = serde_json::from_str(&good).unwrap();
        let gz = d
            .join(crate::events::ARCHIVE)
            .join(m["segments"][0]["file"].as_str().unwrap());
        let blocks = m["segments"][0]["blocks"].as_array().unwrap().clone();
        assert!(blocks.len() > 10, "{blocks:?}");
        // a block table that does not fit the file is refused
        let last = blocks.last().unwrap().as_u64().unwrap();
        for bad in [
            good.replace(&format!(",{last}]"), "]"),
            good.replace("\"blocks\":[0,", "\"blocks\":[1,"),
            good.replace("\"blocks\":[0,", "\"blocks\":["),
        ] {
            assert_ne!(bad, good);
            std::fs::write(&list, &bad).unwrap();
            let e = Store::open(&d, false).err().unwrap();
            assert!(e.contains(crate::events::LIST), "{e}");
        }
        std::fs::write(&list, &good).unwrap();
        // the first block destroyed: later events are still read
        let mut z = std::fs::read(&gz).unwrap();
        let second = blocks[1].as_u64().unwrap() as usize;
        for b in &mut z[10..second - 8] {
            *b = 0;
        }
        std::fs::write(&gz, &z).unwrap();
        let r = Store::open(&d, false).unwrap();
        assert!(r.read_record(0).is_err());
        let i = (0..r.ledger.size())
            .rev()
            .find(|&i| {
                r.read_record(i)
                    .is_ok_and(|x| x.event.host_id == "h0" && x.event.seq_no == 200)
            })
            .unwrap();
        assert!(r.read_record(i).is_ok());
        drop(r);
        // and an exact re-send of it is known, not taken for a replay
        assert_eq!(
            s.submit(&of_host(0, 200), false).unwrap(),
            Outcome::AlreadyLogged
        );
    }

    /// An archived event changed on disk never vouches for a re-send that
    /// matches the change: it is checked against its leaf first.
    #[test]
    fn a_changed_archived_event_never_vouches_for_a_resend() {
        let mut s = indexed_store("compress-resend");
        let d = s.dir.clone();
        s.archive(100).unwrap().unwrap();
        Store::prepare_compressed(&d).unwrap();
        s.compress_archive().unwrap();
        let list = d.join(crate::events::ARCHIVE).join(crate::events::LIST);
        let m: serde_json::Value = serde_json::from_slice(&std::fs::read(&list).unwrap()).unwrap();
        let gz = d
            .join(crate::events::ARCHIVE)
            .join(m["segments"][0]["file"].as_str().unwrap());
        let text = String::from_utf8(gunzip(&gz)).unwrap();
        let changed: String = text
            .split_inclusive('\n')
            .map(|l| {
                if l.contains("\"host_id\":\"h0\"") && l.contains("\"seq_no\":200,") {
                    l.replace("\"payload\":\"p200\"", "\"payload\":\"q200\"")
                } else {
                    l.to_string()
                }
            })
            .collect();
        assert_ne!(changed, text);
        put_blocked(&d, &gz, changed.as_bytes());
        let forged = of_host(0, 200).replace("\"payload\":\"p200\"", "\"payload\":\"q200\"");
        assert_ne!(s.submit(&forged, false).unwrap(), Outcome::AlreadyLogged);
    }

    /// A reader part-way through the archived files while they are
    /// compressed reads on from the compressed ones.
    #[test]
    fn a_reader_goes_on_while_the_archive_is_compressed() {
        let mut w = indexed_store("compress-reading");
        let d = w.dir.clone();
        w.archive(300).unwrap().unwrap();
        w.archive(100).unwrap().unwrap();
        assert_eq!(Store::prepare_compressed(&d).unwrap(), 2);
        let r = Store::open(&d, false).unwrap();
        let mut seen = Vec::new();
        r.events_from(0, |i, e| {
            if i == 0 {
                assert_eq!(w.compress_archive().unwrap().files, 2);
            }
            seen.push(format!("{e:?}"));
        })
        .unwrap();
        let mut all = Vec::new();
        r.events_from(0, |_, e| all.push(format!("{e:?}"))).unwrap();
        assert_eq!(seen, all);
        assert_eq!(seen.len(), r.ledger.size());
    }

    /// A compressed file that is not what was archived is never read as
    /// its events: changed, it fails the leaf check; swollen, it is read no
    /// further than the events' length; a bad prepared file is made again.
    #[test]
    fn a_compressed_file_that_is_not_the_archive_is_never_believed() {
        let mut s = indexed_store("compress-bad");
        let d = s.dir.clone();
        let a = s.archive(100).unwrap().unwrap();
        let original = std::fs::read(&a.file).unwrap();
        let gz = d.join(crate::events::ARCHIVE).join(format!(
            "{}.gz",
            a.file.file_name().unwrap().to_str().unwrap()
        ));
        // one that is not the original is never put in its place
        std::fs::write(&gz, gzip(b"not the events\n")).unwrap();
        assert!(s.compress_archive().is_err());
        assert!(a.file.exists());
        // a prepared file that is not the original is made again
        let mut longer = original.clone();
        longer.push(b'\n');
        for bad in [
            gzip(b"not the events\n"),
            gzip(&longer),
            b"not gzip".to_vec(),
        ] {
            std::fs::write(&gz, bad).unwrap();
            assert_eq!(Store::prepare_compressed(&d).unwrap(), 1);
            assert_eq!(gunzip(&gz), original);
        }
        let mut junk = std::fs::read(&gz).unwrap();
        junk.extend_from_slice(b"junk");
        std::fs::write(&gz, junk).unwrap();
        assert_eq!(Store::prepare_compressed(&d).unwrap(), 1);
        assert_eq!(gunzip(&gz), original);
        s.compress_archive().unwrap();
        let committed = std::fs::read(&gz).unwrap();
        // more after it, which zcat would show: refused
        let mut more = committed.clone();
        more.extend(gzip(b"{\"not\":\"logged\"}\n"));
        let mut junk = committed.clone();
        junk.extend_from_slice(b"junk");
        for bad in [more, junk] {
            std::fs::write(&gz, bad).unwrap();
            let e = s.events_from(0, |_, _| {}).unwrap_err();
            assert!(e.contains(".gz"), "{e}");
            assert!(!Store::open(&d, false).unwrap().verify().problems.is_empty());
        }
        std::fs::write(&gz, &committed).unwrap();
        same_as_full(&s);
        // a block table that fits the events but not the file: refused by
        // every read, verify-store too
        let good = blocks_listed(&d);
        let mut moved = good.clone();
        moved[5] += 1;
        set_blocks(&d, &moved);
        let e = s.events_from(0, |_, _| {}).unwrap_err();
        assert!(e.contains("is not the file that was archived"), "{e}");
        assert!(!Store::open(&d, false).unwrap().verify().problems.is_empty());
        set_blocks(&d, &good);
        same_as_full(&s);
        // one event changed
        let text = String::from_utf8(original.clone()).unwrap();
        let changed = text.replacen("\"payload\":\"p", "\"payload\":\"q", 1);
        assert_ne!(changed, text);
        put_blocked(&d, &gz, changed.as_bytes());
        assert!(s
            .events_from(0, |_, _| {})
            .unwrap_err()
            .contains("verify-store"));
        let r = Store::open(&d, false).unwrap();
        assert!(r.read_record(0).is_err());
        assert!(!r.verify().problems.is_empty());
        drop(r);
        // much more than was archived: stopped at its length
        let mut swollen = original.clone();
        swollen.extend(b"x\n".repeat(4 << 20));
        std::fs::write(&gz, gzip(&swollen)).unwrap();
        let e = s.events_from(0, |_, _| {}).unwrap_err();
        assert!(e.contains("is not the file that was archived"), "{e}");
        // put right
        std::fs::write(&gz, &committed).unwrap();
        set_blocks(&d, &good);
        same_as_full(&s);
        let r = Store::open(&d, false).unwrap();
        assert!(r.verify().problems.is_empty(), "{:?}", r.verify().problems);
    }

    /// A crash in the middle of archiving: before the list of archived
    /// files changed, it is undone; after, it is finished.
    #[test]
    fn an_archive_cut_short_by_a_crash_is_undone_or_finished() {
        let mut s = indexed_store("archive-crash");
        let d = s.dir.clone();
        let ev = d.join(Store::EVENTS);
        let old = std::fs::read(&ev).unwrap();
        s.archive(100).unwrap().unwrap();
        drop(s);
        let new = std::fs::read(&ev).unwrap();
        let list = d.join(crate::events::ARCHIVE).join(crate::events::LIST);
        let next = d.join(crate::events::NEXT);
        let done = std::fs::read_to_string(&list).unwrap();
        assert!(done.contains("\"moving\":false"), "{done}");
        let check = || {
            let r = Store::open(&d, false).unwrap();
            same_as_full(&r);
            assert!(r.verify().problems.is_empty(), "{:?}", r.verify().problems);
        };
        // before: undone
        std::fs::remove_file(&list).unwrap();
        std::fs::write(&ev, &old).unwrap();
        std::fs::write(&next, &new).unwrap();
        check();
        drop(Store::open(&d, true).unwrap());
        assert!(!next.exists());
        assert_eq!(std::fs::read(&ev).unwrap(), old);
        check();
        // after: finished
        std::fs::write(&list, done.replace("\"moving\":false", "\"moving\":true")).unwrap();
        std::fs::write(&next, &new).unwrap();
        check();
        drop(Store::open(&d, true).unwrap());
        assert!(!next.exists());
        assert_eq!(std::fs::read(&ev).unwrap(), new);
        assert_eq!(std::fs::read_to_string(&list).unwrap(), done);
        check();
    }

    /// A changed list of archived files, or a changed archived event: never
    /// a clean store.
    #[test]
    fn a_changed_archive_is_never_trusted() {
        let mut s = indexed_store("archive-changed");
        let d = s.dir.clone();
        let a = s.archive(100).unwrap().unwrap();
        drop(s);
        let list = d.join(crate::events::ARCHIVE).join(crate::events::LIST);
        let good = std::fs::read_to_string(&list).unwrap();
        let name = a.file.file_name().unwrap().to_str().unwrap().to_string();
        let clean = || Store::open(&d, false).is_ok_and(|s| s.verify().problems.is_empty());
        assert!(clean());
        // a file outside archive/, or one that is not the events it names
        for bad in [
            good.replace(&name, "../keys.json"),
            good.replace(&name, &name.replace("000000", "000001")),
            good.replace("\"from\":0", "\"from\":1"),
            good.replace(&name, &format!("../{name}.gz")),
            good.replace(&name, &format!("{name}.zst")),
        ] {
            assert_ne!(bad, good);
            std::fs::write(&list, &bad).unwrap();
            let e = Store::open(&d, false).err().unwrap();
            assert!(e.contains(crate::events::LIST), "{e}");
        }
        // events moved by a byte
        let m: serde_json::Value = serde_json::from_str(&good).unwrap();
        let to = m["segments"][0]["to"].as_u64().unwrap();
        std::fs::write(
            &list,
            good.replace(&format!("\"to\":{to}"), &format!("\"to\":{}", to + 1)),
        )
        .unwrap();
        assert!(!clean());
        std::fs::write(&list, &good).unwrap();
        assert!(clean());
        // a part of a line after the archived events: refused
        let file = d.join(crate::events::ARCHIVE).join(&name);
        let whole = std::fs::read(&file).unwrap();
        let mut torn = whole.clone();
        torn.extend_from_slice(b"{\"x\":");
        std::fs::write(&file, torn).unwrap();
        let e = Store::open(&d, false)
            .unwrap()
            .events_from(0, |_, _| {})
            .unwrap_err();
        assert!(e.contains("is not the file that was archived"), "{e}");
        assert!(!clean());
        std::fs::write(&file, whole).unwrap();
        assert!(clean());
        // an archived event changed: refused when read, and verify says so
        let rel = format!("{}/{name}", crate::events::ARCHIVE);
        edit_line(&d, &rel, 5, "\"payload\":\"p", "\"payload\":\"q");
        let r = Store::open(&d, false).unwrap();
        assert!(r.read_record(5).is_err());
        assert!(!r.verify().problems.is_empty());
    }

    // ------------------------- named administrators -------------------------

    mod admins {
        use super::*;
        use crate::admin::AdminRequest;
        use crate::approval::tests::{key, roster};
        use crate::approval::{propose, AdminKey, Signed};

        fn signed(s: &Store, keys: &[&AdminKey], req: AdminRequest) -> Signed {
            let mut x = propose(keys[0], &s.log_id(), req, now_secs() + 3600).unwrap();
            for k in &keys[1..] {
                crate::approval::approve(&mut x, k).unwrap();
            }
            x
        }

        fn agent_key(n: u8) -> String {
            to_hex(&agent_public_key(&[n; 32]))
        }

        fn revoke(h: &str) -> AdminRequest {
            AdminRequest::RevokeHost {
                tenant: "acme".into(),
                host: h.into(),
                reason: "retired".into(),
            }
        }

        /// alice and bob; hosts, decoys: 1 approval; keys, storage, roster: 2
        fn with_roster(name: &str) -> (PathBuf, Store, AdminKey, AdminKey) {
            let d = tmpdir(name);
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            let (a, b) = (key("alice", 1), key("bob", 2));
            let mut r = roster(&[&a, &b], 2);
            r.need.hosts = 1;
            r.need.decoys = 1;
            let set = signed(&s, &[&a, &b], AdminRequest::SetRoster { roster: r });
            assert_eq!(s.approve_admin(&set).unwrap().names, vec!["alice", "bob"]);
            (d, s, a, b)
        }

        #[test]
        fn a_roster_names_who_acted_and_refuses_the_rest() {
            let d = tmpdir("roster");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            // before a roster: anyone with the store, nobody named
            s.register_host("acme", "web-1", &agent_key(1)).unwrap();
            s.register_host("acme", "web-2", &agent_key(2)).unwrap();
            assert!(s.admin_roster().is_none());
            let (a, b) = (key("alice", 1), key("bob", 2));
            let mut r = roster(&[&a, &b], 2);
            r.need.hosts = 1;
            let set = signed(&s, &[&a, &b], AdminRequest::SetRoster { roster: r.clone() });
            s.approve_admin(&set).unwrap();
            assert_eq!(s.admin_roster(), Some(&r));

            // now nothing happens unapproved
            let e = s.revoke_host("acme", "web-1", "retired").unwrap_err();
            assert!(e.contains("not approved"), "{e}");
            let e = s.rotate_key(None).unwrap_err();
            assert!(e.contains("not approved"), "{e}");
            // (and the refused rotation left nothing behind)
            assert!(!d.join(Store::NEXT_KEYS).exists());
            assert!(s.new_decoy(Kind::ApiKey, "x", None).is_err());

            // one of them may revoke
            s.approve_admin(&signed(&s, &[&a], revoke("web-1")))
                .unwrap();
            // ... exactly what was approved, and only once
            assert!(s.revoke_host("acme", "web-2", "retired").is_err());
            s.approve_admin(&signed(&s, &[&a], revoke("web-1")))
                .unwrap();
            s.revoke_host("acme", "web-1", "retired").unwrap();
            assert!(s.revoke_host("acme", "web-2", "retired").is_err());

            // a key rotation needs both
            let one = signed(&s, &[&a], AdminRequest::RotateKey { pkcs11: None });
            assert!(s.approve_admin(&one).unwrap_err().contains("needs 2"));
            let both = signed(&s, &[&a, &b], AdminRequest::RotateKey { pkcs11: None });
            s.approve_admin(&both).unwrap();
            s.rotate_key(None).unwrap();
            // never twice
            assert!(s.approve_admin(&both).unwrap_err().contains("already"));

            let acts = |s: &Store| -> Vec<(String, Vec<String>)> {
                s.admin_actions()
                    .iter()
                    .map(|x| (x.action.clone(), x.names.clone()))
                    .collect()
            };
            let names = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
            let want = vec![
                ("register-host".to_string(), vec![]),
                ("register-host".to_string(), vec![]),
                ("set-roster".to_string(), names(&["alice", "bob"])),
                ("revoke-host".to_string(), names(&["alice"])),
                ("revoke-host".to_string(), names(&["alice"])),
                ("rotate-key".to_string(), names(&["alice", "bob"])),
            ];
            assert_eq!(acts(&s), want);
            assert!(s.verify().problems.is_empty(), "{:?}", s.verify().problems);
            drop(s);

            // the same when read again, from the saved index or from the log
            let s = Store::open(&d, true).unwrap();
            assert_eq!(s.admin_roster(), Some(&r));
            assert_eq!(acts(&s), want);
            assert!(s.verify().problems.is_empty(), "{:?}", s.verify().problems);
            drop(s);
            std::fs::remove_dir_all(d.join("index")).unwrap();
            let _ = std::fs::remove_file(d.join(Store::REPLAYED));
            let s = Store::open(&d, false).unwrap();
            assert_eq!(acts(&s), want);
            assert!(s.verify().problems.is_empty(), "{:?}", s.verify().problems);
        }

        /// An event is refused: the log records that itself, which is no
        /// admin action and needs no approval.
        fn log_a_refusal(s: &mut Store) {
            let mut e = base_event();
            e.host_id = "db-9".into();
            let line = |e: &Event| serde_json::to_string(&Submission::from_event(e, None)).unwrap();
            s.submit(&line(&e), false).unwrap();
            e.payload = "another event with its number".into();
            let n = s.ledger.size();
            let out = s.submit(&line(&e), false).unwrap();
            assert!(matches!(out, Outcome::Rejected(_)));
            assert_eq!(s.ledger.size(), n + 1);
        }

        /// One sealed event by web-1, two days ago; returns the date before
        /// which its key may be erased.
        fn log_something_to_erase(s: &mut Store) -> String {
            let today = now_secs() / crate::sealed::DAY;
            s.set_clock((today - 2) * crate::sealed::DAY);
            s.submit(&signed_line(&[1; 32], 0, 0, "log.line", "user=alice"), true)
                .unwrap();
            s.set_clock(now_secs());
            crate::sealed::date_of(today)
        }

        #[test]
        fn without_a_roster_each_action_is_listed_as_what_it_was() {
            let d = tmpdir("roster-none");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            s.register_host("acme", "web-1", &agent_key(1)).unwrap();
            s.seal_records().unwrap();
            let before = log_something_to_erase(&mut s);
            log_a_refusal(&mut s);
            s.erase("acme", "web-1", &before).unwrap();
            s.revoke_host("acme", "web-1", "retired").unwrap();
            s.rotate_key(None).unwrap();
            let acts = |s: &Store| -> Vec<String> {
                let all = s.admin_actions();
                assert!(all.iter().all(|x| x.names.is_empty()));
                all.iter().map(|x| x.action.clone()).collect()
            };
            let want = [
                "register-host",
                "seal-records",
                "erase",
                "revoke-host",
                "rotate-key",
            ];
            assert_eq!(acts(&s), want);
            drop(s);
            let s = open_full(&d, false).unwrap();
            assert_eq!(acts(&s), want);
            assert!(s.verify().problems.is_empty(), "{:?}", s.verify().problems);
        }

        #[test]
        fn an_approved_erasure_is_carried_out_and_names_who_approved_it() {
            let (d, mut s, a, b) = with_roster("roster-erase");
            let reg = AdminRequest::RegisterHost {
                tenant: "acme".into(),
                host: "web-1".into(),
                key: agent_key(1),
            };
            s.approve_admin(&signed(&s, &[&a], reg)).unwrap();
            s.register_host("acme", "web-1", &agent_key(1)).unwrap();
            s.approve_admin(&signed(&s, &[&a, &b], AdminRequest::SealRecords {}))
                .unwrap();
            s.seal_records().unwrap();
            let before = log_something_to_erase(&mut s);
            log_a_refusal(&mut s);
            assert!(s
                .erase("acme", "web-1", &before)
                .unwrap_err()
                .contains("not approved"));
            let erase = AdminRequest::Erase {
                tenant: "acme".into(),
                host: "web-1".into(),
                before: before.clone(),
            };
            s.approve_admin(&signed(&s, &[&a, &b], erase)).unwrap();
            assert_eq!(s.erase("acme", "web-1", &before).unwrap().len(), 1);
            drop(s);
            let s = open_full(&d, false).unwrap();
            let last = s.admin_actions().last().unwrap();
            assert_eq!(last.action, "erase");
            assert_eq!(last.names, vec!["alice", "bob"]);
            assert_eq!(s.admin_actions().len(), 4);
            assert!(s.verify().problems.is_empty(), "{:?}", s.verify().problems);
        }

        #[test]
        fn an_admin_event_written_by_hand_does_not_count() {
            let (d, mut s, a, _) = with_roster("roster-forged");
            s.approve_admin(&signed(
                &s,
                &[&a],
                AdminRequest::RegisterHost {
                    tenant: "acme".into(),
                    host: "web-1".into(),
                    key: agent_key(1),
                },
            ))
            .unwrap();
            s.register_host("acme", "web-1", &agent_key(1)).unwrap();
            let seq = s.tracker.ledger_seq;
            drop(s);
            // the store owner revokes it by writing the event themselves
            let e = Event {
                version: 1,
                tenant_id: LEDGER_ID.into(),
                host_id: LEDGER_ID.into(),
                seq_no: seq,
                agent_time: now_secs(),
                ingest_time: now_secs(),
                event_type: EV_HOST_REVOKED.into(),
                severity: "warn".into(),
                payload: serde_json::to_string(&HostRevokedPayload {
                    tenant: "acme".into(),
                    host: "web-1".into(),
                    reason: "x".into(),
                })
                .unwrap(),
            };
            let rec = Record {
                event: WireEvent::from(&e),
                auth: None,
            };
            crate::fsutil::append_line(
                &d.join("events.jsonl"),
                &serde_json::to_string(&rec).unwrap(),
            )
            .unwrap();
            let s = Store::open(&d, false).unwrap();
            let p = s.verify().problems;
            assert!(p.iter().any(|x| x.contains("not approved")), "{p:?}");
            assert!(s.is_enrolled("acme", "web-1"));
        }

        #[test]
        fn a_host_joins_only_with_an_approved_token() {
            let (_d, mut s, a, _) = with_roster("roster-join");
            let now = now_secs();
            assert!(s.may_join("acme", "web-1", now).is_err());
            assert!(s.register_host("acme", "web-1", &agent_key(1)).is_err());
            s.approve_admin(&signed(
                &s,
                &[&a],
                AdminRequest::JoinToken {
                    tenant: "acme".into(),
                    host: "web-1".into(),
                    minutes: 10,
                },
            ))
            .unwrap();
            s.may_join("acme", "web-1", now).unwrap();
            assert!(s.may_join("acme", "web-1", now + 12 * 60).is_err());
            assert!(s.may_join("acme", "web-2", now).is_err());
            // a checkpoint between them changes nothing
            s.checkpoint().unwrap();
            s.register_host("acme", "web-1", &agent_key(1)).unwrap();
            // once
            assert!(s.may_join("acme", "web-1", now).is_err());
            let last = s.admin_actions().last().unwrap().clone();
            assert_eq!(last.action, "join");
            assert_eq!(last.names, vec!["alice"]);
            // a token called off cannot be used
            for req in [
                AdminRequest::JoinToken {
                    tenant: "acme".into(),
                    host: "web-2".into(),
                    minutes: 10,
                },
                AdminRequest::CancelJoin {
                    tenant: "acme".into(),
                    host: "web-2".into(),
                },
            ] {
                s.approve_admin(&signed(&s, &[&a], req)).unwrap();
            }
            assert!(s.may_join("acme", "web-2", now).is_err());
            assert!(s.verify().problems.is_empty(), "{:?}", s.verify().problems);
        }

        #[test]
        fn only_exactly_what_was_approved_happens_and_only_next() {
            let (_d, mut s, a, _) = with_roster("roster-exact");
            let reg = |k: u8| AdminRequest::RegisterHost {
                tenant: "acme".into(),
                host: "web-1".into(),
                key: agent_key(k),
            };
            // another key, or another host, than the approved one
            s.approve_admin(&signed(&s, &[&a], reg(1))).unwrap();
            let n = s.ledger.size();
            assert!(s.register_host("acme", "web-1", &agent_key(2)).is_err());
            assert!(s.register_host("acme", "web-9", &agent_key(1)).is_err());
            // refused before anything was written
            assert_eq!(s.ledger.size(), n);
            s.register_host("acme", "web-1", &agent_key(1)).unwrap();
            // another reason
            s.approve_admin(&signed(&s, &[&a], revoke("web-1")))
                .unwrap();
            assert!(s.revoke_host("acme", "web-1", "other").is_err());
            // an event between the approval and the action: too late (an
            // accepted event from a host that is not enrolled, so not a
            // ledger event)
            let mut other = base_event();
            other.host_id = "db-9".into();
            assert_eq!(
                s.submit(
                    &serde_json::to_string(&Submission::from_event(&other, None)).unwrap(),
                    false,
                )
                .unwrap(),
                Outcome::Accepted { gap: None }
            );
            assert!(s.revoke_host("acme", "web-1", "retired").is_err());
            assert!(s.is_enrolled("acme", "web-1"));
            // a refused decoy leaves nothing behind
            assert!(s.new_decoy(Kind::ApiKey, "x", None).is_err());
            assert!(s.decoys().is_empty());
            assert!(!s.dir.join(Store::DECOYS).exists());
            // a roster is never set without approval
            assert!(crate::admin::apply(
                &mut s,
                &AdminRequest::SetRoster {
                    roster: roster(&[&a], 1)
                }
            )
            .message
            .contains("only as an approved request"));
            assert_eq!(s.admin_roster().unwrap().people.len(), 2);
        }

        #[test]
        fn an_approved_registration_covers_both_halves_of_a_hybrid_key() {
            let (_d, mut s, a, _) = with_roster("roster-hybrid");
            let ml = |n: u8| to_hex(&crate::agent_mldsa44_public_key(&[n; 32]));
            let reg = |host: &str, key: &str| AdminRequest::RegisterHost {
                tenant: "acme".into(),
                host: host.into(),
                key: key.into(),
            };
            let ed = agent_key(1);
            let both = format!("{ed}+{}", ml(1));
            s.approve_admin(&signed(&s, &[&a], reg("web-1", &both)))
                .unwrap();
            let n = s.ledger.size();
            // its ML-DSA-44 half dropped or replaced: not what was approved
            assert!(s.register_host("acme", "web-1", &ed).is_err());
            assert!(s
                .register_host("acme", "web-1", &format!("{ed}+{}", ml(2)))
                .is_err());
            assert_eq!(s.ledger.size(), n);
            s.register_host("acme", "web-1", &both.to_uppercase())
                .unwrap();
            // an Ed25519-only approval does not cover an added ML-DSA-44 half
            let ed = agent_key(2);
            s.approve_admin(&signed(&s, &[&a], reg("web-2", &ed)))
                .unwrap();
            assert!(s
                .register_host("acme", "web-2", &format!("{ed}+{}", ml(2)))
                .is_err());
            s.register_host("acme", "web-2", &ed).unwrap();
            assert!(s.verify().problems.is_empty(), "{:?}", s.verify().problems);
        }

        #[test]
        fn a_roster_written_by_hand_for_another_log_is_reported() {
            let d = tmpdir("roster-other-log");
            Store::init(&d).unwrap();
            let s = Store::open(&d, true).unwrap();
            let a = key("alice", 1);
            let r = roster(&[&a], 1);
            let x = propose(
                &a,
                &[9u8; 32],
                AdminRequest::SetRoster { roster: r },
                now_secs() + 60,
            )
            .unwrap();
            let seq = s.tracker.ledger_seq;
            drop(s);
            let e = Event {
                version: 1,
                tenant_id: LEDGER_ID.into(),
                host_id: LEDGER_ID.into(),
                seq_no: seq,
                agent_time: now_secs(),
                ingest_time: now_secs(),
                event_type: EV_ADMIN_APPROVED.into(),
                severity: "info".into(),
                payload: serde_json::to_string(&x).unwrap(),
            };
            crate::fsutil::append_line(
                &d.join("events.jsonl"),
                &serde_json::to_string(&Record {
                    event: WireEvent::from(&e),
                    auth: None,
                })
                .unwrap(),
            )
            .unwrap();
            let s = Store::open(&d, false).unwrap();
            let p = s.verify().problems;
            assert!(p.iter().any(|x| x.contains("another log")), "{p:?}");
        }

        /// A ledger event at `time`.
        fn ev(seq: u64, typ: &str, payload: String, time: u64) -> Event {
            Event {
                version: 1,
                tenant_id: LEDGER_ID.into(),
                host_id: LEDGER_ID.into(),
                seq_no: seq,
                agent_time: time,
                ingest_time: time,
                event_type: typ.into(),
                severity: "info".into(),
                payload,
            }
        }

        #[test]
        fn the_log_is_judged_by_the_time_and_log_it_records() {
            let a = key("alice", 1);
            let log = [3u8; 32];
            let approved = |req: AdminRequest, on: &Hash| {
                serde_json::to_string(&propose(&a, on, req, 10_000).unwrap()).unwrap()
            };
            let mut t = Tracker::default();
            let set = AdminRequest::SetRoster {
                roster: roster(&[&a], 1),
            };
            t.apply_ledger_event(&ev(0, EV_ADMIN_APPROVED, approved(set, &log), 100), 0)
                .unwrap();
            // the first roster fixed the log: approvals for another do not count
            let other = approved(revoke("web-1"), &[4u8; 32]);
            let e = t
                .apply_ledger_event(&ev(1, EV_ADMIN_APPROVED, other, 100), 1)
                .unwrap_err();
            assert!(e.contains("another log"), "{e}");
            // a join token for 10 minutes, then a join 12 minutes later
            let join = AdminRequest::JoinToken {
                tenant: "acme".into(),
                host: "web-1".into(),
                minutes: 10,
            };
            t.apply_ledger_event(&ev(2, EV_ADMIN_APPROVED, approved(join, &log), 100), 2)
                .unwrap();
            let reg = serde_json::to_string(&HostRegisteredPayload {
                tenant: "acme".into(),
                host: "web-1".into(),
                ed25519: agent_key(1),
                mldsa44: None,
            })
            .unwrap();
            let late = ev(3, EV_HOST_REGISTERED, reg.clone(), 100 + 12 * 60);
            assert!(t.apply_ledger_event(&late, 3).is_err());
            assert!(t.hosts.is_empty());
            // in time, it counts
            let on_time = ev(4, EV_HOST_REGISTERED, reg.clone(), 100 + 10 * 60);
            t.apply_ledger_event(&on_time, 4).unwrap();
            assert_eq!(t.hosts.len(), 1);
            // a join approved while the host was enrolled does not outlive
            // its revocation
            let again = AdminRequest::JoinToken {
                tenant: "acme".into(),
                host: "web-1".into(),
                minutes: 60,
            };
            t.apply_ledger_event(&ev(5, EV_ADMIN_APPROVED, approved(again, &log), 700), 5)
                .unwrap();
            let rv = AdminRequest::RevokeHost {
                tenant: "acme".into(),
                host: "web-1".into(),
                reason: "x".into(),
            };
            t.apply_ledger_event(
                &ev(6, EV_ADMIN_APPROVED, approved(rv.clone(), &log), 700),
                6,
            )
            .unwrap();
            let p = serde_json::to_string(&HostRevokedPayload {
                tenant: "acme".into(),
                host: "web-1".into(),
                reason: "x".into(),
            })
            .unwrap();
            t.apply_ledger_event(&ev(7, EV_HOST_REVOKED, p, 700), 7)
                .unwrap();
            let back = ev(
                8,
                EV_HOST_REGISTERED,
                reg.replace(&agent_key(1), &agent_key(2)),
                700,
            );
            assert!(t.apply_ledger_event(&back, 8).is_err());
        }

        #[test]
        fn a_sealed_decoy_reaches_the_log_without_its_secrets() {
            use crate::approval::DecoyOpening;
            let (d, mut s, a, _) = with_roster("roster-decoy");
            let o = DecoyOpening::new(Kind::ApiKey, "payroll backup", Some("AKIA0123456789SECRET"))
                .unwrap();
            let sealed = |o: &DecoyOpening| AdminRequest::SealedDecoy {
                commitment: o.commitment().unwrap(),
            };
            let x = signed(&s, &[&a], sealed(&o));
            let submit = |s: &mut Store, opening: Option<DecoyOpening>| {
                crate::admin::apply(
                    s,
                    &AdminRequest::Approved {
                        proposal: x.proposal.clone(),
                        approvals: x.approvals.clone(),
                        opening,
                    },
                )
            };
            let n = s.ledger.size();
            // without it, or with another one: refused, nothing logged
            assert!(submit(&mut s, None).message.contains("needs its opening"));
            let mut wrong = o.clone();
            wrong.label = "other".into();
            assert!(submit(&mut s, Some(wrong)).message.contains("not the one"));
            assert_eq!(s.ledger.size(), n);
            // with it: made, and the log holds neither label nor value
            let r = submit(&mut s, Some(o.clone()));
            assert!(r.ok, "{}", r.message);
            assert_eq!(s.decoys().len(), 1);
            let log = std::fs::read_to_string(d.join("events.jsonl")).unwrap();
            assert!(!log.contains("payroll") && !log.contains("AKIA0123456789SECRET"));
            assert!(s.verify().problems.is_empty(), "{:?}", s.verify().problems);
            assert_eq!(s.admin_actions().last().unwrap().action, "new-decoy");
            // whoever calls the store with an opening: it is not logged
            let o2 = DecoyOpening::new(Kind::ApiKey, "hr archive", None).unwrap();
            let mut y = signed(&s, &[&a], sealed(&o2));
            y.opening = Some(o2);
            s.approve_admin(&y).unwrap();
            let log = std::fs::read_to_string(d.join("events.jsonl")).unwrap();
            assert!(!log.contains("hr archive") && !log.contains("opening"));
        }

        #[test]
        fn the_first_roster_removes_join_tokens_made_before_it() {
            let d = tmpdir("roster-tokens");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            crate::enroll::new_token(&d, "acme", "web-1", 60, now_secs()).unwrap();
            let (a, b) = (key("alice", 1), key("bob", 2));
            let set = signed(
                &s,
                &[&a, &b],
                AdminRequest::SetRoster {
                    roster: roster(&[&a, &b], 1),
                },
            );
            let r = crate::admin::apply(
                &mut s,
                &AdminRequest::Approved {
                    proposal: set.proposal,
                    approvals: set.approvals,
                    opening: None,
                },
            );
            assert!(r.ok, "{}", r.message);
            assert_eq!(crate::enroll::drop_all_tokens(&d, now_secs()).unwrap(), 0);
        }

        #[test]
        fn approvals_are_for_one_log() {
            let (_d, mut s, a, b) = with_roster("roster-log");
            let mut other = propose(&a, &[9u8; 32], revoke("web-1"), now_secs() + 60).unwrap();
            crate::approval::approve(&mut other, &b).unwrap();
            assert!(s.approve_admin(&other).unwrap_err().contains("another log"));
        }
    }

    // --------------------------- hybrid agent keys ---------------------------

    mod hybrid {
        use super::*;
        use crate::{agent_mldsa44_public_key, agent_sign_mldsa44};

        /// The key string `mnz-agent init --mldsa44` prints.
        fn both(seed: &[u8; 32]) -> String {
            format!(
                "{}+{}",
                to_hex(&agent_public_key(seed)),
                to_hex(&agent_mldsa44_public_key(seed))
            )
        }

        /// A line signed with Ed25519, and with ML-DSA-44 by `pq` (a seed).
        fn line(
            seed: &[u8; 32],
            pq: Option<&[u8; 32]>,
            epoch: u64,
            seq: u64,
            typ: &str,
            payload: &str,
        ) -> String {
            let e = Event {
                version: 1,
                tenant_id: "acme".into(),
                host_id: "web-1".into(),
                seq_no: seq,
                agent_time: 100 + seq,
                ingest_time: 0,
                event_type: typ.into(),
                severity: "info".into(),
                payload: payload.into(),
            };
            let auth = WireAuth {
                epoch,
                sig: to_hex(&agent_sign(seed, &e, epoch)),
                mldsa44: pq.map(|p| to_hex(&agent_sign_mldsa44(p, &e, epoch).unwrap())),
            };
            serde_json::to_string(&Submission::from_event(&e, Some(auth))).unwrap()
        }

        fn announce(seed: &[u8; 32], pq: bool, epoch: u64, seq: u64) -> String {
            let next = crate::ratchet_seed(seed);
            let mut p = serde_json::json!({
                "epoch": epoch + 1,
                "ed25519": to_hex(&agent_public_key(&next)),
            });
            if pq {
                p["mldsa44"] = to_hex(&agent_mldsa44_public_key(&next)).into();
            }
            let had = pq.then_some(seed);
            line(seed, had, epoch, seq, AGENT_KEY_EVENT, &p.to_string())
        }

        fn refused(o: Outcome, why: &str) {
            match o {
                Outcome::Rejected(r) => assert!(r.contains(why), "{why}: {r}"),
                other => panic!("{why}: {other:?}"),
            }
        }

        #[test]
        fn a_host_with_an_ml_dsa_key_signs_every_event_with_both() {
            let d = tmpdir("hybrid");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            let s0 = [5u8; 32];
            s.register_host("acme", "web-1", &both(&s0)).unwrap();
            let ok = Outcome::Accepted { gap: None };
            assert_eq!(
                s.submit(&line(&s0, Some(&s0), 0, 0, "x", "a"), true)
                    .unwrap(),
                ok
            );
            // Ed25519 alone, or with another key's ML-DSA signature: refused
            refused(
                s.submit(&line(&s0, None, 0, 1, "x", "b"), true).unwrap(),
                "ML-DSA-44",
            );
            let other = [9u8; 32];
            refused(
                s.submit(&line(&s0, Some(&other), 0, 1, "x", "b"), true)
                    .unwrap(),
                "ML-DSA-44",
            );
            // ML-DSA right, Ed25519 wrong: refused too
            refused(
                s.submit(&line(&other, Some(&s0), 0, 1, "x", "b"), true)
                    .unwrap(),
                "does not verify",
            );
            // the next key may not drop its ML-DSA half
            let dropped = serde_json::json!({
                "epoch": 1,
                "ed25519": to_hex(&agent_public_key(&crate::ratchet_seed(&s0))),
            });
            let l = line(&s0, Some(&s0), 0, 1, AGENT_KEY_EVENT, &dropped.to_string());
            refused(
                s.submit(&l, true).unwrap(),
                "drops the host's ML-DSA-44 half",
            );
            refused(
                s.submit(&announce(&s0, false, 0, 1), true).unwrap(),
                "ML-DSA-44",
            );
            assert_eq!(s.submit(&announce(&s0, true, 0, 1), true).unwrap(), ok);
            let s1 = crate::ratchet_seed(&s0);
            refused(
                s.submit(&line(&s1, None, 1, 2, "x", "c"), true).unwrap(),
                "ML-DSA-44",
            );
            let sent = line(&s1, Some(&s1), 1, 2, "x", "c");
            assert_eq!(s.submit(&sent, true).unwrap(), ok);
            assert_eq!(s.submit(&sent, true).unwrap(), Outcome::AlreadyLogged);
            // the same event again with another ML-DSA signature is no re-send
            let mut v: serde_json::Value = serde_json::from_str(&sent).unwrap();
            let other_sig =
                serde_json::from_str::<serde_json::Value>(&line(&s1, Some(&other), 1, 2, "x", "c"))
                    .unwrap()["auth"]["mldsa44"]
                    .clone();
            v["auth"]["mldsa44"] = other_sig;
            assert!(matches!(
                s.submit(&v.to_string(), true).unwrap(),
                Outcome::Rejected(_)
            ));
            s.checkpoint().unwrap();
            drop(s);
            // read again from the files, every signature checked again
            let _ = std::fs::remove_dir_all(d.join(Store::INDEX));
            let _ = std::fs::remove_file(d.join(Store::REPLAYED));
            let r = Store::open(&d, false).unwrap().verify();
            assert!(r.problems.is_empty(), "{r:?}");
            // an ML-DSA signature changed on disk is found
            let ev = d.join(Store::EVENTS);
            let text = std::fs::read_to_string(&ev).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            // the last event signed with both (the refusal record follows it)
            let i = lines
                .iter()
                .rposition(|l| l.contains("\"mldsa44\":\""))
                .unwrap();
            let mut v: serde_json::Value = serde_json::from_str(lines[i]).unwrap();
            let bad = agent_sign_mldsa44(
                &other,
                &(&serde_json::from_value::<WireEvent>(v["event"].clone()).unwrap()).into(),
                1,
            )
            .unwrap();
            v["auth"]["mldsa44"] = to_hex(&bad).into();
            let mut l: Vec<String> = lines.iter().map(|x| x.to_string()).collect();
            l[i] = v.to_string();
            std::fs::write(&ev, l.join("\n") + "\n").unwrap();
            let _ = std::fs::remove_dir_all(d.join(Store::INDEX));
            let _ = std::fs::remove_file(d.join(Store::REPLAYED));
            let r = Store::open(&d, false).unwrap().verify();
            assert!(r.problems.iter().any(|p| p.contains("ML-DSA-44")), "{r:?}");
        }

        #[test]
        fn an_ed25519_host_takes_on_ml_dsa_at_its_next_key() {
            let d = tmpdir("hybrid-upgrade");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            let s0 = [5u8; 32];
            s.register_host("acme", "web-1", &to_hex(&agent_public_key(&s0)))
                .unwrap();
            let ok = Outcome::Accepted { gap: None };
            // an ML-DSA signature from a host that has no ML-DSA key
            refused(
                s.submit(&line(&s0, Some(&s0), 0, 0, "x", "a"), true)
                    .unwrap(),
                "no ML-DSA-44 key",
            );
            assert_eq!(
                s.submit(&line(&s0, None, 0, 0, "x", "a"), true).unwrap(),
                ok
            );
            // its next key, announced under Ed25519 alone, adds ML-DSA
            let next = crate::ratchet_seed(&s0);
            let p = serde_json::json!({
                "epoch": 1,
                "ed25519": to_hex(&agent_public_key(&next)),
                "mldsa44": to_hex(&agent_mldsa44_public_key(&next)),
            });
            let up = line(&s0, None, 0, 1, AGENT_KEY_EVENT, &p.to_string());
            assert_eq!(s.submit(&up, true).unwrap(), ok);
            refused(
                s.submit(&line(&next, None, 1, 2, "x", "b"), true).unwrap(),
                "ML-DSA-44",
            );
            assert_eq!(
                s.submit(&line(&next, Some(&next), 1, 2, "x", "b"), true)
                    .unwrap(),
                ok
            );
            // a key that is not an ML-DSA-44 key is refused, at enrolment too
            let mut bad = p.clone();
            bad["epoch"] = 2.into();
            bad["ed25519"] = to_hex(&agent_public_key(&crate::ratchet_seed(&next))).into();
            bad["mldsa44"] = "00".repeat(32).into();
            let l = line(&next, Some(&next), 1, 3, AGENT_KEY_EVENT, &bad.to_string());
            refused(s.submit(&l, true).unwrap(), "ML-DSA-44");
            let k = format!(
                "{}+{}",
                to_hex(&agent_public_key(&[7; 32])),
                "00".repeat(32)
            );
            let e = s.register_host("acme", "web-9", &k).unwrap_err();
            assert!(e.contains("ML-DSA-44"), "{e}");
            s.checkpoint().unwrap();
            drop(s);
            let _ = std::fs::remove_dir_all(d.join(Store::INDEX));
            let _ = std::fs::remove_file(d.join(Store::REPLAYED));
            let r = Store::open(&d, false).unwrap().verify();
            assert!(r.problems.is_empty(), "{r:?}");
        }

        #[test]
        fn a_bare_copy_does_not_keep_out_the_whole_hybrid_cosignature() {
            let d = tmpdir("hybrid-cosig-bare");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            let k = [5u8; 32];
            s.register_host("acme", "web-1", &to_hex(&agent_public_key(&k)))
                .unwrap();
            s.submit(&line(&k, None, 0, 0, "x", "a"), true).unwrap();
            s.checkpoint().unwrap();
            let cp = s.checkpoints()[0].checkpoint.to_checkpoint().unwrap();
            let w = [1u8; 32];
            let whole = StoredCosig {
                counter: 1,
                cosignature: WireCosignature {
                    witness_key: to_hex(&agent_public_key(&w)),
                    signature: to_hex(&crate::witness_sign(&w, &cp)),
                    mldsa44: Some(crate::bundle::WireMlDsa {
                        public_key: to_hex(&crate::witness_mldsa44_public_key(&w)),
                        signature: to_hex(&crate::witness_sign_mldsa44(&w, &cp).unwrap()),
                    }),
                },
            };
            // its ML-DSA half stripped and stored first
            let mut bare = whole.clone();
            bare.cosignature.mldsa44 = None;
            assert!(s.add_cosig(bare.clone()).unwrap());
            assert!(s.add_cosig(whole.clone()).unwrap());
            assert!(!s.add_cosig(whole).unwrap());
            assert!(!s.add_cosig(bare).unwrap());
            assert_eq!(s.cosigs.len(), 2);
            assert!(s.verify().problems.is_empty());
        }

        #[test]
        fn a_hybrid_cosignature_is_checked_whole() {
            let d = tmpdir("hybrid-cosig");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            let k = [5u8; 32];
            s.register_host("acme", "web-1", &to_hex(&agent_public_key(&k)))
                .unwrap();
            s.submit(&line(&k, None, 0, 0, "x", "a"), true).unwrap();
            s.checkpoint().unwrap();
            let cp = s.checkpoints()[0].checkpoint.to_checkpoint().unwrap();
            let cos = |w: u8, ml: u8| StoredCosig {
                counter: 1,
                cosignature: WireCosignature {
                    witness_key: to_hex(&agent_public_key(&[w; 32])),
                    signature: to_hex(&crate::witness_sign(&[w; 32], &cp)),
                    mldsa44: Some(crate::bundle::WireMlDsa {
                        public_key: to_hex(&crate::witness_mldsa44_public_key(&[w; 32])),
                        signature: to_hex(&crate::witness_sign_mldsa44(&[ml; 32], &cp).unwrap()),
                    }),
                },
            };
            // its ML-DSA half signed by another key: refused, nothing kept
            assert!(s.add_cosig(cos(1, 2)).is_err());
            assert!(s.add_cosig(cos(1, 1)).unwrap());
            assert!(s.verify().problems.is_empty());
            // its ML-DSA signature changed on disk: reported
            let f = d.join(Store::COSIGS);
            let text = std::fs::read_to_string(&f).unwrap();
            let mut v: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
            v["cosignature"]["mldsa44"]["signature"] =
                cos(1, 3).cosignature.mldsa44.unwrap().signature.into();
            std::fs::write(&f, format!("{v}\n")).unwrap();
            drop(s);
            let r = Store::open(&d, false).unwrap().verify();
            assert!(
                r.problems
                    .iter()
                    .any(|p| p.contains("cosignature for checkpoint 1")),
                "{r:?}"
            );
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn a_sealed_hybrid_event_keeps_both_signatures_inside() {
            let d = tmpdir("hybrid-sealed");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            let s0 = [5u8; 32];
            s.register_host("acme", "web-1", &both(&s0)).unwrap();
            s.seal_records().unwrap();
            let l = line(&s0, Some(&s0), 0, 0, "x", "user=alice");
            assert_eq!(s.submit(&l, true).unwrap(), Outcome::Accepted { gap: None });
            // an exact re-send is known
            assert_eq!(s.submit(&l, true).unwrap(), Outcome::AlreadyLogged);
            s.checkpoint().unwrap();
            drop(s);
            let text = std::fs::read_to_string(d.join(Store::EVENTS)).unwrap();
            let sub: Submission = serde_json::from_str(&l).unwrap();
            assert!(!text.contains(&sub.auth.unwrap().mldsa44.unwrap()));
            let _ = std::fs::remove_dir_all(d.join(Store::INDEX));
            let _ = std::fs::remove_file(d.join(Store::REPLAYED));
            let r = Store::open(&d, false).unwrap().verify();
            assert!(r.problems.is_empty(), "{r:?}");
        }
    }

    // ----------------------------- sealed records -----------------------------

    mod sealing {
        use super::*;
        use crate::sealed::{date_of, DAY};

        /// Every file of the store but its keys, as bytes.
        fn store_files(d: &Path) -> Vec<(PathBuf, Vec<u8>)> {
            let mut out = Vec::new();
            let mut todo = vec![d.to_path_buf()];
            while let Some(dir) = todo.pop() {
                for e in std::fs::read_dir(&dir).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        if p.file_name().unwrap() != crate::sealed::VAULT {
                            todo.push(p);
                        }
                    } else {
                        out.push((p.clone(), std::fs::read(&p).unwrap()));
                    }
                }
            }
            out
        }

        fn holds(d: &Path, what: &str) -> Vec<PathBuf> {
            store_files(d)
                .into_iter()
                .filter(|(_, b)| b.windows(what.len()).any(|w| w == what.as_bytes()))
                .map(|(p, _)| p)
                .collect()
        }

        fn sig_of(line: &str) -> String {
            let s: Submission = serde_json::from_str(line).unwrap();
            s.auth.unwrap().sig
        }

        fn shown(s: &Store) -> Vec<(String, &'static str)> {
            let mut v = Vec::new();
            s.events_opened(0, usize::MAX, |_, e, p| {
                if e.tenant_id == "acme" {
                    let how = match p {
                        Payload::Plain => "plain",
                        Payload::Opened { .. } => "opened",
                        Payload::Erased { .. } => "erased",
                    };
                    v.push((e.payload.clone(), how));
                }
            })
            .unwrap();
            v
        }

        /// Opened again from its files alone: no saved index, no note that
        /// lets signatures go unchecked.
        fn from_scratch(d: &Path) -> Store {
            let _ = std::fs::remove_dir_all(d.join(Store::INDEX));
            let _ = std::fs::remove_file(d.join(Store::REPLAYED));
            Store::open(d, false).unwrap()
        }

        #[test]
        fn sealed_payloads_are_in_no_file_and_shown_to_readers() {
            let d = tmpdir("sealed");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            let s0 = [5u8; 32];
            s.register_host("acme", "web-1", &to_hex(&agent_public_key(&s0)))
                .unwrap();
            s.submit(&signed_line(&s0, 0, 0, "log.line", "before sealing"), true)
                .unwrap();
            assert_eq!(s.sealing_from(), None);
            let first = s.seal_records().unwrap();
            assert_eq!(s.sealing_from(), Some(first));
            assert!(s.seal_records().unwrap_err().contains("already"));
            let l1 = signed_line(&s0, 0, 1, "log.line", "user=alice");
            assert_eq!(
                s.submit(&l1, true).unwrap(),
                Outcome::Accepted { gap: None }
            );
            // an exact re-send is known; the same number saying else is not
            assert_eq!(s.submit(&l1, true).unwrap(), Outcome::AlreadyLogged);
            let other = signed_line(&s0, 0, 1, "log.line", "user=mallory");
            assert!(matches!(
                s.submit(&other, true).unwrap(),
                Outcome::Rejected(_)
            ));
            // an agent's next key stays readable: the log reads it
            let s1 = crate::ratchet_seed(&s0);
            let next = to_hex(&agent_public_key(&s1));
            let ann = serde_json::to_string(&AgentKeyPayload {
                epoch: 1,
                ed25519: next.clone(),
                mldsa44: None,
            })
            .unwrap();
            let l2 = signed_line(&s0, 0, 2, AGENT_KEY_EVENT, &ann);
            assert_eq!(
                s.submit(&l2, true).unwrap(),
                Outcome::Accepted { gap: None }
            );
            let l3 = signed_line(&s1, 1, 3, "log.line", "user=bob");
            assert_eq!(
                s.submit(&l3, true).unwrap(),
                Outcome::Accepted { gap: None }
            );
            s.checkpoint().unwrap();
            drop(s);
            assert!(!holds(&d, "before sealing").is_empty());
            assert!(!holds(&d, &next).is_empty());
            for secret in ["alice", "mallory", "bob", &sig_of(&l1), &sig_of(&l3)] {
                assert_eq!(holds(&d, secret), Vec::<PathBuf>::new(), "{secret}");
            }
            let s = Store::open(&d, false).unwrap();
            assert_eq!(
                shown(&s),
                [
                    ("before sealing".to_string(), "plain"),
                    ("user=alice".into(), "opened"),
                    (ann.clone(), "plain"),
                    ("user=bob".into(), "opened"),
                ]
            );
            // what the tree holds: the sealed form
            let mut stored = Vec::new();
            s.events_from(first, |_, e| stored.push(e.payload.clone()))
                .unwrap();
            // alice's line, the log's note that mallory's was refused (its
            // own event: readable, naming the line by its hash only), the
            // announcement, bob's line
            assert_eq!(stored.len(), 4);
            assert!(crate::sealed::envelope(&stored[0]).is_ok());
            assert!(stored[1].contains("line_sha3") && !stored[1].contains("mallory"));
            assert_eq!(stored[2], ann);
            assert!(crate::sealed::envelope(&stored[3]).is_ok());
            assert!(s.verify().problems.is_empty(), "{:?}", s.verify());
            // read from the files alone, every signature checked again
            let r = from_scratch(&d).verify();
            assert!(r.problems.is_empty(), "{r:?}");
            // a re-send is still known after that
            let mut s = Store::open(&d, true).unwrap();
            assert_eq!(s.submit(&l1, true).unwrap(), Outcome::AlreadyLogged);
        }

        #[test]
        fn a_sealed_event_changed_or_its_key_lost_is_found() {
            let d = tmpdir("sealed-broken");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            s.seal_records().unwrap();
            for n in 0..3 {
                s.submit(&plain(n, "secret"), false).unwrap();
            }
            s.checkpoint().unwrap();
            drop(s);
            // the key lost (not erased): every reader says so
            let vault = d.join(crate::sealed::VAULT);
            let key = std::fs::read_dir(&vault)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let saved = std::fs::read(&key).unwrap();
            std::fs::remove_file(&key).unwrap();
            let r = from_scratch(&d).verify();
            assert!(
                r.problems.iter().any(|p| p.contains("was not erased")),
                "{r:?}"
            );
            let e = Store::open(&d, false)
                .unwrap()
                .events_opened(0, usize::MAX, |_, _, _| {})
                .unwrap_err();
            assert!(e.contains("was not erased"), "{e}");
            std::fs::write(&key, &saved).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            assert!(from_scratch(&d).verify().problems.is_empty());
            // a tombstone the log knows nothing of
            let id = key.file_stem().unwrap().to_str().unwrap().to_string();
            std::fs::write(vault.join(format!("{id}.erased")), b"").unwrap();
            let r = Store::open(&d, false).unwrap().verify();
            assert!(
                r.problems
                    .iter()
                    .any(|p| p.contains("has no erasure of it")),
                "{r:?}"
            );
        }

        #[test]
        fn an_erased_day_cannot_be_read_and_the_log_still_proves_it() {
            let d = tmpdir("erase");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            let s0 = [5u8; 32];
            s.register_host("acme", "web-1", &to_hex(&agent_public_key(&s0)))
                .unwrap();
            assert!(s
                .erase("acme", "web-1", "2020-01-01")
                .unwrap_err()
                .contains("does not seal"));
            s.seal_records().unwrap();
            let day = 20_000u64;
            s.set_clock(day * DAY + 100);
            let l0 = signed_line(&s0, 0, 0, "log.line", "user=alice");
            s.submit(&l0, true).unwrap();
            s.submit(
                &signed_line(&s0, 0, 1, "log.line", "user=alice again"),
                true,
            )
            .unwrap();
            let at = s.size() as usize - 2;
            s.set_clock((day + 1) * DAY + 100);
            s.submit(&signed_line(&s0, 0, 2, "log.line", "user=carol"), true)
                .unwrap();
            let c = s.checkpoint().unwrap().checkpoint.counter;
            let proof = |s: &Store| s.prove(Some(c), Some(at as u64), None).unwrap().to_json();
            let before = proof(&s);
            // only days that are over
            let e = s.erase("acme", "web-1", &date_of(day + 2)).unwrap_err();
            assert!(e.contains("after today"), "{e}");
            let e = s.erase("acme", "web-1", "2026-02-30").unwrap_err();
            assert!(e.contains("YYYY-MM-DD"), "{e}");
            let e = s.erase("acme", "web-2", &date_of(day + 1)).unwrap_err();
            assert!(e.contains("no key"), "{e}");
            let gone = s.erase("acme", "web-1", &date_of(day + 1)).unwrap();
            assert_eq!(gone.len(), 1);
            assert_eq!(gone[0].day, day);
            assert!(s
                .erase("acme", "web-1", &date_of(day + 1))
                .unwrap_err()
                .contains("no key"));
            s.checkpoint().unwrap();
            // gone from every reader; the other day is still there
            let want = [
                (String::new(), "erased"),
                (String::new(), "erased"),
                ("user=carol".to_string(), "opened"),
            ];
            assert_eq!(shown(&s), want);
            // and the proof of it is what it was
            assert_eq!(proof(&s), before);
            assert!(s.verify().problems.is_empty(), "{:?}", s.verify());
            let r = from_scratch(&d);
            assert!(r.verify().problems.is_empty(), "{:?}", r.verify());
            assert_eq!(shown(&r), want);
            drop(r);
            // sent again, it is not taken: nothing can tell it is the same
            assert!(matches!(s.submit(&l0, true).unwrap(), Outcome::Rejected(_)));
            // nothing is sealed under an erased key again
            s.set_clock(day * DAY + 200);
            let e = s
                .submit(&signed_line(&s0, 0, 3, "log.line", "late"), true)
                .unwrap_err();
            assert!(e.contains("erased"), "{e}");
            // the log names who and what
            let erased: Vec<String> = {
                let mut v = Vec::new();
                s.events_from(0, |_, e| {
                    if e.event_type == EV_ERASED {
                        v.push(e.payload.clone());
                    }
                })
                .unwrap();
                v
            };
            assert_eq!(erased.len(), 1);
            assert!(erased[0].contains(&gone[0].id) && erased[0].contains("web-1"));
        }

        #[test]
        fn an_event_cannot_hide_behind_an_erased_key() {
            let d = tmpdir("erase-hide");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            let s0 = [5u8; 32];
            s.register_host("acme", "web-1", &to_hex(&agent_public_key(&s0)))
                .unwrap();
            s.seal_records().unwrap();
            let day = 20_000u64;
            s.set_clock(day * DAY + 100);
            s.submit(&signed_line(&s0, 0, 0, "log.line", "user=alice"), true)
                .unwrap();
            let at = s.size() as usize - 1;
            // a payload in the form of a sealed one is not taken from an agent
            let mut stored = String::new();
            s.events_from(at, |_, e| stored = e.payload.clone())
                .unwrap();
            let posing = signed_line(&s0, 0, 1, "log.line", &stored);
            assert!(
                matches!(s.submit(&posing, true).unwrap(), Outcome::Rejected(r) if r.contains("sealed"))
            );
            s.set_clock((day + 1) * DAY + 100);
            s.erase("acme", "web-1", &date_of(day + 1)).unwrap();
            s.checkpoint().unwrap();
            drop(s);
            assert!(from_scratch(&d).verify().problems.is_empty());
            // whoever can write the files adds events after the last
            // checkpoint, unsigned, under the erased key
            let events = d.join(Store::EVENTS);
            let text = std::fs::read_to_string(&events).unwrap();
            let line: serde_json::Value =
                serde_json::from_str(text.lines().nth(at).unwrap()).unwrap();
            let add = |seq: u64, ingest: u64| {
                let mut l = line.clone();
                l["event"]["seq_no"] = seq.into();
                l["event"]["ingest_time"] = ingest.into();
                let mut f = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&events)
                    .unwrap();
                std::io::Write::write_all(&mut f, format!("{l}\n").as_bytes()).unwrap();
            };
            // after its erasure was logged
            add(5, day * DAY + 200);
            let r = from_scratch(&d).verify();
            assert!(
                r.problems
                    .iter()
                    .any(|p| p.contains("erasure was logged before it")),
                "{r:?}"
            );
            // on another day, whose key is not the one it names
            std::fs::write(&events, &text).unwrap();
            add(5, (day + 1) * DAY + 200);
            let r = from_scratch(&d).verify();
            assert!(
                r.problems.iter().any(|p| p.contains("not its own")),
                "{r:?}"
            );
            // sealed under a key it holds (a day not erased), with a forged
            // agent signature inside; or with a signature beside it
            let vault = crate::sealed::Vault::new(&d);
            let e = Event {
                version: 1,
                tenant_id: "acme".into(),
                host_id: "web-1".into(),
                seq_no: 5,
                agent_time: 105,
                ingest_time: (day + 3) * DAY,
                event_type: "log.line".into(),
                severity: "info".into(),
                payload: "user=mallory".into(),
            };
            let forged = WireAuth {
                epoch: 0,
                sig: to_hex(&agent_sign(&[9; 32], &e, 0)),
                mldsa44: None,
            };
            for (inside, beside, want) in [
                (Some(&forged), None, "signature"),
                (None, Some(forged.clone()), "outside its envelope"),
            ] {
                std::fs::write(&events, &text).unwrap();
                let sealed = Event {
                    payload: vault.seal(&e, inside).unwrap(),
                    ..e.clone()
                };
                let rec = Record {
                    event: WireEvent::from(&sealed),
                    auth: beside,
                };
                let line = serde_json::to_string(&rec).unwrap() + "\n";
                let mut f = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&events)
                    .unwrap();
                std::io::Write::write_all(&mut f, line.as_bytes()).unwrap();
                let r = from_scratch(&d).verify();
                assert!(r.problems.iter().any(|p| p.contains(want)), "{want}: {r:?}");
            }
        }

        #[test]
        fn an_erasure_cut_short_is_finished_on_opening() {
            let d = tmpdir("erase-crash");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            s.seal_records().unwrap();
            s.set_clock(20_000 * DAY);
            s.submit(&plain(0, "secret"), false).unwrap();
            let (keys, _) = s.vault.keys().unwrap();
            // logged, then a crash before the key went
            let p = ErasedPayload {
                tenant: "t".into(),
                host: "h".into(),
                before: date_of(20_001),
                keys: vec![ErasedKey {
                    id: keys[0].id.clone(),
                    day: 20_000,
                }],
            };
            s.append_ledger_event(EV_ERASED, "warn", &serde_json::to_string(&p).unwrap())
                .unwrap();
            drop(s);
            let r = Store::open(&d, false).unwrap().verify();
            assert!(r.problems.is_empty(), "{r:?}");
            assert!(
                r.warnings.iter().any(|w| w.contains("still there")),
                "{r:?}"
            );
            let s = Store::open(&d, true).unwrap();
            assert_eq!(s.vault.keys().unwrap().0, vec![]);
            assert!(s
                .verify()
                .warnings
                .iter()
                .all(|w| !w.contains("still there")));
            assert!(holds(&d, "secret").is_empty());
            drop(s);
            // a crash after the key file was written over, before it went:
            // zeros where the key was, its tombstone beside it
            let mut s = Store::open(&d, true).unwrap();
            s.set_clock(20_001 * DAY);
            s.submit(&plain(1, "secret two"), false).unwrap();
            let (keys, _) = s.vault.keys().unwrap();
            let id = keys[0].id.clone();
            let p = ErasedPayload {
                tenant: "t".into(),
                host: "h".into(),
                before: date_of(20_002),
                keys: vec![ErasedKey {
                    id: id.clone(),
                    day: 20_001,
                }],
            };
            s.append_ledger_event(EV_ERASED, "warn", &serde_json::to_string(&p).unwrap())
                .unwrap();
            drop(s);
            let vault = d.join(crate::sealed::VAULT);
            let key = vault.join(format!("{id}.key"));
            let len = std::fs::metadata(&key).unwrap().len() as usize;
            std::fs::write(&key, vec![0u8; len]).unwrap();
            std::fs::write(vault.join(format!("{id}.erased")), b"").unwrap();
            let s = Store::open(&d, true).unwrap();
            assert!(!key.exists());
            assert!(s.verify().problems.is_empty(), "{:?}", s.verify());
        }

        #[test]
        fn a_decoy_in_a_sealed_event_is_still_found() {
            let d = tmpdir("sealed-decoy");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            let s0 = [5u8; 32];
            s.register_host("acme", "web-1", &to_hex(&agent_public_key(&s0)))
                .unwrap();
            s.seal_records().unwrap();
            let (decoy, _) = s
                .new_decoy(Kind::ApiKey, "wiki", Some("bait-000001"))
                .unwrap();
            let day = 20_000u64;
            s.set_clock(day * DAY + 100);
            let l = signed_line(&s0, 0, 0, "log.line", "GET /?k=bait-000001");
            // the event goes here; the log's alert about it after it
            let at = s.size() as usize;
            assert_eq!(s.submit(&l, true).unwrap(), Outcome::Accepted { gap: None });
            assert_eq!(s.take_alerts().len(), 1);
            let touched = |s: &Store| {
                s.decoy_touches()
                    .unwrap()
                    .iter()
                    .map(|t| (t.decoy.clone(), t.host_id.clone(), t.events, t.first))
                    .collect::<Vec<_>>()
            };
            let want = vec![(decoy.to_string(), "web-1".to_string(), 1, at)];
            assert_eq!(touched(&s), want);
            // its key erased, the touch is still known from the log's alert
            s.set_clock((day + 1) * DAY + 100);
            s.erase("acme", "web-1", &date_of(day + 1)).unwrap();
            assert_eq!(touched(&s), want);
        }

        #[test]
        fn an_erasure_must_name_keys_of_its_host_and_days() {
            let d = tmpdir("erase-wrong");
            Store::init(&d).unwrap();
            let mut s = Store::open(&d, true).unwrap();
            s.seal_records().unwrap();
            let wrong = |id: String, day: u64| ErasedPayload {
                tenant: "t".into(),
                host: "h".into(),
                before: date_of(20_001),
                keys: vec![ErasedKey { id, day }],
            };
            for p in [
                // another host's key
                wrong(crate::sealed::key_id("t", "other", 20_000), 20_000),
                // a day not before the date
                wrong(crate::sealed::key_id("t", "h", 20_001), 20_001),
            ] {
                let mut t = Tracker {
                    sealing_from: Some(0),
                    ..Default::default()
                };
                let e = Event {
                    version: 1,
                    tenant_id: LEDGER_ID.into(),
                    host_id: LEDGER_ID.into(),
                    seq_no: 0,
                    agent_time: 0,
                    ingest_time: 0,
                    event_type: EV_ERASED.into(),
                    severity: "warn".into(),
                    payload: serde_json::to_string(&p).unwrap(),
                };
                let err = t.apply_ledger_event(&e, 1).unwrap_err();
                assert!(err.contains("which is not"), "{err}");
                // in a log that does not seal, none at all
                let mut plain = Tracker::default();
                let err = plain.apply_ledger_event(&e, 1).unwrap_err();
                assert!(err.contains("does not seal"), "{err}");
            }
            // sealing begins once
            let mut t = Tracker {
                sealing_from: Some(0),
                ..Default::default()
            };
            let again = Event {
                version: 1,
                tenant_id: LEDGER_ID.into(),
                host_id: LEDGER_ID.into(),
                seq_no: 0,
                agent_time: 0,
                ingest_time: 0,
                event_type: EV_SEALING.into(),
                severity: "info".into(),
                payload: "{}".into(),
            };
            let err = t.apply_ledger_event(&again, 1).unwrap_err();
            assert!(err.contains("second time"), "{err}");
            drop(s);
        }
    }
}
