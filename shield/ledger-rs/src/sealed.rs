//! Sealed records: payloads stored encrypted, so that destroying a key
//! erases what it sealed, while every proof stays valid.
//!
//! Once a store seals (`mnz-ledger seal-records`, which is logged), the
//! payload of each event (but the log's own and agents' key announcements,
//! which the log must read) is written as an [`Envelope`]: the payload and
//! the agent's signature, encrypted with XChaCha20-Poly1305 under a key for
//! the event's tenant, host and UTC day (of its `ingest_time`). The tree
//! commits to the envelope, so checkpoints, proofs, witnesses and anchors
//! hold no payload and stay valid after the key is gone.
//!
//! `mnz-ledger erase` logs which keys it destroys, then destroys them:
//! what they sealed can no longer be read by anyone, this program included.
//! The event stays in the log (tenant, host, number, times, type and
//! severity are not sealed); its agent signature cannot be checked any
//! more, and it counts on the log's own checkpoints, which covered it.
//!
//! Keys are in `STORE/vault/`, one file each (mode 0600), named by a hash
//! of tenant, host and day. An erased key leaves a tombstone, so that a
//! missing key is told apart from an erased one.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use base64ct::{Base64, Encoding};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::bundle::{from_hex, to_hex};
use crate::fsutil::{create_secret, random32, read_secret, sync_parent};
use crate::store::WireAuth;
use crate::Event;

use crate::envelope::is_key_id;
pub use crate::envelope::{envelope, key_id, Envelope, DAY};

/// The folder of a store that holds the keys.
pub const VAULT: &str = "vault";
/// XChaCha20-Poly1305's nonce: random, so 24 bytes.
pub const NONCE_LEN: usize = 24;
const DOMAIN_AAD: &[u8] = b"MNZ-1996/sealed-record/v1\0";
const KEY_EXT: &str = "key";
const TOMBSTONE_EXT: &str = "erased";
/// a key file being made
const PART_EXT: &str = "key.tmp";

/// Encrypt `msg` with XChaCha20-Poly1305 (`aad` authenticated, not
/// encrypted). Returns the ciphertext and its 16-byte tag.
pub fn seal_bytes(key: &[u8; 32], nonce: &[u8], aad: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    let nonce = nonce_of(nonce)?;
    XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(nonce, Payload { msg, aad })
        .map_err(|_| "sealing failed".to_string())
}

/// Decrypt what [`seal_bytes`] made; an error if anything was changed.
pub fn open_bytes(
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, String> {
    let nonce = nonce_of(nonce)?;
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(nonce, Payload { msg: sealed, aad })
        .map_err(|_| "does not open: changed, or sealed with another key".to_string())
}

fn nonce_of(n: &[u8]) -> Result<&XNonce, String> {
    if n.len() != NONCE_LEN {
        return Err(format!("a nonce is {NONCE_LEN} bytes, not {}", n.len()));
    }
    Ok(XNonce::from_slice(n))
}

/// What an envelope seals.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inner {
    payload: String,
    /// the agent's signature (hex), if it signed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig: Option<String>,
    /// its ML-DSA-44 signature (hex), if it signed with both
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mldsa44: Option<String>,
}

/// What the AEAD authenticates: everything of the event but the payload,
/// the key's id and the agent's epoch. An envelope moved to another event
/// does not open.
fn aad(e: &Event, key: &str, epoch: Option<u64>) -> Vec<u8> {
    let bare = Event {
        payload: String::new(),
        ..e.clone()
    };
    let mut b = DOMAIN_AAD.to_vec();
    b.extend_from_slice(key.as_bytes());
    b.extend_from_slice(&epoch.unwrap_or(u64::MAX).to_be_bytes());
    b.extend_from_slice(&bare.canonical());
    b
}

/// One key file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    tenant: String,
    host: String,
    day: u64,
    /// hex
    key: String,
}

/// A key the vault holds (not the key itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub id: String,
    pub tenant: String,
    pub host: String,
    pub day: u64,
}

/// A stored payload, opened.
#[derive(Debug, PartialEq, Eq)]
pub enum Opened {
    Open {
        payload: String,
        auth: Option<WireAuth>,
    },
    /// its key is not in the vault: erased (a tombstone says so) or lost
    NoKey { key: String, erased: bool },
}

/// The keys of one store.
pub struct Vault {
    dir: PathBuf,
    keys: Mutex<HashMap<String, Zeroizing<[u8; 32]>>>,
}

impl Vault {
    pub fn new(store: &Path) -> Vault {
        Vault {
            dir: store.join(VAULT),
            keys: Mutex::new(HashMap::new()),
        }
    }

    fn file(&self, id: &str, ext: &str) -> PathBuf {
        self.dir.join(format!("{id}.{ext}"))
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, HashMap<String, Zeroizing<[u8; 32]>>> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Was key `id` erased?
    pub fn is_erased(&self, id: &str) -> bool {
        self.file(id, TOMBSTONE_EXT).exists()
    }

    /// Key `id`, if the vault has it.
    fn load(&self, id: &str) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
        // erased, perhaps by another process: a copy held here goes too
        if self.is_erased(id) {
            self.cache().remove(id);
            return Ok(None);
        }
        if let Some(k) = self.cache().get(id) {
            return Ok(Some(k.clone()));
        }
        let path = self.file(id, KEY_EXT);
        if !path.exists() {
            return Ok(None);
        }
        let text = read_secret(&path)?;
        let f: KeyFile =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if key_id(&f.tenant, &f.host, f.day) != id {
            return Err(format!(
                "{}: holds the key of another day or host",
                path.display()
            ));
        }
        let bytes = Zeroizing::new(from_hex(&f.key)?);
        let k: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| format!("{}: a key is 32 bytes", path.display()))?;
        let k = Zeroizing::new(k);
        self.cache().insert(id.to_string(), k.clone());
        Ok(Some(k))
    }

    fn make_dir(&self) -> Result<(), String> {
        if self.dir.exists() {
            return Ok(());
        }
        let mut b = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(&self.dir)
            .map_err(|e| format!("{}: {e}", self.dir.display()))?;
        sync_parent(&self.dir);
        Ok(())
    }

    /// The key for event `e`, made if there is none yet.
    fn key_for(&self, e: &Event) -> Result<(String, Zeroizing<[u8; 32]>), String> {
        let day = e.ingest_time / DAY;
        let id = key_id(&e.tenant_id, &e.host_id, day);
        if let Some(k) = self.load(&id)? {
            return Ok((id, k));
        }
        if self.is_erased(&id) {
            return Err(format!(
                "the key for {}/{} on day {day} was erased: nothing is sealed with it again \
                 (is the clock wrong?)",
                e.tenant_id, e.host_id
            ));
        }
        self.make_dir()?;
        let k = random32()?;
        let f = KeyFile {
            tenant: e.tenant_id.clone(),
            host: e.host_id.clone(),
            day,
            key: to_hex(&k[..]),
        };
        let text = Zeroizing::new(serde_json::to_string(&f).map_err(|e| e.to_string())?);
        // whole or not at all: written aside, then linked into place (never
        // over another file); what a crash left aside holds a key: wiped
        let (path, part) = (self.file(&id, KEY_EXT), self.file(&id, PART_EXT));
        wipe(&part)?;
        create_secret(&part, text.as_bytes())?;
        fs::hard_link(&part, &path).map_err(|e| format!("{}: {e}", path.display()))?;
        fs::remove_file(&part).map_err(|e| format!("{}: {e}", part.display()))?;
        sync_parent(&path);
        self.cache().insert(id.clone(), k.clone());
        Ok((id, k))
    }

    /// The payload of `e`, signed with `auth` (if it was), sealed: the
    /// text the log stores in its place.
    pub fn seal(&self, e: &Event, auth: Option<&WireAuth>) -> Result<String, String> {
        let (id, k) = self.key_for(e)?;
        let epoch = auth.map(|a| a.epoch);
        let inner = Zeroizing::new(
            serde_json::to_vec(&Inner {
                payload: e.payload.clone(),
                sig: auth.map(|a| a.sig.clone()),
                mldsa44: auth.and_then(|a| a.mldsa44.clone()),
            })
            .map_err(|e| e.to_string())?,
        );
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|e| format!("OS randomness unavailable: {e}"))?;
        let text = seal_bytes(&k, &nonce, &aad(e, &id, epoch), &inner)?;
        serde_json::to_string(&Envelope {
            sealed: 1,
            key: id,
            epoch,
            nonce: to_hex(&nonce),
            text: Base64::encode_string(&text),
        })
        .map_err(|e| e.to_string())
    }

    /// Open stored event `e`, whose payload is an envelope.
    pub fn open(&self, e: &Event) -> Result<Opened, String> {
        // one naming the key of its own tenant, host and day: the stored
        // form of another event's payload opens as nothing here
        let env = crate::envelope::of_event(e)?;
        let Some(k) = self.load(&env.key)? else {
            return Ok(Opened::NoKey {
                erased: self.is_erased(&env.key),
                key: env.key,
            });
        };
        let nonce = from_hex(&env.nonce)?;
        let text =
            Base64::decode_vec(&env.text).map_err(|_| "sealed payload: bad base64".to_string())?;
        let inner = Zeroizing::new(open_bytes(&k, &nonce, &aad(e, &env.key, env.epoch), &text)?);
        let inner: Inner =
            serde_json::from_slice(&inner).map_err(|e| format!("sealed payload: {e}"))?;
        let auth = match (env.epoch, inner.sig, inner.mldsa44) {
            (Some(epoch), Some(sig), mldsa44) => Some(WireAuth {
                epoch,
                sig,
                mldsa44,
            }),
            (None, None, None) => None,
            _ => return Err("sealed payload: an epoch without a signature".into()),
        };
        Ok(Opened::Open {
            payload: inner.payload,
            auth,
        })
    }

    /// Every key the vault holds, and every one erased (by id).
    pub fn keys(&self) -> Result<(Vec<KeyInfo>, Vec<String>), String> {
        let (mut keys, mut erased) = (Vec::new(), Vec::new());
        let rd = match fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((keys, erased)),
            Err(e) => return Err(format!("{}: {e}", self.dir.display())),
        };
        for ent in rd {
            let ent = ent.map_err(|e| format!("{}: {e}", self.dir.display()))?;
            let name = ent.file_name();
            let Some((id, ext)) = name.to_str().and_then(|n| n.split_once('.')) else {
                continue;
            };
            if !is_key_id(id) {
                continue;
            }
            match ext {
                // erased: what is left of its file (written over, a crash
                // before it went) is no key
                KEY_EXT if self.is_erased(id) => {}
                KEY_EXT => {
                    let path = ent.path();
                    let text = read_secret(&path)?;
                    let f: KeyFile = serde_json::from_str(&text)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    keys.push(KeyInfo {
                        id: id.to_string(),
                        tenant: f.tenant,
                        host: f.host,
                        day: f.day,
                    });
                }
                TOMBSTONE_EXT => erased.push(id.to_string()),
                _ => {}
            }
        }
        keys.sort_by(|a, b| a.id.cmp(&b.id));
        erased.sort();
        Ok((keys, erased))
    }

    /// Destroy keys `ids`: a tombstone first, then the key file written
    /// over with zeros and removed. A key already gone is not an error.
    pub fn erase(&self, ids: &[String]) -> Result<(), String> {
        for id in ids {
            if !is_key_id(id) {
                return Err(format!("{id}: not a key id"));
            }
            self.make_dir()?;
            let stone = self.file(id, TOMBSTONE_EXT);
            if !stone.exists() {
                create_secret(&stone, b"")?;
            }
            self.cache().remove(id);
            wipe(&self.file(id, KEY_EXT))?;
        }
        Ok(())
    }
}

/// Write zeros over the file at `path`, then remove it (nothing there:
/// nothing to do). The bytes it held are then on no block the file system
/// hands back, unless it keeps old copies of its own (see the README).
pub(crate) fn wipe(path: &Path) -> Result<(), String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut f = match OpenOptions::new().write(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(err(e)),
    };
    let mut left = f.metadata().map_err(err)?.len();
    let zeros = [0u8; 64 << 10];
    while left > 0 {
        let n = left.min(zeros.len() as u64);
        f.write_all(&zeros[..n as usize]).map_err(err)?;
        left -= n;
    }
    f.sync_all().map_err(err)?;
    drop(f);
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(err(e)),
        _ => {}
    }
    sync_parent(path);
    Ok(())
}

/// The day number (days since 1970-01-01) of a date `YYYY-MM-DD`.
pub fn day_of(date: &str) -> Result<u64, String> {
    let bad = || format!("{date}: a date is YYYY-MM-DD");
    let b = date.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return Err(bad());
    }
    let num = |s: &str| -> Result<i64, String> {
        if s.bytes().all(|c| c.is_ascii_digit()) {
            s.parse::<i64>().map_err(|_| bad())
        } else {
            Err(bad())
        }
    };
    let (y, m, d) = (num(&date[0..4])?, num(&date[5..7])?, num(&date[8..10])?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1970..=9999).contains(&y)
        || !(1..=12).contains(&m)
        || d < 1
        || d > days_in[(m - 1) as usize]
    {
        return Err(bad());
    }
    // days from civil (H. Hinnant)
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    u64::try_from(era * 146_097 + doe - 719_468).map_err(|_| bad())
}

/// The date `YYYY-MM-DD` of day number `day`.
pub fn date_of(day: u64) -> String {
    let z = day as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::test_dir;

    fn ev(host: &str, seq: u64, at: u64, payload: &str) -> Event {
        Event {
            version: 1,
            tenant_id: "acme".into(),
            host_id: host.into(),
            seq_no: seq,
            agent_time: at,
            ingest_time: at,
            event_type: "auth.login".into(),
            severity: "info".into(),
            payload: payload.into(),
        }
    }

    fn stored(e: &Event, sealed: String) -> Event {
        Event {
            payload: sealed,
            ..e.clone()
        }
    }

    const T: u64 = 20_000 * DAY + 3600;

    #[test]
    fn a_sealed_payload_opens_to_the_payload_and_signature_only() {
        let d = test_dir("sealed-open");
        let v = Vault::new(&d);
        let auth = WireAuth {
            epoch: 3,
            sig: "ab".repeat(64),
            mldsa44: None,
        };
        let e = ev("web-1", 7, T, "user=alice from 10.0.0.5");
        for a in [Some(&auth), None] {
            let s = v.seal(&e, a).unwrap();
            assert!(!s.contains("alice") && !s.contains(&auth.sig), "{s}");
            assert_eq!(envelope(&s).unwrap().epoch, a.map(|a| a.epoch));
            // the vault as read again later
            assert_eq!(
                Vault::new(&d).open(&stored(&e, s)).unwrap(),
                Opened::Open {
                    payload: e.payload.clone(),
                    auth: a.cloned()
                }
            );
        }
        // each seal has a nonce of its own
        let (a, b) = (v.seal(&e, None).unwrap(), v.seal(&e, None).unwrap());
        assert_ne!(envelope(&a).unwrap().nonce, envelope(&b).unwrap().nonce);
    }

    #[test]
    fn an_envelope_on_another_event_or_changed_does_not_open() {
        let d = test_dir("sealed-moved");
        let v = Vault::new(&d);
        let e = ev("web-1", 7, T, "x");
        let s = v.seal(&e, None).unwrap();
        type Change = Box<dyn Fn(&mut Event)>;
        let moved: Vec<Change> = vec![
            Box::new(|e| e.seq_no += 1),
            Box::new(|e| e.agent_time += 1),
            Box::new(|e| e.ingest_time += 1),
            Box::new(|e| e.event_type = "auth.logout".into()),
            Box::new(|e| e.severity = "warn".into()),
            Box::new(|e| e.version = 2),
        ];
        for m in moved {
            let mut other = stored(&e, s.clone());
            m(&mut other);
            assert!(v.open(&other).is_err());
        }
        // its epoch said to be another, or its text changed
        let mut env = envelope(&s).unwrap();
        env.epoch = Some(1);
        let with = |env: &Envelope| stored(&e, serde_json::to_string(env).unwrap());
        assert!(v.open(&with(&env)).is_err());
        let mut env = envelope(&s).unwrap();
        let mut b = Base64::decode_vec(&env.text).unwrap();
        b[0] ^= 1;
        env.text = Base64::encode_string(&b);
        assert!(v.open(&with(&env)).is_err());
        // another host's key does not open it
        let other = v.seal(&ev("web-2", 7, T, "x"), None).unwrap();
        let mut env = envelope(&s).unwrap();
        env.key = envelope(&other).unwrap().key;
        assert!(v.open(&with(&env)).is_err());
        // a signed one said to be of another epoch
        let auth = WireAuth {
            epoch: 0,
            sig: "ab".repeat(64),
            mldsa44: None,
        };
        let signed = v.seal(&e, Some(&auth)).unwrap();
        let mut env = envelope(&signed).unwrap();
        env.epoch = Some(1);
        assert!(v.open(&with(&env)).is_err());
    }

    #[test]
    fn a_key_erased_by_another_reader_or_half_written_is_not_used() {
        let d = test_dir("sealed-stale");
        let (a, b) = (Vault::new(&d), Vault::new(&d));
        let e = ev("web-1", 7, T, "x");
        let s = stored(&e, a.seal(&e, None).unwrap());
        assert!(matches!(b.open(&s).unwrap(), Opened::Open { .. }));
        // erased through another reader (another process): this one, which
        // holds the key, opens nothing any more
        let id = envelope(&s.payload).unwrap().key;
        a.erase(std::slice::from_ref(&id)).unwrap();
        assert_eq!(
            b.open(&s).unwrap(),
            Opened::NoKey {
                key: id.clone(),
                erased: true
            }
        );
        // a key file cut short by a crash while it was made is not the key:
        // the one made next replaces it
        let e2 = ev("web-1", 8, T + DAY, "y");
        let id2 = key_id("acme", "web-1", (T + DAY) / DAY);
        let part = d.join(VAULT).join(format!("{id2}.key.tmp"));
        fs::write(&part, b"{\"tenant\":\"acme\",\"ho").unwrap();
        let side = d.join("side");
        fs::hard_link(&part, &side).unwrap();
        let s2 = stored(&e2, a.seal(&e2, None).unwrap());
        assert!(matches!(
            Vault::new(&d).open(&s2).unwrap(),
            Opened::Open { .. }
        ));
        assert!(!part.exists());
        assert!(fs::read(&side).unwrap().iter().all(|&x| x == 0));
        // a key written over but not yet removed (its tombstone made): the
        // vault's list skips it, and erasing again finishes it
        let key = d.join(VAULT).join(format!("{id2}.key"));
        fs::write(d.join(VAULT).join(format!("{id2}.erased")), b"").unwrap();
        fs::write(&key, [0u8; 10]).unwrap();
        let (keys, erased) = a.keys().unwrap();
        assert!(keys.iter().all(|k| k.id != id2));
        assert!(erased.contains(&id2));
        a.erase(std::slice::from_ref(&id2)).unwrap();
        assert!(!key.exists());
    }

    #[test]
    fn an_epoch_and_a_signature_come_together() {
        let d = test_dir("sealed-pair");
        let v = Vault::new(&d);
        let e = ev("web-1", 7, T, "x");
        let env = envelope(&v.seal(&e, None).unwrap()).unwrap();
        let k = v.load(&env.key).unwrap().unwrap();
        // sealed whole, by whoever holds the key: an epoch with no
        // signature, or a signature with no epoch
        for (epoch, inner) in [
            (Some(3), r#"{"payload":"x"}"#),
            (None, r#"{"payload":"x","sig":"ab"}"#),
        ] {
            let nonce = [7u8; NONCE_LEN];
            let text = seal_bytes(&k, &nonce, &aad(&e, &env.key, epoch), inner.as_bytes()).unwrap();
            let forged = Envelope {
                sealed: 1,
                key: env.key.clone(),
                epoch,
                nonce: to_hex(&nonce),
                text: Base64::encode_string(&text),
            };
            let err = v
                .open(&stored(&e, serde_json::to_string(&forged).unwrap()))
                .unwrap_err();
            assert!(err.contains("without a signature"), "{err}");
        }
    }

    #[test]
    fn one_key_per_tenant_host_and_day_readable_by_its_owner_only() {
        let d = test_dir("sealed-keys");
        let v = Vault::new(&d);
        let key = |e: &Event| envelope(&v.seal(e, None).unwrap()).unwrap().key;
        let a = key(&ev("web-1", 0, T, "x"));
        assert_eq!(key(&ev("web-1", 1, T + 3600, "y")), a);
        assert_ne!(key(&ev("web-1", 2, T + DAY, "y")), a);
        assert_ne!(key(&ev("web-2", 0, T, "y")), a);
        let mut other_tenant = ev("web-1", 0, T, "y");
        other_tenant.tenant_id = "beta".into();
        assert_ne!(key(&other_tenant), a);
        assert_eq!(a, key_id("acme", "web-1", T / DAY));
        // "ab"+"c" and "a"+"bc" are not one key
        assert_ne!(key_id("ab", "c", 1), key_id("a", "bc", 1));
        let (keys, erased) = v.keys().unwrap();
        assert_eq!(keys.len(), 4);
        assert!(erased.is_empty());
        assert!(keys.contains(&KeyInfo {
            id: a.clone(),
            tenant: "acme".into(),
            host: "web-1".into(),
            day: T / DAY
        }));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&d.join(VAULT)), 0o700);
            assert_eq!(mode(&d.join(VAULT).join(format!("{a}.key"))), 0o600);
        }
    }

    #[test]
    fn a_key_file_put_in_the_place_of_another_is_refused() {
        let d = test_dir("sealed-swapped");
        let v = Vault::new(&d);
        let e1 = ev("web-1", 0, T, "x");
        let s1 = v.seal(&e1, None).unwrap();
        let e2 = ev("web-1", 1, T + DAY, "y");
        let k2 = envelope(&v.seal(&e2, None).unwrap()).unwrap().key;
        let k1 = envelope(&s1).unwrap().key;
        let dir = d.join(VAULT);
        fs::copy(dir.join(format!("{k2}.key")), dir.join(format!("{k1}.key"))).unwrap();
        let e = Vault::new(&d).open(&stored(&e1, s1)).unwrap_err();
        assert!(e.contains("another day or host"), "{e}");
    }

    #[test]
    fn an_erased_key_opens_nothing_and_is_not_made_again() {
        let d = test_dir("sealed-erase");
        let v = Vault::new(&d);
        let e = ev("web-1", 0, T, "user=alice");
        let s = v.seal(&e, None).unwrap();
        let id = envelope(&s).unwrap().key;
        let file = d.join(VAULT).join(format!("{id}.key"));
        // a second name for the key's bytes, to see them written over
        let twin = d.join("twin");
        fs::hard_link(&file, &twin).unwrap();
        v.erase(std::slice::from_ref(&id)).unwrap();
        assert!(!file.exists());
        let left = fs::read(&twin).unwrap();
        assert!(!left.is_empty() && left.iter().all(|&b| b == 0));
        for v in [&v, &Vault::new(&d)] {
            assert_eq!(
                v.open(&stored(&e, s.clone())).unwrap(),
                Opened::NoKey {
                    key: id.clone(),
                    erased: true
                }
            );
        }
        let err = v.seal(&ev("web-1", 1, T + 60, "again"), None).unwrap_err();
        assert!(err.contains("erased"), "{err}");
        assert_eq!(v.keys().unwrap(), (vec![], vec![id.clone()]));
        // erasing again is not an error
        v.erase(std::slice::from_ref(&id)).unwrap();
        // a key lost, not erased, says so
        let e2 = ev("web-2", 0, T, "y");
        let s2 = v.seal(&e2, None).unwrap();
        let id2 = envelope(&s2).unwrap().key;
        fs::remove_file(d.join(VAULT).join(format!("{id2}.key"))).unwrap();
        assert_eq!(
            Vault::new(&d).open(&stored(&e2, s2)).unwrap(),
            Opened::NoKey {
                key: id2,
                erased: false
            }
        );
        assert!(v.erase(&["../x".to_string()]).is_err());
    }

    #[test]
    fn only_a_known_envelope_is_one() {
        let d = test_dir("sealed-envelope");
        let s = Vault::new(&d).seal(&ev("web-1", 0, T, "x"), None).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert!(envelope(&s).is_ok());
        v["sealed"] = 2.into();
        assert!(envelope(&v.to_string()).is_err());
        v["sealed"] = 1.into();
        v["more"] = 1.into();
        assert!(envelope(&v.to_string()).is_err());
        let mut v: serde_json::Value = serde_json::from_str(&s).unwrap();
        v["key"] = "AB".repeat(16).into();
        assert!(envelope(&v.to_string()).is_err());
        v["key"] = "ab".repeat(15).into();
        assert!(envelope(&v.to_string()).is_err());
        assert!(envelope("user=alice").is_err());
    }

    #[test]
    fn dates_and_day_numbers() {
        assert_eq!(day_of("1970-01-01").unwrap(), 0);
        assert_eq!(day_of("2000-03-01").unwrap(), 11_017);
        assert_eq!(day_of("2026-12-25").unwrap(), 20_812);
        for day in [0, 59, 60, 365, 11_016, 11_017, 20_812, 2_932_896] {
            assert_eq!(day_of(&date_of(day)).unwrap(), day, "{}", date_of(day));
        }
        assert_eq!(date_of(20_812), "2026-12-25");
        assert!(day_of("2024-02-29").is_ok());
        for bad in [
            "2026-02-29",
            "1900-02-29",
            "2026-13-01",
            "2026-00-10",
            "2026-04-31",
            "2026-1-01",
            "26-01-01x",
            "1969-12-31",
            "2026/01/01",
            "+026-01-01",
            "2026-01-00",
            "2026-01-011",
            "2026-01/01",
            "2100-02-29",
        ] {
            assert!(day_of(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_key_that_could_not_be_destroyed_is_reported() {
        let d = test_dir("sealed-wipe");
        // nothing there: nothing to do
        wipe(&d.join("none")).unwrap();
        // there, but not a file that can be written over
        let dir = d.join("dir");
        fs::create_dir(&dir).unwrap();
        assert!(wipe(&dir).unwrap_err().contains("dir"));
        // written over, but its folder does not let it go
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |m| fs::set_permissions(&dir, fs::Permissions::from_mode(m)).unwrap();
            let key = dir.join("key");
            fs::write(&key, [7; 100]).unwrap();
            mode(0o500);
            // (root may remove it all the same)
            let root = fs::write(dir.join("probe"), b"").is_ok();
            let r = wipe(&key);
            mode(0o700);
            if !root {
                assert!(r.unwrap_err().contains("key"));
                assert_eq!(fs::read(&key).unwrap(), [0; 100]);
            }
        }
    }

    #[test]
    fn a_vault_that_cannot_be_read_is_not_an_empty_one() {
        let d = test_dir("sealed-unreadable");
        let v = Vault::new(&d);
        assert_eq!(v.keys().unwrap().0.len(), 0);
        fs::write(d.join(VAULT), b"not a folder").unwrap();
        assert!(v.keys().is_err());
    }
}
