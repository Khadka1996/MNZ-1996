//! A running C2SP witness ([`WitnessDir`], [`serve`]) and the log's client
//! for it ([`submit`]), on top of [`crate::tlog_witness`] and
//! [`crate::http1`].
//!
//! A witness directory holds:
//!
//! | file | contents |
//! |---|---|
//! | `c2sp-witness.json` | the witness name and its Ed25519 and ML-DSA-44 seeds (mode 0600) |
//! | `c2sp-logs` | the logs it witnesses: their verifier keys, one per line (`#` comments) |
//! | `c2sp-heads/<origin hash>` | per log, the latest checkpoint it cosigned, with its cosignatures |
//! | `c2sp-witness.lock` | held while the witness runs, so two processes never share the state |
//!
//! The witness cosigns with both keys: ML-DSA-44, as the spec recommends,
//! and Ed25519, for clients that do not support ML-DSA yet.

use std::fs;
use std::io::{BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::c2sp::{self, Checkpoint, Cosigner, CosignerKey, MlDsa44Key, Note, Verified, Vkey};
use crate::fsutil::{atomic_write, create_secret, now_secs, read_secret, Lock};
use crate::http1::{self, Endpoint, Request};
use crate::keys::{new_seed_hex, parse_seed};
use crate::timed::Timed;
use crate::tlog_witness::{
    cosigned_note, origin_hash, parse_size_conflict, AddCheckpoint, Reply, TlogWitness,
    MAX_REQUEST, TEXT,
};
use crate::{Hash, SeedSigner};

const KEYS: &str = "c2sp-witness.json";
const LOGS: &str = "c2sp-logs";
const HEADS: &str = "c2sp-heads";
const LOCK: &str = "c2sp-witness.lock";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysFile {
    version: u64,
    name: String,
    ed25519_seed: String,
    mldsa44_seed: String,
}

impl KeysFile {
    fn erase(self) {
        drop(zeroize::Zeroizing::new(self.ed25519_seed));
        drop(zeroize::Zeroizing::new(self.mldsa44_seed));
    }

    fn cosigners(path: &Path) -> Result<Vec<Cosigner>, String> {
        let text = read_secret(path)?;
        let k: KeysFile = serde_json::from_str(&text).map_err(|e| format!("{KEYS}: {e}"))?;
        let made = (|| {
            if k.version != 1 {
                return Err("unsupported version".to_string());
            }
            let ed = parse_seed(&k.ed25519_seed)?;
            let ml = parse_seed(&k.mldsa44_seed)?;
            Ok(vec![
                Cosigner::new(
                    &k.name,
                    CosignerKey::Ed25519(Box::new(SeedSigner::new(&ed))),
                )?,
                Cosigner::new(
                    &k.name,
                    CosignerKey::MlDsa44(Box::new(MlDsa44Key::from_seed(&ml))),
                )?,
            ])
        })();
        k.erase();
        made.map_err(|e| format!("{KEYS}: {e}"))
    }
}

/// The verifier keys in a `c2sp-logs` file.
fn read_log_keys(path: &Path) -> Result<Vec<Vkey>, String> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    text.lines()
        .enumerate()
        .map(|(i, l)| (i, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .map(|(i, l)| Vkey::parse(l).map_err(|e| format!("{LOGS} line {}: {e}", i + 1)))
        .collect()
}

/// A witness directory, opened and locked.
pub struct WitnessDir {
    dir: PathBuf,
    witness: TlogWitness,
    _lock: Lock,
}

impl WitnessDir {
    /// Create a witness named `name` in `dir`: fresh keys and an empty log
    /// list. Refuses if `dir` already has witness keys. Returns the vkeys.
    pub fn init(dir: &Path, name: &str) -> Result<Vec<Vkey>, String> {
        if !c2sp::valid_name(name) {
            return Err(format!(
                "invalid witness name {name:?}: 1 to 255 bytes, no spaces, '+' or control \
                 characters (a schema-less URL such as witness.example/w is recommended)"
            ));
        }
        fs::create_dir_all(dir.join(HEADS)).map_err(|e| format!("{}: {e}", dir.display()))?;
        let _lock = Lock::acquire_named(dir, LOCK)?;
        let k = KeysFile {
            version: 1,
            name: name.to_string(),
            ed25519_seed: new_seed_hex()?.to_string(),
            mldsa44_seed: new_seed_hex()?.to_string(),
        };
        let text = serde_json::to_string(&k).map_err(|e| e.to_string());
        k.erase();
        create_secret(&dir.join(KEYS), zeroize::Zeroizing::new(text?).as_bytes())?;
        let logs = dir.join(LOGS);
        if !logs.exists() {
            atomic_write(
                &logs,
                b"# Logs this witness cosigns: one verifier key per line\n\
                  # (`mnz-witness c2sp-add-log`). A log's origin is its keys' name.\n",
                false,
            )?;
        }
        Ok(TlogWitness::new(KeysFile::cosigners(&dir.join(KEYS))?, vec![])?.vkeys())
    }

    /// Open and lock `dir`, restoring every recorded tree head. A head that
    /// does not verify is an error: the witness does not start on state it
    /// cannot trust.
    pub fn open(dir: &Path) -> Result<WitnessDir, String> {
        let lock = Lock::acquire_named(dir, LOCK)?;
        let mut witness = TlogWitness::new(
            KeysFile::cosigners(&dir.join(KEYS))?,
            read_log_keys(&dir.join(LOGS))?,
        )?;
        let heads = dir.join(HEADS);
        let entries = fs::read_dir(&heads).map_err(|e| format!("{}: {e}", heads.display()))?;
        for e in entries {
            let p = e.map_err(|e| e.to_string())?.path();
            let file = p.file_name().and_then(|f| f.to_str()).unwrap_or_default();
            if file.ends_with(".tmp") {
                continue; // a write cut off by a crash; the old head stands
            }
            let note = fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            let origin = Checkpoint::parse_text(&Note::parse(note.as_bytes())?.text)?.origin;
            if origin_hash(&origin) != file {
                return Err(format!("{}: not the file of log {origin}", p.display()));
            }
            witness
                .restore(&note)
                .map_err(|e| format!("{}: {e}", p.display()))?;
        }
        Ok(WitnessDir {
            dir: dir.to_path_buf(),
            witness,
            _lock: lock,
        })
    }

    pub fn witness(&self) -> &TlogWitness {
        &self.witness
    }

    /// Add logs (their verifier keys) to `dir`'s log list. The whole list
    /// is checked first. Refuses while the witness is running (it reads the
    /// list at start).
    pub fn add_logs(dir: &Path, keys: &[Vkey]) -> Result<(), String> {
        let _lock =
            Lock::acquire_named(dir, LOCK).map_err(|e| format!("{e} (stop c2sp-serve first)"))?;
        let path = dir.join(LOGS);
        let mut all = read_log_keys(&path)?;
        all.extend(keys.iter().cloned());
        TlogWitness::new(KeysFile::cosigners(&dir.join(KEYS))?, all)?;
        let mut text = fs::read_to_string(&path).unwrap_or_default();
        for k in keys {
            text.push_str(&k.encode());
            text.push('\n');
        }
        atomic_write(&path, text.as_bytes(), false)
    }

    /// Handle one `add-checkpoint` body: check, persist, record, under the
    /// caller's lock (see [`TlogWitness::add_checkpoint`]).
    pub fn add_checkpoint(&mut self, body: &[u8], now: u64) -> (Reply, Option<(String, u64)>) {
        let a = match self.witness.add_checkpoint(body, now) {
            Ok(a) => a,
            Err(r) => return (r, None),
        };
        let path = self.dir.join(HEADS).join(origin_hash(&a.origin));
        if let Err(e) = atomic_write(&path, a.head.note.as_bytes(), false) {
            return (
                Reply {
                    status: 500,
                    content_type: TEXT,
                    body: format!("could not record the checkpoint: {e}\n").into_bytes(),
                },
                None,
            );
        }
        let done = (a.origin.clone(), a.head.size);
        (self.witness.commit(a), Some(done))
    }
}

// ================================ the server ================================

/// Most connections served at once; more are answered 503 and closed.
pub const MAX_CONNECTIONS: usize = 256;
/// Most requests on one keep-alive connection.
const MAX_REQUESTS_PER_CONNECTION: usize = 1000;
/// To receive a whole request, and again to send a whole response.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Routes requests under `prefix` (no trailing slash) to a witness.
pub struct Service {
    dir: Mutex<WitnessDir>,
    prefix: String,
    log: Box<dyn Fn(&str) + Send + Sync>,
}

impl Service {
    pub fn new(dir: WitnessDir, prefix: &str, log: Box<dyn Fn(&str) + Send + Sync>) -> Service {
        Service {
            dir: Mutex::new(dir),
            prefix: prefix.trim_end_matches('/').to_string(),
            log,
        }
    }

    fn reply(status: u16, msg: &str) -> Reply {
        Reply {
            status,
            content_type: TEXT,
            body: format!("{msg}\n").into_bytes(),
        }
    }

    /// Answer one request.
    pub fn handle(&self, req: &Request) -> (Reply, Option<&'static str>) {
        let target = req.target.split('?').next().unwrap_or_default();
        let Some(path) = target.strip_prefix(self.prefix.as_str()) else {
            return (Self::reply(404, "not found"), None);
        };
        if path == "/add-checkpoint" {
            if req.method != "POST" {
                return (Self::reply(405, "use POST"), Some("POST"));
            }
            let (reply, done) = {
                // a panic elsewhere cannot leave a half-recorded head (it is
                // persisted before it is recorded), so a poisoned lock is safe
                let mut d = self.dir.lock().unwrap_or_else(|p| p.into_inner());
                d.add_checkpoint(&req.body, now_secs())
            };
            match done {
                Some((origin, size)) => {
                    (self.log)(&format!("200 cosigned {origin} at size {size}"))
                }
                None if reply.status == 409 => (self.log)(&format!(
                    "409 stale old size (this witness holds size {})",
                    String::from_utf8_lossy(&reply.body).trim_end()
                )),
                None => (self.log)(&format!(
                    "{} {}",
                    reply.status,
                    String::from_utf8_lossy(&reply.body).trim_end()
                )),
            }
            return (reply, None);
        }
        let hash = path
            .strip_prefix('/')
            .and_then(|p| p.strip_suffix("/checkpoint"))
            .filter(|h| h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
        if let Some(h) = hash {
            if req.method != "GET" {
                return (Self::reply(405, "use GET"), Some("GET"));
            }
            let d = self.dir.lock().unwrap_or_else(|p| p.into_inner());
            return (d.witness().checkpoint(h), None);
        }
        (Self::reply(404, "not found"), None)
    }

    fn connection(&self, s: TcpStream) {
        let _ = s.set_nodelay(true);
        let Ok(w) = s.try_clone() else { return };
        let mut w = Timed::new(w, IO_TIMEOUT);
        let mut r = BufReader::new(Timed::new(s, IO_TIMEOUT));
        for _ in 0..MAX_REQUESTS_PER_CONNECTION {
            r.get_mut().restart(IO_TIMEOUT);
            w.restart(IO_TIMEOUT);
            let req = match http1::read_request(&mut r, &mut w, MAX_REQUEST) {
                Ok(Some(req)) => req,
                Ok(None) => return,
                Err(e) => {
                    if e.status != 0 {
                        let body = format!("{}\n", e.msg);
                        w.restart(IO_TIMEOUT);
                        let _ = http1::write_response(
                            &mut w,
                            e.status,
                            TEXT,
                            body.as_bytes(),
                            false,
                            &[],
                        );
                    }
                    return;
                }
            };
            let (reply, allow) = self.handle(&req);
            w.restart(IO_TIMEOUT);
            let extra: Vec<(&str, &str)> = allow.map(|a| ("Allow", a)).into_iter().collect();
            if http1::write_response(
                &mut w,
                reply.status,
                reply.content_type,
                &reply.body,
                req.keep_alive,
                &extra,
            )
            .is_err()
                || !req.keep_alive
            {
                return;
            }
        }
    }
}

/// Serve forever on `listener`, one thread per connection.
pub fn serve(listener: TcpListener, svc: Arc<Service>) -> std::io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    for s in listener.incoming() {
        let Ok(mut s) = s else { continue };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
            let _ = http1::write_response(&mut s, 503, TEXT, b"busy\n", false, &[]);
            let _ = s.flush();
            continue;
        }
        let (svc, active) = (svc.clone(), active.clone());
        let spawned = std::thread::Builder::new().spawn({
            let active = active.clone();
            move || {
                svc.connection(s);
                active.fetch_sub(1, Ordering::SeqCst);
            }
        });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::SeqCst);
        }
    }
    Ok(())
}

// ================================ the client ================================

/// Get `checkpoint` (a log's signed checkpoint note) cosigned by the witness
/// at `ep`. The client starts from old size 0; on 409 it proves consistency
/// from the size the witness holds, with `prove(old, new)`. Every key in
/// `witness` must cosign. Returns the checkpoint with the cosignatures
/// appended, and the cosignatures that verified.
pub fn submit(
    ep: &Endpoint,
    checkpoint: &str,
    prove: impl Fn(u64, u64) -> Result<Vec<Hash>, String>,
    witness: &[Vkey],
    timeout: Duration,
) -> Result<(String, Vec<Verified>), String> {
    let cp = Checkpoint::parse_text(&Note::parse(checkpoint.as_bytes())?.text)?;
    let mut old = 0u64;
    let mut proof = Vec::new();
    for _ in 0..3 {
        let body = AddCheckpoint {
            old_size: old,
            proof: std::mem::take(&mut proof),
            checkpoint: checkpoint.as_bytes().to_vec(),
        }
        .encode();
        let r = ep.request("POST", "/add-checkpoint", Some(&body), timeout)?;
        match r.status {
            200 => return cosigned_note(checkpoint, &r.body, witness),
            409 => {
                let known = parse_size_conflict(r.content_type.as_deref(), &r.body)?;
                if known > cp.size {
                    return Err(format!(
                        "the witness has already cosigned a tree of size {known}, larger than \
                         this checkpoint ({}): submit a newer checkpoint",
                        cp.size
                    ));
                }
                if known == old {
                    return Err(format!("the witness answered 409 at size {known} twice"));
                }
                old = known;
                if old > 0 {
                    proof = prove(old, cp.size)?;
                }
            }
            s => {
                let text: String = String::from_utf8_lossy(&r.body)
                    .chars()
                    .filter(|c| !c.is_control() || *c == ' ')
                    .take(300)
                    .collect();
                return Err(format!(
                    "the witness answered {s} {}: {text}",
                    http1::reason(s)
                ));
            }
        }
    }
    Err("the witness kept changing its size: giving up".into())
}
