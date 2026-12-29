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
//! | `c2sp-heads/<origin hash>.never-cosigned` | per log added by `c2sp-add-log` and not cosigned yet |
//! | `c2sp-witness.lock` | held while the witness runs, so two processes never share the state |
//!
//! A listed log with neither file is a record lost (a deleted head, or a
//! log listed by hand): the witness does not start, since cosigning from
//! nothing could cosign a rewritten log.
//!
//! The witness cosigns with both keys: ML-DSA-44, as the spec recommends,
//! and Ed25519, for clients that do not support ML-DSA yet.

use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::c2sp::{self, Checkpoint, Cosigner, CosignerKey, MlDsa44Key, Note, Verified, Vkey};
use crate::fsutil::{atomic_write, create_secret, now_secs, read_secret, sync_parent, Lock};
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
const NEW: &str = "never-cosigned";

fn marker(dir: &Path, origin: &str) -> PathBuf {
    dir.join(HEADS)
        .join(format!("{}.{NEW}", origin_hash(origin)))
}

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
            if file.ends_with(&format!(".{NEW}")) {
                continue;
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
        for origin in witness.origins() {
            if witness.head(origin).is_none() && !marker(dir, origin).exists() {
                return Err(format!(
                    "log {origin}: this witness has no record of what it cosigned for it \
                     ({HEADS}/{} is missing), and the log was not added as new. It may have \
                     cosigned this log before, so it does not start: cosigning again from \
                     nothing could cosign a rewritten log. Put {HEADS}/ back from a backup, or \
                     make a new witness (mnz-witness c2sp-init in a new folder: a new key). If \
                     the log was never cosigned (listed in {LOGS} by hand, or added by v0.1.1), \
                     remove its keys from {LOGS} and add them with mnz-witness c2sp-add-log.",
                    origin_hash(origin)
                ));
            }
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
    /// list at start). A log not listed before, with no head, is marked new
    /// (before the list is written), so the witness may start on it; a key
    /// added to a listed log marks nothing.
    pub fn add_logs(dir: &Path, keys: &[Vkey]) -> Result<(), String> {
        let _lock =
            Lock::acquire_named(dir, LOCK).map_err(|e| format!("{e} (stop c2sp-serve first)"))?;
        let path = dir.join(LOGS);
        let mut all = read_log_keys(&path)?;
        let listed: Vec<String> = all.iter().map(|k| k.name.clone()).collect();
        all.extend(keys.iter().cloned());
        TlogWitness::new(KeysFile::cosigners(&dir.join(KEYS))?, all)?;
        for k in keys {
            let head = dir.join(HEADS).join(origin_hash(&k.name));
            if listed.contains(&k.name) || head.exists() {
                continue;
            }
            let m = marker(dir, &k.name);
            fs::File::create(&m)
                .and_then(|f| f.sync_all())
                .map_err(|e| format!("{}: {e}", m.display()))?;
            sync_parent(&m);
        }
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
        // no longer new, before the head is written: a crash in between
        // leaves neither file, and the witness then does not start
        let m = marker(&self.dir, &a.origin);
        let unmarked = match fs::remove_file(&m) {
            Ok(()) => {
                sync_parent(&m);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("{}: {e}", m.display())),
        };
        if let Err(e) = unmarked.and_then(|()| atomic_write(&path, a.head.note.as_bytes(), false)) {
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
        self.session(
            BufReader::new(Timed::new(s, IO_TIMEOUT)),
            Timed::new(w, IO_TIMEOUT),
        );
    }

    /// One TLS connection: the same protocol inside TLS 1.3, the handshake
    /// held to the same deadline as a request.
    #[cfg(feature = "net")]
    fn tls_connection(&self, s: TcpStream, tls: Arc<rustls::ServerConfig>) {
        let _ = s.set_nodelay(true);
        let Ok(conn) = rustls::ServerConnection::new(tls) else {
            return;
        };
        let shared = Shared::new(rustls::StreamOwned::new(conn, Timed::new(s, IO_TIMEOUT)));
        self.session(BufReader::new(shared.clone()), shared);
    }

    fn session<R: Read + Deadline, W: Write + Deadline>(&self, mut r: BufReader<R>, mut w: W) {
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

/// A stream whose deadline can be moved on (see [`Timed`]).
trait Deadline {
    fn restart(&mut self, total: Duration);
}

impl Deadline for Timed {
    fn restart(&mut self, total: Duration) {
        Timed::restart(self, total)
    }
}

/// One TLS stream as a reader and a writer (a TLS connection cannot be
/// split): each read or write borrows it in turn. Used by one thread.
#[cfg(feature = "net")]
#[derive(Clone)]
struct Shared(
    std::rc::Rc<std::cell::RefCell<rustls::StreamOwned<rustls::ServerConnection, Timed>>>,
);

#[cfg(feature = "net")]
impl Shared {
    fn new(s: rustls::StreamOwned<rustls::ServerConnection, Timed>) -> Shared {
        Shared(std::rc::Rc::new(std::cell::RefCell::new(s)))
    }
}

#[cfg(feature = "net")]
impl Read for Shared {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().read(b)
    }
}

#[cfg(feature = "net")]
impl Write for Shared {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.borrow_mut().flush()
    }
}

#[cfg(feature = "net")]
impl Deadline for Shared {
    fn restart(&mut self, total: Duration) {
        self.0.borrow_mut().sock.restart(total)
    }
}

/// Serve forever on `listener`, one thread per connection.
pub fn serve(listener: TcpListener, svc: Arc<Service>) -> std::io::Result<()> {
    serve_on(listener, svc, None)
}

/// [`serve`] over TLS 1.3 with this server certificate (no client
/// certificates: every response is a signature clients verify; TLS keeps
/// the traffic private and whole on the way).
#[cfg(feature = "net")]
pub fn serve_tls(
    listener: TcpListener,
    svc: Arc<Service>,
    tls: Arc<rustls::ServerConfig>,
) -> std::io::Result<()> {
    serve_on(listener, svc, Some(tls))
}

#[cfg(feature = "net")]
type Tls = Option<Arc<rustls::ServerConfig>>;
/// Without the `net` feature there is no TLS: a value that cannot exist.
#[cfg(not(feature = "net"))]
#[derive(Clone)]
enum NoTls {}
#[cfg(not(feature = "net"))]
type Tls = Option<NoTls>;

fn serve_on(listener: TcpListener, svc: Arc<Service>, tls: Tls) -> std::io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    for s in listener.incoming() {
        let Ok(mut s) = s else { continue };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            // over TLS a plain answer means nothing to the client: just close
            if tls.is_none() {
                let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
                let _ = http1::write_response(&mut s, 503, TEXT, b"busy\n", false, &[]);
                let _ = s.flush();
            }
            continue;
        }
        let (svc, active, tls) = (svc.clone(), active.clone(), tls.clone());
        let spawned = std::thread::Builder::new().spawn({
            let active = active.clone();
            move || {
                match tls {
                    #[cfg(feature = "net")]
                    Some(cfg) => svc.tls_connection(s, cfg),
                    #[cfg(not(feature = "net"))]
                    Some(never) => match never {},
                    None => svc.connection(s),
                }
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
    submit_via(
        &|path: &str, body: &[u8]| ep.request("POST", path, Some(body), timeout),
        checkpoint,
        prove,
        witness,
    )
}

/// A POST to a witness: path and body in, the response out.
pub type Post<'a> = &'a dyn Fn(&str, &[u8]) -> Result<http1::Response, String>;

/// [`submit`] through `post(path, body)`: plain HTTP, or HTTPS
/// (`net::https_request`).
pub fn submit_via(
    post: Post<'_>,
    checkpoint: &str,
    prove: impl Fn(u64, u64) -> Result<Vec<Hash>, String>,
    witness: &[Vkey],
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
        let r = post("/add-checkpoint", &body)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::c2sp::LogSigner;
    use crate::fsutil::test_dir;
    use std::cell::RefCell;

    const ORIGIN: &str = "log.example/test";

    fn log() -> LogSigner {
        LogSigner::new(ORIGIN, Box::new(SeedSigner::new(&[1; 32])), &[2; 32]).unwrap()
    }

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n as u64)
            .map(|i| c2sp::leaf_hash(&i.to_be_bytes()))
            .collect()
    }

    fn signed(n: usize) -> String {
        log()
            .sign(n as u64, c2sp::merkle_root(&leaves(n)), 1000)
            .unwrap()
    }

    fn prove(from: u64, to: u64) -> Result<Vec<Hash>, String> {
        Ok(c2sp::consistency_proof(&leaves(to as usize), from as usize))
    }

    fn witness() -> TlogWitness {
        let key = CosignerKey::Ed25519(Box::new(SeedSigner::new(&[3; 32])));
        let me = Cosigner::new("witness.example/w", key).unwrap();
        TlogWitness::new(vec![me], log().vkeys().to_vec()).unwrap()
    }

    fn answer(w: &RefCell<TlogWitness>, body: &[u8]) -> http1::Response {
        let mut w = w.borrow_mut();
        let r = match w.add_checkpoint(body, 2000) {
            Ok(a) => w.commit(a),
            Err(r) => r,
        };
        http1::Response {
            status: r.status,
            content_type: Some(r.content_type.into()),
            body: r.body,
        }
    }

    #[test]
    fn a_log_catches_up_with_what_the_witness_holds() {
        let w = RefCell::new(witness());
        let keys = w.borrow().vkeys();
        let sent = RefCell::new(0);
        let post = |path: &str, body: &[u8]| {
            assert_eq!(path, "/add-checkpoint");
            *sent.borrow_mut() += 1;
            Ok(answer(&w, body))
        };
        // new to the witness, then grown, then the same size again
        for (n, posts) in [(4, 1), (9, 2), (9, 2)] {
            *sent.borrow_mut() = 0;
            let c = signed(n);
            let (note, v) = submit_via(&post, &c, prove, &keys).unwrap();
            assert!(note.starts_with(&c));
            assert_eq!((v.len(), *sent.borrow()), (1, posts), "size {n}");
            assert_eq!(w.borrow().head(ORIGIN).unwrap().size, n as u64);
        }
        // an older checkpoint than the witness holds: said so, not proved
        let never = |_, _| -> Result<Vec<Hash>, String> { panic!("nothing to prove") };
        let e = submit_via(&post, &signed(4), never, &keys).unwrap_err();
        assert!(e.contains("larger than this checkpoint (4)"), "{e}");
    }

    #[test]
    fn a_witness_that_answers_oddly_is_given_up_on() {
        let keys = witness().vkeys();
        let reply = |status, kind: &str, body: &str| http1::Response {
            status,
            content_type: Some(kind.into()),
            body: body.into(),
        };
        let size = crate::tlog_witness::SIZE_CONTENT_TYPE;
        let same = |_: &str, _: &[u8]| Ok(reply(409, size, "2\n"));
        let e = submit_via(&same, &signed(4), prove, &keys).unwrap_err();
        assert!(e.contains("409 at size 2 twice"), "{e}");
        let next = RefCell::new(0);
        let moving = |_: &str, _: &[u8]| {
            *next.borrow_mut() += 1;
            Ok(reply(409, size, &format!("{}\n", next.borrow())))
        };
        let e = submit_via(&moving, &signed(4), prove, &keys).unwrap_err();
        assert!(e.contains("kept changing"), "{e}");
        // its text is shown without what could drive a terminal
        let rude = |_: &str, _: &[u8]| Ok(reply(403, TEXT, "no \u{1b}[2J\nway"));
        let e = submit_via(&rude, &signed(4), prove, &keys).unwrap_err();
        assert!(e.ends_with(": no [2Jway"), "{e:?}");
    }

    #[test]
    fn a_log_list_that_cannot_be_read_is_not_an_empty_one() {
        let d = test_dir("c2sp-log-list");
        let p = d.join(LOGS);
        assert_eq!(read_log_keys(&p).unwrap(), vec![]);
        fs::create_dir(&p).unwrap();
        assert!(read_log_keys(&p).unwrap_err().contains(LOGS));
    }

    #[test]
    fn what_a_request_came_to_is_logged() {
        let d = test_dir("c2sp-service-log");
        WitnessDir::init(&d, "witness.example/w").unwrap();
        WitnessDir::add_logs(&d, &log().vkeys()).unwrap();
        let said = Arc::new(Mutex::new(Vec::new()));
        let to = said.clone();
        let svc = Service::new(
            WitnessDir::open(&d).unwrap(),
            "",
            Box::new(move |s: &str| to.lock().unwrap().push(s.to_string())),
        );
        let send = |body: Vec<u8>| {
            let req = Request {
                method: "POST".into(),
                target: "/add-checkpoint".into(),
                headers: vec![],
                body,
                keep_alive: false,
            };
            svc.handle(&req).0.status
        };
        let first = AddCheckpoint {
            old_size: 0,
            proof: vec![],
            checkpoint: signed(4).into_bytes(),
        }
        .encode();
        assert_eq!(send(first.clone()), 200);
        assert_eq!(send(first), 409);
        assert_eq!(send(b"old 0\n".to_vec()), 400);
        let said = said.lock().unwrap();
        assert_eq!(said.len(), 3, "{said:?}");
        assert_eq!(said[0], format!("200 cosigned {ORIGIN} at size 4"));
        assert_eq!(said[1], "409 stale old size (this witness holds size 4)");
        assert!(said[2].starts_with("400 no blank line"), "{said:?}");
    }
}
