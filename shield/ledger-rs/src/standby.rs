//! A standby copy of a store, kept up to date by the primary's writer
//! (`mnz-ingest serve --standby`), to take over if the primary is lost
//! (`mnz-ingest promote`).
//!
//! The primary's writer copies what changed in the store's folder to the
//! standby after every batch, before it answers any of it: "accepted", an
//! admin command done, a certificate issued all mean the standby has it
//! too. A new checkpoint goes to the standby before it is written to the
//! primary's own files ([`Mirror::sync_with`]), so no checkpoint can be seen
//! that the standby lacks, and the promoted standby never signs a second,
//! different checkpoint with the same number. While copying fails, the
//! primary takes no events and signs nothing; it tries again each second.
//!
//! Every file of the folder and its folders is copied but the lock files,
//! temporary files (`*.tmp`), the saved index (`index/`, rebuilt when the
//! standby is promoted), the admin socket (`admin/`) and the standby's own
//! journal (`standby/`). A `.jsonl` file is only ever added to: what was
//! added since is sent, in whole lines. Any other file is replaced, never
//! written in place: it is sent whole when it changes. On each new
//! connection the standby lists its files with their SHA-256, and what
//! differs from the primary's is sent again.
//!
//! The standby writes what it receives to its journal, marks it complete,
//! then applies it: a copy is applied whole or not at all, also across a
//! crash (it is applied when the standby starts again).
//!
//! The protocol, over a connection the caller makes (mutual TLS in
//! `mnz-ingest`): one JSON line per operation, followed by the bytes of an
//! `append` or `put`; `list` and `commit` are answered with one JSON line.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fsutil::{atomic_write, sync_parent, Lock};

/// The standby's own folder in the store's: its journal.
pub const STAGING: &str = "standby";
const JOURNAL: &str = "journal";
const READY: &str = "journal.ready";
/// Longest operation line.
const MAX_OP: usize = 4096;
/// Deepest path copied (`archive/NAME` is two).
const MAX_DEPTH: usize = 3;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Op {
    /// what the standby holds
    List,
    /// `len` bytes follow, to be written at `at`
    Append {
        path: String,
        at: u64,
        len: u64,
    },
    /// `len` bytes follow: the whole file, with permissions `mode`
    Put {
        path: String,
        len: u64,
        mode: u32,
    },
    Remove {
        path: String,
    },
    /// apply what was sent since the last commit
    Commit,
}

/// One of the standby's files.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Listed {
    path: String,
    len: u64,
    sha256: String,
}

#[derive(Serialize, Deserialize, Debug, Default)]
#[serde(deny_unknown_fields)]
struct Answer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    files: Option<Vec<Listed>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Whether `rel`, a path in a store's folder (`/` between its parts), is
/// copied to the standby.
pub(crate) fn copied(rel: &str) -> bool {
    let first = rel.split('/').next().unwrap_or("");
    if matches!(first, "index" | "admin" | STAGING) {
        return false;
    }
    let name = rel.rsplit('/').next().unwrap_or("");
    !(name == "lock" || name.ends_with(".lock") || name.ends_with(".tmp"))
}

/// A file whose bytes must not outlive it (a sealing key): written over
/// before it is removed or replaced.
fn secret(rel: &str) -> bool {
    rel.split('/').next() == Some(crate::sealed::VAULT)
}

/// A path the standby writes: relative, of plain names, and copied.
fn valid(rel: &str) -> bool {
    let plain = |p: &str| {
        !p.is_empty()
            && p != "."
            && p != ".."
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
    };
    rel.len() <= 255
        && rel.split('/').count() <= MAX_DEPTH
        && rel.split('/').all(plain)
        && copied(rel)
}

/// The same file (not one put in its place).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ident {
    dev: u64,
    ino: u64,
}

#[derive(Clone, Copy, Debug)]
struct Meta {
    ident: Ident,
    len: u64,
    mtime: (i64, i64),
    mode: u32,
}

#[cfg(unix)]
fn meta_of(m: &fs::Metadata) -> Result<Meta, String> {
    use std::os::unix::fs::MetadataExt;
    Ok(Meta {
        ident: Ident {
            dev: m.dev(),
            ino: m.ino(),
        },
        len: m.len(),
        mtime: (m.mtime(), m.mtime_nsec()),
        mode: m.mode() & 0o777,
    })
}

#[cfg(not(unix))]
fn meta_of(_: &fs::Metadata) -> Result<Meta, String> {
    Err("a standby copy needs Unix (files are told apart by inode)".into())
}

/// The files copied under `dir`, by path. A file that cannot be copied (a
/// name the standby would refuse) is an error: the copy would not be whole.
fn scan(dir: &Path) -> Result<BTreeMap<String, Meta>, String> {
    let mut out = BTreeMap::new();
    scan_into(dir, "", 1, &mut out)?;
    Ok(out)
}

fn scan_into(
    dir: &Path,
    prefix: &str,
    depth: usize,
    out: &mut BTreeMap<String, Meta>,
) -> Result<(), String> {
    let err = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
    for entry in fs::read_dir(dir).map_err(|e| err(dir, e))? {
        let entry = entry.map_err(|e| err(dir, e))?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| format!("{}: a name that is not UTF-8", entry.path().display()))?;
        let rel = format!("{prefix}{name}");
        if !copied(&rel) {
            continue;
        }
        let m = entry
            .path()
            .symlink_metadata()
            .map_err(|e| err(&entry.path(), e))?;
        if m.is_dir() && depth < MAX_DEPTH {
            scan_into(&entry.path(), &format!("{rel}/"), depth + 1, out)?;
        } else if m.is_file() {
            if !valid(&rel) {
                return Err(format!(
                    "{}: cannot be copied to the standby (move it out of the store)",
                    entry.path().display()
                ));
            }
            out.insert(rel, meta_of(&m)?);
        }
    }
    Ok(())
}

/// Bytes of `path` up to its last newline within its first `len` bytes.
fn whole_lines(path: &Path, len: u64) -> Result<u64, String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut f = File::open(path).map_err(err)?;
    let mut end = len;
    let mut buf = vec![0u8; 64 << 10];
    while end > 0 {
        let n = (buf.len() as u64).min(end);
        f.seek(SeekFrom::Start(end - n)).map_err(err)?;
        f.read_exact(&mut buf[..n as usize]).map_err(err)?;
        if let Some(i) = buf[..n as usize].iter().rposition(|&b| b == b'\n') {
            return Ok(end - n + i as u64 + 1);
        }
        end -= n;
    }
    Ok(0)
}

fn sha256_of(path: &Path, len: u64) -> Result<String, String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let f = File::open(path).map_err(err)?;
    let mut h = Sha256::new();
    let n = std::io::copy(&mut f.take(len), &mut h).map_err(err)?;
    if n != len {
        return Err(format!("{}: shorter than {len} bytes", path.display()));
    }
    Ok(crate::bundle::to_hex(&h.finalize()))
}

/// Read one operation line (`None` at a clean end).
fn read_op(r: &mut impl BufRead) -> Result<Option<Op>, String> {
    let mut buf = Vec::new();
    let n = r
        .take(MAX_OP as u64 + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(None);
    }
    if buf.pop() != Some(b'\n') {
        return Err("an operation cut short or too long".into());
    }
    serde_json::from_slice(&buf)
        .map(Some)
        .map_err(|e| format!("not an operation: {e}"))
}

fn op_line(op: &Op) -> Vec<u8> {
    let mut l = serde_json::to_vec(op).unwrap_or_default();
    l.push(b'\n');
    l
}

/// Copy exactly `len` bytes.
fn copy_exactly(from: &mut impl Read, to: &mut impl Write, len: u64) -> Result<(), String> {
    let n = std::io::copy(&mut from.take(len), to).map_err(|e| e.to_string())?;
    if n != len {
        return Err(format!("{n} of {len} bytes"));
    }
    Ok(())
}

// --------------------------------- primary ---------------------------------

/// A connection to the standby.
pub trait Conn: Read + Write + Send {}
impl<T: Read + Write + Send> Conn for T {}

/// Makes a new connection to the standby.
pub type Connect = Box<dyn FnMut() -> Result<Box<dyn Conn>, String> + Send>;

/// Whether the standby may still be sent the store (its certificate not
/// revoked or expired since it connected).
pub type Trusted = Box<dyn FnMut() -> Result<(), String> + Send>;

/// What the standby holds of one file, as far as the primary knows.
#[derive(Clone, Debug)]
struct Have {
    /// the primary's file it is a copy of (`None`: some other)
    ident: Option<Ident>,
    len: u64,
    mtime: Option<(i64, i64)>,
}

/// The primary's side: keeps a standby's copy of the store in `dir`.
pub struct Mirror {
    dir: PathBuf,
    connect: Connect,
    conn: Option<BufReader<Box<dyn Conn>>>,
    /// what the standby holds (`None`: ask it)
    have: Option<BTreeMap<String, Have>>,
    trusted: Option<Trusted>,
}

impl Mirror {
    pub fn new(dir: &Path, connect: Connect) -> Mirror {
        Mirror {
            dir: dir.to_path_buf(),
            connect,
            conn: None,
            have: None,
            trusted: None,
        }
    }

    /// Before each copy, ask `trusted` whether the standby still may have
    /// it; if not, nothing is sent and the copy fails.
    pub fn check_before_sending(&mut self, trusted: Trusted) {
        self.trusted = Some(trusted);
    }

    /// Send the standby what changed. Returns how many bytes of files were
    /// sent; once it returns, the standby has them on disk.
    pub fn sync(&mut self) -> Result<u64, String> {
        self.sync_with(&[])
    }

    /// [`Mirror::sync`], then `extra`: lines to add to the end of files,
    /// which are not in them here yet (a checkpoint, written here only once
    /// the standby has it).
    pub fn sync_with(&mut self, extra: &[(&str, &[u8])]) -> Result<u64, String> {
        // a connection made before may have been closed since (the standby
        // started again): then once more, on a new one
        let tries = if self.conn.is_some() { 2 } else { 1 };
        let mut r = Err(String::new());
        for _ in 0..tries {
            r = self.try_sync(extra);
            if r.is_ok() {
                break;
            }
            // what the standby holds is not known any more
            self.conn = None;
            self.have = None;
        }
        r
    }

    fn try_sync(&mut self, extra: &[(&str, &[u8])]) -> Result<u64, String> {
        let mut conn = match self.conn.take() {
            Some(c) => c,
            None => BufReader::new((self.connect)()?),
        };
        if let Some(t) = &mut self.trusted {
            t()?;
        }
        let have = match self.have.take() {
            Some(h) => h,
            None => listed(&mut conn, &self.dir)?,
        };
        let (sent, ops, next) = tell(&mut conn, |w| self.send_changes(w, &have, extra))?;
        if ops > 0 {
            let a = answer(&mut conn)?;
            if let Some(e) = a.error {
                return Err(format!("the standby: {e}"));
            }
        }
        self.conn = Some(conn);
        self.have = Some(next);
        Ok(sent)
    }

    /// Send what changed since the standby had `have`, then `extra`, and ask
    /// for it to be applied. Returns the bytes of files and the operations
    /// sent, and what the standby then has.
    fn send_changes(
        &self,
        w: &mut Out<'_>,
        have: &BTreeMap<String, Have>,
        extra: &[(&str, &[u8])],
    ) -> Result<(u64, usize, BTreeMap<String, Have>), String> {
        let now = scan(&self.dir)?;
        let mut next = BTreeMap::new();
        let (mut sent, mut ops) = (0u64, 0usize);
        for (rel, m) in &now {
            let path = self.dir.join(rel);
            let lines = rel.ends_with(".jsonl");
            let len = if lines {
                whole_lines(&path, m.len)?
            } else {
                m.len
            };
            let old = have.get(rel).filter(|h| h.ident == Some(m.ident));
            match old {
                Some(h) if lines && len >= h.len => {
                    if len > h.len {
                        let op = Op::Append {
                            path: rel.clone(),
                            at: h.len,
                            len: len - h.len,
                        };
                        send(w, &op, &path, h.len, len - h.len)?;
                        (sent, ops) = (sent + len - h.len, ops + 1);
                    }
                }
                Some(h) if !lines && h.len == len && h.mtime == Some(m.mtime) => {}
                _ => {
                    let op = Op::Put {
                        path: rel.clone(),
                        len,
                        mode: m.mode,
                    };
                    send(w, &op, &path, 0, len)?;
                    (sent, ops) = (sent + len, ops + 1);
                }
            }
            next.insert(
                rel.clone(),
                Have {
                    ident: Some(m.ident),
                    len,
                    mtime: Some(m.mtime),
                },
            );
        }
        for rel in have.keys().filter(|r| !now.contains_key(*r)) {
            let op = Op::Remove { path: rel.clone() };
            w.write_all(&op_line(&op)).map_err(|e| e.to_string())?;
            ops += 1;
        }
        for (rel, bytes) in extra {
            if !valid(rel) {
                return Err(format!("{rel}: cannot be copied to the standby"));
            }
            let h = next.entry(rel.to_string()).or_insert(Have {
                ident: None,
                len: 0,
                mtime: None,
            });
            let op = Op::Append {
                path: rel.to_string(),
                at: h.len,
                len: bytes.len() as u64,
            };
            w.write_all(&op_line(&op))
                .and_then(|_| w.write_all(bytes))
                .map_err(|e| e.to_string())?;
            h.len += bytes.len() as u64;
            (sent, ops) = (sent + bytes.len() as u64, ops + 1);
        }
        if ops > 0 {
            w.write_all(&op_line(&Op::Commit))
                .and_then(|_| w.flush())
                .map_err(|e| e.to_string())?;
        }
        Ok((sent, ops, next))
    }
}

/// The way to the standby, which notes when the standby closed it.
struct Out<'a> {
    conn: &'a mut dyn Conn,
    closed: bool,
}

impl Out<'_> {
    fn note<T>(&mut self, r: std::io::Result<T>) -> std::io::Result<T> {
        use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
        if let Err(e) = &r {
            self.closed |= matches!(e.kind(), BrokenPipe | ConnectionAborted | ConnectionReset);
        }
        r
    }
}

impl Write for Out<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let r = self.conn.write(b);
        self.note(r)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        let r = self.conn.flush();
        self.note(r)
    }
}

/// Send the standby something with `f`. If it closes the connection
/// meanwhile, the error is what it said before it did: it refuses a copy as
/// soon as it knows, which may be before all of it (or any) is sent.
fn tell<T>(
    conn: &mut BufReader<Box<dyn Conn>>,
    f: impl FnOnce(&mut Out<'_>) -> Result<T, String>,
) -> Result<T, String> {
    let mut w = Out {
        conn: conn.get_mut().as_mut(),
        closed: false,
    };
    let r = f(&mut w);
    let closed = w.closed;
    r.map_err(|e| {
        if !closed {
            return e;
        }
        match answer(conn) {
            Ok(Answer { error: Some(e), .. }) => format!("the standby: {e}"),
            _ => format!("the standby closed the connection: {e}"),
        }
    })
}

/// Send `op` and `len` bytes of `path` from `at`.
fn send(w: &mut impl Write, op: &Op, path: &Path, at: u64, len: u64) -> Result<(), String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut f = File::open(path).map_err(err)?;
    f.seek(SeekFrom::Start(at)).map_err(err)?;
    w.write_all(&op_line(op)).map_err(|e| e.to_string())?;
    copy_exactly(&mut f, w, len)
        .map_err(|e| format!("{}: changed while it was copied ({e})", path.display()))
}

fn answer(r: &mut impl BufRead) -> Result<Answer, String> {
    let mut line = Vec::new();
    r.take(64 << 20)
        .read_until(b'\n', &mut line)
        .map_err(|e| format!("the standby: {e}"))?;
    if line.pop() != Some(b'\n') {
        return Err("the standby closed the connection".into());
    }
    serde_json::from_slice(&line).map_err(|e| format!("the standby's answer: {e}"))
}

/// Ask the standby what it holds, and compare that with the files here.
fn listed(
    conn: &mut BufReader<Box<dyn Conn>>,
    dir: &Path,
) -> Result<BTreeMap<String, Have>, String> {
    tell(conn, |w| {
        w.write_all(&op_line(&Op::List))
            .and_then(|_| w.flush())
            .map_err(|e| e.to_string())
    })?;
    let a = answer(conn)?;
    if let Some(e) = a.error {
        return Err(format!("the standby: {e}"));
    }
    let mut have = BTreeMap::new();
    for f in a.files.unwrap_or_default() {
        let path = dir.join(&f.path);
        let here = path.symlink_metadata().ok().filter(|m| m.is_file());
        let same = match &here {
            Some(m) if valid(&f.path) => {
                let fits = if f.path.ends_with(".jsonl") {
                    m.len() >= f.len
                } else {
                    m.len() == f.len
                };
                fits && sha256_of(&path, f.len)? == f.sha256
            }
            _ => false,
        };
        let m = match (same, &here) {
            (true, Some(m)) => Some(meta_of(m)?),
            _ => None,
        };
        have.insert(
            f.path,
            Have {
                ident: m.map(|m| m.ident),
                len: f.len,
                mtime: m.map(|m| m.mtime),
            },
        );
    }
    Ok(have)
}

// --------------------------------- standby ---------------------------------

/// The standby's side: a folder that receives a primary's copy. Holds the
/// folder's lock, so the store in it cannot be opened while it does.
pub struct Standby {
    dir: PathBuf,
    _lock: Lock,
}

impl Standby {
    /// Open `dir` (made if missing) as a standby: take its lock, then apply
    /// a copy its journal holds whole, or drop one it does not.
    pub fn open(dir: &Path) -> Result<Standby, String> {
        if !dir.exists() {
            let mut b = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        // it receives the store's secret keys
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(format!(
                    "{} is open to other users (mode {:o}), and a standby receives the \
                     store's keys; run: chmod 700 {}",
                    dir.display(),
                    mode & 0o777,
                    dir.display()
                ));
            }
        }
        let lock = Lock::acquire(dir)?;
        let s = Standby {
            dir: dir.to_path_buf(),
            _lock: lock,
        };
        s.recover()?;
        Ok(s)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn staging(&self) -> PathBuf {
        self.dir.join(STAGING)
    }

    /// Apply a complete journal; drop an incomplete one.
    fn recover(&self) -> Result<(), String> {
        let st = self.staging();
        if st.join(READY).exists() {
            self.apply()?;
        }
        crate::sealed::wipe(&st.join(JOURNAL))
    }

    /// Serve one connection from the primary, until it ends.
    pub fn serve(&mut self, conn: &mut (impl Read + Write)) -> Result<(), String> {
        self.serve_checked(conn, &mut || Ok(()))
    }

    /// [`Standby::serve`], applying a copy only while `trusted` says the
    /// primary still is (its certificate not revoked since it connected).
    pub fn serve_checked(
        &mut self,
        conn: &mut (impl Read + Write),
        trusted: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String> {
        let mut r = BufReader::new(conn);
        let r = &mut r;
        let out = self.serve_ops(r, trusted);
        if out.is_err() {
            // a copy received whole is applied when the standby starts;
            // what came before an error goes (it may hold the keys)
            let st = self.staging();
            if !st.join(READY).exists() {
                let _ = crate::sealed::wipe(&st.join(JOURNAL));
            }
        }
        if let Err(e) = &out {
            let a = Answer {
                error: Some(e.clone()),
                ..Answer::default()
            };
            let _ = reply(r.get_mut(), &a);
        }
        out
    }

    fn serve_ops<C: Read + Write>(
        &mut self,
        r: &mut BufReader<&mut C>,
        trusted: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String> {
        self.recover()?;
        let mut journal: Option<File> = None;
        while let Some(op) = read_op(r)? {
            match &op {
                Op::List => {
                    let files = self.list()?;
                    reply(
                        r.get_mut(),
                        &Answer {
                            files: Some(files),
                            ..Answer::default()
                        },
                    )?;
                }
                Op::Append { path, .. } | Op::Put { path, .. } | Op::Remove { path } => {
                    if !valid(path) {
                        return Err(format!("{path}: not a path the standby writes"));
                    }
                    let j = match &mut journal {
                        Some(j) => j,
                        None => journal.insert(self.new_journal()?),
                    };
                    let err = |e: std::io::Error| format!("the journal: {e}");
                    j.write_all(&op_line(&op)).map_err(err)?;
                    let len = match op {
                        Op::Append { len, .. } | Op::Put { len, .. } => len,
                        _ => 0,
                    };
                    copy_exactly(r, j, len).map_err(|e| format!("{path}: cut short ({e})"))?;
                }
                Op::Commit => {
                    if let Some(j) = journal.take() {
                        trusted()?;
                        j.sync_all().map_err(|e| format!("the journal: {e}"))?;
                        drop(j);
                        atomic_write(&self.staging().join(READY), b"", false)?;
                        self.apply()?;
                    }
                    reply(r.get_mut(), &Answer::default())?;
                }
            }
        }
        Ok(())
    }

    /// A new, empty journal, readable by this user only (it may hold keys).
    fn new_journal(&self) -> Result<File, String> {
        let st = self.staging();
        let err = |q: &Path, e: std::io::Error| format!("{}: {e}", q.display());
        if !st.exists() {
            let mut b = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(&st).map_err(|e| err(&st, e))?;
            sync_parent(&st);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&st, fs::Permissions::from_mode(0o700)).map_err(|e| err(&st, e))?;
        }
        // the journal of a copy may hold keys
        let p = st.join(JOURNAL);
        crate::sealed::wipe(&p)?;
        private_options().open(&p).map_err(|e| err(&p, e))
    }

    /// Every file copied here, with its SHA-256.
    fn list(&self) -> Result<Vec<Listed>, String> {
        scan(&self.dir)?
            .into_iter()
            .map(|(rel, m)| {
                Ok(Listed {
                    sha256: sha256_of(&self.dir.join(&rel), m.len)?,
                    path: rel,
                    len: m.len,
                })
            })
            .collect()
    }

    /// Apply the journal, which is complete. Applying it again (after a
    /// crash part way) gives the same files.
    fn apply(&self) -> Result<(), String> {
        let st = self.staging();
        let jp = st.join(JOURNAL);
        let mut j = BufReader::new(File::open(&jp).map_err(|e| format!("{}: {e}", jp.display()))?);
        while let Some(op) = read_op(&mut j)? {
            match op {
                Op::Append { path, at, len } => self.append(&path, at, len, &mut j)?,
                Op::Put { path, len, mode } => self.put(&path, len, mode, &mut j)?,
                Op::Remove { path } if secret(&path) => crate::sealed::wipe(&self.dir.join(path))?,
                Op::Remove { path } => {
                    let p = self.dir.join(&path);
                    match fs::remove_file(&p) {
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                            return Err(format!("{}: {e}", p.display()))
                        }
                        _ => sync_parent(&p),
                    }
                }
                Op::List | Op::Commit => return Err("the journal is not a copy".into()),
            }
        }
        let ready = st.join(READY);
        fs::remove_file(&ready).map_err(|e| format!("{}: {e}", ready.display()))?;
        sync_parent(&ready);
        let _ = crate::sealed::wipe(&jp);
        Ok(())
    }

    /// Where `rel` (checked when it was received) goes, its folders made.
    fn place(&self, rel: &str) -> Result<PathBuf, String> {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            if !parent.exists() {
                fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
                sync_parent(parent);
            }
        }
        Ok(p)
    }

    fn append(&self, rel: &str, at: u64, len: u64, from: &mut impl Read) -> Result<(), String> {
        let p = self.place(rel)?;
        let err = |e: std::io::Error| format!("{}: {e}", p.display());
        let mut o = private_options();
        o.create_new(false).create(true).truncate(false);
        let mut f = o.open(&p).map_err(err)?;
        let have = f.metadata().map_err(err)?.len();
        if have < at {
            return Err(format!(
                "{rel}: the standby has {have} bytes where the copy goes on from {at}"
            ));
        }
        f.seek(SeekFrom::Start(at)).map_err(err)?;
        copy_exactly(from, &mut f, len).map_err(|e| format!("{rel}: {e}"))?;
        f.sync_data().map_err(err)?;
        sync_parent(&p);
        Ok(())
    }

    fn put(&self, rel: &str, len: u64, mode: u32, from: &mut impl Read) -> Result<(), String> {
        let p = self.place(rel)?;
        let tmp = p.with_file_name(format!(
            "{}.standby.tmp",
            p.file_name().and_then(|n| n.to_str()).unwrap_or("x")
        ));
        let err = |q: &Path, e: std::io::Error| format!("{}: {e}", q.display());
        // left by a copy cut short
        if secret(rel) {
            crate::sealed::wipe(&tmp)?;
        } else {
            let _ = fs::remove_file(&tmp);
        }
        let mut f = private_options().open(&tmp).map_err(|e| err(&tmp, e))?;
        copy_exactly(from, &mut f, len).map_err(|e| format!("{rel}: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(mode & 0o777))
                .map_err(|e| err(&tmp, e))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        f.sync_all().map_err(|e| err(&tmp, e))?;
        drop(f);
        if secret(rel) {
            crate::sealed::wipe(&p)?;
        }
        fs::rename(&tmp, &p).map_err(|e| err(&p, e))?;
        sync_parent(&p);
        Ok(())
    }
}

/// For a new file only this user may read (mode 0600).
fn private_options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

fn reply(w: &mut impl Write, a: &Answer) -> Result<(), String> {
    let mut l = serde_json::to_vec(a).map_err(|e| e.to_string())?;
    l.push(b'\n');
    w.write_all(&l)
        .and_then(|_| w.flush())
        .map_err(|e| e.to_string())
}

/// A standby's copy takes over (`mnz-ingest promote`): the copy it was
/// given is finished, checked, and takes over (it logs `ledger.promoted` and
/// signs a checkpoint). Only then is its folder for copies removed, the mark
/// that keeps anything else from writing to it: a copy that fails here stays
/// a standby's copy.
pub fn promote(dir: &Path) -> Result<crate::store::StoredCheckpoint, String> {
    if !dir.join("keys.json").exists() {
        return Err(format!(
            "{}: holds no copy of a store (has the standby been given one?)",
            dir.display()
        ));
    }
    // a copy received whole is applied, one that was not is dropped; this
    // also refuses while the standby still runs
    drop(Standby::open(dir)?);
    let mut s = crate::store::Store::open_promoting(dir)?;
    let r = s.verify();
    if !r.problems.is_empty() {
        return Err(format!(
            "the copy does not verify, not promoted:\n  {}",
            r.problems.join("\n  ")
        ));
    }
    let c = s.take_over()?;
    let staging = dir.join(STAGING);
    match fs::remove_dir(&staging) {
        Ok(()) => sync_parent(&staging),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "took over, but {} could not be removed ({e}): remove it, then start mnz-ingest",
                staging.display()
            ))
        }
    }
    Ok(c)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::fsutil::test_dir;
    use crate::store::Store;
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};

    /// Connections to `sb`, each served on a thread of its own.
    fn link(sb: &Arc<Mutex<Standby>>) -> Connect {
        let sb = sb.clone();
        Box::new(move || {
            let (a, mut b) = UnixStream::pair().map_err(|e| e.to_string())?;
            let sb = sb.clone();
            std::thread::spawn(move || {
                let _ = sb.lock().unwrap().serve(&mut b);
            });
            Ok(Box::new(a) as Box<dyn Conn>)
        })
    }

    fn line(seq: u64) -> String {
        format!(
            "{{\"version\":1,\"tenant_id\":\"acme\",\"host_id\":\"web-1\",\"seq_no\":{seq},\
             \"agent_time\":1,\"type\":\"log.line\",\"severity\":\"info\",\"payload\":\"line {seq}\"}}"
        )
    }

    fn add(s: &mut Store, seqs: std::ops::Range<u64>) {
        for n in seqs {
            s.submit(&line(n), false).unwrap();
        }
    }

    /// The copied files under `dir`, and what they hold.
    fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        scan(dir)
            .unwrap()
            .into_keys()
            .map(|r| {
                let b = fs::read(dir.join(&r)).unwrap();
                (r, b)
            })
            .collect()
    }

    struct Pair {
        primary: PathBuf,
        standby: PathBuf,
        sb: Arc<Mutex<Standby>>,
        store: Store,
    }

    impl Pair {
        fn new(name: &str) -> Pair {
            let d = test_dir(name);
            let (primary, standby) = (d.join("primary"), d.join("standby"));
            Store::init(&primary).unwrap();
            let store = Store::open(&primary, true).unwrap();
            let sb = Arc::new(Mutex::new(Standby::open(&standby).unwrap()));
            Pair {
                primary,
                standby,
                sb,
                store,
            }
        }

        /// Stop being a standby (once the last connection's thread has let
        /// go of it): the standby's folder.
        fn let_go(self) -> PathBuf {
            let mut sb = self.sb;
            for _ in 0..500 {
                match Arc::try_unwrap(sb) {
                    Ok(m) => {
                        drop(m);
                        return self.standby;
                    }
                    Err(still) => sb = still,
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!("the standby is still in use");
        }

        fn mirror(&self) -> Mirror {
            Mirror::new(&self.primary, link(&self.sb))
        }

        /// Whether the standby holds what the primary does. (A copy is on
        /// disk once `sync` returns; the standby's lock is held by the
        /// connection serving it.)
        fn same(&self) -> bool {
            files(&self.primary) == files(&self.standby)
        }
    }

    #[test]
    fn a_standby_holds_what_the_primary_has() {
        let mut p = Pair::new("standby-whole");
        add(&mut p.store, 0..20);
        p.store.checkpoint().unwrap();
        let mut m = p.mirror();
        assert!(m.sync().unwrap() > 0);
        assert!(p.same());
        assert!(files(&p.standby).contains_key("keys.json"));
        assert!(p.primary.join("index").exists());
        assert!(!p.standby.join("index").exists(), "the index is not copied");
        // its lock is still the one the standby holds
        assert!(Standby::open(&p.standby).is_err());
        // with the standby's lock let go, it is the same store
        drop(m);
        let standby = p.let_go();
        // (for writing, only once promoted)
        assert!(Store::open(&standby, true).is_err());
        let s = Store::open(&standby, false).unwrap();
        assert_eq!(s.size(), 20);
        let r = s.verify();
        assert!(r.problems.is_empty(), "{:?}", r.problems);
    }

    #[test]
    fn only_what_was_added_is_sent_again() {
        let mut p = Pair::new("standby-delta");
        add(&mut p.store, 0..20);
        let mut m = p.mirror();
        m.sync().unwrap();
        assert_eq!(m.sync().unwrap(), 0, "nothing changed");
        let before = fs::metadata(p.primary.join("events.jsonl")).unwrap().len();
        add(&mut p.store, 20..21);
        let grown = fs::metadata(p.primary.join("events.jsonl")).unwrap().len() - before;
        let sent = m.sync().unwrap();
        assert!(sent >= grown && sent < grown + 4096, "{sent} for {grown}");
        assert!(p.same());
    }

    #[test]
    fn replaced_and_removed_files_follow() {
        let mut p = Pair::new("standby-replace");
        add(&mut p.store, 0..40);
        p.store.checkpoint().unwrap();
        fs::write(p.primary.join("extra.json"), b"{}").unwrap();
        fs::write(p.primary.join("half.tmp"), b"{}").unwrap();
        let mut m = p.mirror();
        m.sync().unwrap();
        // archiving puts a new events.jsonl in place and adds archive/
        p.store.archive(10).unwrap().unwrap();
        fs::remove_file(p.primary.join("extra.json")).unwrap();
        m.sync().unwrap();
        assert!(p.same());
        assert!(!p.standby.join("extra.json").exists());
        assert!(!p.standby.join("half.tmp").exists(), "not copied");
        assert!(files(&p.standby).keys().any(|k| k.starts_with("archive/")));
    }

    #[test]
    fn a_file_put_in_the_place_of_another_or_written_over_is_sent_whole() {
        let p = Pair::new("standby-whole-again");
        let (lines, other) = (p.primary.join("anchors.jsonl"), p.primary.join("x.json"));
        fs::write(&lines, b"{\"a\":1}\n").unwrap();
        fs::write(&other, b"{\"b\":1}").unwrap();
        let mut m = p.mirror();
        m.sync().unwrap();
        // longer, but another file: not an addition
        let new = p.primary.join("new.tmp");
        fs::write(&new, b"{\"c\":2}\n{\"d\":3}\n").unwrap();
        fs::rename(&new, &lines).unwrap();
        // the same length, written in place
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&other, b"{\"e\":2}").unwrap();
        m.sync().unwrap();
        assert!(p.same());
    }

    #[test]
    fn a_dropped_connection_is_made_again_at_once() {
        let mut p = Pair::new("standby-again");
        let ends: Arc<Mutex<Vec<UnixStream>>> = Arc::default();
        let (sb, e) = (p.sb.clone(), ends.clone());
        let mut m = Mirror::new(
            &p.primary,
            Box::new(move || {
                let (a, mut b) = UnixStream::pair().map_err(|e| e.to_string())?;
                e.lock().unwrap().push(b.try_clone().unwrap());
                let sb = sb.clone();
                std::thread::spawn(move || {
                    let _ = sb.lock().unwrap().serve(&mut b);
                });
                Ok(Box::new(a) as Box<dyn Conn>)
            }),
        );
        m.sync().unwrap();
        // the standby starts again: its end of the connection is gone
        for c in ends.lock().unwrap().iter() {
            c.shutdown(std::net::Shutdown::Both).unwrap();
        }
        add(&mut p.store, 0..2);
        m.sync().unwrap();
        assert!(p.same());
        assert_eq!(ends.lock().unwrap().len(), 2);
    }

    #[test]
    fn half_a_line_is_not_sent() {
        let p = Pair::new("standby-torn");
        let mut m = p.mirror();
        m.sync().unwrap();
        let f = p.primary.join("cosigs.jsonl");
        fs::write(&f, b"{\"a\":1}\n{\"b\"").unwrap();
        m.sync().unwrap();
        assert_eq!(
            fs::read(p.standby.join("cosigs.jsonl")).unwrap(),
            b"{\"a\":1}\n"
        );
        let mut o = OpenOptions::new().append(true).open(&f).unwrap();
        o.write_all(b":2}\n").unwrap();
        m.sync().unwrap();
        assert!(p.same());
    }

    /// A connection that breaks after `left` bytes were written to it.
    struct Cut {
        inner: UnixStream,
        left: usize,
    }

    impl Read for Cut {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl Write for Cut {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.left == 0 {
                // the connection is gone, for the standby too
                let _ = self.inner.shutdown(std::net::Shutdown::Write);
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            let n = self.inner.write(&buf[..buf.len().min(self.left)])?;
            self.left -= n;
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    #[test]
    fn a_copy_cut_short_changes_nothing() {
        let mut p = Pair::new("standby-cut");
        add(&mut p.store, 0..10);
        p.mirror().sync().unwrap();
        let before = files(&p.standby);
        add(&mut p.store, 10..200);
        p.store.checkpoint().unwrap();
        let sb = p.sb.clone();
        let mut m = Mirror::new(
            &p.primary,
            Box::new(move || {
                let (a, mut b) = UnixStream::pair().map_err(|e| e.to_string())?;
                let sb = sb.clone();
                std::thread::spawn(move || {
                    let _ = sb.lock().unwrap().serve(&mut b);
                });
                Ok(Box::new(Cut {
                    inner: a,
                    left: 20_000,
                }) as Box<dyn Conn>)
            }),
        );
        assert!(m.sync().is_err());
        {
            let _idle = p.sb.lock().unwrap();
            assert_eq!(files(&p.standby), before);
        }
        p.mirror().sync().unwrap();
        assert!(p.same());
    }

    #[test]
    fn a_whole_journal_is_applied_when_the_standby_starts_and_a_part_is_not() {
        let d = test_dir("standby-journal");
        let journal = |ready: bool| {
            let st = d.join(STAGING);
            fs::create_dir_all(&st).unwrap();
            let mut j = op_line(&Op::Put {
                path: "x.json".into(),
                len: 3,
                mode: 0o600,
            });
            j.extend_from_slice(b"abc");
            fs::write(st.join(JOURNAL), j).unwrap();
            if ready {
                fs::write(st.join(READY), b"").unwrap();
            }
        };
        journal(false);
        drop(Standby::open(&d).unwrap());
        assert!(!d.join("x.json").exists());
        assert!(!d.join(STAGING).join(JOURNAL).exists());
        journal(true);
        drop(Standby::open(&d).unwrap());
        assert_eq!(fs::read(d.join("x.json")).unwrap(), b"abc");
        assert!(!d.join(STAGING).join(READY).exists());
        assert!(!d.join(STAGING).join(JOURNAL).exists());
        // an addition to more than the standby holds: out of step
        let st = d.join(STAGING);
        let mut j = op_line(&Op::Append {
            path: "x.json".into(),
            at: 5,
            len: 1,
        });
        j.push(b'z');
        fs::write(st.join(JOURNAL), j).unwrap();
        fs::write(st.join(READY), b"").unwrap();
        let e = Standby::open(&d).err().unwrap();
        assert!(e.contains("goes on from 5"), "{e}");
        assert_eq!(fs::read(d.join("x.json")).unwrap(), b"abc");
    }

    #[test]
    fn a_standby_that_differs_is_put_right() {
        let mut p = Pair::new("standby-differs");
        add(&mut p.store, 0..10);
        p.mirror().sync().unwrap();
        {
            let _idle = p.sb.lock().unwrap();
            let ev = p.standby.join("events.jsonl");
            let mut b = fs::read(&ev).unwrap();
            b[5] ^= 1;
            fs::write(&ev, b).unwrap();
            fs::write(p.standby.join("junk.json"), b"{}").unwrap();
        }
        add(&mut p.store, 10..12);
        // a new connection: the standby says what it holds
        p.mirror().sync().unwrap();
        assert!(p.same());
        assert!(!p.standby.join("junk.json").exists());
    }

    #[test]
    fn a_checkpoint_goes_to_the_standby_before_it_is_written_here() {
        let mut p = Pair::new("standby-first");
        add(&mut p.store, 0..3);
        p.store.checkpoint().unwrap();
        let mut m = p.mirror();
        m.sync().unwrap();
        let cp = p.primary.join("checkpoints.jsonl");
        let had = fs::read(&cp).unwrap();
        m.sync_with(&[("checkpoints.jsonl", b"{\"next\":1}\n")])
            .unwrap();
        let there = fs::read(p.standby.join("checkpoints.jsonl")).unwrap();
        assert_eq!(there, [had.as_slice(), b"{\"next\":1}\n"].concat());
        assert_eq!(fs::read(&cp).unwrap(), had, "not here yet");
        // written here too: nothing more to send
        let mut o = OpenOptions::new().append(true).open(&cp).unwrap();
        o.write_all(b"{\"next\":1}\n").unwrap();
        assert_eq!(m.sync().unwrap(), 0);
        assert!(p.same());
    }

    #[test]
    fn a_checkpoint_not_written_here_after_all_is_taken_back() {
        let mut p = Pair::new("standby-undo");
        add(&mut p.store, 0..3);
        p.store.checkpoint().unwrap();
        let mut m = p.mirror();
        m.sync_with(&[("checkpoints.jsonl", b"{\"never\":1}\n")])
            .unwrap();
        m.sync().unwrap();
        assert!(p.same());
    }

    #[test]
    fn a_checkpoint_taken_back_is_taken_back_on_a_new_connection_too() {
        let mut p = Pair::new("standby-undo-again");
        add(&mut p.store, 0..3);
        p.store.checkpoint().unwrap();
        let mut m = p.mirror();
        m.sync_with(&[("checkpoints.jsonl", b"{\"never\":1}\n")])
            .unwrap();
        drop(m);
        // the standby has more than the file here: the new connection
        // finds it different and sends it whole
        let mut again = loop {
            if let Ok(sb) = p.sb.try_lock() {
                drop(sb);
                break p.mirror();
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        again.sync().unwrap();
        assert!(p.same());
    }

    #[test]
    fn a_copy_the_standby_cannot_write_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let mut p = Pair::new("standby-readonly");
        add(&mut p.store, 0..1);
        let mut m = p.mirror();
        m.sync().unwrap();
        add(&mut p.store, 1..3);
        // the copy is received whole, but cannot be applied
        let ev = p.standby.join("events.jsonl");
        fs::set_permissions(&ev, fs::Permissions::from_mode(0o400)).unwrap();
        let r = m.sync();
        fs::set_permissions(&ev, fs::Permissions::from_mode(0o600)).unwrap();
        let e = r.unwrap_err();
        assert!(e.contains("the standby"), "{e}");
        m.sync().unwrap();
        assert!(p.same());
    }

    /// A standby that says why it refuses and closes the connection, before
    /// the primary has sent it anything (or part way): the reason is told.
    #[test]
    fn a_standby_that_hangs_up_first_is_still_heard() {
        /// Takes `left` bytes, then is closed; `said` is what it answered.
        struct Closed {
            left: usize,
            said: std::io::Cursor<Vec<u8>>,
        }
        impl Read for Closed {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                self.said.read(b)
            }
        }
        impl Write for Closed {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                if self.left == 0 {
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
                let n = b.len().min(self.left);
                self.left -= n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let p = Pair::new("standby-hangs-up");
        let sync = |left: usize, said: &'static str| {
            let conn = move || {
                let said = std::io::Cursor::new(said.as_bytes().to_vec());
                Ok(Box::new(Closed { left, said }) as Box<dyn Conn>)
            };
            Mirror::new(&p.primary, Box::new(conn)).sync().unwrap_err()
        };
        let refused = "{\"error\":\"disk full\"}\n";
        assert_eq!(sync(0, refused), "the standby: disk full");
        // it lists its files (none), then hangs up while they are sent
        let part = "{\"files\":[]}\n{\"error\":\"disk full\"}\n";
        assert_eq!(sync(200, part), "the standby: disk full");
        // nothing said: at least who it was
        for (left, said) in [(0, ""), (200, "{\"files\":[]}\n")] {
            let e = sync(left, said);
            assert!(e.starts_with("the standby closed the connection"), "{e}");
        }
    }

    #[test]
    fn modes_are_kept() {
        use std::os::unix::fs::PermissionsExt;
        let p = Pair::new("standby-modes");
        p.mirror().sync().unwrap();
        let mode =
            |d: &Path, f: &str| fs::metadata(d.join(f)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&p.standby, "keys.json"), 0o600);
        // a file others may read stays so
        assert_ne!(mode(&p.primary, "public.json") & 0o044, 0);
        assert_eq!(
            mode(&p.standby, "public.json"),
            mode(&p.primary, "public.json")
        );
    }

    /// Bytes in, bytes out.
    struct Duplex {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.output.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_standby_writes_only_inside_its_folder_and_only_what_is_copied() {
        let d = test_dir("standby-paths");
        let inside = d.join("in");
        let mut sb = Standby::open(&inside).unwrap();
        for bad in [
            "../x",
            "/x",
            "a/../../x",
            "",
            "lock",
            "cosigs.lock",
            "index/offsets",
            "admin/admin.sock",
            "standby/journal",
            "x.tmp",
            "a/b/c/x",
            "a b",
        ] {
            let mut input = op_line(&Op::Put {
                path: bad.into(),
                len: 1,
                mode: 0o644,
            });
            input.extend_from_slice(b"x");
            input.extend_from_slice(&op_line(&Op::Commit));
            let mut c = Duplex {
                input: std::io::Cursor::new(input),
                output: Vec::new(),
            };
            assert!(sb.serve(&mut c).is_err(), "{bad}");
            let a: Answer = serde_json::from_slice(&c.output).unwrap();
            assert!(a.error.is_some(), "{bad}");
        }
        assert!(!d.join("x").exists());
        assert!(!Path::new("/x").exists());
        assert!(files(&inside).is_empty());
    }

    #[test]
    fn a_standby_in_use_cannot_be_opened_twice() {
        let d = test_dir("standby-lock");
        Store::init(&d).unwrap();
        let _a = Standby::open(&d).unwrap();
        assert!(Standby::open(&d).is_err());
        assert!(Store::open(&d, true).is_err());
    }

    #[test]
    fn a_checkpoint_is_written_here_only_once_the_hook_has_it() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let d = test_dir("standby-hook");
        Store::init(&d).unwrap();
        Store::c2sp_init(&d, "example.com/log", None).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        add(&mut s, 0..3);
        type Shown = Vec<(String, Vec<u8>)>;
        let seen: Arc<Mutex<Shown>> = Arc::default();
        let fail = Arc::new(AtomicBool::new(false));
        {
            let (seen, fail, d) = (seen.clone(), fail.clone(), d.clone());
            s.set_before_publishing(Some(Box::new(move |lines| {
                for (f, l) in lines {
                    let here = fs::read(d.join(f)).unwrap_or_default();
                    assert!(!here.ends_with(l), "{f} is written before");
                    seen.lock().unwrap().push((f.to_string(), l.to_vec()));
                }
                if fail.load(Ordering::SeqCst) {
                    Err("the standby is away".into())
                } else {
                    Ok(())
                }
            })));
        }
        s.checkpoint().unwrap();
        let names: Vec<String> = seen.lock().unwrap().iter().map(|x| x.0.clone()).collect();
        assert_eq!(names, ["checkpoints.jsonl", "c2sp-checkpoints.jsonl"]);
        for (f, l) in seen.lock().unwrap().iter() {
            assert!(
                fs::read(d.join(f)).unwrap().ends_with(l),
                "{f} as it was shown"
            );
        }
        let (cps, c2) = (
            fs::read(d.join("checkpoints.jsonl")).unwrap(),
            fs::read(d.join("c2sp-checkpoints.jsonl")).unwrap(),
        );
        fail.store(true, Ordering::SeqCst);
        add(&mut s, 3..4);
        let e = s.checkpoint().unwrap_err();
        assert!(e.contains("the standby is away"), "{e}");
        assert_eq!(fs::read(d.join("checkpoints.jsonl")).unwrap(), cps);
        assert_eq!(fs::read(d.join("c2sp-checkpoints.jsonl")).unwrap(), c2);
        // opened again (after a failed batch), it still shows them first
        fail.store(false, Ordering::SeqCst);
        s.reopen().unwrap();
        let n = seen.lock().unwrap().len();
        s.checkpoint().unwrap();
        assert_eq!(seen.lock().unwrap().len(), n + 2);
        let r = s.verify();
        assert!(r.problems.is_empty(), "{:?}", r.problems);
    }

    #[cfg(unix)]
    #[test]
    fn the_journal_is_its_owners_alone_and_goes_with_a_failed_copy() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |q: &Path| fs::metadata(q).unwrap().permissions().mode() & 0o777;
        let mut p = Pair::new("standby-private");
        // left by an older version, open to all
        let st = p.standby.join(STAGING);
        fs::create_dir_all(&st).unwrap();
        fs::set_permissions(&st, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(st.join(JOURNAL), b"old").unwrap();
        fs::set_permissions(st.join(JOURNAL), fs::Permissions::from_mode(0o644)).unwrap();
        {
            let sb = p.sb.lock().unwrap();
            let j = sb.new_journal().unwrap();
            assert_eq!(mode(&st), 0o700);
            assert_eq!(mode(&st.join(JOURNAL)), 0o600);
            assert_eq!(j.metadata().unwrap().len(), 0);
        }
        // the store's key files travel in the journal: a copy cut short
        // leaves none of it behind
        add(&mut p.store, 0..200);
        let sb = p.sb.clone();
        let mut m = Mirror::new(
            &p.primary,
            Box::new(move || {
                let (a, mut b) = UnixStream::pair().map_err(|e| e.to_string())?;
                let sb = sb.clone();
                std::thread::spawn(move || {
                    let _ = sb.lock().unwrap().serve(&mut b);
                });
                Ok(Box::new(Cut {
                    inner: a,
                    left: 20_000,
                }) as Box<dyn Conn>)
            }),
        );
        assert!(m.sync().is_err());
        drop(m);
        let _idle = p.sb.lock().unwrap();
        assert!(!st.join(JOURNAL).exists());
    }

    #[test]
    fn nothing_is_sent_to_a_standby_no_longer_trusted() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let mut p = Pair::new("standby-not-trusted");
        add(&mut p.store, 0..10);
        let mut m = p.mirror();
        let trusted = Arc::new(AtomicBool::new(true));
        let t = trusted.clone();
        m.check_before_sending(Box::new(move || {
            if t.load(SeqCst) {
                Ok(())
            } else {
                Err("the standby's certificate is revoked".into())
            }
        }));
        m.sync().unwrap();
        let before = files(&p.standby);
        add(&mut p.store, 10..20);
        trusted.store(false, SeqCst);
        let e = m.sync().unwrap_err();
        assert!(e.contains("revoked"), "{e}");
        {
            let _idle = p.sb.lock().unwrap();
            assert_eq!(files(&p.standby), before);
        }
        trusted.store(true, SeqCst);
        m.sync().unwrap();
        assert!(p.same());
    }

    #[cfg(unix)]
    #[test]
    fn a_standby_folder_others_may_open_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = test_dir("standby-open-to-all");
        let sb = d.join("sb");
        fs::create_dir(&sb).unwrap();
        fs::set_permissions(&sb, fs::Permissions::from_mode(0o750)).unwrap();
        let e = Standby::open(&sb).err().unwrap();
        assert!(e.contains("chmod 700"), "{e}");
        fs::set_permissions(&sb, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(Standby::open(&sb).is_ok());
    }

    #[test]
    fn nothing_is_applied_once_the_primary_is_no_longer_trusted() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let mut p = Pair::new("standby-untrusted");
        add(&mut p.store, 0..10);
        p.mirror().sync().unwrap();
        let before = files(&p.standby);
        add(&mut p.store, 10..20);
        let trusted = Arc::new(AtomicBool::new(false));
        let (sb, t) = (p.sb.clone(), trusted.clone());
        let mut m = Mirror::new(
            &p.primary,
            Box::new(move || {
                let (a, mut b) = UnixStream::pair().map_err(|e| e.to_string())?;
                let (sb, t) = (sb.clone(), t.clone());
                std::thread::spawn(move || {
                    let mut check = || {
                        if t.load(SeqCst) {
                            Ok(())
                        } else {
                            Err("the primary's certificate is revoked".to_string())
                        }
                    };
                    let _ = sb.lock().unwrap().serve_checked(&mut b, &mut check);
                });
                Ok(Box::new(a) as Box<dyn Conn>)
            }),
        );
        let e = m.sync().unwrap_err();
        assert!(e.contains("revoked"), "{e}");
        {
            let _idle = p.sb.lock().unwrap();
            assert_eq!(files(&p.standby), before);
            assert!(!p.standby.join(STAGING).join(JOURNAL).exists());
        }
        trusted.store(true, SeqCst);
        m.sync().unwrap();
        assert!(p.same());
    }

    #[test]
    fn a_promoted_copy_says_so_and_goes_on_counting() {
        let mut p = Pair::new("standby-promote");
        add(&mut p.store, 0..5);
        let last = p.store.checkpoint().unwrap().checkpoint.counter;
        p.mirror().sync().unwrap();
        let standby = p.let_go();
        let c = promote(&standby).unwrap();
        assert!(
            !standby.join(STAGING).exists(),
            "no longer a standby's copy"
        );
        let s = Store::open(&standby, true).unwrap();
        assert_eq!(c.checkpoint.counter, last + 1);
        assert_eq!(c.checkpoint.size, 6);
        let mut types = Vec::new();
        s.events_from(0, |_, e| types.push(e.event_type.clone()))
            .unwrap();
        assert_eq!(types.last().map(String::as_str), Some("ledger.promoted"));
        let r = s.verify();
        assert!(r.problems.is_empty(), "{:?}", r.problems);
    }

    /// Whether `p` (another name of a file since removed) holds zeros only.
    fn zeros(p: &Path, len: usize) -> bool {
        let b = fs::read(p).unwrap();
        b.len() == len && b.iter().all(|&x| x == 0)
    }

    #[test]
    fn a_key_erased_or_replaced_on_the_primary_is_written_over_here_too() {
        let p = Pair::new("standby-wipe-keys");
        let vault = p.primary.join(crate::sealed::VAULT);
        fs::create_dir_all(&vault).unwrap();
        fs::write(vault.join("k1.key"), b"SECRET-ONE").unwrap();
        fs::write(vault.join("k2.key"), b"SECRET-TWO").unwrap();
        fs::write(p.primary.join("plain.json"), b"{\"a\":1}").unwrap();
        let mut m = p.mirror();
        m.sync().unwrap();
        // other names of the standby's files: they show what the disk keeps
        let side = p.standby.parent().unwrap().join("side");
        fs::create_dir_all(&side).unwrap();
        for f in ["vault/k1.key", "vault/k2.key", "plain.json"] {
            let n = f.replace('/', "-");
            fs::hard_link(p.standby.join(f), side.join(n)).unwrap();
        }
        // what a copy of it cut short left
        let tmp = p.standby.join("vault/k1.key.standby.tmp");
        fs::write(&tmp, b"SECRET-ON").unwrap();
        fs::hard_link(&tmp, side.join("tmp")).unwrap();
        fs::write(vault.join("k1.key"), b"OTHER-ONE!").unwrap();
        fs::remove_file(vault.join("k2.key")).unwrap();
        fs::remove_file(p.primary.join("plain.json")).unwrap();
        m.sync().unwrap();
        assert!(p.same());
        assert!(zeros(&side.join("vault-k1.key"), 10), "replaced");
        assert!(zeros(&side.join("vault-k2.key"), 10), "removed");
        assert!(zeros(&side.join("tmp"), 9), "left by a copy cut short");
        // a file that is not a key is only removed
        assert_eq!(fs::read(side.join("plain.json")).unwrap(), b"{\"a\":1}");
    }

    #[test]
    fn a_journal_is_written_over_before_it_goes() {
        let p = Pair::new("standby-wipe-journal");
        let st = p.standby.join(STAGING);
        let side = p.standby.parent().unwrap().join("side");
        fs::create_dir_all(&side).unwrap();
        let sb = p.sb.lock().unwrap();
        let put: &[u8] =
            b"{\"op\":\"put\",\"path\":\"vault/k.key\",\"len\":6,\"mode\":384}\nSECRET";
        let journal = |n: usize| {
            drop(sb.new_journal().unwrap());
            fs::write(st.join(JOURNAL), put).unwrap();
            let l = side.join(format!("j{n}"));
            fs::hard_link(st.join(JOURNAL), &l).unwrap();
            l
        };
        // dropped for the next copy
        let a = journal(0);
        let b = journal(1);
        assert!(zeros(&a, put.len()));
        // a copy cut short, dropped when the standby starts
        sb.recover().unwrap();
        assert!(zeros(&b, put.len()));
        // a whole copy, applied
        let c = journal(2);
        fs::write(st.join(READY), b"").unwrap();
        sb.recover().unwrap();
        assert_eq!(fs::read(p.standby.join("vault/k.key")).unwrap(), b"SECRET");
        assert!(zeros(&c, put.len()));
    }
}
