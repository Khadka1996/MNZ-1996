//! Small file-system helpers shared by the operational tools.
//!
//! Rules: secrets are created with mode 0600 and refused if group/other can
//! read them; every append is one `write` of a full line followed by
//! `fsync`; state files are replaced atomically (temp file + fsync + rename).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

/// Seconds since the Unix epoch (0 if the clock is before 1970).
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 32 bytes from the operating system's CSPRNG.
pub fn random32() -> Result<Zeroizing<[u8; 32]>, String> {
    let mut b = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut b[..]).map_err(|e| format!("OS randomness unavailable: {e}"))?;
    Ok(b)
}

fn secret_options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

/// Create a new secret file (mode 0600). Fails if it already exists, so a
/// key is never silently overwritten.
pub fn create_secret(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut f = secret_options()
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    sync_parent(path);
    Ok(())
}

/// Read a secret file; refuse it if other users could read it.
pub fn read_secret(path: &Path) -> Result<Zeroizing<String>, String> {
    let f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = f
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "{} is accessible by other users (mode {:o}); run: chmod 600 {}",
                path.display(),
                mode & 0o777,
                path.display()
            ));
        }
    }
    let mut s = Zeroizing::new(String::new());
    f.take(64 * 1024)
        .read_to_string(&mut s)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(s)
}

/// Replace `path` atomically: write a temp file, fsync, rename over it.
/// With `secret`, the file is created mode 0600.
pub fn atomic_write(path: &Path, data: &[u8], secret: bool) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let o = if secret {
        secret_options()
    } else {
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        o
    };
    let mut f = o
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    sync_parent(path);
    Ok(())
}

pub(crate) fn sync_parent(path: &Path) {
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
}

/// The complete lines of a JSON-lines file, and the size of an incomplete
/// final line (a write cut off by a crash), if any.
#[derive(Debug)]
pub struct Lines {
    pub lines: Vec<String>,
    pub torn_bytes: usize,
    pub complete_len: u64,
}

/// [`for_each_line_from`] the start.
#[cfg(test)]
pub fn for_each_line(
    path: &Path,
    max_line: usize,
    f: impl FnMut(u64, &str) -> Result<(), String>,
) -> Result<(u64, usize), String> {
    for_each_line_from(path, 0, max_line, f)
}

/// Stream a JSON-lines file without holding it in memory, from byte
/// `from` on, where a line must start: `f(offset, line)` for each complete
/// line, `offset` being where the line starts. Same rules as
/// [`read_lines`]: a missing file is empty when `from` is 0, a file shorter
/// than `from` is an error; lines must be UTF-8 and at most `max_line`
/// bytes (line numbers in errors count from `from`). Returns
/// `(complete_len, torn_bytes)`: the length up to the last newline, and the
/// bytes of an incomplete final line after it (a write cut short by a
/// crash).
pub fn for_each_line_from(
    path: &Path,
    from: u64,
    max_line: usize,
    f: impl FnMut(u64, &str) -> Result<(), String>,
) -> Result<(u64, usize), String> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if from == 0 && e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    for_each_line_in(file, path, from, max_line, f)
}

/// [`for_each_line_from`] in a file already open (`path` names it in
/// errors).
pub fn for_each_line_in(
    mut file: File,
    path: &Path,
    from: u64,
    max_line: usize,
    f: impl FnMut(u64, &str) -> Result<(), String>,
) -> Result<(u64, usize), String> {
    use std::io::{Seek, SeekFrom};
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    if from > 0 {
        if file.metadata().map_err(err)?.len() < from {
            return Err(format!("{}: shorter than it was", path.display()));
        }
        file.seek(SeekFrom::Start(from)).map_err(err)?;
    }
    for_each_line_of(file, path, from, max_line, f)
}

/// [`for_each_line_in`] on a reader already at position `from` (one that
/// cannot seek: a decompressed file).
pub fn for_each_line_of(
    r: impl Read,
    path: &Path,
    from: u64,
    max_line: usize,
    mut f: impl FnMut(u64, &str) -> Result<(), String>,
) -> Result<(u64, usize), String> {
    use std::io::BufRead;
    let mut r = std::io::BufReader::with_capacity(1 << 16, r);
    let mut buf = Vec::new();
    let (mut offset, mut n) = (from, 0usize);
    loop {
        buf.clear();
        // never buffer more than one line past the limit
        let got = r
            .by_ref()
            .take(max_line as u64 + 2)
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if got == 0 {
            return Ok((offset, 0));
        }
        if buf.last() != Some(&b'\n') {
            // no newline within the limit: a longer complete line is an
            // error; no newline at all is a torn final line, of any length
            let mut torn = buf.len();
            loop {
                let chunk = r
                    .fill_buf()
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                if chunk.is_empty() {
                    return Ok((offset, torn));
                }
                if chunk.contains(&b'\n') {
                    return Err(format!(
                        "{} line {}: longer than {max_line} bytes",
                        path.display(),
                        n + 1
                    ));
                }
                let l = chunk.len();
                torn += l;
                r.consume(l);
            }
        }
        let raw = &buf[..buf.len() - 1];
        if raw.len() > max_line {
            return Err(format!(
                "{} line {}: longer than {max_line} bytes",
                path.display(),
                n + 1
            ));
        }
        let line = std::str::from_utf8(raw)
            .map_err(|_| format!("{} line {}: not UTF-8", path.display(), n + 1))?;
        f(offset, line)?;
        offset += buf.len() as u64;
        n += 1;
    }
}

/// The complete line starting at byte `offset` (without its newline).
pub fn read_line_at(path: &Path, offset: u64, max_line: usize) -> Result<String, String> {
    use std::io::{Seek, SeekFrom};
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut f = File::open(path).map_err(err)?;
    f.seek(SeekFrom::Start(offset)).map_err(err)?;
    read_line_of(f, path, offset, max_line)
}

/// [`read_line_at`] on a reader already at `offset`.
pub fn read_line_of(
    r: impl Read,
    path: &Path,
    offset: u64,
    max_line: usize,
) -> Result<String, String> {
    use std::io::BufRead;
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut buf = Vec::new();
    std::io::BufReader::new(r)
        .take(max_line as u64 + 1)
        .read_until(b'\n', &mut buf)
        .map_err(err)?;
    if buf.pop() != Some(b'\n') {
        return Err(format!(
            "{}: no complete line at byte {offset}",
            path.display()
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| format!("{}: line at byte {offset} is not UTF-8", path.display()))
}

/// Read a JSON-lines file. A missing file is empty. Lines must be UTF-8 and
/// at most `max_line` bytes.
pub fn read_lines(path: &Path, max_line: usize) -> Result<Lines, String> {
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let complete_len = data.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let mut lines = Vec::new();
    for (n, piece) in data[..complete_len]
        .split_inclusive(|&b| b == b'\n')
        .enumerate()
    {
        let raw = &piece[..piece.len() - 1]; // drop the '\n'
        if raw.len() > max_line {
            return Err(format!(
                "{} line {}: longer than {max_line} bytes",
                path.display(),
                n + 1
            ));
        }
        let s = std::str::from_utf8(raw)
            .map_err(|_| format!("{} line {}: not UTF-8", path.display(), n + 1))?;
        lines.push(s.to_string());
    }
    Ok(Lines {
        lines,
        torn_bytes: data.len() - complete_len,
        complete_len: complete_len as u64,
    })
}

/// Cut an incomplete final line off a file (crash recovery).
pub fn truncate_to(path: &Path, len: u64) -> Result<(), String> {
    let f = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.set_len(len)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Append one line (one write call) and fsync it before returning. If that
/// fails (a full disk), the file is cut back to what it held: a half-written
/// line left behind would swallow the next one.
pub fn append_line(path: &Path, line: &str) -> Result<(), String> {
    append_line_at(path, None, line)
}

/// [`append_line`], refusing if the file is not `expected` bytes long: the
/// caller's picture of it would no longer be true.
pub fn append_line_at(path: &Path, expected: Option<u64>, line: &str) -> Result<(), String> {
    append_line_with(path, expected, line, true)
}

/// [`append_line_at`], without the fsync when `sync` is false: for a batch
/// of lines that are made durable together ([`sync_file`]).
pub fn append_line_with(
    path: &Path,
    expected: Option<u64>,
    line: &str,
    sync: bool,
) -> Result<(), String> {
    use std::io::{Seek, SeekFrom};
    if line.contains('\n') {
        return Err("internal error: line contains a newline".into());
    }
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut f = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)
        .map_err(err)?;
    let len = f.metadata().map_err(err)?.len();
    if let Some(want) = expected.filter(|&w| w != len) {
        return Err(format!(
            "{}: is {len} bytes long where {want} were expected; nothing was written (restart to read it again)",
            path.display()
        ));
    }
    if len > 0 {
        let mut last = [0u8];
        f.seek(SeekFrom::Start(len - 1)).map_err(err)?;
        f.read_exact(&mut last).map_err(err)?;
        if last != *b"\n" {
            return Err(format!(
                "{}: ends in a half-written line; nothing was written (restart to repair it)",
                path.display()
            ));
        }
    }
    let mut buf = Vec::with_capacity(line.len() + 1);
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    f.write_all(&buf)
        .and_then(|_| if sync { f.sync_data() } else { Ok(()) })
        .map_err(|e| match f.set_len(len).and_then(|_| f.sync_all()) {
            Ok(()) => err(e),
            Err(undo) => format!("{}; undoing the write failed too: {undo}", err(e)),
        })
}

/// Make what was written to `path` durable (its data, not its metadata).
pub fn sync_file(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|f| f.sync_data())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Exclusive lock on a directory: an OS advisory lock (`flock`/`LockFileEx`)
/// on its `lock` file. The operating system releases it when the process
/// exits for any reason (crash, kill, `exit`), so it never goes stale.
pub struct Lock(#[allow(dead_code)] File);

impl Lock {
    pub fn acquire(dir: &Path) -> Result<Lock, String> {
        Self::acquire_named(dir, "lock")
    }

    pub fn acquire_named(dir: &Path, name: &str) -> Result<Lock, String> {
        let p = dir.join(name);
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&p)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        match f.try_lock() {
            Ok(()) => Ok(Lock(f)),
            Err(std::fs::TryLockError::WouldBlock) => Err(format!(
                "{} is in use by another process (lock held on {})",
                dir.display(),
                p.display()
            )),
            Err(std::fs::TryLockError::Error(e)) => Err(format!("{}: {e}", p.display())),
        }
    }
}

/// A fresh, private (0700), randomly named directory for one unit test,
/// inside this crate's own `target/` folder rather than the shared system
/// temp directory.
#[cfg(test)]
pub fn test_dir(name: &str) -> std::path::PathBuf {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/unit-test-tmp");
    fs::create_dir_all(&base).unwrap();
    let r = random32().unwrap();
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    let d = base.join(format!("{name}-{}", crate::bundle::to_hex(&r[..8])));
    b.create(&d).unwrap();
    d
}

/// Free space for this user on the disk that holds `dir`, where the system
/// can say.
pub fn free_bytes(dir: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        let s = rustix::fs::statvfs(dir).ok()?;
        Some(s.f_bavail.saturating_mul(s.f_frsize))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn randomness_is_not_constant() {
        let (a, b) = (random32().unwrap(), random32().unwrap());
        assert_ne!(*a, *b);
        assert_ne!(*a, [0u8; 32]);
    }

    #[test]
    fn read_lines_limits_and_torn_tail() {
        let d = test_dir("lines");
        let f = d.join("x.jsonl");
        std::fs::write(&f, b"abc\nde\nfgh").unwrap();
        let l = read_lines(&f, 3).unwrap();
        assert_eq!(l.lines, vec!["abc", "de"]);
        assert_eq!((l.torn_bytes, l.complete_len), (3, 7));
        assert!(read_lines(&f, 2).is_err()); // "abc" is longer than 2
        assert!(read_lines(&d.join("missing"), 3).unwrap().lines.is_empty());
        assert!(read_lines(&d, 3).is_err()); // a directory is an error, not empty
        std::fs::write(&f, b"ok\n\xff\n").unwrap();
        assert!(read_lines(&f, 9).is_err());
    }

    #[test]
    fn read_secret_is_capped_and_permission_checked() {
        let d = test_dir("secret");
        let f = d.join("s");
        create_secret(&f, &vec![b'a'; 70 * 1024]).unwrap();
        assert_eq!(read_secret(&f).unwrap().len(), 64 * 1024);
        assert!(create_secret(&f, b"x").is_err()); // never overwritten
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
            assert!(read_secret(&f).is_err());
        }
    }

    /// The streaming reader gives the same lines, offsets, torn tail and
    /// errors as reading the whole file.
    #[test]
    fn streamed_lines_match_whole_file_reads() {
        let dir = std::env::temp_dir().join(format!("mnz-lines-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("x.jsonl");
        let cases: Vec<&[u8]> = vec![
            b"",
            b"a\n",
            b"a\nbb\n\nccc\n",
            b"a\nbb\ntorn",
            b"a\n0123456789",      // torn tail longer than the limit
            b"a\n0123456789\nb\n", // complete line longer than the limit
            b"a\n\xff\n",          // not UTF-8
            b"\n\n",
        ];
        for c in cases {
            std::fs::write(&f, c).unwrap();
            let whole = read_lines(&f, 8);
            let mut lines = Vec::new();
            let streamed = for_each_line(&f, 8, |off, l| {
                lines.push((off, l.to_string()));
                Ok(())
            });
            match (whole, streamed) {
                (Ok(w), Ok((complete, torn))) => {
                    assert_eq!(
                        lines.iter().map(|x| x.1.clone()).collect::<Vec<_>>(),
                        w.lines
                    );
                    assert_eq!((complete, torn), (w.complete_len, w.torn_bytes), "{c:?}");
                    for (off, l) in &lines {
                        assert_eq!(&read_line_at(&f, *off, 8).unwrap(), l);
                    }
                }
                (Err(_), Err(_)) => {}
                (w, s) => panic!("{c:?}: {w:?} vs {s:?}"),
            }
        }
        // a missing file is empty
        assert_eq!(
            for_each_line(&dir.join("none"), 8, |_, _| Ok(())),
            Ok((0, 0))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn nothing_is_appended_after_a_half_written_line_or_an_unexpected_one() {
        let p = test_dir("append").join("f");
        append_line(&p, "one").unwrap();
        append_line_at(&p, Some(4), "two").unwrap();
        assert!(append_line_at(&p, Some(4), "three").is_err());
        assert_eq!(fs::read(&p).unwrap(), b"one\ntwo\n");
        fs::write(&p, b"one\nhal").unwrap();
        assert!(append_line(&p, "two").unwrap_err().contains("half-written"));
        assert_eq!(fs::read(&p).unwrap(), b"one\nhal");
    }

    #[test]
    fn line_limits_are_exact_and_errors_name_the_line() {
        let f = test_dir("line-limits").join("x.jsonl");
        let read = |text: &str, max: usize| {
            std::fs::write(&f, text).unwrap();
            let mut got = Vec::new();
            for_each_line_from(&f, 0, max, |at, l| {
                got.push((at, l.to_string()));
                Ok(())
            })
            .map(|end| (got, end))
        };
        let line = |at, l: &str| (at, l.to_string());
        let (got, end) = read("a\n12345678\nb\n", 8).unwrap();
        assert_eq!(got, [line(0, "a"), line(2, "12345678"), line(11, "b")]);
        assert_eq!(end, (13, 0));
        for long in ["123456789", "1234567890", "12345678901"] {
            let e = read(&format!("a\nb\n{long}\nc\n"), 8).unwrap_err();
            assert!(e.contains("line 3: longer than 8 bytes"), "{e}");
        }
        // an incomplete last line is counted whole, also beyond one read
        for n in [1, 9, 10, 11, 200_000] {
            let (_, end) = read(&format!("a\n{}", "x".repeat(n)), 8).unwrap();
            assert_eq!(end, (2, n));
        }
        // one line on its own, by where it starts
        std::fs::write(&f, "a\n12345678\n").unwrap();
        assert_eq!(read_line_at(&f, 2, 8).unwrap(), "12345678");
        assert!(read_line_at(&f, 2, 7).is_err());
    }

    #[test]
    fn a_file_is_empty_only_if_it_is_missing_and_nothing_was_read() {
        let d = test_dir("lines-missing");
        let read = |p: &Path, from| for_each_line_from(p, from, 8, |_, _| Ok(()));
        let none = d.join("none");
        assert_eq!(read(&none, 0), Ok((0, 0)));
        assert!(read(&none, 5).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let f = d.join("x");
            std::fs::write(&f, "a\n").unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
            // (root reads it all the same)
            if File::open(&f).is_err() {
                assert!(read(&f, 0).is_err());
            }
        }
    }
}
