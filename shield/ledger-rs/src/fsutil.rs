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
pub struct Lines {
    pub lines: Vec<String>,
    pub torn_bytes: usize,
    pub complete_len: u64,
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

/// Append one line (one write call) and fsync it before returning.
pub fn append_line(path: &Path, line: &str) -> Result<(), String> {
    if line.contains('\n') {
        return Err("internal error: line contains a newline".into());
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut buf = Vec::with_capacity(line.len() + 1);
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    f.write_all(&buf)
        .and_then(|_| f.sync_data())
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
}
