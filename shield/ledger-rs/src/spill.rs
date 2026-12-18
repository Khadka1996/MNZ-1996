//! An append-only list of fixed-size items whose older part can live in a
//! file, so memory holds only the newest [`CHUNK`] or so of them.
//!
//! The file is either the store's own scratch, created in the store's
//! directory and removed from it at once (the open file stays usable, and
//! nothing is left behind after a crash), or one of the writer's saved index
//! files (see `store::Snapshot`), which readers share. A reader reads the
//! saved part of the writer's file and puts what it adds itself in a scratch
//! file of its own, so it never writes to the writer's.
//!
//! Items move to the file a whole chunk at a time. If a write fails (a full
//! disk), the items stay in memory and the next push tries again, so a
//! failure costs memory, never an item.

use std::fs::{File, OpenOptions};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// Items moved to the file together: one C2SP tile of hashes.
pub(crate) const CHUNK: usize = 256;

pub(crate) struct Spill<const N: usize> {
    /// a reader's view of the writer's file: its first `.1` items
    below: Option<(File, usize)>,
    /// where chunks go (`None`: everything stays in memory); item `i` is
    /// at byte `(i - start) * N`
    file: Option<File>,
    start: usize,
    /// items `0..spilled` are in `below` or `file`
    spilled: usize,
    /// items `spilled..`
    tail: Vec<[u8; N]>,
}

impl<const N: usize> Default for Spill<N> {
    fn default() -> Self {
        Self {
            below: None,
            file: None,
            start: 0,
            spilled: 0,
            tail: Vec::new(),
        }
    }
}

impl<const N: usize> Spill<N> {
    /// A list whose full chunks go to a scratch file in `dir`.
    pub(crate) fn on_disk(dir: &Path) -> Result<Self, String> {
        Ok(Self {
            file: Some(scratch_file(dir)?),
            ..Self::default()
        })
    }

    #[cfg(feature = "tools")]
    /// An empty list kept in a new file at `path`. A file there before is
    /// removed first, not emptied: a reader that has it open keeps reading
    /// what it read before.
    pub(crate) fn create(path: &Path) -> Result<Self, String> {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}: {e}", path.display()))
            }
            _ => {}
        }
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self {
            file: Some(f),
            ..Self::default()
        })
    }

    #[cfg(feature = "tools")]
    /// The first `len` items of the file at `path`, as saved by
    /// [`Spill::save`]. With `write`, the list goes on in that file (and
    /// anything after them is cut off); without, the file is only read and
    /// new chunks go to a scratch file in `scratch`.
    pub(crate) fn restore(
        path: &Path,
        len: usize,
        write: bool,
        scratch: &Path,
    ) -> Result<Self, String> {
        let err = |e: std::io::Error| format!("{}: {e}", path.display());
        let f = OpenOptions::new()
            .read(true)
            .write(write)
            .open(path)
            .map_err(err)?;
        let bytes = (len as u64)
            .checked_mul(N as u64)
            .ok_or("index too large")?;
        if f.metadata().map_err(err)?.len() < bytes {
            return Err(format!("{} is shorter than saved", path.display()));
        }
        let floor = len / CHUNK * CHUNK;
        let mut tail = vec![0u8; (len - floor) * N];
        read_at(&f, &mut tail, (floor * N) as u64).map_err(err)?;
        let tail = tail.as_chunks::<N>().0.to_vec();
        if write {
            f.set_len(bytes).map_err(err)?;
            Ok(Self {
                file: Some(f),
                spilled: floor,
                tail,
                ..Self::default()
            })
        } else {
            Ok(Self {
                below: Some((f, floor)),
                file: scratch_file(scratch).ok(),
                start: floor,
                spilled: floor,
                tail,
            })
        }
    }

    #[cfg(feature = "tools")]
    /// Write every item to the writer's file (the unfinished chunk too, at
    /// its place) and sync it; returns how many there are. The items stay
    /// in memory as they were.
    pub(crate) fn save(&self) -> Result<usize, String> {
        let f = match (&self.below, &self.file) {
            (None, Some(f)) if self.start == 0 => f,
            _ => return Err("not a writer's index file".into()),
        };
        let io = |e: std::io::Error| format!("saving the index: {e}");
        write_at(f, &self.tail.concat(), (self.spilled * N) as u64).map_err(io)?;
        f.sync_data().map_err(io)?;
        Ok(self.len())
    }

    pub(crate) fn len(&self) -> usize {
        self.spilled + self.tail.len()
    }

    /// How many of the first items are in a file (a multiple of CHUNK).
    pub(crate) fn spilled(&self) -> usize {
        self.spilled
    }

    /// Items held in memory.
    pub(crate) fn held(&self) -> usize {
        self.tail.len()
    }

    /// Every item, if none is in a file.
    pub(crate) fn in_memory(&self) -> Option<&[[u8; N]]> {
        (self.spilled == 0).then_some(self.tail.as_slice())
    }

    /// Item `i`, if it is in memory.
    pub(crate) fn held_item(&self, i: usize) -> Option<&[u8; N]> {
        i.checked_sub(self.spilled).and_then(|j| self.tail.get(j))
    }

    /// Append, without moving anything to the file (see [`Spill::spill`]).
    pub(crate) fn push(&mut self, item: [u8; N]) {
        self.tail.push(item);
    }

    /// Move every full chunk of the tail to the file. Returns how many
    /// items moved; on a failed write they stay in memory.
    pub(crate) fn spill(&mut self) -> usize {
        let Some(f) = &self.file else { return 0 };
        let mut moved = 0;
        while self.tail.len() - moved >= CHUNK {
            let bytes = self.tail[moved..moved + CHUNK].concat();
            let at = ((self.spilled + moved - self.start) * N) as u64;
            if write_at(f, &bytes, at).is_err() {
                break;
            }
            moved += CHUNK;
        }
        if moved > 0 {
            self.tail.drain(..moved);
            self.spilled += moved;
        }
        moved
    }

    /// Item `i`.
    pub(crate) fn get(&self, i: usize) -> Result<[u8; N], String> {
        Ok(self.read(i, i + 1)?[0])
    }

    /// Items `lo..hi`.
    pub(crate) fn read(&self, lo: usize, hi: usize) -> Result<Vec<[u8; N]>, String> {
        if lo > hi || hi > self.len() {
            return Err(format!("items {lo}..{hi} of {}", self.len()));
        }
        let io = |e: std::io::Error| format!("reading the store's index: {e}");
        let mut out = Vec::with_capacity(hi - lo);
        let mut from_file = |f: &File, a: usize, b: usize, skip: usize| -> Result<(), String> {
            if a < b {
                let mut bytes = vec![0u8; (b - a) * N];
                read_at(f, &mut bytes, ((a - skip) * N) as u64).map_err(io)?;
                out.extend_from_slice(bytes.as_chunks::<N>().0);
            }
            Ok(())
        };
        let below = self.below.as_ref().map_or(0, |b| b.1);
        if let Some((f, n)) = &self.below {
            from_file(f, lo, hi.min(*n), 0)?;
        }
        let (a, b) = (lo.max(below), hi.min(self.spilled));
        if a < b {
            let f = self.file.as_ref().ok_or("no index file")?;
            from_file(f, a, b, self.start)?;
        }
        let from = lo.max(self.spilled) - self.spilled;
        out.extend_from_slice(&self.tail[from..hi - self.spilled.min(hi)]);
        Ok(out)
    }
}

/// A new file in `dir`, already removed from it. Only its owner may read
/// or write it (the directory may be the system's shared temporary one),
/// and it is created new, never through a name someone else placed.
fn scratch_file(dir: &Path) -> Result<File, String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..1000 {
        let path = dir.join(format!(
            ".mnz-scratch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut o = OpenOptions::new();
        o.read(true).write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        match o.open(&path) {
            Ok(f) => {
                std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                return Ok(f);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Err(format!(
        "{}: no free name for a scratch file",
        dir.display()
    ))
}

#[cfg(unix)]
pub(crate) fn write_at(f: &File, buf: &[u8], at: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(f, buf, at)
}

#[cfg(unix)]
fn read_at(f: &File, buf: &mut [u8], at: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(f, buf, at)
}

#[cfg(windows)]
pub(crate) fn write_at(f: &File, mut buf: &[u8], mut at: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match f.seek_write(buf, at)? {
            0 => return Err(std::io::ErrorKind::WriteZero.into()),
            n => (buf, at) = (&buf[n..], at + n as u64),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn read_at(f: &File, mut buf: &mut [u8], mut at: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match f.seek_read(buf, at)? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => (buf, at) = (&mut buf[n..], at + n as u64),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(i: usize) -> [u8; 8] {
        (i as u64).to_be_bytes()
    }

    #[test]
    fn reads_across_the_file_and_memory() {
        let dir = std::env::temp_dir().join(format!("mnz-spill-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = Spill::<8>::on_disk(&dir).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = s
                .file
                .as_ref()
                .unwrap()
                .metadata()
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{mode:o}");
        }
        let n = 2 * CHUNK + 10;
        for i in 0..n {
            s.push(item(i));
            s.spill();
        }
        assert_eq!((s.len(), s.spilled(), s.held()), (n, 2 * CHUNK, 10));
        assert!(s.in_memory().is_none());
        let all: Vec<_> = (0..n).map(item).collect();
        assert_eq!(s.read(0, n).unwrap(), all);
        assert_eq!(
            s.read(CHUNK - 1, 2 * CHUNK + 3).unwrap(),
            all[CHUNK - 1..2 * CHUNK + 3]
        );
        assert_eq!(s.read(5, 5).unwrap(), Vec::<[u8; 8]>::new());
        assert_eq!(s.get(n - 1).unwrap(), item(n - 1));
        assert_eq!(s.get(3).unwrap(), item(3));
        assert!(s.read(0, n + 1).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "tools")]
    /// What the writer saved is restored whole; a reader shares the file
    /// without writing to it, and the writer can go on after it.
    #[test]
    fn saved_lists_are_restored_for_the_writer_and_readers() {
        let dir = std::env::temp_dir().join(format!("mnz-spill-save-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("list");
        let mut w = Spill::<8>::create(&path).unwrap();
        let n = 2 * CHUNK + 10;
        for i in 0..n {
            w.push(item(i));
            w.spill();
        }
        assert_eq!(w.save().unwrap(), n);
        // more after the save, never saved
        for i in n..n + 300 {
            w.push(item(i));
            w.spill();
        }
        drop(w);
        let all: Vec<_> = (0..n + 400).map(item).collect();

        let before = std::fs::read(&path).unwrap();
        let mut r = Spill::<8>::restore(&path, n, false, &dir).unwrap();
        assert_eq!(r.read(0, n).unwrap(), all[..n]);
        for i in n..n + 400 {
            r.push(item(i));
            r.spill();
        }
        assert_eq!(r.read(0, n + 400).unwrap(), all);
        assert_eq!(std::fs::read(&path).unwrap(), before, "a reader wrote");
        assert!(r.save().is_err());

        let mut w = Spill::<8>::restore(&path, n, true, &dir).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), (n * 8) as u64);
        for i in n..n + 400 {
            w.push(item(i));
            w.spill();
        }
        assert_eq!(w.read(0, n + 400).unwrap(), all);
        assert_eq!(
            r.read(0, n + 400).unwrap(),
            all,
            "the reader still reads its own"
        );
        assert!(Spill::<8>::restore(&path, 10 * CHUNK, false, &dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn in_memory_keeps_everything() {
        let mut s = Spill::<8>::default();
        for i in 0..1000 {
            s.push(item(i));
            assert_eq!(s.spill(), 0);
        }
        assert_eq!(s.in_memory().unwrap().len(), 1000);
        assert_eq!(s.get(999).unwrap(), item(999));
    }
}
