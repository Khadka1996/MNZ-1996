//! Where a store's events are: `events.jsonl`, and the older events that
//! [`Store::archive`](crate::store::Store::archive) moved into finished
//! files under `archive/`.
//!
//! A position (a byte offset) counts from the start of the log as if
//! nothing were archived, so the saved index and every offset in it stay
//! true when events are archived. `archive/archived.json` lists the
//! archived files in order. An archived file may be moved elsewhere: the
//! store works without it, except to read the events in it, to verify the
//! whole log and to open without its saved index; each of these errors
//! names the file to put back.
//!
//! Archiving is safe against a crash at any point: the events after the
//! archived ones are first copied to `events.jsonl.next`, then the list
//! names the new file and says `moving` (the commit point), then
//! `events.jsonl.next` replaces `events.jsonl` and `moving` is cleared.
//! The writer, opening, finishes what the list says and removes an
//! `events.jsonl.next` it does not. A reader that sees `moving` reads
//! `events.jsonl.next` while it is there.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::fsutil::{atomic_write, for_each_line_in, read_line_at, sync_parent};

pub(crate) const LIVE: &str = "events.jsonl";
pub(crate) const NEXT: &str = "events.jsonl.next";
pub(crate) const ARCHIVE: &str = "archive";
pub(crate) const LIST: &str = "archived.json";

/// `archive/archived.json`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct List {
    version: u64,
    segments: Vec<Segment>,
    /// `events.jsonl` is being replaced: `events.jsonl.next`, while it is
    /// there, holds the events after the archived ones
    moving: bool,
}

impl Default for List {
    fn default() -> Self {
        List {
            version: 1,
            segments: Vec::new(),
            moving: false,
        }
    }
}

/// One archived file: events `first..end`, at positions `from..to`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Segment {
    first: u64,
    end: u64,
    from: u64,
    to: u64,
    file: String,
}

impl Segment {
    fn name(first: u64, end: u64) -> String {
        format!("events-{first:012}-{:012}.jsonl", end - 1)
    }

    fn missing(&self) -> String {
        format!(
            "events {} to {} are archived in {ARCHIVE}/{}, which is not there: put it back \
             to read them",
            self.first,
            self.end - 1,
            self.file
        )
    }
}

impl List {
    /// Where `events.jsonl` starts.
    fn base(&self) -> u64 {
        self.segments.last().map_or(0, |s| s.to)
    }

    fn archived(&self) -> u64 {
        self.segments.last().map_or(0, |s| s.end)
    }

    /// Read and check the list (a missing one is empty): the files follow
    /// each other without a gap, and each has the name of its events, so a
    /// changed list can name no file outside `archive/`.
    fn load(dir: &Path) -> Result<List, String> {
        let path = dir.join(ARCHIVE).join(LIST);
        let bad = |why: String| format!("{ARCHIVE}/{LIST}: {why}");
        let text = match std::fs::read(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(List::default()),
            Err(e) => return Err(bad(e.to_string())),
        };
        let l: List = serde_json::from_slice(&text).map_err(|e| bad(e.to_string()))?;
        if l.version != 1 {
            return Err(bad(format!("version {} is not known", l.version)));
        }
        let (mut first, mut from) = (0, 0);
        for s in &l.segments {
            if s.first != first || s.from != from || s.end <= s.first || s.to <= s.from {
                return Err(bad(format!(
                    "{} does not follow the file before it",
                    s.file
                )));
            }
            if s.file != Segment::name(s.first, s.end) {
                return Err(bad(format!("{} is not the name of its events", s.file)));
            }
            (first, from) = (s.end, s.to);
        }
        Ok(l)
    }

    fn save(&self, dir: &Path) -> Result<(), String> {
        let text = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        atomic_write(&dir.join(ARCHIVE).join(LIST), &text, false)
    }
}

/// What tells whether the list was written again since it was read.
type Stamp = Option<(u64, u64, std::time::SystemTime)>;

fn stamp(dir: &Path) -> Stamp {
    let m = std::fs::metadata(dir.join(ARCHIVE).join(LIST)).ok()?;
    #[cfg(unix)]
    let ino = std::os::unix::fs::MetadataExt::ino(&m);
    #[cfg(not(unix))]
    let ino = 0;
    Some((ino, m.len(), m.modified().ok()?))
}

/// A store's events, wherever they are.
pub(crate) struct EventFiles {
    dir: PathBuf,
    list: Mutex<(List, Stamp)>,
}

impl EventFiles {
    pub(crate) fn load(dir: &Path) -> Result<EventFiles, String> {
        let st = stamp(dir);
        Ok(EventFiles {
            dir: dir.to_path_buf(),
            list: Mutex::new((List::load(dir)?, st)),
        })
    }

    /// For the writer, before [`load`](Self::load): finish an archive the
    /// list says was made, or undo one it does not.
    pub(crate) fn recover(dir: &Path) -> Result<(), String> {
        let mut l = List::load(dir)?;
        let next = dir.join(NEXT);
        if l.moving {
            if next.exists() {
                std::fs::rename(&next, dir.join(LIVE))
                    .map_err(|e| format!("{}: {e}", next.display()))?;
                sync_parent(&next);
            }
            l.moving = false;
            l.save(dir)?;
        } else if next.exists() {
            std::fs::remove_file(&next).map_err(|e| format!("{}: {e}", next.display()))?;
        }
        Ok(())
    }

    /// The list as it is now (read again if it was written since).
    fn current(&self) -> Result<(List, Stamp), String> {
        let mut g = self.list.lock().map_err(|_| "poisoned lock")?;
        let st = stamp(&self.dir);
        if st != g.1 {
            *g = (List::load(&self.dir)?, st);
        }
        Ok(g.clone())
    }

    fn changed(&self, st: &Stamp) -> bool {
        stamp(&self.dir) != *st
    }

    /// `events.jsonl` (what only the writer appends to).
    pub(crate) fn live_path(&self) -> PathBuf {
        self.dir.join(LIVE)
    }

    /// The file holding the events after the archived ones, for this list.
    fn live_for(&self, l: &List) -> PathBuf {
        let next = self.dir.join(NEXT);
        if l.moving && next.exists() {
            next
        } else {
            self.live_path()
        }
    }

    /// Where `events.jsonl` starts.
    pub(crate) fn base(&self) -> Result<u64, String> {
        Ok(self.current()?.0.base())
    }

    pub(crate) fn archived(&self) -> Result<u64, String> {
        Ok(self.current()?.0.archived())
    }

    /// Where the events end, as the files are now.
    pub(crate) fn end(&self) -> Result<u64, String> {
        let (l, _) = self.current()?;
        let len = std::fs::metadata(self.live_for(&l)).map_or(0, |m| m.len());
        Ok(l.base() + len)
    }

    /// An error naming the first archived file that is not there.
    pub(crate) fn all_here(&self) -> Result<(), String> {
        let (l, _) = self.current()?;
        match l
            .segments
            .iter()
            .find(|s| !self.dir.join(ARCHIVE).join(&s.file).exists())
        {
            Some(s) => Err(s.missing()),
            None => Ok(()),
        }
    }

    /// The complete line at position `pos`.
    pub(crate) fn read_line_at(&self, pos: u64, max_line: usize) -> Result<String, String> {
        let mut tries = 0;
        loop {
            let (l, st) = self.current()?;
            let got = self.read_with(&l, pos, max_line);
            tries += 1;
            if !self.changed(&st) || tries == 3 {
                return got;
            }
        }
    }

    fn read_with(&self, l: &List, pos: u64, max_line: usize) -> Result<String, String> {
        let base = l.base();
        if pos >= base {
            let got = read_line_at(&self.live_for(l), pos - base, max_line);
            if got.is_err() && l.moving {
                // events.jsonl.next became events.jsonl meanwhile
                return read_line_at(&self.live_path(), pos - base, max_line);
            }
            return got;
        }
        let s = &l.segments[l.segments.partition_point(|s| s.to <= pos)];
        let path = self.dir.join(ARCHIVE).join(&s.file);
        if !path.exists() {
            return Err(s.missing());
        }
        read_line_at(&path, pos - s.from, max_line)
    }

    /// `f(position, line)` for each complete line from position `from` on,
    /// archived files first. Returns where the complete lines end and the
    /// bytes of an incomplete last line after them, as
    /// [`for_each_line_in`].
    pub(crate) fn for_each_from(
        &self,
        from: u64,
        max_line: usize,
        mut f: impl FnMut(u64, &str) -> Result<(), String>,
    ) -> Result<(u64, usize), String> {
        let mut pos = from;
        loop {
            let (l, st) = self.current()?;
            let start = pos;
            for s in l.segments.iter().filter(|s| s.to > start) {
                let path = self.dir.join(ARCHIVE).join(&s.file);
                let file = match File::open(&path) {
                    Ok(file) => file,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(s.missing()),
                    Err(e) => return Err(format!("{}: {e}", path.display())),
                };
                let (end, torn) =
                    for_each_line_in(file, &path, pos - s.from, max_line, |o, line| {
                        f(o + s.from, line)
                    })?;
                if torn != 0 || s.from + end != s.to {
                    return Err(format!(
                        "{ARCHIVE}/{} is not the file that was archived (it was {} bytes)",
                        s.file,
                        s.to - s.from
                    ));
                }
                pos = s.to;
            }
            let base = l.base();
            let path = self.live_for(&l);
            let file = match File::open(&path) {
                Ok(file) => Some(file),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("{}: {e}", path.display())),
            };
            if self.changed(&st) {
                continue; // archived meanwhile: what was opened may not be what the list says
            }
            let Some(file) = file else {
                if pos > base {
                    return Err(format!("{}: shorter than it was", path.display()));
                }
                return Ok((pos, 0));
            };
            let (end, torn) = for_each_line_in(file, &path, pos - base, max_line, |o, line| {
                f(o + base, line)
            })?;
            return Ok((end + base, torn));
        }
    }

    /// Move events `first..end`, which end at position `cut`, into a new
    /// archived file (see the module's notes on crashes). Returns the file
    /// and its length. Only the writer, with no batch open.
    pub(crate) fn archive(&self, first: u64, end: u64, cut: u64) -> Result<(PathBuf, u64), String> {
        let (mut l, _) = self.current()?;
        let base = l.base();
        if l.moving || first != l.archived() || end <= first || cut <= base {
            return Err("internal error: not the events after the archived ones".into());
        }
        let err = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
        let live = self.live_path();
        let mut src = File::open(&live).map_err(|e| err(&live, e))?;
        let len = src.metadata().map_err(|e| err(&live, e))?.len();
        let at = cut - base;
        if at > len {
            return Err("internal error: the archived events are not in events.jsonl".into());
        }
        let mut last = [0u8];
        src.seek(SeekFrom::Start(at - 1))
            .and_then(|_| src.read_exact(&mut last))
            .map_err(|e| err(&live, e))?;
        if last != *b"\n" {
            return Err("internal error: the archived events do not end a line".into());
        }
        let dir = self.dir.join(ARCHIVE);
        std::fs::create_dir_all(&dir).map_err(|e| err(&dir, e))?;
        let name = Segment::name(first, end);
        let file = dir.join(&name);
        let tmp = dir.join(format!("{name}.tmp"));
        copy_range(&mut src, 0, at, &tmp)?;
        std::fs::rename(&tmp, &file).map_err(|e| err(&file, e))?;
        sync_parent(&file);
        let next = self.dir.join(NEXT);
        copy_range(&mut src, at, len - at, &next)?;
        l.segments.push(Segment {
            first,
            end,
            from: base,
            to: cut,
            file: name,
        });
        l.moving = true;
        l.save(&self.dir)?;
        std::fs::rename(&next, &live).map_err(|e| err(&live, e))?;
        sync_parent(&live);
        l.moving = false;
        l.save(&self.dir)?;
        self.current()?;
        Ok((file, at))
    }
}

/// `len` bytes of `src` from `start`, into a new file `to`, synced.
fn copy_range(src: &mut File, start: u64, len: u64, to: &Path) -> Result<(), String> {
    let err = |e: std::io::Error| format!("{}: {e}", to.display());
    src.seek(SeekFrom::Start(start)).map_err(err)?;
    let mut out = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(to)
        .map_err(err)?;
    let copied = std::io::copy(&mut src.take(len), &mut out).map_err(err)?;
    if copied != len {
        return Err(format!("{}: copied {copied} of {len} bytes", to.display()));
    }
    out.flush().and_then(|_| out.sync_all()).map_err(err)
}
