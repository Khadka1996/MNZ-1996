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
//!
//! An archived file may be compressed (gzip, `NAME.gz`): a copy is made
//! beside it and decompressed again to check it holds the same bytes
//! ([`prepare_compressed`], which needs no lock); the writer checks it
//! again, then the list names `NAME.gz` (the commit point), then the
//! original is removed. The writer, opening, removes an original whose
//! compressed copy the list names. A compressed file is never read past
//! the length its events had, so a swollen one cannot fill memory or disk.
//! It is compressed in blocks ([`BLOCK`] bytes of events each, one gzip
//! member each, which `zcat` reads as one file), and the list says where
//! each block starts, so reading one event decompresses at most its block
//! and its line, never the whole file. Nothing may follow the last block.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::fsutil::{
    atomic_write, for_each_line_in, for_each_line_of, read_line_at, read_line_of, sync_parent, Lock,
};

pub(crate) const LIVE: &str = "events.jsonl";
pub(crate) const NEXT: &str = "events.jsonl.next";
pub(crate) const ARCHIVE: &str = "archive";
pub(crate) const LIST: &str = "archived.json";
/// The extension of a compressed archived file.
const GZ: &str = ".gz";
/// Bytes of events in each compressed block.
const BLOCK: u64 = if cfg!(test) { 4096 } else { 256 << 10 };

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

/// An archived file open to read: its path and its events' bytes.
type Opened = (PathBuf, Box<dyn Read>);

/// One archived file: events `first..end`, at positions `from..to`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Segment {
    first: u64,
    end: u64,
    from: u64,
    to: u64,
    file: String,
    /// Compressed: where each block starts in the file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    blocks: Vec<u64>,
}

impl Segment {
    fn name(first: u64, end: u64) -> String {
        format!("events-{first:012}-{:012}.jsonl", end - 1)
    }

    fn compressed(&self) -> bool {
        self.file.ends_with(GZ)
    }

    fn len(&self) -> u64 {
        self.to - self.from
    }

    fn not_archived(&self) -> String {
        format!(
            "{ARCHIVE}/{} is not the file that was archived (it was {} bytes)",
            self.file,
            self.len()
        )
    }

    /// The file, ready to read at byte `at` of its events: decompressed if
    /// it is compressed, and then never past the events' length (and one
    /// byte, to tell a longer file). `Ok(None)` if it is not there.
    fn open_at(&self, dir: &Path, at: u64) -> Result<Option<Opened>, String> {
        let path = dir.join(ARCHIVE).join(&self.file);
        let err = |e: std::io::Error| format!("{}: {e}", path.display());
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(err(e)),
        };
        if !self.compressed() {
            if at > 0 {
                file.seek(SeekFrom::Start(at)).map_err(err)?;
            }
            return Ok(Some((path, Box::new(file))));
        }
        // from the block `at` is in; List::load checked the table fits
        let k = (at / BLOCK).min(self.blocks.len() as u64 - 1) as usize;
        file.seek(SeekFrom::Start(self.blocks[k])).map_err(err)?;
        let mut r = Blocks {
            seg: self.clone(),
            k,
            file: Some(std::io::BufReader::new(file)),
            member: None,
            left: 0,
        };
        // a shorter file then reads as nothing, which callers refuse
        std::io::copy(
            &mut r.by_ref().take(at - k as u64 * BLOCK),
            &mut std::io::sink(),
        )
        .map_err(err)?;
        Ok(Some((path, Box::new(r))))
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

/// A compressed archived file's events, read from the start of block `k`:
/// each block one gzip member of exactly its length, ending where the list
/// says the next block starts, and nothing after the last. So every read,
/// in order or not, sees the same bytes, or an error.
struct Blocks {
    seg: Segment,
    /// the next block to start
    k: usize,
    file: Option<std::io::BufReader<File>>,
    member: Option<flate2::bufread::GzDecoder<std::io::BufReader<File>>>,
    /// bytes of the current block still to read
    left: u64,
}

impl Blocks {
    fn bad(&self) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::InvalidData, self.seg.not_archived())
    }

    /// Close the current member: it must end here, and the next block (or
    /// the end of the file) must start here.
    fn end_member(&mut self) -> std::io::Result<()> {
        use std::io::BufRead;
        let Some(mut m) = self.member.take() else {
            return Ok(());
        };
        if m.read(&mut [0u8])? != 0 {
            return Err(self.bad());
        }
        let mut f = m.into_inner();
        let here = f.stream_position()?;
        let fits = match self.seg.blocks.get(self.k) {
            Some(&next) => next == here,
            None => f.fill_buf()?.is_empty(),
        };
        if !fits {
            return Err(self.bad());
        }
        self.file = Some(f);
        Ok(())
    }
}

impl Read for Blocks {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            self.end_member()?;
            if self.k == self.seg.blocks.len() {
                return Ok(0);
            }
            let f = self.file.take().ok_or_else(|| self.bad())?;
            self.left = BLOCK.min(self.seg.len() - self.k as u64 * BLOCK);
            self.member = Some(flate2::bufread::GzDecoder::new(f));
            self.k += 1;
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = match self.member.as_mut() {
            Some(m) => m.read(&mut buf[..want])?,
            None => return Err(self.bad()),
        };
        if n == 0 {
            return Err(self.bad()); // the block is shorter
        }
        self.left -= n as u64;
        Ok(n)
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
            let name = Segment::name(s.first, s.end);
            if s.file != name && s.file != format!("{name}{GZ}") {
                return Err(bad(format!("{} is not the name of its events", s.file)));
            }
            let blocks_fit = if s.compressed() {
                s.blocks.len() as u64 == s.len().div_ceil(BLOCK)
                    && s.blocks.first() == Some(&0)
                    && s.blocks.windows(2).all(|w| w[0] < w[1])
            } else {
                s.blocks.is_empty()
            };
            if !blocks_fit {
                return Err(bad(format!("{}: the blocks do not fit its events", s.file)));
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
        // compressed, the original not yet removed
        for s in l.segments.iter().filter(|s| s.compressed()) {
            let gz = dir.join(ARCHIVE).join(&s.file);
            let original = gz.with_extension("");
            // only while the copy holds the same events: else keep both
            let same = || {
                let mut src = File::open(&original).ok()?;
                blocks_of(&mut src, &original, &gz).ok().flatten()
            };
            if gz.exists() && original.exists() && same().as_ref() == Some(&s.blocks) {
                std::fs::remove_file(&original)
                    .map_err(|e| format!("{}: {e}", original.display()))?;
                sync_parent(&original);
            }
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
        match s.open_at(&self.dir, pos - s.from)? {
            Some((path, r)) => read_line_of(r, &path, pos - s.from, max_line),
            None => Err(s.missing()),
        }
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
        'list: loop {
            let (l, st) = self.current()?;
            let start = pos;
            for s in l.segments.iter().filter(|s| s.to > start) {
                let Some((path, r)) = s.open_at(&self.dir, pos - s.from)? else {
                    if self.changed(&st) {
                        continue 'list; // compressed meanwhile
                    }
                    return Err(s.missing());
                };
                let (end, torn) = for_each_line_of(r, &path, pos - s.from, max_line, |o, line| {
                    f(o + s.from, line)
                })?;
                if torn != 0 || s.from + end != s.to {
                    return Err(s.not_archived());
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
                continue 'list; // archived meanwhile: what was opened may not be what the list says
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
            blocks: Vec::new(),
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

impl EventFiles {
    /// Put the compressed copies [`prepare_compressed`] made in the place of
    /// their originals, each checked again first (see the module's notes on
    /// crashes). Returns how many, and their bytes before and after. Only
    /// the writer.
    pub(crate) fn commit_compressed(&self) -> Result<(usize, u64, u64), String> {
        let (mut l, _) = self.current()?;
        if l.moving {
            return Err("internal error: an archive is not finished".into());
        }
        let dir = self.dir.join(ARCHIVE);
        let (mut files, mut before, mut after) = (0, 0, 0);
        for i in 0..l.segments.len() {
            let s = &l.segments[i];
            let original = dir.join(&s.file);
            let gz = dir.join(format!("{}{GZ}", s.file));
            if s.compressed() || !gz.exists() || !original.exists() {
                continue;
            }
            let mut src =
                File::open(&original).map_err(|e| format!("{}: {e}", original.display()))?;
            let Some(blocks) = blocks_of(&mut src, &original, &gz)? else {
                return Err(format!(
                    "{}: not the same as {}: run compress-archive again",
                    gz.display(),
                    original.display()
                ));
            };
            before += s.len();
            after += std::fs::metadata(&gz)
                .map_err(|e| format!("{}: {e}", gz.display()))?
                .len();
            l.segments[i].file.push_str(GZ);
            l.segments[i].blocks = blocks;
            l.save(&self.dir)?;
            std::fs::remove_file(&original).map_err(|e| format!("{}: {e}", original.display()))?;
            sync_parent(&original);
            files += 1;
        }
        self.current()?;
        Ok((files, before, after))
    }
}

/// Make a compressed copy of each archived file not yet compressed, beside
/// it, and check it decompresses to the same bytes: `NAME.gz`, through
/// `NAME.gz.tmp` (one left by a run cut short is removed). A copy already
/// there is checked and made again if it is not the same. Changes nothing a
/// reader or the writer uses; two runs at once are refused. Returns how many
/// are ready for [`EventFiles::commit_compressed`].
pub(crate) fn prepare_compressed(dir: &Path) -> Result<usize, String> {
    let l = List::load(dir)?;
    if l.segments.iter().all(Segment::compressed) {
        return Ok(0);
    }
    let _lock = Lock::acquire_named(dir, "compress.lock")?;
    let adir = dir.join(ARCHIVE);
    let mut ready = 0;
    for s in l.segments.iter().filter(|s| !s.compressed()) {
        let original = adir.join(&s.file);
        let gz = adir.join(format!("{}{GZ}", s.file));
        let tmp = adir.join(format!("{}{GZ}.tmp", s.file));
        let err = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
        if tmp.exists() {
            std::fs::remove_file(&tmp).map_err(|e| err(&tmp, e))?;
        }
        let mut src = match File::open(&original) {
            Ok(f) => f,
            // moved elsewhere, or compressed meanwhile
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(err(&original, e)),
        };
        if gz.exists() && blocks_of(&mut src, &original, &gz)?.is_some() {
            ready += 1;
            continue;
        }
        src.seek(SeekFrom::Start(0))
            .map_err(|e| err(&original, e))?;
        let out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| err(&tmp, e))?;
        let perms = src.metadata().map_err(|e| err(&original, e))?.permissions();
        out.set_permissions(perms).map_err(|e| err(&tmp, e))?;
        let mut out = std::io::BufWriter::new(out);
        let mut buf = vec![0u8; BLOCK as usize];
        loop {
            let n = read_full(&mut src, &mut buf).map_err(|e| err(&original, e))?;
            if n == 0 {
                break;
            }
            // (an encoder writes a member even when dropped unused)
            let mut z = flate2::write::GzEncoder::new(&mut out, flate2::Compression::default());
            z.write_all(&buf[..n])
                .and_then(|_| z.finish().map(drop))
                .map_err(|e| err(&tmp, e))?;
        }
        let out = out.into_inner().map_err(|e| err(&tmp, e.into_error()))?;
        out.sync_all().map_err(|e| err(&tmp, e))?;
        drop(out);
        if blocks_of(&mut src, &original, &tmp)?.is_none() {
            return Err(format!(
                "{}: the compressed copy did not decompress to the same bytes",
                tmp.display()
            ));
        }
        std::fs::rename(&tmp, &gz).map_err(|e| err(&gz, e))?;
        sync_parent(&gz);
        ready += 1;
    }
    Ok(ready)
}

/// Where each block starts in `gz`, if it holds exactly the bytes of `src`
/// (read from its start) as [`BLOCK`]-byte blocks, one gzip member each,
/// and nothing after them. Never decompresses more than a block and one
/// byte at a time.
fn blocks_of(src: &mut File, path: &Path, gz: &Path) -> Result<Option<Vec<u64>>, String> {
    use std::io::BufRead;
    let err = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
    src.seek(SeekFrom::Start(0)).map_err(|e| err(path, e))?;
    let mut z = std::io::BufReader::new(File::open(gz).map_err(|e| err(gz, e))?);
    let (mut a, mut b) = (vec![0u8; BLOCK as usize], vec![0u8; BLOCK as usize + 1]);
    let mut blocks = Vec::new();
    loop {
        let n = read_full(src, &mut a).map_err(|e| err(path, e))?;
        if n == 0 {
            // nothing may follow the last block
            let end = z.fill_buf().map_err(|e| err(gz, e))?.is_empty();
            return Ok((end && !blocks.is_empty()).then_some(blocks));
        }
        blocks.push(z.stream_position().map_err(|e| err(gz, e))?);
        // one member, decoded to its end (its checksum checked)
        let m = match read_full(
            &mut flate2::bufread::GzDecoder::new(&mut z),
            &mut b[..n + 1],
        ) {
            Ok(m) => m,
            Err(_) => return Ok(None), // not gzip, or damaged
        };
        if a[..n] != b[..m] {
            return Ok(None);
        }
    }
}

/// Read until `buf` is full or the end.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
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
