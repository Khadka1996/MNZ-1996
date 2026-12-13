//! A store whose files were edited on disk: the attacker with root on the
//! log server, or a crash at a bad moment.
//!
//! The input is a list of edits to a genuine store's files. Opening must
//! never crash. And if verification then finds no problem, the events the
//! signed checkpoints cover are exactly the genuine ones: an edit may be
//! reported or may be a clean rollback, but never goes unnoticed.
#![no_main]
#[path = "common.rs"]
mod common;

use common::{lay_out, FILES};
use libfuzzer_sys::fuzz_target;
use mnz1996_ledger::store::Store;

type Files = Vec<(String, Vec<u8>)>;

fn edit(files: &mut Files, e: &[u8; 6]) {
    // keys.json is the trust root: whoever rewrites it owns the log
    let editable: Vec<usize> = (0..files.len())
        .filter(|i| files[*i].0.ends_with(".jsonl"))
        .collect();
    let c = &mut files[editable[usize::from(e[0]) % editable.len()]].1;
    if c.is_empty() {
        return;
    }
    let at = usize::from(u16::from_le_bytes([e[2], e[3]])) % c.len();
    let mut lines: Vec<Vec<u8>> = c.split_inclusive(|b| *b == b'\n').map(Vec::from).collect();
    let (i, j) = (
        usize::from(e[2]) % lines.len(),
        usize::from(e[3]) % lines.len(),
    );
    match e[1] % 8 {
        0 => c[at] = e[4],
        1 => c.truncate(at),
        2 => c.insert(at, e[4]),
        3 => drop(c.remove(at)),
        4 => {
            lines.remove(i);
            *c = lines.concat();
        }
        5 => {
            lines.swap(i, j);
            *c = lines.concat();
        }
        6 => {
            let l = lines[i].clone();
            lines.insert(j, l);
            *c = lines.concat();
        }
        // replace the digit at or after `at`: numbers stay valid JSON
        _ => {
            if let Some(d) = c[at..].iter_mut().find(|b| b.is_ascii_digit()) {
                *d = b'0' + e[4] % 10;
            }
        }
    }
}

/// The `event` of each stored line.
fn events(files: &Files) -> Vec<serde_json::Value> {
    let c = &files.iter().find(|(n, _)| n == "events.jsonl").unwrap().1;
    c.split_inclusive(|b| *b == b'\n')
        .filter(|l| l.ends_with(b"\n"))
        .map(|l| serde_json::from_slice::<serde_json::Value>(l).unwrap()["event"].clone())
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let mut files = FILES.clone();
    for e in data.chunks_exact(6).take(8) {
        edit(&mut files, e.try_into().unwrap());
    }
    let d = lay_out(&files);
    let covered = |s: &Store| {
        s.checkpoints()
            .iter()
            .map(|c| c.checkpoint.size as usize)
            .max()
            .unwrap_or(0)
    };
    if let Ok(s) = Store::open(&d, false) {
        if s.verify().problems.is_empty() {
            let n = covered(&s);
            assert_eq!(
                events(&files)[..n],
                events(&FILES)[..n],
                "an edit went unnoticed"
            );
        }
    }
    // opening for writing repairs a torn last line; what it repaired must
    // open again, and repairing must not invent problems
    if let Ok(s) = Store::open(&d, true) {
        let before = s.verify().problems;
        drop(s);
        let again = Store::open(&d, false).expect("a repaired store opens");
        assert_eq!(again.verify().problems, before);
    }
});
