//! Everything C2SP that is parsed from the network or a file: notes,
//! checkpoints, verifier keys, witness requests and witness responses.
//!
//! The formats are canonical: whatever parses must encode back to exactly
//! the same bytes, or two parties could read one signed text differently.
//! And only checkpoints the log signed may open under the log's keys.
#![no_main]
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use mnz1996_ledger::c2sp::{self, Checkpoint, LogSigner, Note, Vkey};
use mnz1996_ledger::tlog_witness::{cosigned_note, parse_size_conflict, AddCheckpoint};
use mnz1996_ledger::SeedSigner;

/// The log of the seed files: its keys and the only checkpoint it signed.
static LOG: LazyLock<([Vkey; 2], String)> = LazyLock::new(|| {
    let s = LogSigner::new(
        "example.com/log",
        Box::new(SeedSigner::new(&[1; 32])),
        &[2; 32],
    );
    let s = s.unwrap();
    let root = c2sp::merkle_root(&[c2sp::leaf_hash(b"a"), c2sp::leaf_hash(b"b")]);
    let note = s.sign(2, root, 1_700_000_000).unwrap();
    (s.vkeys(), note)
});

fuzz_target!(|data: &[u8]| {
    let (vkeys, genuine) = &*LOG;
    if let Ok(n) = Note::parse(data) {
        assert_eq!(n.encode().as_bytes(), data, "note is not canonical");
        if let Ok(cp) = Checkpoint::parse_text(&n.text) {
            assert_eq!(cp.text(), n.text, "checkpoint is not canonical");
        }
    }
    if let Ok(a) = AddCheckpoint::parse(data) {
        assert_eq!(a.encode(), data, "add-checkpoint is not canonical");
    }
    if let Ok((cp, verified)) = c2sp::open_checkpoint(data, vkeys) {
        assert!(!verified.is_empty());
        assert!(
            genuine.starts_with(&format!("{}\n", cp.text())),
            "opened a checkpoint the log never signed"
        );
    }
    let _ = c2sp::open_note(data, vkeys);
    let _ = cosigned_note(genuine, data, vkeys);
    let _ = parse_size_conflict(Some("text/x.tlog.size"), data);
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(v) = Vkey::parse(s) {
            assert_eq!(v.encode(), s, "vkey is not canonical");
        }
        if let Ok(b) = c2sp::unb64(s) {
            assert_eq!(c2sp::b64(&b), s, "base64 is not canonical");
        }
        let _ = Checkpoint::parse_text(s);
    }
});
