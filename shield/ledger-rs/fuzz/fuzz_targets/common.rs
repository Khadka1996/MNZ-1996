//! A small genuine store to attack, built once per process.
//!
//! Its keys are random, so inputs are edits to it or lines sent to it,
//! never whole files: a saved input works in every process.
use std::fs;
use std::path::PathBuf;
use std::sync::LazyLock;

use mnz1996_ledger::bundle::to_hex;
use mnz1996_ledger::store::{Store, Submission, WireAuth};
use mnz1996_ledger::{agent_public_key, agent_sign, Event};

pub const HOST_SEED: [u8; 32] = [5; 32];

/// Each input rewrites the store: `run.sh` points TMPDIR at memory.
fn base() -> PathBuf {
    std::env::temp_dir().join(format!("mnz-fuzz-{}", std::process::id()))
}

pub fn line(seq: u64, payload: &str, signed: bool) -> String {
    let e = Event {
        version: 1,
        tenant_id: "acme".into(),
        host_id: "web-1".into(),
        seq_no: seq,
        agent_time: 100 + seq,
        ingest_time: 0,
        event_type: "log.line".into(),
        severity: "info".into(),
        payload: payload.into(),
    };
    let auth = signed.then(|| WireAuth {
        epoch: 0,
        sig: to_hex(&agent_sign(&HOST_SEED, &e, 0)),
        mldsa44: None,
    });
    serde_json::to_string(&Submission::from_event(&e, auth)).unwrap()
}

/// The genuine store's files (name, content), in name order.
pub static FILES: LazyLock<Vec<(String, Vec<u8>)>> = LazyLock::new(|| {
    let d = base().join("genuine");
    let _ = fs::remove_dir_all(&d);
    Store::init(&d).unwrap();
    Store::c2sp_init(&d, "example.com/log", None).unwrap();
    let mut s = Store::open(&d, true).unwrap();
    s.register_host("acme", "web-1", &to_hex(&agent_public_key(&HOST_SEED)))
        .unwrap();
    for seq in 0..3 {
        s.submit(&line(seq, "hello", true), true).unwrap();
    }
    s.checkpoint().unwrap();
    for seq in 3..5 {
        s.submit(&line(seq, "world", true), true).unwrap();
    }
    s.submit(&line(9, "forged", false), true).unwrap();
    s.checkpoint().unwrap();
    assert!(s.verify().problems.is_empty());
    drop(s);
    let mut v: Vec<_> = fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path().extension().is_some())
        .map(|e| {
            let name = e.file_name().into_string().unwrap();
            (name, fs::read(e.path()).unwrap())
        })
        .collect();
    v.sort();
    v
});

/// A fresh directory holding `files`.
pub fn lay_out(files: &[(String, Vec<u8>)]) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let d = base().join("case");
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    for (name, content) in files {
        let p = d.join(name);
        fs::write(&p, content).unwrap();
        // key files must be private or the store refuses them
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }
    d
}
