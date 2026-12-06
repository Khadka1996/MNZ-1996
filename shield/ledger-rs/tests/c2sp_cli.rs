//! C2SP interop through the real binaries: a log gets a C2SP identity,
//! signs C2SP checkpoints with every checkpoint, publishes tlog-tiles, and
//! `mnz-verify c2sp` checks what was published. Every tampering or
//! misuse must fail with the documented exit code.
#![cfg(feature = "tools")]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");
const VERIFY: &str = env!("CARGO_BIN_EXE_mnz-verify");

fn tmp(name: &str) -> PathBuf {
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("c2sp-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn run(bin: &str, args: &[&str], stdin: Option<&str>) -> Output {
    let mut c = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(s) = stdin {
        let _ = c.stdin.take().unwrap().write_all(s.as_bytes());
    }
    drop(c.stdin.take());
    c.wait_with_output().unwrap()
}

fn ok(bin: &str, args: &[&str], stdin: Option<&str>) -> String {
    let o = run(bin, args, stdin);
    assert!(
        o.status.success(),
        "{bin} {args:?} failed: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn events(from: u64, to: u64) -> String {
    (from..to)
        .map(|i| {
            format!(
                "{{\"version\":1,\"tenant_id\":\"acme\",\"host_id\":\"h1\",\"seq_no\":{i},\
                 \"agent_time\":{i},\"type\":\"log.line\",\"severity\":\"info\",\"payload\":\"event {i}\"}}\n"
            )
        })
        .collect()
}

#[test]
fn a_log_is_published_and_verified_as_c2sp() {
    let d = tmp("e2e");
    let store = d.join("store");
    let www = d.join("www");
    let s = store.to_str().unwrap();
    ok(LEDGER, &["init", "--store", s], None);
    // an origin with a space is refused, nothing created
    let o = run(
        LEDGER,
        &["c2sp-init", "--store", s, "--origin", "bad origin"],
        None,
    );
    assert_eq!(code(&o), 1);
    let vkeys = ok(
        LEDGER,
        &["c2sp-init", "--store", s, "--origin", "test.example/log"],
        None,
    );
    let vkeys: Vec<&str> = vkeys.lines().collect();
    assert_eq!(vkeys.len(), 2);
    assert_eq!(
        ok(LEDGER, &["c2sp-vkeys", "--store", s], None)
            .lines()
            .collect::<Vec<_>>(),
        vkeys
    );
    // a second identity is refused
    let o = run(
        LEDGER,
        &["c2sp-init", "--store", s, "--origin", "other.example/log"],
        None,
    );
    assert_eq!(code(&o), 1);
    // nothing to publish before the first checkpoint
    let o = run(
        LEDGER,
        &["c2sp-export", "--store", s, "--out", www.to_str().unwrap()],
        None,
    );
    assert_eq!(code(&o), 1);

    // 300 events, checkpoint every 100: crosses a full tile (256)
    ok(
        LEDGER,
        &["append", "--store", s, "--checkpoint-every", "100"],
        Some(&events(0, 300)),
    );
    ok(
        LEDGER,
        &["c2sp-export", "--store", s, "--out", www.to_str().unwrap()],
        None,
    );
    for f in [
        "checkpoint",
        "tile/0/000",
        "tile/0/001.p/44",
        "tile/entries/000",
        "tile/entries/001.p/44",
        "tile/1/000.p/1",
    ] {
        assert!(www.join(f).is_file(), "{f} missing");
    }
    let note = ok(LEDGER, &["c2sp-checkpoint", "--store", s], None);
    assert_eq!(fs::read_to_string(www.join("checkpoint")).unwrap(), note);
    assert!(note.starts_with("test.example/log\n300\n"));

    let cp = www.join("checkpoint");
    let cp = cp.to_str().unwrap();
    let verify = |args: &[&str], stdin: Option<&str>| {
        let mut a = vec!["c2sp"];
        a.extend_from_slice(args);
        run(VERIFY, &a, stdin)
    };
    // both keys, either key alone
    assert_eq!(
        code(&verify(&[cp, "--vkey", vkeys[0], "--vkey", vkeys[1]], None)),
        0
    );
    assert_eq!(code(&verify(&[cp, "--vkey", vkeys[0]], None)), 0);
    assert_eq!(code(&verify(&["-", "--vkey", vkeys[1]], Some(&note))), 0);
    // a quorum of 1 of 2 given keys
    assert_eq!(
        code(&verify(
            &[cp, "--vkey", vkeys[0], "--vkey", vkeys[1], "--quorum", "1"],
            None
        )),
        0
    );
    // edited size or root: refused
    for bad in [
        note.replacen("\n300\n", "\n299\n", 1),
        note.replacen("test.example/log\n", "test.example/lag\n", 1),
    ] {
        assert_eq!(code(&verify(&["-", "--vkey", vkeys[0]], Some(&bad))), 1);
        assert_eq!(code(&verify(&["-", "--vkey", vkeys[1]], Some(&bad))), 1);
    }
    // keys of another log: no verifiable signature
    let other = d.join("other");
    let os = other.to_str().unwrap();
    ok(LEDGER, &["init", "--store", os], None);
    let ovk = ok(
        LEDGER,
        &["c2sp-init", "--store", os, "--origin", "test.example/log"],
        None,
    );
    let ovk: Vec<&str> = ovk.lines().collect();
    assert_eq!(
        code(&verify(&[cp, "--vkey", ovk[0], "--vkey", ovk[1]], None)),
        1
    );
    // that other log cannot overwrite the published directory
    ok(
        LEDGER,
        &["append", "--store", os, "--checkpoint-every", "1"],
        Some(&events(0, 1)),
    );
    let o = run(
        LEDGER,
        &["c2sp-export", "--store", os, "--out", www.to_str().unwrap()],
        None,
    );
    assert_eq!(code(&o), 1);
    assert_eq!(fs::read_to_string(www.join("checkpoint")).unwrap(), note);
    // usage errors
    assert_eq!(code(&verify(&[cp], None)), 2);
    assert_eq!(code(&verify(&[cp, "--vkey", "not-a-vkey"], None)), 2);
    assert_eq!(
        code(&verify(&[cp, "--vkey", vkeys[0], "--quorum", "2"], None)),
        2
    );
    assert_eq!(
        code(&verify(&[cp, "--vkey", vkeys[0], "--quorum", "0"], None)),
        2
    );

    // the log grows; the export adds to the published directory
    ok(
        LEDGER,
        &["append", "--store", s, "--checkpoint-every", "100"],
        Some(&events(300, 520)),
    );
    ok(
        LEDGER,
        &["c2sp-export", "--store", s, "--out", www.to_str().unwrap()],
        None,
    );
    assert!(www.join("tile/0/001").is_file() && www.join("tile/0/002.p/8").is_file());
    assert!(fs::read_to_string(www.join("checkpoint"))
        .unwrap()
        .starts_with("test.example/log\n520\n"));
    ok(LEDGER, &["verify-store", "--store", s], None);
}
