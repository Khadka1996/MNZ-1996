//! End-to-end tests of the real `mnz-verify` binary on hostile input.
//! Exit codes: 0 = verified, 1 = not verified, 2 = usage/input error.
//! 101 (a Rust panic) must never happen.
#![cfg(feature = "bundle")]

use std::io::Write;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_mnz-verify");

fn run(args: &[std::ffi::OsString], stdin: &[u8]) -> i32 {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mnz-verify");
    // the verifier may stop reading early (input cap) — ignore broken pipes
    let _ = child.stdin.take().unwrap().write_all(stdin);
    child.wait().unwrap().code().expect("exited by signal")
}

fn os(s: &str) -> std::ffi::OsString {
    s.into()
}

fn sample(tamper: bool) -> Vec<u8> {
    let mut c = Command::new(BIN);
    c.arg("sample");
    if tamper {
        c.arg("--tamper");
    }
    c.output().unwrap().stdout
}

/// `verify - --trust FILE` with the sample log's trust policy.
fn verify_args() -> Vec<std::ffi::OsString> {
    // one file per call: tests run in parallel and must not share it
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let f = std::env::temp_dir().join(format!("mnz-cli-trust-{}-{n}.json", std::process::id()));
    let policy = Command::new(BIN)
        .arg("sample-trust")
        .output()
        .unwrap()
        .stdout;
    std::fs::write(&f, policy).unwrap();
    vec![os("verify"), os("-"), os("--trust"), f.into_os_string()]
}

#[test]
fn genuine_verifies_and_tampered_fails() {
    let v = verify_args();
    assert_eq!(run(&v, &sample(false)), 0);
    assert_eq!(run(&v, &sample(true)), 1);
    // without a trust policy the verifier refuses to judge (usage error)
    assert_eq!(run(&[os("verify"), os("-")], &sample(false)), 2);
}

#[test]
fn hostile_inputs_exit_cleanly_never_panic() {
    let cases: Vec<(&str, Vec<u8>, i32)> = vec![
        ("empty", vec![], 1),
        ("not json", b"hello".to_vec(), 1),
        ("non-UTF-8 bytes", vec![0xff, 0xfe, b'{', b'}'], 2),
        ("deep nesting", vec![b'['; 100_000], 1),
        // RUSTSEC-2026-0650: serde_json could overflow the stack parsing a
        // Value from hostile input (fixed in 1.0.157)
        ("deep object nesting", b"{\"a\":".repeat(100_000), 1),
        (
            "deep nesting inside a field",
            {
                let mut b = b"{\"bundle_version\":".to_vec();
                b.extend(b"[".repeat(100_000));
                b
            },
            1,
        ),
        ("oversized (17 MB)", vec![b' '; 17 * 1024 * 1024], 2),
    ];
    for (name, input, want) in cases {
        assert_eq!(run(&verify_args(), &input), want, "{name}");
    }
}

/// A real proof file damaged on the way (cut short, or with something
/// after it) is not verified, and is not a crash.
#[test]
fn a_damaged_proof_file_is_not_verified() {
    let good = sample(false);
    assert_eq!(run(&verify_args(), &good), 0);
    for cut in [1, good.len() / 2, good.len() - 2] {
        assert_eq!(run(&verify_args(), &good[..cut]), 1, "cut at {cut}");
    }
    let mut more = good.clone();
    more.extend(b"{}");
    assert_eq!(run(&verify_args(), &more), 1, "something after it");
}

#[cfg(unix)]
#[test]
fn non_utf8_arguments_do_not_panic() {
    use std::os::unix::ffi::OsStringExt;
    let bad = std::ffi::OsString::from_vec(b"bad\xff.json".to_vec());
    assert_eq!(run(&[os("verify"), bad.clone()], b""), 2);
    assert_eq!(run(&[bad], b""), 2);
    assert_eq!(run(&[], b""), 2);
}
