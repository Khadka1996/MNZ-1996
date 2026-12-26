//! `mnz-verify trust`: an auditor's trust policy from the log keys they
//! were given and the witnesses they chose, used on a real log.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");
const WITNESS: &str = env!("CARGO_BIN_EXE_mnz-witness");
const VERIFY: &str = env!("CARGO_BIN_EXE_mnz-verify");

fn run(bin: &str, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut c = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(i) = stdin {
        c.stdin.take().unwrap().write_all(i).unwrap();
    }
    drop(c.stdin.take());
    c.wait_with_output().unwrap()
}

fn ok(bin: &str, args: &[&str], stdin: Option<&[u8]>) -> String {
    let o = run(bin, args, stdin);
    assert!(
        o.status.success(),
        "{bin} {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("mnz-trustpol-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn a_policy_from_trust_verifies_a_real_log_with_its_witness() {
    let d = dir("real");
    let store = d.join("store");
    let init = ok(LEDGER, &["init", "--store", s(&store)], None);
    let init_file = d.join("init.json");
    std::fs::write(&init_file, &init).unwrap();
    let event = br#"{"version":1,"tenant_id":"acme","host_id":"web-1","seq_no":0,"agent_time":1,"type":"log.line","severity":"info","payload":"sshd: Accepted publickey for alice"}
"#;
    ok(LEDGER, &["append", "--store", s(&store)], Some(event));
    ok(LEDGER, &["checkpoint", "--store", s(&store)], None);
    let key_id: serde_json::Value = serde_json::from_str(&init).unwrap();
    let w = d.join("witness");
    let wkey = ok(
        WITNESS,
        &[
            "init",
            "--dir",
            s(&w),
            "--log-key-id",
            key_id["key_id"].as_str().unwrap(),
        ],
        None,
    );
    let wkey = wkey.trim();
    let grown = ok(
        LEDGER,
        &["prove", "--store", s(&store), "--from-size", "0"],
        None,
    );
    let cosig = ok(
        WITNESS,
        &["observe", "--dir", s(&w), "-"],
        Some(grown.as_bytes()),
    );
    ok(
        LEDGER,
        &["add-cosig", "--store", s(&store), "-"],
        Some(cosig.as_bytes()),
    );
    let bundle = d.join("bundle.json");
    std::fs::write(
        &bundle,
        ok(
            LEDGER,
            &["prove", "--store", s(&store), "--index", "0"],
            None,
        ),
    )
    .unwrap();

    let trust = |extra: &[&str]| {
        let mut args = vec!["trust", "--log-keys", s(&init_file)];
        args.extend(extra);
        run(VERIFY, &args, None)
    };
    let verify = |policy: &[u8]| {
        let f = d.join("trust.json");
        std::fs::write(&f, policy).unwrap();
        run(VERIFY, &["verify", s(&bundle), "--trust", s(&f)], None)
    };
    // no witness: a valid policy, with a warning of what it cannot catch
    let o = trust(&[]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("no witness"));
    assert!(verify(&o.stdout).status.success());
    // the witness that cosigned, an inclusion proof required: verified
    let o = trust(&["--witness", wkey, "--require-inclusion"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        o.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let p: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(p["require_inclusion"], true);
    assert_eq!(p["witnesses"]["keys"][0], wkey);
    assert_eq!(p["log_keys"], key_id["log_keys"]);
    let v = verify(&o.stdout);
    assert!(v.status.success(), "{}", String::from_utf8_lossy(&v.stderr));
    // two witnesses required, one of which never saw the log: not verified
    let never = ok(
        WITNESS,
        &[
            "init",
            "--dir",
            s(&d.join("w2")),
            "--log-key-id",
            key_id["key_id"].as_str().unwrap(),
        ],
        None,
    );
    let o = trust(&[
        "--witness",
        wkey,
        "--witness",
        never.trim(),
        "--threshold",
        "2",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(verify(&o.stdout).status.code(), Some(1));
    // refused, with the reason: exit 2, nothing printed
    for (args, want) in [
        (
            vec!["--witness", wkey, "--witness", never.trim()],
            "--threshold",
        ),
        (vec!["--threshold", "1"], "witness"),
        (vec!["--bogus"], "--bogus"),
        (vec!["--threshold", "x", "--witness", wkey], "threshold"),
    ] {
        let o = trust(&args);
        let e = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {e}");
        assert!(e.contains(want), "{args:?}: {e}");
        assert!(o.stdout.is_empty());
    }
    let o = run(VERIFY, &["trust"], None);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--log-keys"));
    let o = run(
        VERIFY,
        &["trust", "--log-keys", s(&d.join("missing.json"))],
        None,
    );
    assert_eq!(o.status.code(), Some(2));
    let _ = std::fs::remove_dir_all(&d);
}
