//! `mnz-ledger alerts` end to end: real agents and a real store; gaps,
//! silence, a nearly full disk and an unreadable store are reported once,
//! cleared when over, and handed to a delivery program that may fail.
#![cfg(all(feature = "tools", unix))]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");
const AGENT: &str = env!("CARGO_BIN_EXE_mnz-agent");

fn tmp(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("alerts-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn p(x: &Path) -> &str {
    x.to_str().unwrap()
}

fn run(bin: &str, args: &[&str], stdin: &str) -> Output {
    let mut c = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
    c.wait_with_output().unwrap()
}

fn ok(bin: &str, args: &[&str], stdin: &str) -> String {
    let o = run(bin, args, stdin);
    assert!(
        o.status.success(),
        "{bin} {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

struct Setup {
    dir: PathBuf,
    store: PathBuf,
    agent: PathBuf,
    log: PathBuf,
    state: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Setup {
        let dir = tmp(name);
        let s = Setup {
            store: dir.join("store"),
            agent: dir.join("agent.json"),
            log: dir.join("app.log"),
            state: dir.join("alerts.json"),
            dir,
        };
        ok(LEDGER, &["init", "--store", p(&s.store)], "");
        let key = ok(
            AGENT,
            &[
                "init",
                "--state",
                p(&s.agent),
                "--tenant",
                "acme",
                "--host",
                "web-1",
            ],
            "",
        );
        ok(
            LEDGER,
            &[
                "register-host",
                "--store",
                p(&s.store),
                "--tenant",
                "acme",
                "--host",
                "web-1",
                "--key",
                key.trim(),
            ],
            "",
        );
        s
    }

    /// New lines through the agent; `keep` false loses its output (a gap).
    fn log(&self, lines: &str, keep: bool) {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log)
            .unwrap();
        f.write_all(lines.as_bytes()).unwrap();
        let out = ok(
            AGENT,
            &["run", "--state", p(&self.agent), "--file", p(&self.log)],
            "",
        );
        if keep {
            ok(
                LEDGER,
                &["append", "--store", p(&self.store), "--require-auth"],
                &out,
            );
        }
    }

    /// `mnz-ledger alerts` with this state; the alerts and the exit code.
    fn alerts(&self, extra: &[&str]) -> (Vec<Value>, i32, String) {
        let mut a = vec![
            "alerts",
            "--store",
            p(&self.store),
            "--state",
            p(&self.state),
        ];
        a.extend_from_slice(extra);
        let o = run(LEDGER, &a, "");
        let alerts = String::from_utf8(o.stdout)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        (
            alerts,
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    }
}

fn kinds(alerts: &[Value]) -> Vec<String> {
    alerts
        .iter()
        .map(|a| {
            format!(
                "{} {}",
                a["alert"].as_str().unwrap(),
                a["kind"].as_str().unwrap()
            )
        })
        .collect()
}

const QUIET: [&str; 4] = ["--max-silence", "0", "--min-free-mb", "0"];

#[test]
fn a_gap_is_reported_once() {
    let s = Setup::new("gap");
    s.log("one\ntwo\n", true);
    let (a, code, err) = s.alerts(&QUIET);
    assert_eq!((a.len(), code), (0, 0), "{err}");
    s.log("lost\n", false);
    s.log("after\n", true);
    let (a, code, _) = s.alerts(&QUIET);
    assert_eq!(kinds(&a), ["seen gap"]);
    assert_eq!(a[0]["host"], "web-1");
    assert_eq!(a[0]["missing"], 1);
    assert_eq!(code, 1);
    let (a, code, _) = s.alerts(&QUIET);
    assert_eq!((a.len(), code), (0, 0));
    let _ = fs::remove_dir_all(&s.dir);
}

#[test]
fn silence_is_raised_then_cleared() {
    let s = Setup::new("silence");
    s.log("one\n", true);
    let later = [
        "--max-silence",
        "10",
        "--min-free-mb",
        "0",
        "--now",
        "99999999999",
    ];
    let (a, code, _) = s.alerts(&later);
    assert_eq!(kinds(&a), ["raised silence"]);
    assert_eq!(code, 1);
    // still silent: nothing new, but still not well
    let (a, code, _) = s.alerts(&later);
    assert_eq!((a.len(), code), (0, 1));
    s.log("back\n", true);
    let (a, code, _) = s.alerts(&["--max-silence", "10", "--min-free-mb", "0"]);
    assert_eq!(kinds(&a), ["cleared silence"]);
    assert_eq!(code, 0);
    let _ = fs::remove_dir_all(&s.dir);
}

#[test]
fn a_nearly_full_disk_and_an_unreadable_store_are_alerts() {
    let s = Setup::new("disk");
    let (a, code, _) = s.alerts(&["--max-silence", "0", "--min-free-mb", "999999999"]);
    assert_eq!(kinds(&a), ["raised disk"]);
    assert_eq!(code, 1);
    let (a, _, _) = s.alerts(&QUIET);
    assert_eq!(kinds(&a), ["cleared disk"]);
    // the monitor says so when it cannot look
    let mut args = vec![
        "alerts",
        "--store",
        "/nonexistent/store",
        "--state",
        p(&s.state),
    ];
    args.extend_from_slice(&QUIET);
    let o = run(LEDGER, &args, "");
    let a: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        (a["alert"].as_str(), a["kind"].as_str()),
        (Some("raised"), Some("store"))
    );
    assert_eq!(o.status.code(), Some(1));
    let (a, _, _) = s.alerts(&QUIET);
    assert_eq!(kinds(&a), ["cleared store"]);
    let _ = fs::remove_dir_all(&s.dir);
}

/// A delivery program that fails keeps the alert waiting; it is handed on
/// later, once, in order.
#[test]
fn alerts_wait_for_a_delivery_program_that_fails() {
    let s = Setup::new("exec");
    let hook = s.dir.join("hook.sh");
    let got = s.dir.join("got.jsonl");
    fs::write(
        &hook,
        format!(
            "#!/bin/sh\n[ -e '{d}/fail' ] && exit 3\ncat >> '{g}'\n",
            d = p(&s.dir),
            g = p(&got)
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let mut args = QUIET.to_vec();
    args.extend_from_slice(&["--exec", p(&hook)]);

    s.log("one\n", true);
    s.log("lost\n", false);
    s.log("after\n", true);
    fs::write(s.dir.join("fail"), "").unwrap();
    let (a, code, err) = s.alerts(&args);
    assert_eq!(kinds(&a), ["seen gap"]);
    assert_eq!(code, 1);
    assert!(err.contains("exit status: 3"), "{err}");
    assert!(!got.exists());
    // nothing new, but the waiting alert is still owed
    let (a, code, _) = s.alerts(&args);
    assert_eq!((a.len(), code), (0, 1));
    fs::remove_file(s.dir.join("fail")).unwrap();
    let (a, code, _) = s.alerts(&args);
    assert_eq!((a.len(), code), (0, 0));
    let delivered = fs::read_to_string(&got).unwrap();
    let lines: Vec<Value> = delivered
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(kinds(&lines), ["seen gap"]);
    // and only once
    s.alerts(&args);
    assert_eq!(fs::read_to_string(&got).unwrap(), delivered);
    let _ = fs::remove_dir_all(&s.dir);
}

#[test]
fn watching_reports_a_gap_as_it_comes() {
    let s = Setup::new("watch");
    s.log("one\n", true);
    let mut c = Command::new(LEDGER)
        .args(["alerts", "--store", p(&s.store), "--every", "1"])
        .args(QUIET)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = c.id().to_string();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(60));
        let _ = Command::new("kill").arg(&pid).status();
    });
    std::thread::sleep(std::time::Duration::from_millis(1500));
    s.log("lost\n", false);
    s.log("after\n", true);
    let mut lines = BufReader::new(c.stdout.take().unwrap()).lines();
    let a: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    assert_eq!(kinds(&[a]), ["seen gap"]);
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = fs::remove_dir_all(&s.dir);
}

#[test]
fn bad_arguments_are_refused() {
    let s = Setup::new("args");
    for extra in [
        &["--every", "0"][..],
        &["--exec", ""],
        &["--max-silence", "x"],
    ] {
        let (_, code, _) = s.alerts(extra);
        assert_eq!(code, 2, "{extra:?}");
    }
    let _ = fs::remove_dir_all(&s.dir);
}
