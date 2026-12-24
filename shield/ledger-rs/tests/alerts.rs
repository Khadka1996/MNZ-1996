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
        // whose alerts in the log are its own must be said
        &["--log", "x.jsonl"],
        &["--log", "x.jsonl", "--log-tenant", "acme"],
        &["--log-tenant", "acme", "--log-host", "alerts"],
        &["--max-silence", "x"],
    ] {
        let (_, code, _) = s.alerts(extra);
        assert_eq!(code, 2, "{extra:?}");
    }
    let _ = fs::remove_dir_all(&s.dir);
}

const RULES: &str = r#"{"version":1,"rules":[{"name":"guessing",
  "description":"password guessing","match":{"contains":"Failed password"},
  "count":3,"window":600}]}"#;

#[test]
fn detection_rules_fire_on_new_events_once() {
    let s = Setup::new("rules");
    let rules = s.dir.join("rules.json");
    fs::write(&rules, RULES).unwrap();
    let mut args = QUIET.to_vec();
    args.extend_from_slice(&["--rules", p(&rules)]);
    // history before the first look is not searched
    s.log(
        "Failed password a\nFailed password b\nFailed password c\n",
        true,
    );
    let (a, code, err) = s.alerts(&args);
    assert_eq!((a.len(), code), (0, 0), "{err}");
    s.log("Failed password d\nok\nFailed password e\n", true);
    let (a, code, _) = s.alerts(&args);
    assert_eq!((a.len(), code), (0, 0)); // two so far
    s.log("Failed password f\n", true);
    let (a, code, _) = s.alerts(&args);
    assert_eq!(kinds(&a), ["seen rule"]);
    assert_eq!(a[0]["rule"], "guessing");
    assert_eq!(a[0]["host"], "web-1");
    assert_eq!(a[0]["event"], 7); // after the registration and six lines
    assert_eq!(a[0]["payload"], "Failed password f");
    assert_eq!(code, 1);
    let (a, code, _) = s.alerts(&args);
    assert_eq!((a.len(), code), (0, 0));
    let _ = fs::remove_dir_all(&s.dir);
}

#[test]
fn rules_can_search_the_whole_log_and_never_read_a_changed_event() {
    let s = Setup::new("rules-start");
    let rules = s.dir.join("rules.json");
    fs::write(&rules, RULES).unwrap();
    s.log(
        "Failed password a\nFailed password b\nFailed password c\n",
        true,
    );
    let mut args = QUIET.to_vec();
    args.extend_from_slice(&["--rules", p(&rules), "--rules-from", "start"]);
    let (a, _, _) = s.alerts(&args);
    assert_eq!(kinds(&a), ["seen rule"]);

    // an event changed on disk: the look fails, nothing is half done
    let t = Setup::new("rules-tamper");
    t.log(
        "Failed password a\nFailed password b\nFailed password c\n",
        true,
    );
    let ev = t.store.join("events.jsonl");
    let text = fs::read_to_string(&ev).unwrap();
    fs::write(&ev, text.replace("Failed password b", "Failed passwerd b")).unwrap();
    // the other checks go on all the same: one changed event must not
    // blind the alerts for silence, gaps and the disk
    let mut args = vec!["--max-silence", "0", "--min-free-mb", "999999999"];
    args.extend_from_slice(&["--rules", p(&rules), "--rules-from", "start"]);
    let (a, code, _) = t.alerts(&args);
    assert_eq!(kinds(&a), ["raised disk", "raised rules"]);
    assert!(a[1]["message"].as_str().unwrap().contains("verify-store"));
    assert_eq!(code, 1);
    // put back: the whole log is searched, once
    fs::write(&ev, &text).unwrap();
    let (a, _, _) = t.alerts(&args);
    assert_eq!(kinds(&a), ["cleared rules", "seen rule"]);
    let (a, _, _) = t.alerts(&args);
    assert!(a.is_empty());
    let _ = fs::remove_dir_all(&s.dir);
    let _ = fs::remove_dir_all(&t.dir);
}

#[test]
fn a_bad_rules_file_is_refused_before_anything_is_looked_at() {
    let s = Setup::new("rules-bad");
    let rules = s.dir.join("rules.json");
    fs::write(&rules, r#"{"version":1,"rules":[{"name":"x","match":{}}]}"#).unwrap();
    let mut args = QUIET.to_vec();
    args.extend_from_slice(&["--rules", p(&rules)]);
    let (a, code, err) = s.alerts(&args);
    assert_eq!((a.len(), code), (0, 2));
    assert!(err.contains("at least one condition"), "{err}");
    assert!(!s.state.exists());
    let (_, code, _) = s.alerts(&["--rules-from", "start"]); // needs --rules
    assert_eq!(code, 2);
    let _ = fs::remove_dir_all(&s.dir);
}

/// Alerts written to a file for an agent to sign into the log: each once,
/// kept until it could be written, and never matched again by the rule
/// that raised it.
#[test]
fn alerts_are_logged_once_and_do_not_feed_their_own_rules() {
    let s = Setup::new("log");
    let rules = s.dir.join("rules.json");
    fs::write(
        &rules,
        r#"{"version":1,"rules":[{"name":"guessing","match":{"contains":"Failed password"}}]}"#,
    )
    .unwrap();
    // the agent that signs the alerts: a host like any other
    let ops = s.dir.join("ops.json");
    let key = ok(
        AGENT,
        &[
            "init",
            "--state",
            p(&ops),
            "--tenant",
            "acme",
            "--host",
            "alerts",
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
            "alerts",
            "--key",
            key.trim(),
        ],
        "",
    );
    // a file in a folder that is not there yet cannot be written
    let file = s.dir.join("out").join("alerts.jsonl");
    let mut args = QUIET.to_vec();
    let named = ["--log-tenant", "acme", "--log-host", "alerts"];
    args.extend_from_slice(&["--rules", p(&rules), "--log", p(&file)]);
    args.extend_from_slice(&named);
    // the rules start from now
    let (a, code, err) = s.alerts(&args);
    assert_eq!((a.len(), code), (0, 0), "{err}");
    assert!(!file.exists());

    s.log("Failed password for root\n", true);
    let (a, code, err) = s.alerts(&args);
    // a file that cannot be written is an alert too
    assert_eq!(kinds(&a), ["seen rule", "raised log"]);
    assert_eq!(code, 1);
    assert!(err.contains("kept for the next try"), "{err}");
    // nothing new, but the alerts are still owed to the file
    let (a, code, _) = s.alerts(&args);
    assert_eq!((a.len(), code), (0, 1));
    fs::create_dir(s.dir.join("out")).unwrap();
    let (a, code, err) = s.alerts(&args);
    assert_eq!(
        (kinds(&a), code),
        (vec!["cleared log".to_string()], 0),
        "{err}"
    );
    let text = fs::read_to_string(&file).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(kinds(&lines), ["seen rule", "raised log", "cleared log"]);
    use std::os::unix::fs::PermissionsExt;
    let mode = |f: &Path| fs::metadata(f).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&file), 0o600);
    // the state holds alerts waiting, so it is the owner's alone too
    assert_eq!(mode(&s.state), 0o600);
    s.alerts(&args);
    assert_eq!(fs::read_to_string(&file).unwrap(), text, "written once");

    // signed into the log, the alert holds "Failed password" too
    let out = ok(
        AGENT,
        &[
            "run",
            "--state",
            p(&ops),
            "--file",
            p(&file),
            "--type",
            "alert",
            "--severity",
            "warn",
        ],
        "",
    );
    assert!(out.contains("Failed password"));
    ok(
        LEDGER,
        &["append", "--store", p(&s.store), "--require-auth"],
        &out,
    );
    let (a, code, err) = s.alerts(&args);
    assert_eq!((a.len(), code), (0, 0), "{a:?} {err}");

    // another host that calls its events alerts is matched all the same
    fs::OpenOptions::new()
        .append(true)
        .open(&s.log)
        .unwrap()
        .write_all(b"Failed password for admin\n")
        .unwrap();
    let out = ok(
        AGENT,
        &[
            "run",
            "--state",
            p(&s.agent),
            "--file",
            p(&s.log),
            "--type",
            "alert",
        ],
        "",
    );
    ok(
        LEDGER,
        &["append", "--store", p(&s.store), "--require-auth"],
        &out,
    );
    let (a, _, _) = s.alerts(&args);
    assert_eq!(kinds(&a), ["seen rule"]);
    assert_eq!(a[0]["host"], "web-1");

    // the file is there from the start, for the agent to follow
    let early = s.dir.join("early.jsonl");
    let mut args = QUIET.to_vec();
    args.extend_from_slice(&["--log", p(&early)]);
    args.extend_from_slice(&named);
    let (a, code, err) = s.alerts(&args);
    assert_eq!((a.len(), code), (0, 0), "{err}");
    assert_eq!(fs::read_to_string(&early).unwrap(), "");
    assert_eq!(mode(&early), 0o600);
    let _ = fs::remove_dir_all(&s.dir);
}
