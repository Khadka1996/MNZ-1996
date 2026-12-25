//! `mnz-ledger metrics` end to end: a real agent and a real store, read
//! back as Prometheus text.
#![cfg(all(feature = "tools", unix))]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");
const AGENT: &str = env!("CARGO_BIN_EXE_mnz-agent");

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("mnz-metrics-{name}-{}", std::process::id()));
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
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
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

/// The samples of a metric text, by name and labels as written; every
/// line checked against the text format on the way.
fn parse(text: &str) -> BTreeMap<String, u64> {
    let mut typed = std::collections::BTreeSet::new();
    let mut out = BTreeMap::new();
    for l in text.lines() {
        if let Some(rest) = l.strip_prefix("# TYPE ") {
            let (name, kind) = rest.split_once(' ').unwrap();
            assert!(matches!(kind, "gauge" | "counter"), "{l}");
            assert!(typed.insert(name.to_string()), "{name} typed twice");
            continue;
        }
        if l.starts_with("# HELP ") {
            continue;
        }
        let (sample, value) = l.rsplit_once(' ').unwrap();
        let name = sample.split('{').next().unwrap();
        assert!(typed.contains(name), "{name} has no TYPE: {l}");
        assert!(
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "{l}"
        );
        let v = value.parse().unwrap_or_else(|_| panic!("{l}"));
        assert!(
            out.insert(sample.to_string(), v).is_none(),
            "{sample} twice"
        );
    }
    out
}

struct Setup {
    dir: PathBuf,
    store: PathBuf,
    agent: PathBuf,
    log: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Setup {
        let dir = tmp(name);
        let s = Setup {
            store: dir.join("store"),
            agent: dir.join("agent.json"),
            log: dir.join("app.log"),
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
    /// How many events were logged.
    fn log(&self, lines: &str, keep: bool) -> u64 {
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
        if !keep {
            return 0;
        }
        ok(
            LEDGER,
            &["append", "--store", p(&self.store), "--require-auth"],
            &out,
        );
        out.lines().count() as u64
    }

    fn metrics(&self, extra: &[&str]) -> (String, i32) {
        let mut a = vec!["metrics", "--store", p(&self.store)];
        a.extend_from_slice(extra);
        let o = run(LEDGER, &a, "");
        (
            String::from_utf8(o.stdout).unwrap(),
            o.status.code().unwrap_or(-1),
        )
    }
}

#[test]
fn the_store_is_described_in_prometheus_text() {
    let s = Setup::new("store");
    let (text, code) = s.metrics(&[]);
    assert_eq!(code, 0, "{text}");
    let m = parse(&text);
    assert_eq!(m["mnz_store_up"], 1);
    // the ledger logs what it is told to do: the host's registration
    let start = m["mnz_log_events_total"];
    assert_eq!(start, 1);
    assert_eq!(m[r#"mnz_hosts{state="registered"}"#], 1);
    assert_eq!(m[r#"mnz_hosts{state="revoked"}"#], 0);
    // a host not heard from yet: seen at its registration (silence is
    // counted from then), and no sequence number
    assert!(m.contains_key(r#"mnz_host_last_seen_timestamp_seconds{tenant="acme",host="web-1"}"#));
    assert!(
        !m.keys().any(|k| k.starts_with("mnz_host_last_seq")),
        "{text}"
    );

    let mut logged = s.log("one\ntwo\n", true);
    s.log("lost\n", false);
    logged += s.log("after\n", true);
    let (text, code) = s.metrics(&[]);
    assert_eq!(code, 0);
    let m = parse(&text);
    assert_eq!(m["mnz_log_events_total"], start + logged);
    assert!(m["mnz_log_stored_bytes"] > 0);
    assert_eq!(m[r#"mnz_seq_anomalies_total{kind="gap"}"#], 1);
    assert_eq!(m[r#"mnz_seq_anomalies_total{kind="duplicate"}"#], 0);
    assert_eq!(m[r#"mnz_seq_anomalies_total{kind="backwards"}"#], 0);
    let host = r#"{tenant="acme",host="web-1"}"#;
    assert_eq!(m[&format!("mnz_host_last_seq{host}")], 3);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let seen = m[&format!("mnz_host_last_seen_timestamp_seconds{host}")];
    assert!(now.abs_diff(seen) < 600, "{seen}");
    // no checkpoint yet: none to describe
    assert_eq!(m["mnz_checkpoints_total"], 0);
    assert!(!m.contains_key("mnz_checkpoint_size"));
    ok(LEDGER, &["checkpoint", "--store", p(&s.store)], "");
    let m = parse(&s.metrics(&[]).0);
    assert_eq!(m["mnz_checkpoints_total"], 1);
    // the checkpoint is logged too, after the events it covers
    assert_eq!(m["mnz_checkpoint_size"], start + logged);
    // signed after `now` was read, maybe in the next second
    assert!(now.abs_diff(m["mnz_checkpoint_timestamp_seconds"]) < 600);

    // a revoked host is counted as such, and no longer as registered
    ok(
        LEDGER,
        &[
            "revoke-host",
            "--store",
            p(&s.store),
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--reason",
            "test",
        ],
        "",
    );
    let m = parse(&s.metrics(&[]).0);
    assert_eq!(m[r#"mnz_hosts{state="registered"}"#], 0);
    assert_eq!(m[r#"mnz_hosts{state="revoked"}"#], 1);
    assert!(m.contains_key("mnz_disk_free_bytes"));
    let _ = fs::remove_dir_all(&s.dir);
}

/// For node_exporter's textfile collector: the file is replaced whole, so
/// it is never read half-written; a store that cannot be read says so.
#[test]
fn metrics_go_to_a_file_and_say_when_the_store_is_down() {
    let s = Setup::new("file");
    let file = s.dir.join("mnz.prom");
    let (text, code) = s.metrics(&["--out", p(&file)]);
    assert_eq!((text.as_str(), code), ("", 0));
    let written = fs::read_to_string(&file).unwrap();
    assert_eq!(parse(&written)["mnz_store_up"], 1);
    assert!(!s.dir.join("mnz.tmp").exists());

    let o = run(
        LEDGER,
        &[
            "metrics",
            "--store",
            "/nonexistent/store",
            "--out",
            p(&file),
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(1));
    let m = parse(&fs::read_to_string(&file).unwrap());
    assert_eq!(m.len(), 1);
    assert_eq!(m["mnz_store_up"], 0);
    let _ = fs::remove_dir_all(&s.dir);
}

/// With the alerts' state file: what is raised now, and what is owed.
#[test]
fn active_alerts_are_counted_by_kind() {
    let s = Setup::new("alerts");
    let state = s.dir.join("alerts.json");
    // a delivery program that fails: the alert is owed to it
    let o = run(
        LEDGER,
        &[
            "alerts",
            "--store",
            p(&s.store),
            "--state",
            p(&state),
            "--max-silence",
            "0",
            "--min-free-mb",
            "999999999",
            "--exec",
            "/bin/false",
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(1));
    let (text, code) = s.metrics(&["--alerts-state", p(&state)]);
    assert_eq!(code, 0, "{text}");
    let m = parse(&text);
    assert_eq!(m[r#"mnz_alerts_active{kind="disk"}"#], 1);
    assert_eq!(m[r#"mnz_alerts_owed{to="program"}"#], 1);
    assert_eq!(m[r#"mnz_alerts_owed{to="file"}"#], 0);
    // a state file that cannot be read is an error, not "no alerts"
    let bad = s.dir.join("bad.json");
    fs::write(&bad, "{").unwrap();
    let (_, code) = s.metrics(&["--alerts-state", p(&bad)]);
    assert_eq!(code, 2);
    let _ = fs::remove_dir_all(&s.dir);
}
