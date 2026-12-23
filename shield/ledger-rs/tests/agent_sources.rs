//! `mnz-agent run` reading the systemd journal and syslog, end to end: the
//! events it makes are accepted by `mnz-ledger` and the store verifies.
//! The journal is read through a stand-in `journalctl` put first on PATH, so
//! the tests do not depend on what the machine's journal holds.
#![cfg(all(feature = "tools", unix))]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use serde_json::Value;

const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");
const AGENT: &str = env!("CARGO_BIN_EXE_mnz-agent");

fn tmp(name: &str) -> PathBuf {
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("src-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn p(x: &Path) -> &str {
    x.to_str().unwrap()
}

fn run_in(path_dir: Option<&Path>, bin: &str, args: &[&str], stdin: &str) -> Output {
    let mut c = Command::new(bin);
    c.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(d) = path_dir {
        let path = std::env::var("PATH").unwrap_or_default();
        c.env("PATH", format!("{}:{path}", p(d)));
    }
    let mut c = c.spawn().unwrap();
    let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
    c.wait_with_output().unwrap()
}

fn ok(bin: &str, args: &[&str], stdin: &str) -> String {
    let o = run_in(None, bin, args, stdin);
    assert!(
        o.status.success(),
        "{bin} {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

/// A store and an enrolled agent.
struct Setup {
    dir: PathBuf,
    store: PathBuf,
    state: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Setup {
        let dir = tmp(name);
        let (store, state) = (dir.join("store"), dir.join("agent.json"));
        ok(LEDGER, &["init", "--store", p(&store)], "");
        let key = ok(
            AGENT,
            &[
                "init",
                "--state",
                p(&state),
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
                p(&store),
                "--tenant",
                "acme",
                "--host",
                "web-1",
                "--key",
                key.trim(),
            ],
            "",
        );
        Setup { dir, store, state }
    }

    /// Hand the agent's lines to the ledger; all must be taken.
    fn append(&self, lines: &str) {
        let o = run_in(
            None,
            LEDGER,
            &["append", "--store", p(&self.store), "--require-auth"],
            lines,
        );
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success(), "{err}");
        assert!(err.contains("rejected 0, gaps 0"), "{err}");
    }

    fn verified(&self) {
        let o = run_in(
            None,
            LEDGER,
            &["verify-store", "--store", p(&self.store)],
            "",
        );
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    }
}

fn events(out: &str) -> Vec<Value> {
    out.lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect()
}

fn payload(e: &Value) -> Value {
    serde_json::from_str(e["payload"].as_str().unwrap()).unwrap()
}

/// A stand-in for journalctl: notes its arguments, then prints the entries
/// of `after-CURSOR.jsonl` for `--after-cursor=CURSOR`, `last.jsonl` for
/// `-n 1`, and `all.jsonl` otherwise. `fail` makes it fail like journalctl
/// does for a cursor it cannot find.
fn fake_journalctl(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let script = format!(
        r#"#!/bin/sh
d='{}'
echo "$*" >> "$d/args.log"
if [ -e "$d/fail" ]; then echo "Failed to seek to cursor: Invalid argument" >&2; exit 1; fi
for a in "$@"; do
  case "$a" in --after-cursor=*) c="${{a#--after-cursor=}}"; cat "$d/after-$c.jsonl" 2>/dev/null; exit 0;; esac
done
case " $* " in *" -n 1 "*) cat "$d/last.jsonl" 2>/dev/null; exit 0;; esac
cat "$d/all.jsonl" 2>/dev/null
"#,
        p(dir)
    );
    let f = bin.join("journalctl");
    fs::write(&f, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

fn entry(cursor: &str, priority: u8, msg: &str) -> String {
    format!(
        r#"{{"__CURSOR":"{cursor}","PRIORITY":"{priority}","MESSAGE":"{msg}","SYSLOG_IDENTIFIER":"sshd","_SYSTEMD_UNIT":"ssh.service","_PID":"812","_UID":"0"}}"#
    )
}

/// An entry with journald's sequence number, as journalctl writes it.
fn numbered(cursor: &str, id: &str, n: u64, msg: &str) -> String {
    format!(
        r#"{{"__CURSOR":"{cursor}","__SEQNUM":"{n}","__SEQNUM_ID":"{id}","PRIORITY":"6","MESSAGE":"{msg}"}}"#
    )
}

/// Entries gone from the journal before the agent read them (deleted,
/// or lost) are logged where they were, from journald's numbering.
#[test]
fn journal_entries_gone_unread_are_logged() {
    let s = Setup::new("journal-gap");
    let bin = fake_journalctl(&s.dir);
    let lines = |l: &[String]| l.join("\n") + "\n";
    fs::write(
        s.dir.join("all.jsonl"),
        lines(&[
            numbered("c1", "ab", 10, "one"),
            numbered("c2", "ab", 11, "two"),
            numbered("c3", "ab", 14, "three"),
            numbered("c4", "cd", 1, "four"),
        ]),
    )
    .unwrap();
    let agent = |extra: &[&str]| {
        let mut a = vec!["run", "--state", p(&s.state), "--journal"];
        a.extend_from_slice(extra);
        let o = run_in(Some(&bin), AGENT, &a, "");
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let out = String::from_utf8(o.stdout).unwrap();
        s.append(&out);
        events(&out)
    };
    let types = |ev: &[Value]| -> Vec<String> {
        ev.iter()
            .map(|e| e["type"].as_str().unwrap().to_string())
            .collect()
    };
    let ev = agent(&["--journal-from", "start"]);
    assert_eq!(
        types(&ev),
        [
            "journal.entry",
            "journal.entry",
            "agent.journal-gap",
            "journal.entry",
            "agent.journal-new-sequence",
            "journal.entry"
        ]
    );
    assert_eq!(ev[2]["severity"], "warn");
    assert_eq!(
        payload(&ev[2]),
        serde_json::json!({"seqnum_id": "ab", "after": 11, "next": 14, "missing": 2})
    );
    assert_eq!(payload(&ev[3])["message"], "three");
    assert_eq!(ev[4]["severity"], "warn");
    assert_eq!(payload(&ev[4])["after_seqnum_id"], "ab");

    // the last number is kept across a restart; a line read but not
    // readable is logged as such, not counted as gone
    fs::write(
        s.dir.join("after-c4.jsonl"),
        format!(
            "not json\n{}\n{}\n",
            numbered("c5a", "cd", 5, "five"),
            numbered("c5", "cd", 7, "five and a half")
        ),
    )
    .unwrap();
    let ev = agent(&[]);
    assert_eq!(
        types(&ev),
        [
            "agent.journal-unreadable",
            "agent.journal-gap",
            "journal.entry",
            "agent.journal-gap",
            "journal.entry"
        ]
    );
    assert_eq!(payload(&ev[1])["missing"], 2);
    // and counted once: entry 6 is gone
    assert_eq!(payload(&ev[3])["missing"], 1);

    // one unit's entries are not numbered one by one: no gaps there, and
    // none counted from them after
    fs::write(
        s.dir.join("after-c5.jsonl"),
        numbered("c6", "cd", 9, "six") + "\n",
    )
    .unwrap();
    assert_eq!(types(&agent(&["--unit", "ssh.service"])), ["journal.entry"]);
    fs::write(
        s.dir.join("after-c6.jsonl"),
        numbered("c7", "cd", 20, "seven") + "\n",
    )
    .unwrap();
    assert_eq!(types(&agent(&[])), ["journal.entry"]);
    s.verified();
    let _ = fs::remove_dir_all(&s.dir);
}

/// An entry whose number cannot be found (huge fields around it) is
/// counted as read, not taken as a new start: the entries after it are
/// still compared with the last number known, across a restart.
#[test]
fn an_entry_without_its_number_does_not_stop_the_count() {
    let s = Setup::new("journal-unnumbered");
    let bin = fake_journalctl(&s.dir);
    let x = "x".repeat(100 << 10);
    let hidden = format!(
        r#"{{"A":"{x}","__SEQNUM":"3","__SEQNUM_ID":"ab","MESSAGE":"{}","__CURSOR":"c2"}}"#,
        "y".repeat(5 << 20)
    );
    fs::write(
        s.dir.join("all.jsonl"),
        format!("{}\nnot json\n{hidden}\n", numbered("c1", "ab", 1, "one")),
    )
    .unwrap();
    let agent = |extra: &[&str]| {
        let mut a = vec!["run", "--state", p(&s.state), "--journal"];
        a.extend_from_slice(extra);
        let o = run_in(Some(&bin), AGENT, &a, "");
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let out = String::from_utf8(o.stdout).unwrap();
        s.append(&out);
        events(&out)
    };
    let ev = agent(&["--journal-from", "start"]);
    assert_eq!(ev.len(), 3);
    assert_eq!(ev[1]["type"], "agent.journal-unreadable");
    assert_eq!(ev[2]["type"], "agent.journal-oversized");
    // entry 4 is gone; 2 could not be read and 3 was read without its
    // number, before the restart
    fs::write(
        s.dir.join("after-c2.jsonl"),
        numbered("c5", "ab", 5, "five") + "\n",
    )
    .unwrap();
    let ev = agent(&[]);
    assert_eq!(ev.len(), 2);
    assert_eq!(ev[0]["type"], "agent.journal-gap");
    assert_eq!(payload(&ev[0])["missing"], 1);
    s.verified();
    let _ = fs::remove_dir_all(&s.dir);
}

#[test]
fn journal_entries_are_logged_and_taken_up_after_their_cursor() {
    let s = Setup::new("journal");
    let bin = fake_journalctl(&s.dir);
    fs::write(
        s.dir.join("all.jsonl"),
        format!("{}\n{}\n", entry("c1", 6, "one"), entry("c2", 3, "two")),
    )
    .unwrap();
    let agent = |extra: &[&str]| {
        let mut a = vec!["run", "--state", p(&s.state), "--journal"];
        a.extend_from_slice(extra);
        run_in(Some(&bin), AGENT, &a, "")
    };
    let o = agent(&["--journal-from", "start", "--unit", "ssh.service"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8(o.stdout).unwrap();
    let ev = events(&out);
    assert_eq!(ev.len(), 2);
    assert_eq!(ev[0]["type"], "journal.entry");
    assert_eq!(ev[0]["severity"], "info");
    assert_eq!(ev[1]["severity"], "err");
    assert_eq!(payload(&ev[1])["message"], "two");
    assert_eq!(payload(&ev[1])["unit"], "ssh.service");
    assert_eq!(payload(&ev[1])["cursor"], "c2");
    s.append(&out);

    // the next run starts after the last entry logged
    fs::write(
        s.dir.join("after-c2.jsonl"),
        format!("{}\nnot json\n", entry("c3", 4, "three")),
    )
    .unwrap();
    let o = agent(&["--unit", "ssh.service"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8(o.stdout).unwrap();
    let ev = events(&out);
    assert_eq!(ev.len(), 2);
    assert_eq!(payload(&ev[0])["message"], "three");
    // a line journalctl should never write is logged, not skipped
    assert_eq!(ev[1]["type"], "agent.journal-unreadable");
    assert_eq!(payload(&ev[1])["message"], "not json");
    s.append(&out);
    s.verified();

    let args = fs::read_to_string(s.dir.join("args.log")).unwrap();
    let args: Vec<&str> = args.lines().collect();
    assert_eq!(args.len(), 2);
    for a in &args {
        assert!(a.contains("-o json") && a.contains("--all"), "{a}");
        assert!(a.contains("--unit=ssh.service"), "{a}");
        assert!(!a.contains("--follow"), "{a}");
    }
    assert!(!args[0].contains("--after-cursor"));
    assert!(args[1].contains("--after-cursor=c2"));

    // journalctl failing is an error, with what it said
    fs::write(s.dir.join("fail"), "").unwrap();
    let o = agent(&[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("Failed to seek to cursor"));
    let _ = fs::remove_dir_all(&s.dir);
}

#[test]
fn a_new_journal_agent_starts_at_the_newest_entry() {
    let s = Setup::new("journal-now");
    let bin = fake_journalctl(&s.dir);
    fs::write(
        s.dir.join("last.jsonl"),
        numbered("c9", "ab", 9, "old") + "\n",
    )
    .unwrap();
    fs::write(
        s.dir.join("after-c9.jsonl"),
        numbered("c10", "ab", 12, "new") + "\n",
    )
    .unwrap();
    let o = run_in(
        Some(&bin),
        AGENT,
        &["run", "--state", p(&s.state), "--journal"],
        "",
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8(o.stdout).unwrap();
    let ev = events(&out);
    assert_eq!(ev.len(), 3);
    assert_eq!(ev[0]["type"], "agent.journal-start");
    assert_eq!(payload(&ev[0])["cursor"], "c9");
    // counted from the entry it started at
    assert_eq!(ev[1]["type"], "agent.journal-gap");
    assert_eq!(payload(&ev[1])["missing"], 2);
    assert_eq!(payload(&ev[2])["message"], "new");
    s.append(&out);
    s.verified();
    let _ = fs::remove_dir_all(&s.dir);
}

#[test]
fn one_agent_reads_one_source() {
    let s = Setup::new("one-source");
    let bin = fake_journalctl(&s.dir);
    let log = s.dir.join("app.log");
    fs::write(&log, "x\n").unwrap();
    let st = p(&s.state);
    let o = run_in(
        Some(&bin),
        AGENT,
        &["run", "--state", st, "--file", p(&log)],
        "",
    );
    assert!(o.status.success());
    // the state now belongs to the file
    let o = run_in(Some(&bin), AGENT, &["run", "--state", st, "--journal"], "");
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("its own agent"));
    // two sources at once, or none
    for args in [
        &["--journal", "--file", p(&log)][..],
        &["--syslog-udp", "127.0.0.1:0", "--file", p(&log)],
        &[],
        &["--journal", "--severity", "warn"],
    ] {
        let mut a = vec!["run", "--state", st];
        a.extend_from_slice(args);
        let o = run_in(Some(&bin), AGENT, &a, "");
        assert_eq!(o.status.code(), Some(2), "{args:?}");
    }
    let _ = fs::remove_dir_all(&s.dir);
}

/// Start `mnz-agent run` for syslog; returns it and the addresses it says
/// it listens on, by protocol.
fn syslog_agent(s: &Setup, args: &[&str]) -> (Child, Vec<(String, String)>, usize) {
    let mut c = Command::new(AGENT)
        .args(["run", "--state", p(&s.state), "--heartbeat", "0"])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // a stuck agent fails the test instead of hanging it
    let pid = c.id().to_string();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(60));
        let _ = Command::new("kill").arg(&pid).status();
    });
    let wanted = args
        .iter()
        .filter(|a| *a == &"--syslog-udp" || *a == &"--syslog-tcp")
        .count();
    let mut err = BufReader::new(c.stderr.take().unwrap()).lines();
    let mut addrs = Vec::new();
    while addrs.len() < wanted {
        let l = err.next().unwrap().unwrap();
        // "mnz-agent: syslog over udp on 127.0.0.1:PORT"
        let mut w = l.split_whitespace().rev();
        let (addr, _, proto) = (w.next().unwrap(), w.next(), w.next().unwrap());
        addrs.push((proto.to_string(), addr.to_string()));
    }
    (c, addrs, wanted)
}

#[test]
fn syslog_over_udp_and_tcp_is_logged() {
    let s = Setup::new("syslog");
    let (mut c, addrs, _) = syslog_agent(
        &s,
        &["--syslog-udp", "127.0.0.1:0", "--syslog-tcp", "127.0.0.1:0"],
    );
    let addr = |proto: &str| addrs.iter().find(|(p, _)| p == proto).unwrap().1.clone();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.send_to(
        b"<38>Dec 19 10:00:01 web-1 sshd[812]: Accepted publickey for ops",
        addr("udp"),
    )
    .unwrap();
    let mut lines = BufReader::new(c.stdout.take().unwrap()).lines();
    let mut got = vec![lines.next().unwrap().unwrap()];
    let mut tcp = std::net::TcpStream::connect(addr("tcp")).unwrap();
    tcp.write_all(b"23 <34>1 - h su - - - fail<11>Dec 19 10:00:02 cron: boom\n")
        .unwrap();
    tcp.flush().unwrap();
    got.push(lines.next().unwrap().unwrap());
    got.push(lines.next().unwrap().unwrap());
    // a stream that cannot be read on is closed and said so
    let mut bad = std::net::TcpStream::connect(addr("tcp")).unwrap();
    bad.write_all(b"12x").unwrap();
    got.push(lines.next().unwrap().unwrap());
    c.kill().unwrap();
    c.wait().unwrap();

    let ev = events(&got.join("\n"));
    assert_eq!(ev[0]["type"], "syslog.message");
    assert_eq!(ev[0]["severity"], "info");
    let p0 = payload(&ev[0]);
    assert_eq!(p0["app"], "sshd");
    assert_eq!(p0["peer"], format!("udp:{}", udp.local_addr().unwrap()));
    assert_eq!(payload(&ev[1])["message"], "fail");
    assert_eq!(ev[1]["severity"], "crit");
    assert_eq!(payload(&ev[2])["message"], "boom");
    assert_eq!(ev[2]["severity"], "err");
    assert!(payload(&ev[2])["peer"]
        .as_str()
        .unwrap()
        .starts_with("tcp:127.0.0.1:"));
    assert_eq!(ev[3]["type"], "agent.syslog-stream-broken");
    assert_eq!(ev[3]["severity"], "warn");
    s.append(&(got.join("\n") + "\n"));
    s.verified();
    let _ = fs::remove_dir_all(&s.dir);
}

#[test]
fn syslog_listens_beyond_this_machine_only_when_told() {
    let s = Setup::new("syslog-remote");
    for flag in ["--syslog-udp", "--syslog-tcp"] {
        let mut c = Command::new(AGENT)
            .args(["run", "--state", p(&s.state), flag, "0.0.0.0:0"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // refused at once; an agent still running after 10 s took the port
        let t = std::time::Instant::now();
        while c.try_wait().unwrap().is_none() {
            if t.elapsed() > std::time::Duration::from_secs(10) {
                c.kill().unwrap();
                c.wait().unwrap();
                panic!("{flag} 0.0.0.0 was not refused");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let o = c.wait_with_output().unwrap();
        assert_eq!(o.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&o.stderr).contains("--allow-remote"));
    }
    let (mut c, addrs, n) = syslog_agent(&s, &["--syslog-udp", "0.0.0.0:0", "--allow-remote"]);
    assert_eq!(addrs.len(), n);
    assert!(addrs[0].1.starts_with("0.0.0.0:"));
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = fs::remove_dir_all(&s.dir);
}

/// An entry too long to read whole is logged by its cursor and passed:
/// read whole, a local user could make the agent run out of memory, and
/// again after every restart.
#[test]
fn an_overlong_journal_entry_is_logged_and_passed() {
    let s = Setup::new("journal-huge");
    let bin = fake_journalctl(&s.dir);
    // journalctl writes fields in no fixed order: here the cursor and the
    // number come after the message
    let huge = format!(
        r#"{{"MESSAGE":"{}","__CURSOR":"c2","__SEQNUM":"2","__SEQNUM_ID":"ab"}}"#,
        "x".repeat(5 << 20)
    );
    fs::write(
        s.dir.join("all.jsonl"),
        format!(
            "{}\n{huge}\n{}\n",
            numbered("c1", "ab", 1, "one"),
            numbered("c3", "ab", 4, "three")
        ),
    )
    .unwrap();
    let st = p(&s.state);
    let o = run_in(
        Some(&bin),
        AGENT,
        &["run", "--state", st, "--journal", "--journal-from", "start"],
        "",
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8(o.stdout).unwrap();
    let ev = events(&out);
    assert_eq!(ev.len(), 4);
    assert_eq!(payload(&ev[0])["message"], "one");
    assert_eq!(ev[1]["type"], "agent.journal-oversized");
    assert_eq!(ev[1]["severity"], "warn");
    assert_eq!(payload(&ev[1])["cursor"], "c2");
    // its number counts too: only entry 3 is gone
    assert_eq!(ev[2]["type"], "agent.journal-gap");
    assert_eq!(payload(&ev[2])["missing"], 1);
    assert_eq!(payload(&ev[3])["message"], "three");
    s.append(&out);
    s.verified();
    // huge fields on both sides of its cursor: logged as unreadable, and
    // not counted as gone
    let hidden = format!(
        r#"{{"A":"{0}","__CURSOR":"c4","__SEQNUM":"5","__SEQNUM_ID":"ab","MESSAGE":"{0}"}}"#,
        "x".repeat(5 << 20)
    );
    fs::write(
        s.dir.join("after-c3.jsonl"),
        format!("{hidden}\n{}\n", numbered("c5", "ab", 6, "five")),
    )
    .unwrap();
    let o = run_in(Some(&bin), AGENT, &["run", "--state", st, "--journal"], "");
    assert!(o.status.success());
    let ev = events(&String::from_utf8(o.stdout).unwrap());
    assert_eq!(ev.len(), 2);
    assert_eq!(ev[0]["type"], "agent.journal-unreadable");
    assert_eq!(payload(&ev[1])["message"], "five");
    let args = fs::read_to_string(s.dir.join("args.log")).unwrap();
    assert!(args.lines().last().unwrap().contains("--after-cursor=c3"));
    let _ = fs::remove_dir_all(&s.dir);
}

/// Idle connections cannot hold every TCP place for good, and a refused
/// connection is logged, not only printed.
#[test]
fn idle_syslog_connections_are_closed_and_refusals_logged() {
    use std::io::Read;
    let s = Setup::new("syslog-cap");
    let (mut c, addrs, _) =
        syslog_agent(&s, &["--syslog-tcp", "127.0.0.1:0", "--syslog-idle", "2"]);
    let addr = addrs[0].1.clone();
    let held: Vec<_> = (0..64)
        .map(|_| std::net::TcpStream::connect(&addr).unwrap())
        .collect();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let _refused = std::net::TcpStream::connect(&addr).unwrap();
    let mut lines = BufReader::new(c.stdout.take().unwrap()).lines();
    let ev = events(&lines.next().unwrap().unwrap());
    assert_eq!(ev[0]["type"], "agent.syslog-refused");
    assert_eq!(ev[0]["severity"], "warn");
    assert!(payload(&ev[0])["peer"]
        .as_str()
        .unwrap()
        .starts_with("tcp:127.0.0.1:"));
    // the idle ones are closed by the agent
    let mut first = &held[0];
    first
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    assert_eq!(first.read(&mut [0u8; 8]).unwrap(), 0);
    // and the places are free again
    let mut t = std::net::TcpStream::connect(&addr).unwrap();
    t.write_all(b"<13>back\n").unwrap();
    let ev = events(&lines.next().unwrap().unwrap());
    assert_eq!(payload(&ev[0])["message"], "back");
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = fs::remove_dir_all(&s.dir);
}
