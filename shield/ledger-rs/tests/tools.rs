//! End-to-end tests of the real binaries: agent -> ledger -> witness ->
//! offline verifier, then attacks on each piece. Every attack must be
//! detected or refused.
#![cfg(feature = "tools")]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");
const WITNESS: &str = env!("CARGO_BIN_EXE_mnz-witness");
const AGENT: &str = env!("CARGO_BIN_EXE_mnz-agent");
const VERIFY: &str = env!("CARGO_BIN_EXE_mnz-verify");

fn tmp(name: &str) -> PathBuf {
    // CARGO_TARGET_TMPDIR: a directory inside this build's target/ folder,
    // not the shared system temp directory.
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("e2e-{name}-{}", std::process::id()));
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
    {
        let mut i = c.stdin.take().unwrap();
        if let Some(s) = stdin {
            let _ = i.write_all(s.as_bytes());
        }
    }
    c.wait_with_output().unwrap()
}

fn ok(bin: &str, args: &[&str], stdin: Option<&str>) -> String {
    let o = run(bin, args, stdin);
    assert!(
        o.status.success(),
        "{bin} {args:?} failed: {}\n{}",
        String::from_utf8_lossy(&o.stderr),
        String::from_utf8_lossy(&o.stdout)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

/// `mnz-verify verify - --trust POLICY` with the policy written to `dir`.
fn verify_with(dir: &Path, bundle: &serde_json::Value, policy: &serde_json::Value) -> Output {
    let f = dir.join("trust-policy.json");
    fs::write(&f, policy.to_string()).unwrap();
    run(
        VERIFY,
        &["verify", "-", "--trust", p(&f)],
        Some(&bundle.to_string()),
    )
}

fn p(x: &Path) -> &str {
    x.to_str().unwrap()
}

struct World {
    base: PathBuf,
    store: PathBuf,
    agent: PathBuf,
    log: PathBuf,
    witness: PathBuf,
    witness_key: String,
}

impl World {
    fn new(name: &str) -> World {
        let base = tmp(name);
        let w = World {
            store: base.join("store"),
            agent: base.join("agent.json"),
            log: base.join("auth.log"),
            witness: base.join("witness"),
            witness_key: String::new(),
            base,
        };
        let keys: serde_json::Value =
            serde_json::from_str(&ok(LEDGER, &["init", "--store", p(&w.store)], None)).unwrap();
        let kid = keys["key_id"].as_str().unwrap().to_string();
        let apk = ok(
            AGENT,
            &[
                "init",
                "--state",
                p(&w.agent),
                "--tenant",
                "acme",
                "--host",
                "web-1",
            ],
            None,
        );
        ok(
            LEDGER,
            &[
                "register-host",
                "--store",
                p(&w.store),
                "--tenant",
                "acme",
                "--host",
                "web-1",
                "--key",
                apk.trim(),
            ],
            None,
        );
        let wk = ok(
            WITNESS,
            &["init", "--dir", p(&w.witness), "--log-key-id", &kid],
            None,
        );
        World {
            witness_key: wk.trim().to_string(),
            ..w
        }
    }

    fn log_lines(&self, lines: &[&str]) {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log)
            .unwrap();
        for l in lines {
            writeln!(f, "{l}").unwrap();
        }
    }

    /// agent run | ledger append ; then checkpoint
    fn ship(&self) -> String {
        let subs = ok(
            AGENT,
            &[
                "run",
                "--state",
                p(&self.agent),
                "--file",
                p(&self.log),
                "--epoch-events",
                "2",
            ],
            None,
        );
        let o = run(
            LEDGER,
            &["append", "--store", p(&self.store), "--require-auth"],
            Some(&subs),
        );
        assert!(o.status.success());
        ok(LEDGER, &["checkpoint", "--store", p(&self.store)], None);
        String::from_utf8_lossy(&o.stderr).to_string()
    }

    /// prove from the witness's size, witness observes, cosig stored
    fn witness_round(&self) -> Output {
        let size = ok(WITNESS, &["size", "--dir", p(&self.witness)], None);
        let b = ok(
            LEDGER,
            &[
                "prove",
                "--store",
                p(&self.store),
                "--from-size",
                size.trim(),
            ],
            None,
        );
        let o = run(
            WITNESS,
            &["observe", "--dir", p(&self.witness), "-"],
            Some(&b),
        );
        if o.status.success() {
            ok(
                LEDGER,
                &["add-cosig", "--store", p(&self.store), "-"],
                Some(&String::from_utf8_lossy(&o.stdout)),
            );
        }
        o
    }

    fn verify_store(&self) -> Output {
        run(LEDGER, &["verify-store", "--store", p(&self.store)], None)
    }

    fn events_file(&self) -> PathBuf {
        self.store.join("events.jsonl")
    }
}

#[test]
fn full_pipeline_verifies_offline_with_witness_threshold() {
    let w = World::new("pipeline");
    w.log_lines(&[
        "sshd: accepted publickey for alice",
        "sudo: alice : COMMAND=/bin/ls",
    ]);
    let report = w.ship();
    assert!(report.contains("rejected 0"), "{report}");
    assert!(w.witness_round().status.success());
    w.log_lines(&[
        "sshd: failed password for root",
        "sshd: failed password for root",
        "x",
    ]);
    w.ship();
    assert!(w.witness_round().status.success());
    assert!(w.verify_store().status.success());

    // the auditor pins the log keys and the witness, then verifies offline
    let keys: serde_json::Value =
        serde_json::from_str(&ok(LEDGER, &["pubkey", "--store", p(&w.store)], None)).unwrap();
    let mut b: serde_json::Value = serde_json::from_str(&ok(
        LEDGER,
        &["prove", "--store", p(&w.store), "--index", "3"],
        None,
    ))
    .unwrap();
    let mut policy = serde_json::json!({
        "log_keys": keys["log_keys"],
        "witnesses": { "keys": [w.witness_key], "threshold": 1 },
    });
    let o = verify_with(&w.base, &b, &policy);
    let out = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 0, "{out}");
    assert!(out.contains("WITNESS_QUORUM_VERIFIED      yes"), "{out}");
    // a policy needing two witnesses fails with only one
    policy["witnesses"]["threshold"] = 2.into();
    assert_eq!(code(&verify_with(&w.base, &b, &policy)), 1);
    // the bundle cannot carry its own trust anchors
    b["trusted_keys"] = keys["log_keys"].clone();
    let o = run(VERIFY, &["verify", "-"], Some(&b.to_string()));
    assert_eq!(code(&o), 2, "no trusted key given: usage error");

    // the log contains the agent's key rotations
    let ev = fs::read_to_string(w.events_file()).unwrap();
    assert!(ev.contains("agent.key"));
    // re-running the agent with nothing new sends nothing new
    let again = ok(
        AGENT,
        &["run", "--state", p(&w.agent), "--file", p(&w.log)],
        None,
    );
    assert!(again.trim().is_empty() || !again.contains("log.line"));
    let _ = fs::remove_dir_all(&w.base);
}

#[test]
fn edits_to_the_stored_log_are_detected() {
    let w = World::new("tamper");
    w.log_lines(&["a", "b", "c", "d"]);
    w.ship();
    assert!(w.verify_store().status.success());
    let orig = fs::read_to_string(w.events_file()).unwrap();
    let lines: Vec<&str> = orig.lines().collect();
    let attacks: Vec<(&str, String)> = vec![
        (
            "edit payload",
            orig.replacen("\"payload\":\"b\"", "\"payload\":\"B\"", 1),
        ),
        ("delete an event", {
            let mut l = lines.clone();
            l.remove(2);
            l.join("\n") + "\n"
        }),
        ("reorder", {
            let mut l = lines.clone();
            l.swap(2, 3);
            l.join("\n") + "\n"
        }),
        ("truncate", lines[..lines.len() - 2].join("\n") + "\n"),
        ("duplicate an event", {
            let mut l = lines.clone();
            l.push(lines[2]);
            l.join("\n") + "\n"
        }),
        ("strip agent signature", {
            let i = lines.iter().position(|l| l.contains("\"auth\"")).unwrap();
            let mut v: serde_json::Value = serde_json::from_str(lines[i]).unwrap();
            v.as_object_mut().unwrap().remove("auth");
            let s = v.to_string();
            let mut l = lines.clone();
            l[i] = &s;
            l.join("\n") + "\n"
        }),
    ];
    for (name, content) in attacks {
        assert_ne!(content, orig, "{name}: attack did not change anything");
        fs::write(w.events_file(), &content).unwrap();
        let o = w.verify_store();
        assert_eq!(
            code(&o),
            1,
            "{name} was NOT detected:\n{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    fs::write(w.events_file(), &orig).unwrap();
    assert!(w.verify_store().status.success());

    // a forged checkpoint line is detected too
    let cp = w.store.join("checkpoints.jsonl");
    let cps = fs::read_to_string(&cp).unwrap();
    fs::write(&cp, cps.replacen("\"counter\":1", "\"counter\":7", 1)).unwrap();
    assert_eq!(code(&w.verify_store()), 1);
    let _ = fs::remove_dir_all(&w.base);
}

#[test]
fn witness_convicts_a_log_that_rewrites_history() {
    let w = World::new("fork");
    w.log_lines(&["one", "two"]);
    w.ship();
    assert!(w.witness_round().status.success());

    // the operator keeps a copy, then shows two different futures
    let fork = w.base.join("fork-store");
    let cp = Command::new("cp")
        .args(["-r", p(&w.store), p(&fork)])
        .status()
        .unwrap();
    assert!(cp.success());
    w.log_lines(&["three"]);
    w.ship();
    assert!(w.witness_round().status.success());

    // in the fork: a different event, signed as checkpoint 2 as well
    let sub = {
        // reuse a valid unregistered-host event: the fork's content differs
        serde_json::json!({"version":1,"tenant_id":"acme","host_id":"db-1","seq_no":0,
            "agent_time":1,"type":"log.line","severity":"info","payload":"other"})
        .to_string()
    };
    ok(LEDGER, &["append", "--store", p(&fork)], Some(&sub));
    ok(LEDGER, &["checkpoint", "--store", p(&fork)], None);
    let size = ok(WITNESS, &["size", "--dir", p(&w.witness)], None);
    // the fork cannot prove it extends what the witness holds; try anyway
    let b = run(
        LEDGER,
        &["prove", "--store", p(&fork), "--from-size", size.trim()],
        None,
    );
    let bundle = if b.status.success() {
        String::from_utf8(b.stdout).unwrap()
    } else {
        ok(LEDGER, &["prove", "--store", p(&fork)], None)
    };
    let o = run(
        WITNESS,
        &["observe", "--dir", p(&w.witness), "-"],
        Some(&bundle),
    );
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let evidence = String::from_utf8(o.stdout).unwrap();
    let chk = run(WITNESS, &["check-evidence", "-"], Some(&evidence));
    assert_eq!(code(&chk), 0);
    assert!(String::from_utf8_lossy(&chk.stdout).contains("equivocation"));
    // doctored evidence does not convict
    let mut ev: serde_json::Value = serde_json::from_str(&evidence).unwrap();
    ev["conflicting"]["checkpoint"]["size"] = 99.into();
    assert_eq!(
        code(&run(
            WITNESS,
            &["check-evidence", "-"],
            Some(&ev.to_string())
        )),
        1
    );

    // rollback: replaying the witness an old bundle is refused
    let old = ok(
        LEDGER,
        &["prove", "--store", p(&w.store), "--counter", "1"],
        None,
    );
    assert_eq!(
        code(&run(
            WITNESS,
            &["observe", "--dir", p(&w.witness), "-"],
            Some(&old)
        )),
        1
    );
    let _ = fs::remove_dir_all(&w.base);
}

#[test]
fn forged_and_replayed_agent_events_are_refused_and_logged() {
    let w = World::new("agent");
    w.log_lines(&["real"]);
    w.ship();
    // an attacker without the agent's key makes its own agent for the same host
    let evil = w.base.join("evil.json");
    ok(
        AGENT,
        &[
            "init",
            "--state",
            p(&evil),
            "--tenant",
            "acme",
            "--host",
            "web-1",
        ],
        None,
    );
    let evil_log = w.base.join("evil.log");
    fs::write(&evil_log, "Accepted password for root\n").unwrap();
    let forged = ok(
        AGENT,
        &["run", "--state", p(&evil), "--file", p(&evil_log)],
        None,
    );
    let o = run(
        LEDGER,
        &["append", "--store", p(&w.store), "--require-auth"],
        Some(&forged),
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("REJECTED") && err.contains("accepted 0"),
        "{err}"
    );
    // replaying the genuine stream: nothing is logged twice
    let ev_before = fs::read_to_string(w.events_file()).unwrap();
    let genuine: Vec<String> = ev_before
        .lines()
        .filter(|l| l.contains("\"web-1\""))
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let mut s = v["event"].clone();
            s.as_object_mut().unwrap().remove("ingest_time");
            s["auth"] = v["auth"].clone();
            s.to_string()
        })
        .collect();
    let o = run(
        LEDGER,
        &["append", "--store", p(&w.store), "--require-auth"],
        Some(&genuine.join("\n")),
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("accepted 0"));
    // the rejections are themselves in the log, and the store still verifies
    let ev = fs::read_to_string(w.events_file()).unwrap();
    assert!(ev.contains("ledger.rejected"));
    ok(LEDGER, &["checkpoint", "--store", p(&w.store)], None);
    assert!(w.verify_store().status.success());

    // log truncation on the host is reported, not hidden
    fs::write(&w.log, "").unwrap();
    let subs = ok(
        AGENT,
        &["run", "--state", p(&w.agent), "--file", p(&w.log)],
        None,
    );
    assert!(subs.contains("agent.log-truncated"));
    let _ = fs::remove_dir_all(&w.base);
}

/// One stolen witness key together with the log key: the thief can make a
/// second history and countersign it, but not reach a 2-of-3 policy, and the
/// honest witnesses hold the proof against the log.
#[test]
fn one_stolen_witness_cannot_carry_a_fork() {
    let w = World::new("stolen-witness");
    let keys: serde_json::Value =
        serde_json::from_str(&ok(LEDGER, &["pubkey", "--store", p(&w.store)], None)).unwrap();
    let kid = keys["key_id"].as_str().unwrap();
    let mut dirs = vec![w.witness.clone()];
    let mut wkeys = vec![w.witness_key.clone()];
    for n in ["second", "stolen"] {
        let d = w.base.join(n);
        let k = ok(
            WITNESS,
            &["init", "--dir", p(&d), "--log-key-id", kid],
            None,
        );
        wkeys.push(k.trim().to_string());
        dirs.push(d);
    }
    let prove = |store: &Path, from: &str| {
        ok(
            LEDGER,
            &["prove", "--store", p(store), "--from-size", from],
            None,
        )
    };
    let observe = |d: &Path, b: &str| run(WITNESS, &["observe", "--dir", p(d), "-"], Some(b));
    // the witness at `d` countersigns the newest checkpoint of `store`
    let countersign = |d: &Path, store: &Path| {
        let size = ok(WITNESS, &["size", "--dir", p(d)], None);
        let o = observe(d, &prove(store, size.trim()));
        assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
        let cosig = String::from_utf8(o.stdout).unwrap();
        ok(
            LEDGER,
            &["add-cosig", "--store", p(store), "-"],
            Some(&cosig),
        );
    };
    w.log_lines(&["one"]);
    w.ship();
    for d in &dirs {
        countersign(d, &w.store);
    }

    // two histories from here: the honest witnesses see one, the thief
    // countersigns the other
    let size = ok(WITNESS, &["size", "--dir", p(&w.witness)], None);
    let fork = w.base.join("fork-store");
    let cp = Command::new("cp")
        .args(["-r", p(&w.store), p(&fork)])
        .status()
        .unwrap();
    assert!(cp.success());
    w.log_lines(&["two"]);
    w.ship();
    countersign(&dirs[0], &w.store);
    countersign(&dirs[1], &w.store);
    let other = r#"{"version":1,"tenant_id":"acme","host_id":"db-1","seq_no":0,"agent_time":1,"type":"log.line","severity":"info","payload":"other"}"#;
    ok(LEDGER, &["append", "--store", p(&fork)], Some(other));
    ok(LEDGER, &["checkpoint", "--store", p(&fork)], None);
    countersign(&dirs[2], &fork);

    let bundle = |store: &Path| -> serde_json::Value {
        serde_json::from_str(&prove(store, size.trim())).unwrap()
    };
    let verdict = |b: &serde_json::Value, threshold: u64| {
        let policy = serde_json::json!({
            "log_keys": keys["log_keys"],
            "witnesses": { "keys": wkeys, "threshold": threshold },
        });
        code(&verify_with(&w.base, b, &policy))
    };
    let (honest, mut forged) = (bundle(&w.store), bundle(&fork));
    assert_eq!(verdict(&honest, 2), 0);
    assert_eq!(verdict(&forged, 1), 0, "the stolen keys do work");
    assert_eq!(verdict(&forged, 2), 1);
    // the same countersignature twice is still one witness, and the honest
    // witnesses' countersignatures do not fit the other history
    let mut cosigs = forged["witness_cosignatures"].as_array().unwrap().clone();
    assert_eq!(cosigs.len(), 1);
    cosigs.push(cosigs[0].clone());
    cosigs.extend(honest["witness_cosignatures"].as_array().unwrap().clone());
    assert_eq!(cosigs.len(), 4);
    forged["witness_cosignatures"] = cosigs.into();
    assert_eq!(verdict(&forged, 2), 1);

    // shown the fork, each honest witness convicts the log
    for d in &dirs[..2] {
        let o = observe(d, &bundle(&fork).to_string());
        assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
        let evidence = String::from_utf8(o.stdout).unwrap();
        let chk = run(WITNESS, &["check-evidence", "-"], Some(&evidence));
        assert_eq!(code(&chk), 0);
    }
    let _ = fs::remove_dir_all(&w.base);
}

/// A host that was switched off cannot be made to look alive by someone
/// without its key: neither a forged heartbeat nor a replayed event counts.
#[test]
fn forged_heartbeats_do_not_hide_silence() {
    let w = World::new("heartbeat");
    w.log_lines(&["a"]);
    w.ship();
    let last_event = || -> serde_json::Value {
        let all = fs::read_to_string(w.events_file()).unwrap();
        serde_json::from_str(all.lines().last().unwrap()).unwrap()
    };
    let genuine = last_event();
    assert_eq!(genuine["event"]["host_id"], "web-1");
    std::thread::sleep(std::time::Duration::from_secs(3));

    let mut replay = genuine["event"].clone();
    replay.as_object_mut().unwrap().remove("ingest_time");
    replay["auth"] = genuine["auth"].clone();
    let mut beat = replay.clone();
    beat["type"] = "agent.heartbeat".into();
    beat["payload"] = "{}".into();
    beat["seq_no"] = (beat["seq_no"].as_u64().unwrap() + 1).into();
    let mut unsigned = beat.clone();
    unsigned.as_object_mut().unwrap().remove("auth");
    // seconds since the last line in the log, as `silence` would see it
    let silent = || {
        let now = last_event()["event"]["ingest_time"].as_u64().unwrap() + 1;
        let o = run(
            LEDGER,
            &[
                "silence",
                "--store",
                p(&w.store),
                "--max-silence",
                "2",
                "--now",
                &now.to_string(),
            ],
            None,
        );
        String::from_utf8_lossy(&o.stdout).contains("SILENT acme/web-1")
    };
    for (what, line) in [("forged", beat), ("unsigned", unsigned), ("replay", replay)] {
        let o = run(
            LEDGER,
            &["append", "--store", p(&w.store), "--require-auth"],
            Some(&line.to_string()),
        );
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("accepted 0"), "{what}: {err}");
        // the refusals are logged, so "now" has moved on
        assert_eq!(last_event()["event"]["tenant_id"], "@ledger");
        assert!(silent(), "{what} event made a silent host look alive");
    }
    // the real agent does end the silence
    w.log_lines(&["b"]);
    w.ship();
    assert!(!silent());
    let _ = fs::remove_dir_all(&w.base);
}

/// Goal G3: a bot that tries everything it finds touches every decoy, and
/// normal traffic touches none.
#[test]
fn a_bot_walking_the_decoys_is_always_seen() {
    let w = World::new("decoys");
    let made: Vec<(&str, String)> = [
        "api-key",
        "cloud-key",
        "db-record",
        "admin-user",
        "config-file",
    ]
    .map(|kind| {
        let args = ["--kind", kind, "--label", "planted on web-1"];
        let cmd = ["decoy-new", "--store", p(&w.store)];
        (kind, ok(LEDGER, &[&cmd[..], &args].concat(), None))
    })
    .into();
    // everything in the planted texts that could be used somewhere
    let mut loot: Vec<(&str, String)> = Vec::new();
    for (kind, text) in &made {
        for l in text.lines().filter(|l| !l.starts_with("DB_HOST")) {
            let v = l.rsplit('=').next().unwrap().trim();
            loot.push((kind, v.to_string()));
        }
    }
    assert_eq!(loot.len(), 8, "{made:?}");
    // the list is for the operator's eyes only, and the log names no value
    let private = |f: &str| {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(w.store.join(f)).unwrap().permissions().mode() & 0o777
    };
    assert_eq!(private("decoys.json"), 0o600);
    let log = fs::read_to_string(w.events_file()).unwrap();
    assert!(loot.iter().all(|(_, v)| !log.contains(v.as_str())));
    assert_eq!(log.matches("ledger.decoy-registered").count(), 5);

    let touches = || {
        let o = run(LEDGER, &["decoy-touches", "--store", p(&w.store)], None);
        (code(&o), String::from_utf8_lossy(&o.stdout).into_owned())
    };
    // normal traffic, some of it as close to the decoys as it can get
    let mut normal: Vec<String> = (0..20u64)
        .map(|i| {
            let k = i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            match i % 5 {
                0 => format!("GET /v1/items?key=key_live_{k:040x} 200"),
                1 => format!("accepted publickey for svc-backup-{:06x}", k >> 40),
                2 => format!("SELECT * FROM customers WHERE id='cus_{k:016x}'"),
                3 => format!("assumed role with AKIA{:016X}", k),
                _ => format!("DB_HOST=127.0.0.1 DB_USER=app_{:010x} connected", k >> 24),
            }
        })
        .collect();
    normal.extend(loot.iter().map(|(_, v)| format!("GET /{}", &v[1..])));
    normal.extend(
        loot.iter()
            .map(|(_, v)| format!("GET /{}", &v[..v.len() - 1])),
    );
    w.log_lines(&normal.iter().map(String::as_str).collect::<Vec<_>>());
    let report = w.ship();
    assert!(!report.contains("DECOY"), "{report}");
    assert_eq!(touches(), (0, String::new()));

    // the bot tries each thing it found, one at a time
    for (kind, v) in &loot {
        w.log_lines(&[&format!(
            r#"192.0.2.66 - - "POST /login HTTP/1.1" 401 token="{v}" ua="curl""#
        )]);
        let report = w.ship();
        // the second value of one decoy, from the same host, is no news
        let first = loot.iter().find(|(k, _)| k == kind).unwrap().1 == *v;
        let alerts = report.matches("DECOY TOUCHED").count();
        assert_eq!(alerts, usize::from(first), "{report}");
        assert!(!first || report.contains(&format!("({kind}, planted on web-1)")));
    }
    let (c, out) = touches();
    assert_eq!((c, out.lines().count()), (1, 5), "{out}");
    let count = |kind: &str| {
        let l = out.lines().find(|l| l.contains(&format!("({kind},")));
        l.unwrap().split(": ").nth(1).unwrap().to_string()
    };
    assert!(count("api-key").starts_with("1 event(s)"), "{out}");
    assert!(count("cloud-key").starts_with("2 event(s)"), "{out}");
    assert!(count("config-file").starts_with("3 event(s)"), "{out}");
    // each alert is in the log, and the log is in order
    let log = fs::read_to_string(w.events_file()).unwrap();
    assert_eq!(log.matches("ledger.decoy-touched").count(), 5);
    assert!(w.verify_store().status.success());

    // emptying the list does not make it look as if nothing had happened
    let list = w.store.join("decoys.json");
    for empty in [true, false] {
        if empty {
            fs::write(&list, "[]").unwrap();
        } else {
            fs::remove_file(&list).unwrap();
        }
        let o = run(LEDGER, &["decoy-touches", "--store", p(&w.store)], None);
        let (out, err) = (
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr),
        );
        assert_eq!((code(&o), out.lines().count()), (1, 5), "{out}{err}");
        assert_eq!(err.matches("not watched").count(), 5, "{err}");
    }
    // an alert owed from a crash reaches whoever opens the store next,
    // whatever the command
    let owed = World::new("decoys-owed");
    let new = ["decoy-new", "--store", p(&owed.store), "--kind", "api-key"];
    let bait = ok(LEDGER, &[&new[..], &["--label", "x"]].concat(), None);
    owed.log_lines(&[bait.trim()]);
    assert!(owed.ship().contains("DECOY TOUCHED"));
    let log = fs::read_to_string(owed.events_file()).unwrap();
    let keep: String = log
        .split_inclusive('\n')
        .take_while(|l| !l.contains("ledger.decoy-touched"))
        .collect();
    assert!(keep.len() < log.len());
    fs::write(owed.events_file(), keep).unwrap();
    fs::write(owed.store.join("checkpoints.jsonl"), "").unwrap();
    for told in [true, false] {
        let o = run(LEDGER, &["checkpoint", "--store", p(&owed.store)], None);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(err.contains("DECOY TOUCHED"), told, "{err}");
    }
    let _ = fs::remove_dir_all(&owed.base);

    // a list emptied before anything was touched is noticed as well
    let quiet = World::new("decoys-quiet");
    let new = ["decoy-new", "--store", p(&quiet.store), "--kind", "api-key"];
    ok(LEDGER, &[&new[..], &["--label", "x"]].concat(), None);
    fs::write(quiet.store.join("decoys.json"), "[]").unwrap();
    for cmd in ["decoy-touches", "decoys"] {
        let o = run(LEDGER, &[cmd, "--store", p(&quiet.store)], None);
        assert_eq!(code(&o), 1, "{cmd}");
    }
    let o = run(LEDGER, &["append", "--store", p(&quiet.store)], Some(""));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not watched"));
    let _ = fs::remove_dir_all(&quiet.base);
    let _ = fs::remove_dir_all(&w.base);
}

#[test]
fn clocks_that_disagree_are_reported() {
    let w = World::new("clock");
    w.log_lines(&["a"]);
    w.ship();
    let clock = |args: &[&str]| {
        let o = run(
            LEDGER,
            &[&["clock", "--store", p(&w.store)], args].concat(),
            None,
        );
        (code(&o), String::from_utf8_lossy(&o.stdout).into_owned())
    };
    assert_eq!(clock(&[]), (0, String::new()));

    // a host that claims the future, then the past
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for (seq, t) in [(0, now + 4000), (1, now - 8000)] {
        let line = format!(
            r#"{{"version":1,"tenant_id":"acme","host_id":"db-1","seq_no":{seq},"agent_time":{t},"type":"x","severity":"info","payload":""}}"#
        );
        let o = run(LEDGER, &["append", "--store", p(&w.store)], Some(&line));
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("accepted 1"), "{err}");
    }
    let (c, out) = clock(&[]);
    assert_eq!(c, 1, "{out}");
    for (what, secs) in [
        ("claims times in the future", 4000),
        ("claims times long before its events arrived", 8000),
        ("set its clock back", 12000),
    ] {
        let line = out.lines().find(|l| l.contains(what)).expect(what);
        assert!(line.starts_with("CLOCK acme/db-1 "), "{line}");
        let worst: u64 = line
            .rsplit(' ')
            .next()
            .unwrap()
            .trim_end_matches('s')
            .parse()
            .unwrap();
        assert!(worst.abs_diff(secs) <= 60, "{line}");
    }
    assert!(!out.contains("web-1") && !out.contains("@ledger"), "{out}");
    // wider limits accept it
    let wide = ["--max-skew", "20000", "--max-delay", "20000"];
    assert_eq!(clock(&wide).0, 0);
    let _ = fs::remove_dir_all(&w.base);
}

#[test]
fn operational_safety_checks() {
    let w = World::new("ops");
    w.log_lines(&["a"]);
    w.ship();

    // silence: nothing for a long time -> reported
    let far = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600)
        .to_string();
    let o = run(
        LEDGER,
        &[
            "silence",
            "--store",
            p(&w.store),
            "--max-silence",
            "60",
            "--now",
            &far,
        ],
        None,
    );
    assert_eq!(code(&o), 1);
    assert!(String::from_utf8_lossy(&o.stdout).contains("SILENT acme/web-1"));
    assert_eq!(
        code(&run(
            LEDGER,
            &["silence", "--store", p(&w.store), "--max-silence", "600"],
            None
        )),
        0
    );

    // a crash mid-write leaves a torn line: reported, then repaired and logged
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(w.events_file())
        .unwrap();
    f.write_all(b"{\"event\":{\"vers").unwrap();
    drop(f);
    let o = w.verify_store();
    assert!(String::from_utf8_lossy(&o.stderr).contains("incomplete final line"));
    ok(LEDGER, &["checkpoint", "--store", p(&w.store)], None);
    assert!(fs::read_to_string(w.events_file())
        .unwrap()
        .contains("ledger.recovered-torn-write"));
    assert!(w.verify_store().status.success());

    // a second writer is locked out while the first runs, and the lock
    // disappears with the process (no stale lock after a crash or kill)
    let spawn_holder = || {
        Command::new(LEDGER)
            .args(["append", "--store", p(&w.store)])
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let mut holder = spawn_holder();
    let mut locked = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        // if our probe won the race, the holder was refused and exited: retry
        if holder.try_wait().unwrap().is_some() {
            holder = spawn_holder();
        }
        let o = run(LEDGER, &["checkpoint", "--store", p(&w.store)], None);
        if code(&o) == 2 && String::from_utf8_lossy(&o.stderr).contains("in use") {
            locked = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(locked, "second writer was not locked out");
    holder.kill().unwrap();
    holder.wait().unwrap();
    ok(LEDGER, &["checkpoint", "--store", p(&w.store)], None);

    // init never overwrites an existing store or agent
    assert_ne!(
        code(&run(LEDGER, &["init", "--store", p(&w.store)], None)),
        0
    );
    assert_ne!(
        code(&run(
            AGENT,
            &[
                "init",
                "--state",
                p(&w.agent),
                "--tenant",
                "a",
                "--host",
                "b"
            ],
            None
        )),
        0
    );

    // secrets readable by others are refused
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let k = w.store.join("keys.json");
        assert_eq!(
            fs::metadata(&k).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&k, fs::Permissions::from_mode(0o644)).unwrap();
        let o = run(LEDGER, &["checkpoint", "--store", p(&w.store)], None);
        assert_eq!(code(&o), 2);
        assert!(String::from_utf8_lossy(&o.stderr).contains("chmod 600"));
        fs::set_permissions(&k, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            fs::metadata(&w.agent).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // usage errors are clean
    assert_eq!(
        code(&run(
            LEDGER,
            &["prove", "--store", p(&w.store), "--indx", "1"],
            None
        )),
        2
    );
    assert_eq!(
        code(&run(
            LEDGER,
            &["prove", "--store", p(&w.store), "--index", "999"],
            None
        )),
        1
    );
    assert_eq!(
        code(&run(
            WITNESS,
            &["observe", "--dir", p(&w.witness), "-"],
            Some("{}")
        )),
        1
    );
    assert_eq!(
        code(&run(WITNESS, &["check-evidence", "-"], Some("garbage"))),
        1
    );
    let _ = fs::remove_dir_all(&w.base);
}

#[test]
fn log_key_rotation_is_followed_by_witnesses_and_auditors() {
    let w = World::new("rotation");
    let keys1: serde_json::Value =
        serde_json::from_str(&ok(LEDGER, &["pubkey", "--store", p(&w.store)], None)).unwrap();
    w.log_lines(&["sshd: accepted publickey for alice"]);
    w.ship();
    assert!(w.witness_round().status.success());

    // rotate: the old key's last checkpoint covers the handover
    let o = run(LEDGER, &["rotate-key", "--store", p(&w.store)], None);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let keys2: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_ne!(keys2["key_id"], keys1["key_id"]);
    assert_eq!(keys2["first_key_id"], keys1["key_id"]);
    assert_eq!(keys2["rotations"], 1);
    assert!(String::from_utf8_lossy(&o.stderr).contains("must never sign again"));
    assert!(!w.store.join("keys.next.json").exists());

    // the witness (pinned to the first key) follows, across the handover
    w.log_lines(&["sudo: alice : COMMAND=/bin/ls"]);
    w.ship();
    let o = w.witness_round();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        fs::read_to_string(w.witness.join("rotations.jsonl"))
            .unwrap()
            .lines()
            .count()
            == 1
    );
    assert!(w.verify_store().status.success());

    // an auditor who pinned the first key verifies the newest checkpoint
    let mut b: serde_json::Value = serde_json::from_str(&ok(
        LEDGER,
        &["prove", "--store", p(&w.store), "--index", "0"],
        None,
    ))
    .unwrap();
    let policy = serde_json::json!({
        "log_keys": keys1["log_keys"],
        "witnesses": { "keys": [w.witness_key], "threshold": 1 },
    });
    let o = verify_with(&w.base, &b, &policy);
    let report = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 0, "{report}");
    assert!(
        report.contains("1 followed from the pinned key"),
        "{report}"
    );
    // dropping the rotation from the bundle breaks the pin
    b.as_object_mut().unwrap().remove("key_rotations");
    assert_eq!(code(&verify_with(&w.base, &b, &policy)), 1);

    // usage errors
    let o = run(
        LEDGER,
        &["rotate-key", "--store", p(&w.store), "--pkcs11-key", "x"],
        None,
    );
    assert_eq!(code(&o), 2);
    let _ = fs::remove_dir_all(&w.base);
}

/// A write that fails half way (a full disk, a quota) must leave nothing
/// behind: the half line would swallow the next event and make the whole log
/// unreadable. The test runs itself again in a process whose files may not
/// grow past 4 KiB, then lifts that limit, as freeing disk space would.
#[cfg(target_os = "linux")]
#[test]
fn a_full_disk_leaves_no_half_written_lines() {
    use mnz1996_ledger::store::{Outcome, Store, Submission};
    use mnz1996_ledger::Event;

    let Some(store) = std::env::var_os("MNZ_FULL_DISK_STORE") else {
        let d = tmp("full-disk");
        let o = Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -S -f 8; exec \"$@\"", "sh"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "a_full_disk_leaves_no_half_written_lines"])
            .env("MNZ_FULL_DISK_STORE", d.join("log"))
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        let _ = fs::remove_dir_all(&d);
        return;
    };
    let store = PathBuf::from(store);
    let line = |seq_no: u64| {
        let e = Event {
            version: 1,
            tenant_id: "acme".into(),
            host_id: "web-1".into(),
            seq_no,
            agent_time: 1,
            ingest_time: 0,
            event_type: "log.line".into(),
            severity: "info".into(),
            payload: "x".repeat(1000),
        };
        serde_json::to_string(&Submission::from_event(&e, None)).unwrap()
    };
    Store::init(&store).unwrap();
    let mut s = Store::open(&store, true).unwrap();
    let mut n = 0;
    while let Ok(o) = s.submit(&line(n), false) {
        assert_eq!(o, Outcome::Accepted { gap: None });
        n += 1;
        assert!(n < 10, "the limit never took effect");
    }
    assert!(n > 0);
    s.submit(&line(n), false).unwrap_err(); // still full
    s.checkpoint().unwrap_err(); // a checkpoint is larger than the limit

    let pid = std::process::id().to_string();
    let lifted = Command::new("prlimit")
        .args(["--pid", &pid, "--fsize=unlimited"])
        .status()
        .unwrap();
    assert!(lifted.success());

    // the event that did not fit is sent again and nothing was lost
    for i in n..n + 3 {
        assert_eq!(
            s.submit(&line(i), false).unwrap(),
            Outcome::Accepted { gap: None }
        );
    }
    s.checkpoint().unwrap();
    s.prove(None, Some(n), None).unwrap();
    drop(s);
    let r = Store::open(&store, false).unwrap().verify();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!((r.events as u64, r.checkpoints), (n + 3, 1));
}

/// Payloads (and, for the agent's own notices, types) of agent output.
fn said(out: &str) -> Vec<String> {
    out.lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .map(|v| match v["type"].as_str().unwrap() {
            "log.line" => v["payload"].as_str().unwrap().to_string(),
            t => t.to_string(),
        })
        .collect()
}

/// logrotate renames the log and starts a new file. When the new file was
/// already longer than the old position, its first lines used to be skipped
/// without a word.
#[cfg(unix)]
#[test]
fn a_rotated_log_is_read_from_its_start_and_reported() {
    let d = tmp("rotate");
    let (st, log) = (d.join("a.json"), d.join("app.log"));
    ok(
        AGENT,
        &["init", "--state", p(&st), "--tenant", "t", "--host", "h"],
        None,
    );
    let run = || {
        said(&ok(
            AGENT,
            &["run", "--state", p(&st), "--file", p(&log)],
            None,
        ))
    };
    fs::write(&log, "old1\nold2\n").unwrap();
    assert_eq!(run(), ["old1", "old2"]);
    assert!(run().is_empty());
    fs::rename(&log, d.join("app.log.1")).unwrap();
    fs::write(&log, "new1\nnew2\nnew3\n").unwrap();
    assert_eq!(run(), ["agent.log-replaced", "new1", "new2", "new3"]);
    assert!(run().is_empty());
    // emptied in place, as `copytruncate` does
    fs::write(&log, "x\n").unwrap();
    assert_eq!(run(), ["agent.log-truncated", "x"]);
    let _ = fs::remove_dir_all(&d);
}

/// A running agent still holds the old file and reads it to its end first.
#[cfg(unix)]
#[test]
fn a_running_agent_finishes_the_old_log_before_the_new_one() {
    use std::io::{BufRead, BufReader};
    let d = tmp("rotate-follow");
    let (st, log) = (d.join("a.json"), d.join("app.log"));
    ok(
        AGENT,
        &["init", "--state", p(&st), "--tenant", "t", "--host", "h"],
        None,
    );
    fs::write(&log, "old1\n").unwrap();
    let mut c = Command::new(AGENT)
        .args(["run", "--follow", "--heartbeat", "0"])
        .args(["--state", p(&st), "--file", p(&log)])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(c.stdout.take().unwrap()).lines();
    let mut next = || said(&lines.next().unwrap().unwrap()).remove(0);
    assert_eq!(next(), "old1");
    fs::rename(&log, d.join("app.log.1")).unwrap();
    // the program being logged has not noticed yet and writes to the old file
    let mut old = fs::OpenOptions::new()
        .append(true)
        .open(d.join("app.log.1"))
        .unwrap();
    old.write_all(b"late\n").unwrap();
    fs::write(&log, "new1\nnew2\nnew3\n").unwrap();
    let got: Vec<String> = (0..5).map(|_| next()).collect();
    c.kill().unwrap();
    c.wait().unwrap();
    assert_eq!(got, ["late", "agent.log-replaced", "new1", "new2", "new3"]);
    let _ = fs::remove_dir_all(&d);
}

/// Emptying the old log after its renaming, before the agent has seen a new
/// one, used to go unreported: the agent went on as if it had read it all.
#[cfg(unix)]
#[test]
fn a_log_emptied_after_its_rotation_is_reported() {
    use std::io::{BufRead, BufReader};
    let d = tmp("rotate-emptied");
    let (st, log) = (d.join("a.json"), d.join("app.log"));
    ok(
        AGENT,
        &["init", "--state", p(&st), "--tenant", "t", "--host", "h"],
        None,
    );
    fs::write(&log, "old1\n").unwrap();
    let mut c = Command::new(AGENT)
        .args(["run", "--follow", "--heartbeat", "0"])
        .args(["--state", p(&st), "--file", p(&log)])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(c.stdout.take().unwrap()).lines();
    let mut next = || said(&lines.next().unwrap().unwrap()).remove(0);
    assert_eq!(next(), "old1");
    fs::rename(&log, d.join("app.log.1")).unwrap();
    fs::write(d.join("app.log.1"), "x\n").unwrap();
    fs::write(&log, "new1\nnew2\nnew3\n").unwrap();
    let got: Vec<String> = (0..4).map(|_| next()).collect();
    c.kill().unwrap();
    c.wait().unwrap();
    let want = ["agent.log-truncated", "x", "agent.log-replaced", "new1"];
    assert_eq!(got, want);
    let _ = fs::remove_dir_all(&d);
}

/// Checking a log must not take its signing keys: an auditor gets a copy
/// without any secret, and every command that only reads works on it.
#[test]
fn a_store_is_read_without_its_secrets() {
    let w = World::new("no-secrets");
    let s = p(&w.store);
    ok(
        LEDGER,
        &["c2sp-init", "--store", s, "--origin", "log.example/a"],
        None,
    );
    let decoy = ["--kind", "cloud-key", "--label", "on web-1"];
    let mut args = vec!["decoy-new", "--store", s];
    args.extend(decoy);
    ok(LEDGER, &args, None);
    ok(LEDGER, &["checkpoint", "--store", s], None);
    ok(LEDGER, &["rotate-key", "--store", s], None);
    ok(LEDGER, &["checkpoint", "--store", s], None);

    let copy = w.base.join("copy");
    fs::create_dir(&copy).unwrap();
    let mut secrets = 0;
    for f in fs::read_dir(&w.store).unwrap() {
        let f = f.unwrap();
        let name = f.file_name().into_string().unwrap();
        if ["keys.json", "c2sp.json", "decoys.json"].contains(&name.as_str()) {
            secrets += 1;
        } else if f.file_type().unwrap().is_file() {
            fs::copy(f.path(), copy.join(name)).unwrap();
        }
    }
    assert_eq!(secrets, 3);
    let c = p(&copy);
    let o = run(LEDGER, &["verify-store", "--store", c], None);
    let said = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 0, "{said}");
    // whose log it is stays the auditor's to judge: the key is named
    let keys: serde_json::Value =
        serde_json::from_str(&ok(LEDGER, &["pubkey", "--store", s], None)).unwrap();
    assert!(said.contains(keys["key_id"].as_str().unwrap()), "{said}");
    for cmd in [
        vec!["pubkey"],
        vec!["prove", "--index", "0", "--from-size", "1"],
        vec!["c2sp-vkeys"],
        vec!["c2sp-checkpoint"],
        vec!["silence", "--max-silence", "99999999999"],
        vec!["clock"],
    ] {
        let on = |dir| {
            let mut a = vec![cmd[0], "--store", dir];
            a.extend(&cmd[1..]);
            ok(LEDGER, &a, None)
        };
        assert_eq!(on(c), on(s), "{cmd:?}");
    }
    let out = copy.join("www");
    ok(
        LEDGER,
        &["c2sp-export", "--store", c, "--out", p(&out)],
        None,
    );
    // writing still needs them
    assert_eq!(code(&run(LEDGER, &["checkpoint", "--store", c], None)), 2);
    // the copy holds no secret under another name
    let secret: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(w.store.join("keys.json")).unwrap()).unwrap();
    let public = fs::read_to_string(copy.join("public.json")).unwrap();
    for k in ["ed25519_seed", "mldsa_seed"] {
        assert!(!public.contains(secret[k].as_str().unwrap()));
    }
    let _ = fs::remove_dir_all(&w.base);
}

/// When a write in a batch fails, none of the batch is kept: its senders
/// were not told "accepted", and they send again. The store refuses to go
/// on until it is opened again.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_batch_leaves_nothing_behind() {
    use mnz1996_ledger::store::{Outcome, Store, Submission};
    use mnz1996_ledger::Event;

    let Some(store) = std::env::var_os("MNZ_FAILED_BATCH_STORE") else {
        let d = tmp("failed-batch");
        let o = Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -S -f 8; exec \"$@\"", "sh"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "a_failed_batch_leaves_nothing_behind"])
            .env("MNZ_FAILED_BATCH_STORE", d.join("log"))
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        let _ = fs::remove_dir_all(&d);
        return;
    };
    let store = PathBuf::from(store);
    let line = |seq_no: u64| {
        let e = Event {
            version: 1,
            tenant_id: "acme".into(),
            host_id: "web-1".into(),
            seq_no,
            agent_time: 1,
            ingest_time: 0,
            event_type: "log.line".into(),
            severity: "info".into(),
            payload: "x".repeat(1000),
        };
        serde_json::to_string(&Submission::from_event(&e, None)).unwrap()
    };
    Store::init(&store).unwrap();
    let mut s = Store::open(&store, true).unwrap();
    // a signed checkpoint is larger than the limit: none before it is lifted
    s.submit(&line(0), false).unwrap();
    let before = fs::read(store.join("events.jsonl")).unwrap();
    s.begin_batch().unwrap();
    let mut n = 1;
    while s.submit(&line(n), false).is_ok() {
        n += 1;
        assert!(n < 10, "the limit never took effect");
    }
    assert!(n > 2, "the batch held events before it failed");
    assert_eq!(fs::read(store.join("events.jsonl")).unwrap(), before);
    let e = s.submit(&line(n), false).unwrap_err();
    assert!(e.contains("open"), "{e}");
    assert!(s.commit_batch().is_err());
    assert!(s.checkpoint().is_err());

    let pid = std::process::id().to_string();
    let lifted = Command::new("prlimit")
        .args(["--pid", &pid, "--fsize=unlimited"])
        .status()
        .unwrap();
    assert!(lifted.success());
    s.reopen().unwrap();
    for i in 1..4 {
        assert_eq!(
            s.submit(&line(i), false).unwrap(),
            Outcome::Accepted { gap: None }
        );
    }
    s.checkpoint().unwrap();
    drop(s);
    let r = Store::open(&store, false).unwrap().verify();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(r.events, 4);
}

/// `mnz-ledger append` writes in batches with one sync each. When a write
/// fails, the batch it was in is cut off whole, and the command says how
/// far the input is stored, so the rest can be sent again.
#[cfg(target_os = "linux")]
#[test]
fn append_says_where_to_resume_after_a_failed_batch() {
    use mnz1996_ledger::store::Submission;
    use mnz1996_ledger::Event;

    let d = tmp("append-resume");
    let store = d.join("log");
    ok(LEDGER, &["init", "--store", p(&store)], None);
    let input: String = (0..600)
        .map(|seq_no| {
            let e = Event {
                version: 1,
                tenant_id: "acme".into(),
                host_id: "web-1".into(),
                seq_no,
                agent_time: 1,
                ingest_time: 0,
                event_type: "log.line".into(),
                severity: "info".into(),
                payload: "x".repeat(1000),
            };
            serde_json::to_string(&Submission::from_event(&e, None)).unwrap() + "\n"
        })
        .collect();
    // room for the first batch of 256 lines, not for the second
    let mut child = Command::new("sh")
        .args([
            "-c",
            "trap '' XFSZ; exec prlimit --fsize=450000 -- \"$@\"",
            "sh",
            LEDGER,
            "append",
            "--store",
            p(&store),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // the command may stop before reading everything
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let o = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 2, "{err}");
    assert!(
        err.contains("lines 1 to 256 are stored; send the lines after line 256 again"),
        "{err}"
    );
    let stored = fs::read_to_string(store.join("events.jsonl")).unwrap();
    assert_eq!(stored.lines().count(), 256);
    assert!(stored.ends_with('\n'));

    // sending the rest again completes the log
    let rest: String = input
        .lines()
        .skip(256)
        .map(|l| l.to_owned() + "\n")
        .collect();
    run(LEDGER, &["append", "--store", p(&store)], Some(&rest));
    ok(LEDGER, &["verify-store", "--store", p(&store)], None);
    let stored = fs::read_to_string(store.join("events.jsonl")).unwrap();
    assert_eq!(stored.lines().count(), 600);
    let _ = fs::remove_dir_all(&d);
}

/// `archive` moves old events out of events.jsonl, and the log works as
/// before: proofs, verify-store, new events.
#[test]
fn old_events_are_archived_and_the_log_goes_on() {
    let d = tmp("archive");
    let store = d.join("log");
    ok(LEDGER, &["init", "--store", p(&store)], None);
    let line = |seq: u64| {
        format!(
            "{{\"version\":1,\"tenant_id\":\"acme\",\"host_id\":\"web-1\",\"seq_no\":{seq},\
             \"agent_time\":1,\"type\":\"log.line\",\"severity\":\"info\",\"payload\":\"p{seq}\"}}\n"
        )
    };
    let input: String = (0..600).map(line).collect();
    ok(LEDGER, &["append", "--store", p(&store)], Some(&input));
    ok(LEDGER, &["checkpoint", "--store", p(&store)], None);
    let events = store.join("events.jsonl");
    let before = fs::read_to_string(&events).unwrap().lines().count();
    let o = run(
        LEDGER,
        &["archive", "--store", p(&store), "--keep", "100"],
        None,
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    let first = before - 100;
    let file = format!("archive/events-000000000000-{:012}.jsonl", first - 1);
    assert!(err.contains(&file), "{err}");
    assert!(store.join(&file).exists());
    assert_eq!(fs::read_to_string(&events).unwrap().lines().count(), 100);
    // nothing old enough is left
    let o = run(
        LEDGER,
        &["archive", "--store", p(&store), "--keep", "100"],
        None,
    );
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("nothing to archive"));
    // an archived event is still proven; the log goes on
    ok(
        LEDGER,
        &["prove", "--store", p(&store), "--index", "3"],
        None,
    );
    let more: String = (600..650).map(line).collect();
    ok(LEDGER, &["append", "--store", p(&store)], Some(&more));
    ok(LEDGER, &["checkpoint", "--store", p(&store)], None);
    ok(LEDGER, &["verify-store", "--store", p(&store)], None);
    // --keep is required
    let o = run(LEDGER, &["archive", "--store", p(&store)], None);
    assert_eq!(code(&o), 2);
    let _ = fs::remove_dir_all(&d);
}

/// `compress-archive` puts a gzip copy (what `zcat` reads) in the place of
/// each archived file, and the log works as before.
#[test]
fn archived_files_are_compressed() {
    let d = tmp("compress");
    let store = d.join("log");
    ok(LEDGER, &["init", "--store", p(&store)], None);
    let input: String = (0..600)
        .map(|seq| {
            format!(
                "{{\"version\":1,\"tenant_id\":\"acme\",\"host_id\":\"web-1\",\"seq_no\":{seq},\
                 \"agent_time\":1,\"type\":\"log.line\",\"severity\":\"info\",\"payload\":\"p{seq}\"}}\n"
            )
        })
        .collect();
    ok(LEDGER, &["append", "--store", p(&store)], Some(&input));
    ok(LEDGER, &["checkpoint", "--store", p(&store)], None);
    let o = run(LEDGER, &["compress-archive", "--store", p(&store)], None);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("nothing to compress"));
    ok(
        LEDGER,
        &["archive", "--store", p(&store), "--keep", "100"],
        None,
    );
    let archive = store.join("archive");
    let name = fs::read_dir(&archive)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .find(|n| n.starts_with("events-"))
        .unwrap();
    let original = fs::read(archive.join(&name)).unwrap();
    let o = run(LEDGER, &["compress-archive", "--store", p(&store)], None);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(err.contains("compressed 1 archived file"), "{err}");
    assert!(!archive.join(&name).exists());
    let mut back = Vec::new();
    std::io::Read::read_to_end(
        &mut flate2::read::MultiGzDecoder::new(
            fs::File::open(archive.join(format!("{name}.gz"))).unwrap(),
        ),
        &mut back,
    )
    .unwrap();
    assert_eq!(back, original);
    ok(
        LEDGER,
        &["prove", "--store", p(&store), "--index", "3"],
        None,
    );
    ok(LEDGER, &["verify-store", "--store", p(&store)], None);
    let o = run(LEDGER, &["compress-archive", "--store", p(&store)], None);
    assert!(String::from_utf8_lossy(&o.stderr).contains("nothing to compress"));
    let _ = fs::remove_dir_all(&d);
}

/// A witness countersigns with ML-DSA-44 beside Ed25519; pinned so, it
/// counts only with both.
#[test]
fn witnesses_countersign_with_ml_dsa_44_beside_ed25519() {
    let w = World::new("hybrid-witness");
    w.log_lines(&["one"]);
    w.ship();
    let key = ok(WITNESS, &["add-mldsa44", "--dir", p(&w.witness)], None);
    let key = key.trim().to_string();
    assert!(key.starts_with(&format!("{}+", w.witness_key)), "{key}");
    assert_eq!(
        ok(WITNESS, &["pubkey", "--dir", p(&w.witness)], None).trim(),
        key
    );
    assert_ne!(
        code(&run(
            WITNESS,
            &["add-mldsa44", "--dir", p(&w.witness)],
            None
        )),
        0
    );
    assert!(w.witness_round().status.success());
    assert!(w.verify_store().status.success());
    let keys: serde_json::Value =
        serde_json::from_str(&ok(LEDGER, &["pubkey", "--store", p(&w.store)], None)).unwrap();
    let b: serde_json::Value = serde_json::from_str(&ok(
        LEDGER,
        &["prove", "--store", p(&w.store), "--index", "0"],
        None,
    ))
    .unwrap();
    assert!(b["witness_cosignatures"][0]["mldsa44"]["signature"].is_string());
    let verify = |pin: &str| {
        let policy = serde_json::json!({
            "log_keys": keys["log_keys"],
            "witnesses": { "keys": [pin], "threshold": 1 },
        });
        code(&verify_with(&w.base, &b, &policy))
    };
    assert_eq!(verify(&key), 0);
    assert_eq!(verify(&w.witness_key), 0);
    // pinned with another ML-DSA key: not counted
    let other = tmp("hybrid-witness-other");
    let kid = keys["key_id"].as_str().unwrap_or_default().to_string();
    let k2 = ok(
        WITNESS,
        &[
            "init",
            "--dir",
            p(&other),
            "--log-key-id",
            &kid,
            "--mldsa44",
        ],
        None,
    );
    let (_, ml2) = k2.trim().split_once('+').unwrap();
    assert_ne!(verify(&format!("{}+{ml2}", w.witness_key)), 0);
    // without its ML-DSA half, a hybrid pin does not count
    let mut bare = b.clone();
    bare["witness_cosignatures"][0]
        .as_object_mut()
        .unwrap()
        .remove("mldsa44");
    let policy = serde_json::json!({
        "log_keys": keys["log_keys"],
        "witnesses": { "keys": [key], "threshold": 1 },
    });
    assert_ne!(code(&verify_with(&w.base, &bare, &policy)), 0);
    let _ = fs::remove_dir_all(&other);
    let _ = fs::remove_dir_all(&w.base);
}

/// An agent signs with ML-DSA-44 beside Ed25519: one enrolled so from the
/// start, one that takes it on at its next key. The ledger then wants both.
#[test]
fn agents_sign_with_ml_dsa_44_beside_ed25519() {
    let w = World::new("hybrid");
    w.log_lines(&["before"]);
    assert!(w.ship().contains("rejected 0"));
    // web-1 takes on ML-DSA-44: from its next key (two lines on, at
    // --epoch-events 2), announced under Ed25519 alone
    ok(AGENT, &["add-mldsa44", "--state", p(&w.agent)], None);
    assert_ne!(
        code(&run(AGENT, &["add-mldsa44", "--state", p(&w.agent)], None)),
        0
    );
    w.log_lines(&["one", "two", "three"]);
    let report = w.ship();
    assert!(
        report.contains("accepted 4") && report.contains("rejected 0"),
        "{report}"
    );
    let key = ok(AGENT, &["pubkey", "--state", p(&w.agent)], None);
    assert!(key.trim().contains('+'));
    let events = |w: &World| -> Vec<serde_json::Value> {
        fs::read_to_string(w.events_file())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    };
    let signed: Vec<bool> = events(&w)
        .iter()
        .filter(|v| v["event"]["host_id"] == "web-1")
        .map(|v| v["auth"]["mldsa44"].is_string())
        .collect();
    assert_eq!(signed, [false, false, false, true, true]);
    // web-2 is made hybrid, and enrolled with both halves
    let st2 = w.base.join("agent2.json");
    let k2 = ok(
        AGENT,
        &[
            "init",
            "--state",
            p(&st2),
            "--tenant",
            "acme",
            "--host",
            "web-2",
            "--mldsa44",
        ],
        None,
    );
    ok(
        LEDGER,
        &[
            "register-host",
            "--store",
            p(&w.store),
            "--tenant",
            "acme",
            "--host",
            "web-2",
            "--key",
            k2.trim(),
        ],
        None,
    );
    let log2 = w.base.join("web2.log");
    fs::write(&log2, "hello\n").unwrap();
    let subs = ok(
        AGENT,
        &["run", "--state", p(&st2), "--file", p(&log2)],
        None,
    );
    // without its ML-DSA-44 signature, the line is refused
    let mut v: serde_json::Value = serde_json::from_str(subs.trim()).unwrap();
    v["auth"].as_object_mut().unwrap().remove("mldsa44");
    let o = run(
        LEDGER,
        &["append", "--store", p(&w.store), "--require-auth"],
        Some(&v.to_string()),
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("ML-DSA-44") && err.contains("accepted 0"),
        "{err}"
    );
    let o = run(
        LEDGER,
        &["append", "--store", p(&w.store), "--require-auth"],
        Some(&subs),
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("accepted 1"));
    ok(LEDGER, &["checkpoint", "--store", p(&w.store)], None);
    assert!(w.witness_round().status.success());
    let o = w.verify_store();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // an ML-DSA-44 signature changed on disk is found
    let text = fs::read_to_string(w.events_file()).unwrap();
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let at = lines
        .iter()
        .rposition(|l| l.contains("\"mldsa44\":\""))
        .unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&lines[at]).unwrap();
    let sig = v["auth"]["mldsa44"].as_str().unwrap().to_string();
    let flipped = if sig.starts_with('0') { "1" } else { "0" };
    v["auth"]["mldsa44"] = format!("{flipped}{}", &sig[1..]).into();
    lines[at] = v.to_string();
    fs::write(w.events_file(), lines.join("\n") + "\n").unwrap();
    let o = w.verify_store();
    let out = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success());
    assert!(out.contains("ML-DSA-44 signature does not verify"), "{out}");
    let _ = fs::remove_dir_all(&w.base);
}

#[test]
fn sealed_records_are_stored_encrypted_and_proven_without_their_key() {
    let w = World::new("sealed");
    ok(LEDGER, &["seal-records", "--store", p(&w.store)], None);
    // three lines: the agent announces its next key after two (--epoch-events 2)
    w.log_lines(&[
        "sshd: accepted publickey for alice",
        "sudo: alice : COMMAND=/bin/ls",
        "sshd: accepted publickey for carol",
    ]);
    let report = w.ship();
    assert!(report.contains("rejected 0"), "{report}");
    assert!(w.witness_round().status.success());
    assert!(w.verify_store().status.success());
    // the agent signed each line; neither the line nor its signature is
    // anywhere but in the keys' folder
    let ev = fs::read_to_string(w.events_file()).unwrap();
    assert!(!ev.contains("alice") && !ev.contains("carol"), "{ev}");
    assert!(ev.contains("agent.key"), "key announcements stay readable");
    // an auditor proves a sealed event with no key at all
    let keys: serde_json::Value =
        serde_json::from_str(&ok(LEDGER, &["pubkey", "--store", p(&w.store)], None)).unwrap();
    let last: u64 = ev.lines().count() as u64 - 1;
    let b: serde_json::Value = serde_json::from_str(&ok(
        LEDGER,
        &[
            "prove",
            "--store",
            p(&w.store),
            "--index",
            &last.to_string(),
        ],
        None,
    ))
    .unwrap();
    let policy = serde_json::json!({
        "log_keys": keys["log_keys"],
        "witnesses": { "keys": [w.witness_key], "threshold": 1 },
    });
    let o = verify_with(&w.base, &b, &policy);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!b.to_string().contains("alice"));
    // only days that are over can be erased, and only keys there are
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 86_400;
    let erase = |before: u64| {
        run(
            LEDGER,
            &[
                "erase",
                "--store",
                p(&w.store),
                "--tenant",
                "acme",
                "--host",
                "web-1",
                "--before",
                &mnz1996_ledger::sealed::date_of(before),
            ],
            None,
        )
    };
    let o = erase(today + 1);
    assert_eq!(code(&o), 1);
    assert!(String::from_utf8_lossy(&o.stderr).contains("after today"));
    let o = erase(today);
    assert_eq!(code(&o), 1);
    assert!(String::from_utf8_lossy(&o.stderr).contains("no key"));
    // sealing is for good
    let o = run(LEDGER, &["seal-records", "--store", p(&w.store)], None);
    assert_eq!(code(&o), 1);
    let _ = fs::remove_dir_all(&w.base);
}
