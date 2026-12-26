//! The failure cases an operator meets (FAILURE-CASES.md): for each, the
//! data is kept, the programs refuse what would be unsafe, and they say what
//! happened and what to do. Real binaries, as an operator runs them.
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
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fail-{name}-{}", std::process::id()));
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
        err(&o),
        String::from_utf8_lossy(&o.stdout)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn p(x: &Path) -> &str {
    x.to_str().unwrap()
}

/// `cp -a`: what an operator's backup does.
fn copy_dir(from: &Path, to: &Path) {
    let st = Command::new("cp")
        .arg("-a")
        .arg(from)
        .arg(to)
        .status()
        .unwrap();
    assert!(st.success());
}

/// A log with one host and one witness, as in the walk-through.
struct World {
    base: PathBuf,
    store: PathBuf,
    agent: PathBuf,
    log: PathBuf,
    witness: PathBuf,
}

impl World {
    fn new(name: &str) -> World {
        let base = tmp(name);
        let w = World {
            store: base.join("store"),
            agent: base.join("agent.json"),
            log: base.join("auth.log"),
            witness: base.join("witness"),
            base,
        };
        let keys: serde_json::Value =
            serde_json::from_str(&ok(LEDGER, &["init", "--store", p(&w.store)], None)).unwrap();
        let kid = keys["key_id"].as_str().unwrap().to_string();
        let apk = w.new_agent_key();
        w.register(&apk);
        ok(
            WITNESS,
            &["init", "--dir", p(&w.witness), "--log-key-id", &kid],
            None,
        );
        w
    }

    fn new_agent_key(&self) -> String {
        ok(
            AGENT,
            &[
                "init",
                "--state",
                p(&self.agent),
                "--tenant",
                "acme",
                "--host",
                "web-1",
            ],
            None,
        )
        .trim()
        .to_string()
    }

    fn register(&self, key: &str) -> Output {
        run(
            LEDGER,
            &[
                "register-host",
                "--store",
                p(&self.store),
                "--tenant",
                "acme",
                "--host",
                "web-1",
                "--key",
                key,
            ],
            None,
        )
    }

    /// New lines in the host's log, signed by the agent, appended and
    /// checkpointed. Returns what `append` said.
    fn ship(&self, lines: &[&str]) -> String {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log)
            .unwrap();
        for l in lines {
            writeln!(f, "{l}").unwrap();
        }
        drop(f);
        let signed = ok(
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
            Some(&signed),
        );
        assert!(o.status.success(), "{}", err(&o));
        ok(LEDGER, &["checkpoint", "--store", p(&self.store)], None);
        err(&o)
    }

    /// The witness checks the newest checkpoint; its cosignature is stored.
    /// Returns the witness's exit code.
    fn witness_round(&self) -> i32 {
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
        code(&o)
    }

    /// The witness's latest signed head, saved as an operator would.
    fn witness_head(&self) -> PathBuf {
        let f = self.base.join("head.json");
        fs::write(&f, ok(WITNESS, &["head", "--dir", p(&self.witness)], None)).unwrap();
        f
    }

    fn verify_store_against(&self, store: &Path, head: &Path) -> Output {
        run(
            LEDGER,
            &[
                "verify-store",
                "--store",
                p(store),
                "--witness-head",
                p(head),
            ],
            None,
        )
    }
}

/// Backup and restore. A backup older than what a witness countersigned
/// cannot go on as the same log: its next checkpoint would contradict the
/// one the witness holds, which is the evidence of a rewrite. Checked
/// against the witness's head, it is refused before anything writes.
#[test]
fn a_backup_older_than_what_a_witness_countersigned_is_refused() {
    let w = World::new("restore-old");
    w.ship(&[
        "Accepted publickey for alice",
        "sudo: alice : COMMAND=/bin/ls",
    ]);
    assert_eq!(w.witness_round(), 0);
    let backup = w.base.join("backup");
    copy_dir(&w.store, &backup);
    w.ship(&["Accepted password for root", "scp /srv/customers.db"]);
    assert_eq!(w.witness_round(), 0);
    let head = w.witness_head();

    // the live store holds what the witness saw
    let o = w.verify_store_against(&w.store, &head);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(
        err(&o).contains("countersigned by the witness"),
        "{}",
        err(&o)
    );

    // the older backup is refused, and says why and what to do
    let before = fs::read(backup.join("events.jsonl")).unwrap();
    let o = w.verify_store_against(&backup, &head);
    assert_eq!(code(&o), 1, "{}", err(&o));
    let e = err(&o);
    assert!(
        e.contains("older than what the witness countersigned"),
        "{e}"
    );
    assert!(e.contains("do not write to it"), "{e}");
    // and the check changed nothing in it
    assert_eq!(fs::read(backup.join("events.jsonl")).unwrap(), before);

    // a store without the witness's checkpoint, though it has later ones,
    // is not this log (nor an older copy of it)
    let gap = w.base.join("gap");
    copy_dir(&w.store, &gap);
    w.ship(&["later"]);
    let cps = fs::read_to_string(w.store.join("checkpoints.jsonl")).unwrap();
    let cps: Vec<&str> = cps.lines().collect();
    assert_eq!(cps.len(), 3);
    // checkpoints 1 and 3, without 2: the one the witness holds
    fs::write(
        gap.join("checkpoints.jsonl"),
        format!("{}\n{}\n", cps[0], cps[2]),
    )
    .unwrap();
    let o = w.verify_store_against(&gap, &head);
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(err(&o).contains("checkpoint 2 here differs"), "{}", err(&o));

    // a backup that has already signed over the lost part differs from it
    ok(LEDGER, &["checkpoint", "--store", p(&backup)], None);
    let more = "{\"tenant_id\":\"acme\",\"host_id\":\"web-1\"}\n".repeat(3);
    let _ = run(LEDGER, &["append", "--store", p(&backup)], Some(&more));
    ok(LEDGER, &["checkpoint", "--store", p(&backup)], None);
    let o = w.verify_store_against(&backup, &head);
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(
        err(&o).contains("differs from the one the witness countersigned"),
        "{}",
        err(&o)
    );

    // a head that is not a witness's signed head is an input error
    let bad = w.base.join("bad-head.json");
    let mut h: serde_json::Value = serde_json::from_slice(&fs::read(&head).unwrap()).unwrap();
    h["signature"] = serde_json::json!("00".repeat(64));
    fs::write(&bad, h.to_string()).unwrap();
    let o = w.verify_store_against(&w.store, &bad);
    assert_eq!(code(&o), 2, "{}", err(&o));
    assert!(err(&o).contains("witness signature"), "{}", err(&o));
    let _ = fs::remove_dir_all(&w.base);
}

/// A copy of a stopped store, taken after the witness's last checkpoint,
/// passes the check and goes on as the same log: the witness accepts it.
#[test]
fn a_copy_of_a_stopped_store_goes_on_where_it_stopped() {
    let w = World::new("restore-current");
    w.ship(&["one", "two"]);
    assert_eq!(w.witness_round(), 0);
    let backup = w.base.join("backup");
    copy_dir(&w.store, &backup);
    // the machine is lost; the copy takes its place
    fs::remove_dir_all(&w.store).unwrap();
    fs::rename(&backup, &w.store).unwrap();
    let o = w.verify_store_against(&w.store, &w.witness_head());
    assert_eq!(code(&o), 0, "{}", err(&o));
    let said = w.ship(&["three"]);
    assert!(said.contains("rejected 0, gaps 0"), "{said}");
    assert_eq!(w.witness_round(), 0);
    let _ = fs::remove_dir_all(&w.base);
}

/// Copying a running store file by file can catch its files at different
/// moments: such a copy is not taken as good.
#[test]
fn a_store_copied_file_by_file_while_it_grew_is_not_taken_as_good() {
    let w = World::new("live-copy");
    w.ship(&["one", "two"]);
    let copy = w.base.join("copy");
    fs::create_dir(&copy).unwrap();
    // the events are copied first; the log grows; then the rest is copied
    fs::copy(w.store.join("events.jsonl"), copy.join("events.jsonl")).unwrap();
    w.ship(&["three", "four"]);
    for e in fs::read_dir(&w.store).unwrap() {
        let e = e.unwrap();
        let to = copy.join(e.file_name());
        if !to.exists() {
            copy_dir(&e.path(), &to);
        }
    }
    let o = run(LEDGER, &["verify-store", "--store", p(&copy)], None);
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(err(&o).contains("TAMPERED OR INVALID"), "{}", err(&o));
    let _ = fs::remove_dir_all(&w.base);
}

/// Restored from an older backup, the store refuses the host's newer
/// events, and the reason says the host is ahead of the log.
#[test]
fn events_from_a_host_ahead_of_the_log_say_why() {
    let w = World::new("host-ahead");
    w.ship(&["one", "two"]);
    let backup = w.base.join("backup");
    copy_dir(&w.store, &backup);
    w.ship(&["three", "four"]);
    fs::remove_dir_all(&w.store).unwrap();
    fs::rename(&backup, &w.store).unwrap();
    let said = w.ship(&["five"]);
    assert!(said.contains("REJECTED"), "{said}");
    assert!(said.contains("the host is ahead of this log"), "{said}");
    assert!(said.contains("restored from an older backup"), "{said}");
    let _ = fs::remove_dir_all(&w.base);
}

/// The log's signing key is lost. Nothing stored is touched; reading,
/// checking and proving go on; writing stops, and says what to do.
#[test]
fn a_lost_log_key_stops_writing_and_says_how_to_recover() {
    let w = World::new("lost-log-key");
    w.ship(&["one", "two"]);
    let events = fs::read(w.store.join("events.jsonl")).unwrap();
    fs::remove_file(w.store.join("keys.json")).unwrap();

    for args in [
        vec!["append", "--store", p(&w.store)],
        vec!["checkpoint", "--store", p(&w.store)],
    ] {
        let o = run(LEDGER, &args, Some("{}\n"));
        assert_eq!(code(&o), 2, "{args:?}: {}", err(&o));
        let e = err(&o);
        assert!(e.contains("the log's signing key"), "{e}");
        assert!(e.contains("is missing"), "{e}");
        assert!(e.contains("offline backup"), "{e}");
        assert!(e.contains("FAILURE-CASES.md"), "{e}");
    }
    assert_eq!(fs::read(w.store.join("events.jsonl")).unwrap(), events);
    ok(LEDGER, &["verify-store", "--store", p(&w.store)], None);
    let b = ok(
        LEDGER,
        &["prove", "--store", p(&w.store), "--index", "1"],
        None,
    );
    assert!(b.contains("inclusion"), "{b}");
    let refused = |store: &Path| {
        let o = run(LEDGER, &["checkpoint", "--store", p(store)], None);
        assert_eq!(code(&o), 2, "{}", err(&o));
        err(&o)
    };
    assert!(refused(&w.store).contains("can still be read"));

    // a store made a moment ago, before its first checkpoint
    let fresh = w.base.join("fresh");
    ok(LEDGER, &["init", "--store", p(&fresh)], None);
    fs::remove_file(fresh.join("keys.json")).unwrap();
    assert!(refused(&fresh).contains("the log's signing key is missing"));
    // an older store without public.json: it cannot be read without the key
    fs::remove_file(w.store.join("public.json")).unwrap();
    let e = refused(&w.store);
    assert!(e.contains("the log's signing key is missing"), "{e}");
    assert!(!e.contains("can still be read"), "{e}");
    // a --store that names some other folder is not taken for a store
    // that lost its key
    let other = w.base.join("not-a-store");
    fs::create_dir(&other).unwrap();
    let e = refused(&other);
    assert!(!e.contains("signing key"), "{e}");
    let _ = fs::remove_dir_all(&w.base);
}

/// A host's agent state is lost (a rebuilt machine). The agent says so,
/// registering a new key for the host says how, and after a revocation the
/// host is enrolled again with its new key.
#[test]
fn a_lost_agent_state_says_how_to_enrol_again() {
    let w = World::new("lost-agent");
    w.ship(&["one"]);
    fs::remove_file(&w.agent).unwrap();
    let o = run(
        AGENT,
        &["run", "--state", p(&w.agent), "--file", p(&w.log)],
        None,
    );
    assert_eq!(code(&o), 2, "{}", err(&o));
    assert!(err(&o).contains("no agent state"), "{}", err(&o));
    assert!(err(&o).contains("mnz-agent init"), "{}", err(&o));

    let key = w.new_agent_key();
    let o = w.register(&key);
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(err(&o).contains("already registered"), "{}", err(&o));
    assert!(err(&o).contains("revoke-host"), "{}", err(&o));

    ok(
        LEDGER,
        &[
            "revoke-host",
            "--store",
            p(&w.store),
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--reason",
            "agent state lost",
        ],
        None,
    );
    let o = w.register(&key);
    assert_eq!(code(&o), 0, "{}", err(&o));
    // the new agent starts from the top of the file: already logged lines
    // are signed again, as new events of the new enrolment
    let said = w.ship(&["two"]);
    assert!(said.contains("rejected 0"), "{said}");
    let _ = fs::remove_dir_all(&w.base);
}

/// The store, witness and agent made by the v0.1.1 release programs
/// (tests/fixtures/v0.1.1, see its README): this build reads them, checks
/// them, extends the log, and the old witness accepts the new checkpoint.
#[test]
fn a_log_made_by_v0_1_1_is_read_and_extended() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v0.1.1");
    let base = tmp("upgrade");
    // auth.log is left behind: a copy is a new file to the agent, which
    // would read it again from its start (it logs that its file was
    // replaced, and announces its key again: already logged)
    for d in ["store", "witness", "agent.json"] {
        copy_dir(&fixture.join(d), &base.join(d));
    }
    let w = World {
        store: base.join("store"),
        agent: base.join("agent.json"),
        log: base.join("auth.log"),
        witness: base.join("witness"),
        base,
    };
    // git does not keep file modes: the secrets get theirs back
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in [
            w.store.join("keys.json"),
            w.agent.clone(),
            w.witness.join("witness.key"),
        ] {
            fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let o = w.verify_store_against(&w.store, &w.witness_head());
    assert_eq!(code(&o), 0, "{}", err(&o));

    // a proof of an event logged by v0.1.1 verifies against its keys
    let keys = ok(LEDGER, &["pubkey", "--store", p(&w.store)], None);
    let kf = w.base.join("log-keys.json");
    fs::write(&kf, &keys).unwrap();
    let wkey = ok(WITNESS, &["pubkey", "--dir", p(&w.witness)], None);
    let policy = ok(
        VERIFY,
        &[
            "trust",
            "--log-keys",
            p(&kf),
            "--witness",
            wkey.trim(),
            "--require-inclusion",
        ],
        None,
    );
    let pf = w.base.join("trust.json");
    fs::write(&pf, policy).unwrap();
    let bundle = ok(
        LEDGER,
        &["prove", "--store", p(&w.store), "--index", "2"],
        None,
    );
    let o = run(VERIFY, &["verify", "-", "--trust", p(&pf)], Some(&bundle));
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stdout));

    // the same host goes on, and the witness from v0.1.1 follows
    let said = w.ship(&["after the upgrade"]);
    assert!(said.contains("rejected 0, gaps 0"), "{said}");
    assert_eq!(w.witness_round(), 0);
    ok(LEDGER, &["verify-store", "--store", p(&w.store)], None);
    let _ = fs::remove_dir_all(&w.base);
}

/// A witness that lost its state file still holds what it countersigned,
/// in its history: a log that contradicts it is still convicted.
#[test]
fn a_witness_that_lost_its_state_file_still_knows_what_it_countersigned() {
    let w = World::new("witness-state-lost");
    w.ship(&["one", "two"]);
    assert_eq!(w.witness_round(), 0);
    let fork = w.base.join("fork");
    copy_dir(&w.store, &fork);
    w.ship(&["three", "four"]);
    assert_eq!(w.witness_round(), 0);
    fs::remove_file(w.witness.join("state.json")).unwrap();

    // the copy signs its own checkpoint 2
    let more = "{\"tenant_id\":\"acme\",\"host_id\":\"web-1\"}\n".repeat(3);
    let _ = run(LEDGER, &["append", "--store", p(&fork)], Some(&more));
    ok(LEDGER, &["checkpoint", "--store", p(&fork)], None);
    let b = ok(LEDGER, &["prove", "--store", p(&fork)], None);
    let o = run(WITNESS, &["observe", "--dir", p(&w.witness), "-"], Some(&b));
    assert_eq!(code(&o), 3, "{}", err(&o));
    assert!(err(&o).contains("equivocation"), "{}", err(&o));
    // and the witness goes on with the honest log
    w.ship(&["five"]);
    assert_eq!(w.witness_round(), 0);
    let _ = fs::remove_dir_all(&w.base);
}

/// A witness that lost its record of what it countersigned (its key kept)
/// refuses to countersign: it could no longer tell a rewritten log, and
/// would put its key on one.
#[test]
fn a_witness_that_lost_its_record_refuses_to_countersign() {
    let w = World::new("witness-record-lost");
    w.ship(&["one", "two"]);
    assert_eq!(w.witness_round(), 0);
    for f in ["state.json", "history.jsonl", "head.json"] {
        fs::remove_file(w.witness.join(f)).unwrap();
    }
    w.ship(&["three"]);
    let b = ok(LEDGER, &["prove", "--store", p(&w.store)], None);
    let o = run(WITNESS, &["observe", "--dir", p(&w.witness), "-"], Some(&b));
    assert_eq!(code(&o), 2, "{}", err(&o));
    let e = err(&o);
    assert!(
        e.contains("lost its record of what it countersigned"),
        "{e}"
    );
    assert!(e.contains("make a new witness"), "{e}");
    assert!(!e.contains("create it empty"), "{e}");
    assert!(!w.witness.join("state.json").exists());
    let _ = fs::remove_dir_all(&w.base);
}

/// An emptied history is not a new witness either: only a witness that
/// never countersigned anything starts from nothing.
#[test]
fn a_witness_whose_history_was_emptied_refuses_to_countersign() {
    let w = World::new("witness-history-emptied");
    assert!(w.witness.join("never-countersigned").exists());
    w.ship(&["one", "two"]);
    assert_eq!(w.witness_round(), 0);
    // gone before the first countersignature was released
    assert!(!w.witness.join("never-countersigned").exists());
    w.ship(&["three"]);
    let b = ok(LEDGER, &["prove", "--store", p(&w.store)], None);
    for gone in [&["state.json"][..], &["state.json", "head.json"][..]] {
        let d = w.base.join(format!("w{}", gone.len()));
        copy_dir(&w.witness, &d);
        for f in gone {
            fs::remove_file(d.join(f)).unwrap();
        }
        fs::write(d.join("history.jsonl"), "").unwrap();
        let o = run(WITNESS, &["observe", "--dir", p(&d), "-"], Some(&b));
        assert_eq!(code(&o), 2, "{gone:?}: {}", err(&o));
        assert!(
            err(&o).contains("lost its record of what it countersigned"),
            "{}",
            err(&o)
        );
    }
    let _ = fs::remove_dir_all(&w.base);
}
