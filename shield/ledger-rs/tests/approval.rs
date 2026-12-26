//! Named administrators and two-person approval, through the real
//! `mnz-ledger` binary: keys made by the people themselves, proposals
//! passed from one to the other as files, approvals checked by the store.
#![cfg(all(feature = "tools", unix))]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("mnz-approval-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn p(x: &Path) -> &str {
    x.to_str().unwrap()
}

fn run(args: &[&str]) -> Output {
    Command::new(LEDGER).args(args).output().unwrap()
}

fn ok(args: &[&str]) -> String {
    let o = run(args);
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap() + &String::from_utf8_lossy(&o.stderr)
}

fn fails(args: &[&str]) -> String {
    let o = run(args);
    assert!(!o.status.success(), "{args:?} should fail");
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

/// A key for `name` in `d`, and its roster entry.
fn admin(d: &Path, name: &str, roles: &str) -> (PathBuf, serde_json::Value) {
    let k = d.join(format!("{name}.key"));
    let o = run(&[
        "admin-key",
        "--out",
        p(&k),
        "--name",
        name,
        "--roles",
        roles,
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    (k, serde_json::from_slice(&o.stdout).unwrap())
}

/// The roster file: these people; hosts and decoys need one approval, the
/// rest two.
fn roster_file(d: &Path, people: &[&serde_json::Value]) -> PathBuf {
    let f = d.join("roster.json");
    let r = serde_json::json!({
        "version": 1,
        "people": people,
        "need": {"hosts": 1, "keys": 2, "decoys": 1, "storage": 2, "roster": 2},
    });
    std::fs::write(&f, r.to_string()).unwrap();
    f
}

#[test]
fn two_people_run_the_store_and_the_log_names_them() {
    let d = tmp("cli");
    let store = d.join("store");
    let s = p(&store);
    ok(&["init", "--store", s]);
    // before a roster, the store's owner does it all, unnamed
    let k1 = mnz1996_ledger::bundle::to_hex(&mnz1996_ledger::agent_public_key(&[1; 32]));
    let k2 = mnz1996_ledger::bundle::to_hex(&mnz1996_ledger::agent_public_key(&[2; 32]));
    for (h, k) in [("web-1", &k1), ("web-2", &k2)] {
        ok(&[
            "register-host",
            "--store",
            s,
            "--tenant",
            "acme",
            "--host",
            h,
            "--key",
            k,
        ]);
    }
    assert!(fails(&["roster", "--store", s]).contains("no roster"));

    let (alice, ea) = admin(&d, "alice", "hosts,keys,decoys,storage,roster");
    let (bob, eb) = admin(&d, "bob", "hosts,keys,decoys,storage,roster");
    // the key is secret
    assert!(fails(&["admin-key", "--out", p(&alice), "--name", "alice"]).contains("exists"));
    let rf = roster_file(&d, &[&ea, &eb]);

    // a roster is never set unapproved
    assert!(fails(&["set-roster", "--store", s, "--roster", p(&rf)]).contains("approvals"));
    let prop = d.join("roster.prop");
    ok(&[
        "set-roster",
        "--store",
        s,
        "--roster",
        p(&rf),
        "--propose",
        p(&prop),
        "--admin-key",
        p(&alice),
    ]);
    // bob is named, so bob signs too
    assert!(fails(&["submit", "--store", s, p(&prop)]).contains("bob has not signed"));
    // not on a terminal, and not told --yes: nothing is signed
    assert!(fails(&["approve", p(&prop), "--admin-key", p(&bob)]).contains("--yes"));
    assert!(ok(&["show", p(&prop)]).contains("set-roster"));
    let shown = ok(&["approve", p(&prop), "--admin-key", p(&bob), "--yes"]);
    assert!(shown.contains("set-roster"), "{shown}");
    // never twice by the same key
    assert!(fails(&["approve", p(&prop), "--admin-key", p(&bob), "--yes"]).contains("already"));
    assert!(ok(&["submit", "--store", s, p(&prop)]).contains("approved by alice, bob"));
    let r: serde_json::Value = serde_json::from_str(
        &ok(&["roster", "--store", s])
            .lines()
            .take_while(|l| !l.starts_with("mnz-ledger"))
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    assert_eq!(r["people"][1]["name"], "bob");

    // from now on, nothing without approval; checkpoints need none
    let revoke = |extra: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = [
            "revoke-host",
            "--store",
            s,
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--reason",
            "retired",
        ]
        .iter()
        .map(|x| x.to_string())
        .collect();
        v.extend(extra.iter().map(|x| x.to_string()));
        v
    };
    let bare = revoke(&[]);
    assert!(fails(&refs(&bare)).contains("needs approvals"));
    ok(&["checkpoint", "--store", s]);
    assert!(fails(&[
        "checkpoint",
        "--store",
        s,
        "--propose",
        p(&d.join("cp")),
        "--admin-key",
        p(&alice)
    ])
    .contains("needs no approval"));

    // one person may revoke a host
    let rp = d.join("revoke.prop");
    ok(&refs(&revoke(&[
        "--propose",
        p(&rp),
        "--admin-key",
        p(&alice),
    ])));
    assert!(ok(&["submit", "--store", s, p(&rp)]).contains("approved by alice: revoked acme/web-1"));
    assert!(fails(&["submit", "--store", s, p(&rp)]).contains("applied already"));

    // a key rotation takes two
    let kp = d.join("rotate.prop");
    ok(&[
        "rotate-key",
        "--store",
        s,
        "--propose",
        p(&kp),
        "--admin-key",
        p(&bob),
        "--hours",
        "2",
    ]);
    assert!(fails(&["submit", "--store", s, p(&kp)]).contains("needs 2 approvals"));
    ok(&["approve", p(&kp), "--admin-key", p(&alice), "--yes"]);
    ok(&["submit", "--store", s, p(&kp)]);

    // a changed proposal is worth nothing
    let fresh = d.join("revoke2.prop");
    ok(&[
        "revoke-host",
        "--store",
        s,
        "--tenant",
        "acme",
        "--host",
        "web-2",
        "--reason",
        "retired",
        "--propose",
        p(&fresh),
        "--admin-key",
        p(&alice),
    ]);
    let text = std::fs::read_to_string(&fresh).unwrap();
    let edited = d.join("edited.prop");
    std::fs::write(&edited, text.replace("retired", "Retired")).unwrap();
    assert!(fails(&["submit", "--store", s, p(&edited)]).contains("does not verify"));

    // the log says who did what
    let log = ok(&["admin-log", "--store", s]);
    let rows: Vec<Vec<&str>> = log
        .lines()
        .filter(|l| l.contains('\t'))
        .map(|l| l.split('\t').collect())
        .collect();
    let what: Vec<(&str, &str)> = rows.iter().map(|r| (r[2], r[3])).collect();
    assert_eq!(
        what,
        vec![
            ("register-host", "(before the roster: nobody named)"),
            ("register-host", "(before the roster: nobody named)"),
            ("set-roster", "alice, bob"),
            ("revoke-host", "alice"),
            ("rotate-key", "alice, bob"),
        ]
    );
    ok(&["verify-store", "--store", s]);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_proposal_is_bound_to_its_store_and_its_time() {
    let d = tmp("bound");
    let (a, b) = (d.join("a"), d.join("b"));
    ok(&["init", "--store", p(&a)]);
    ok(&["init", "--store", p(&b)]);
    let (alice, ea) = admin(&d, "alice", "hosts,keys,decoys,storage,roster");
    let rf = roster_file(&d, &[&ea]);
    // one person: every need must be 1
    let mut r: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&rf).unwrap()).unwrap();
    for k in ["keys", "storage", "roster"] {
        r["need"][k] = 1.into();
    }
    std::fs::write(&rf, r.to_string()).unwrap();
    let prop = d.join("roster.prop");
    ok(&[
        "set-roster",
        "--store",
        p(&a),
        "--roster",
        p(&rf),
        "--propose",
        p(&prop),
        "--admin-key",
        p(&alice),
    ]);
    // made for store a: worth nothing on store b
    assert!(fails(&["submit", "--store", p(&b), p(&prop)]).contains("another log"));
    ok(&["submit", "--store", p(&a), p(&prop)]);
    // a void time is refused when proposing
    assert!(fails(&[
        "archive",
        "--store",
        p(&a),
        "--keep",
        "1",
        "--propose",
        p(&d.join("x")),
        "--admin-key",
        p(&alice),
        "--hours",
        "169",
    ])
    .contains("1..=168"));
    // a broken roster is refused before anyone signs it
    r["need"]["keys"] = 2.into();
    std::fs::write(&rf, r.to_string()).unwrap();
    assert!(fails(&[
        "set-roster",
        "--store",
        p(&a),
        "--roster",
        p(&rf),
        "--propose",
        p(&d.join("y")),
        "--admin-key",
        p(&alice),
    ])
    .contains("only 1 people hold the role keys"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn what_is_shown_is_what_is_signed_and_a_decoy_stays_secret() {
    let d = tmp("show");
    let store = d.join("store");
    let s = p(&store);
    ok(&["init", "--store", s]);
    let (alice, ea) = admin(&d, "alice", "hosts,keys,decoys,storage,roster");
    let rf = roster_file(&d, &[&ea]);
    let mut r: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&rf).unwrap()).unwrap();
    for k in ["keys", "storage", "roster"] {
        r["need"][k] = 1.into();
    }
    std::fs::write(&rf, r.to_string()).unwrap();
    let prop = d.join("roster.prop");
    let pr = p(&prop);
    ok(&[
        "set-roster",
        "--store",
        s,
        "--roster",
        p(&rf),
        "--propose",
        pr,
        "--admin-key",
        p(&alice),
    ]);
    ok(&["submit", "--store", s, pr]);

    // a reason that would turn the terminal's text around is shown escaped
    let rp = d.join("revoke.prop");
    ok(&[
        "revoke-host",
        "--store",
        s,
        "--tenant",
        "acme",
        "--host",
        "web-1",
        "--reason",
        "ok\u{202e}gnih\u{200b}ton\u{61c}\u{3164}\u{34f}\u{fe0f}\u{e0041}\u{2028}",
        "--propose",
        p(&rp),
        "--admin-key",
        p(&alice),
    ]);
    let shown = ok(&["show", p(&rp)]);
    assert!(
        shown.contains("\\u{202e}")
            && !shown.contains('\u{202e}')
            && !shown.contains('\u{200b}')
            && !shown.contains('\u{61c}')
            // nothing but visible ASCII is shown as it is
            && shown.chars().all(|c| c.is_ascii_graphic() || c == ' ' || c == '\n'),
        "{shown}"
    );
    // a file naming someone with a terminal escape is refused
    let text = std::fs::read_to_string(&rp).unwrap();
    let bad = d.join("bad.prop");
    std::fs::write(
        &bad,
        text.replace("\"name\": \"alice\"", "\"name\": \"\\u001b[2Jalice\""),
    )
    .unwrap();
    // and the refusal does not pass the escape on to the terminal either
    let e = fails(&["show", p(&bad)]);
    assert!(
        e.contains("name") && e.contains("\\u{1b}") && !e.contains('\u{1b}'),
        "{e}"
    );
    let (bob, _) = admin(&d, "bob", "hosts");
    let e = fails(&["approve", p(&bad), "--admin-key", p(&bob), "--yes"]);
    assert!(e.contains("name") && !e.contains('\u{1b}'), "{e}");
    // nor does a file name that carries one
    let odd = d.join("odd\u{1b}[2J\u{202e}.prop");
    std::fs::write(&odd, "not json").unwrap();
    let e = fails(&["show", p(&odd)]);
    assert!(!e.contains('\u{1b}') && !e.contains('\u{202e}'), "{e}");
    // the usage is still printed as written
    assert!(fails(&["show", "--bogus"]).contains("mnz-ledger — "));

    // a decoy: proposed sealed, its file private, its secrets never logged
    let dp = d.join("decoy.prop");
    ok(&[
        "decoy-new",
        "--store",
        s,
        "--kind",
        "api-key",
        "--label",
        "payroll-backup",
        "--value",
        "AKIASECRETVALUE0001",
        "--propose",
        p(&dp),
        "--admin-key",
        p(&alice),
    ]);
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&dp).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(ok(&["show", p(&dp)]).contains("payroll-backup"));
    ok(&["submit", "--store", s, p(&dp)]);
    let log = std::fs::read_to_string(store.join("events.jsonl")).unwrap();
    assert!(!log.contains("payroll") && !log.contains("AKIASECRETVALUE0001"));
    assert!(ok(&["decoys", "--store", s]).contains("payroll-backup"));
    // without the decoy in it, the same proposal is refused
    let mut sealed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&dp).unwrap()).unwrap();
    sealed.as_object_mut().unwrap().remove("opening");
    let bare = d.join("bare.prop");
    std::fs::write(&bare, sealed.to_string()).unwrap();
    assert!(ok(&["show", p(&bare)]).contains("not in this file"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn sealing_and_erasing_take_the_storage_approvals() {
    let d = tmp("sealing");
    let store = d.join("store");
    let s = p(&store);
    ok(&["init", "--store", s]);
    let (alice, ea) = admin(&d, "alice", "hosts,keys,decoys,storage,roster");
    let (bob, eb) = admin(&d, "bob", "hosts,keys,decoys,storage,roster");
    let rf = roster_file(&d, &[&ea, &eb]);
    let prop = d.join("roster.prop");
    let args = ["set-roster", "--store", s, "--roster", p(&rf), "--propose"];
    ok(&[&args[..], &[p(&prop), "--admin-key", p(&alice)]].concat());
    ok(&["approve", p(&prop), "--admin-key", p(&bob), "--yes"]);
    ok(&["submit", "--store", s, p(&prop)]);

    // neither is done by one person alone
    assert!(fails(&["seal-records", "--store", s]).contains("needs approvals"));
    let erase = [
        "erase",
        "--store",
        s,
        "--tenant",
        "acme",
        "--host",
        "web-1",
        "--before",
        "2026-01-01",
    ];
    assert!(fails(&erase).contains("needs approvals"));
    let sp = d.join("seal.prop");
    ok(&[
        "seal-records",
        "--store",
        s,
        "--propose",
        p(&sp),
        "--admin-key",
        p(&alice),
    ]);
    assert!(fails(&["submit", "--store", s, p(&sp)]).contains("needs 2 approvals"));
    assert!(ok(&["show", p(&sp)]).contains("seal-records"));
    ok(&["approve", p(&sp), "--admin-key", p(&bob), "--yes"]);
    assert!(ok(&["submit", "--store", s, p(&sp)]).contains("approved by alice, bob"));
    // an approved erasure is still refused on its merits: nothing was logged
    let ep = d.join("erase.prop");
    ok(&[&erase[..], &["--propose", p(&ep), "--admin-key", p(&alice)]].concat());
    assert!(ok(&["show", p(&ep)]).contains("2026-01-01"));
    ok(&["approve", p(&ep), "--admin-key", p(&bob), "--yes"]);
    assert!(fails(&["submit", "--store", s, p(&ep)]).contains("no key"));
    let log = ok(&["admin-log", "--store", s]);
    assert!(log.contains("seal-records\talice, bob"), "{log}");
    ok(&["verify-store", "--store", s]);
    let _ = std::fs::remove_dir_all(&d);
}
