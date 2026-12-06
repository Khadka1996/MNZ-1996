//! Log and witness keys inside a real PKCS#11 token (SoftHSM2 in CI).
//!
//! Needs `MNZ_TEST_PKCS11_MODULE` = path of a PKCS#11 library that can make
//! tokens (e.g. `/usr/lib/softhsm/libsofthsm2.so`). Without it the test is
//! skipped, unless `MNZ_REQUIRE_HSM_TESTS=1` (set in CI), which makes a
//! missing module a failure so the test can never be skipped silently.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use cryptoki::session::UserType;
use cryptoki::types::AuthPin;

const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");
const WITNESS: &str = env!("CARGO_BIN_EXE_mnz-witness");
const VERIFY: &str = env!("CARGO_BIN_EXE_mnz-verify");
const TOKEN: &str = "mnz-test";
const PIN: &str = "4711-correct";

struct Env {
    dir: PathBuf,
    module: String,
    conf: PathBuf,
    pin_file: PathBuf,
}

impl Env {
    fn run(&self, bin: &str, args: &[&str], stdin: Option<&str>, pin: Option<&Path>) -> Output {
        let mut c = Command::new(bin);
        c.args(args)
            .env("SOFTHSM2_CONF", &self.conf)
            .env_remove("MNZ_PKCS11_PIN")
            .env_remove("MNZ_PKCS11_PIN_FILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(p) = pin {
            c.env("MNZ_PKCS11_PIN_FILE", p);
        }
        let mut c = c.spawn().unwrap();
        {
            let mut i = c.stdin.take().unwrap();
            if let Some(s) = stdin {
                let _ = i.write_all(s.as_bytes());
            }
        }
        c.wait_with_output().unwrap()
    }

    fn ok(&self, bin: &str, args: &[&str], stdin: Option<&str>) -> String {
        let o = self.run(bin, args, stdin, Some(&self.pin_file));
        assert!(
            o.status.success(),
            "{bin} {args:?} failed: {}\n{}",
            String::from_utf8_lossy(&o.stderr),
            String::from_utf8_lossy(&o.stdout)
        );
        String::from_utf8(o.stdout).unwrap()
    }

    fn p(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_string()
    }
}

fn secret_file(path: &Path, text: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A fresh SoftHSM token directory with one initialised token.
fn setup() -> Option<Env> {
    let Ok(module) = std::env::var("MNZ_TEST_PKCS11_MODULE") else {
        assert!(
            std::env::var("MNZ_REQUIRE_HSM_TESTS").as_deref() != Ok("1"),
            "MNZ_REQUIRE_HSM_TESTS=1 but MNZ_TEST_PKCS11_MODULE is not set"
        );
        eprintln!("hsm tests SKIPPED: set MNZ_TEST_PKCS11_MODULE to a PKCS#11 library");
        return None;
    };
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("hsm-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("tokens")).unwrap();
    let conf = dir.join("softhsm2.conf");
    fs::write(
        &conf,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
            dir.join("tokens").display()
        ),
    )
    .unwrap();
    // this process only initialises the token; the tools run as subprocesses
    std::env::set_var("SOFTHSM2_CONF", &conf);
    let ctx = Pkcs11::new(&module).unwrap();
    ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .unwrap();
    let slot = ctx.get_all_slots().unwrap()[0];
    let so = AuthPin::from("so-pin-1234".to_string());
    ctx.init_token(slot, &so, TOKEN).unwrap();
    let s = ctx.open_rw_session(slot).unwrap();
    s.login(UserType::So, Some(&so)).unwrap();
    s.init_pin(&AuthPin::from(PIN.to_string())).unwrap();
    drop(s);
    let pin_file = dir.join("pin");
    secret_file(&pin_file, &format!("{PIN}\n"), 0o600);
    Some(Env {
        dir,
        module,
        conf,
        pin_file,
    })
}

/// Read the private key's protection flags straight from the token.
fn private_key_flags(e: &Env, label: &str) -> (bool, bool, bool) {
    let ctx = Pkcs11::new(&e.module).unwrap();
    let _ = ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK));
    let slot = ctx
        .get_slots_with_token()
        .unwrap()
        .into_iter()
        .find(|s| ctx.get_token_info(*s).unwrap().label().trim_end() == TOKEN)
        .unwrap();
    let s = ctx.open_ro_session(slot).unwrap();
    let _ = s.login(UserType::User, Some(&AuthPin::from(PIN.to_string())));
    let keys = s
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Label(label.as_bytes().to_vec()),
        ])
        .unwrap();
    assert_eq!(keys.len(), 1, "exactly one private key '{label}'");
    let attrs = s
        .get_attributes(
            keys[0],
            &[AttributeType::Sensitive, AttributeType::Extractable],
        )
        .unwrap();
    let (mut sensitive, mut extractable) = (false, true);
    for a in attrs {
        match a {
            Attribute::Sensitive(v) => sensitive = v,
            Attribute::Extractable(v) => extractable = v,
            _ => {}
        }
    }
    // asking for the secret value itself must fail
    let value = s.get_attributes(keys[0], &[AttributeType::Value]);
    let leaked = matches!(&value, Ok(v) if v.iter().any(|a| matches!(a, Attribute::Value(_))));
    (sensitive, extractable, leaked)
}

#[test]
fn log_and_witness_keys_live_in_a_pkcs11_token() {
    let Some(e) = setup() else { return };
    let store = e.p("log");
    let hsm = |label: &str| {
        vec![
            "--pkcs11-module".to_string(),
            e.module.clone(),
            "--pkcs11-token".into(),
            TOKEN.into(),
            "--pkcs11-key".into(),
            label.into(),
        ]
    };
    let args = |base: &[&str], extra: &[String]| -> Vec<String> {
        base.iter()
            .map(|s| s.to_string())
            .chain(extra.iter().cloned())
            .collect()
    };
    let call = |bin: &str, a: &[String], stdin: Option<&str>| {
        let v: Vec<&str> = a.iter().map(String::as_str).collect();
        e.ok(bin, &v, stdin)
    };

    // 1. the log key is generated inside the token; keys.json holds no Ed25519 secret
    let keys: serde_json::Value = serde_json::from_str(&call(
        LEDGER,
        &args(&["init", "--store", &store], &hsm("log-1")),
        None,
    ))
    .unwrap();
    let kf = fs::read_to_string(e.dir.join("log/keys.json")).unwrap();
    assert!(!kf.contains("ed25519_seed") && kf.contains("ed25519_pkcs11"));
    assert_eq!(private_key_flags(&e, "log-1"), (true, false, false));

    // 2. the same label cannot be generated twice (never silently reuse a key)
    let o = e.run(
        LEDGER,
        &args(&["init", "--store", &e.p("log-dup")], &hsm("log-1"))
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        None,
        Some(&e.pin_file),
    );
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("already has a key"));

    // 3. events in, checkpoint signed by the token
    let ev = |seq: u64| {
        format!(
            r#"{{"version":1,"tenant_id":"acme","host_id":"web-1","seq_no":{seq},"agent_time":{seq},"type":"log.line","severity":"info","payload":"line {seq}"}}"#
        )
    };
    let lines: String = (0..5).map(|i| ev(i) + "\n").collect();
    e.ok(LEDGER, &["append", "--store", &store], Some(&lines));
    e.ok(LEDGER, &["checkpoint", "--store", &store], None);

    // 4. read-only commands need neither the token nor the PIN
    for cmd in [
        vec!["verify-store"],
        vec!["pubkey"],
        vec!["prove", "--index", "2"],
    ] {
        let mut a = cmd.clone();
        a.extend(["--store", store.as_str()]);
        let o = e.run(LEDGER, &a, None, None);
        assert!(
            o.status.success(),
            "{a:?} without PIN: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }

    // 5. a witness whose key is also in the token countersigns
    let kid = keys["key_id"].as_str().unwrap();
    let wpk = call(
        WITNESS,
        &args(
            &["init", "--dir", &e.p("w"), "--log-key-id", kid],
            &hsm("witness-1"),
        ),
        None,
    );
    assert_eq!(private_key_flags(&e, "witness-1"), (true, false, false));
    let bundle = e.ok(
        LEDGER,
        &["prove", "--store", &store, "--from-size", "0"],
        None,
    );
    let cosig = e.ok(
        WITNESS,
        &["observe", "--dir", &e.p("w"), "-"],
        Some(&bundle),
    );
    e.ok(LEDGER, &["add-cosig", "--store", &store, "-"], Some(&cosig));

    // 6. an auditor verifies offline, pinning the log keys and the witness
    let proof = e.ok(LEDGER, &["prove", "--store", &store, "--index", "3"], None);
    let trust = e.dir.join("trust.json");
    let mut policy = serde_json::json!({
        "log_keys": keys["log_keys"],
        "witnesses": { "keys": [wpk.trim()], "threshold": 1 },
    });
    fs::write(&trust, policy.to_string()).unwrap();
    let verify = ["verify", "-", "--trust", trust.to_str().unwrap()];
    e.ok(VERIFY, &verify, Some(&proof)); // exit 0 = VERIFIED
                                         // requiring a witness that never signed must fail
    policy["witnesses"] = serde_json::json!({ "keys": ["11".repeat(32)], "threshold": 1 });
    fs::write(&trust, policy.to_string()).unwrap();
    let o = e.run(VERIFY, &verify, Some(&proof), None);
    assert!(!o.status.success(), "verified without the required witness");

    // 7. ATTACK: wrong PIN, or a PIN file others can read -> nothing is signed
    let bad_pin = e.dir.join("bad-pin");
    secret_file(&bad_pin, "0000", 0o600);
    let loose_pin = e.dir.join("loose-pin");
    secret_file(&loose_pin, PIN, 0o644);
    let before = fs::read_to_string(e.dir.join("log/checkpoints.jsonl")).unwrap();
    e.ok(
        LEDGER,
        &["append", "--store", &store],
        Some(&(ev(5) + "\n")),
    );
    for pin in [&bad_pin, &loose_pin] {
        let o = e.run(LEDGER, &["checkpoint", "--store", &store], None, Some(pin));
        assert!(!o.status.success(), "signed with {pin:?}");
    }
    let o = e.run(LEDGER, &["checkpoint", "--store", &store], None, None);
    assert!(String::from_utf8_lossy(&o.stderr).contains("PIN"));
    assert_eq!(
        fs::read_to_string(e.dir.join("log/checkpoints.jsonl")).unwrap(),
        before,
        "a failed signing must not write a checkpoint"
    );

    // 8. ATTACK: keys.json pointed at another key in the token (key swap)
    call(
        LEDGER,
        &args(&["init", "--store", &e.p("other")], &hsm("other-key")),
        None,
    );
    let other: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(e.dir.join("other/keys.json")).unwrap()).unwrap();
    let mut mine: serde_json::Value = serde_json::from_str(&kf).unwrap();
    mine["ed25519_pkcs11"]["key"] = other["ed25519_pkcs11"]["key"].clone();
    let kpath = e.dir.join("log/keys.json");
    fs::remove_file(&kpath).unwrap();
    secret_file(&kpath, &mine.to_string(), 0o600);
    let o = e.run(
        LEDGER,
        &["checkpoint", "--store", &store],
        None,
        Some(&e.pin_file),
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success());
    assert!(err.contains("not the pinned key"), "{err}");
    // a token label that does not exist is named in the error
    let mut gone: serde_json::Value = serde_json::from_str(&kf).unwrap();
    gone["ed25519_pkcs11"]["token"] = "no-such-token".into();
    fs::remove_file(&kpath).unwrap();
    secret_file(&kpath, &gone.to_string(), 0o600);
    let o = e.run(
        LEDGER,
        &["checkpoint", "--store", &store],
        None,
        Some(&e.pin_file),
    );
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("no token labelled 'no-such-token'"), "{err}");
    // so is a key label the token does not have
    let mut nokey: serde_json::Value = serde_json::from_str(&kf).unwrap();
    nokey["ed25519_pkcs11"]["key"] = "no-such-key".into();
    fs::remove_file(&kpath).unwrap();
    secret_file(&kpath, &nokey.to_string(), 0o600);
    let o = e.run(
        LEDGER,
        &["checkpoint", "--store", &store],
        None,
        Some(&e.pin_file),
    );
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("no key labelled 'no-such-key'"), "{err}");
    // restored, it signs again; the log is intact throughout
    fs::remove_file(&kpath).unwrap();
    secret_file(&kpath, &kf, 0o600);
    e.ok(LEDGER, &["checkpoint", "--store", &store], None);
    e.ok(LEDGER, &["verify-store", "--store", &store], None);

    // 9. rotate the log key to a new key in the token. Reusing a label, or
    //    a wrong PIN, changes nothing.
    let events_before = fs::read_to_string(e.dir.join("log/events.jsonl")).unwrap();
    let o = e.run(
        LEDGER,
        &args(&["rotate-key", "--store", &store], &hsm("log-1"))
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        None,
        Some(&e.pin_file),
    );
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("already has a key"));
    let o = e.run(
        LEDGER,
        &args(&["rotate-key", "--store", &store], &hsm("log-2"))
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        None,
        Some(&bad_pin),
    );
    assert!(!o.status.success());
    assert!(!e.dir.join("log/keys.next.json").exists());
    assert_eq!(
        fs::read_to_string(e.dir.join("log/events.jsonl")).unwrap(),
        events_before,
        "a failed rotation must not log anything"
    );
    let keys2: serde_json::Value = serde_json::from_str(&call(
        LEDGER,
        &args(&["rotate-key", "--store", &store], &hsm("log-2")),
        None,
    ))
    .unwrap();
    assert_eq!(keys2["first_key_id"], keys["key_id"]);
    assert_eq!(private_key_flags(&e, "log-2"), (true, false, false));
    let kf2 = fs::read_to_string(e.dir.join("log/keys.json")).unwrap();
    assert!(kf2.contains("\"log-2\"") && !kf2.contains("ed25519_seed"));
    e.ok(
        LEDGER,
        &["append", "--store", &store],
        Some(&(ev(6) + "\n")),
    );
    e.ok(LEDGER, &["checkpoint", "--store", &store], None);
    e.ok(LEDGER, &["verify-store", "--store", &store], None);
    // the witness (key in the token too) follows the rotation
    let size = e.ok(WITNESS, &["size", "--dir", &e.p("w")], None);
    let bundle = e.ok(
        LEDGER,
        &["prove", "--store", &store, "--from-size", size.trim()],
        None,
    );
    let cosig = e.ok(
        WITNESS,
        &["observe", "--dir", &e.p("w"), "-"],
        Some(&bundle),
    );
    e.ok(LEDGER, &["add-cosig", "--store", &store, "-"], Some(&cosig));
    // an auditor holding the ORIGINAL pins verifies the newest checkpoint
    let proof = e.ok(LEDGER, &["prove", "--store", &store, "--index", "6"], None);
    let trust = e.dir.join("trust.json");
    let policy = serde_json::json!({
        "log_keys": keys["log_keys"],
        "witnesses": { "keys": [wpk.trim()], "threshold": 1 },
    });
    fs::write(&trust, policy.to_string()).unwrap();
    e.ok(
        VERIFY,
        &["verify", "-", "--trust", trust.to_str().unwrap()],
        Some(&proof),
    );

    let _ = fs::remove_dir_all(&e.dir);
}
