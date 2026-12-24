//! Agent seeds sealed by a TPM (a software TPM, swtpm, in CI).
//!
//! Needs `swtpm` and `tpm2-tools` on PATH. Without them the test is skipped,
//! unless `MNZ_REQUIRE_TPM_TESTS=1` (set in CI), which makes them missing a
//! failure so the test can never be skipped silently.

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const AGENT: &str = env!("CARGO_BIN_EXE_mnz-agent");
const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");

/// A running swtpm this test started (stopped when dropped).
struct Tpm {
    child: Child,
    tcti: String,
}

impl Drop for Tpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A free port whose next port is free too: the swtpm TCTI reaches the
/// TPM on `port` and its control channel on `port + 1`.
fn free_pair() -> u16 {
    loop {
        let a = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = a.local_addr().unwrap().port();
        if port < u16::MAX && TcpListener::bind(("127.0.0.1", port + 1)).is_ok() {
            return port;
        }
    }
}

fn have(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// A fresh software TPM with its state in `dir`, or `None` (test skipped)
/// when swtpm or tpm2-tools are not installed.
fn swtpm(dir: &Path) -> Option<Tpm> {
    if !have("swtpm") || !have("tpm2_createprimary") {
        assert!(
            std::env::var("MNZ_REQUIRE_TPM_TESTS").as_deref() != Ok("1"),
            "MNZ_REQUIRE_TPM_TESTS=1 but swtpm or tpm2-tools is not installed"
        );
        eprintln!("tpm tests SKIPPED: install swtpm and tpm2-tools");
        return None;
    }
    fs::create_dir_all(dir).unwrap();
    let port = free_pair();
    let ctrl = port + 1;
    let child = Command::new("swtpm")
        .args(["socket", "--tpm2", "--tpmstate"])
        .arg(format!("dir={}", dir.display()))
        .args(["--server"])
        .arg(format!("type=tcp,port={port},bindaddr=127.0.0.1"))
        .args(["--ctrl"])
        .arg(format!("type=tcp,port={ctrl},bindaddr=127.0.0.1"))
        .args(["--flags", "not-need-init,startup-clear"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let tpm = Tpm {
        child,
        tcti: format!("swtpm:host=127.0.0.1,port={port}"),
    };
    let t = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(10), "swtpm did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    Some(tpm)
}

fn run(bin: &str, args: &[&str], stdin: Option<&str>) -> Output {
    use std::io::Write;
    let mut c = Command::new(bin)
        .args(args)
        .env_remove("TPM2TOOLS_TCTI")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut i = c.stdin.take().unwrap();
    i.write_all(stdin.unwrap_or("").as_bytes()).unwrap();
    drop(i);
    c.wait_with_output().unwrap()
}

fn ok(bin: &str, args: &[&str], stdin: Option<&str>) -> String {
    let o = run(bin, args, stdin);
    assert!(
        o.status.success(),
        "{bin} {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn state(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn p(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn agent_seeds_are_sealed_by_the_tpm() {
    let d: PathBuf =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("tpm-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    let Some(tpm) = swtpm(&d.join("tpm-a")) else {
        return;
    };
    let t = tpm.tcti.as_str();

    // a sealed agent: no seed in its file, the same key every time
    let st = d.join("agent.json");
    let pk = ok(
        AGENT,
        &[
            "init",
            "--state",
            p(&st),
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--tpm",
            "--tpm-tcti",
            t,
        ],
        None,
    );
    let pk = pk.trim();
    assert_eq!(pk.len(), 64);
    let s = state(&st);
    assert!(s.get("seed").is_none(), "{s}");
    assert!(s["tpm"]["private"].as_str().unwrap().len() > 64, "{s}");
    assert_eq!(ok(AGENT, &["pubkey", "--state", p(&st)], None).trim(), pk);

    // it signs events the ledger accepts, sealing each new epoch's seed
    let store = d.join("log");
    ok(LEDGER, &["init", "--store", p(&store)], None);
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
            pk,
        ],
        None,
    );
    let log = d.join("app.log");
    fs::write(
        &log,
        (0..10).map(|i| format!("line {i}\n")).collect::<String>(),
    )
    .unwrap();
    let before = s["tpm"]["private"].clone();
    let lines = ok(
        AGENT,
        &[
            "run",
            "--state",
            p(&st),
            "--file",
            p(&log),
            "--epoch-events",
            "3",
        ],
        None,
    );
    let after = state(&st);
    assert!(after["epoch"].as_u64().unwrap() >= 3, "{after}");
    assert!(after.get("seed").is_none(), "{after}");
    assert_ne!(after["tpm"]["private"], before);
    let o = run(
        LEDGER,
        &["append", "--store", p(&store), "--require-auth"],
        Some(&lines),
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(err.contains("rejected 0"), "{err}");
    ok(LEDGER, &["verify-store", "--store", p(&store)], None);

    // the file is useless with another TPM, or none
    let Some(other) = swtpm(&d.join("tpm-b")) else {
        return;
    };
    let mut moved = after.clone();
    moved["tpm"]["tcti"] = other.tcti.clone().into();
    let st2 = d.join("moved.json");
    fs::write(&st2, serde_json::to_vec(&moved).unwrap()).unwrap();
    set_mode(&st2);
    let o = run(AGENT, &["pubkey", "--state", p(&st2)], None);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("TPM"));
    moved["tpm"]["tcti"] = format!("swtpm:host=127.0.0.1,port={}", free_port()).into();
    fs::write(&st2, serde_json::to_vec(&moved).unwrap()).unwrap();
    let o = run(AGENT, &["pubkey", "--state", p(&st2)], None);
    assert_eq!(o.status.code(), Some(2));

    // bound to a PCR: unsealed only while the PCR is unchanged
    let st3 = d.join("bound.json");
    let pk3 = ok(
        AGENT,
        &[
            "init",
            "--state",
            p(&st3),
            "--tenant",
            "acme",
            "--host",
            "web-2",
            "--tpm",
            "--tpm-tcti",
            t,
            "--tpm-pcrs",
            "16",
        ],
        None,
    );
    assert_eq!(state(&st3)["tpm"]["pcrs"], serde_json::json!([16]));
    assert_eq!(ok(AGENT, &["pubkey", "--state", p(&st3)], None), pk3);
    // only its PCR policy opens it, never the empty password (while a
    // seed bound to no PCR opens on this TPM so: the check works)
    assert!(unseal_with_password(t, &state(&st), &d.join("raw-1")));
    assert!(!unseal_with_password(t, &state(&st3), &d.join("raw-2")));
    let o = Command::new("tpm2_pcrextend")
        .env("TPM2TOOLS_TCTI", t)
        .arg(format!("16:sha256={}", "01".repeat(32)))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = run(AGENT, &["pubkey", "--state", p(&st3)], None);
    assert_eq!(o.status.code(), Some(2));

    // a plain agent sealed afterwards keeps its key
    let st4 = d.join("plain.json");
    let pk4 = ok(
        AGENT,
        &[
            "init",
            "--state",
            p(&st4),
            "--tenant",
            "acme",
            "--host",
            "web-3",
        ],
        None,
    );
    assert!(state(&st4)["seed"].as_str().unwrap().len() == 64);
    ok(AGENT, &["seal", "--state", p(&st4), "--tpm-tcti", t], None);
    let s4 = state(&st4);
    assert!(s4.get("seed").is_none(), "{s4}");
    assert_eq!(ok(AGENT, &["pubkey", "--state", p(&st4)], None), pk4);
    // sealing again is refused
    let o = run(AGENT, &["seal", "--state", p(&st4), "--tpm-tcti", t], None);
    assert_eq!(o.status.code(), Some(2));

    // TPM options without --tpm are refused
    let f = d.join("no-tpm.json");
    let o = run(
        AGENT,
        &[
            "init",
            "--state",
            p(&f),
            "--tenant",
            "acme",
            "--host",
            "h",
            "--tpm-pcrs",
            "7",
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(!f.exists());

    // PCR lists that are not PCRs are refused
    for bad in ["24", "7,x", "", "7,7"] {
        let f = d.join(format!("bad-{}.json", bad.len()));
        let o = run(
            AGENT,
            &[
                "init",
                "--state",
                p(&f),
                "--tenant",
                "acme",
                "--host",
                "h",
                "--tpm",
                "--tpm-tcti",
                t,
                "--tpm-pcrs",
                bad,
            ],
            None,
        );
        assert_eq!(o.status.code(), Some(2), "{bad:?}");
        assert!(!f.exists());
    }
    drop((tpm, other));
    let _ = fs::remove_dir_all(&d);
}

/// Whether the sealed seed in an agent state opens with the empty password
/// (no policy), straight through tpm2-tools.
fn unseal_with_password(tcti: &str, st: &serde_json::Value, dir: &Path) -> bool {
    fs::create_dir_all(dir).unwrap();
    let hex = |k: &str| {
        let h = st["tpm"][k].as_str().unwrap();
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    fs::write(dir.join("s.pub"), hex("public")).unwrap();
    fs::write(dir.join("s.priv"), hex("private")).unwrap();
    let tool = |args: &[&str]| {
        let ok = Command::new(args[0])
            .args(&args[1..])
            .current_dir(dir)
            .env("TPM2TOOLS_TCTI", tcti)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success();
        for f in ["-t", "-l", "-s"] {
            Command::new("tpm2_flushcontext")
                .arg(f)
                .env("TPM2TOOLS_TCTI", tcti)
                .status()
                .unwrap();
        }
        ok
    };
    assert!(tool(&[
        "tpm2_createprimary",
        "-Q",
        "-C",
        "o",
        "-g",
        "sha256",
        "-G",
        "ecc256:aes128cfb",
        "-c",
        "p.ctx"
    ]));
    assert!(tool(&[
        "tpm2_load",
        "-Q",
        "-C",
        "p.ctx",
        "-u",
        "s.pub",
        "-r",
        "s.priv",
        "-c",
        "o.ctx"
    ]));
    tool(&["tpm2_unseal", "-Q", "-c", "o.ctx"])
}

fn set_mode(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
