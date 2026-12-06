//! mTLS ingest: the happy path, then every way a client could try to get in
//! without the right certificate, or send for a host it is not.
#![cfg(feature = "net")]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use mnz1996_ledger::agent::Agent;
use mnz1996_ledger::bundle::to_hex;
use mnz1996_ledger::net::{client_config, serve, server_config, Client, IngestConfig};
use mnz1996_ledger::store::Store;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};

fn dir(name: &str) -> PathBuf {
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("net-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn write_secret(path: &Path, data: &str) {
    fs::write(path, data).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    pem: String,
}

fn new_ca() -> Ca {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let cert = p.self_signed(&key).unwrap();
    Ca {
        pem: cert.pem(),
        issuer: Issuer::new(p, key),
    }
}

/// (cert pem path, key pem path) for a leaf issued by `ca`.
fn leaf(
    ca: &Ca,
    d: &Path,
    name: &str,
    dns: &str,
    client: bool,
    expired: bool,
) -> (PathBuf, PathBuf) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(vec![dns.to_string()]).unwrap();
    p.extended_key_usages = vec![if client {
        ExtendedKeyUsagePurpose::ClientAuth
    } else {
        ExtendedKeyUsagePurpose::ServerAuth
    }];
    if expired {
        p.not_before = rcgen::date_time_ymd(2020, 1, 1);
        p.not_after = rcgen::date_time_ymd(2020, 1, 2);
    }
    let cert = p.signed_by(&key, &ca.issuer).unwrap();
    let (c, k) = (
        d.join(format!("{name}.pem")),
        d.join(format!("{name}-key.pem")),
    );
    fs::write(&c, cert.pem()).unwrap();
    write_secret(&k, &key.serialize_pem());
    (c, k)
}

struct Env {
    d: PathBuf,
    store: PathBuf,
    ca: PathBuf,
    addr: SocketAddr,
    good: (PathBuf, PathBuf),
    other_host: (PathBuf, PathBuf),
    rogue: (PathBuf, PathBuf),
    expired: (PathBuf, PathBuf),
    agent: PathBuf,
}

/// Poll `cond` until it holds (10 s at most), instead of a fixed sleep that
/// a slow or loaded machine can outrun.
fn eventually(what: &str, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn start(name: &str, cfg: IngestConfig) -> Env {
    let d = dir(name);
    let ca = new_ca();
    let ca_path = d.join("ca.pem");
    fs::write(&ca_path, &ca.pem).unwrap();
    let server = leaf(&ca, &d, "server", "localhost", false, false);
    let good = leaf(&ca, &d, "web1", "web-1.acme.mnz", true, false);
    let other_host = leaf(&ca, &d, "web2", "web-2.acme.mnz", true, false);
    let expired = leaf(&ca, &d, "old", "web-1.acme.mnz", true, true);
    let rogue_ca = new_ca();
    let rogue = leaf(&rogue_ca, &d, "rogue", "web-1.acme.mnz", true, false);

    let store = d.join("store");
    Store::init(&store).unwrap();
    let agent = d.join("agent.json");
    let pk = Agent::init(&agent, "acme", "web-1").unwrap();
    let mut s = Store::open(&store, true).unwrap();
    s.register_host("acme", "web-1", &to_hex(&pk)).unwrap();
    drop(s);

    let tls = server_config(&ca_path, &server.0, &server.1).unwrap();
    let st = Store::open(&store, true).unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || serve(st, "127.0.0.1:0", tls, cfg, Some(tx), |_| {}));
    let addr = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    Env {
        d,
        store,
        ca: ca_path,
        addr,
        good,
        other_host,
        rogue,
        expired,
        agent,
    }
}

fn client(e: &Env, cert: &(PathBuf, PathBuf)) -> Client {
    let tls = client_config(&e.ca, &cert.0, &cert.1).unwrap();
    Client::new(
        &e.addr.to_string(),
        "localhost",
        tls,
        Duration::from_secs(5),
    )
    .unwrap()
}

fn agent_lines(e: &Env, n: usize) -> Vec<String> {
    let mut a = Agent::open(&e.agent).unwrap();
    (0..n)
        .flat_map(|i| {
            a.event("log.line", "info", &format!("line {i}"), 1, 4)
                .unwrap()
        })
        .collect()
}

#[test]
fn accepted_events_are_durable_and_resends_are_no_ops() {
    let e = start(
        "happy",
        IngestConfig {
            checkpoint_every: 3,
            ..Default::default()
        },
    );
    let mut c = client(&e, &e.good);
    let lines = agent_lines(&e, 10);
    for l in &lines {
        assert_eq!(c.send(l).unwrap().result, "accepted");
    }
    // network retry: everything re-sent, nothing logged twice
    for l in &lines {
        assert_eq!(c.send(l).unwrap().result, "already_logged");
    }
    // a read-only auditor can check the store while the server runs
    eventually("three checkpoints", || {
        Store::open(&e.store, false).is_ok_and(|s| s.verify().checkpoints >= 3)
    });
    let rep = Store::open(&e.store, false).unwrap().verify();
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
    let _ = fs::remove_dir_all(&e.d);
}

#[test]
fn a_certificate_only_speaks_for_its_own_host() {
    let e = start("identity", IngestConfig::default());
    let lines = agent_lines(&e, 2);
    // web-2's (valid) certificate cannot send web-1's (validly signed) events
    let mut c = client(&e, &e.other_host);
    let r = c.send(&lines[0]).unwrap();
    assert_eq!(r.result, "rejected");
    assert!(r.reason.unwrap().contains("not issued for web-1.acme.mnz"));
    // the right certificate can
    let mut ok = client(&e, &e.good);
    assert_eq!(ok.send(&lines[0]).unwrap().result, "accepted");
    // and the refusal is evidence in the log
    eventually("the refusal is logged", || {
        fs::read_to_string(e.store.join("events.jsonl"))
            .is_ok_and(|ev| ev.contains("ledger.rejected") && ev.contains("not issued for"))
    });
    let _ = fs::remove_dir_all(&e.d);
}

#[test]
fn clients_without_a_valid_certificate_cannot_connect() {
    let e = start("reject", IngestConfig::default());
    let line = agent_lines(&e, 1).remove(0);
    // certificate from another CA
    assert!(client(&e, &e.rogue).send(&line).is_err());
    // expired certificate
    assert!(client(&e, &e.expired).send(&line).is_err());
    // no certificate at all
    let mut roots = rustls::RootCertStore::empty();
    for c in mnz1996_ledger::net::load_certs(&e.ca).unwrap() {
        roots.add(c).unwrap();
    }
    let anon = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let mut c = Client::new(
        &e.addr.to_string(),
        "localhost",
        Arc::new(anon),
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(c.send(&line).is_err());
    // the client refuses a server that is not the one it expects
    let tls = client_config(&e.ca, &e.good.0, &e.good.1).unwrap();
    let mut c = Client::new(
        &e.addr.to_string(),
        "ledger.example",
        tls,
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(c.send(&line).is_err());
    // plain TCP (no TLS) gets nothing written to the log
    let mut tcp = std::net::TcpStream::connect(e.addr).unwrap();
    let _ = tcp.write_all(format!("{line}\n").as_bytes());
    drop(tcp);
    // none of the above reached the store
    std::thread::sleep(Duration::from_millis(200));
    let ev = fs::read_to_string(e.store.join("events.jsonl")).unwrap();
    assert!(!ev.contains("log.line"));
    // key files readable by others are refused
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&e.good.1, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(client_config(&e.ca, &e.good.0, &e.good.1).is_err());
    }
    let _ = fs::remove_dir_all(&e.d);
}

#[test]
fn abuse_limits() {
    let e = start(
        "limits",
        IngestConfig {
            rate: 20,
            max_rejects: 3,
            max_conns: 2,
            ..Default::default()
        },
    );
    // rate: 60 lines at 20/s take about 2 s (the first second is a burst)
    let lines = agent_lines(&e, 1);
    let mut c = client(&e, &e.good);
    assert_eq!(c.send(&lines[0]).unwrap().result, "accepted");
    let t = Instant::now();
    for _ in 0..60 {
        assert_eq!(c.send(&lines[0]).unwrap().result, "already_logged");
    }
    assert!(
        t.elapsed() >= Duration::from_millis(1500),
        "not rate limited: {:?}",
        t.elapsed()
    );

    // too many rejected lines: the server hangs up
    let mut bad = client(&e, &e.good);
    for _ in 0..3 {
        assert_eq!(bad.send("{not json").unwrap().result, "rejected");
    }
    assert!(bad.send("{not json").is_err());

    // an over-long line closes the connection instead of being buffered
    let mut big = client(&e, &e.good);
    assert!(big.send(&"x".repeat(2 << 20)).is_err());

    // connection cap: c holds one slot; one more fits, the next is refused
    let mut second = client(&e, &e.good);
    assert_eq!(second.send(&lines[0]).unwrap().result, "already_logged");
    let mut third = client(&e, &e.good);
    assert!(third.send(&lines[0]).is_err());
    drop(second);
    drop(c);
    let _ = fs::remove_dir_all(&e.d);
}

#[test]
fn agent_to_ingest_over_the_network_with_the_real_binaries() {
    let d = dir("bins");
    let ca = new_ca();
    let ca_path = d.join("ca.pem");
    fs::write(&ca_path, &ca.pem).unwrap();
    let server = leaf(&ca, &d, "server", "localhost", false, false);
    let cl = leaf(&ca, &d, "web1", "web-1.acme.mnz", true, false);
    let store = d.join("store");
    let ledger = env!("CARGO_BIN_EXE_mnz-ledger");
    let agent_bin = env!("CARGO_BIN_EXE_mnz-agent");
    let run = |bin: &str, args: &[&str]| {
        let o = Command::new(bin).args(args).output().unwrap();
        assert!(
            o.status.success(),
            "{bin} {args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    };
    let p = |x: &Path| x.to_str().unwrap().to_string();
    run(ledger, &["init", "--store", &p(&store)]);
    let agent = d.join("agent.json");
    let key = run(
        agent_bin,
        &[
            "init",
            "--state",
            &p(&agent),
            "--tenant",
            "acme",
            "--host",
            "web-1",
        ],
    );
    run(
        ledger,
        &[
            "register-host",
            "--store",
            &p(&store),
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--key",
            key.trim(),
        ],
    );

    let mut ingest = Command::new(env!("CARGO_BIN_EXE_mnz-ingest"))
        .args([
            "serve",
            "--store",
            &p(&store),
            "--listen",
            "127.0.0.1:0",
            "--ca",
            &p(&ca_path),
            "--cert",
            &p(&server.0),
            "--key",
            &p(&server.1),
            "--checkpoint-every",
            "2",
        ])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(ingest.stderr.take().unwrap());
    let mut first = String::new();
    err.read_line(&mut first).unwrap();
    let addr = first
        .split("listening on ")
        .nth(1)
        .unwrap()
        .split(' ')
        .next()
        .unwrap()
        .to_string();
    std::thread::spawn(move || for _ in err.lines() {});

    let log = d.join("app.log");
    fs::write(&log, "one\ntwo\nthree\n").unwrap();
    let events = run(
        agent_bin,
        &["run", "--state", &p(&agent), "--file", &p(&log)],
    );
    let mut send = Command::new(env!("CARGO_BIN_EXE_mnz-send"))
        .args([
            "--connect",
            &addr,
            "--server-name",
            "localhost",
            "--ca",
            &p(&ca_path),
            "--cert",
            &p(&cl.0),
            "--key",
            &p(&cl.1),
            "--give-up-after",
            "10",
        ])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    send.stdin
        .take()
        .unwrap()
        .write_all(events.as_bytes())
        .unwrap();
    let out = send.wait_with_output().unwrap();
    let msg = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && msg.contains("accepted 3"), "{msg}");

    // witness-side commands work while the server holds the store
    run(ledger, &["prove", "--store", &p(&store)]);
    let o = Command::new(ledger)
        .args(["verify-store", "--store", &p(&store)])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // but a second writer cannot open it
    let o = Command::new(ledger)
        .args(["checkpoint", "--store", &p(&store)])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    ingest.kill().unwrap();
    ingest.wait().unwrap();
    // after the server stops, the lock is gone
    run(ledger, &["checkpoint", "--store", &p(&store)]);
    let _ = fs::remove_dir_all(&d);
}
