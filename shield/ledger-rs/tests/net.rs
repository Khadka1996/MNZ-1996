//! mTLS ingest: the happy path, then every way a client could try to get in
//! without the right certificate, or send for a host it is not.
#![cfg(feature = "net")]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use mnz1996_ledger::agent::Agent;
use mnz1996_ledger::bundle::to_hex;
use mnz1996_ledger::net::{client_config, serve, Client, IngestConfig, Pipeline, TlsFiles};
use mnz1996_ledger::store::Store;
use mnz1996_ledger::witness::{ObserveError, Witness};
mod common;
use common::{proxy, switch};

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, ExtendedKeyUsagePurpose,
    IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason, RevokedCertParams,
    SerialNumber,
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

/// A fixed serial number per test certificate name, so a CRL can name it.
fn serial_for(name: &str) -> u64 {
    name.bytes().fold(1469598103934665603u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(1099511628211)
    }) >> 1
}

/// A CRL from `ca` revoking these certificates, valid until `until_year`.
fn crl_pem(ca: &Ca, revoked: &[&str], until_year: i32) -> String {
    let p = CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2020, 1, 1),
        next_update: rcgen::date_time_ymd(until_year, 1, 1),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|n| RevokedCertParams {
                serial_number: SerialNumber::from(serial_for(n)),
                revocation_time: rcgen::date_time_ymd(2020, 1, 1),
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    p.signed_by(&ca.issuer).unwrap().pem().unwrap()
}

/// Replace a file atomically (write + rename), as an operator's tool would.
fn replace(path: &Path, text: &str) {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text).unwrap();
    fs::rename(&tmp, path).unwrap();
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
    p.serial_number = Some(SerialNumber::from(serial_for(name)));
    p.extended_key_usages = vec![if client {
        ExtendedKeyUsagePurpose::ClientAuth
    } else {
        ExtendedKeyUsagePurpose::ServerAuth
    }];
    if expired {
        p.not_before = rcgen::date_time_ymd(2020, 1, 1);
        p.not_after = rcgen::date_time_ymd(2020, 1, 2);
    } else {
        // short-lived, as the server requires (7 days at most by default)
        let now = time::OffsetDateTime::now_utc();
        p.not_before = now - time::Duration::hours(1);
        p.not_after = now + time::Duration::days(1);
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
    ca_issuer: Ca,
    crl: PathBuf,
    store: PathBuf,
    ca: PathBuf,
    addr: SocketAddr,
    good: (PathBuf, PathBuf),
    other_host: (PathBuf, PathBuf),
    rogue: (PathBuf, PathBuf),
    expired: (PathBuf, PathBuf),
    agent: PathBuf,
    log: Arc<Mutex<Vec<String>>>,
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

/// Open a store that was just closed. Another test starting a program can
/// hold a copy of its lock for a moment (between fork and exec).
fn reopen(store: &Path) -> Store {
    for _ in 0..100 {
        match Store::open(store, true) {
            Err(e) if e.contains("in use") => std::thread::sleep(Duration::from_millis(20)),
            r => return r.unwrap(),
        }
    }
    panic!("{} stays locked", store.display())
}

fn start(name: &str, cfg: IngestConfig) -> Env {
    start_with(name, cfg, false)
}

fn start_with(name: &str, cfg: IngestConfig, with_crl: bool) -> Env {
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

    let crl = d.join("crl.pem");
    fs::write(&crl, crl_pem(&ca, &[], 2100)).unwrap();
    let files = TlsFiles {
        ca: ca_path.clone(),
        cert: server.0.clone(),
        key: server.1.clone(),
        crl: with_crl.then(|| crl.clone()),
    };
    let st = reopen(&store);
    let (tx, rx) = mpsc::channel();
    let log = Arc::new(Mutex::new(Vec::new()));
    let said = log.clone();
    let say = move |m: &str| said.lock().unwrap().push(m.to_string());
    std::thread::spawn(move || serve(st, "127.0.0.1:0", files, cfg, Some(tx), say));
    let addr = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    Env {
        d,
        ca_issuer: ca,
        crl,
        store,
        ca: ca_path,
        addr,
        good,
        other_host,
        rogue,
        expired,
        agent,
        log,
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

/// One compromised host must not be able to crowd out the others: its limits
/// hold over all its connections together, and the others keep working.
#[test]
fn a_flooding_host_is_limited_as_a_whole() {
    let e = start(
        "flood",
        IngestConfig {
            rate: 20,
            max_conns_per_host: 3,
            ..Default::default()
        },
    );
    let lines = agent_lines(&e, 1);
    assert_eq!(
        client(&e, &e.good).send(&lines[0]).unwrap().result,
        "accepted"
    );
    let mut flood: Vec<Client> = (0..3).map(|_| client(&e, &e.good)).collect();
    for c in &mut flood {
        assert_eq!(c.send(&lines[0]).unwrap().result, "already_logged");
    }
    // a fourth connection is refused; another host is not (below)
    assert!(client(&e, &e.good).send(&lines[0]).is_err());
    let t = Instant::now();
    std::thread::scope(|s| {
        for c in &mut flood {
            let line = &lines[0];
            s.spawn(move || {
                for _ in 0..20 {
                    c.send(line).unwrap();
                }
            });
        }
        // meanwhile another host gets its answer at once
        let o = Instant::now();
        assert_eq!(
            client(&e, &e.other_host).send(&lines[0]).unwrap().result,
            "rejected" // not its event, but it was heard
        );
        assert!(o.elapsed() < Duration::from_secs(1), "{:?}", o.elapsed());
    });
    // 60 lines at 20/s, at most 20 of them in a burst
    assert!(
        t.elapsed() >= Duration::from_millis(1500),
        "{:?}",
        t.elapsed()
    );
    // a closed connection gives its place back
    drop(flood);
    eventually("a free place", || {
        client(&e, &e.good)
            .send(&lines[0])
            .is_ok_and(|r| r.result == "already_logged")
    });
    let _ = fs::remove_dir_all(&e.d);
}

/// Limits on lines do not stop a host from filling the disk with long ones.
/// Its bytes are limited too, it keeps what is not logged, and the other
/// hosts are not affected.
#[test]
fn a_host_cannot_fill_the_disk() {
    let e = start(
        "bytes",
        IngestConfig {
            host_bytes_per_day: 100_000,
            ..Default::default()
        },
    );
    let mut a = Agent::open(&e.agent).unwrap();
    let mut c = client(&e, &e.good);
    let big = "x".repeat(40_000);
    let lines: Vec<String> = (0..5)
        .flat_map(|_| a.event("log.line", "info", &big, 1, 1000).unwrap())
        .collect();
    let sent: Vec<bool> = lines.iter().map(|l| c.send(l).is_ok()).collect();
    assert_eq!(sent, [true, true, true, false, false]);
    let why = c.send(&lines[3]).unwrap_err();
    assert!(why.contains("bytes a day"), "{why}");
    // reconnecting buys nothing; another host is heard
    assert!(client(&e, &e.good).send(&lines[3]).is_err());
    let mut o = client(&e, &e.other_host);
    assert_eq!(o.send("{}").unwrap().result, "rejected");
    // what counts is what is stored, not what is sent: a refused line of two
    // bytes leaves a record of hundreds, and reconnecting does not help
    let ev = e.store.join("events.jsonl");
    let size = || fs::metadata(&ev).unwrap().len();
    let before = size();
    let mut refused = None;
    for _ in 0..2000 {
        match o.send("{}") {
            Ok(_) => {}
            Err(e) if e.contains("bytes a day") => {
                refused = Some(e);
                break;
            }
            Err(_) => {} // closed after too many refusals: connect again
        }
    }
    assert!(refused.is_some(), "{} bytes stored", size() - before);
    assert!(size() - before < 102_000);
    let _ = fs::remove_dir_all(&e.d);
}

/// Below the disk reserve no event is taken (senders keep theirs), so there
/// is room left to sign a checkpoint, revoke a host or rotate a key.
#[test]
fn events_stop_before_the_disk_is_full() {
    let e = start(
        "reserve",
        IngestConfig {
            min_free_bytes: u64::MAX,
            ..Default::default()
        },
    );
    let line = agent_lines(&e, 1).remove(0);
    let why = client(&e, &e.good).send(&line).unwrap_err();
    assert!(why.contains("disk"), "{why}");
    let ev = fs::read_to_string(e.store.join("events.jsonl")).unwrap();
    assert!(!ev.contains("log.line"));
    eventually("the operator is told", || {
        e.log.lock().unwrap().iter().any(|l| l.contains("DISK"))
    });
    let admin = mnz1996_ledger::admin::AdminRequest::Checkpoint {};
    let r = mnz1996_ledger::admin::send(&e.store, &admin, Duration::from_secs(10));
    assert!(matches!(&r, Ok(Some(a)) if a.ok), "{r:?}");
    let _ = fs::remove_dir_all(&e.d);
}

/// A client that sends its handshake one byte at a time is cut off when the
/// time for the whole handshake is up, and cannot lock the others out.
#[test]
fn slow_handshakes_do_not_hold_places() {
    let e = start(
        "slow",
        IngestConfig {
            max_conns: 4,
            handshake_timeout: Duration::from_secs(1),
            ..Default::default()
        },
    );
    let lines = agent_lines(&e, 1);
    let mut inside = client(&e, &e.good);
    assert_eq!(inside.send(&lines[0]).unwrap().result, "accepted");
    let t = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                let mut tcp = std::net::TcpStream::connect(e.addr).unwrap();
                tcp.set_read_timeout(Some(Duration::from_millis(1)))
                    .unwrap();
                // a TLS record header announcing more than ever comes
                let mut bytes = [0x16, 3, 1, 1, 0, 1].iter().chain(std::iter::repeat(&0));
                loop {
                    let sent = tcp.write_all(&[*bytes.next().unwrap()]);
                    let closed = match std::io::Read::read(&mut tcp, &mut [0; 64]) {
                        Ok(n) => n == 0,
                        Err(e) => !matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ),
                    };
                    if sent.is_err() || closed {
                        break;
                    }
                    assert!(t.elapsed() < Duration::from_secs(6), "still connected");
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
        }
        // hosts that are in stay in
        for _ in 0..10 {
            assert_eq!(inside.send(&lines[0]).unwrap().result, "already_logged");
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    // and new ones get in again
    let r = client(&e, &e.good).send(&lines[0]).unwrap();
    assert_eq!(r.result, "already_logged");
    let _ = fs::remove_dir_all(&e.d);
}

/// A refused connection is not a refused event: `mnz-send` must keep the
/// event and try again, or it would be lost.
#[test]
fn events_survive_a_refused_connection() {
    let e = start(
        "refused",
        IngestConfig {
            max_conns_per_host: 1,
            ..Default::default()
        },
    );
    let lines = agent_lines(&e, 2);
    let mut first = client(&e, &e.good);
    assert_eq!(first.send(&lines[0]).unwrap().result, "accepted");
    let mut send = Command::new(env!("CARGO_BIN_EXE_mnz-send"))
        .args(["--connect", &e.addr.to_string()])
        .args(["--server-name", "localhost"])
        .args(["--ca", e.ca.to_str().unwrap()])
        .args(["--cert", e.good.0.to_str().unwrap()])
        .args(["--key", e.good.1.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(send.stdin.take().unwrap(), "{}", lines[1]).unwrap();
    let mut err = BufReader::new(send.stderr.take().unwrap()).lines();
    let refused = err.next().unwrap().unwrap();
    assert!(refused.contains("retrying"), "{refused}");
    drop(first);
    let last = err.map(Result::unwrap).last().unwrap();
    assert!(last.contains("accepted 1"), "{last}");
    assert!(send.wait().unwrap().success());
    let _ = fs::remove_dir_all(&e.d);
}

/// A decoy made while the server runs is watched at once. The operator is
/// told; the sender, who may be the thief, gets the usual answer.
#[test]
fn a_touched_decoy_is_reported_but_not_to_the_sender() {
    use mnz1996_ledger::admin::{send, AdminRequest};
    use mnz1996_ledger::decoy::Kind;
    let e = start("decoy", IngestConfig::default());
    let ask = |label: &str| {
        let req = AdminRequest::NewDecoy {
            kind: Kind::ApiKey,
            label: label.into(),
            value: None,
        };
        send(&e.store, &req, Duration::from_secs(10))
            .unwrap()
            .unwrap()
    };
    assert!(!ask("").ok);
    let r = ask("in the wiki");
    assert!(r.ok, "{r:?}");
    let bait = r.output.unwrap().as_str().unwrap().trim().to_string();
    let mut a = Agent::open(&e.agent).unwrap();
    let mut c = client(&e, &e.good);
    let mut replies = Vec::new();
    for text in ["GET /", &format!("GET /?key={bait}")] {
        for l in a.event("log.line", "info", text, 1, 100).unwrap() {
            replies.push(c.send(&l).unwrap());
        }
    }
    assert_eq!(replies[0], replies[1]);
    let log = e.log.lock().unwrap().join("\n");
    assert_eq!(log.matches("DECOY TOUCHED").count(), 1, "{log}");
    assert!(log.contains("in the wiki") && log.contains("acme/web-1"));
    assert!(!log.contains(&bait), "the server's log must not name it");
    let s = Store::open(&e.store, false).unwrap();
    assert_eq!(s.decoy_touches().unwrap().len(), 1);
    assert_eq!(s.verify().problems, Vec::<String>::new());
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
    {
        // a 30-day client certificate: over the default limit (7 days), so
        // it only works because the server is started with --max-cert-days 60
        let key = KeyPair::generate().unwrap();
        let mut cp = CertificateParams::new(vec!["web-1.acme.mnz".to_string()]).unwrap();
        cp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let now = time::OffsetDateTime::now_utc();
        cp.not_before = now - time::Duration::hours(1);
        cp.not_after = now + time::Duration::days(30);
        fs::write(&cl.0, cp.signed_by(&key, &ca.issuer).unwrap().pem()).unwrap();
        write_secret(&cl.1, &key.serialize_pem());
    }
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

    let mut ingest = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_mnz-ingest"))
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
                "--max-cert-days",
                "60",
            ])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut err = BufReader::new(ingest.0.stderr.take().unwrap());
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

    // the checkpoint after the second event follows the answers
    eventually("a checkpoint", || {
        Store::open(&store, false).is_ok_and(|s| !s.checkpoints().is_empty())
    });
    // witness-side commands work while the server holds the store
    run(ledger, &["prove", "--store", &p(&store)]);
    let o = Command::new(ledger)
        .args(["verify-store", "--store", &p(&store)])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // but a second writer cannot open it
    let o = Command::new(ledger)
        .args(["append", "--store", &p(&store)])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));

    // administration goes through the server's admin socket instead
    let admin = |args: &[&str]| {
        let o = Command::new(ledger).args(args).output().unwrap();
        let msg = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(o.status.success(), "{args:?}: {msg}");
        assert!(msg.contains("applied by the running mnz-ingest"), "{msg}");
        String::from_utf8(o.stdout).unwrap()
    };
    let agent2 = d.join("agent2.json");
    let key2 = run(
        agent_bin,
        &[
            "init",
            "--state",
            &p(&agent2),
            "--tenant",
            "acme",
            "--host",
            "web-2",
        ],
    );
    let s = p(&store);
    admin(&[
        "register-host",
        "--store",
        &s,
        "--tenant",
        "acme",
        "--host",
        "web-2",
        "--key",
        key2.trim(),
    ]);
    admin(&[
        "revoke-host",
        "--store",
        &s,
        "--tenant",
        "acme",
        "--host",
        "web-2",
        "--reason",
        "decommissioned",
    ]);
    admin(&["checkpoint", "--store", &s]);
    let keys: serde_json::Value =
        serde_json::from_str(&admin(&["rotate-key", "--store", &s])).unwrap();
    assert_eq!(keys["rotations"], 1, "{keys}");
    assert_ne!(keys["key_id"], keys["first_key_id"]);
    admin(&["checkpoint", "--store", &s]);
    // old events archived, then compressed, while the server runs
    admin(&["archive", "--store", &s, "--keep", "1"]);
    admin(&["compress-archive", "--store", &s]);
    let names: Vec<String> = fs::read_dir(store.join("archive"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("events-"))
        .collect();
    assert!(
        names.len() == 1 && names[0].ends_with(".jsonl.gz"),
        "{names:?}"
    );
    // a request the store refuses is refused through the socket too (exit 1)
    let o = Command::new(ledger)
        .args([
            "register-host",
            "--store",
            &s,
            "--tenant",
            "acme",
            "--host",
            "web-3",
            "--key",
            "not-a-key",
        ])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // the server keeps taking events after all of that
    fs::write(&log, "one\ntwo\nthree\nfour\n").unwrap();
    let more = run(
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
        .write_all(more.as_bytes())
        .unwrap();
    let out = send.wait_with_output().unwrap();
    let msg = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && msg.contains("accepted 1"), "{msg}");

    ingest.0.kill().unwrap();
    ingest.0.wait().unwrap();
    // after the server stops, the lock is gone and the stale socket is
    // ignored: the same command works on the store directly
    let o = Command::new(ledger)
        .args(["checkpoint", "--store", &s])
        .output()
        .unwrap();
    let msg = String::from_utf8_lossy(&o.stderr);
    assert!(
        o.status.success() && !msg.contains("applied by the running"),
        "{msg}"
    );
    let o = Command::new(ledger)
        .args(["verify-store", "--store", &s])
        .output()
        .unwrap();
    let msg = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success() && msg.contains("STORE OK"), "{msg}");
    let _ = fs::remove_dir_all(&d);
}

/// Kills the child when dropped, so a failed assertion does not leave a
/// server running (and holding the test harness's pipes) forever.
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn revoked_certificates_are_cut_off_without_a_restart() {
    let e = start_with(
        "crl",
        IngestConfig {
            reload_interval: Duration::from_millis(50),
            ..Default::default()
        },
        true,
    );
    let lines = agent_lines(&e, 3);
    let mut a = client(&e, &e.good);
    assert_eq!(a.send(&lines[0]).unwrap().result, "accepted");

    // the CA revokes web-1's certificate (key compromise): the OPEN
    // connection is cut off before its next line reaches the log ...
    replace(&e.crl, &crl_pem(&e.ca_issuer, &["web1"], 2100));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match a.send(&lines[0]) {
            Ok(r) if r.result == "already_logged" => {} // reload not seen yet
            Ok(r) => panic!("{r:?}"),
            // told why, or already disconnected and refused on reconnect
            Err(_) => break,
        }
        assert!(Instant::now() < deadline, "revocation never took effect");
        std::thread::sleep(Duration::from_millis(20));
    }
    // ... and it cannot connect again
    assert!(client(&e, &e.good).send(&lines[1]).is_err());
    let count = || {
        fs::read_to_string(e.store.join("events.jsonl"))
            .unwrap()
            .lines()
            .filter(|l| l.contains("\"log.line\""))
            .count()
    };
    assert_eq!(
        count(),
        1,
        "nothing from the revoked certificate after revocation"
    );

    // other certificates are unaffected (web-2 connects; its claim to be
    // web-1 is still refused by the identity check)
    let mut b = client(&e, &e.other_host);
    assert_eq!(b.send(&lines[1]).unwrap().result, "rejected");

    // a corrupt CRL file does not lift revocations: the previous one stays
    replace(
        &e.crl,
        "-----BEGIN X509 CRL-----\ngarbage\n-----END X509 CRL-----\n",
    );
    std::thread::sleep(Duration::from_millis(300));
    assert!(client(&e, &e.good).send(&lines[1]).is_err());
    assert_eq!(
        client(&e, &e.other_host).send(&lines[1]).unwrap().result,
        "rejected"
    );

    // a CRL past its nextUpdate refuses everyone (fail closed)
    replace(&e.crl, &crl_pem(&e.ca_issuer, &[], 2021));
    eventually("a stale CRL refuses every client", || {
        client(&e, &e.other_host).send(&lines[1]).is_err()
    });
    // a fresh CRL without web-1 lets it back in
    replace(&e.crl, &crl_pem(&e.ca_issuer, &[], 2100));
    eventually("a fresh CRL is picked up", || {
        client(&e, &e.good)
            .send(&lines[1])
            .is_ok_and(|r| r.result == "accepted")
    });
    let _ = fs::remove_dir_all(&e.d);
}

#[test]
fn a_certificate_that_expires_mid_connection_is_cut_off() {
    let e = start_with(
        "expiry",
        IngestConfig {
            cert_recheck: Duration::from_millis(100),
            ..Default::default()
        },
        false,
    );
    // a client certificate valid for only a few more seconds
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(vec!["web-1.acme.mnz".to_string()]).unwrap();
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::hours(1);
    p.not_after = now + time::Duration::seconds(3);
    let cert = p.signed_by(&key, &e.ca_issuer.issuer).unwrap();
    let (c, k) = (e.d.join("short.pem"), e.d.join("short-key.pem"));
    fs::write(&c, cert.pem()).unwrap();
    write_secret(&k, &key.serialize_pem());
    let lines = agent_lines(&e, 1);
    let mut a = client(&e, &(c, k));
    assert_eq!(a.send(&lines[0]).unwrap().result, "accepted");
    std::thread::sleep(Duration::from_secs(4));
    // same connection, no reload: the periodic re-check catches the expiry
    let r = a.send(&lines[0]).unwrap_err();
    assert!(r.contains("no longer valid"), "{r}");
    let _ = fs::remove_dir_all(&e.d);
}

/// A client certificate for web-1 valid from an hour ago for `valid_for`.
fn client_cert_valid_for(e: &Env, name: &str, valid_for: time::Duration) -> (PathBuf, PathBuf) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(vec!["web-1.acme.mnz".to_string()]).unwrap();
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::hours(1);
    p.not_after = now + valid_for;
    let cert = p.signed_by(&key, &e.ca_issuer.issuer).unwrap();
    let (c, k) = (
        e.d.join(format!("{name}.pem")),
        e.d.join(format!("{name}-key.pem")),
    );
    fs::write(&c, cert.pem()).unwrap();
    write_secret(&k, &key.serialize_pem());
    (c, k)
}

#[test]
fn long_lived_client_certificates_are_refused() {
    let e = start("lifetime", IngestConfig::default());
    let lines = agent_lines(&e, 1);
    // a stolen 30-day certificate would work for a month: refused
    let long = client_cert_valid_for(&e, "long", time::Duration::days(30));
    let r = client(&e, &long).send(&lines[0]);
    assert!(r.is_err(), "{r:?}");
    // nothing from it reached the log
    assert_eq!(Store::open(&e.store, false).unwrap().ledger.size(), 1);
    // 6 days is within the default 7
    let short = client_cert_valid_for(&e, "short", time::Duration::days(6));
    assert_eq!(
        client(&e, &short).send(&lines[0]).unwrap().result,
        "accepted"
    );
    let _ = fs::remove_dir_all(&e.d);

    // the operator can tighten or lift the limit
    let e = start(
        "lifetime-1d",
        IngestConfig {
            max_cert_validity: Some(Duration::from_secs(86_400)),
            ..Default::default()
        },
    );
    let two = client_cert_valid_for(&e, "two", time::Duration::days(2));
    let r = client(&e, &two).send(&agent_lines(&e, 1)[0]);
    assert!(r.is_err(), "{r:?}");
    let _ = fs::remove_dir_all(&e.d);
    let e = start(
        "lifetime-off",
        IngestConfig {
            max_cert_validity: None,
            ..Default::default()
        },
    );
    let long = client_cert_valid_for(&e, "long", time::Duration::days(3650));
    let lines = agent_lines(&e, 1);
    assert_eq!(
        client(&e, &long).send(&lines[0]).unwrap().result,
        "accepted"
    );
    let _ = fs::remove_dir_all(&e.d);
}

/// The server writes the events that wait as one batch. When the disk
/// refuses a write, none of that batch is kept and its senders are told to
/// send again; once there is room, everything arrives, once.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_batch_is_sent_again_and_nothing_is_lost() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    if std::env::var_os("MNZ_NET_BATCH_CHILD").is_none() {
        let o = Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -S -f 24; exec \"$@\"", "sh"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_failed_batch_is_sent_again_and_nothing_is_lost",
            ])
            .env("MNZ_NET_BATCH_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        return;
    }
    let e = start(
        "batch-fail",
        IngestConfig {
            require_auth: false,
            ..Default::default()
        },
    );
    const N: u64 = 20;
    let line = |host: &str, seq: u64| {
        format!(
            "{{\"version\":1,\"tenant_id\":\"acme\",\"host_id\":\"{host}\",\"seq_no\":{seq},\
             \"agent_time\":1,\"type\":\"log.line\",\"severity\":\"info\",\"payload\":\"{}\"}}",
            "x".repeat(1000)
        )
    };
    // web-1 is enrolled: its agent signs; web-2 is not
    let mut agent = Agent::open(&e.agent).unwrap();
    let signed: Vec<String> = (0..N)
        .flat_map(|_| {
            agent
                .event("log.line", "info", &"x".repeat(1000), 1, 1000)
                .unwrap()
        })
        .collect();
    assert_eq!(signed.len() as u64, N);
    let lines = |host: &str| -> Vec<String> {
        match host {
            "web-1" => signed.clone(),
            _ => (0..N).map(|seq| line(host, seq)).collect(),
        }
    };
    let refused = AtomicUsize::new(0);
    let ev = e.store.join("events.jsonl");
    std::thread::scope(|sc| {
        for (host, cert) in [("web-1", &e.good), ("web-2", &e.other_host)] {
            let (e, refused, todo) = (&e, &refused, lines(host));
            sc.spawn(move || {
                let mut c = client(e, cert);
                for (seq, l) in todo.iter().enumerate() {
                    loop {
                        match c.send(l) {
                            Ok(r) => {
                                assert!(
                                    r.result == "accepted" || r.result == "already_logged",
                                    "{host} {seq}: {r:?}"
                                );
                                break;
                            }
                            Err(_) => {
                                refused.fetch_add(1, Ordering::SeqCst);
                                std::thread::sleep(Duration::from_millis(20));
                            }
                        }
                    }
                }
            });
        }
        eventually("both hosts are refused", || {
            refused.load(Ordering::SeqCst) >= 4
        });
        // only whole lines, and nothing of a failed batch
        let text = fs::read_to_string(&ev).unwrap();
        assert!(text.ends_with('\n'));
        for l in text.lines() {
            serde_json::from_str::<serde_json::Value>(l).unwrap();
        }
        let pid = std::process::id().to_string();
        let lifted = Command::new("prlimit")
            .args(["--pid", &pid, "--fsize=unlimited"])
            .status()
            .unwrap();
        assert!(lifted.success());
    });
    let s = Store::open(&e.store, false).unwrap();
    let r = s.verify();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let text = fs::read_to_string(&ev).unwrap();
    for host in ["web-1", "web-2"] {
        let seqs: Vec<u64> = text
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter(|v| v["event"]["host_id"] == host)
            .map(|v| v["event"]["seq_no"].as_u64().unwrap())
            .collect();
        assert_eq!(seqs, (0..N).collect::<Vec<_>>(), "{host}");
    }
    assert!(e
        .log
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("store opened again")));
    let _ = fs::remove_dir_all(&e.d);
}

fn client_via(e: &Env, cert: &(PathBuf, PathBuf), addr: SocketAddr) -> Client {
    let tls = client_config(&e.ca, &cert.0, &cert.1).unwrap();
    Client::new(&addr.to_string(), "localhost", tls, Duration::from_secs(5)).unwrap()
}

/// Send all `lines` through `p`, sending again after every error; returns
/// each line's answer, in order, and how many errors there were.
fn send_all(p: &mut Pipeline<usize>, lines: &[String]) -> (Vec<(usize, String)>, usize) {
    let (mut answers, mut errors) = (Vec::new(), 0);
    let recover = |p: &mut Pipeline<usize>, errors: &mut usize| {
        *errors += 1;
        while p.resend().is_err() {
            *errors += 1;
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    for (i, l) in lines.iter().enumerate() {
        while p.full() {
            match p.answer() {
                Ok((n, r)) => answers.push((n, r.result)),
                Err(_) => recover(p, &mut errors),
            }
        }
        if p.push(i, l.clone()).is_err() {
            recover(p, &mut errors);
        }
    }
    while p.in_flight() > 0 {
        match p.answer() {
            Ok((n, r)) => answers.push((n, r.result)),
            Err(_) => recover(p, &mut errors),
        }
    }
    (answers, errors)
}

fn seqs_of(store: &Path, host: &str) -> Vec<u64> {
    fs::read_to_string(store.join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|v| v["event"]["host_id"] == host)
        .map(|v| v["event"]["seq_no"].as_u64().unwrap())
        .collect()
}

/// Unsigned lines for web-2 (not enrolled), `seq` 0, 1, ...: cheap for the
/// server to check, so that only the network is timed (a debug build
/// checks signatures slowly).
fn plain_lines(n: u64) -> Vec<String> {
    (0..n)
        .map(|seq| {
            format!(
                "{{\"version\":1,\"tenant_id\":\"acme\",\"host_id\":\"web-2\",\"seq_no\":{seq},\
                 \"agent_time\":1,\"type\":\"log.line\",\"severity\":\"info\",\"payload\":\"line {seq}\"}}"
            )
        })
        .collect()
}

#[test]
fn a_pipelined_sender_is_not_held_back_by_the_network_delay() {
    // one checkpoint each time the writer stores what has arrived: their
    // number says how many groups the events were stored in
    let e = start(
        "pipeline",
        IngestConfig {
            require_auth: false,
            checkpoint_every: 1,
            ..Default::default()
        },
    );
    let far = proxy(e.addr, Duration::from_millis(50), None);
    let lines = plain_lines(250);
    let n = lines.len();
    // one line at a time: each waits for a round trip
    let mut one = Pipeline::new(client_via(&e, &e.other_host, far), 1);
    let t = Instant::now();
    let (first, errors) = send_all(&mut one, &lines[..10]);
    assert!(t.elapsed() >= Duration::from_secs(1), "{:?}", t.elapsed());
    assert_eq!(errors, 0);
    assert!(first.iter().all(|(_, r)| r == "accepted"), "{first:?}");
    let before = Store::open(&e.store, false).unwrap().verify().checkpoints;
    // 64 ahead: the rest in a few round trips, not one each (24 s)
    let mut many = Pipeline::new(client_via(&e, &e.other_host, far), 64);
    let t = Instant::now();
    let (rest, errors) = send_all(&mut many, &lines[10..]);
    let took = t.elapsed();
    assert_eq!(errors, 0);
    assert_eq!(
        rest.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
        (0..n - 10).collect::<Vec<_>>()
    );
    assert!(rest.iter().all(|(_, r)| r == "accepted"), "{rest:?}");
    assert!(
        took < Duration::from_secs(5),
        "{} lines took {took:?}",
        n - 10
    );
    // and the server stored them in groups, one sync for many
    let groups = Store::open(&e.store, false).unwrap().verify().checkpoints - before;
    assert!(
        groups <= (n - 10) / 4,
        "{groups} groups for {} lines",
        n - 10
    );
    assert_eq!(
        seqs_of(&e.store, "web-2"),
        (0..n as u64).collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&e.d);
}

#[test]
fn pipelined_lines_survive_a_cut_connection() {
    let e = start("pipeline-cut", IngestConfig::default());
    let lines = agent_lines(&e, 200);
    let n = lines.len();
    let cut = proxy(e.addr, Duration::from_millis(5), Some(40_000));
    let mut p = Pipeline::new(client_via(&e, &e.good, cut), 64);
    let (answers, errors) = send_all(&mut p, &lines);
    assert!(errors > 0, "the connection was never cut");
    assert_eq!(
        answers.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
        (0..n).collect::<Vec<_>>()
    );
    // what was stored before the cut is "already logged" when sent again;
    // nothing is refused as out of order
    assert!(
        answers
            .iter()
            .all(|(_, r)| r == "accepted" || r == "already_logged"),
        "{answers:?}"
    );
    assert_eq!(
        seqs_of(&e.store, "web-1"),
        (0..n as u64).collect::<Vec<_>>()
    );
    assert!(!e.log.lock().unwrap().iter().any(|l| l.contains("rejected")));
    let r = Store::open(&e.store, false).unwrap().verify();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let _ = fs::remove_dir_all(&e.d);
}

#[test]
fn a_host_over_its_quota_hears_what_became_of_the_lines_before() {
    let e = start(
        "pipeline-quota",
        IngestConfig {
            require_auth: false,
            host_bytes_per_day: 5_000,
            ..Default::default()
        },
    );
    // five lines of about 2,100 bytes, sent at once in one TLS record: the
    // server has them all before it answers any
    let lines: Vec<String> = plain_lines(5)
        .into_iter()
        .map(|l| {
            l.replace(
                "\"payload\":\"line ",
                &format!("\"payload\":\"{}", "x".repeat(2000)),
            )
        })
        .collect();
    assert!(lines.iter().all(|l| (2_000..2_500).contains(&l.len())));
    let tls = client_config(&e.ca, &e.other_host.0, &e.other_host.1).unwrap();
    let tcp = TcpStream::connect(e.addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let conn = rustls::ClientConnection::new(tls, "localhost".try_into().unwrap()).unwrap();
    let mut s = BufReader::new(rustls::StreamOwned::new(conn, tcp));
    let all: String = lines.iter().map(|l| format!("{l}\n")).collect();
    s.get_mut().write_all(all.as_bytes()).unwrap();
    s.get_mut().flush().unwrap();
    // each line is charged as it is read: the fourth is refused before any
    // is stored, and the three before it are answered first
    let mut replies = Vec::new();
    for _ in 0..4 {
        let mut r = String::new();
        s.read_line(&mut r).unwrap();
        replies.push(serde_json::from_str::<serde_json::Value>(&r).unwrap());
    }
    let results: Vec<&str> = replies
        .iter()
        .map(|r| r["result"].as_str().unwrap())
        .collect();
    assert_eq!(
        results,
        ["accepted", "accepted", "accepted", "closed"],
        "{replies:?}"
    );
    assert!(replies[3]["reason"]
        .as_str()
        .unwrap()
        .contains("bytes a day"));
    let _ = fs::remove_dir_all(&e.d);
}

/// How many `ledger.rejected` records the store holds.
fn rejections_in(store: &Path) -> usize {
    fs::read_to_string(store.join("events.jsonl"))
        .unwrap()
        .lines()
        .filter(|l| l.contains("\"ledger.rejected\""))
        .count()
}

#[test]
fn lines_sent_ahead_add_no_more_rejections_than_a_connection_may_have() {
    // each rejected line costs a record in the log: a connection is closed
    // after --max-rejects of them, and the junk it sent ahead of its answers
    // adds no more
    let e = start(
        "pipeline-rejects",
        IngestConfig {
            max_rejects: 5,
            ..Default::default()
        },
    );
    let tls = client_config(&e.ca, &e.good.0, &e.good.1).unwrap();
    let tcp = TcpStream::connect(e.addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let conn = rustls::ClientConnection::new(tls, "localhost".try_into().unwrap()).unwrap();
    let mut s = BufReader::new(rustls::StreamOwned::new(conn, tcp));
    let junk = "x\n".repeat(2000);
    s.get_mut().write_all(junk.as_bytes()).unwrap();
    s.get_mut().flush().unwrap();
    let mut rest = String::new();
    let _ = std::io::Read::read_to_string(&mut s, &mut rest);
    let answered = rest.lines().filter(|l| l.contains("rejected")).count();
    assert_eq!(answered, 5, "{rest}");
    // the writer may still be on lines it was sent: wait until it is idle
    let mut last = usize::MAX;
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(100));
        let n = rejections_in(&e.store);
        if n == last {
            break;
        }
        last = n;
    }
    assert_eq!(rejections_in(&e.store), 5);
    let _ = fs::remove_dir_all(&e.d);
}

#[test]
fn after_a_line_that_was_not_stored_the_server_hangs_up() {
    // the lines a client sent after it are not stored either: it must send
    // again from that one, so on a new connection
    let e = start(
        "pipeline-error",
        IngestConfig {
            min_free_bytes: u64::MAX,
            ..Default::default()
        },
    );
    let lines = agent_lines(&e, 2);
    let tls = client_config(&e.ca, &e.good.0, &e.good.1).unwrap();
    let tcp = TcpStream::connect(e.addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let conn = rustls::ClientConnection::new(tls, "localhost".try_into().unwrap()).unwrap();
    let mut s = BufReader::new(rustls::StreamOwned::new(conn, tcp));
    for l in &lines {
        s.get_mut().write_all(format!("{l}\n").as_bytes()).unwrap();
    }
    s.get_mut().flush().unwrap();
    let mut reply = String::new();
    s.read_line(&mut reply).unwrap();
    assert!(reply.contains("\"error\""), "{reply}");
    // nothing more: no answer to the second line, the connection ends
    let mut rest = String::new();
    let t = Instant::now();
    let _ = s.read_line(&mut rest);
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "the server kept the connection"
    );
    assert!(rest.is_empty(), "{rest}");
    let _ = fs::remove_dir_all(&e.d);
}

fn mnz_send(e: &Env, cert: &(PathBuf, PathBuf), addr: SocketAddr, more: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_mnz-send"));
    c.args(["--connect", &addr.to_string()])
        .args(["--server-name", "localhost"])
        .args(["--ca", e.ca.to_str().unwrap()])
        .args(["--cert", cert.0.to_str().unwrap()])
        .args(["--key", cert.1.to_str().unwrap()])
        .args(more)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

/// Pipe `input` to `c`; its exit code and what it said.
fn run_with(mut c: Command, input: &str) -> (Option<i32>, String) {
    let mut child = c.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn mnz_send_sends_ahead_and_sends_again_after_a_cut() {
    let e = start(
        "send-ahead",
        IngestConfig {
            require_auth: false,
            ..Default::default()
        },
    );
    // 200 lines over a 100 ms round trip: 20 s one at a time
    let far = proxy(e.addr, Duration::from_millis(50), None);
    let input: String = plain_lines(200).iter().map(|l| format!("{l}\n")).collect();
    let t = Instant::now();
    let (code, said) = run_with(mnz_send(&e, &e.other_host, far, &[]), &input);
    assert_eq!(code, Some(0), "{said}");
    assert!(
        said.contains("accepted 200, already logged 0, rejected 0"),
        "{said}"
    );
    assert!(t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());
    // signed lines through a connection that is cut: every one gets in,
    // once, and none is refused as out of order
    let lines = agent_lines(&e, 150);
    let n = lines.len();
    let cut = proxy(e.addr, Duration::from_millis(5), Some(40_000));
    let input: String = lines.iter().map(|l| format!("{l}\n")).collect();
    let (code, said) = run_with(
        mnz_send(&e, &e.good, cut, &["--give-up-after", "60"]),
        &input,
    );
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("retrying"), "{said}");
    assert!(said.contains(", rejected 0"), "{said}");
    assert_eq!(
        seqs_of(&e.store, "web-1"),
        (0..n as u64).collect::<Vec<_>>()
    );
    // nonsense is refused
    for w in ["0", "257", "x"] {
        let (code, said) = run_with(mnz_send(&e, &e.good, e.addr, &["--window", w]), "");
        assert_eq!(code, Some(2), "{said}");
    }
    let _ = fs::remove_dir_all(&e.d);
}

#[test]
fn mnz_send_takes_answers_while_the_agent_is_quiet() {
    let e = start("send-quiet", IngestConfig::default());
    let mut child = mnz_send(&e, &e.other_host, e.addr, &[]).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // one line, then nothing more for now: its answer is not held back
    // until the next line comes
    writeln!(stdin, "{{}}").unwrap();
    stdin.flush().unwrap();
    let (tx, rx) = mpsc::channel();
    let err = child.stderr.take().unwrap();
    std::thread::spawn(move || {
        for l in BufReader::new(err).lines().map_while(Result::ok) {
            let _ = tx.send(l);
        }
    });
    let said = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(said.contains("line 1: REJECTED"), "{said}");
    drop(stdin);
    assert_eq!(child.wait().unwrap().code(), Some(1));
    let _ = fs::remove_dir_all(&e.d);
}

#[test]
fn mnz_send_waits_longer_each_time_and_starts_over_after_an_answer() {
    let e = start(
        "send-outages",
        IngestConfig {
            require_auth: false,
            ..Default::default()
        },
    );
    let net = switch(e.addr, false);
    let started = Instant::now();
    let mut child = mnz_send(&e, &e.other_host, net.addr, &["--give-up-after", "5"])
        .spawn()
        .unwrap();
    let said = Arc::new(Mutex::new(Vec::new()));
    let (err, keep) = (child.stderr.take().unwrap(), said.clone());
    let reader = std::thread::spawn(move || {
        for l in BufReader::new(err).lines().map_while(Result::ok) {
            keep.lock().unwrap().push(l);
        }
    });
    // a line every 20 ms, for 10 s
    let mut stdin = child.stdin.take().unwrap();
    let feeder = std::thread::spawn(move || {
        for l in plain_lines(500) {
            if writeln!(stdin, "{l}").is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let at = |s: u64| std::thread::sleep((started + Duration::from_secs(s)) - Instant::now());
    // the network is down for 3 s: the wait doubles each time
    at(3);
    let retries = said
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.contains("retrying"))
        .count();
    assert!((2..=6).contains(&retries), "{retries} retries in 3 s");
    net.set(true);
    // after 6 s of answers it is down again, for 1 s: that is a new
    // outage, not 10 s of one (--give-up-after 5)
    at(9);
    net.set(false);
    at(10);
    net.set(true);
    feeder.join().unwrap();
    let code = child.wait().unwrap().code();
    // everything it said, its last line too (read until end of file)
    reader.join().unwrap();
    let said = said.lock().unwrap().join("\n");
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains(", rejected 0"), "{said}");
    assert_eq!(seqs_of(&e.store, "web-2"), (0..500).collect::<Vec<_>>());
    let _ = fs::remove_dir_all(&e.d);
}

/// Start `mnz-ingest ARGS`: it, the address it said it listens on (the
/// first line with `marker`, up to the next space), and what it says after.
fn ingest_with(args: &[&str], marker: &str) -> (KillOnDrop, String, Arc<Mutex<String>>) {
    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_mnz-ingest"))
            .args(args)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut err = BufReader::new(child.0.stderr.take().unwrap());
    let mut said = String::new();
    let addr = loop {
        let mut l = String::new();
        assert!(
            err.read_line(&mut l).unwrap() > 0,
            "mnz-ingest {args:?}: {said}"
        );
        said.push_str(&l);
        if let Some(rest) = l.split(marker).nth(1) {
            break rest.split(' ').next().unwrap().to_string();
        }
    };
    let said = Arc::new(Mutex::new(said));
    {
        let said = said.clone();
        std::thread::spawn(move || {
            for l in err.lines().map_while(Result::ok) {
                said.lock().unwrap().push_str(&format!("{l}\n"));
            }
        });
    }
    (child, addr, said)
}

/// mnz-send to `addr` as `cert`, `lines` in; its exit code and what it said.
fn send_lines(
    ca: &Path,
    cert: &(PathBuf, PathBuf),
    addr: &str,
    lines: &[String],
    give_up: &str,
) -> (Option<i32>, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_mnz-send"));
    c.args(["--connect", addr, "--server-name", "localhost"])
        .args(["--ca", ca.to_str().unwrap()])
        .args(["--cert", cert.0.to_str().unwrap()])
        .args(["--key", cert.1.to_str().unwrap()])
        .args(["--give-up-after", give_up])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped());
    let input: String = lines.iter().map(|l| format!("{l}\n")).collect();
    run_with(c, &input)
}

/// What a standby test needs: a CA and certificates for the server, its
/// standby, the server as the standby's client, and host web-2.
#[derive(Clone)]
struct Pairing {
    d: PathBuf,
    ca: PathBuf,
    server: (PathBuf, PathBuf),
    standby: (PathBuf, PathBuf),
    primary: (PathBuf, PathBuf),
    host: (PathBuf, PathBuf),
    authority: Arc<Ca>,
}

fn pairing(name: &str) -> Pairing {
    let d = dir(name);
    let ca = new_ca();
    let ca_path = d.join("ca.pem");
    fs::write(&ca_path, &ca.pem).unwrap();
    Pairing {
        server: leaf(&ca, &d, "server", "localhost", false, false),
        standby: leaf(&ca, &d, "standby", "standby.mnz", false, false),
        primary: leaf(&ca, &d, "primary", "primary.mnz", true, false),
        host: leaf(&ca, &d, "web2", "web-2.acme.mnz", true, false),
        ca: ca_path,
        d,
        authority: Arc::new(ca),
    }
}

impl Pairing {
    fn standby_at(&self, store: &Path, listen: &str) -> (KillOnDrop, String, Arc<Mutex<String>>) {
        self.standby_with(store, listen, &[])
    }

    fn standby_with(
        &self,
        store: &Path,
        listen: &str,
        extra: &[&str],
    ) -> (KillOnDrop, String, Arc<Mutex<String>>) {
        let p = |x: &Path| x.to_str().unwrap().to_string();
        ingest_with(
            &[
                &[
                    "standby",
                    "--store",
                    &p(store),
                    "--listen",
                    listen,
                    "--ca",
                    &p(&self.ca),
                    "--cert",
                    &p(&self.standby.0),
                    "--key",
                    &p(&self.standby.1),
                    "--primary",
                    "primary.mnz",
                ][..],
                extra,
            ]
            .concat(),
            ", on ",
        )
    }

    /// A CRL from the pairing's CA revoking these certificates, in `file`.
    fn revoke(&self, file: &str, revoked: &[&str]) -> PathBuf {
        let path = self.d.join(file);
        replace(&path, &crl_pem(&self.authority, revoked, 2100));
        path
    }

    fn serve(
        &self,
        store: &Path,
        standby: Option<&str>,
    ) -> (KillOnDrop, String, Arc<Mutex<String>>) {
        self.serve_with(store, standby, &[])
    }

    fn serve_with(
        &self,
        store: &Path,
        standby: Option<&str>,
        extra: &[&str],
    ) -> (KillOnDrop, String, Arc<Mutex<String>>) {
        let p = |x: &Path| x.to_str().unwrap().to_string();
        let mut args = vec![
            "serve".to_string(),
            "--store".into(),
            p(store),
            "--listen".into(),
            "127.0.0.1:0".into(),
            "--ca".into(),
            p(&self.ca),
            "--cert".into(),
            p(&self.server.0),
            "--key".into(),
            p(&self.server.1),
            "--allow-unregistered".into(),
            "--checkpoint-every".into(),
            "50".into(),
        ];
        if let Some(addr) = standby {
            args.extend([
                "--standby".into(),
                addr.into(),
                "--standby-name".into(),
                "standby.mnz".into(),
                "--standby-cert".into(),
                p(&self.primary.0),
                "--standby-key".into(),
                p(&self.primary.1),
            ]);
        }
        args.extend(extra.iter().map(|x| x.to_string()));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        ingest_with(&args, "listening on ")
    }
}

fn init_store(store: &Path) {
    let o = Command::new(env!("CARGO_BIN_EXE_mnz-ledger"))
        .args(["init", "--store", store.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

/// A witness cosigns the checkpoints of `store` after number `after`, each
/// from the tree size it held (`held`). Returns the last number.
fn witness_follows(store: &Path, w: &mut Witness, after: u64, held: &mut Option<u64>) -> u64 {
    let s = Store::open(store, false).unwrap();
    let todo: Vec<(u64, u64)> = s
        .checkpoints()
        .iter()
        .map(|c| (c.checkpoint.counter, c.checkpoint.size))
        .filter(|(c, _)| *c > after)
        .collect();
    let mut last = after;
    for (c, size) in todo {
        let b = s.prove(Some(c), None, *held).unwrap();
        match w.observe(&b) {
            Ok(_) => {}
            Err(ObserveError::Rejected(r)) => panic!("checkpoint {c}: refused: {r}"),
            Err(ObserveError::Misbehaviour(_)) => panic!("checkpoint {c}: the log is convicted"),
        }
        (*held, last) = (Some(size), c);
    }
    last
}

#[test]
fn a_standby_copy_that_was_not_promoted_takes_nothing() {
    let t = pairing("unpromoted");
    let (primary, standby) = (t.d.join("primary"), t.d.join("standby"));
    init_store(&primary);
    let (sb, sb_addr, _) = t.standby_at(&standby, "127.0.0.1:0");
    let (server, addr, said) = t.serve(&primary, Some(&sb_addr));
    let lines = plain_lines(5);
    let (code, msg) = send_lines(&t.ca, &t.host, &addr, &lines, "5");
    assert_eq!(code, Some(0), "{msg}\n{}", said.lock().unwrap());
    drop(server);
    drop(sb);
    let size = |d: &Path| fs::metadata(d.join("events.jsonl")).unwrap().len();
    let before = size(&standby);
    // serving it, or writing to it, without `promote` (which applies a copy
    // received whole but not yet applied) is refused, and nothing is written
    let e = Store::open(&standby, true)
        .err()
        .expect("a standby's copy opened for writing");
    assert!(e.contains("mnz-ingest promote"), "{e}");
    // also as a server with a standby of its own opens it
    let e = Store::open_publishing(&standby, Box::new(|_| Ok(())))
        .err()
        .expect("a standby's copy opened for writing with a standby");
    assert!(e.contains("mnz-ingest promote"), "{e}");
    let o = Command::new(env!("CARGO_BIN_EXE_mnz-ledger"))
        .args(["append", "--store", standby.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write as _;
            c.stdin
                .take()
                .unwrap()
                .write_all(b"{\"id\":\"x\",\"type\":\"t\",\"payload\":{}}\n")?;
            c.wait_with_output()
        })
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success() && err.contains("mnz-ingest promote"),
        "{err}"
    );
    assert_eq!(size(&standby), before);
    // reading it is fine
    assert!(Store::open(&standby, false).is_ok());
    let _ = fs::remove_dir_all(&t.d);
}

#[test]
fn the_standby_takes_over_with_every_answered_event_and_no_second_checkpoint() {
    let t = pairing("failover");
    let (primary, standby) = (t.d.join("primary"), t.d.join("standby"));
    init_store(&primary);
    let (sb, sb_addr, _) = t.standby_at(&standby, "127.0.0.1:0");
    let (server, addr, said) = t.serve(&primary, Some(&sb_addr));
    let lines = plain_lines(300);
    let (code, msg) = send_lines(&t.ca, &t.host, &addr, &lines[..200], "20");
    assert_eq!(code, Some(0), "{msg}\n{}", said.lock().unwrap());
    assert!(msg.contains("accepted 200"), "{msg}");
    // a witness follows the server
    let wdir = t.d.join("witness");
    Witness::init(&wdir, &Store::open(&primary, false).unwrap().key_id()).unwrap();
    let mut w = Witness::open(&wdir).unwrap();
    let mut held = None;
    let last = witness_follows(&primary, &mut w, 0, &mut held);
    assert!(last >= 1, "{last}");
    // the server is lost; every checkpoint it signed is on the standby
    drop(server);
    drop(sb);
    let cps = |d: &Path| fs::read(d.join("checkpoints.jsonl")).unwrap();
    assert!(!cps(&primary).is_empty());
    assert_eq!(cps(&standby), cps(&primary));
    let o = Command::new(env!("CARGO_BIN_EXE_mnz-ingest"))
        .args(["promote", "--store", standby.to_str().unwrap()])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success() && out.contains("promoted"),
        "{out}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!standby.join("standby").exists());
    // it goes on where the server stopped
    let (_new, addr, said) = t.serve(&standby, None);
    let (code, msg) = send_lines(&t.ca, &t.host, &addr, &lines[200..], "20");
    assert_eq!(code, Some(0), "{msg}\n{}", said.lock().unwrap());
    assert!(msg.contains("accepted 100"), "{msg}");
    assert_eq!(seqs_of(&standby, "web-2"), (0..300).collect::<Vec<_>>());
    // the witness follows the standby on from there: no fork, no number
    // signed twice
    // (the promotion's checkpoint, then at least one over the 100 events)
    assert!(witness_follows(&standby, &mut w, last, &mut held) >= last + 2);
    let s = Store::open(&standby, false).unwrap();
    let r = s.verify();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let counters: Vec<u64> = s
        .checkpoints()
        .iter()
        .map(|c| c.checkpoint.counter)
        .collect();
    assert_eq!(counters, (1..=counters.len() as u64).collect::<Vec<_>>());
    let mut promoted = 0;
    s.events_from(0, |_, e| {
        promoted += usize::from(e.event_type == "ledger.promoted")
    })
    .unwrap();
    assert_eq!(promoted, 1);
    let _ = fs::remove_dir_all(&t.d);
}

#[test]
fn a_server_without_its_standby_takes_nothing_until_it_is_back() {
    let t = pairing("standby-away");
    let (primary, standby) = (t.d.join("primary"), t.d.join("standby"));
    init_store(&primary);
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let sb_addr = free.local_addr().unwrap().to_string();
    drop(free);
    let (_server, addr, said) = t.serve(&primary, Some(&sb_addr));
    let lines = plain_lines(3);
    let (code, msg) = send_lines(&t.ca, &t.host, &addr, &lines, "3");
    assert_ne!(code, Some(0), "{msg}");
    assert!(msg.contains("standby"), "{msg}");
    assert!(
        !primary.join("events.jsonl").exists() || seqs_of(&primary, "web-2").is_empty(),
        "nothing was taken"
    );
    assert!(
        !primary.join("checkpoints.jsonl").exists()
            || fs::read(primary.join("checkpoints.jsonl"))
                .unwrap()
                .is_empty()
    );
    // the standby comes; the server copies to it and takes events again
    let (_sb, _, _) = t.standby_at(&standby, &sb_addr);
    let (code, msg) = send_lines(&t.ca, &t.host, &addr, &lines, "30");
    assert_eq!(code, Some(0), "{msg}\n{}", said.lock().unwrap());
    assert_eq!(seqs_of(&standby, "web-2"), [0, 1, 2]);
    let said = said.lock().unwrap();
    assert_eq!(said.matches("STANDBY COPY FAILED").count(), 1, "{said}");
    assert!(said.contains("copied again"), "{said}");
    let _ = fs::remove_dir_all(&t.d);
}

#[test]
fn only_the_named_server_may_copy_to_a_standby() {
    let t = pairing("standby-stranger");
    let (primary, standby) = (t.d.join("primary"), t.d.join("standby"));
    init_store(&primary);
    let (_sb, sb_addr, sb_said) = t.standby_at(&standby, "127.0.0.1:0");
    // a server showing the standby a host's certificate, not primary.mnz
    let stranger = Pairing {
        primary: t.host.clone(),
        ..t.clone()
    };
    let (_server, addr, _) = stranger.serve(&primary, Some(&sb_addr));
    let (code, msg) = send_lines(&t.ca, &t.host, &addr, &plain_lines(1), "3");
    assert_ne!(code, Some(0), "{msg}");
    assert!(!standby.join("keys.json").exists(), "nothing copied");
    let said = sb_said.lock().unwrap();
    assert!(said.contains("is not the primary"), "{said}");
    let _ = fs::remove_dir_all(&t.d);
}

#[test]
fn a_server_copies_nothing_to_a_revoked_standby() {
    let t = pairing("standby-revoked");
    let (primary, standby) = (t.d.join("primary"), t.d.join("standby"));
    init_store(&primary);
    let crl = t.revoke("crl.pem", &["standby"]);
    let (_sb, sb_addr, _) = t.standby_at(&standby, "127.0.0.1:0");
    let crl_arg = crl.to_str().unwrap();
    let (_server, addr, said) = t.serve_with(&primary, Some(&sb_addr), &["--crl", crl_arg]);
    let lines = plain_lines(3);
    let (code, msg) = send_lines(&t.ca, &t.host, &addr, &lines, "3");
    assert_ne!(code, Some(0), "{msg}");
    assert!(!standby.join("keys.json").exists(), "nothing copied");
    assert!(
        said.lock().unwrap().to_lowercase().contains("revoked"),
        "{}",
        said.lock().unwrap()
    );
    // the standby's certificate is no longer on the list
    t.revoke("crl.pem", &[]);
    let (code, msg) = send_lines(&t.ca, &t.host, &addr, &lines, "30");
    assert_eq!(code, Some(0), "{msg}\n{}", said.lock().unwrap());
    assert_eq!(seqs_of(&standby, "web-2"), [0, 1, 2]);
    // revoked on the connection the copies already go over, or a CRL
    // past its next update, which says nothing: no copy goes on it
    for (revoked, year) in [(&["standby"][..], 2100), (&[][..], 2021)] {
        replace(&crl, &crl_pem(&t.authority, revoked, year));
        let more: Vec<String> = plain_lines(5).into_iter().skip(3).collect();
        let (code, msg) = send_lines(&t.ca, &t.host, &addr, &more, "3");
        assert_ne!(code, Some(0), "{msg}");
        assert_eq!(seqs_of(&standby, "web-2"), [0, 1, 2]);
    }
    let _ = fs::remove_dir_all(&t.d);
}

#[test]
fn a_standby_takes_nothing_more_from_a_primary_revoked_while_connected() {
    let t = pairing("standby-primary-revoked");
    let (primary, standby) = (t.d.join("primary"), t.d.join("standby"));
    init_store(&primary);
    let crl = t.revoke("crl.pem", &[]);
    let crl_arg = crl.to_str().unwrap();
    let (_sb, sb_addr, sb_said) = t.standby_with(&standby, "127.0.0.1:0", &["--crl", crl_arg]);
    let (_server, addr, said) = t.serve(&primary, Some(&sb_addr));
    let (code, msg) = send_lines(&t.ca, &t.host, &addr, &plain_lines(3), "30");
    assert_eq!(code, Some(0), "{msg}\n{}", said.lock().unwrap());
    assert_eq!(seqs_of(&standby, "web-2"), [0, 1, 2]);
    // revoked on the connection the copies already go over
    t.revoke("crl.pem", &["primary"]);
    let more: Vec<String> = plain_lines(5).into_iter().skip(3).collect();
    let (code, msg) = send_lines(&t.ca, &t.host, &addr, &more, "3");
    assert_ne!(code, Some(0), "{msg}");
    assert_eq!(seqs_of(&standby, "web-2"), [0, 1, 2]);
    let s = sb_said.lock().unwrap();
    assert!(s.to_lowercase().contains("revoked"), "{s}");
    let _ = fs::remove_dir_all(&t.d);
}

#[test]
fn strangers_cannot_hold_a_standby_open() {
    use std::io::Read as _;
    let t = pairing("standby-strangers");
    let standby = t.d.join("standby");
    // four waiting connections at most, one from each address
    let (_sb, sb_addr, sb_said) = t.standby_with(&standby, "127.0.0.1:0", &["--max-conns", "4"]);
    let first = std::net::TcpStream::connect(&sb_addr).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let mut second = std::net::TcpStream::connect(&sb_addr).unwrap();
    second
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut b = [0u8; 1];
    assert!(
        matches!(second.read(&mut b), Ok(0) | Err(_)),
        "closed at once"
    );
    // the first is cut once its handshake time is up
    let mut first = first;
    first
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let at = std::time::Instant::now();
    assert!(matches!(first.read(&mut b), Ok(0) | Err(_)));
    assert!(at.elapsed() < Duration::from_secs(20));
    assert!(sb_said.lock().unwrap().contains("waiting"));
    // the primary, from the same address, waits only until it is known
    let primary = t.d.join("primary");
    init_store(&primary);
    let (_server, addr, said) = t.serve(&primary, Some(&sb_addr));
    let (code, msg) = send_lines(&t.ca, &t.host, &addr, &plain_lines(1), "30");
    assert_eq!(code, Some(0), "{msg}\n{}", said.lock().unwrap());
    let mut third = std::net::TcpStream::connect(&sb_addr).unwrap();
    third
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    assert!(
        matches!(third.read(&mut b), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
            || e.kind() == std::io::ErrorKind::TimedOut),
        "a stranger may wait now: {}",
        sb_said.lock().unwrap()
    );
    let _ = fs::remove_dir_all(&t.d);
}

#[test]
fn a_copy_that_does_not_verify_is_not_promoted() {
    let t = pairing("standby-bad-copy");
    let copy = t.d.join("copy");
    init_store(&copy);
    // as a standby makes its folder
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut s = Store::open(&copy, true).unwrap();
    for l in plain_lines(3) {
        s.submit(&l, false).unwrap();
    }
    s.checkpoint().unwrap();
    drop(s);
    let ev = copy.join("events.jsonl");
    let text = fs::read_to_string(&ev).unwrap().replace("line 1", "line 9");
    fs::write(&ev, text).unwrap();
    // the folder a standby receives its copies in
    fs::create_dir(copy.join("standby")).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_mnz-ingest"))
        .args(["promote", "--store", copy.to_str().unwrap()])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("does not verify"), "{err}");
    assert!(!fs::read_to_string(&ev).unwrap().contains("ledger.promoted"));
    // still a copy that was not promoted: nothing may serve it
    let e = Store::open(&copy, true)
        .err()
        .expect("a copy that failed promote opened for writing");
    assert!(e.contains("mnz-ingest promote"), "{e}");
    // and a folder that never had a copy
    let o = Command::new(env!("CARGO_BIN_EXE_mnz-ingest"))
        .args(["promote", "--store", t.d.join("empty").to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("holds no copy"));
    let _ = fs::remove_dir_all(&t.d);
}
