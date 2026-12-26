//! Joining hosts with a one-time token, and renewing their certificates:
//! a root CA that stays offline, an intermediate on the server, real
//! stores, the real binaries for the operator's and the host's commands.
#![cfg(all(feature = "net", unix))]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mnz1996_ledger::agent::Agent;
use mnz1996_ledger::bundle::to_hex;
use mnz1996_ledger::enroll::Token;
use mnz1996_ledger::issuer::{new_host_key, public_key_of, validity};
use mnz1996_ledger::net::{
    client_config, join, send_join, serve_with, Bound, Client, IngestConfig, Issuing, JoinRequest,
    RenewRequest, TlsFiles,
};
use mnz1996_ledger::store::Store;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    NameConstraints, RevocationReason, RevokedCertParams, SerialNumber,
};
use sha2::{Digest, Sha256};

mod common;

const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");
const AGENT: &str = env!("CARGO_BIN_EXE_mnz-agent");
const SEND: &str = env!("CARGO_BIN_EXE_mnz-send");
const INGEST: &str = env!("CARGO_BIN_EXE_mnz-ingest");

fn tmp(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("enroll-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn p(x: &Path) -> &str {
    x.to_str().unwrap()
}

fn write_secret(path: &Path, data: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, data).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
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
    // a hung program fails the test instead of hanging it
    let pid = c.id();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(c.wait_with_output());
    });
    match rx.recv_timeout(Duration::from_secs(60)) {
        Ok(o) => o.unwrap(),
        Err(_) => {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
            panic!("{bin} {args:?} did not finish within 60 s");
        }
    }
}

fn ok(bin: &str, args: &[&str]) -> String {
    let o = run(bin, args, "");
    assert!(
        o.status.success(),
        "{bin} {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn fails(bin: &str, args: &[&str]) -> String {
    let o = run(bin, args, "");
    assert!(!o.status.success(), "{bin} {args:?} should fail");
    String::from_utf8(o.stderr).unwrap()
}

/// What a server logged.
type Log = Arc<Mutex<Vec<String>>>;

struct Pki {
    root: Issuer<'static, KeyPair>,
    root_pem: String,
    root_der: Vec<u8>,
    int_key: KeyPair,
    int_params: CertificateParams,
}

fn root_ca(name: &str) -> (Issuer<'static, KeyPair>, String, Vec<u8>) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.distinguished_name.push(DnType::CommonName, name);
    let c = p.self_signed(&key).unwrap();
    (Issuer::new(p, key), c.pem(), c.der().to_vec())
}

fn intermediate_params(permitted: Option<&str>) -> CertificateParams {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.distinguished_name
        .push(DnType::CommonName, "mnz-ingest issuing CA");
    p.serial_number = Some(SerialNumber::from(77u64));
    p.name_constraints = permitted.map(|n| NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName(n.into())],
        excluded_subtrees: vec![],
    });
    p
}

/// The root, and the intermediate it signed for the server, in `d`:
/// root.pem, int.pem, int-key.pem, server.pem, server-key.pem.
fn pki(d: &Path, permitted: Option<&str>) -> Pki {
    let (root, root_pem, root_der) = root_ca("test root");
    fs::write(d.join("root.pem"), &root_pem).unwrap();
    let int_key = KeyPair::generate().unwrap();
    let int_params = intermediate_params(permitted);
    let int = int_params.signed_by(&int_key, &root).unwrap();
    fs::write(d.join("int.pem"), int.pem()).unwrap();
    write_secret(&d.join("int-key.pem"), &int_key.serialize_pem());
    let skey = KeyPair::generate().unwrap();
    let mut sp = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    sp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    sp.not_before = now - time::Duration::hours(1);
    sp.not_after = now + time::Duration::days(30);
    let sc = sp.signed_by(&skey, &root).unwrap();
    fs::write(d.join("server.pem"), sc.pem()).unwrap();
    write_secret(&d.join("server-key.pem"), &skey.serialize_pem());
    Pki {
        root,
        root_pem,
        root_der,
        int_key,
        int_params,
    }
}

fn crl(issuer: &Issuer<'_, KeyPair>, revoked: &[u64]) -> String {
    CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2020, 1, 1),
        next_update: rcgen::date_time_ymd(2100, 1, 1),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|n| RevokedCertParams {
                serial_number: SerialNumber::from(*n),
                revocation_time: rcgen::date_time_ymd(2020, 1, 1),
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(issuer)
    .unwrap()
    .pem()
    .unwrap()
}

struct Env {
    d: PathBuf,
    store: PathBuf,
    pki: Pki,
    bound: Bound,
    log: Log,
}

impl Env {
    /// Did the server log `what`? (Waits a little: some lines come just
    /// after the answer.)
    fn said(&self, what: &str) -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if self.log.lock().unwrap().iter().any(|l| l.contains(what)) {
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn files(d: &Path, crl: Option<PathBuf>) -> TlsFiles {
    TlsFiles {
        ca: d.join("root.pem"),
        cert: d.join("server.pem"),
        key: d.join("server-key.pem"),
        crl,
    }
}

fn issuing(d: &Path, hours: u64) -> Issuing {
    Issuing {
        cert: d.join("int.pem"),
        key: d.join("int-key.pem"),
        lifetime: Duration::from_secs(hours * 3600),
        join_listen: Some("127.0.0.1:0".into()),
    }
}

/// Start a server in this process; `Err` if it refuses to start.
fn try_start(
    d: &Path,
    files: TlsFiles,
    iss: Option<Issuing>,
    cfg: IngestConfig,
) -> Result<(Bound, Log), String> {
    let store = d.join("store");
    if !store.exists() {
        Store::init(&store).unwrap();
    }
    let st = Store::open(&store, true).unwrap();
    let (tx, rx) = mpsc::channel();
    let (etx, erx) = mpsc::channel();
    let log = Arc::new(Mutex::new(Vec::new()));
    let said = log.clone();
    std::thread::spawn(move || {
        let ready = Box::new(move |b: Bound| {
            let _ = tx.send(b);
        });
        let r = serve_with(st, "127.0.0.1:0", files, iss, cfg, Some(ready), move |m| {
            said.lock().unwrap().push(m.to_string())
        });
        let _ = etx.send(r);
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(b) = rx.try_recv() {
            return Ok((b, log));
        }
        if let Ok(Err(e)) = erx.try_recv() {
            return Err(e);
        }
        assert!(Instant::now() < deadline, "the server did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn start(name: &str, hours: u64) -> Env {
    start_with(name, hours, IngestConfig::default())
}

fn start_with(name: &str, hours: u64, cfg: IngestConfig) -> Env {
    let d = tmp(name);
    let pki = pki(&d, Some("mnz"));
    let (bound, log) = try_start(&d, files(&d, None), Some(issuing(&d, hours)), cfg).unwrap();
    Env {
        store: d.join("store"),
        d,
        pki,
        bound,
        log,
    }
}

/// A token from the operator's command (through the running server).
fn token(e: &Env, host: &str) -> Token {
    token_at(&e.d, host)
}

/// A token for `host` from the store in `d` (and the root in `d`).
fn token_at(d: &Path, host: &str) -> Token {
    let out = ok(
        LEDGER,
        &[
            "join-token",
            "--store",
            p(&d.join("store")),
            "--tenant",
            "acme",
            "--host",
            host,
            "--ca",
            p(&d.join("root.pem")),
        ],
    );
    Token::parse(out.trim()).unwrap()
}

fn join_addr(e: &Env) -> String {
    e.bound.join.unwrap().to_string()
}

/// A new agent for `host`: its state file and public key.
fn agent(e: &Env, host: &str) -> (PathBuf, String) {
    agent_at(&e.d, host)
}

fn agent_at(d: &Path, host: &str) -> (PathBuf, String) {
    let state = d.join(format!("{host}.agent.json"));
    let _ = fs::remove_file(&state);
    let pk = Agent::init(&state, "acme", host).unwrap();
    (state, to_hex(&pk))
}

fn lines(state: &Path, from: usize, n: usize) -> Vec<String> {
    let mut a = Agent::open(state).unwrap();
    (from..from + n)
        .flat_map(|i| {
            a.event("log.line", "info", &format!("line {i}"), 1, 4)
                .unwrap()
        })
        .collect()
}

/// A client using the key and certificates in `pem` (one file).
fn client_for(e: &Env, ca_pem: &str, pem: &str, tag: &str) -> Client {
    client_at(&e.d, &e.bound.ingest.to_string(), ca_pem, pem, tag)
}

fn client_at(d: &Path, addr: &str, ca_pem: &str, pem: &str, tag: &str) -> Client {
    let ca = d.join(format!("{tag}-ca.pem"));
    let c = d.join(format!("{tag}-client.pem"));
    fs::write(&ca, ca_pem).unwrap();
    write_secret(&c, pem);
    let tls = client_config(&ca, &c, &c).unwrap();
    Client::new(addr, "localhost", tls, Duration::from_secs(10)).unwrap()
}

fn send_all(c: &mut Client, lines: &[String]) {
    for l in lines {
        let r = c.send(l).unwrap();
        assert_eq!(r.result, "accepted", "{r:?}");
    }
}

#[test]
fn a_host_joins_once_with_a_token_and_its_events_are_accepted() {
    let e = start("join", 24);
    let t = token(&e, "web-1");
    assert_eq!(t.ca, <[u8; 32]>::from(Sha256::digest(&e.pki.root_der)));
    let (state, pk) = agent(&e, "web-1");
    let j = join(
        &t,
        &join_addr(&e),
        "localhost",
        &pk,
        Duration::from_secs(10),
    )
    .unwrap();
    // the CA the token names, for the host to check the server with later
    assert_eq!(j.ca_pem.trim(), e.pki.root_pem.trim());
    // its own key, then its certificate and the intermediate
    assert!(j.client_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert_eq!(j.client_pem.matches("BEGIN CERTIFICATE").count(), 2);
    let (from, until) =
        validity(&j.client_pem[j.client_pem.find("-----BEGIN CERT").unwrap()..]).unwrap();
    assert_eq!(until - from, 24 * 3600 + 300);
    assert!(e.said("joined: web-1.acme.mnz"));

    let mut c = client_for(&e, &j.ca_pem, &j.client_pem, "web1");
    send_all(&mut c, &lines(&state, 0, 3));

    // a token works once
    let (_, pk2) = agent(&e, "web-1b");
    let err = join(
        &t,
        &join_addr(&e),
        "localhost",
        &pk2,
        Duration::from_secs(10),
    )
    .err()
    .unwrap();
    assert!(err.contains("unknown or already used"), "{err}");
    // and the enrolled host gets no new token
    let err = fails(
        LEDGER,
        &[
            "join-token",
            "--store",
            p(&e.store),
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--ca",
            p(&e.d.join("root.pem")),
        ],
    );
    assert!(err.contains("already enrolled"), "{err}");
}

/// alice's admin key, and a roster of her alone (every need 1), set
/// through the running server's admin socket.
fn one_admin_roster(e: &Env) -> PathBuf {
    let k = e.d.join("alice.key");
    let o = run(
        LEDGER,
        &[
            "admin-key",
            "--out",
            p(&k),
            "--name",
            "alice",
            "--roles",
            "hosts,keys,decoys,storage,roster",
        ],
        "",
    );
    assert!(o.status.success());
    let entry: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let rf = e.d.join("roster.json");
    let one = serde_json::json!({"hosts": 1, "keys": 1, "decoys": 1, "storage": 1, "roster": 1});
    fs::write(
        &rf,
        serde_json::json!({"version": 1, "people": [entry], "need": one}).to_string(),
    )
    .unwrap();
    let prop = e.d.join("roster.prop");
    ok(
        LEDGER,
        &[
            "set-roster",
            "--store",
            p(&e.store),
            "--roster",
            p(&rf),
            "--propose",
            p(&prop),
            "--admin-key",
            p(&k),
        ],
    );
    let o = run(LEDGER, &["submit", "--store", p(&e.store), p(&prop)], "");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("applied by the running mnz-ingest"));
    k
}

#[test]
fn with_a_roster_a_host_joins_only_with_an_approved_token() {
    let e = start("roster-join", 24);
    let early = token(&e, "web-1");
    let tokens = e.store.join("join-tokens.json");
    let saved = fs::read(&tokens).unwrap();
    let alice = one_admin_roster(&e);
    let (store, root) = (
        p(&e.store).to_string(),
        p(&e.d.join("root.pem")).to_string(),
    );
    let bare = [
        "join-token",
        "--store",
        &store,
        "--tenant",
        "acme",
        "--host",
        "web-2",
        "--ca",
        &root,
    ];
    assert!(fails(LEDGER, &bare).contains("needs approvals"));
    // a token made before the roster is gone with it
    let (_, pk) = agent(&e, "web-1");
    let ten = Duration::from_secs(10);
    let err = join(&early, &join_addr(&e), "localhost", &pk, ten)
        .err()
        .unwrap();
    assert!(err.contains("unknown or already used"), "{err}");
    // and brought back (from a backup, say), it is still not approved
    fs::write(&tokens, &saved).unwrap();
    let err = join(&early, &join_addr(&e), "localhost", &pk, ten)
        .err()
        .unwrap();
    assert!(err.contains("joining acme/web-1 was not approved"), "{err}");
    // approved, it does
    let prop = e.d.join("join.prop");
    let mut with = bare.to_vec();
    with.extend(["--propose", p(&prop), "--admin-key", p(&alice)]);
    ok(LEDGER, &with);
    // submitting it needs the CA, and makes the token
    assert!(fails(LEDGER, &["submit", "--store", &store, p(&prop)]).contains("--ca"));
    let out = ok(
        LEDGER,
        &["submit", "--store", &store, p(&prop), "--ca", &root],
    );
    let t = Token::parse(out.trim()).unwrap();
    let (state, pk) = agent(&e, "web-2");
    let j = join(&t, &join_addr(&e), "localhost", &pk, ten).unwrap();
    let mut c = client_for(&e, &j.ca_pem, &j.client_pem, "web2");
    send_all(&mut c, &lines(&state, 0, 2));
    // the log names who let it in
    let log = ok(LEDGER, &["admin-log", "--store", &store]);
    assert!(
        log.lines().any(|l| l.contains("\tjoin-token\talice")),
        "{log}"
    );
    assert!(log.lines().any(|l| l.contains("\tjoin\talice")), "{log}");
}

#[test]
fn a_token_is_only_for_its_host_its_server_and_a_new_agent_key() {
    let e = start("bound", 24);
    let t = token(&e, "web-1");
    let (_, pk) = agent(&e, "web-1");
    let addr = join_addr(&e);
    let ten = Duration::from_secs(10);

    // the same secret claimed for another host
    let mut other = t.clone();
    other.host = "web-2".into();
    let err = join(&other, &addr, "localhost", &pk, ten).err().unwrap();
    assert!(err.contains("another host"), "{err}");
    // a server that does not show the CA the token names
    let mut wrong_ca = t.clone();
    wrong_ca.ca = [0; 32];
    let err = join(&wrong_ca, &addr, "localhost", &pk, ten).err().unwrap();
    assert!(err.contains("did not show the CA"), "{err}");
    // the right CA, but a certificate for another name
    let err = join(&t, &addr, "ingest.example", &pk, ten).err().unwrap();
    assert!(err.contains("TLS handshake"), "{err}");
    // a proof made with another key than the one to certify
    let (key, public) = new_host_key().unwrap();
    let (_, other_public) = new_host_key().unwrap();
    let mut req = JoinRequest::new(&t, &pk, &key, &public).unwrap();
    req.tls_key = to_hex(&other_public);
    let (r, _) = send_join(&t.ca, &addr, "localhost", &req, ten).unwrap();
    assert_eq!(r.result, "rejected");
    assert!(r.reason.unwrap().contains("proof of possession"));
    // ... or for another agent key
    let mut req = JoinRequest::new(&t, &pk, &key, &public).unwrap();
    req.agent_key = to_hex(&[5u8; 32]);
    let (r, _) = send_join(&t.ca, &addr, "localhost", &req, ten).unwrap();
    assert!(r.reason.unwrap().contains("proof of possession"));
    // the join port only joins
    let mut req = JoinRequest::new(&t, &pk, &key, &public).unwrap();
    req.op = "renew".into();
    let (r, _) = send_join(&t.ca, &addr, "localhost", &req, ten).unwrap();
    assert!(r.reason.unwrap().contains("unknown request"));
    // what a stranger sends reaches the server's log escaped
    req.op = "\u{1b}]0;owned\u{7}".into();
    let (r, _) = send_join(&t.ca, &addr, "localhost", &req, ten).unwrap();
    assert!(r.reason.unwrap().contains("unknown request"));
    assert!(e.said("join refused: unknown request"));
    assert!(
        !e.log
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains('\u{1b}') || l.contains('\u{7}')),
        "control characters reached the log"
    );
    // a wrong token is refused before anything costly: before the proof is
    // checked, a certificate made, or the store asked
    let mut stranger = t.clone();
    stranger.secret = [9; 32];
    let mut req = JoinRequest::new(&stranger, &pk, &key, &public).unwrap();
    req.proof = to_hex(&[1u8; 70]);
    let (r, _) = send_join(&t.ca, &addr, "localhost", &req, ten).unwrap();
    assert!(r.reason.unwrap().contains("unknown or already used"));
    // and the request does not show its secret when printed
    assert!(!format!("{req:?}").contains(&to_hex(&stranger.secret)));
    // none of that used the token up
    let j = join(&t, &addr, "localhost", &pk, ten).unwrap();
    assert!(j.client_pem.contains("BEGIN CERTIFICATE"));

    // an agent key that was enrolled once is refused, and the token is gone
    let t2 = token(&e, "web-2");
    let err = join(&t2, &addr, "localhost", &pk, ten).err().unwrap();
    assert!(err.contains("already enrolled once"), "{err}");
    let (_, pk3) = agent(&e, "web-2");
    let err = join(&t2, &addr, "localhost", &pk3, ten).err().unwrap();
    assert!(err.contains("unknown or already used"), "{err}");
}

#[test]
fn a_host_renews_with_a_new_key_and_loses_no_event() {
    let e = start("renew", 24);
    let t = token(&e, "web-1");
    let (state, pk) = agent(&e, "web-1");
    let j = join(
        &t,
        &join_addr(&e),
        "localhost",
        &pk,
        Duration::from_secs(10),
    )
    .unwrap();
    let mut c = client_for(&e, &j.ca_pem, &j.client_pem, "old");
    send_all(&mut c, &lines(&state, 0, 2));

    let new = c.renew().unwrap();
    assert!(e.said("renewed the certificate of web-1.acme.mnz"));
    let old_key =
        public_key_of(&j.client_pem[j.client_pem.find("-----BEGIN CERT").unwrap()..]).unwrap();
    let new_key = public_key_of(&new[new.find("-----BEGIN CERT").unwrap()..]).unwrap();
    assert_ne!(old_key, new_key);
    // once per connection
    let err = c.renew().err().unwrap();
    assert!(err.contains("one renewal per connection"), "{err}");
    // events go on, over the old connection and then with the new key
    send_all(&mut c, &lines(&state, 2, 1));
    let newc = e.d.join("renewed.pem");
    write_secret(&newc, &new);
    c.set_tls(client_config(&e.d.join("old-ca.pem"), &newc, &newc).unwrap());
    send_all(&mut c, &lines(&state, 3, 2));
    let err = c.renew();
    assert!(err.is_ok(), "{err:?}");
}

#[test]
fn a_revoked_host_is_refused_renewal() {
    let e = start("revoked", 24);
    let t = token(&e, "web-1");
    let (state, pk) = agent(&e, "web-1");
    let j = join(
        &t,
        &join_addr(&e),
        "localhost",
        &pk,
        Duration::from_secs(10),
    )
    .unwrap();
    let mut c = client_for(&e, &j.ca_pem, &j.client_pem, "rv");
    send_all(&mut c, &lines(&state, 0, 1));
    ok(
        LEDGER,
        &[
            "revoke-host",
            "--store",
            p(&e.store),
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--reason",
            "laptop stolen",
        ],
    );
    let err = c.renew().err().unwrap();
    assert!(err.contains("not enrolled"), "{err}");
    assert!(e.said("renewal refused"));
    // a new connection with its certificate is refused at once
    let mut again = client_for(&e, &j.ca_pem, &j.client_pem, "rv2");
    let err = again.send(&lines(&state, 1, 1)[0]).err().unwrap();
    assert!(
        err.contains("not enrolled"),
        "the reason reaches the host: {err}"
    );
    assert!(e.said("closed: host acme/web-1 is not enrolled"));

    // web-1 rebuilt and enrolled again: the old certificate stays dead
    let t2 = token(&e, "web-1");
    let (state2, pk2) = agent(&e, "web-1-new");
    let j2 = join(
        &t2,
        &join_addr(&e),
        "localhost",
        &pk2,
        Duration::from_secs(10),
    )
    .unwrap();
    let err = c.renew().err().unwrap();
    assert!(err.contains("earlier enrolment"), "{err}");
    let mut old = client_for(&e, &j.ca_pem, &j.client_pem, "rv3");
    let err = old.send(&lines(&state, 1, 1)[0]).err().unwrap();
    assert!(err.contains("earlier enrolment"), "{err}");
    assert!(e.said("closed: this certificate is from an earlier enrolment"));
    // the new one works and renews
    let _ = state2;
    let mut new = client_for(&e, &j2.ca_pem, &j2.client_pem, "rv4");
    assert!(new.renew().is_ok());
}

#[test]
fn only_certificates_this_server_issued_are_renewed() {
    // web-1 is enrolled, but its certificate comes straight from the root
    let e = start("rootcert", 24);
    let t = token(&e, "web-1");
    let (_, pk) = agent(&e, "web-1");
    join(
        &t,
        &join_addr(&e),
        "localhost",
        &pk,
        Duration::from_secs(10),
    )
    .unwrap();
    let key = KeyPair::generate().unwrap();
    let mut cp = CertificateParams::new(vec!["web-1.acme.mnz".to_string()]).unwrap();
    cp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let now = time::OffsetDateTime::now_utc();
    cp.not_before = now - time::Duration::hours(1);
    cp.not_after = now + time::Duration::days(1);
    let cert = cp.signed_by(&key, &e.pki.root).unwrap();
    let pem = format!("{}{}", key.serialize_pem(), cert.pem());
    let mut c = client_for(&e, &e.pki.root_pem, &pem, "fromroot");
    let err = c.renew().err().unwrap();
    assert!(
        err.contains("only certificates this server issued"),
        "{err}"
    );
}

#[test]
fn a_host_has_one_live_token_and_none_after_it_joined_or_was_revoked() {
    let e = start("tokens", 24);
    let addr = join_addr(&e);
    let ten = Duration::from_secs(10);
    // a new token replaces the one before
    let first = token(&e, "web-1");
    let second = token(&e, "web-1");
    let (_, pk) = agent(&e, "web-1");
    let err = join(&first, &addr, "localhost", &pk, ten).err().unwrap();
    assert!(err.contains("unknown or already used"), "{err}");
    join(&second, &addr, "localhost", &pk, ten).unwrap();
    // joining used it up; enrolling the host another way drops its token
    let text = fs::read_to_string(e.store.join("join-tokens.json")).unwrap();
    assert!(!text.contains("web-1"), "{text}");
    let t4 = token(&e, "web-4");
    let (_, pk4) = agent(&e, "web-4");
    ok(
        LEDGER,
        &[
            "register-host",
            "--store",
            p(&e.store),
            "--tenant",
            "acme",
            "--host",
            "web-4",
            "--key",
            &pk4,
        ],
    );
    let text = fs::read_to_string(e.store.join("join-tokens.json")).unwrap();
    assert!(!text.contains("web-4"), "{text}");
    let (_, pk5) = agent(&e, "web-4b");
    let err = join(&t4, &addr, "localhost", &pk5, ten).err().unwrap();
    assert!(err.contains("unknown or already used"), "{err}");
    // and a token can be called off before it is used
    let t3 = token(&e, "web-3");
    ok(
        LEDGER,
        &[
            "cancel-join",
            "--store",
            p(&e.store),
            "--tenant",
            "acme",
            "--host",
            "web-3",
        ],
    );
    let (_, pk3) = agent(&e, "web-3");
    let err = join(&t3, &addr, "localhost", &pk3, ten).err().unwrap();
    assert!(err.contains("unknown or already used"), "{err}");
    let out = fails(
        LEDGER,
        &[
            "cancel-join",
            "--store",
            p(&e.store),
            "--tenant",
            "acme",
            "--host",
            "web-3",
        ],
    );
    assert!(out.contains("no unused join token for acme/web-3"), "{out}");
}

#[test]
fn an_open_connection_is_closed_once_its_host_is_revoked() {
    let cfg = IngestConfig {
        cert_recheck: Duration::from_millis(100),
        ..IngestConfig::default()
    };
    let e = start_with("recheck", 24, cfg);
    let t = token(&e, "web-1");
    let (state, pk) = agent(&e, "web-1");
    let j = join(
        &t,
        &join_addr(&e),
        "localhost",
        &pk,
        Duration::from_secs(10),
    )
    .unwrap();
    let mut c = client_for(&e, &j.ca_pem, &j.client_pem, "rc");
    send_all(&mut c, &lines(&state, 0, 1));
    ok(
        LEDGER,
        &[
            "revoke-host",
            "--store",
            p(&e.store),
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--reason",
            "laptop stolen",
        ],
    );
    std::thread::sleep(Duration::from_millis(300));
    assert!(c.send(&lines(&state, 1, 1)[0]).is_err());
    assert!(e.said("closed: host acme/web-1 is not enrolled"));
}

#[test]
fn a_server_that_does_not_issue_refuses_renewals_and_has_no_join_port() {
    let d = tmp("noissue");
    let pki = pki(&d, Some("mnz"));
    let (bound, log) = try_start(&d, files(&d, None), None, IngestConfig::default()).unwrap();
    assert_eq!(bound.join, None);
    // a certificate from the root, as before
    let key = KeyPair::generate().unwrap();
    let mut cp = CertificateParams::new(vec!["web-1.acme.mnz".to_string()]).unwrap();
    cp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let now = time::OffsetDateTime::now_utc();
    cp.not_before = now - time::Duration::hours(1);
    cp.not_after = now + time::Duration::days(1);
    let cert = cp.signed_by(&key, &pki.root).unwrap();
    let e = Env {
        store: d.join("store"),
        d,
        pki,
        bound,
        log,
    };
    let pem = format!("{}{}", key.serialize_pem(), cert.pem());
    let mut c = client_for(&e, &e.pki.root_pem, &pem, "plain");
    let err = c.renew().err().unwrap();
    assert!(err.contains("does not issue certificates"), "{err}");
}

#[test]
fn an_unsuitable_intermediate_stops_the_server_at_start() {
    let cfg = IngestConfig::default();
    // not name-constrained
    let d = tmp("nonc");
    pki(&d, None);
    let err = try_start(&d, files(&d, None), Some(issuing(&d, 24)), cfg.clone()).unwrap_err();
    assert!(err.contains("name-constrained"), "{err}");
    // signed by another root than the one clients chain to
    let d = tmp("otherroot");
    pki(&d, Some("mnz"));
    let (_, other_pem, _) = root_ca("another root");
    fs::write(d.join("root.pem"), other_pem).unwrap();
    let err = try_start(&d, files(&d, None), Some(issuing(&d, 24)), cfg.clone()).unwrap_err();
    assert!(err.contains("not accepted by the server"), "{err}");
    // issuing certificates the server would refuse as too long-lived
    let d = tmp("toolong");
    pki(&d, Some("mnz"));
    let err = try_start(&d, files(&d, None), Some(issuing(&d, 24 * 8)), cfg.clone()).unwrap_err();
    assert!(err.contains("not accepted by the server"), "{err}");
}

#[test]
fn with_a_crl_the_intermediate_is_checked_and_its_hosts_still_join() {
    let d = tmp("crl");
    let first = pki(&d, Some("mnz"));
    let crl_path = d.join("crl.pem");
    // the root's CRL, not revoking the intermediate
    fs::write(&crl_path, crl(&first.root, &[])).unwrap();
    let (bound, log) = try_start(
        &d,
        files(&d, Some(crl_path.clone())),
        Some(issuing(&d, 24)),
        IngestConfig::default(),
    )
    .unwrap();
    let e = Env {
        store: d.join("store"),
        d: d.clone(),
        pki: first,
        bound,
        log,
    };
    let t = token(&e, "web-1");
    let (state, pk) = agent(&e, "web-1");
    let j = join(
        &t,
        &join_addr(&e),
        "localhost",
        &pk,
        Duration::from_secs(10),
    )
    .unwrap();
    let mut c = client_for(&e, &j.ca_pem, &j.client_pem, "crl");
    send_all(&mut c, &lines(&state, 0, 1));
    // the root revokes the intermediate: its hosts are cut off
    fs::write(&crl_path, crl(&e.pki.root, &[77])).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let more = lines(&state, 1, 50);
    let mut i = 0;
    loop {
        assert!(
            Instant::now() < deadline,
            "the revoked intermediate still works"
        );
        match c.send(&more[i]) {
            Ok(r) if r.result == "accepted" => i += 1,
            _ => break,
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    // and a server would not start with it
    let d2 = tmp("crl2");
    let pki2 = pki(&d2, Some("mnz"));
    let c2 = d2.join("crl.pem");
    fs::write(&c2, crl(&pki2.root, &[77])).unwrap();
    let err = try_start(
        &d2,
        files(&d2, Some(c2)),
        Some(issuing(&d2, 24)),
        IngestConfig::default(),
    )
    .unwrap_err();
    assert!(err.contains("not accepted by the server"), "{err}");
    let _ = (&e.pki.int_key, &e.pki.int_params);
}

#[test]
fn renewal_requests_are_checked() {
    let e = start("renewchecks", 24);
    let t = token(&e, "web-1");
    let (_, pk) = agent(&e, "web-1");
    let j = join(
        &t,
        &join_addr(&e),
        "localhost",
        &pk,
        Duration::from_secs(10),
    )
    .unwrap();
    let mut c = client_for(&e, &j.ca_pem, &j.client_pem, "rc");
    let (key, public) = new_host_key().unwrap();
    let (_, other) = new_host_key().unwrap();
    let good = |public: &[u8; 65]| RenewRequest {
        op: "renew".into(),
        tls_key: to_hex(public),
        proof: to_hex(
            &mnz1996_ledger::issuer::prove(
                &key,
                mnz1996_ledger::issuer::RENEW_CONTEXT,
                &[&to_hex(public)],
            )
            .unwrap(),
        ),
    };
    let ask = |c: &mut Client, r: &RenewRequest| {
        let reply = c.send(&serde_json::to_string(r).unwrap()).unwrap();
        assert_eq!(reply.result, "rejected", "{reply:?}");
        assert!(reply.cert.is_none());
        reply.reason.unwrap()
    };
    // signed by another key than the one to certify
    let mut r = good(&public);
    r.tls_key = to_hex(&other);
    assert!(ask(&mut c, &r).contains("proof of possession"));
    // signed for joining, not renewing
    let mut r = good(&public);
    r.proof = to_hex(
        &mnz1996_ledger::issuer::prove(
            &key,
            mnz1996_ledger::issuer::JOIN_CONTEXT,
            &[&to_hex(&public)],
        )
        .unwrap(),
    );
    assert!(ask(&mut c, &r).contains("proof of possession"));
    let mut r = good(&public);
    r.tls_key = "04".into();
    assert!(ask(&mut c, &r).contains("tls_key"));
    let mut r = good(&public);
    r.op = "join".into();
    assert!(ask(&mut c, &r).contains("unknown request"));
    // the good one still works on this connection: refusals are not renewals
    let reply = c.send(&serde_json::to_string(&good(&public)).unwrap());
    assert!(reply.is_err(), "renewed is not an event answer: {reply:?}");
}

#[test]
fn only_a_certificate_for_one_host_is_renewed() {
    let e = start("twonames", 24);
    let int = Issuer::new(
        e.pki.int_params.clone(),
        KeyPair::from_pem(&e.pki.int_key.serialize_pem()).unwrap(),
    );
    let key = KeyPair::generate().unwrap();
    let mut cp = CertificateParams::new(vec![
        "web-1.acme.mnz".to_string(),
        "web-2.acme.mnz".to_string(),
    ])
    .unwrap();
    cp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let now = time::OffsetDateTime::now_utc();
    cp.not_before = now - time::Duration::hours(1);
    cp.not_after = now + time::Duration::days(1);
    let cert = cp.signed_by(&key, &int).unwrap();
    let int_pem = fs::read_to_string(e.d.join("int.pem")).unwrap();
    let pem = format!("{}{}{int_pem}", key.serialize_pem(), cert.pem());
    let mut c = client_for(&e, &e.pki.root_pem, &pem, "two");
    assert!(c.renew().is_err());
    assert!(e.said("is not one HOST.TENANT.mnz name"));
}

/// A server that answers one line with `result` and a certificate for a
/// key of its own; returns its address.
fn liar(d: &Path, pki: &Pki, result: &str) -> String {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let mut chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(d.join("server.pem"))
            .unwrap()
            .map(Result::unwrap)
            .collect();
    chain.push(CertificateDer::from(pki.root_der.clone()));
    let key = PrivateKeyDer::from_pem_file(d.join("server-key.pem")).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let wrong_key = KeyPair::generate().unwrap();
    let mut cp = CertificateParams::new(vec!["web-1.acme.mnz".to_string()]).unwrap();
    cp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let wrong = cp.signed_by(&wrong_key, &pki.root).unwrap().pem();
    let result = result.to_string();
    std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(Arc::new(cfg)).unwrap();
        let mut s = rustls::StreamOwned::new(conn, tcp);
        let mut line = String::new();
        BufReader::new(&mut s).read_line(&mut line).unwrap();
        let reply = serde_json::json!({ "result": result, "cert": wrong });
        s.write_all(format!("{reply}\n").as_bytes()).unwrap();
        s.flush().unwrap();
    });
    addr
}

#[test]
fn a_host_refuses_a_certificate_for_another_key() {
    let d = tmp("liar");
    let pki = pki(&d, Some("mnz"));
    let addr = liar(&d, &pki, "joined");
    let t = Token {
        tenant: "acme".into(),
        host: "web-1".into(),
        secret: [1; 32],
        ca: Sha256::digest(&pki.root_der).into(),
    };
    let err = join(
        &t,
        &addr,
        "localhost",
        &to_hex(&[2; 32]),
        Duration::from_secs(10),
    )
    .err()
    .unwrap();
    assert!(err.contains("certificate for another key"), "{err}");
    // the same when renewing
    let addr = liar(&d, &pki, "renewed");
    let key = KeyPair::generate().unwrap();
    let mut cp = CertificateParams::new(vec!["web-1.acme.mnz".to_string()]).unwrap();
    cp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let pem = format!(
        "{}{}",
        key.serialize_pem(),
        cp.signed_by(&key, &pki.root).unwrap().pem()
    );
    let c = d.join("liar-client.pem");
    write_secret(&c, &pem);
    let tls = client_config(&d.join("root.pem"), &c, &c).unwrap();
    let mut client = Client::new(&addr, "localhost", tls, Duration::from_secs(10)).unwrap();
    let err = client.renew().err().unwrap();
    assert!(err.contains("certificate for another key"), "{err}");
}

#[test]
fn without_issuing_a_crl_is_still_needed_from_every_ca() {
    // a client certificate from the intermediate, which has no CRL
    let d = tmp("strictcrl");
    let pki = pki(&d, Some("mnz"));
    let crl_path = d.join("crl.pem");
    fs::write(&crl_path, crl(&pki.root, &[])).unwrap();
    let int = Issuer::new(intermediate_params(Some("mnz")), pki.int_key);
    let key = KeyPair::generate().unwrap();
    let mut cp = CertificateParams::new(vec!["web-1.acme.mnz".to_string()]).unwrap();
    cp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let now = time::OffsetDateTime::now_utc();
    cp.not_before = now - time::Duration::hours(1);
    cp.not_after = now + time::Duration::days(1);
    let cert = cp.signed_by(&key, &int).unwrap();
    let int_pem = fs::read_to_string(d.join("int.pem")).unwrap();
    let pem = format!("{}{}{int_pem}", key.serialize_pem(), cert.pem());
    let (bound, log) =
        try_start(&d, files(&d, Some(crl_path)), None, IngestConfig::default()).unwrap();
    let e = Env {
        store: d.join("store"),
        d,
        pki: Pki {
            root: pki.root,
            root_pem: pki.root_pem,
            root_der: pki.root_der,
            int_key: KeyPair::generate().unwrap(),
            int_params: pki.int_params,
        },
        bound,
        log,
    };
    let mut c = client_for(&e, &e.pki.root_pem, &pem, "strict");
    let err = c.send("{}").err().unwrap();
    assert!(
        err.contains("TLS handshake") || err.contains("receive") || err.contains("send"),
        "{err}"
    );
}

// ------------------------------ the binaries ------------------------------

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start the real mnz-ingest; returns it, its (ingest, join) addresses and
/// what it logs.
fn ingest_binary(d: &Path, extra: &[&str]) -> (KillOnDrop, String, String, Log) {
    let store = d.join("store");
    if !store.exists() {
        ok(LEDGER, &["init", "--store", p(&store)]);
    }
    let issuing = extra.contains(&"--issuer-cert");
    let (root, cert, key) = (
        d.join("root.pem"),
        d.join("server.pem"),
        d.join("server-key.pem"),
    );
    let mut args = vec![
        "serve",
        "--store",
        p(&store),
        "--listen",
        "127.0.0.1:0",
        "--ca",
        p(&root),
        "--cert",
        p(&cert),
        "--key",
        p(&key),
    ];
    args.extend_from_slice(extra);
    let mut child = Command::new(INGEST)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let err = child.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for l in BufReader::new(err).lines().map_while(Result::ok) {
            let _ = tx.send(l);
        }
    });
    let (mut ingest, mut joins) = (String::new(), String::new());
    let deadline = Instant::now() + Duration::from_secs(20);
    while ingest.is_empty() || (issuing && joins.is_empty()) {
        let l = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("mnz-ingest did not say where it listens");
        if let Some(rest) = l.split("listening on ").nth(1) {
            ingest = rest.split_whitespace().next().unwrap().to_string();
        }
        if let Some(rest) = l.split("hosts join on ").nth(1) {
            joins = rest.split_whitespace().next().unwrap().to_string();
        }
    }
    let log = Arc::new(Mutex::new(Vec::new()));
    let keep = log.clone();
    std::thread::spawn(move || {
        for l in rx {
            keep.lock().unwrap().push(l);
        }
    });
    (KillOnDrop(child), ingest, joins, log)
}

/// The certificate serials web-1 connected with, per the server's log.
fn serials(log: &Mutex<Vec<String>>) -> Vec<String> {
    let mut v: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter_map(|l| {
            l.split("connected: web-1.acme.mnz (certificate serial ")
                .nth(1)
        })
        .map(|s| s.trim_end_matches(')').to_string())
        .collect();
    v.dedup();
    v
}

#[test]
fn one_command_joins_a_host_and_mnz_send_renews_without_losing_events() {
    let d = tmp("binaries");
    pki(&d, Some("mnz"));
    let (server, ingest, joins, server_log) = ingest_binary(
        &d,
        &[
            "--issuer-cert",
            p(&d.join("int.pem")),
            "--issuer-key",
            p(&d.join("int-key.pem")),
            "--join-listen",
            "127.0.0.1:0",
            "--cert-hours",
            "2",
        ],
    );
    let store = d.join("store");
    let token = ok(
        LEDGER,
        &[
            "join-token",
            "--store",
            p(&store),
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--ca",
            p(&d.join("root.pem")),
            "--minutes",
            "10",
        ],
    );
    let token = token.trim();

    // the host: one command
    let host = d.join("host");
    // the token on stdin, out of the process list
    let o = run(
        AGENT,
        &[
            "join",
            "--token",
            "-",
            "--connect",
            &joins,
            "--server-name",
            "localhost",
            "--dir",
            p(&host),
        ],
        &format!("{token}\n"),
    );
    let said = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(o.status.success(), "{said}");
    assert!(said.contains("mnz-send --connect"), "{said}");
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(host.join("client.pem"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "client.pem must be private");
    let before = fs::read_to_string(host.join("client.pem")).unwrap();
    // joining again with the same token fails, and changes nothing
    let o = run(
        AGENT,
        &[
            "join",
            "--token",
            token,
            "--connect",
            &joins,
            "--server-name",
            "localhost",
            "--dir",
            p(&d.join("host2")),
        ],
        "",
    );
    assert!(!o.status.success());
    // and a host directory that has joined is not touched, nor the token
    // used up
    let token2 = ok(
        LEDGER,
        &[
            "join-token",
            "--store",
            p(&store),
            "--tenant",
            "acme",
            "--host",
            "web-2",
            "--ca",
            p(&d.join("root.pem")),
        ],
    );
    let o = run(
        AGENT,
        &[
            "join",
            "--token",
            token2.trim(),
            "--connect",
            &joins,
            "--server-name",
            "localhost",
            "--dir",
            p(&host),
        ],
        "",
    );
    assert!(!o.status.success());
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(e.contains("exists already"), "{e}");
    assert_eq!(fs::read_to_string(host.join("client.pem")).unwrap(), before);
    ok(
        AGENT,
        &[
            "join",
            "--token",
            token2.trim(),
            "--connect",
            &joins,
            "--server-name",
            "localhost",
            "--dir",
            p(&d.join("web-2")),
        ],
    );

    // events from the agent, through mnz-send, which renews first
    let log = d.join("app.log");
    fs::write(
        &log,
        (0..20).map(|i| format!("line {i}\n")).collect::<String>(),
    )
    .unwrap();
    let events = ok(
        AGENT,
        &[
            "run",
            "--state",
            p(&host.join("agent.json")),
            "--file",
            p(&log),
        ],
    );
    let (ca_file, client_file) = (host.join("ca.pem"), host.join("client.pem"));
    let send_args = [
        "--connect",
        &ingest,
        "--server-name",
        "localhost",
        "--ca",
        p(&ca_file),
        "--cert",
        p(&client_file),
        "--key",
        p(&client_file),
    ];
    let mut args = send_args.to_vec();
    args.extend(["--renew-before", "100000"]);
    let o = run(SEND, &args, &events);
    let said = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(o.status.success(), "{said}");
    assert_eq!(said.matches("certificate renewed").count(), 1, "{said}");
    assert!(said.contains("rejected 0"), "{said}");
    let after = fs::read_to_string(host.join("client.pem")).unwrap();
    assert_ne!(before, after);
    // the next connection used the new certificate
    let deadline = Instant::now() + Duration::from_secs(10);
    while serials(&server_log).len() < 2 {
        assert!(
            Instant::now() < deadline,
            "{:?}",
            server_log.lock().unwrap()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let mode = fs::metadata(host.join("client.pem"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "the renewed client.pem must be private");
    // the renewed certificate works on its own, and is not renewed again
    // before its time
    fs::write(
        &log,
        (0..25).map(|i| format!("line {i}\n")).collect::<String>(),
    )
    .unwrap();
    let events = ok(
        AGENT,
        &[
            "run",
            "--state",
            p(&host.join("agent.json")),
            "--file",
            p(&log),
        ],
    );
    let o = run(SEND, &send_args, &events);
    let said = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(o.status.success(), "{said}");
    assert!(!said.contains("renewed"), "{said}");
    assert_eq!(fs::read_to_string(host.join("client.pem")).unwrap(), after);

    // every event is in the log once
    drop(server);
    let mut s = None;
    for _ in 0..100 {
        match Store::open(&store, false) {
            Ok(st) => {
                s = Some(st);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    let s = s.unwrap();
    let mut n = 0;
    s.events_from(0, |_, ev| {
        if ev.host_id == "web-1" && ev.event_type == "log.line" {
            n += 1;
        }
    })
    .unwrap();
    assert_eq!(n, 25);
}

#[test]
fn command_line_errors() {
    let d = tmp("cli");
    pki(&d, Some("mnz"));
    let store = d.join("store");
    ok(LEDGER, &["init", "--store", p(&store)]);
    let root = d.join("root.pem");
    let jt = |host: &str, extra: &[&str]| {
        let mut a = vec![
            "join-token",
            "--store",
            p(&store),
            "--tenant",
            "acme",
            "--host",
            host,
        ];
        a.extend_from_slice(extra);
        run(LEDGER, &a, "")
    };
    // without the server running, on the store itself
    let o = jt("web-1", &["--ca", p(&root)]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let t = Token::parse(String::from_utf8(o.stdout).unwrap().trim()).unwrap();
    assert_eq!((t.tenant.as_str(), t.host.as_str()), ("acme", "web-1"));
    for (host, extra, want) in [
        ("web-1", vec![], "--ca"),
        ("Web_1", vec!["--ca", p(&root)], "DNS-safe"),
        ("web-1", vec!["--ca", p(&root), "--minutes", "0"], "minutes"),
        (
            "web-1",
            vec!["--ca", p(&root), "--minutes", "999999"],
            "minutes",
        ),
        (
            "web-1",
            vec!["--ca", p(&d.join("int-key.pem"))],
            "certificate",
        ),
    ] {
        let o = jt(host, &extra);
        assert!(!o.status.success(), "{host} {extra:?}");
        let e = String::from_utf8_lossy(&o.stderr);
        assert!(e.contains(want), "{want}: {e}");
    }
    let o = run(
        AGENT,
        &[
            "join",
            "--token",
            "nonsense",
            "--connect",
            "127.0.0.1:1",
            "--server-name",
            "x",
            "--dir",
            p(&d.join("h")),
        ],
        "",
    );
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("not a join token"));
    // renewal rewrites one file: --cert and --key must be it
    let (sc, sk) = (d.join("server.pem"), d.join("server-key.pem"));
    let e = fails(
        SEND,
        &[
            "--connect",
            "127.0.0.1:1",
            "--server-name",
            "x",
            "--ca",
            p(&root),
            "--cert",
            p(&sc),
            "--key",
            p(&sk),
            "--renew-before",
            "10",
        ],
    );
    assert!(e.contains("one file"), "{e}");
    let e = fails(AGENT, &["join", "--token", &t.encode()]);
    assert!(e.contains("--connect") || e.contains("--dir"), "{e}");
    let e = fails(
        INGEST,
        &[
            "serve",
            "--store",
            p(&store),
            "--listen",
            "127.0.0.1:0",
            "--ca",
            p(&root),
            "--cert",
            p(&d.join("server.pem")),
            "--key",
            p(&d.join("server-key.pem")),
            "--issuer-cert",
            p(&d.join("int.pem")),
        ],
    );
    assert!(e.contains("--issuer-key"), "{e}");
    let e = fails(
        INGEST,
        &[
            "serve",
            "--store",
            p(&store),
            "--listen",
            "127.0.0.1:0",
            "--ca",
            p(&root),
            "--cert",
            p(&d.join("server.pem")),
            "--key",
            p(&d.join("server-key.pem")),
            "--join-listen",
            "127.0.0.1:0",
        ],
    );
    assert!(e.contains("--issuer-cert"), "{e}");
}

#[test]
fn only_the_newest_certificate_renews_unless_it_was_never_used() {
    let e = start("newest", 24);
    let t = token(&e, "web-1");
    let (state, pk) = agent(&e, "web-1");
    let j = join(
        &t,
        &join_addr(&e),
        "localhost",
        &pk,
        Duration::from_secs(10),
    )
    .unwrap();
    let mut a = client_for(&e, &j.ca_pem, &j.client_pem, "na");
    send_all(&mut a, &lines(&state, 0, 1));
    let b = a.renew().unwrap();
    // its answer "lost": the one before renews again, the unused one is dropped
    let mut a2 = client_for(&e, &j.ca_pem, &j.client_pem, "na2");
    let c = a2.renew().unwrap();
    let mut cb = client_for(&e, &j.ca_pem, &b, "nb");
    assert!(cb.send(&lines(&state, 1, 1)[0]).is_err());
    assert!(e.said(
        "closed: this certificate is from an earlier enrolment of acme/web-1, or was replaced"
    ));
    // the newest in use: the one before still sends, but no longer renews
    let mut cc = client_for(&e, &j.ca_pem, &c, "nc");
    send_all(&mut cc, &lines(&state, 1, 1));
    let mut a3 = client_for(&e, &j.ca_pem, &j.client_pem, "na3");
    send_all(&mut a3, &lines(&state, 2, 1));
    let err = a3.renew().err().unwrap();
    assert!(err.contains("may be copied"), "{err}");
    assert!(e.said("renewal refused"));
    cc.renew().unwrap();
}

#[test]
fn certificates_from_an_earlier_intermediate_are_still_checked() {
    let d = tmp("rotate");
    let first = pki(&d, Some("mnz"));
    let ten = Duration::from_secs(10);
    let int1 = ["--issuer-cert", "int.pem", "--issuer-key", "int-key.pem"];
    let with = |c: [&'static str; 4]| -> Vec<String> {
        vec![
            c[0].into(),
            p(&d.join(c[1])).into(),
            c[2].into(),
            p(&d.join(c[3])).into(),
            "--join-listen".into(),
            "127.0.0.1:0".into(),
        ]
    };
    let args1 = with(int1);
    let refs1: Vec<&str> = args1.iter().map(String::as_str).collect();
    let (srv, ingest, joins, _) = ingest_binary(&d, &refs1);
    let mut joined = Vec::new();
    for host in ["web-1", "web-2"] {
        let t = token_at(&d, host);
        let (state, pk) = agent_at(&d, host);
        let j = join(&t, &joins, "localhost", &pk, ten).unwrap();
        let mut c = client_at(&d, &ingest, &j.ca_pem, &j.client_pem, host);
        send_all(&mut c, &lines(&state, 0, 1));
        joined.push((state, j));
    }
    drop(srv);
    ok(
        LEDGER,
        &[
            "revoke-host",
            "--store",
            p(&d.join("store")),
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--reason",
            "laptop stolen",
        ],
    );
    // a new intermediate from the same root
    let key2 = KeyPair::generate().unwrap();
    let mut p2 = intermediate_params(Some("mnz"));
    p2.serial_number = Some(SerialNumber::from(78u64));
    let int2 = p2.signed_by(&key2, &first.root).unwrap();
    fs::write(d.join("int2.pem"), int2.pem()).unwrap();
    write_secret(&d.join("int2-key.pem"), &key2.serialize_pem());
    let args2 = with(["--issuer-cert", "int2.pem", "--issuer-key", "int2-key.pem"]);
    let refs2: Vec<&str> = args2.iter().map(String::as_str).collect();
    let (srv, ingest, _, log) = ingest_binary(&d, &refs2);
    let said = |what: &str| {
        let deadline = Instant::now() + ten;
        while Instant::now() < deadline {
            if log.lock().unwrap().iter().any(|l| l.contains(what)) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    };
    // the revoked host's certificate from the first intermediate: refused
    let (s1, j1) = &joined[0];
    let mut c1 = client_at(&d, &ingest, &j1.ca_pem, &j1.client_pem, "r1");
    assert!(c1.send(&lines(s1, 1, 1)[0]).is_err());
    assert!(said("closed: host acme/web-1 is not enrolled"));
    // the other host goes on, and renews into the new intermediate
    let (s2, j2) = &joined[1];
    let mut c2 = client_at(&d, &ingest, &j2.ca_pem, &j2.client_pem, "r2");
    send_all(&mut c2, &lines(s2, 1, 1));
    let renewed = c2.renew().unwrap();
    let mut n2 = client_at(&d, &ingest, &j2.ca_pem, &renewed, "n2");
    send_all(&mut n2, &lines(s2, 2, 1));
    drop(srv);
    // issuing switched off: still refused
    let (_srv, ingest, _, log) = ingest_binary(&d, &[]);
    let mut c1 = client_at(&d, &ingest, &j1.ca_pem, &j1.client_pem, "r3");
    assert!(c1.send(&lines(s1, 1, 1)[0]).is_err());
    let deadline = Instant::now() + ten;
    while !log
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("closed: host acme/web-1 is not enrolled"))
    {
        assert!(Instant::now() < deadline, "no refusal logged");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_host_enrolled_again_by_hand_does_not_revive_its_old_certificate() {
    let e = start("byhand", 24);
    let t = token(&e, "web-1");
    let (state, pk) = agent(&e, "web-1");
    let j = join(
        &t,
        &join_addr(&e),
        "localhost",
        &pk,
        Duration::from_secs(10),
    )
    .unwrap();
    let mut c = client_for(&e, &j.ca_pem, &j.client_pem, "bh");
    send_all(&mut c, &lines(&state, 0, 1));
    let store = p(&e.store);
    ok(
        LEDGER,
        &[
            "revoke-host",
            "--store",
            store,
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--reason",
            "rebuilt",
        ],
    );
    let (_, pk2) = agent(&e, "web-1");
    ok(
        LEDGER,
        &[
            "register-host",
            "--store",
            store,
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--key",
            &pk2,
        ],
    );
    let mut old = client_for(&e, &j.ca_pem, &j.client_pem, "bh2");
    let err = old.send(&lines(&state, 1, 1)[0]).err().unwrap();
    assert!(err.contains("earlier enrolment"), "{err}");
}

#[test]
fn a_refused_certificate_holds_none_of_its_hosts_connection_slots() {
    let cfg = IngestConfig {
        max_conns_per_host: 1,
        ..IngestConfig::default()
    };
    let e = start_with("slots", 24, cfg);
    let ten = Duration::from_secs(10);
    let t = token(&e, "web-1");
    let (_, pk) = agent(&e, "web-1");
    let old = join(&t, &join_addr(&e), "localhost", &pk, ten).unwrap();
    ok(
        LEDGER,
        &[
            "revoke-host",
            "--store",
            p(&e.store),
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--reason",
            "stolen",
        ],
    );
    let t2 = token(&e, "web-1");
    let (state, pk2) = agent(&e, "web-1");
    let new = join(&t2, &join_addr(&e), "localhost", &pk2, ten).unwrap();
    // the thief connects with the old certificate and sends nothing
    let ca = e.d.join("sl-ca.pem");
    let c = e.d.join("sl-client.pem");
    fs::write(&ca, &old.ca_pem).unwrap();
    write_secret(&c, &old.client_pem);
    let tls = client_config(&ca, &c, &c).unwrap();
    let conn = rustls::ClientConnection::new(tls, "localhost".try_into().unwrap()).unwrap();
    let tcp = std::net::TcpStream::connect(e.bound.ingest).unwrap();
    tcp.set_read_timeout(Some(ten)).unwrap();
    let mut thief = rustls::StreamOwned::new(conn, tcp);
    let started = Instant::now();
    while thief.conn.is_handshaking() {
        thief.conn.complete_io(&mut thief.sock).unwrap();
    }
    // (time for the server to take in the thief's handshake)
    std::thread::sleep(Duration::from_millis(500));
    // the host itself still gets in
    let mut host = client_for(&e, &new.ca_pem, &new.client_pem, "sl-host");
    send_all(&mut host, &lines(&state, 0, 1));
    // and the thief is answered soon, not at the end of the handshake time
    let mut answer = String::new();
    let _ = BufReader::new(&mut thief).read_line(&mut answer);
    assert!(answer.contains("earlier enrolment"), "{answer:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn mnz_send_renews_in_a_stream_once_the_lines_sent_are_answered() {
    let d = tmp("renew-stream");
    pki(&d, Some("mnz"));
    let (_server, ingest, joins, server_log) = ingest_binary(
        &d,
        &[
            "--issuer-cert",
            p(&d.join("int.pem")),
            "--issuer-key",
            p(&d.join("int-key.pem")),
            "--join-listen",
            "127.0.0.1:0",
            "--cert-hours",
            "2",
        ],
    );
    let store = d.join("store");
    let token = ok(
        LEDGER,
        &[
            "join-token",
            "--store",
            p(&store),
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--ca",
            p(&d.join("root.pem")),
        ],
    );
    let host = d.join("host");
    ok(
        AGENT,
        &[
            "join",
            "--token",
            token.trim(),
            "--connect",
            &joins,
            "--server-name",
            "localhost",
            "--dir",
            p(&host),
        ],
    );
    let log = d.join("app.log");
    fs::write(
        &log,
        (0..300).map(|i| format!("line {i}\n")).collect::<String>(),
    )
    .unwrap();
    let events = ok(
        AGENT,
        &[
            "run",
            "--state",
            p(&host.join("agent.json")),
            "--file",
            p(&log),
        ],
    );
    // renewal comes due 2 s in, while lines are on their way (a round trip
    // of 100 ms, a line every 15 ms)
    let (ca_file, client_file) = (host.join("ca.pem"), host.join("client.pem"));
    let (_, until) = validity(&fs::read_to_string(&client_file).unwrap()).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let before = (until - now - 2).to_string();
    let far = common::proxy(ingest.parse().unwrap(), Duration::from_millis(50), None);
    let mut child = Command::new(SEND)
        .args(["--connect", &far.to_string(), "--server-name", "localhost"])
        .args(["--ca", p(&ca_file), "--cert", p(&client_file)])
        .args(["--key", p(&client_file), "--renew-before", &before])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for l in events.lines() {
        writeln!(stdin, "{l}").unwrap();
        std::thread::sleep(Duration::from_millis(15));
    }
    drop(stdin);
    let o = child.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(o.status.success(), "{said}");
    assert_eq!(said.matches("certificate renewed").count(), 1, "{said}");
    assert!(!said.contains("renewal failed"), "{said}");
    assert!(said.contains("rejected 0"), "{said}");
    // and the lines after it went over a connection with the new
    // certificate, not only after the last line
    let deadline = Instant::now() + Duration::from_secs(10);
    while serials(&server_log).len() < 2 {
        assert!(
            Instant::now() < deadline,
            "{:?}",
            server_log.lock().unwrap()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = fs::remove_dir_all(&d);
}
