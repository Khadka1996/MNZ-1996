//! `mnz-ledger export-otlp` end to end: real agents and a real store, a
//! stand-in OpenTelemetry Collector that may be busy, refuse, drop records
//! or speak TLS; every event arrives once its Collector took it, with the
//! link to its proof, and a record copied back out is checked against the
//! log by `mnz-verify verify --record`.
#![cfg(all(feature = "net", unix))]

use std::collections::VecDeque;
use std::fs;
use std::io::{BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mnz1996_ledger::http1::{read_request, write_response};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use serde_json::{json, Value};

const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");
const AGENT: &str = env!("CARGO_BIN_EXE_mnz-agent");
const VERIFY: &str = env!("CARGO_BIN_EXE_mnz-verify");

fn tmp(name: &str) -> PathBuf {
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("otlp-{name}-{}", std::process::id()));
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
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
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

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

struct Setup {
    dir: PathBuf,
    store: PathBuf,
    agent: PathBuf,
    log: PathBuf,
    state: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Setup {
        let dir = tmp(name);
        let s = Setup {
            store: dir.join("store"),
            agent: dir.join("agent.json"),
            log: dir.join("app.log"),
            state: dir.join("export.json"),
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

    /// New lines through the agent into the log.
    fn log(&self, lines: &str) {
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
        ok(
            LEDGER,
            &["append", "--store", p(&self.store), "--require-auth"],
            &out,
        );
    }

    fn checkpoint(&self) {
        ok(LEDGER, &["checkpoint", "--store", p(&self.store)], "");
    }

    fn size(&self) -> usize {
        fs::read_to_string(self.store.join("events.jsonl"))
            .unwrap()
            .lines()
            .count()
    }

    fn export(&self, endpoint: &str, more: &[&str]) -> Output {
        let mut a = vec![
            "export-otlp",
            "--store",
            p(&self.store),
            "--endpoint",
            endpoint,
            "--state",
            p(&self.state),
            "--timeout",
            "5",
        ];
        a.extend_from_slice(more);
        run(LEDGER, &a, "")
    }
}

/// What the stand-in Collector was sent: the request target, its
/// content type, and the body.
#[derive(Clone, Debug)]
struct Got {
    target: String,
    content_type: String,
    body: Value,
}

impl Got {
    fn records(&self) -> Vec<Value> {
        self.body["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
            .as_array()
            .unwrap()
            .clone()
    }
}

fn attr(r: &Value, k: &str) -> Option<Value> {
    r["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["key"] == k)
        .map(|a| a["value"].clone())
}

fn index(r: &Value) -> u64 {
    attr(r, "mnz.log_index").unwrap()["intValue"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

fn indexes(got: &[Got]) -> Vec<Vec<u64>> {
    got.iter()
        .map(|g| g.records().iter().map(index).collect())
        .collect()
}

enum Tls {
    None,
    Server(Arc<rustls::ServerConfig>),
}

/// A stand-in Collector: answers each request with the next reply given,
/// then with 200 and an empty partial success.
struct Collector {
    url: String,
    got: Arc<Mutex<Vec<Got>>>,
}

impl Collector {
    fn start(replies: Vec<(u16, &str)>) -> Collector {
        Collector::start_tls(replies, Tls::None)
    }

    fn start_tls(replies: Vec<(u16, &str)>, tls: Tls) -> Collector {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let scheme = match tls {
            Tls::None => "http",
            Tls::Server(_) => "https",
        };
        let url = format!(
            "{scheme}://localhost:{}/v1/logs",
            l.local_addr().unwrap().port()
        );
        let got = Arc::new(Mutex::new(Vec::new()));
        let replies: VecDeque<(u16, String)> = replies
            .into_iter()
            .map(|(s, b)| (s, b.to_string()))
            .collect();
        let replies = Arc::new(Mutex::new(replies));
        let g = got.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(c) = c else { continue };
                let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
                let reply = || {
                    replies
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or((200, r#"{"partialSuccess":{}}"#.into()))
                };
                match &tls {
                    Tls::None => serve_one(c, &g, reply),
                    Tls::Server(cfg) => {
                        let conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
                        serve_one(rustls::StreamOwned::new(conn, c), &g, reply)
                    }
                }
            }
        });
        Collector { url, got }
    }

    fn got(&self) -> Vec<Got> {
        self.got.lock().unwrap().clone()
    }
}

fn serve_one<S: std::io::Read + Write>(
    mut s: S,
    got: &Mutex<Vec<Got>>,
    reply: impl Fn() -> (u16, String),
) {
    let req = {
        let mut r = BufReader::new(&mut s);
        match read_request(&mut r, &mut std::io::sink(), 64 << 20) {
            Ok(Some(req)) => req,
            _ => return,
        }
    };
    got.lock().unwrap().push(Got {
        target: req.target.clone(),
        content_type: req.header("content-type").unwrap_or("").to_string(),
        body: serde_json::from_slice(&req.body).unwrap_or(Value::Null),
    });
    let (status, body) = reply();
    let _ = write_response(
        &mut s,
        status,
        "application/json",
        body.as_bytes(),
        false,
        &[],
    );
    let _ = s.flush();
}

#[test]
fn events_reach_the_collector_with_the_link_to_their_proof() {
    let s = Setup::new("happy");
    s.log("one\ntwo\nthree\n");
    s.checkpoint();
    s.log("four\n");
    let n = s.size();
    let c = Collector::start(vec![]);
    let o = s.export(&c.url, &[]);
    assert!(o.status.success(), "{}", err(&o));
    let got = c.got();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].target, "/v1/logs");
    assert_eq!(got[0].content_type, "application/json");
    let recs = got[0].records();
    assert_eq!(
        recs.iter().map(index).collect::<Vec<_>>(),
        (0..n as u64).collect::<Vec<_>>()
    );
    // the events covered by the checkpoint name it; the newer one does not
    let covered = recs
        .iter()
        .filter(|r| attr(r, "mnz.checkpoint_size").is_some())
        .count();
    assert_eq!(covered, n - 1, "{recs:?}");
    let last = recs.last().unwrap();
    assert!(attr(last, "mnz.checkpoint_root").is_none());
    assert_eq!(last["body"]["stringValue"], "four");
    let res = &got[0].body["resourceLogs"][0]["resource"]["attributes"];
    assert!(res
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["key"] == "mnz.log_key"));

    // an auditor checks a record copied out of the SIEM against the log
    let keys: Value =
        serde_json::from_str(&ok(LEDGER, &["pubkey", "--store", p(&s.store)], "")).unwrap();
    let policy = s.dir.join("policy.json");
    fs::write(&policy, json!({ "log_keys": keys["log_keys"] }).to_string()).unwrap();
    let i = (n - 2) as u64;
    let bundle = s.dir.join("bundle.json");
    let b = ok(
        LEDGER,
        &["prove", "--store", p(&s.store), "--index", &i.to_string()],
        "",
    );
    fs::write(&bundle, b).unwrap();
    let rec = recs.iter().find(|r| index(r) == i).unwrap().clone();
    let check = |r: &Value| {
        let f = s.dir.join("record.json");
        fs::write(&f, r.to_string()).unwrap();
        run(
            VERIFY,
            &[
                "verify",
                p(&bundle),
                "--trust",
                p(&policy),
                "--record",
                p(&f),
            ],
            "",
        )
    };
    let o = check(&rec);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert!(err(&o).contains("RECORD_MATCHES"), "{}", err(&o));
    // the same record changed in the SIEM (its leaf hash dropped as well)
    let mut changed = rec.clone();
    changed["body"]["stringValue"] = json!("nothing happened");
    changed["attributes"]
        .as_array_mut()
        .unwrap()
        .retain(|a| a["key"] != "mnz.leaf_hash");
    let o = check(&changed);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(err(&o).contains("not the event"), "{}", err(&o));
    // the record of another event against this bundle
    let o = check(&recs[0]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    // an unreadable record is a usage error
    let f = s.dir.join("bad.json");
    fs::write(&f, "{").unwrap();
    let o = run(
        VERIFY,
        &[
            "verify",
            p(&bundle),
            "--trust",
            p(&policy),
            "--record",
            p(&f),
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
    // a bundle that proves no event cannot vouch for a record
    let nob = s.dir.join("noincl.json");
    fs::write(&nob, ok(LEDGER, &["prove", "--store", p(&s.store)], "")).unwrap();
    let f = s.dir.join("record.json");
    fs::write(&f, rec.to_string()).unwrap();
    let o = run(
        VERIFY,
        &["verify", p(&nob), "--trust", p(&policy), "--record", p(&f)],
        "",
    );
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(err(&o).contains("did not verify"), "{}", err(&o));
    // nor can a bundle that does not verify, even for its own event
    let stranger = Setup::new("happy-other-log");
    let k2: Value =
        serde_json::from_str(&ok(LEDGER, &["pubkey", "--store", p(&stranger.store)], "")).unwrap();
    let other = s.dir.join("other-policy.json");
    fs::write(&other, json!({ "log_keys": k2["log_keys"] }).to_string()).unwrap();
    let o = run(
        VERIFY,
        &[
            "verify",
            p(&bundle),
            "--trust",
            p(&other),
            "--record",
            p(&f),
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(
        err(&o).contains("RECORD_MATCHES               no"),
        "{}",
        err(&o)
    );
}

#[test]
fn a_second_run_sends_only_what_is_new_in_batches() {
    let s = Setup::new("resume");
    s.log("a\nb\nc\n");
    let n = s.size() as u64;
    let c = Collector::start(vec![]);
    assert!(s.export(&c.url, &["--batch", "2"]).status.success());
    let want: Vec<Vec<u64>> = (0..n)
        .collect::<Vec<_>>()
        .chunks(2)
        .map(<[u64]>::to_vec)
        .collect();
    assert_eq!(indexes(&c.got()), want);
    // nothing new: nothing sent
    let o = s.export(&c.url, &[]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(c.got().len(), want.len());
    s.log("d\n");
    let m = s.size() as u64;
    assert!(s.export(&c.url, &[]).status.success());
    assert_eq!(
        indexes(&c.got()).last().unwrap(),
        &(n..m).collect::<Vec<_>>()
    );
}

#[test]
fn large_events_are_split_so_no_request_is_too_big() {
    let s = Setup::new("large");
    let line = format!("{}\n", "x".repeat(60_000));
    s.log(&line.repeat(80));
    let n = s.size() as u64;
    let c = Collector::start(vec![]);
    assert!(s.export(&c.url, &[]).status.success());
    let got = indexes(&c.got());
    assert!(got.len() >= 2, "{} requests", got.len());
    for g in c.got() {
        assert!(g.body.to_string().len() <= 4 << 20);
    }
    assert_eq!(got.concat(), (0..n).collect::<Vec<_>>());
}

#[test]
fn a_busy_collector_is_sent_the_same_events_again() {
    let s = Setup::new("busy");
    s.log("a\nb\n");
    let n = s.size() as u64;
    let c = Collector::start(vec![(503, "busy"), (429, "slow down")]);
    for code in ["503", "429"] {
        let o = s.export(&c.url, &[]);
        assert_eq!(o.status.code(), Some(1), "{}", err(&o));
        assert!(err(&o).contains(code), "{}", err(&o));
    }
    assert!(s.export(&c.url, &[]).status.success());
    let all: Vec<u64> = (0..n).collect();
    assert_eq!(indexes(&c.got()), vec![all.clone(), all.clone(), all]);
}

#[test]
fn a_refusing_collector_stops_the_export_and_skips_nothing() {
    let s = Setup::new("refused");
    s.log("a\n");
    let c = Collector::start(vec![(400, r#"{"message":"bad record"}"#)]);
    let o = s.export(&c.url, &[]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(
        err(&o).contains("400") && err(&o).contains("bad record"),
        "{}",
        err(&o)
    );
    assert!(s.export(&c.url, &[]).status.success());
    let g = indexes(&c.got());
    assert_eq!(g[0], g[1]);
}

#[test]
fn records_the_collector_drops_are_reported() {
    let s = Setup::new("partial");
    s.log("a\nb\n");
    let c = Collector::start(vec![(
        200,
        r#"{"partialSuccess":{"rejectedLogRecords":"2","errorMessage":"too old"}}"#,
    )]);
    let o = s.export(&c.url, &[]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(
        err(&o).contains("dropped 2") && err(&o).contains("too old"),
        "{}",
        err(&o)
    );
    // they are not sent again: the Collector will not take them
    assert!(s.export(&c.url, &[]).status.success());
    assert_eq!(c.got().len(), 1);
}

#[test]
fn a_log_that_lost_or_changed_exported_events_is_refused() {
    let s = Setup::new("rollback");
    s.log("a\nb\nc\n");
    let c = Collector::start(vec![]);
    assert!(s.export(&c.url, &[]).status.success());
    // the same state against a shorter log
    let short = Setup::new("rollback-short");
    short.log("a\n");
    let o = run(
        LEDGER,
        &[
            "export-otlp",
            "--store",
            p(&short.store),
            "--endpoint",
            &c.url,
            "--state",
            p(&s.state),
            "--timeout",
            "5",
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(err(&o).contains("shorter"), "{}", err(&o));
    // and against another log as long
    let other = Setup::new("rollback-other");
    other.log("x\ny\nz\n");
    assert_eq!(other.size(), s.size());
    let o = run(
        LEDGER,
        &[
            "export-otlp",
            "--store",
            p(&other.store),
            "--endpoint",
            &c.url,
            "--state",
            p(&s.state),
            "--timeout",
            "5",
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(err(&o).contains("no longer holds"), "{}", err(&o));
    assert_eq!(c.got().len(), 1, "nothing more was sent");
}

#[test]
fn from_now_leaves_the_history_out() {
    let s = Setup::new("fromnow");
    s.log("old\n");
    let n = s.size() as u64;
    let c = Collector::start(vec![]);
    assert!(s.export(&c.url, &["--from", "now"]).status.success());
    assert!(c.got().is_empty());
    s.log("new\n");
    let m = s.size() as u64;
    // --from only decides where a new state starts
    assert!(s.export(&c.url, &["--from", "now"]).status.success());
    assert_eq!(indexes(&c.got()), vec![(n..m).collect::<Vec<_>>()]);
}

#[test]
fn with_every_it_follows_the_log_and_waits_out_a_busy_collector() {
    let s = Setup::new("every");
    s.log("a\n");
    let c = Collector::start(vec![(503, "busy")]);
    let mut child = Command::new(LEDGER)
        .args([
            "export-otlp",
            "--store",
            p(&s.store),
            "--endpoint",
            &c.url,
            "--state",
            p(&s.state),
            "--timeout",
            "5",
            "--every",
            "1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let wait_for = |n: u64| {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(30) {
            let sent: Vec<u64> = indexes(&c.got()).into_iter().skip(1).flatten().collect();
            if sent == (0..n).collect::<Vec<_>>() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    };
    let first = s.size() as u64;
    let a = wait_for(first);
    s.log("b\nc\n");
    let b = a && wait_for(s.size() as u64);
    let _ = child.kill();
    let _ = child.wait();
    assert!(a && b, "{:?}", indexes(&c.got()));
}

#[test]
fn an_unreachable_collector_loses_nothing() {
    let s = Setup::new("down");
    s.log("a\n");
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let o = s.export(&format!("http://127.0.0.1:{port}/v1/logs"), &[]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    let c = Collector::start(vec![]);
    assert!(s.export(&c.url, &[]).status.success());
    assert_eq!(indexes(&c.got())[0][0], 0);
}

#[test]
fn a_url_without_a_path_goes_to_v1_logs() {
    let s = Setup::new("path");
    s.log("a\n");
    let c = Collector::start(vec![]);
    let base = c.url.trim_end_matches("/v1/logs").to_string();
    assert!(s.export(&base, &[]).status.success());
    assert_eq!(c.got()[0].target, "/v1/logs");
}

// ---------------------------------- TLS ----------------------------------

struct Pki {
    ca: PathBuf,
    server: (PathBuf, PathBuf),
    client: (PathBuf, PathBuf),
    other_ca: PathBuf,
}

fn ca() -> (Issuer<'static, KeyPair>, String) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let cert = p.self_signed(&key).unwrap();
    (Issuer::new(p, key), cert.pem())
}

fn leaf(ca: &Issuer<'static, KeyPair>, d: &Path, name: &str, client: bool) -> (PathBuf, PathBuf) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    p.extended_key_usages = vec![if client {
        ExtendedKeyUsagePurpose::ClientAuth
    } else {
        ExtendedKeyUsagePurpose::ServerAuth
    }];
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::hours(1);
    p.not_after = now + time::Duration::days(1);
    let cert = p.signed_by(&key, ca).unwrap();
    let (c, k) = (
        d.join(format!("{name}.pem")),
        d.join(format!("{name}-key.pem")),
    );
    fs::write(&c, cert.pem()).unwrap();
    fs::write(&k, key.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&k, fs::Permissions::from_mode(0o600)).unwrap();
    }
    (c, k)
}

fn pki(d: &Path) -> Pki {
    let (issuer, pem) = ca();
    let ca_path = d.join("ca.pem");
    fs::write(&ca_path, pem).unwrap();
    let (_, other) = ca();
    let other_ca = d.join("other-ca.pem");
    fs::write(&other_ca, other).unwrap();
    Pki {
        server: leaf(&issuer, d, "server", false),
        client: leaf(&issuer, d, "client", true),
        ca: ca_path,
        other_ca,
    }
}

fn server_only(k: &Pki) -> Arc<rustls::ServerConfig> {
    let certs = mnz1996_ledger::net::load_certs(&k.server.0).unwrap();
    let key = mnz1996_ledger::net::load_key(&k.server.1).unwrap();
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap(),
    )
}

#[test]
fn over_https_the_collector_is_checked_against_the_given_ca() {
    let s = Setup::new("https");
    s.log("a\n");
    let k = pki(&s.dir);
    let c = Collector::start_tls(vec![], Tls::Server(server_only(&k)));
    // a Collector whose certificate the given CA did not issue gets nothing
    let o = s.export(&c.url, &["--ca", p(&k.other_ca)]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(c.got().is_empty());
    let o = s.export(&c.url, &["--ca", p(&k.ca)]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(
        indexes(&c.got()),
        vec![(0..s.size() as u64).collect::<Vec<_>>()]
    );
}

#[test]
fn over_https_a_client_certificate_can_be_shown() {
    let s = Setup::new("mtls");
    s.log("a\n");
    let k = pki(&s.dir);
    let cfg = mnz1996_ledger::net::server_config(&k.ca, &k.server.0, &k.server.1).unwrap();
    let c = Collector::start_tls(vec![], Tls::Server(cfg));
    // without one the Collector does not let it in
    let o = s.export(&c.url, &["--ca", p(&k.ca)]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    let o = s.export(
        &c.url,
        &[
            "--ca",
            p(&k.ca),
            "--client-cert",
            p(&k.client.0),
            "--client-key",
            p(&k.client.1),
        ],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(
        indexes(&c.got()),
        vec![(0..s.size() as u64).collect::<Vec<_>>()]
    );
}

#[test]
fn usage_errors() {
    let s = Setup::new("usage");
    let st = p(&s.state);
    let store = p(&s.store);
    for (args, says) in [
        (vec!["--state", st], "--endpoint"),
        (vec!["--endpoint", "http://127.0.0.1:1/v1/logs"], "--state"),
        (vec!["--endpoint", "ftp://x/v1/logs", "--state", st], "http"),
        (
            vec![
                "--endpoint",
                "http://127.0.0.1:1",
                "--state",
                st,
                "--from",
                "later",
            ],
            "--from",
        ),
        (
            vec![
                "--endpoint",
                "http://127.0.0.1:1",
                "--state",
                st,
                "--batch",
                "0",
            ],
            "--batch",
        ),
        (
            vec![
                "--endpoint",
                "http://127.0.0.1:1",
                "--state",
                st,
                "--batch",
                "100001",
            ],
            "--batch",
        ),
        (
            vec![
                "--endpoint",
                "http://127.0.0.1:1",
                "--state",
                st,
                "--every",
                "0",
            ],
            "--every",
        ),
        (
            vec!["--endpoint", "https://127.0.0.1:1", "--state", st],
            "--ca",
        ),
        (
            vec![
                "--endpoint",
                "http://127.0.0.1:1",
                "--state",
                st,
                "--ca",
                st,
            ],
            "https",
        ),
        (
            vec![
                "--endpoint",
                "https://127.0.0.1:1",
                "--state",
                st,
                "--ca",
                st,
                "--client-cert",
                st,
            ],
            "--client-key",
        ),
        (
            vec![
                "--endpoint",
                "http://127.0.0.1:1",
                "--state",
                st,
                "--service-name",
                "",
            ],
            "--service-name",
        ),
    ] {
        let mut a = vec!["export-otlp", "--store", store];
        a.extend(args.iter().copied());
        let o = run(LEDGER, &a, "");
        assert_eq!(o.status.code(), Some(2), "{a:?}: {}", err(&o));
        assert!(err(&o).contains(says), "{a:?}: {}", err(&o));
    }
    // a state file that is not one
    fs::write(&s.state, "{}").unwrap();
    let o = run(
        LEDGER,
        &[
            "export-otlp",
            "--store",
            store,
            "--endpoint",
            "http://127.0.0.1:1",
            "--state",
            st,
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
}

#[test]
fn the_service_name_can_be_set() {
    let s = Setup::new("service");
    s.log("a\n");
    let c = Collector::start(vec![]);
    assert!(s
        .export(&c.url, &["--service-name", "audit-log"])
        .status
        .success());
    let res = c.got()[0].body["resourceLogs"][0]["resource"]["attributes"].clone();
    assert!(res
        .as_array()
        .unwrap()
        .contains(&json!({"key": "service.name", "value": {"stringValue": "audit-log"}})));
}

// ------------------------- a real Collector and Loki -------------------------

/// A process that is stopped when the test ends, however it ends.
struct Proc(std::process::Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The OpenTelemetry Collector and Grafana Loki, from `MNZ_OTELCOL` and
/// `MNZ_LOKI`; without them the test is skipped, unless
/// `MNZ_REQUIRE_OTLP_TESTS=1` (as in CI), when that is a failure.
fn real_tools() -> Option<(String, String)> {
    let got = (std::env::var("MNZ_OTELCOL"), std::env::var("MNZ_LOKI"));
    match got {
        (Ok(c), Ok(l)) if Path::new(&c).is_file() && Path::new(&l).is_file() => Some((c, l)),
        _ => {
            assert!(
                std::env::var("MNZ_REQUIRE_OTLP_TESTS").as_deref() != Ok("1"),
                "MNZ_REQUIRE_OTLP_TESTS=1 but MNZ_OTELCOL and MNZ_LOKI do not name both programs"
            );
            eprintln!("skipped: set MNZ_OTELCOL and MNZ_LOKI to run against the real programs");
            None
        }
    }
}

fn get(url: &str, path: &str) -> Option<(u16, Vec<u8>)> {
    let ep = mnz1996_ledger::http1::Endpoint::parse(url).ok()?;
    let r = ep
        .request("GET", path, None, Duration::from_secs(10))
        .ok()?;
    Some((r.status, r.body))
}

fn until<T>(what: &str, secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(secs) {
        if let Some(x) = f() {
            return x;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("{what}: not within {secs}s");
}

#[test]
fn through_a_real_collector_into_loki_and_back_to_the_log() {
    let Some((otelcol, loki)) = real_tools() else {
        return;
    };
    let s = Setup::new("loki");
    s.log("login root from 203.0.113.9\nsudo -i\n");
    s.checkpoint();
    s.log("logout\n");
    let n = s.size() as u64;

    let (loki_http, loki_grpc, otlp_http) = (free_port(), free_port(), free_port());
    let data = s.dir.join("loki");
    let lcfg = s.dir.join("loki.yaml");
    fs::write(
        &lcfg,
        format!(
            "auth_enabled: false
server:
  http_listen_address: 127.0.0.1
  http_listen_port: {loki_http}
  grpc_listen_address: 127.0.0.1
  grpc_listen_port: {loki_grpc}
common:
  path_prefix: {d}
  replication_factor: 1
  ring:
    kvstore:
      store: inmemory
    instance_addr: 127.0.0.1
  storage:
    filesystem:
      chunks_directory: {d}/chunks
      rules_directory: {d}/rules
frontend:
  address: 127.0.0.1
schema_config:
  configs:
    - from: 2024-01-01
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: index_
        period: 24h
limits_config:
  allow_structured_metadata: true
analytics:
  reporting_enabled: false
",
            d = data.display()
        ),
    )
    .unwrap();
    let ccfg = s.dir.join("otelcol.yaml");
    fs::write(
        &ccfg,
        format!(
            "receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:{otlp_http}
exporters:
  otlp_http:
    endpoint: http://127.0.0.1:{loki_http}/otlp
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [otlp_http]
"
        ),
    )
    .unwrap();
    let quiet = |p: &str| fs::File::create(s.dir.join(p)).unwrap();
    let _loki = Proc(
        Command::new(&loki)
            .arg(format!("-config.file={}", lcfg.display()))
            .stdout(quiet("loki.out"))
            .stderr(quiet("loki.err"))
            .spawn()
            .unwrap(),
    );
    let loki_url = format!("http://127.0.0.1:{loki_http}");
    until("Loki ready", 120, || {
        get(&loki_url, "/ready").filter(|r| r.0 == 200).map(|_| ())
    });
    let _col = Proc(
        Command::new(&otelcol)
            .args(["--config", p(&ccfg)])
            .stdout(quiet("otelcol.out"))
            .stderr(quiet("otelcol.err"))
            .spawn()
            .unwrap(),
    );

    // until the Collector listens; then every event goes in one run
    let endpoint = format!("http://127.0.0.1:{otlp_http}/v1/logs");
    until("the Collector takes the events", 60, || {
        s.export(&endpoint, &[]).status.success().then_some(())
    });

    // what Loki holds: each record's fields, and its body as the line
    let q = "/loki/api/v1/query_range?query=%7Bservice_name%3D%22mnz-ledger%22%7D\
             &limit=1000&direction=forward&since=1h";
    let records: Vec<Value> = until("the events in Loki", 120, || {
        let (status, body) = get(&loki_url, q)?;
        if status != 200 {
            return None;
        }
        let v: Value = serde_json::from_slice(&body).ok()?;
        let mut out = Vec::new();
        for stream in v["data"]["result"].as_array()? {
            for line in stream["values"].as_array()? {
                let mut r = stream["stream"].clone();
                r["body"] = line[1].clone();
                out.push(r);
            }
        }
        (out.len() as u64 == n).then_some(out)
    });
    let mut idx: Vec<u64> = records
        .iter()
        .map(|r| r["mnz_log_index"].as_str().unwrap().parse().unwrap())
        .collect();
    idx.sort();
    assert_eq!(idx, (0..n).collect::<Vec<_>>());
    let covered = records
        .iter()
        .filter(|r| r.get("mnz_checkpoint_size").is_some())
        .count();
    assert_eq!(covered as u64, n - 1, "{records:?}");

    // every record as Loki gives it back is the event the log holds
    let keys: Value =
        serde_json::from_str(&ok(LEDGER, &["pubkey", "--store", p(&s.store)], "")).unwrap();
    let policy = s.dir.join("policy.json");
    fs::write(&policy, json!({ "log_keys": keys["log_keys"] }).to_string()).unwrap();
    s.checkpoint(); // so that the newest event can be proved too
    for r in &records {
        let i = r["mnz_log_index"].as_str().unwrap();
        let bundle = s.dir.join("bundle.json");
        fs::write(
            &bundle,
            ok(LEDGER, &["prove", "--store", p(&s.store), "--index", i], ""),
        )
        .unwrap();
        let f = s.dir.join("record.json");
        fs::write(&f, r.to_string()).unwrap();
        let o = run(
            VERIFY,
            &[
                "verify",
                p(&bundle),
                "--trust",
                p(&policy),
                "--record",
                p(&f),
            ],
            "",
        );
        assert_eq!(o.status.code(), Some(0), "record {i}: {}", err(&o));
        // Loki's own fields are named as not checked; the record's
        // checkpoint is not the one proved against (a later one), so said
        assert!(
            err(&o).contains("not checked (the SIEM's own fields)"),
            "{}",
            err(&o)
        );
        assert!(err(&o).contains("service_name"), "{}", err(&o));
        if r.get("mnz_checkpoint_counter").is_some() {
            assert!(err(&o).contains("prove with --counter"), "{}", err(&o));
        }
        // and the same record, changed in the SIEM, is not
        let mut changed = r.clone();
        changed["body"] = json!("nothing happened");
        changed.as_object_mut().unwrap().remove("mnz_leaf_hash");
        fs::write(&f, changed.to_string()).unwrap();
        let o = run(
            VERIFY,
            &[
                "verify",
                p(&bundle),
                "--trust",
                p(&policy),
                "--record",
                p(&f),
            ],
            "",
        );
        assert_eq!(o.status.code(), Some(1), "changed record {i}: {}", err(&o));
    }
}

#[test]
fn a_sealed_event_goes_out_readable_and_its_proof_covers_the_sealed_form() {
    let s = Setup::new("sealed");
    ok(LEDGER, &["seal-records", "--store", p(&s.store)], "");
    s.log("secret one\nsecret two\n");
    s.checkpoint();
    let stored = fs::read_to_string(s.store.join("events.jsonl")).unwrap();
    assert!(!stored.contains("secret"));
    let c = Collector::start(vec![]);
    let o = s.export(&c.url, &[]);
    assert!(o.status.success(), "{}", err(&o));
    let recs = c.got()[0].records();
    let lines: Vec<&Value> = recs
        .iter()
        .filter(|r| {
            r["body"]["stringValue"]
                .as_str()
                .is_some_and(|b| b.starts_with("secret"))
        })
        .collect();
    assert_eq!(lines.len(), 2, "{recs:?}");
    let rec = lines[1].clone();
    let sealed = attr(&rec, "mnz.sealed").unwrap();
    assert!(sealed["stringValue"]
        .as_str()
        .unwrap()
        .contains("\"sealed\":1"));
    // the auditor checks it against the log, with no key
    let keys: Value =
        serde_json::from_str(&ok(LEDGER, &["pubkey", "--store", p(&s.store)], "")).unwrap();
    let policy = s.dir.join("policy.json");
    fs::write(&policy, json!({ "log_keys": keys["log_keys"] }).to_string()).unwrap();
    let i = index(&rec);
    let bundle = s.dir.join("bundle.json");
    let b = ok(
        LEDGER,
        &["prove", "--store", p(&s.store), "--index", &i.to_string()],
        "",
    );
    assert!(!b.contains("secret"));
    fs::write(&bundle, b).unwrap();
    let check = |r: &Value| {
        let f = s.dir.join("record.json");
        fs::write(&f, r.to_string()).unwrap();
        let a = [
            "verify",
            p(&bundle),
            "--trust",
            p(&policy),
            "--record",
            p(&f),
        ];
        run(VERIFY, &a, "")
    };
    let o = check(&rec);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert!(err(&o).contains("not the body"), "{}", err(&o));
    // the body changed in the SIEM: the proof cannot tell, and says so
    let mut body = rec.clone();
    body["body"]["stringValue"] = json!("nothing happened");
    let o = check(&body);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert!(err(&o).contains("not the body"), "{}", err(&o));
    // the sealed form changed: not the event the log holds
    let mut changed = rec.clone();
    for a in changed["attributes"].as_array_mut().unwrap() {
        if a["key"] == "mnz.sealed" {
            let t = a["value"]["stringValue"]
                .as_str()
                .unwrap()
                .replace("\"sealed\":1", "\"sealed\":1 ");
            a["value"]["stringValue"] = json!(t);
        }
    }
    changed["attributes"]
        .as_array_mut()
        .unwrap()
        .retain(|a| a["key"] != "mnz.leaf_hash");
    let o = check(&changed);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
}
