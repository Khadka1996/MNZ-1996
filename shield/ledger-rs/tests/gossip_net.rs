//! Witness gossip over mutual TLS with the real binaries: a witness that
//! fell behind catches up through a peer and the log's proof server, a
//! forked log is convicted through gossip, and strangers are refused.
#![cfg(feature = "net")]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};

const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");
const WITNESS: &str = env!("CARGO_BIN_EXE_mnz-witness");
const AGENT: &str = env!("CARGO_BIN_EXE_mnz-agent");
const GOSSIP: &str = env!("CARGO_BIN_EXE_mnz-gossip");

fn p(x: &Path) -> &str {
    x.to_str().unwrap()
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
    // a hung command (e.g. `sync --every` not stopping) fails the test
    // instead of hanging it
    let drain = |r: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            if let Some(mut r) = r {
                let _ = r.read_to_end(&mut v);
            }
            v
        })
    };
    let out = drain(c.stdout.take().map(|s| Box::new(s) as _));
    let err = drain(c.stderr.take().map(|s| Box::new(s) as _));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let status = loop {
        if let Some(st) = c.try_wait().unwrap() {
            break st;
        }
        if std::time::Instant::now() > deadline {
            let _ = c.kill();
            let _ = c.wait();
            panic!("{bin} {args:?}: still running after 120 s");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    Output {
        status,
        stdout: out.join().unwrap(),
        stderr: err.join().unwrap(),
    }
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
}

fn new_ca(d: &Path, name: &str) -> Ca {
    let key = KeyPair::generate().unwrap();
    let mut cp = CertificateParams::new(Vec::<String>::new()).unwrap();
    cp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    cp.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    fs::write(
        d.join(format!("{name}.pem")),
        cp.self_signed(&key).unwrap().pem(),
    )
    .unwrap();
    Ca {
        issuer: Issuer::new(cp, key),
    }
}

/// A 1-day certificate for `dns`, usable as server and client.
fn leaf(ca: &Ca, d: &Path, dns: &str) -> (String, String) {
    leaf_days(ca, d, dns, 1)
}

fn leaf_days(ca: &Ca, d: &Path, dns: &str, days: i64) -> (String, String) {
    let key = KeyPair::generate().unwrap();
    let mut cp = CertificateParams::new(vec![dns.to_string()]).unwrap();
    cp.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let now = time::OffsetDateTime::now_utc();
    cp.not_before = now - time::Duration::hours(1);
    cp.not_after = now + time::Duration::days(days);
    let (c, k) = (
        d.join(format!("{dns}.pem")),
        d.join(format!("{dns}-key.pem")),
    );
    fs::write(&c, cp.signed_by(&key, &ca.issuer).unwrap().pem()).unwrap();
    write_secret(&k, &key.serialize_pem());
    (p(&c).into(), p(&k).into())
}

/// Kills the server when dropped, also when an assertion fails.
struct Server {
    child: Child,
    addr: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(args: &[&str]) -> Server {
    let mut child = Command::new(GOSSIP)
        .args(args)
        .args(["--listen", "127.0.0.1:0"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut first = String::new();
    err.read_line(&mut first).unwrap();
    let addr = first
        .split("listening on ")
        .nth(1)
        .unwrap_or_else(|| panic!("{args:?}: {first}"))
        .split(' ')
        .next()
        .unwrap()
        .to_string();
    std::thread::spawn(move || for _ in err.lines() {});
    Server { child, addr }
}

/// A log (store + agent + its log file) that can be copied to fork it.
struct Log {
    store: PathBuf,
    agent: PathBuf,
    file: PathBuf,
}

impl Log {
    fn ship(&self, lines: &[&str]) {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file)
            .unwrap();
        for l in lines {
            writeln!(f, "{l}").unwrap();
        }
        let subs = ok(
            AGENT,
            &["run", "--state", p(&self.agent), "--file", p(&self.file)],
            None,
        );
        ok(
            LEDGER,
            &["append", "--store", p(&self.store), "--require-auth"],
            Some(&subs),
        );
        ok(LEDGER, &["checkpoint", "--store", p(&self.store)], None);
    }

    fn feed(&self, witness: &Path) {
        let size = ok(WITNESS, &["size", "--dir", p(witness)], None);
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
        ok(WITNESS, &["observe", "--dir", p(witness), "-"], Some(&b));
    }

    fn copy_to(&self, d: &Path) -> Log {
        fs::create_dir_all(d).unwrap();
        let ok = Command::new("cp")
            .args(["-a", p(&self.store), p(&d.join("store"))])
            .status()
            .unwrap()
            .success();
        assert!(ok);
        fs::copy(&self.agent, d.join("agent.json")).unwrap();
        fs::copy(&self.file, d.join("app.log")).unwrap();
        Log {
            store: d.join("store"),
            agent: d.join("agent.json"),
            file: d.join("app.log"),
        }
    }
}

#[test]
fn witnesses_gossip_over_mutual_tls() {
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("gossip-net-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let ca = new_ca(&d, "ca");
    let ca_pem = d.join("ca.pem");
    let ca_s = p(&ca_pem).to_string();

    // the log, one host, two witnesses that both saw checkpoint 1
    let log = Log {
        store: d.join("store"),
        agent: d.join("agent.json"),
        file: d.join("app.log"),
    };
    let keys: serde_json::Value =
        serde_json::from_str(&ok(LEDGER, &["init", "--store", p(&log.store)], None)).unwrap();
    let kid = keys["key_id"].as_str().unwrap().to_string();
    let hk = ok(
        AGENT,
        &[
            "init",
            "--state",
            p(&log.agent),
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
            p(&log.store),
            "--tenant",
            "acme",
            "--host",
            "web-1",
            "--key",
            hk.trim(),
        ],
        None,
    );
    let wit = |n: &str| {
        let w = d.join(n);
        ok(
            WITNESS,
            &["init", "--dir", p(&w), "--log-key-id", &kid],
            None,
        );
        w
    };
    let (wa, wb) = (wit("wa"), wit("wb"));
    log.ship(&["one", "two"]);
    log.feed(&wa);
    log.feed(&wb);
    let fork_point = log.copy_to(&d.join("fork"));
    // A sees checkpoint 2, B does not
    log.ship(&["three", "four"]);
    log.feed(&wa);
    assert!(wa.join("head.json").is_file(), "observe publishes the head");

    // servers: A's head, B's head, the log's proofs
    let tls = |name: &str| {
        let (c, k) = leaf(&ca, &d, name);
        vec![
            "--ca".to_string(),
            ca_s.clone(),
            "--cert".into(),
            c,
            "--key".into(),
            k,
        ]
    };
    let serve = |cmd: &str, opt: &str, dir: &Path, name: &str| {
        let mut a: Vec<String> = vec![cmd.into(), opt.into(), p(dir).into()];
        a.extend(tls(name));
        start(&a.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let sa = serve("serve-head", "--dir", &wa, "witness-a");
    let sb = serve("serve-head", "--dir", &wb, "witness-b");
    let sl = serve("serve-proofs", "--store", &log.store, "log");
    let client = tls("auditor");
    let sync = |w: &Path, peer: &Server, peer_name: &str, extra: &[String]| {
        let mut a: Vec<String> = vec![
            "sync".into(),
            "--dir".into(),
            p(w).into(),
            "--peer".into(),
            peer.addr.clone(),
            "--peer-name".into(),
            peer_name.into(),
            "--log".into(),
            sl.addr.clone(),
            "--log-name".into(),
            "log".into(),
            "--timeout".into(),
            "10".into(),
        ];
        a.extend(client.iter().cloned());
        a.extend(extra.iter().cloned());
        run(
            GOSSIP,
            &a.iter().map(String::as_str).collect::<Vec<_>>(),
            None,
        )
    };
    let text = |o: &Output| String::from_utf8_lossy(&o.stderr).to_string();
    let size = |w: &Path| {
        ok(WITNESS, &["size", "--dir", p(w)], None)
            .trim()
            .to_string()
    };

    // B is behind: it fetches A's head, then the log's proof, and advances
    let o = sync(&wb, &sa, "witness-a", &[]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("advanced"), "{}", text(&o));
    let cosig: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(cosig["counter"], 2);
    assert_eq!(size(&wb), size(&wa));
    // the log takes B's new cosignature
    ok(
        LEDGER,
        &["add-cosig", "--store", p(&log.store), "-"],
        Some(&String::from_utf8_lossy(&o.stdout)),
    );
    // now they agree, in both directions; B's served head moved too
    for (w, s, n) in [(&wb, &sa, "witness-a"), (&wa, &sb, "witness-b")] {
        let o = sync(w, s, n, &[]);
        assert_eq!(o.status.code(), Some(0), "{}", text(&o));
        assert!(text(&o).contains("consistent"), "{}", text(&o));
    }

    // with --every and nothing wrong, sync keeps going round after round
    {
        let mut a: Vec<String> = vec![
            "sync".into(),
            "--dir".into(),
            p(&wb).into(),
            "--peer".into(),
            sa.addr.clone(),
            "--peer-name".into(),
            "witness-a".into(),
            "--log".into(),
            sl.addr.clone(),
            "--log-name".into(),
            "log".into(),
            "--every".into(),
            "1".into(),
        ];
        a.extend(client.iter().cloned());
        let mut c = Command::new(GOSSIP)
            .args(&a)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let err = BufReader::new(c.stderr.take().unwrap());
        let rounds = std::thread::spawn(move || {
            err.lines()
                .map_while(Result::ok)
                .filter(|l| l.contains("consistent"))
                .count()
        });
        std::thread::sleep(std::time::Duration::from_millis(3500));
        let still_running = c.try_wait().unwrap().is_none();
        let _ = c.kill();
        let _ = c.wait();
        let n = rounds.join().unwrap();
        assert!(still_running, "sync --every exited after a good round");
        assert!(n >= 2, "only {n} rounds in 3.5 s");
    }

    // a stolen log key signs a different checkpoint 2; witness C saw it
    fork_point.ship(&["evil"]);
    let wc = wit("wc");
    let first = d.join("first.json");
    fs::write(
        &first,
        ok(
            LEDGER,
            &[
                "prove",
                "--store",
                p(&fork_point.store),
                "--counter",
                "1",
                "--from-size",
                "0",
            ],
            None,
        ),
    )
    .unwrap();
    ok(WITNESS, &["observe", "--dir", p(&wc), p(&first)], None);
    fork_point.feed(&wc);
    let sc = serve("serve-head", "--dir", &wc, "witness-c");
    let o = sync(&wb, &sc, "witness-c", &[]);
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(text(&o).contains("LOG MISBEHAVIOUR"), "{}", text(&o));
    let ev = String::from_utf8_lossy(&o.stdout).to_string();
    let chk = ok(WITNESS, &["check-evidence", "-"], Some(&ev));
    assert!(chk.contains("PROVEN"), "{chk}");
    // with --every, sync stops at once on misbehaviour (exit 3)
    let o = sync(&wa, &sc, "witness-c", &["--every".into(), "1".into()]);
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));

    // refusals
    // --max-conns: while one (idle) connection is open, a one-connection
    // server turns the next client away; once it closes, sync works again
    {
        let mut a: Vec<String> = vec![
            "serve-head".into(),
            "--dir".into(),
            p(&wa).into(),
            "--max-conns".into(),
            "1".into(),
        ];
        a.extend(tls("witness-a"));
        let s1 = start(&a.iter().map(String::as_str).collect::<Vec<_>>());
        let idle = std::net::TcpStream::connect(&s1.addr).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let o = sync(&wb, &s1, "witness-a", &[]);
        assert_eq!(o.status.code(), Some(2), "{}", text(&o));
        drop(idle);
        let mut back = false;
        for _ in 0..50 {
            std::thread::sleep(std::time::Duration::from_millis(200));
            if sync(&wb, &s1, "witness-a", &[]).status.success() {
                back = true;
                break;
            }
        }
        assert!(back, "the slot is freed when the idle connection closes");
    }
    // client certificates may live 7 days by default: a 30-day one is
    // refused, unless the server allows it with --max-cert-days
    {
        let (lc, lk) = leaf_days(&ca, &d, "long-lived", 30);
        for (limit, accepted) in [(None, false), (Some("60"), true)] {
            let mut a: Vec<String> = vec!["serve-head".into(), "--dir".into(), p(&wa).into()];
            if let Some(l) = limit {
                a.extend(["--max-cert-days".to_string(), l.to_string()]);
            }
            a.extend(tls("witness-a"));
            let s = start(&a.iter().map(String::as_str).collect::<Vec<_>>());
            let args = [
                "sync",
                "--dir",
                p(&wb),
                "--peer",
                &s.addr,
                "--peer-name",
                "witness-a",
                "--log",
                &sl.addr,
                "--log-name",
                "log",
                "--timeout",
                "10",
                "--ca",
                &ca_s,
                "--cert",
                &lc,
                "--key",
                &lk,
            ];
            let o = run(GOSSIP, &args, None);
            assert_eq!(o.status.success(), accepted, "{limit:?}: {}", text(&o));
        }
    }
    // a server that is not the named peer: the client refuses it (exit 2)
    let o = sync(&wb, &sa, "witness-b", &[]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    // a client from another CA: the server refuses the handshake (exit 2)
    let other = new_ca(&d, "other-ca");
    let (oc, ok_) = leaf(&other, &d, "stranger");
    let mut a: Vec<String> = vec![
        "sync".into(),
        "--dir".into(),
        p(&wb).into(),
        "--peer".into(),
        sa.addr.clone(),
        "--peer-name".into(),
        "witness-a".into(),
        "--log".into(),
        sl.addr.clone(),
        "--log-name".into(),
        "log".into(),
        "--ca".into(),
        ca_s.clone(),
        "--cert".into(),
        oc,
        "--key".into(),
        ok_,
    ];
    let o = run(
        GOSSIP,
        &a.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    // TLS files are re-read every --reload-interval seconds: after the
    // server's CA file is swapped for another CA, our clients are refused
    // within seconds at 1 s, and still accepted after 7 s at 3600 s
    {
        let mut servers = Vec::new();
        for every in ["1", "3600"] {
            let own_ca = d.join(format!("ca-reload-{every}.pem"));
            fs::copy(&ca_pem, &own_ca).unwrap();
            let (c, k) = leaf(&ca, &d, "witness-a");
            let args = [
                "serve-head",
                "--dir",
                p(&wa),
                "--reload-interval",
                every,
                "--ca",
                p(&own_ca),
                "--cert",
                &c,
                "--key",
                &k,
            ];
            servers.push((start(&args), own_ca));
        }
        for (s, _) in &servers {
            let o = sync(&wb, s, "witness-a", &[]);
            assert!(o.status.success(), "{}", text(&o));
        }
        let other_pem = fs::read(d.join("other-ca.pem")).unwrap();
        for (_, own_ca) in &servers {
            let tmp = own_ca.with_extension("new");
            fs::write(&tmp, &other_pem).unwrap();
            fs::rename(&tmp, own_ca).unwrap();
        }
        let mut refused = false;
        for _ in 0..50 {
            std::thread::sleep(std::time::Duration::from_millis(200));
            if sync(&wb, &servers[0].0, "witness-a", &[]).status.code() == Some(2) {
                refused = true;
                break;
            }
        }
        assert!(refused, "a 1-second reload interval picks up the new CA");
        std::thread::sleep(std::time::Duration::from_secs(7));
        let o = sync(&wb, &servers[1].0, "witness-a", &[]);
        assert!(
            o.status.success(),
            "a 1-hour interval has not reloaded yet: {}",
            text(&o)
        );
    }
    // the proof server is not a head server: refused with a reason (exit 1)
    a[4] = sl.addr.clone();
    a[6] = "log".into();
    a[14] = client[3].clone();
    a[16] = client[5].clone();
    let o = run(
        GOSSIP,
        &a.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    );
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("consistency proofs only"), "{}", text(&o));
    // a witness that has accepted nothing has no head to serve (exit 1)
    let wd = wit("wd");
    let sd = serve("serve-head", "--dir", &wd, "witness-d");
    let o = sync(&wb, &sd, "witness-d", &[]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("no head published"), "{}", text(&o));
    // a head file over 16 MiB is refused unread; exactly 16 MiB is read
    // (and refused as not a head)
    for (len, too_large) in [(16 << 20, false), ((16 << 20) + 1, true)] {
        fs::write(wd.join("head.json"), vec![b' '; len]).unwrap();
        let o = sync(&wb, &sd, "witness-d", &[]);
        assert_eq!(o.status.code(), Some(1), "{}", text(&o));
        assert_eq!(
            text(&o).contains("too large"),
            too_large,
            "{len}: {}",
            text(&o)
        );
    }
    // serve-head on something that is not a witness fails at once
    let o = run(
        GOSSIP,
        &[
            "serve-head",
            "--dir",
            p(&d),
            "--listen",
            "127.0.0.1:0",
            "--ca",
            &ca_s,
            "--cert",
            &client[3],
            "--key",
            &client[5],
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));

    drop((sa, sb, sl, sc, sd));
    let _ = fs::remove_dir_all(&d);
}

/// The proof server is on the network: it must run where the log's secrets
/// are out of reach, and a request must not make it read the whole log.
#[test]
fn the_proof_server_needs_no_secret_and_reads_each_event_once() {
    use mnz1996_ledger::gossipnet::{fetch, Request};
    use mnz1996_ledger::net::client_config;
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("proofs-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let ca = new_ca(&d, "ca");
    let store = d.join("store");
    let grow = |range: std::ops::Range<u64>| {
        let ev: String = range
            .map(|i| {
                format!(
                    "{{\"version\":1,\"tenant_id\":\"t\",\"host_id\":\"h\",\"seq_no\":{i},\
                     \"agent_time\":{i},\"type\":\"x\",\"severity\":\"info\",\"payload\":\"line {i}\"}}\n"
                )
            })
            .collect();
        ok(LEDGER, &["append", "--store", p(&store)], Some(&ev));
        ok(LEDGER, &["checkpoint", "--store", p(&store)], None);
    };
    ok(LEDGER, &["init", "--store", p(&store)], None);
    grow(0..10);
    let keys = store.join("keys.json");
    fs::rename(&keys, d.join("keys.json")).unwrap();
    let (cert, key) = leaf(&ca, &d, "log");
    let ca_pem = d.join("ca.pem");
    let srv = start(&[
        "serve-proofs",
        "--store",
        p(&store),
        "--ca",
        p(&ca_pem),
        "--cert",
        &cert,
        "--key",
        &key,
    ]);
    let (cc, ck) = leaf(&ca, &d, "auditor");
    let tls = client_config(&ca_pem, Path::new(&cc), Path::new(&ck)).unwrap();
    let ask = |counter, from_size| {
        let r = Request::Prove { counter, from_size };
        let t = std::time::Duration::from_secs(10);
        fetch(&srv.addr, "log", tls.clone(), &r, t)
    };
    let first = ask(1, 4).unwrap();
    assert!(ask(2, 4).unwrap_err().contains("no checkpoint"));

    // the log grows: the server follows
    fs::rename(d.join("keys.json"), &keys).unwrap();
    grow(10..20);
    fs::rename(&keys, d.join("keys.json")).unwrap();
    let want: serde_json::Value = serde_json::from_str(&ok(
        LEDGER,
        &[
            "prove",
            "--store",
            p(&store),
            "--counter",
            "2",
            "--from-size",
            "10",
        ],
        None,
    ))
    .unwrap();
    assert_eq!(ask(2, 10).unwrap(), want);

    // spoil what it has read already: it does not read that again
    let ev = store.join("events.jsonl");
    let text = fs::read_to_string(&ev).unwrap();
    fs::write(&ev, text.replacen('{', "x", 1)).unwrap();
    assert_eq!(ask(1, 4).unwrap(), first);
    drop(srv);
    let _ = fs::remove_dir_all(&d);
}
