//! The C2SP witness protocol (c2sp.org/tlog-witness) through the real
//! binaries and real HTTP: `mnz-witness c2sp-serve` against
//! `mnz-ledger c2sp-witness`, plus raw requests for every status code the
//! spec assigns, concurrent submissions (the size check and the persist
//! must be atomic), restarts, and a tampered state file.
#![cfg(feature = "tools")]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use mnz1996_ledger::c2sp::{self, leaf_hash, LogSigner, Vkey};
use mnz1996_ledger::http1::{read_response, Response};
use mnz1996_ledger::tlog_witness::{cosigned_note, origin_hash, AddCheckpoint};
use mnz1996_ledger::{Hash, SeedSigner};

const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");
const WITNESS: &str = env!("CARGO_BIN_EXE_mnz-witness");
const VERIFY: &str = env!("CARGO_BIN_EXE_mnz-verify");
const ORIGIN: &str = "log.example/witnessed";

fn tmp(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("c2sp-witness-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn run(bin: &str, args: &[&str]) -> Output {
    Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn ok(bin: &str, args: &[&str]) -> String {
    let o = run(bin, args);
    assert!(
        o.status.success(),
        "{bin} {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

/// The test log, signed in-process.
fn log() -> LogSigner {
    LogSigner::new(ORIGIN, Box::new(SeedSigner::new(&[11; 32])), &[12; 32]).unwrap()
}

fn leaves(n: usize) -> Vec<Hash> {
    (0..n)
        .map(|i| leaf_hash(format!("e{i}").as_bytes()))
        .collect()
}

fn signed(n: usize) -> String {
    log()
        .sign(n as u64, c2sp::merkle_root(&leaves(n)), 1)
        .unwrap()
}

/// A witness directory with the test log configured. Returns its vkeys.
fn witness_dir(d: &Path) -> Vec<Vkey> {
    let w = d.join("w");
    let w = w.to_str().unwrap();
    let vk = ok(
        WITNESS,
        &["c2sp-init", "--dir", w, "--name", "witness.example/t"],
    );
    let mut args = vec!["c2sp-add-log", "--dir", w];
    let lk: Vec<String> = log().vkeys().iter().map(Vkey::encode).collect();
    args.extend(lk.iter().map(String::as_str));
    ok(WITNESS, &args);
    vk.lines().map(|l| Vkey::parse(l).unwrap()).collect()
}

/// A running `mnz-witness c2sp-serve`, killed on drop.
struct Server {
    child: Child,
    addr: String,
}

impl Server {
    fn start(dir: &Path, prefix: &str) -> Server {
        Self::start_with(dir, prefix, &[])
    }

    fn start_with(dir: &Path, prefix: &str, extra: &[&str]) -> Server {
        let w = dir.join("w");
        let mut args = vec![
            "c2sp-serve",
            "--dir",
            w.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
        ];
        if !prefix.is_empty() {
            args.extend(["--prefix", prefix]);
        }
        args.extend(extra);
        let mut child = Command::new(WITNESS)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut err = BufReader::new(child.stderr.take().unwrap());
        let mut first = String::new();
        err.read_line(&mut first).unwrap();
        let addr = first
            .split("://")
            .nth(1)
            .and_then(|r| r.split(['/', ' ']).next())
            .unwrap_or_else(|| panic!("no address in {first:?}"))
            .to_string();
        // keep draining the log so the server never blocks on a full pipe
        std::thread::spawn(move || {
            let mut sink = String::new();
            let _ = err.read_to_string(&mut sink);
        });
        Server { child, addr }
    }

    fn url(&self, prefix: &str) -> String {
        format!("http://{}{prefix}", self.addr)
    }

    /// Send raw bytes on a fresh connection, read one response.
    fn raw(&self, bytes: &[u8]) -> Response {
        let mut s = TcpStream::connect(&self.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.write_all(bytes).unwrap();
        read_response(&mut BufReader::new(s)).unwrap()
    }

    fn post(&self, path: &str, body: &[u8]) -> Response {
        let mut b = format!(
            "POST {path} HTTP/1.1\r\nHost: w\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        b.extend_from_slice(body);
        self.raw(&b)
    }

    fn add(&self, old: u64, proof: Vec<Hash>, note: &str) -> Response {
        let body = AddCheckpoint {
            old_size: old,
            proof,
            checkpoint: note.as_bytes().to_vec(),
        }
        .encode();
        self.post("/add-checkpoint", &body)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn every_status_code_of_the_spec_over_http() {
    let d = tmp("status");
    let wk = witness_dir(&d);
    let srv = Server::start(&d, "");
    // 200: first contact, and the cosignature lines verify
    let c5 = signed(5);
    let r = srv.add(0, vec![], &c5);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let (_, v) = cosigned_note(&c5, &r.body, &wk).unwrap();
    assert_eq!(v.len(), 2);
    // 409 with the size, as text/x.tlog.size
    let c9 = signed(9);
    let r = srv.add(0, vec![], &c9);
    assert_eq!(r.status, 409);
    assert_eq!(r.content_type.as_deref(), Some("text/x.tlog.size"));
    assert_eq!(r.body, b"5\n");
    // 422: no proof, a wrong proof; then 200 with the right one
    assert_eq!(srv.add(5, vec![], &c9).status, 422);
    let mut p = c2sp::consistency_proof(&leaves(9), 5);
    p[0][31] ^= 1;
    assert_eq!(srv.add(5, p, &c9).status, 422);
    let r = srv.add(5, c2sp::consistency_proof(&leaves(9), 5), &c9);
    assert_eq!(r.status, 200);
    // 400: old size above the checkpoint size, garbage
    assert_eq!(srv.add(10, vec![], &c9).status, 400);
    assert_eq!(srv.post("/add-checkpoint", b"old x\n\n").status, 400);
    // 403: the log's origin, an impostor's keys
    let imp = LogSigner::new(ORIGIN, Box::new(SeedSigner::new(&[66; 32])), &[67; 32]).unwrap();
    let forged = imp.sign(20, c2sp::merkle_root(&leaves(20)), 1).unwrap();
    assert_eq!(
        srv.add(9, c2sp::consistency_proof(&leaves(20), 9), &forged)
            .status,
        403
    );
    // 404: a log the witness does not know
    let other = LogSigner::new(
        "other.example/log",
        Box::new(SeedSigner::new(&[11; 32])),
        &[12; 32],
    )
    .unwrap()
    .sign(1, c2sp::merkle_root(&leaves(1)), 1)
    .unwrap();
    assert_eq!(srv.add(0, vec![], &other).status, 404);
    // the monitoring endpoint: the latest cosigned checkpoint, all 4 sigs
    let get = |path: &str| {
        srv.raw(format!("GET {path} HTTP/1.1\r\nHost: w\r\nConnection: close\r\n\r\n").as_bytes())
    };
    let r = get(&format!("/{}/checkpoint", origin_hash(ORIGIN)));
    assert_eq!(r.status, 200);
    let mut all = log().vkeys().to_vec();
    all.extend(wk.clone());
    let (cp, v) = c2sp::open_checkpoint(&r.body, &all).unwrap();
    assert_eq!((cp.size, v.len()), (9, 4));
    assert_eq!(
        get(&format!("/{}/checkpoint", origin_hash("other.example/log"))).status,
        404
    );
    assert_eq!(get("/add-checkpoint").status, 405);
    assert_eq!(get("/sign-subtree").status, 404);
    // HTTP-level refusals
    let r = srv.raw(
        b"POST /add-checkpoint HTTP/1.1\r\nHost: w\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    );
    assert_eq!(r.status, 501);
    let r = srv.raw(
        b"POST /add-checkpoint HTTP/1.1\r\nHost: w\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
    );
    assert_eq!(r.status, 400);
    let r = srv.raw(
        format!(
            "POST /add-checkpoint HTTP/1.1\r\nHost: w\r\nContent-Length: {}\r\n\r\n",
            1 << 20
        )
        .as_bytes(),
    );
    assert_eq!(r.status, 413);
    // keep-alive: two requests on one connection
    let mut s = TcpStream::connect(&srv.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut rd = BufReader::new(s.try_clone().unwrap());
    for _ in 0..2 {
        s.write_all(b"GET /nope HTTP/1.1\r\nHost: w\r\n\r\n")
            .unwrap();
        assert_eq!(read_response(&mut rd).unwrap().status, 404);
    }
    // nothing above moved the witness past 9
    assert_eq!(srv.add(0, vec![], &c9).body, b"9\n");
}

#[test]
fn a_log_gets_cosigned_through_the_cli_and_the_result_verifies() {
    let d = tmp("cli");
    let wk = witness_dir(&d);
    let vk_file = d.join("witness.vkeys");
    fs::write(
        &vk_file,
        wk.iter().map(|k| k.encode() + "\n").collect::<String>(),
    )
    .unwrap();
    // a real store with a C2SP identity
    let s = d.join("s");
    let s = s.to_str().unwrap();
    ok(LEDGER, &["init", "--store", s]);
    let log_vk = ok(
        LEDGER,
        &["c2sp-init", "--store", s, "--origin", "store.example/log"],
    );
    let w = d.join("w");
    let mut args = vec!["c2sp-add-log", "--dir", w.to_str().unwrap()];
    args.extend(log_vk.lines());
    ok(WITNESS, &args);
    let srv = Server::start(&d, "/witness");
    let append = |from: u64, to: u64, every: &str| {
        let ev: String = (from..to)
            .map(|i| {
                format!(
                    "{{\"version\":1,\"tenant_id\":\"t\",\"host_id\":\"h\",\"seq_no\":{i},\
                     \"agent_time\":{i},\"type\":\"x\",\"severity\":\"info\",\"payload\":\"p{i}\"}}\n"
                )
            })
            .collect();
        let mut c = Command::new(LEDGER)
            .args(["append", "--store", s, "--checkpoint-every", every])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(ev.as_bytes()).unwrap();
        assert!(c.wait().unwrap().success());
    };
    let submit = |url: &str| {
        run(
            LEDGER,
            &[
                "c2sp-witness",
                "--store",
                s,
                "--url",
                url,
                "--witness-vkeys",
                vk_file.to_str().unwrap(),
            ],
        )
    };
    let url = srv.url("/witness");
    append(0, 7, "7");
    let o = submit(&url);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // the log grows: the client meets a 409 and proves consistency
    append(7, 40, "33");
    let o = submit(&url);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let cosigned = d.join("cosigned");
    fs::write(&cosigned, &o.stdout).unwrap();
    let mut v = vec!["c2sp".to_string(), cosigned.to_str().unwrap().to_string()];
    for k in log_vk.lines().chain(
        wk.iter()
            .map(Vkey::encode)
            .collect::<Vec<_>>()
            .iter()
            .map(String::as_str),
    ) {
        v.extend(["--vkey".to_string(), k.to_string()]);
    }
    v.extend(["--quorum".to_string(), "2".to_string()]);
    let verify = |v: &[String]| run(VERIFY, &v.iter().map(String::as_str).collect::<Vec<_>>());
    let o = verify(&v);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // without the witness's signatures the log's own two keys are one party
    let alone = d.join("alone");
    fs::write(
        &alone,
        ok(LEDGER, &["c2sp-checkpoint", "--store", s]).as_bytes(),
    )
    .unwrap();
    let mut a = v.clone();
    a[1] = alone.to_str().unwrap().to_string();
    let o = verify(&a);
    let said = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{said}");
    assert!(said.contains("1 of the required 2 parties"), "{said}");
    // a party whose second signature is missing has not signed in full
    let text = fs::read_to_string(&cosigned).unwrap();
    let last = text.trim_end().rfind('\n').unwrap();
    fs::write(&alone, &text[..last + 1]).unwrap();
    assert_eq!(verify(&a).status.code(), Some(1));
    // nor can witnesses stand in for the log itself
    let (body, sigs) = text.split_once("\n\n").unwrap();
    let wits: String = sigs
        .lines()
        .filter(|l| !l.contains(" store.example/log "))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(&alone, format!("{body}\n\n{wits}")).unwrap();
    let n = a.len();
    a[n - 1] = "1".into();
    let o = verify(&a);
    let said = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{said}");
    assert!(said.contains("the log itself"), "{said}");
    // a checkpoint of another log, cosigned by the same witness, is not one
    // of this log: the note does not choose which log was asked for
    let foreign = Vkey::new("other.example/log", c2sp::SIG_ED25519, &[7; 32]).unwrap();
    let pos = a
        .iter()
        .position(|x| x.starts_with("store.example/log"))
        .unwrap();
    let mut f = a.clone();
    f[pos] = foreign.encode();
    let second = f
        .iter()
        .position(|x| x.starts_with("store.example/log"))
        .unwrap();
    f.drain(second - 1..=second);
    let o = verify(&f);
    let said = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{said}");
    assert!(said.contains("not the log"), "{said}");
    // with witness keys only, --origin says which log is meant
    f.drain(pos - 1..=pos);
    assert_eq!(verify(&f).status.code(), Some(0));
    for (origin, code) in [("store.example/log", 0), ("other.example/log", 1)] {
        let mut f = f.clone();
        f.extend(["--origin".to_string(), origin.to_string()]);
        assert_eq!(verify(&f).status.code(), Some(code), "{origin}");
    }
    // four keys of two parties cannot make a quorum of three
    v[n - 1] = "3".into();
    assert_eq!(verify(&v).status.code(), Some(2));
    // the wrong prefix, a key the witness does not hold, a dead witness
    let o = submit(&srv.url(""));
    assert_eq!(o.status.code(), Some(1));
    let bad_vk = d.join("bad.vkeys");
    let other = Vkey::new("witness.example/t", c2sp::COSIG_ED25519, &[7; 32]).unwrap();
    fs::write(&bad_vk, other.encode() + "\n").unwrap();
    let o = run(
        LEDGER,
        &[
            "c2sp-witness",
            "--store",
            s,
            "--url",
            &url,
            "--witness-vkeys",
            bad_vk.to_str().unwrap(),
        ],
    );
    assert_eq!(o.status.code(), Some(1));
    drop(srv);
    let o = submit(&url);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("NOT COSIGNED"));
}

#[test]
fn concurrent_submissions_are_atomic() {
    let d = tmp("race");
    witness_dir(&d);
    let srv = Server::start(&d, "");
    // 16 clients race to be first with the same checkpoint: exactly one
    // wins, the others see the size it recorded
    let c8 = signed(8);
    let codes: Vec<u16> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..16)
            .map(|_| sc.spawn(|| srv.add(0, vec![], &c8).status))
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(codes.iter().filter(|&&c| c == 200).count(), 1, "{codes:?}");
    assert_eq!(codes.iter().filter(|&&c| c == 409).count(), 15, "{codes:?}");
    // two growths from 8 race: one wins; the loser's old size is stale, so
    // the witness never moves back to the smaller tree
    for round in 0..5 {
        let base = srv.add(0, vec![], &c8).body;
        let base: u64 = String::from_utf8(base).unwrap().trim().parse().unwrap();
        let (a, b) = (base as usize + 3 + round, base as usize + 9 + round);
        let (na, nb) = (signed(a), signed(b));
        let (pa, pb) = (
            c2sp::consistency_proof(&leaves(a), base as usize),
            c2sp::consistency_proof(&leaves(b), base as usize),
        );
        let (ra, rb) = std::thread::scope(|sc| {
            let ha = sc.spawn(|| srv.add(base, pa.clone(), &na).status);
            let hb = sc.spawn(|| srv.add(base, pb.clone(), &nb).status);
            (ha.join().unwrap(), hb.join().unwrap())
        });
        assert_eq!(
            [ra, rb].iter().filter(|&&c| c == 200).count(),
            1,
            "{ra} {rb}"
        );
        let now = srv.add(0, vec![], &c8).body;
        let won = if ra == 200 { a } else { b };
        assert_eq!(now, format!("{won}\n").into_bytes());
    }
}

#[test]
fn state_survives_restarts_and_tampering_stops_the_witness() {
    let d = tmp("restart");
    witness_dir(&d);
    {
        let srv = Server::start(&d, "");
        assert_eq!(srv.add(0, vec![], &signed(6)).status, 200);
        // a second server on the same directory is refused
        let o = run(
            WITNESS,
            &[
                "c2sp-serve",
                "--dir",
                d.join("w").to_str().unwrap(),
                "--listen",
                "127.0.0.1:0",
            ],
        );
        assert_eq!(o.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&o.stderr).contains("in use"));
    }
    {
        let srv = Server::start(&d, "");
        assert_eq!(srv.add(0, vec![], &signed(6)).body, b"6\n");
    }
    // the state file replaced by the bare log checkpoint (no witness
    // cosignature): a rollback attempt. The witness refuses to start.
    let head = d.join("w/c2sp-heads").join(origin_hash(ORIGIN));
    fs::write(&head, signed(2)).unwrap();
    let o = run(
        WITNESS,
        &[
            "c2sp-serve",
            "--dir",
            d.join("w").to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
        ],
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("cosignature"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn witness_cli_refuses_misuse() {
    let d = tmp("misuse");
    let w = d.join("w");
    let w = w.to_str().unwrap();
    assert_eq!(
        run(WITNESS, &["c2sp-init", "--dir", w, "--name", "bad name"])
            .status
            .code(),
        Some(1)
    );
    ok(WITNESS, &["c2sp-init", "--dir", w, "--name", "w.example/w"]);
    // keys are never overwritten
    assert_eq!(
        run(WITNESS, &["c2sp-init", "--dir", w, "--name", "w.example/w"])
            .status
            .code(),
        Some(1)
    );
    // no logs yet: nothing to serve
    assert_eq!(
        run(
            WITNESS,
            &["c2sp-serve", "--dir", w, "--listen", "127.0.0.1:0"]
        )
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        run(WITNESS, &["c2sp-add-log", "--dir", w, "not-a-vkey"])
            .status
            .code(),
        Some(2)
    );
    // the witness's own key as a log key
    let own = ok(WITNESS, &["c2sp-vkeys", "--dir", w]);
    let own = own.lines().next().unwrap();
    assert_eq!(
        run(WITNESS, &["c2sp-add-log", "--dir", w, own])
            .status
            .code(),
        Some(1)
    );
    let lk = log().vkeys()[0].encode();
    ok(WITNESS, &["c2sp-add-log", "--dir", w, &lk]);
    // the same key twice
    assert_eq!(
        run(WITNESS, &["c2sp-add-log", "--dir", w, &lk])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        run(
            WITNESS,
            &[
                "c2sp-serve",
                "--dir",
                w,
                "--listen",
                "127.0.0.1:0",
                "--prefix",
                "nope"
            ]
        )
        .status
        .code(),
        Some(2)
    );
}

/// A CA and a server certificate for localhost from it, in `d`: ca.pem,
/// server.pem, server-key.pem.
#[cfg(feature = "net")]
fn tls_files(d: &Path, ca_name: &str) {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    };
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    p.distinguished_name.push(DnType::CommonName, ca_name);
    let ca = p.self_signed(&key).unwrap();
    fs::write(d.join("ca.pem"), ca.pem()).unwrap();
    let issuer = Issuer::new(p, key);
    let skey = KeyPair::generate().unwrap();
    let sp = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let sc = sp.signed_by(&skey, &issuer).unwrap();
    fs::write(d.join("server.pem"), sc.pem()).unwrap();
    fs::write(d.join("server-key.pem"), skey.serialize_pem()).unwrap();
    // a key others can read is refused, as for every secret
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(d.join("server-key.pem"), fs::Permissions::from_mode(0o600)).unwrap();
}

/// `c2sp-serve --tls-*` serves the protocol over TLS 1.3, and
/// `c2sp-witness` gets a checkpoint cosigned through it, checking the
/// witness's certificate against the CA it is given.
#[cfg(feature = "net")]
#[test]
fn the_witness_serves_and_the_log_submits_over_tls() {
    let d = tmp("tls");
    let wk = witness_dir(&d);
    let vk_file = d.join("witness.vkeys");
    fs::write(
        &vk_file,
        wk.iter().map(|k| k.encode() + "\n").collect::<String>(),
    )
    .unwrap();
    let s = d.join("s");
    let s = s.to_str().unwrap();
    ok(LEDGER, &["init", "--store", s]);
    let log_vk = ok(
        LEDGER,
        &["c2sp-init", "--store", s, "--origin", "store.example/tls"],
    );
    let w = d.join("w");
    let mut args = vec!["c2sp-add-log", "--dir", w.to_str().unwrap()];
    args.extend(log_vk.lines());
    ok(WITNESS, &args);
    let ev: String = (0..3)
        .map(|i| {
            format!(
                "{{\"version\":1,\"tenant_id\":\"t\",\"host_id\":\"h\",\"seq_no\":{i},\
                 \"agent_time\":{i},\"type\":\"x\",\"severity\":\"info\",\"payload\":\"p{i}\"}}\n"
            )
        })
        .collect();
    let mut c = Command::new(LEDGER)
        .args(["append", "--store", s, "--checkpoint-every", "3"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(ev.as_bytes()).unwrap();
    assert!(c.wait().unwrap().success());
    tls_files(&d, "witness test CA");
    let other = d.join("other");
    fs::create_dir_all(&other).unwrap();
    tls_files(&other, "another CA");
    let (cert, key) = (d.join("server.pem"), d.join("server-key.pem"));
    // one of the pair alone: refused at once, never served without TLS
    let mut half = Command::new(WITNESS)
        .args([
            "c2sp-serve",
            "--dir",
            w.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--tls-cert",
            cert.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let code = loop {
        if let Some(st) = half.try_wait().unwrap() {
            break st.code();
        }
        if std::time::Instant::now() > until {
            let _ = half.kill();
            let _ = half.wait();
            panic!("--tls-cert alone was not refused: the witness is serving");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(code, Some(2));
    let srv = Server::start_with(
        &d,
        "/w",
        &[
            "--tls-cert",
            cert.to_str().unwrap(),
            "--tls-key",
            key.to_str().unwrap(),
        ],
    );
    let port = srv.addr.rsplit(':').next().unwrap().to_string();
    let submit = |url: &str, ca: Option<&Path>| {
        let mut a = vec![
            "c2sp-witness".to_string(),
            "--store".into(),
            s.into(),
            "--url".into(),
            url.into(),
            "--witness-vkeys".into(),
            vk_file.to_str().unwrap().into(),
            "--timeout".into(),
            "10".into(),
        ];
        if let Some(c) = ca {
            a.extend(["--ca".into(), c.to_str().unwrap().into()]);
        }
        run(LEDGER, &a.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let https = format!("https://localhost:{port}/w");
    let o = submit(&https, Some(&d.join("ca.pem")));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("store.example/tls"));
    // a certificate from a CA it was not given: no cosignature
    let o = submit(&https, Some(&other.join("ca.pem")));
    assert_eq!(
        o.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // https without a CA, or a CA for plain http: usage errors
    assert_eq!(submit(&https, None).status.code(), Some(2));
    let http = format!("http://localhost:{port}/w");
    assert_eq!(
        submit(&http, Some(&d.join("ca.pem"))).status.code(),
        Some(2)
    );
    // plain HTTP to the TLS port gets no answer it can use
    assert_eq!(submit(&http, None).status.code(), Some(1));
    // a client that connects and says nothing, not even its TLS hello, is
    // cut off at the deadline (10 s): it does not hold a connection slot
    let mut idle = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    idle.set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    let started = std::time::Instant::now();
    let got = std::io::Read::read(&mut idle, &mut [0u8; 16]);
    assert!(
        matches!(got, Ok(0))
            || got
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset),
        "{got:?} after {:?}",
        started.elapsed()
    );
    let _ = fs::remove_dir_all(&d);
}

/// `c2sp-serve` on `d/w` must refuse to start: its message.
fn refused_to_start(d: &Path) -> String {
    let mut child = Command::new(WITNESS)
        .args([
            "c2sp-serve",
            "--dir",
            d.join("w").to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut err)
        .unwrap();
    if err.contains("://") {
        let _ = child.kill();
        let _ = child.wait();
        panic!("the witness started: {err}");
    }
    assert_eq!(child.wait().unwrap().code(), Some(2), "{err}");
    err
}

fn heads(d: &Path) -> PathBuf {
    d.join("w/c2sp-heads")
}

#[test]
fn a_witness_that_lost_a_logs_head_refuses_to_start() {
    let d = tmp("lost-head");
    witness_dir(&d);
    {
        let srv = Server::start(&d, "");
        assert_eq!(srv.add(0, vec![], &signed(6)).status, 200);
    }
    let head = heads(&d).join(origin_hash(ORIGIN));
    let kept = fs::read(&head).unwrap();
    fs::remove_file(&head).unwrap();
    // it would take the log as new and cosign a rewritten tree from size 0
    let err = refused_to_start(&d);
    assert!(err.contains(ORIGIN), "{err}");
    assert!(err.contains("no record"), "{err}");
    assert!(err.contains("c2sp-init"), "{err}");
    // the whole folder of heads gone: the same
    fs::remove_dir_all(heads(&d)).unwrap();
    fs::create_dir(heads(&d)).unwrap();
    assert!(refused_to_start(&d).contains("no record"));
    // the head put back from a backup: it starts again, and knows size 6
    fs::write(&head, kept).unwrap();
    let srv = Server::start(&d, "");
    assert_eq!(srv.add(0, vec![], &signed(6)).body, b"6\n");
}

#[test]
fn a_log_listed_by_hand_must_be_added_with_c2sp_add_log() {
    let d = tmp("by-hand");
    let w = d.join("w");
    ok(
        WITNESS,
        &[
            "c2sp-init",
            "--dir",
            w.to_str().unwrap(),
            "--name",
            "w.example/h",
        ],
    );
    let list = w.join("c2sp-logs");
    let empty = fs::read_to_string(&list).unwrap();
    let mut text = empty.clone();
    for k in log().vkeys() {
        text.push_str(&k.encode());
        text.push('\n');
    }
    // as a witness made by v0.1.1 holds a log it never cosigned, too
    fs::write(&list, &text).unwrap();
    let err = refused_to_start(&d);
    assert!(err.contains("c2sp-add-log"), "{err}");
    fs::write(&list, &empty).unwrap();
    let mut args = vec!["c2sp-add-log", "--dir", w.to_str().unwrap()];
    let lk: Vec<String> = log().vkeys().iter().map(Vkey::encode).collect();
    args.extend(lk.iter().map(String::as_str));
    ok(WITNESS, &args);
    let srv = Server::start(&d, "");
    assert_eq!(srv.add(0, vec![], &signed(6)).status, 200);
}

#[test]
fn a_new_key_for_a_cosigned_log_does_not_make_the_log_new() {
    let d = tmp("new-key");
    let w = d.join("w");
    let w = w.to_str().unwrap();
    ok(WITNESS, &["c2sp-init", "--dir", w, "--name", "w.example/k"]);
    let [ed, ml] = log().vkeys();
    ok(WITNESS, &["c2sp-add-log", "--dir", w, &ed.encode()]);
    {
        let srv = Server::start(&d, "");
        assert_eq!(srv.add(0, vec![], &signed(6)).status, 200);
    }
    // the head lost first, then a key added: the log is not new
    let head = heads(&d).join(origin_hash(ORIGIN));
    let kept = fs::read(&head).unwrap();
    fs::remove_file(&head).unwrap();
    ok(WITNESS, &["c2sp-add-log", "--dir", w, &ml.encode()]);
    assert!(refused_to_start(&d).contains("no record"));
    // taken off the list by hand and added again while its head is there:
    // not new either
    fs::write(&head, &kept).unwrap();
    let list = d.join("w/c2sp-logs");
    let text = fs::read_to_string(&list).unwrap();
    let bare: String = text
        .lines()
        .filter(|l| l.starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(&list, bare).unwrap();
    ok(
        WITNESS,
        &["c2sp-add-log", "--dir", w, &ed.encode(), &ml.encode()],
    );
    fs::remove_file(&head).unwrap();
    assert!(refused_to_start(&d).contains("no record"));
}

#[test]
fn the_first_cosignature_waits_until_the_log_is_no_longer_marked_new() {
    let d = tmp("marker");
    witness_dir(&d);
    // a marker that cannot be removed: nothing is cosigned or recorded
    let marker = heads(&d).join(format!("{}.never-cosigned", origin_hash(ORIGIN)));
    assert!(marker.exists());
    fs::remove_file(&marker).unwrap();
    fs::create_dir_all(marker.join("stuck")).unwrap();
    let srv = Server::start(&d, "");
    assert_eq!(srv.add(0, vec![], &signed(6)).status, 500);
    assert!(!heads(&d).join(origin_hash(ORIGIN)).exists());
    drop(srv);
    // the marker gone after the first cosignature
    fs::remove_dir_all(&marker).unwrap();
    fs::write(&marker, b"").unwrap();
    let srv = Server::start(&d, "");
    assert_eq!(srv.add(0, vec![], &signed(6)).status, 200);
    assert!(!marker.exists());
    assert!(heads(&d).join(origin_hash(ORIGIN)).exists());
}
