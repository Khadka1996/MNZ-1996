//! mnz-gossip — witness gossip over mutual TLS (MNZ-1996-SHIELD).
//!
//!   mnz-gossip serve-head   --dir WITNESS-DIR --listen ADDR TLS [SERVER-OPTIONS]
//!   mnz-gossip serve-proofs --store LOG-DIR   --listen ADDR TLS [SERVER-OPTIONS]
//!   mnz-gossip sync --dir WITNESS-DIR --peer HOST:PORT --peer-name NAME
//!                   --log HOST:PORT --log-name NAME TLS [--timeout SECS] [--every SECS]
//!
//!   TLS            = --ca CA.pem --cert CERT.pem --key KEY.pem
//!   SERVER-OPTIONS = [--crl CRL.pem] [--max-conns N] [--max-cert-days N] [--reload-interval SECS]
//!
//! serve-head serves the witness's latest signed head (DIR/head.json, which
//! `mnz-witness` rewrites after every accepted checkpoint); it never opens
//! the witness's key or state. serve-proofs serves the log's consistency
//! proofs between checkpoints, opening the store read-only (it can run
//! next to `mnz-ingest`); it never serves events.
//!
//! sync fetches the peer's head and compares it with this witness's view.
//! When the log has to prove that one view extends the other, the proof is
//! fetched from the log's proof server. Peers and the log are checked
//! against their certificate names (--peer-name, --log-name).
//!
//! sync exit codes (as `mnz-witness gossip`): 0 = consistent (or advanced:
//! the new cosignature is on stdout, for `mnz-ledger add-cosig`), 3 = LOG
//! MISBEHAVIOUR (evidence on stdout), 5 = SUSPECTED SPLIT VIEW, 1 = invalid
//! head or proof, or refused by a server, 2 = usage, I/O or network error.
//! With --every, sync repeats until it finds misbehaviour or a split view
//! (exit 3 or 5); other failures are reported and retried.

use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use mnz1996_ledger::bundle::Bundle;
use mnz1996_ledger::cli::Args;
use mnz1996_ledger::gossipnet::{fetch, serve, Request, ServeConfig, MAX_RESPONSE};
use mnz1996_ledger::net::{client_config, TlsFiles};
use mnz1996_ledger::store::Store;
use mnz1996_ledger::witness::{Gossip, Witness, WitnessHead, HEAD_FILE};
use serde_json::Value;

const USAGE: &str = "mnz-gossip — witness gossip over mutual TLS

USAGE:
  mnz-gossip serve-head   --dir WITNESS-DIR --listen ADDR TLS [SERVER-OPTIONS]
  mnz-gossip serve-proofs --store LOG-DIR   --listen ADDR TLS [SERVER-OPTIONS]
  mnz-gossip sync --dir WITNESS-DIR --peer HOST:PORT --peer-name NAME
                  --log HOST:PORT --log-name NAME TLS [--timeout SECS] [--every SECS]

  TLS            = --ca CA.pem --cert CERT.pem --key KEY.pem
  SERVER-OPTIONS = [--crl CRL.pem] [--max-conns N] [--max-cert-days N] [--reload-interval SECS]
";

fn die(code: i32, msg: impl std::fmt::Display) -> ! {
    eprintln!("mnz-gossip: {msg}");
    exit(code)
}

fn main() {
    // args_os: non-UTF-8 arguments are a clean error, never a panic. The
    // program path (argv[0]) is skipped; the rest are plain data.
    let argv = std::env::args_os().collect(); // nosemgrep
    let a = Args::parse(
        argv,
        &[
            "dir",
            "store",
            "listen",
            "ca",
            "cert",
            "key",
            "crl",
            "max-conns",
            "max-cert-days",
            "reload-interval",
            "peer",
            "peer-name",
            "log",
            "log-name",
            "timeout",
            "every",
        ],
        &[],
    )
    .unwrap_or_else(|e| die(2, format!("{e}\n\n{USAGE}")));
    let req = |n: &str| {
        a.req(n)
            .unwrap_or_else(|e| die(2, format!("{e}\n\n{USAGE}")))
            .to_string()
    };
    let num = |n: &str| a.u64_opt(n).unwrap_or_else(|e| die(2, e));
    let server = |default_conns: usize| {
        let d = ServeConfig::default();
        let cfg = ServeConfig {
            max_conns: num("max-conns").map_or(default_conns, |v| v.max(1) as usize),
            max_cert_validity: match num("max-cert-days") {
                None => d.max_cert_validity,
                Some(0) => None,
                Some(days) => Some(Duration::from_secs(
                    days.checked_mul(86_400)
                        .unwrap_or_else(|| die(2, "--max-cert-days is too large")),
                )),
            },
            reload_interval: num("reload-interval")
                .map_or(d.reload_interval, |v| Duration::from_secs(v.max(1))),
            ..d
        };
        let files = TlsFiles {
            ca: req("ca").into(),
            cert: req("cert").into(),
            key: req("key").into(),
            crl: a.get("crl").map(Into::into),
        };
        (cfg, files)
    };
    let log = |m: &str| eprintln!("mnz-gossip: {m}");
    match a.command.as_str() {
        "serve-head" => {
            let dir = PathBuf::from(req("dir"));
            // fail now, not on the first request, if this is not a witness
            if !dir.join("config.json").is_file() {
                die(2, format!("{} is not a witness directory", dir.display()));
            }
            let (cfg, files) = server(ServeConfig::default().max_conns);
            serve(
                &req("listen"),
                files,
                cfg,
                None,
                move |r| head(&dir, r),
                log,
            )
            .unwrap_or_else(|e| die(2, e));
        }
        "serve-proofs" => {
            let store = PathBuf::from(req("store"));
            let open = Store::open(&store, false).unwrap_or_else(|e| die(2, e));
            let open = Mutex::new(Some(open));
            // requests are answered one at a time: keep the default low
            let (cfg, files) = server(4);
            serve(
                &req("listen"),
                files,
                cfg,
                None,
                move |r| proof(&store, &open, r),
                log,
            )
            .unwrap_or_else(|e| die(2, e));
        }
        "sync" => {
            let tls = client_config(
                Path::new(&req("ca")),
                Path::new(&req("cert")),
                Path::new(&req("key")),
            )
            .unwrap_or_else(|e| die(2, e));
            let s = Sync {
                dir: PathBuf::from(req("dir")),
                peer: (req("peer"), req("peer-name")),
                log: (req("log"), req("log-name")),
                tls,
                timeout: Duration::from_secs(num("timeout").unwrap_or(30).max(1)),
            };
            match num("every") {
                None => {
                    let (code, msg) = s.once();
                    eprintln!("mnz-gossip: {msg}");
                    exit(code);
                }
                Some(every) => loop {
                    let (code, msg) = s.once();
                    eprintln!("mnz-gossip: {msg}");
                    if code == 3 || code == 5 {
                        exit(code);
                    }
                    std::thread::sleep(Duration::from_secs(every.max(1)));
                },
            }
        }
        "" | "help" => {
            eprint!("{USAGE}");
            exit(2);
        }
        other => die(2, format!("unknown command '{other}'\n\n{USAGE}")),
    }
}

/// serve-head: the published head, checked to be one before it is served.
fn head(dir: &Path, r: &Request) -> Result<Value, String> {
    if *r != (Request::Head {}) {
        return Err("this server serves a witness head only".into());
    }
    let path = dir.join(HEAD_FILE);
    let meta = std::fs::metadata(&path).map_err(|_| {
        "no head published yet (the witness has accepted no checkpoint)".to_string()
    })?;
    if meta.len() > MAX_RESPONSE as u64 {
        return Err("the published head is too large".into());
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("head: {e}"))?;
    let h: WitnessHead = serde_json::from_str(&text).map_err(|e| format!("head: {e}"))?;
    serde_json::to_value(h).map_err(|e| e.to_string())
}

/// serve-proofs: a checkpoint with a consistency proof, never an event. The
/// store stays open, so a request costs what was logged since the last one,
/// however large the log is.
fn proof(store: &Path, open: &Mutex<Option<Store>>, r: &Request) -> Result<Value, String> {
    let Request::Prove { counter, from_size } = *r else {
        return Err("this server serves consistency proofs only".into());
    };
    let mut open = open.lock().unwrap_or_else(PoisonError::into_inner);
    // taken out while it is brought up to date: never left half done
    let s = match open.take().map(|mut s| s.refresh().map(|()| s)) {
        Some(Ok(s)) => s,
        _ => Store::open(store, false)?,
    };
    let s = open.insert(s);
    let b = s.prove(Some(counter), None, Some(from_size))?;
    serde_json::from_str(&b.to_json()).map_err(|e| e.to_string())
}

struct Sync {
    dir: PathBuf,
    peer: (String, String),
    log: (String, String),
    tls: Arc<rustls::ClientConfig>,
    timeout: Duration,
}

impl Sync {
    fn get(&self, (addr, name): &(String, String), r: &Request) -> Result<Value, (i32, String)> {
        fetch(addr, name, self.tls.clone(), r, self.timeout).map_err(|e| {
            // a server that answered and refused is 1; no answer at all is 2
            let code = if e.contains(" refused: ") { 1 } else { 2 };
            (code, e)
        })
    }

    /// One round. Returns (exit code, message); evidence and cosignatures
    /// go to stdout.
    fn once(&self) -> (i32, String) {
        match self.round() {
            Ok(m) => (0, m),
            Err(e) => e,
        }
    }

    fn round(&self) -> Result<String, (i32, String)> {
        let peer: WitnessHead = serde_json::from_value(self.get(&self.peer, &Request::Head {})?)
            .map_err(|e| (1, format!("invalid head from {}: {e}", self.peer.0)))?;
        let mut w = Witness::open(&self.dir).map_err(|e| (2, e))?;
        let mut outcome = w.gossip(&peer, None).map_err(|e| (1, e))?;
        if let Gossip::NeedProof { counter, from_size } = outcome {
            let v = self.get(&self.log, &Request::Prove { counter, from_size })?;
            let b: Bundle = serde_json::from_value(v)
                .map_err(|e| (1, format!("invalid proof from {}: {e}", self.log.0)))?;
            outcome = w.gossip(&peer, Some(&b)).map_err(|e| (1, e))?;
        }
        let peer_name = &self.peer.1;
        match outcome {
            Gossip::Consistent(m) => Ok(format!("{peer_name}: consistent: {m}")),
            Gossip::Advanced(c) => {
                println!("{}", serde_json::to_string(&c).unwrap_or_default());
                Ok(format!(
                    "{peer_name}: consistent: advanced to its checkpoint {} and countersigned it (cosignature on stdout)",
                    c.counter
                ))
            }
            Gossip::NeedProof { .. } => Err((1, "the log's proof did not settle it".into())),
            Gossip::Misbehaviour(ev) => {
                println!("{}", serde_json::to_string_pretty(&*ev).unwrap_or_default());
                Err((
                    3,
                    format!(
                        "LOG MISBEHAVIOUR seen through {peer_name}: {} — evidence on stdout",
                        ev.kind
                    ),
                ))
            }
            Gossip::SuspectedSplitView(r) => {
                Err((5, format!("SUSPECTED SPLIT VIEW with {peer_name}: {r}")))
            }
        }
    }
}
