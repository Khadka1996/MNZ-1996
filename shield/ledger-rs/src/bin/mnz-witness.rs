//! mnz-witness — independent checkpoint witness (MNZ-1996-SHIELD).
//!
//!   mnz-witness init     --dir DIR --log-key-id HEX [--mldsa44] [--pkcs11-module LIB --pkcs11-token LABEL --pkcs11-key LABEL]
//!   mnz-witness add-mldsa44 --dir DIR
//!   mnz-witness pubkey   --dir DIR
//!   mnz-witness size     --dir DIR          (prints the tree size it holds)
//!   mnz-witness observe  --dir DIR [FILE|-]  (bundle in, cosignature out)
//!   mnz-witness check-evidence [FILE|-]
//!   mnz-witness head     --dir DIR          (signed latest view, for gossip;
//!                                            also written to DIR/head.json, as
//!                                            after every accepted checkpoint)
//!   mnz-witness gossip   --dir DIR --peer HEAD.json [--proof BUNDLE.json]
//!
//! C2SP witness (c2sp.org/tlog-witness), for any C2SP log:
//!   mnz-witness c2sp-init    --dir DIR --name NAME   (prints the witness vkeys)
//!   mnz-witness c2sp-vkeys   --dir DIR
//!   mnz-witness c2sp-add-log --dir DIR VKEY [VKEY ...] (a log's verifier keys)
//!   mnz-witness c2sp-serve   --dir DIR --listen ADDR [--prefix /PATH]
//!                            [--tls-cert CERT.pem --tls-key KEY.pem]
//!     POST /add-checkpoint and GET /<origin hash>/checkpoint, over HTTP,
//!     or HTTPS (TLS 1.3, no client certificates) with --tls-*. Every
//!     response is a signature clients verify; TLS keeps the traffic
//!     private and stops it being changed or cut on the way. State in
//!     DIR/c2sp-heads, written before each response. A listed log with no
//!     record there, not added as new by c2sp-add-log, stops it at start.
//!
//! With `--pkcs11-*` the witness key is generated inside a PKCS#11 token; the
//! PIN comes from `MNZ_PKCS11_PIN_FILE` (mode 0600) or `MNZ_PKCS11_PIN`.
//!
//! With `--mldsa44` (or `add-mldsa44` later) every cosignature carries an
//! ML-DSA-44 (FIPS 204) signature as well, by a key whose seed is kept in
//! DIR/witness.key (also beside a PKCS#11 key: tokens hold no ML-DSA keys
//! yet). The key to give auditors is then `ED25519+MLDSA44` (hex); pinned
//! so, the witness counts only with both signatures. Heads for gossip stay
//! signed with Ed25519 alone.
//!
//! observe exit codes: 0 = countersigned, 1 = refused, 3 = LOG MISBEHAVIOUR
//! (the evidence JSON is printed on stdout), 2 = usage or I/O error.
//! gossip exit codes: 0 = consistent (or advanced: cosignature on stdout),
//! 3 = LOG MISBEHAVIOUR (evidence on stdout), 4 = a proof from the log is
//! needed (the command to get it is printed), 5 = SUSPECTED SPLIT VIEW,
//! 1 = invalid head or proof, 2 = usage or I/O error.

use std::path::Path;
use std::process::exit;

use mnz1996_ledger::bundle::{hash32, to_hex, Bundle};
use mnz1996_ledger::c2sp::Vkey;
use mnz1996_ledger::c2sp_witness::{serve, Service, WitnessDir};
use mnz1996_ledger::cli::Args;
use mnz1996_ledger::witness::{
    check_evidence, Evidence, Gossip, ObserveError, Witness, WitnessHead,
};

const MAX_INPUT: u64 = 16 * 1024 * 1024;

const USAGE: &str = "mnz-witness — independent checkpoint witness

USAGE:
  mnz-witness init     --dir DIR --log-key-id HEX [--mldsa44]
                       [--pkcs11-module LIB --pkcs11-token LABEL --pkcs11-key LABEL]
  mnz-witness add-mldsa44 --dir DIR
  mnz-witness pubkey   --dir DIR
  mnz-witness size     --dir DIR
  mnz-witness observe  --dir DIR [FILE|-]
  mnz-witness check-evidence [FILE|-]
  mnz-witness head     --dir DIR
  mnz-witness gossip   --dir DIR --peer HEAD.json [--proof BUNDLE.json]

  C2SP witness (c2sp.org/tlog-witness):
  mnz-witness c2sp-init    --dir DIR --name NAME
  mnz-witness c2sp-vkeys   --dir DIR
  mnz-witness c2sp-add-log --dir DIR VKEY [VKEY ...]
  mnz-witness c2sp-serve   --dir DIR --listen ADDR [--prefix /PATH]
                           [--tls-cert CERT.pem --tls-key KEY.pem]
";

#[cfg(feature = "net")]
type TlsConfig = std::sync::Arc<rustls::ServerConfig>;
#[cfg(not(feature = "net"))]
type TlsConfig = std::convert::Infallible;

/// The TLS 1.3 server configuration for `c2sp-serve --tls-*`.
#[cfg(feature = "net")]
fn tls_config(cert: &str, key: &str) -> TlsConfig {
    mnz1996_ledger::net::https_server_config(Path::new(cert), Path::new(key))
        .unwrap_or_else(|e| die(2, e))
}

#[cfg(feature = "net")]
fn serve_tls_or_die(
    l: std::net::TcpListener,
    svc: std::sync::Arc<Service>,
    t: TlsConfig,
) -> std::io::Result<()> {
    mnz1996_ledger::c2sp_witness::serve_tls(l, svc, t)
}

#[cfg(not(feature = "net"))]
fn serve_tls_or_die(
    _: std::net::TcpListener,
    _: std::sync::Arc<Service>,
    t: TlsConfig,
) -> std::io::Result<()> {
    match t {}
}

fn die(code: i32, msg: impl std::fmt::Display) -> ! {
    eprintln!("mnz-witness: {msg}");
    exit(code)
}

fn read(a: &Args) -> String {
    let src = a.positional.first().map_or("-", String::as_str);
    read_input(src).unwrap_or_else(|e| die(2, e))
}

fn read_input(src: &str) -> Result<String, String> {
    use std::io::Read;
    let reader: Box<dyn Read> = if src == "-" {
        Box::new(std::io::stdin())
    } else {
        Box::new(std::fs::File::open(src).map_err(|e| format!("{src}: {e}"))?)
    };
    let mut buf = Vec::new();
    reader
        .take(MAX_INPUT + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_INPUT {
        return Err(format!("input exceeds {MAX_INPUT} bytes"));
    }
    String::from_utf8(buf).map_err(|_| "input is not valid UTF-8".to_string())
}

fn main() {
    // args_os: non-UTF-8 arguments are a clean error, never a panic. The
    // program path (argv[0]) is skipped; the rest are plain data.
    let argv = std::env::args_os().collect(); // nosemgrep
    let a = Args::parse(
        argv,
        &[
            "dir",
            "log-key-id",
            "peer",
            "proof",
            "pkcs11-module",
            "pkcs11-token",
            "pkcs11-key",
            "name",
            "listen",
            "prefix",
            "tls-cert",
            "tls-key",
        ],
        &["mldsa44"],
    )
    .unwrap_or_else(|e| die(2, format!("{e}\n\n{USAGE}")));
    let dir = || Path::new(a.req("dir").unwrap_or_else(|e| die(2, e))).to_path_buf();
    match a.command.as_str() {
        "init" => {
            let kid = hash32(a.req("log-key-id").unwrap_or_else(|e| die(2, e)))
                .unwrap_or_else(|e| die(2, format!("--log-key-id: {e}")));
            let hsm = match (
                a.get("pkcs11-module"),
                a.get("pkcs11-token"),
                a.get("pkcs11-key"),
            ) {
                (None, None, None) => None,
                (Some(m), Some(t), Some(k)) => Some((m, t, k)),
                _ => die(
                    2,
                    "--pkcs11-module, --pkcs11-token and --pkcs11-key go together",
                ),
            };
            let key = match (a.flag("mldsa44"), hsm) {
                (true, hsm) => Witness::init_hybrid(&dir(), &kid, hsm),
                (false, None) => Witness::init(&dir(), &kid).map(|pk| to_hex(&pk)),
                (false, Some((m, t, k))) => {
                    Witness::init_with_pkcs11(&dir(), &kid, m, t, k).map(|pk| to_hex(&pk))
                }
            }
            .unwrap_or_else(|e| die(2, e));
            println!("{key}");
            eprintln!("witness created; give this public key to auditors");
        }
        "pubkey" => {
            let w = Witness::open(&dir()).unwrap_or_else(|e| die(2, e));
            println!("{}", w.key_string());
        }
        "add-mldsa44" => {
            let mut w = Witness::open(&dir()).unwrap_or_else(|e| die(2, e));
            let key = w.add_mldsa44().unwrap_or_else(|e| die(2, e));
            println!("{key}");
            eprintln!(
                "cosignatures now carry an ML-DSA-44 signature too; give auditors this key \
                 (pinned so, the witness counts only with both signatures)"
            );
        }
        "head" => {
            let w = Witness::open(&dir()).unwrap_or_else(|e| die(2, e));
            let h = w.publish_head().unwrap_or_else(|e| die(1, e));
            println!("{}", serde_json::to_string(&h).unwrap_or_default());
        }
        "gossip" => {
            let peer_text = read_input(a.req("peer").unwrap_or_else(|e| die(2, e)))
                .unwrap_or_else(|e| die(2, e));
            let peer: WitnessHead = serde_json::from_str(&peer_text)
                .unwrap_or_else(|e| die(1, format!("invalid head: {e}")));
            let proof = a.get("proof").map(|p| {
                let t = read_input(p).unwrap_or_else(|e| die(2, e));
                Bundle::from_json(&t)
                    .unwrap_or_else(|e| die(1, format!("invalid proof bundle: {e}")))
            });
            let mut w = Witness::open(&dir()).unwrap_or_else(|e| die(2, e));
            match w.gossip(&peer, proof.as_ref()) {
                Err(e) => die(1, e),
                Ok(Gossip::Consistent(m)) => eprintln!("consistent: {m}"),
                Ok(Gossip::Advanced(c)) => {
                    println!("{}", serde_json::to_string(&c).unwrap_or_default());
                    eprintln!(
                        "consistent: advanced to the peer's checkpoint {} and countersigned it",
                        c.counter
                    );
                }
                Ok(Gossip::NeedProof { counter, from_size }) => {
                    println!(
                        "{}",
                        serde_json::json!({ "counter": counter, "from_size": from_size })
                    );
                    eprintln!(
                        "mnz-witness: a proof from the log is needed:\n  mnz-ledger prove --store LOG --counter {counter} --from-size {from_size}"
                    );
                    drop(w);
                    exit(4);
                }
                Ok(Gossip::Misbehaviour(ev)) => {
                    println!("{}", serde_json::to_string_pretty(&*ev).unwrap_or_default());
                    eprintln!("mnz-witness: LOG MISBEHAVIOUR seen through gossip: {} — evidence on stdout", ev.kind);
                    drop(w);
                    exit(3);
                }
                Ok(Gossip::SuspectedSplitView(r)) => {
                    eprintln!("mnz-witness: SUSPECTED SPLIT VIEW: {r}");
                    drop(w);
                    exit(5);
                }
            }
        }
        "size" => {
            let w = Witness::open(&dir()).unwrap_or_else(|e| die(2, e));
            println!("{}", w.size_root().0);
        }
        "observe" => {
            let text = read(&a);
            let b =
                Bundle::from_json(&text).unwrap_or_else(|e| die(1, format!("invalid bundle: {e}")));
            let mut w = Witness::open(&dir()).unwrap_or_else(|e| die(2, e));
            match w.observe(&b) {
                Ok(c) => {
                    println!("{}", serde_json::to_string(&c).unwrap_or_default());
                    eprintln!(
                        "countersigned checkpoint {} (size {})",
                        c.counter,
                        w.size_root().0
                    );
                }
                Err(ObserveError::Rejected(r)) => die(1, format!("REFUSED: {r}")),
                Err(ObserveError::Misbehaviour(ev)) => {
                    println!("{}", serde_json::to_string_pretty(&*ev).unwrap_or_default());
                    eprintln!(
                        "mnz-witness: LOG MISBEHAVIOUR: {} — evidence on stdout; anyone can check it with `mnz-witness check-evidence`",
                        ev.kind
                    );
                    exit(3);
                }
            }
        }
        "check-evidence" => {
            let text = read(&a);
            let ev: Evidence = serde_json::from_str(&text)
                .unwrap_or_else(|e| die(1, format!("invalid evidence: {e}")));
            match check_evidence(&ev) {
                Ok(kind) => {
                    println!("PROVEN: the log key signed contradictory statements ({kind})")
                }
                Err(e) => die(1, format!("NOT PROVEN: {e}")),
            }
        }
        "c2sp-init" => {
            let name = a.req("name").unwrap_or_else(|e| die(2, e));
            let vkeys = WitnessDir::init(&dir(), name).unwrap_or_else(|e| die(1, e));
            for v in &vkeys {
                println!("{}", v.encode());
            }
            eprintln!(
                "C2SP witness {name} created (c2sp-witness.json is secret). Give logs and \
                 their clients the verifier keys above; add logs with c2sp-add-log."
            );
        }
        "c2sp-vkeys" => {
            let w = WitnessDir::open(&dir()).unwrap_or_else(|e| die(2, e));
            for v in w.witness().vkeys() {
                println!("{}", v.encode());
            }
        }
        "c2sp-add-log" => {
            let keys: Vec<Vkey> = a
                .positional
                .iter()
                .map(|k| Vkey::parse(k).map_err(|e| format!("{k}: {e}")))
                .collect::<Result<_, _>>()
                .unwrap_or_else(|e| die(2, e));
            if keys.is_empty() {
                die(2, "give the log's verifier keys");
            }
            WitnessDir::add_logs(&dir(), &keys).unwrap_or_else(|e| die(1, e));
            for k in &keys {
                eprintln!("added log key {}+{:08x}", k.name, k.key_id);
            }
        }
        "c2sp-serve" => {
            let listen = a.req("listen").unwrap_or_else(|e| die(2, e));
            let prefix = a.get("prefix").unwrap_or("");
            if !(prefix.is_empty() || prefix.starts_with('/'))
                || prefix.bytes().any(|c| c <= 0x20 || c == b'?' || c == b'#')
            {
                die(2, "--prefix must be a path starting with '/'");
            }
            let w = WitnessDir::open(&dir()).unwrap_or_else(|e| die(2, e));
            let name = w.witness().name().to_string();
            let logs: Vec<String> = w.witness().origins().map(str::to_string).collect();
            if logs.is_empty() {
                die(2, "no logs configured (c2sp-add-log)");
            }
            let tls = match (a.get("tls-cert"), a.get("tls-key")) {
                (None, None) => None,
                #[cfg(feature = "net")]
                (Some(c), Some(k)) => Some(tls_config(c, k)),
                #[cfg(not(feature = "net"))]
                (Some(_), Some(_)) => die(
                    2,
                    "--tls-cert needs mnz-witness built with the `net` feature",
                ),
                _ => die(2, "--tls-cert and --tls-key go together"),
            };
            let l = std::net::TcpListener::bind(listen)
                .unwrap_or_else(|e| die(2, format!("{listen}: {e}")));
            let addr = l.local_addr().unwrap_or_else(|e| die(2, e));
            eprintln!(
                "mnz-witness: C2SP witness {name} listening on {}://{addr}{} for {} log(s): {}",
                if tls.is_some() { "https" } else { "http" },
                prefix.trim_end_matches('/'),
                logs.len(),
                logs.join(", ")
            );
            let svc = std::sync::Arc::new(Service::new(
                w,
                prefix,
                Box::new(|m: &str| eprintln!("mnz-witness: {m}")),
            ));
            match tls {
                None => serve(l, svc),
                Some(t) => serve_tls_or_die(l, svc, t),
            }
            .unwrap_or_else(|e| die(2, e));
        }
        "" | "help" => {
            eprint!("{USAGE}");
            exit(2);
        }
        other => die(2, format!("unknown command '{other}'\n\n{USAGE}")),
    }
}
