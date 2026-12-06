//! mnz-anchor — external timestamp anchors for checkpoints (RFC 3161).
//!
//!   mnz-anchor request --store DIR [--counter C] --out REQ.tsq
//!   mnz-anchor add     --store DIR --tsa-root ROOT.pem [RESP.tsr|-]
//!   mnz-anchor pin     --tsa-root ROOT.pem
//!
//! request writes a time-stamp query for a checkpoint (default: the latest).
//! Send it to any RFC 3161 Time-Stamping Authority, for example:
//!
//!   curl -sS -H 'Content-Type: application/timestamp-query' \
//!        --data-binary @REQ.tsq https://TSA/URL > RESP.tsr
//!
//! (this tool makes no network connections itself). add checks the reply
//! against the TSA root you trust, finds the checkpoint it covers, and
//! stores the token in the log; `mnz-ledger prove` then puts it in bundles.
//! It can run while `mnz-ingest` holds the store. pin prints the TSA roots
//! file an auditor gives `mnz-verify --trusted-tsa-roots` (or puts in its
//! trust policy as `tsa`) so that verification requires an anchor from
//! that TSA.
//!
//! Only the checkpoint's hash is sent to the TSA, never events.
//!
//! Exit code: 0 = ok, 1 = refused (bad token, wrong checkpoint), 2 = usage
//! or I/O error.

use std::io::Read;
use std::path::Path;
use std::process::exit;

use mnz1996_ledger::anchor::{imprint, pem_certs, request, token_from_response, verify_token};
use mnz1996_ledger::bundle::{to_hex, WireTrustedTsa};
use mnz1996_ledger::cli::Args;
use mnz1996_ledger::store::{Store, StoredAnchor};

const USAGE: &str = "mnz-anchor — RFC 3161 timestamp anchors for checkpoints

USAGE:
  mnz-anchor request --store DIR [--counter C] --out REQ.tsq
  mnz-anchor add     --store DIR --tsa-root ROOT.pem [RESP.tsr|-]
  mnz-anchor pin     --tsa-root ROOT.pem
";

/// Largest TSA reply read (a reply is a few KB).
const MAX_REPLY: u64 = 1024 * 1024;

fn die(code: i32, msg: impl std::fmt::Display) -> ! {
    eprintln!("mnz-anchor: {msg}");
    exit(code)
}

fn read_bytes(src: &str) -> Vec<u8> {
    let reader: Box<dyn Read> = if src == "-" {
        Box::new(std::io::stdin())
    } else {
        Box::new(std::fs::File::open(src).unwrap_or_else(|e| die(2, format!("{src}: {e}"))))
    };
    let mut buf = Vec::new();
    reader
        .take(MAX_REPLY + 1)
        .read_to_end(&mut buf)
        .unwrap_or_else(|e| die(2, e));
    if buf.len() as u64 > MAX_REPLY {
        die(1, format!("reply larger than {MAX_REPLY} bytes"));
    }
    buf
}

fn roots(a: &Args) -> Vec<Vec<u8>> {
    let path = a.req("tsa-root").unwrap_or_else(|e| die(2, e));
    let pem = std::fs::read_to_string(path).unwrap_or_else(|e| die(2, format!("{path}: {e}")));
    pem_certs(&pem).unwrap_or_else(|e| die(2, format!("{path}: {e}")))
}

fn main() {
    // args_os: non-UTF-8 arguments are a clean error, never a panic. The
    // program path (argv[0]) is skipped; the rest are plain data.
    let argv = std::env::args_os().collect(); // nosemgrep
    let a = Args::parse(argv, &["store", "counter", "out", "tsa-root"], &[])
        .unwrap_or_else(|e| die(2, format!("{e}\n\n{USAGE}")));
    match a.command.as_str() {
        "request" => {
            let dir = a.req("store").unwrap_or_else(|e| die(2, e));
            let out = a.req("out").unwrap_or_else(|e| die(2, e));
            let s = Store::open(Path::new(dir), false).unwrap_or_else(|e| die(2, e));
            let counter = a.u64_opt("counter").unwrap_or_else(|e| die(2, e));
            let sc = match counter {
                None => s.checkpoints().last(),
                Some(c) => s.checkpoints().iter().find(|x| x.checkpoint.counter == c),
            }
            .unwrap_or_else(|| die(1, "no such checkpoint"));
            let cp = sc.checkpoint.to_checkpoint().unwrap_or_else(|e| die(2, e));
            let der = request(&cp).unwrap_or_else(|e| die(2, e));
            std::fs::write(out, der).unwrap_or_else(|e| die(2, format!("{out}: {e}")));
            eprintln!(
                "time-stamp query for checkpoint {} (SHA-256 {}) written to {out}",
                cp.counter,
                to_hex(&imprint(&cp))
            );
        }
        "add" => {
            let dir = a.req("store").unwrap_or_else(|e| die(2, e));
            let roots = roots(&a);
            let src = a.positional.first().map_or("-", String::as_str);
            let token = token_from_response(&read_bytes(src)).unwrap_or_else(|e| die(1, e));
            let mut s = Store::open_for_cosigs(Path::new(dir)).unwrap_or_else(|e| die(2, e));
            // the checkpoint this token covers (newest first)
            let mut last_err = String::from("the log has no checkpoints");
            let found = s.checkpoints().iter().rev().find_map(|sc| {
                let cp = sc.checkpoint.to_checkpoint().ok()?;
                match verify_token(&token, &cp, &roots) {
                    Ok(st) => Some((cp.counter, st)),
                    Err(e) => {
                        last_err = e;
                        None
                    }
                }
            });
            let Some((counter, st)) = found else {
                die(1, format!("REFUSED: {last_err}"));
            };
            let added = s
                .add_anchor(StoredAnchor {
                    counter,
                    token: to_hex(&token),
                })
                .unwrap_or_else(|e| die(2, e));
            eprintln!(
                "checkpoint {counter} anchored by {} at {}{}",
                st.tsa,
                st.gen_time,
                if added { "" } else { " (already stored)" }
            );
        }
        "pin" => {
            let t = WireTrustedTsa {
                roots: roots(&a).iter().map(|r| to_hex(r)).collect(),
            };
            println!("{}", serde_json::to_string(&t).unwrap_or_default());
        }
        "" | "help" => {
            eprint!("{USAGE}");
            exit(2);
        }
        other => die(2, format!("unknown command '{other}'\n\n{USAGE}")),
    }
}
