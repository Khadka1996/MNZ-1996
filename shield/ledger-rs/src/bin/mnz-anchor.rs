//! mnz-anchor — external timestamp anchors for checkpoints (RFC 3161).
//!
//!   mnz-anchor request --store DIR [--counter C] --out REQ.tsq
//!   mnz-anchor add     --store DIR --tsa-root ROOT.pem [--crl CRL] [RESP.tsr|-]
//!   mnz-anchor add-crl --store DIR --tsa-root ROOT.pem --counter C CRL
//!   mnz-anchor pin     --tsa-root ROOT.pem [--require-crl]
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
//! Revocation: `--crl` (PEM or DER, from the TSA certificate's issuer, as
//! fetched from its CRL distribution point) is checked with the token and
//! stored beside it as evidence that the TSA certificate was not revoked;
//! `add-crl` does so for an anchor already stored. A CRL that lists the
//! certificate is refused, as is one issued before the stamp or after
//! the certificate expired. `pin
//! --require-crl` makes `mnz-verify` count an anchor only with such
//! evidence. OCSP is not used.
//!
//! Exit code: 0 = ok, 1 = refused (bad token, wrong checkpoint), 2 = usage
//! or I/O error.

use std::io::Read;
use std::path::Path;
use std::process::exit;

use mnz1996_ledger::anchor::{
    imprint, pem_certs, read_crls, request, token_from_response, verify_token_with_crls, MAX_CRL,
};
use mnz1996_ledger::bundle::{to_hex, WireTrustedTsa};
use mnz1996_ledger::cli::Args;
use mnz1996_ledger::store::{Store, StoredAnchor};

const USAGE: &str = "mnz-anchor — RFC 3161 timestamp anchors for checkpoints

USAGE:
  mnz-anchor request --store DIR [--counter C] --out REQ.tsq
  mnz-anchor add     --store DIR --tsa-root ROOT.pem [--crl CRL] [RESP.tsr|-]
  mnz-anchor add-crl --store DIR --tsa-root ROOT.pem --counter C CRL
  mnz-anchor pin     --tsa-root ROOT.pem [--require-crl]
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

/// The CRLs in the file at `path`.
fn crls_in(path: &str) -> Vec<Vec<u8>> {
    let f = std::fs::File::open(path).unwrap_or_else(|e| die(2, format!("{path}: {e}")));
    let mut b = Vec::new();
    f.take(MAX_CRL as u64 + 1)
        .read_to_end(&mut b)
        .unwrap_or_else(|e| die(2, format!("{path}: {e}")));
    if b.len() > MAX_CRL {
        die(2, format!("{path}: larger than {MAX_CRL} bytes"));
    }
    read_crls(&b).unwrap_or_else(|e| die(2, format!("{path}: {e}")))
}

fn main() {
    // args_os: non-UTF-8 arguments are a clean error, never a panic. The
    // program path (argv[0]) is skipped; the rest are plain data.
    let argv = std::env::args_os().collect(); // nosemgrep
    let a = Args::parse(
        argv,
        &["store", "counter", "out", "tsa-root", "crl"],
        &["require-crl"],
    )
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
            let crls = a.get("crl").map(crls_in).unwrap_or_default();
            let src = a.positional.first().map_or("-", String::as_str);
            let token = token_from_response(&read_bytes(src)).unwrap_or_else(|e| die(1, e));
            let mut s = Store::open_for_cosigs(Path::new(dir)).unwrap_or_else(|e| die(2, e));
            // the checkpoint this token covers (newest first)
            let mut last_err = String::from("the log has no checkpoints");
            let found = s.checkpoints().iter().rev().find_map(|sc| {
                let cp = sc.checkpoint.to_checkpoint().ok()?;
                // CRLs given are evidence: they must speak for the TSA then
                match verify_token_with_crls(&token, &cp, &roots, &crls, !crls.is_empty()) {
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
                    crls: crls.iter().map(|c| to_hex(c)).collect(),
                })
                .unwrap_or_else(|e| die(2, e));
            eprintln!(
                "checkpoint {counter} anchored by {} at {}{}",
                st.tsa,
                st.gen_time,
                if added { "" } else { " (already stored)" }
            );
        }
        "add-crl" => {
            let dir = a.req("store").unwrap_or_else(|e| die(2, e));
            let roots = roots(&a);
            let counter = a
                .u64_opt("counter")
                .unwrap_or_else(|e| die(2, e))
                .unwrap_or_else(|| die(2, "--counter is required"));
            let path = a
                .positional
                .first()
                .unwrap_or_else(|| die(2, format!("give the CRL file\n\n{USAGE}")));
            let crls = crls_in(path);
            let mut s = Store::open_for_cosigs(Path::new(dir)).unwrap_or_else(|e| die(2, e));
            let cp = s
                .checkpoints()
                .iter()
                .find(|x| x.checkpoint.counter == counter)
                .unwrap_or_else(|| die(1, format!("no checkpoint {counter}")))
                .checkpoint
                .to_checkpoint()
                .unwrap_or_else(|e| die(2, e));
            let tokens: Vec<String> = s
                .anchors()
                .iter()
                .filter(|x| x.counter == counter)
                .map(|x| x.token.clone())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            if tokens.is_empty() {
                die(1, format!("checkpoint {counter} has no anchor"));
            }
            let (mut stored, mut refused) = (0, 0);
            for t in tokens {
                let der = mnz1996_ledger::bundle::from_hex(&t).unwrap_or_else(|e| die(2, e));
                match verify_token_with_crls(&der, &cp, &roots, &crls, true) {
                    Ok(st) => {
                        s.add_anchor(StoredAnchor {
                            counter,
                            token: t,
                            crls: crls.iter().map(|c| to_hex(c)).collect(),
                        })
                        .unwrap_or_else(|e| die(2, e));
                        stored += 1;
                        eprintln!(
                            "checkpoint {counter}: the anchor by {} now carries the CRL",
                            st.tsa
                        );
                    }
                    // another TSA's anchor on the same checkpoint: say so,
                    // and go on with the rest
                    Err(e) => {
                        refused += 1;
                        eprintln!("checkpoint {counter}: an anchor REFUSED the CRL: {e}");
                    }
                }
            }
            if refused > 0 || stored == 0 {
                die(
                    1,
                    format!("{stored} anchor(s) took the CRL, {refused} refused it"),
                );
            }
        }
        "pin" => {
            let t = WireTrustedTsa {
                roots: roots(&a).iter().map(|r| to_hex(r)).collect(),
                require_crl: a.flag("require-crl"),
                crls: Vec::new(),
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
