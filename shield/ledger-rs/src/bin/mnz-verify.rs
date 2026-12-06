//! mnz-verify — offline verifier for MNZ-1996-SHIELD checkpoints.
//!
//! No server, no network. Reads a verification bundle (JSON) and checks the
//! checkpoint signature(s), optional key pinning, and the inclusion proof.
//!
//!   mnz-verify sample [--tamper]   # print a sample bundle to stdout
//!   mnz-verify verify [FILE|-]     # verify a bundle (file, or '-' for stdin)
//!
//! Exit code: 0 = verified, 1 = failed/invalid, 2 = usage error.

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::process::exit;

use mnz1996_ledger::bundle::{sample_bundle, verify_bundle, Bundle, VerifyReport};

/// Largest bundle accepted (a real bundle is ~16 KB). Bounds memory use on
/// hostile input instead of reading an unbounded file or stream.
const MAX_INPUT: u64 = 16 * 1024 * 1024;

fn main() {
    // args_os, not args: std::env::args() panics on a non-UTF-8 argument,
    // which let a crafted file name crash the verifier (found via semgrep).
    // args[0] (the program path) is never read or trusted; only args[1..]
    // are used, as plain data.
    let args: Vec<OsString> = std::env::args_os().collect(); // nosemgrep
    match args.get(1).and_then(|a| a.to_str()) {
        Some("sample") => {
            let tamper = args.iter().any(|a| a == "--tamper");
            println!("{}", sample_bundle(tamper).to_json());
        }
        Some("verify") => {
            let src = args.get(2).cloned().unwrap_or_else(|| OsString::from("-"));
            let json = match read_input(&src) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error reading {}: {e}", src.to_string_lossy());
                    exit(2);
                }
            };
            let bundle = match Bundle::from_json(&json) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: invalid bundle JSON: {e}");
                    exit(1);
                }
            };
            let report = verify_bundle(&bundle);
            print_report(&report);
            exit(if report.overall_ok { 0 } else { 1 });
        }
        _ => {
            eprintln!(
                "mnz-verify — offline checkpoint verifier\n\n\
                 USAGE:\n  \
                 mnz-verify sample [--tamper]   print a sample bundle\n  \
                 mnz-verify verify [FILE|-]     verify a bundle (file or stdin)\n"
            );
            exit(2);
        }
    }
}

fn read_input(src: &OsStr) -> Result<String, String> {
    let reader: Box<dyn Read> = if src == "-" {
        Box::new(std::io::stdin())
    } else {
        Box::new(std::fs::File::open(src).map_err(|e| e.to_string())?)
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

fn mark(x: Option<bool>) -> &'static str {
    match x {
        Some(true) => "ok  ",
        Some(false) => "FAIL",
        None => " -  ",
    }
}

fn print_report(r: &VerifyReport) {
    eprintln!("mnz-verify — offline verification report");
    eprintln!("  [{}] signatures match signed alg", mark(r.alg_ok));
    eprintln!("  [{}] key-ID names the embedded keys", mark(r.key_id_ok));
    eprintln!("  [{}] Ed25519 signature", mark(r.ed25519_ok));
    eprintln!("  [{}] ML-DSA signature", mark(r.mldsa_ok));
    eprintln!(
        "  [{}] log key rotations ({} followed from the pinned key)",
        mark(r.rotations_ok),
        r.rotations_followed
    );
    eprintln!("  [{}] pinned key match", mark(r.key_pin_ok));
    eprintln!("  [{}] inclusion proof", mark(r.inclusion_ok));
    eprintln!("  [{}] size matches checkpoint", mark(r.size_matches));
    eprintln!(
        "  [{}] consistency (append-only since old root)",
        mark(r.consistency_ok)
    );
    eprintln!(
        "  [{}] witness cosignatures ({} trusted, valid)",
        mark(r.witness_ok),
        r.witnesses_valid
    );
    eprintln!(
        "  [{}] timestamp anchor{}",
        mark(r.anchor_ok),
        r.anchored_at
            .map(|t| format!(" (TSA time {t})"))
            .unwrap_or_default()
    );
    for n in &r.notes {
        eprintln!("      note: {n}");
    }
    eprintln!(
        "  => {}",
        if r.overall_ok {
            "VERIFIED"
        } else {
            "NOT VERIFIED"
        }
    );
}
