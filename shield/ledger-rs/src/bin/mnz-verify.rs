//! mnz-verify — offline verifier for MNZ-1996-SHIELD checkpoints.
//!
//! No server, no network. Reads a verification bundle (JSON) and checks the
//! checkpoint signature(s), optional key pinning, and the inclusion proof.
//!
//!   mnz-verify sample [--tamper]   # print a sample bundle to stdout
//!   mnz-verify verify [FILE|-]     # verify a bundle (file, or '-' for stdin)
//!
//! Exit code: 0 = verified, 1 = failed/invalid, 2 = usage error.

use std::io::Read;
use std::process::exit;

use mnz1996_ledger::bundle::{sample_bundle, verify_bundle, Bundle, VerifyReport};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("sample") => {
            let tamper = args.iter().any(|a| a == "--tamper");
            println!("{}", sample_bundle(tamper).to_json());
        }
        Some("verify") => {
            let src = args.get(2).map(String::as_str).unwrap_or("-");
            let json = match read_input(src) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error reading {src}: {e}");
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

fn read_input(src: &str) -> Result<String, String> {
    if src == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| e.to_string())?;
        Ok(s)
    } else {
        std::fs::read_to_string(src).map_err(|e| e.to_string())
    }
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
    eprintln!("  [{}] Ed25519 signature", mark(r.ed25519_ok));
    eprintln!("  [{}] ML-DSA signature", mark(r.mldsa_ok));
    eprintln!("  [{}] pinned key match", mark(r.key_pin_ok));
    eprintln!("  [{}] inclusion proof", mark(r.inclusion_ok));
    eprintln!("  [{}] size matches checkpoint", mark(r.size_matches));
    eprintln!(
        "  [{}] consistency (append-only since old root)",
        mark(r.consistency_ok)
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
