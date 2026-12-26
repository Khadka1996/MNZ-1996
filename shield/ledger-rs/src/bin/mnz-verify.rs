//! mnz-verify — offline verifier for MNZ-1996-SHIELD checkpoints.
//!
//! No server, no network. Reads a verification bundle (JSON) and checks it
//! against the AUDITOR's own trust policy: which log keys, witnesses and TSA
//! roots it trusts, and which tree head it recorded last.
//!
//!   mnz-verify sample [--tamper]   # print a sample bundle to stdout
//!   mnz-verify sample-trust        # print the sample log's trust policy
//!   mnz-verify trust --log-keys INIT.json [--witness KEY ...] [--threshold N] [--require-inclusion]
//!                                  # make a trust policy: the log keys you were given
//!                                  # (what `mnz-ledger init` printed) and your witnesses
//!   mnz-verify verify [FILE|-] TRUST...
//!                                  # verify a bundle (file, or '-' for stdin)
//!   mnz-verify c2sp [FILE|-] --vkey VKEY [--vkey VKEY ...] [--quorum N] [--origin LOG]
//!                                  # verify a C2SP checkpoint (c2sp.org)
//!
//! TRUST, for `verify` (at least a trusted Ed25519 log key is required):
//!   --trust POLICY.json             a whole policy (see sample-trust)
//!   --trusted-ed25519 HEX           the log's Ed25519 key
//!   --trusted-mldsa HEX|@FILE       the log's ML-DSA-65 key (hybrid logs)
//!   --trusted-witnesses FILE        {"keys": [HEX...], "threshold": N}
//!   --trusted-tsa-roots FILE        {"roots": [DER HEX...], "require_crl": BOOL,
//!                                    "crls": [DER HEX...]} (from mnz-anchor pin)
//!   --trusted-previous SIZE:ROOT    the tree head this auditor recorded
//!   --require-inclusion             the bundle must prove an event
//!   --record FILE                   ...and it must be this record, as a SIEM
//!                                   gave it back (from `mnz-ledger export-otlp`)
//! Flags override the same setting in --trust. The bundle is evidence only:
//! nothing in it decides what is trusted.
//!
//! `c2sp` checks a standard C2SP checkpoint (signed note) against the
//! verifier keys given: the log's own keys and/or witness cosigner keys.
//! Signatures from keys not given are ignored; a signature from a given key
//! that fails is an error. --quorum N: N parties must have signed, the log
//! included (default: all). Keys with one name are one party, which has signed
//! when every key given for it has. If a key of the log is given, the log must
//! be among those that signed. The checkpoint must be of the log named by
//! --origin, or else by the Ed25519 log key given; with witness keys alone
//! and no --origin it may be any log's, which is said.
//!
//! Exit code: 0 = verified, 1 = failed/invalid, 2 = usage error.

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::process::exit;

use mnz1996_ledger::bundle::{
    sample_bundle, sample_trust_policy, verify_bundle, Bundle, TrustPolicy, VerifyReport,
    WireTreeHead, WireTrustedTsa, WireTrustedWitnesses,
};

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
        Some("sample-trust") => println!("{}", sample_trust_policy().to_json()),
        Some("verify") => {
            let (src, policy, record) = verify_args(&args[2..]);
            // the record first: one that cannot be read is a usage error
            let record = record.map(|f| {
                let t = read_input(OsStr::new(&f)).unwrap_or_else(|e| {
                    eprintln!("error reading {f}: {e}");
                    exit(2);
                });
                mnz1996_ledger::otlp::parse_record(&t).unwrap_or_else(|e| {
                    eprintln!("error: {f}: {e}");
                    exit(2);
                })
            });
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
            let report = verify_bundle(&bundle, &policy);
            print_report(&report);
            let mut ok = report.overall_ok;
            if let Some(r) = record {
                // only a verified bundle can vouch for a record
                let matched = if ok {
                    mnz1996_ledger::otlp::check_record(&bundle, &r)
                } else {
                    Err("the bundle did not verify".into())
                };
                eprintln!(
                    "    {:<28} {}",
                    "RECORD_MATCHES",
                    if matched.is_ok() { "yes" } else { "no" }
                );
                match matched {
                    Ok(notes) => {
                        eprintln!(
                            "  the record is the event the log holds at index {}",
                            r.index
                        );
                        for n in notes {
                            eprintln!("      note: {n}");
                        }
                    }
                    Err(e) => {
                        eprintln!("  => RECORD NOT VERIFIED: {e}");
                        ok = false;
                    }
                }
            }
            exit(if ok { 0 } else { 1 });
        }
        Some("c2sp") => c2sp(&args[2..]),
        Some("trust") => trust(&args[2..]),
        _ => {
            eprintln!(
                "mnz-verify — offline checkpoint verifier\n\n\
                 USAGE:\n  \
                 mnz-verify sample [--tamper]   print a sample bundle\n  \
                 mnz-verify sample-trust        print the sample log's trust policy\n  \
                 mnz-verify trust --log-keys INIT.json [--witness KEY ...] [--threshold N] [--require-inclusion]\n                                 \
                 make your trust policy from the log keys you were given\n  \
                 mnz-verify verify [FILE|-] --trust POLICY.json | --trusted-ed25519 HEX ...\n                                 \
                 verify a bundle (file or stdin) against your trust policy\n  \
                 mnz-verify c2sp [FILE|-] --vkey VKEY [--vkey VKEY ...] [--quorum N] [--origin LOG]\n                                 \
                 verify a C2SP checkpoint against verifier keys\n"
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

fn verify_usage(msg: &str) -> ! {
    eprintln!("mnz-verify verify: {msg}");
    eprintln!(
        "  trust options: --trust POLICY.json, --trusted-ed25519 HEX, --trusted-mldsa HEX|@FILE,\n  \
         --trusted-witnesses FILE, --trusted-tsa-roots FILE, --trusted-previous SIZE:ROOT,\n  \
         --require-inclusion, --record FILE (see `mnz-verify sample-trust`)"
    );
    exit(2)
}

/// `trust`: print the auditor's trust policy made from the log keys they
/// were given and the witnesses they chose (see `bundle::trust_policy_for`).
fn trust(args: &[OsString]) {
    let usage = |msg: &str| -> ! {
        eprintln!("mnz-verify trust: {msg}");
        eprintln!(
            "  usage: mnz-verify trust --log-keys INIT.json [--witness KEY ...] [--threshold N] \
             [--require-inclusion]\n  INIT.json is what `mnz-ledger init` printed; KEY is what \
             `mnz-witness pubkey` prints"
        );
        exit(2)
    };
    let (mut keys, mut witnesses, mut threshold, mut inclusion) = (None, Vec::new(), None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let flag = a.to_str().unwrap_or("");
        let mut value = || {
            it.next()
                .and_then(|v| v.to_str())
                .map(str::to_string)
                .unwrap_or_else(|| usage(&format!("{flag} needs a value")))
        };
        match flag {
            "--log-keys" => keys = Some(value()),
            "--witness" => witnesses.push(value()),
            "--threshold" => {
                let v = value();
                threshold = Some(
                    v.parse::<u64>()
                        .unwrap_or_else(|_| usage(&format!("--threshold {v}: not a number"))),
                );
            }
            "--require-inclusion" => inclusion = true,
            _ => usage(&format!("unknown option {}", a.to_string_lossy())),
        }
    }
    let path = keys.unwrap_or_else(|| usage("--log-keys is required"));
    let text = read_input(OsStr::new(&path))
        .unwrap_or_else(|e| usage(&format!("cannot read {path}: {e}")));
    match mnz1996_ledger::bundle::trust_policy_for(&text, &witnesses, threshold, inclusion) {
        Ok(p) => {
            if p.witnesses.is_none() {
                eprintln!(
                    "mnz-verify trust: warning: no witness required. Without one, this policy \
                     cannot catch a log rewritten and signed with its own key, nor (if these are \
                     keys from before a rotation) a rival rotation signed with a stolen retired \
                     key. Add --witness, or re-pin after each rotation (KEY-MANAGEMENT.md)."
                );
            }
            println!("{}", p.to_json());
        }
        Err(e) => usage(&e),
    }
}

fn read_small(path: &str) -> String {
    read_input(OsStr::new(path))
        .unwrap_or_else(|e| verify_usage(&format!("cannot read {path}: {e}")))
}

/// `verify [FILE|-] [TRUST...] [--record FILE]`: the input, the auditor's
/// trust policy, and the record to check.
fn verify_args(args: &[OsString]) -> (OsString, TrustPolicy, Option<String>) {
    let (mut src, mut base, mut over) = (None, None, Vec::new());
    let mut record = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let flag = a.to_str().unwrap_or("");
        let mut value = || {
            it.next()
                .and_then(|v| v.to_str())
                .map(str::to_string)
                .unwrap_or_else(|| verify_usage(&format!("{flag} needs a value")))
        };
        match flag {
            "--trust" => {
                let p = value();
                base = Some(
                    TrustPolicy::from_json(&read_small(&p))
                        .unwrap_or_else(|e| verify_usage(&format!("bad policy {p}: {e}"))),
                );
            }
            "--trusted-ed25519"
            | "--trusted-mldsa"
            | "--trusted-witnesses"
            | "--trusted-tsa-roots"
            | "--trusted-previous" => over.push((flag, value())),
            "--require-inclusion" => over.push((flag, String::new())),
            "--record" => {
                record = Some(value());
                over.push(("--require-inclusion", String::new()));
            }
            _ if flag.starts_with("--") => verify_usage(&format!("unknown option {flag}")),
            _ if src.is_none() => src = Some(a.clone()),
            _ => verify_usage("more than one input given"),
        }
    }
    let mut p = base.unwrap_or_default();
    let hex_key = |v: &str, what: &str| -> String {
        let v = v.trim().to_ascii_lowercase();
        if v.is_empty() || !v.len().is_multiple_of(2) || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
            verify_usage(&format!("{what} must be a hex key"));
        }
        v
    };
    for (flag, v) in over {
        match flag {
            "--trusted-ed25519" => p.log_keys.ed25519 = Some(hex_key(&v, flag)),
            "--trusted-mldsa" => {
                let v = match v.strip_prefix('@') {
                    Some(path) => read_small(path),
                    None => v,
                };
                p.log_keys.mldsa = Some(hex_key(&v, flag));
            }
            "--trusted-witnesses" => {
                p.witnesses = Some(
                    serde_json::from_str::<WireTrustedWitnesses>(&read_small(&v))
                        .unwrap_or_else(|e| verify_usage(&format!("bad witnesses {v}: {e}"))),
                )
            }
            "--trusted-tsa-roots" => {
                p.tsa = Some(
                    serde_json::from_str::<WireTrustedTsa>(&read_small(&v))
                        .unwrap_or_else(|e| verify_usage(&format!("bad TSA roots {v}: {e}"))),
                )
            }
            "--trusted-previous" => {
                let (size, root) = v
                    .split_once(':')
                    .and_then(|(s, r)| Some((s.parse::<u64>().ok()?, r)))
                    .unwrap_or_else(|| verify_usage("--trusted-previous needs SIZE:ROOT"));
                p.previous = Some(WireTreeHead {
                    size,
                    root: hex_key(root, flag),
                });
            }
            _ => p.require_inclusion = true,
        }
    }
    if p.log_keys.ed25519.is_none() {
        verify_usage(
            "no trusted log key: give --trusted-ed25519 (and --trusted-mldsa for a hybrid log) \
             or --trust POLICY.json; a bundle cannot vouch for its own signer",
        );
    }
    (src.unwrap_or_else(|| OsString::from("-")), p, record)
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
    eprintln!("  established:");
    for (name, ok) in r.outcomes() {
        eprintln!("    {:<28} {}", name, if ok { "yes" } else { "no" });
    }
    eprintln!(
        "  => {}",
        if r.overall_ok {
            "VERIFIED (the trust policy is satisfied)"
        } else {
            "NOT VERIFIED"
        }
    );
}

fn usage_error(msg: &str) -> ! {
    eprintln!("mnz-verify c2sp: {msg}");
    exit(2)
}

/// `mnz-verify c2sp [FILE|-] --vkey VKEY ... [--quorum N]`
fn c2sp(args: &[OsString]) {
    use mnz1996_ledger::c2sp::{b64, open_checkpoint, parties, Vkey, SIG_ED25519};

    let (mut src, mut vkeys, mut quorum, mut origin) = (None, Vec::new(), None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--vkey") => {
                let v = it
                    .next()
                    .and_then(|v| v.to_str())
                    .unwrap_or_else(|| usage_error("--vkey needs a value"));
                vkeys.push(
                    Vkey::parse(v).unwrap_or_else(|e| usage_error(&format!("bad vkey: {e}"))),
                );
            }
            Some("--quorum") => {
                let n = it
                    .next()
                    .and_then(|v| v.to_str())
                    .and_then(|v| v.parse::<usize>().ok())
                    .filter(|&n| n > 0)
                    .unwrap_or_else(|| usage_error("--quorum needs a positive number"));
                quorum = Some(n);
            }
            Some("--origin") => {
                let o = it
                    .next()
                    .and_then(|v| v.to_str())
                    .unwrap_or_else(|| usage_error("--origin needs a log's name"));
                origin = Some(o.to_string());
            }
            _ if src.is_none() => src = Some(a.clone()),
            _ => usage_error("more than one input given"),
        }
    }
    if vkeys.is_empty() {
        usage_error("give at least one --vkey");
    }
    let (_, all) = parties(&vkeys, &[]);
    let quorum = quorum.unwrap_or(all);
    if quorum > all {
        usage_error(&format!(
            "--quorum {quorum}, but the keys belong to {all} part{} (keys of one name are one party)",
            if all == 1 { "y" } else { "ies" }
        ));
    }
    let src = src.unwrap_or_else(|| OsString::from("-"));
    let text = read_input(&src).unwrap_or_else(|e| {
        eprintln!("error reading {}: {e}", src.to_string_lossy());
        exit(2)
    });
    let (cp, verified) = match open_checkpoint(text.as_bytes(), &vkeys) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("mnz-verify c2sp: NOT VERIFIED: {e}");
            exit(1);
        }
    };
    eprintln!("mnz-verify — C2SP checkpoint");
    eprintln!("  origin {}", cp.origin);
    eprintln!("  size   {}", cp.size);
    eprintln!("  root   {}", b64(&cp.root));
    for v in &verified {
        let kind = match v.vkey.sig_type {
            0x01 => "Ed25519 log signature",
            0x04 => "Ed25519 cosignature",
            _ => "ML-DSA-44 cosignature",
        };
        let at = v.timestamp.map(|t| format!(" at {t}")).unwrap_or_default();
        eprintln!("  [ok  ] {} ({kind}{at})", v.vkey.name);
    }
    // which log this must be is settled by the options, never by the note: a
    // witness signs for other logs too
    let logs: Vec<&str> = match &origin {
        Some(o) => vec![o],
        None => vkeys
            .iter()
            .filter(|k| k.sig_type == SIG_ED25519)
            .map(|k| k.name.as_str())
            .collect(),
    };
    if logs.is_empty() {
        eprintln!("  warn: no log key and no --origin given: this may be any log's checkpoint");
    } else if !logs.contains(&cp.origin.as_str()) {
        eprintln!(
            "  => NOT VERIFIED: {} is not the log asked for ({})",
            cp.origin,
            logs.join(", ")
        );
        exit(1);
    }
    let (signed, _) = parties(&vkeys, &verified);
    if signed.len() < quorum {
        eprintln!(
            "  => NOT VERIFIED: {} of the required {quorum} parties signed (with every key given for them)",
            signed.len()
        );
        exit(1);
    }
    if !vkeys.iter().any(|k| k.name == cp.origin) {
        eprintln!(
            "  warn: no key of the log itself ({}) was given: its signature is not checked",
            cp.origin
        );
    } else if !signed.contains(&cp.origin.as_str()) {
        eprintln!("  => NOT VERIFIED: the log itself has not signed (with every key given for it)");
        exit(1);
    }
    eprintln!(
        "  => VERIFIED ({} of {all} parties signed: {})",
        signed.len(),
        signed.join(", ")
    );
}
