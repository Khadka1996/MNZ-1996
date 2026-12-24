//! mnz-ingest — network ingest over mutual TLS (MNZ-1996-SHIELD).
//!
//!   mnz-ingest serve --store DIR --listen ADDR --ca CA.pem --cert SERVER.pem --key SERVER-KEY.pem
//!              [--crl CRL.pem] [--allow-unregistered] [--rate N] [--max-conns N] [--max-conns-per-host N]
//!              [--host-mb-per-day N] [--min-free-mb N]
//!              [--max-rejects N] [--idle-timeout SECS] [--checkpoint-every N] [--checkpoint-interval SECS]
//!              [--reload-interval SECS] [--cert-recheck SECS] [--max-cert-days N]
//!              [--issuer-cert INT.pem --issuer-key INT-KEY.pem [--join-listen ADDR] [--cert-hours N]]
//!
//! With --issuer-cert/--issuer-key (an intermediate CA signed by CA.pem and
//! name-constrained to .mnz) the server issues client certificates itself:
//! hosts join on --join-listen with a one-time token from `mnz-ledger
//! join-token` (`mnz-agent join`), and connected hosts renew theirs over
//! their connection (mnz-send does so before they expire). Issued
//! certificates last --cert-hours (default 24); a revoked host gets none.
//!
//! With --crl, client certificates listed in the CA's CRL are refused. The CA,
//! certificate, key and CRL files are re-read when they change (every
//! --reload-interval, default 5 s) and open connections re-check their
//! certificate, so revoking a client takes effect without a restart. A CRL
//! past its nextUpdate refuses every client: refresh it before then.
//!
//! Client certificates must be short-lived: a chain still valid
//! --max-cert-days from now (default 7; 0 = no limit) is refused.
//!
//! --rate (lines per second) and --max-conns-per-host (default 8) apply to
//! each host, named by its certificate, over all its connections.
//!
//! --host-mb-per-day (default 1024; 0 = no limit) bounds how fast one host
//! can fill the disk: over it, its connections are closed and its sender
//! keeps the events. Below --min-free-mb (default 512; 0 = off) of free disk
//! space no events are taken at all, so checkpoints, revocations and key
//! rotations still work.
//!
//! Clients must present a certificate from CA.pem issued for the DNS name
//! HOST.TENANT.mnz of the host they send for. Each accepted event is on disk
//! before the client gets "accepted". Runs until killed; the store lock is
//! released automatically when the process ends.

use std::path::Path;
use std::process::exit;

use mnz1996_ledger::cli::Args;
use mnz1996_ledger::net::{serve_with, IngestConfig, Issuing, TlsFiles};
use mnz1996_ledger::store::Store;

const USAGE: &str = "mnz-ingest — network ingest over mutual TLS

USAGE:
  mnz-ingest serve --store DIR --listen ADDR --ca CA.pem --cert SERVER.pem --key SERVER-KEY.pem
             [--crl CRL.pem] [--allow-unregistered] [--rate N] [--max-conns N] [--max-conns-per-host N]
             [--host-mb-per-day N] [--min-free-mb N]
             [--max-rejects N] [--idle-timeout SECS] [--checkpoint-every N] [--checkpoint-interval SECS]
             [--reload-interval SECS] [--cert-recheck SECS] [--max-cert-days N]
             [--issuer-cert INT.pem --issuer-key INT-KEY.pem [--join-listen ADDR] [--cert-hours N]]
";

fn die(code: i32, msg: impl std::fmt::Display) -> ! {
    eprintln!("mnz-ingest: {msg}");
    exit(code)
}

fn main() {
    // args_os: non-UTF-8 arguments are a clean error, never a panic. The
    // program path (argv[0]) is skipped; the rest are plain data.
    let argv = std::env::args_os().collect(); // nosemgrep
    let mut options = vec![
        "store",
        "listen",
        "ca",
        "cert",
        "key",
        "crl",
        "issuer-cert",
        "issuer-key",
        "join-listen",
        "cert-hours",
    ];
    options.extend(IngestConfig::OPTIONS);
    let a = Args::parse(argv, &options, IngestConfig::SWITCHES)
        .unwrap_or_else(|e| die(2, format!("{e}\n\n{USAGE}")));
    if a.command != "serve" {
        eprint!("{USAGE}");
        exit(2);
    }
    let req = |n: &str| a.req(n).unwrap_or_else(|e| die(2, e)).to_string();
    let cfg = IngestConfig::from_args(&a).unwrap_or_else(|e| die(2, e));
    let files = TlsFiles {
        ca: req("ca").into(),
        cert: req("cert").into(),
        key: req("key").into(),
        crl: a.get("crl").map(Into::into),
    };
    let issuing = issuing(&a).unwrap_or_else(|e| die(2, format!("{e}\n\n{USAGE}")));
    let store = Store::open(Path::new(&req("store")), true).unwrap_or_else(|e| die(2, e));
    serve_with(store, &req("listen"), files, issuing, cfg, None, |m| {
        eprintln!("mnz-ingest: {m}")
    })
    .unwrap_or_else(|e| die(2, e));
}

/// The certificate-issuing options, which go together.
fn issuing(a: &Args) -> Result<Option<Issuing>, String> {
    let hours = a.u64_opt("cert-hours")?;
    match (a.get("issuer-cert"), a.get("issuer-key")) {
        (Some(cert), Some(key)) => {
            let hours = hours.unwrap_or(24);
            if hours == 0 {
                return Err("--cert-hours must be 1 or more".into());
            }
            Ok(Some(Issuing {
                cert: cert.into(),
                key: key.into(),
                lifetime: std::time::Duration::from_secs(hours.saturating_mul(3600)),
                join_listen: a.get("join-listen").map(Into::into),
            }))
        }
        (Some(_), None) => Err("--issuer-cert needs --issuer-key".into()),
        (None, Some(_)) => Err("--issuer-key needs --issuer-cert".into()),
        (None, None) if a.get("join-listen").is_some() || hours.is_some() => {
            Err("--join-listen and --cert-hours need --issuer-cert and --issuer-key".into())
        }
        (None, None) => Ok(None),
    }
}
