//! mnz-ingest — network ingest over mutual TLS (MNZ-1996-SHIELD).
//!
//!   mnz-ingest serve --store DIR --listen ADDR --ca CA.pem --cert SERVER.pem --key SERVER-KEY.pem
//!              [--crl CRL.pem] [--allow-unregistered] [--rate N] [--max-conns N] [--max-rejects N]
//!              [--idle-timeout SECS] [--checkpoint-every N] [--checkpoint-interval SECS]
//!              [--reload-interval SECS] [--cert-recheck SECS]
//!
//! With --crl, client certificates listed in the CA's CRL are refused. The CA,
//! certificate, key and CRL files are re-read when they change (every
//! --reload-interval, default 5 s) and open connections re-check their
//! certificate, so revoking a client takes effect without a restart. A CRL
//! past its nextUpdate refuses every client: refresh it before then.
//!
//! Clients must present a certificate from CA.pem issued for the DNS name
//! HOST.TENANT.mnz of the host they send for. Each accepted event is on disk
//! before the client gets "accepted". Runs until killed; the store lock is
//! released automatically when the process ends.

use std::path::Path;
use std::process::exit;
use std::time::Duration;

use mnz1996_ledger::cli::Args;
use mnz1996_ledger::net::{serve, IngestConfig, TlsFiles};
use mnz1996_ledger::store::Store;

const USAGE: &str = "mnz-ingest — network ingest over mutual TLS

USAGE:
  mnz-ingest serve --store DIR --listen ADDR --ca CA.pem --cert SERVER.pem --key SERVER-KEY.pem
             [--crl CRL.pem] [--allow-unregistered] [--rate N] [--max-conns N] [--max-rejects N]
             [--idle-timeout SECS] [--checkpoint-every N] [--checkpoint-interval SECS]
             [--reload-interval SECS] [--cert-recheck SECS]
";

fn die(code: i32, msg: impl std::fmt::Display) -> ! {
    eprintln!("mnz-ingest: {msg}");
    exit(code)
}

fn main() {
    // args_os: non-UTF-8 arguments are a clean error, never a panic. The
    // program path (argv[0]) is skipped; the rest are plain data.
    let argv = std::env::args_os().collect(); // nosemgrep
    let a = Args::parse(
        argv,
        &[
            "store",
            "listen",
            "ca",
            "cert",
            "key",
            "rate",
            "max-conns",
            "max-rejects",
            "idle-timeout",
            "checkpoint-every",
            "checkpoint-interval",
            "crl",
            "reload-interval",
            "cert-recheck",
        ],
        &["allow-unregistered"],
    )
    .unwrap_or_else(|e| die(2, format!("{e}\n\n{USAGE}")));
    if a.command != "serve" {
        eprint!("{USAGE}");
        exit(2);
    }
    let req = |n: &str| a.req(n).unwrap_or_else(|e| die(2, e)).to_string();
    let num = |n: &str| a.u64_opt(n).unwrap_or_else(|e| die(2, e));
    let d = IngestConfig::default();
    let cfg = IngestConfig {
        require_auth: !a.flag("allow-unregistered"),
        rate: num("rate").unwrap_or(d.rate),
        max_conns: num("max-conns").map_or(d.max_conns, |v| v as usize),
        max_rejects: num("max-rejects").unwrap_or(d.max_rejects).max(1),
        idle_timeout: num("idle-timeout").map_or(d.idle_timeout, Duration::from_secs),
        checkpoint_every: num("checkpoint-every").unwrap_or(d.checkpoint_every),
        checkpoint_interval: num("checkpoint-interval")
            .map_or(d.checkpoint_interval, Duration::from_secs),
        reload_interval: num("reload-interval")
            .map_or(d.reload_interval, |v| Duration::from_secs(v.max(1))),
        cert_recheck: num("cert-recheck").map_or(d.cert_recheck, |v| Duration::from_secs(v.max(1))),
        ..d
    };
    let files = TlsFiles {
        ca: req("ca").into(),
        cert: req("cert").into(),
        key: req("key").into(),
        crl: a.get("crl").map(Into::into),
    };
    let store = Store::open(Path::new(&req("store")), true).unwrap_or_else(|e| die(2, e));
    serve(store, &req("listen"), files, cfg, None, |m| {
        eprintln!("mnz-ingest: {m}")
    })
    .unwrap_or_else(|e| die(2, e));
}
