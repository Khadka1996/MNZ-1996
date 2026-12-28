//! mnz-ingest — network ingest over mutual TLS (MNZ-1996-SHIELD).
//!
//!   mnz-ingest serve --store DIR --listen ADDR --ca CA.pem --cert SERVER.pem --key SERVER-KEY.pem
//!              [--crl CRL.pem] [--allow-unregistered] [--rate N] [--max-conns N] [--max-conns-per-host N]
//!              [--host-mb-per-day N] [--min-free-mb N]
//!              [--max-rejects N] [--idle-timeout SECS] [--checkpoint-every N] [--checkpoint-interval SECS]
//!              [--reload-interval SECS] [--cert-recheck SECS] [--max-cert-days N]
//!              [--issuer-cert INT.pem --issuer-key INT-KEY.pem [--join-listen ADDR] [--cert-hours N]]
//!              [--standby ADDR --standby-name NAME --standby-cert PRIMARY.pem --standby-key PRIMARY-KEY.pem]
//!   mnz-ingest standby --store DIR --listen ADDR --ca CA.pem --cert STANDBY.pem --key STANDBY-KEY.pem
//!              --primary NAME [--crl CRL.pem] [--max-conns N]
//!   mnz-ingest promote --store DIR
//!
//! With --standby the server keeps a copy of its store on a standby
//! (`mnz-ingest standby`, on another machine) and answers nothing (an
//! event, an admin command, a join) before the standby has it; a new
//! checkpoint is on the standby before it is in the server's own files.
//! While the copy fails it takes no events and signs nothing. The standby's
//! server certificate is for --standby-name from CA.pem, and the server
//! shows it PRIMARY.pem, from the same CA, whose name the standby was given
//! as --primary. If the server is lost: stop the standby, run `mnz-ingest
//! promote` on its folder (it logs `ledger.promoted` and signs a
//! checkpoint), then `mnz-ingest serve` on it (which refuses a copy that was
//! not promoted); senders send again what was not answered. Never start the old server again with a standby: make it
//! a standby of the new one instead, from an empty folder. A key held in a
//! PKCS#11 token must be in a token the standby can use too. With --crl,
//! each side checks the other's certificate again before every copy; the
//! standby's folder must be closed to other users (it receives the keys).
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
use mnz1996_ledger::net::{
    open_serving, serve_standby, serve_with, IngestConfig, Issuing, TlsFiles,
};
use mnz1996_ledger::standby::{self, Standby};
use mnz1996_ledger::store::Store;

const USAGE: &str = "mnz-ingest — network ingest over mutual TLS

USAGE:
  mnz-ingest serve --store DIR --listen ADDR --ca CA.pem --cert SERVER.pem --key SERVER-KEY.pem
             [--crl CRL.pem] [--allow-unregistered] [--rate N] [--max-conns N] [--max-conns-per-host N]
             [--host-mb-per-day N] [--min-free-mb N]
             [--max-rejects N] [--idle-timeout SECS] [--checkpoint-every N] [--checkpoint-interval SECS]
             [--reload-interval SECS] [--cert-recheck SECS] [--max-cert-days N]
             [--issuer-cert INT.pem --issuer-key INT-KEY.pem [--join-listen ADDR] [--cert-hours N]]
             [--standby ADDR --standby-name NAME --standby-cert PRIMARY.pem --standby-key PRIMARY-KEY.pem]
  mnz-ingest standby --store DIR --listen ADDR --ca CA.pem --cert STANDBY.pem --key STANDBY-KEY.pem
             --primary NAME [--crl CRL.pem] [--max-conns N]
  mnz-ingest promote --store DIR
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
        "primary",
    ];
    options.extend(IngestConfig::OPTIONS);
    let a = Args::parse(argv, &options, IngestConfig::SWITCHES)
        .unwrap_or_else(|e| die(2, format!("{e}\n\n{USAGE}")));
    let req = |n: &str| a.req(n).unwrap_or_else(|e| die(2, e)).to_string();
    match a.command.as_str() {
        "serve" => {}
        "standby" => {
            let files = TlsFiles {
                ca: req("ca").into(),
                cert: req("cert").into(),
                key: req("key").into(),
                crl: a.get("crl").map(Into::into),
            };
            let cfg = IngestConfig::from_args(&a).unwrap_or_else(|e| die(2, e));
            let sb = Standby::open(Path::new(&req("store"))).unwrap_or_else(|e| die(2, e));
            serve_standby(
                sb,
                &req("listen"),
                &files,
                &req("primary"),
                &cfg,
                None,
                |m| eprintln!("mnz-ingest: {m}"),
            )
            .unwrap_or_else(|e| die(2, e));
            return;
        }
        "promote" => match promote(Path::new(&req("store"))) {
            Ok(m) => {
                println!("{m}");
                return;
            }
            Err(e) => die(1, e),
        },
        _ => {
            eprint!("{USAGE}");
            exit(2);
        }
    }
    let cfg = IngestConfig::from_args(&a).unwrap_or_else(|e| die(2, e));
    let files = TlsFiles {
        ca: req("ca").into(),
        cert: req("cert").into(),
        key: req("key").into(),
        crl: a.get("crl").map(Into::into),
    };
    let issuing = issuing(&a).unwrap_or_else(|e| die(2, format!("{e}\n\n{USAGE}")));
    let store = open_serving(Path::new(&req("store")), &cfg).unwrap_or_else(|e| die(2, e));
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

/// A standby's copy takes over: finish the copy it was given, check it,
/// log that it took over and sign a checkpoint.
fn promote(dir: &Path) -> Result<String, String> {
    if !dir.join("keys.json").exists() {
        return Err(format!(
            "{}: holds no copy of a store (has the standby been given one?)",
            dir.display()
        ));
    }
    // a copy received whole is applied, one that was not is dropped; this
    // also refuses while the standby still runs
    drop(Standby::open(dir)?);
    let staging = dir.join(standby::STAGING);
    if staging.exists() {
        std::fs::remove_dir(&staging).map_err(|e| format!("{}: {e}", staging.display()))?;
    }
    let mut s = Store::open(dir, true)?;
    let r = s.verify();
    if !r.problems.is_empty() {
        return Err(format!(
            "the copy does not verify, not promoted:\n  {}",
            r.problems.join("\n  ")
        ));
    }
    let c = s.take_over()?;
    Ok(format!(
        "promoted {}: {} events, checkpoint {} signed. Start mnz-ingest serve on it; \
         never start the old server again with a standby.",
        dir.display(),
        c.checkpoint.size,
        c.checkpoint.counter
    ))
}
