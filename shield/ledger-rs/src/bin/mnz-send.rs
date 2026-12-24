//! mnz-send — forward agent events to mnz-ingest over mutual TLS.
//!
//!   mnz-agent run ... | mnz-send --connect HOST:PORT --server-name NAME \
//!       --ca CA.pem --cert CLIENT.pem --key CLIENT-KEY.pem [--give-up-after SECS]
//!
//! Each line is sent and its reply awaited before the next one ("accepted"
//! means it is on the ledger's disk). On network errors it reconnects with
//! backoff and re-sends; the ledger ignores exact re-sends, so nothing is
//! logged twice. Exit: 0 = all lines answered, 1 = some rejected, 2 = gave up.
//!
//! Renewal: when --cert and --key are one file (as `mnz-agent join` writes
//! it) and mnz-ingest issues certificates, the certificate is renewed
//! before it expires: once two thirds of its lifetime have passed, or
//! --renew-before SECS before it ends. A new key is made here, the server
//! certifies it over the current connection, the file is replaced
//! atomically and the next connection uses it. No line is lost: lines are
//! sent one at a time, each after the one before was answered. Renewal is
//! checked before each line, so give the agent --heartbeat.

use std::io::BufRead;
use std::path::Path;
use std::process::exit;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mnz1996_ledger::cli::Args;
use mnz1996_ledger::enroll::write_atomic;
use mnz1996_ledger::issuer::{renew_time, validity};
use mnz1996_ledger::net::{client_config, Client};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// When to renew the certificate in `file`: `before` seconds before it
/// ends, or else once two thirds of its lifetime have passed.
fn renew_at(file: &Path, before: Option<u64>) -> Result<u64, String> {
    let pem = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let (from, until) = validity(&pem).map_err(|e| format!("{}: {e}", file.display()))?;
    Ok(renew_time(from, until, before))
}

/// Do two paths name one file?
fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

const USAGE: &str = "mnz-send — forward events to mnz-ingest over mutual TLS

USAGE:
  mnz-send --connect HOST:PORT --server-name NAME --ca CA.pem --cert CLIENT.pem --key CLIENT-KEY.pem
           [--give-up-after SECS] [--timeout SECS] [--renew-before SECS]
";

fn die(code: i32, msg: impl std::fmt::Display) -> ! {
    eprintln!("mnz-send: {msg}");
    exit(code)
}

fn main() {
    // args_os: non-UTF-8 arguments are a clean error, never a panic. The
    // program path (argv[0]) is skipped; the rest are plain data.
    let mut argv: Vec<std::ffi::OsString> = std::env::args_os().collect(); // nosemgrep
    argv.insert(1, "send".into()); // no sub-command: parse options directly
    let a = Args::parse(
        argv,
        &[
            "connect",
            "server-name",
            "ca",
            "cert",
            "key",
            "give-up-after",
            "timeout",
            "renew-before",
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
    let (ca, cert, key) = (req("ca"), req("cert"), req("key"));
    let (ca, cert, key) = (Path::new(&ca), Path::new(&cert), Path::new(&key));
    let tls = client_config(ca, cert, key).unwrap_or_else(|e| die(2, e));
    let renew_before = num("renew-before");
    let renews = same_file(cert, key);
    if renew_before.is_some() && !renews {
        die(
            2,
            "--renew-before needs --cert and --key to be one file (as mnz-agent join writes it)",
        );
    }
    let mut next_renewal = if renews {
        Some(renew_at(cert, renew_before).unwrap_or_else(|e| die(2, e)))
    } else {
        None
    };
    let timeout = Duration::from_secs(num("timeout").unwrap_or(30).max(1));
    let give_up = num("give-up-after").map(Duration::from_secs);
    let mut client = Client::new(&req("connect"), &req("server-name"), tls, timeout)
        .unwrap_or_else(|e| die(2, e));

    let (mut ok, mut dup, mut rej) = (0u64, 0u64, 0u64);
    let stdin = std::io::stdin();
    for (n, line) in stdin.lock().lines().enumerate() {
        let line = line.unwrap_or_else(|e| die(2, e));
        if line.trim().is_empty() {
            continue;
        }
        if next_renewal.is_some_and(|t| now() >= t) {
            next_renewal = Some(match client.renew() {
                Ok(pem) => {
                    let renewed = write_atomic(cert, pem.as_bytes(), true)
                        .and_then(|_| client_config(ca, cert, key))
                        .and_then(|tls| {
                            client.set_tls(tls);
                            renew_at(cert, renew_before)
                        });
                    match renewed {
                        Ok(t) => {
                            let until = validity(&pem).map(|v| v.1).unwrap_or(0);
                            eprintln!(
                                "mnz-send: certificate renewed, valid until {until} (Unix time)"
                            );
                            // not again at once, whatever --renew-before says
                            t.max(now() + 60)
                        }
                        Err(e) => {
                            eprintln!("mnz-send: RENEWAL NOT SAVED: {e}; retrying in 5 minutes");
                            now() + 300
                        }
                    }
                }
                Err(e) => {
                    eprintln!("mnz-send: renewal failed: {e}; retrying in 5 minutes");
                    now() + 300
                }
            });
        }
        let started = Instant::now();
        let mut backoff = Duration::from_millis(200);
        let reply = loop {
            match client.send(&line) {
                Ok(r) => break r,
                Err(e) => {
                    if give_up.is_some_and(|g| started.elapsed() >= g) {
                        die(2, format!("line {}: giving up: {e}", n + 1));
                    }
                    eprintln!("mnz-send: {e}; retrying in {backoff:?}");
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        };
        match reply.result.as_str() {
            "accepted" => {
                ok += 1;
                if let Some((f, t)) = reply.gap {
                    eprintln!(
                        "mnz-send: line {}: accepted with GAP (expected {f}, got {t})",
                        n + 1
                    );
                }
            }
            "already_logged" => dup += 1,
            _ => {
                rej += 1;
                eprintln!(
                    "mnz-send: line {}: {}: {}",
                    n + 1,
                    reply.result.to_uppercase(),
                    reply.reason.unwrap_or_default()
                );
            }
        }
    }
    eprintln!("mnz-send: accepted {ok}, already logged {dup}, rejected {rej}");
    exit(if rej > 0 { 1 } else { 0 });
}
