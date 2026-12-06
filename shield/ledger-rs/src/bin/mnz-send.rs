//! mnz-send — forward agent events to mnz-ingest over mutual TLS.
//!
//!   mnz-agent run ... | mnz-send --connect HOST:PORT --server-name NAME \
//!       --ca CA.pem --cert CLIENT.pem --key CLIENT-KEY.pem [--give-up-after SECS]
//!
//! Each line is sent and its reply awaited before the next one ("accepted"
//! means it is on the ledger's disk). On network errors it reconnects with
//! backoff and re-sends; the ledger ignores exact re-sends, so nothing is
//! logged twice. Exit: 0 = all lines answered, 1 = some rejected, 2 = gave up.

use std::io::BufRead;
use std::path::Path;
use std::process::exit;
use std::time::{Duration, Instant};

use mnz1996_ledger::cli::Args;
use mnz1996_ledger::net::{client_config, Client};

const USAGE: &str = "mnz-send — forward events to mnz-ingest over mutual TLS

USAGE:
  mnz-send --connect HOST:PORT --server-name NAME --ca CA.pem --cert CLIENT.pem --key CLIENT-KEY.pem
           [--give-up-after SECS] [--timeout SECS]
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
    let tls = client_config(
        Path::new(&req("ca")),
        Path::new(&req("cert")),
        Path::new(&req("key")),
    )
    .unwrap_or_else(|e| die(2, e));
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
