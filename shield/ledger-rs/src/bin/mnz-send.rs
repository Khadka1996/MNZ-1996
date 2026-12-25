//! mnz-send — forward agent events to mnz-ingest over mutual TLS.
//!
//!   mnz-agent run ... | mnz-send --connect HOST:PORT --server-name NAME \
//!       --ca CA.pem --cert CLIENT.pem --key CLIENT-KEY.pem [--give-up-after SECS]
//!       [--window N]
//!
//! Up to --window lines (default 64) are sent before their answers come
//! back, so a distant server costs one round trip per window, not one per
//! line ("accepted" means a line is on the ledger's disk). Each line is
//! kept until it is answered. On an error it reconnects with backoff and
//! sends again, in order, every line not answered yet; the ledger ignores
//! exact re-sends, so nothing is logged twice. --window 1 waits for each
//! answer. Exit: 0 = all lines answered, 1 = some rejected, 2 = gave up.
//!
//! Renewal: when --cert and --key are one file (as `mnz-agent join` writes
//! it) and mnz-ingest issues certificates, the certificate is renewed
//! before it expires: once two thirds of its lifetime have passed, or
//! --renew-before SECS before it ends. A new key is made here, the server
//! certifies it over the current connection, the file is replaced
//! atomically and the next connection uses it. No line is lost: renewal
//! waits until every line sent has been answered. Renewal is checked
//! before each line, so give the agent --heartbeat.

use std::io::BufRead;
use std::path::Path;
use std::process::exit;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mnz1996_ledger::cli::Args;
use mnz1996_ledger::enroll::write_atomic;
use mnz1996_ledger::issuer::{renew_time, validity};
use mnz1996_ledger::net::{client_config, Client, Pipeline, Reply};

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
           [--give-up-after SECS] [--timeout SECS] [--renew-before SECS] [--window N]

  --window N   lines sent before their answers come back (1..=256, default 64)
";

/// Most lines sent ahead.
const MAX_WINDOW: u64 = 256;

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
            "window",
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
    let window = num("window").unwrap_or(64);
    if !(1..=MAX_WINDOW).contains(&window) {
        die(2, format!("--window must be 1..={MAX_WINDOW}"));
    }
    let client = Client::new(&req("connect"), &req("server-name"), tls, timeout)
        .unwrap_or_else(|e| die(2, e));
    let mut pipe = Pipeline::new(client, window as usize);

    // lines are read apart, so that answers are taken in while the agent
    // is quiet
    let (tx, lines) = mpsc::sync_channel::<Result<(usize, String), String>>(1024);
    std::thread::spawn(move || {
        for (n, line) in std::io::stdin().lock().lines().enumerate() {
            let item = line.map(|l| (n + 1, l)).map_err(|e| e.to_string());
            let stop = item.is_err();
            if matches!(&item, Ok((_, l)) if l.trim().is_empty()) {
                continue;
            }
            if tx.send(item).is_err() || stop {
                return;
            }
        }
    });

    let mut tally = Tally::default();
    let mut trouble: Option<Trouble> = None;
    let mut eof = false;
    loop {
        let due = next_renewal.is_some_and(|t| now() >= t);
        if due && pipe.in_flight() == 0 {
            next_renewal = Some(renew(pipe.client(), ca, cert, key, renew_before));
            continue;
        }
        // another line, if there is room: waiting for one only when no
        // answer is owed
        if !eof && !due && !pipe.full() {
            let next = if pipe.in_flight() == 0 {
                lines.recv().map_err(|_| mpsc::TryRecvError::Disconnected)
            } else {
                lines.try_recv()
            };
            match next {
                Ok(Ok((n, line))) => {
                    if let Err(e) = pipe.push(n, line) {
                        recover(&mut pipe, e, give_up, &mut trouble);
                    }
                    continue;
                }
                Ok(Err(e)) => die(2, e),
                Err(mpsc::TryRecvError::Disconnected) => eof = true,
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if pipe.in_flight() == 0 {
            if eof {
                break;
            }
            continue;
        }
        match pipe.answer() {
            Ok((n, reply)) => {
                trouble = None;
                tally.count(n, reply);
            }
            Err(e) => recover(&mut pipe, e, give_up, &mut trouble),
        }
    }
    let Tally { ok, dup, rej } = tally;
    eprintln!("mnz-send: accepted {ok}, already logged {dup}, rejected {rej}");
    exit(if rej > 0 { 1 } else { 0 });
}

#[derive(Default)]
struct Tally {
    ok: u64,
    dup: u64,
    rej: u64,
}

impl Tally {
    /// What became of line `n`.
    fn count(&mut self, n: usize, reply: Reply) {
        match reply.result.as_str() {
            "accepted" => {
                self.ok += 1;
                if let Some((f, t)) = reply.gap {
                    eprintln!("mnz-send: line {n}: accepted with GAP (expected {f}, got {t})");
                }
            }
            "already_logged" => self.dup += 1,
            _ => {
                self.rej += 1;
                eprintln!(
                    "mnz-send: line {n}: {}: {}",
                    reply.result.to_uppercase(),
                    reply.reason.unwrap_or_default()
                );
            }
        }
    }
}

/// Since when sending has failed, and how long to wait next.
struct Trouble {
    since: Instant,
    backoff: Duration,
}

/// After `e`: wait, then send every line not answered again on a new
/// connection, until that works; die once sending has failed for longer
/// than `give_up`. The wait doubles each time (30 s at most), until an
/// answer comes.
fn recover(
    pipe: &mut Pipeline<usize>,
    mut e: String,
    give_up: Option<Duration>,
    trouble: &mut Option<Trouble>,
) {
    let t = trouble.get_or_insert_with(|| Trouble {
        since: Instant::now(),
        backoff: Duration::from_millis(200),
    });
    loop {
        if give_up.is_some_and(|g| t.since.elapsed() >= g) {
            let n = pipe.oldest().copied().unwrap_or(0);
            die(2, format!("line {n}: giving up: {e}"));
        }
        eprintln!("mnz-send: {e}; retrying in {:?}", t.backoff);
        std::thread::sleep(t.backoff);
        t.backoff = (t.backoff * 2).min(Duration::from_secs(30));
        match pipe.resend() {
            Ok(()) => return,
            Err(x) => e = x,
        }
    }
}

/// Renew the certificate over the open connection (nothing in flight) and
/// use it from the next one. Returns when to look again.
fn renew(
    client: &mut Client,
    ca: &Path,
    cert: &Path,
    key: &Path,
    renew_before: Option<u64>,
) -> u64 {
    match client.renew() {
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
                    eprintln!("mnz-send: certificate renewed, valid until {until} (Unix time)");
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
    }
}
