//! mnz-agent — host agent MVP (MNZ-1996-SHIELD).
//!
//!   mnz-agent init   --state FILE --tenant T --host H   (prints the key to register)
//!   mnz-agent pubkey --state FILE
//!   mnz-agent run    --state FILE --file LOG [--follow] [--heartbeat SECS]
//!                    [--epoch-events N] [--type T] [--severity S]
//!
//! `run` turns each new line of LOG into a signed event and writes it to
//! stdout immediately (pipe it into `mnz-ledger append`). With `--follow` it
//! keeps watching the file and sends a heartbeat after SECS of silence. If
//! the file shrinks (truncated or replaced), it reports that as an event.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::exit;
use std::time::{Duration, Instant};

use mnz1996_ledger::agent::Agent;
use mnz1996_ledger::bundle::to_hex;
use mnz1996_ledger::cli::Args;
use mnz1996_ledger::AGENT_HEARTBEAT_EVENT;

const CHUNK: u64 = 1 << 20;

const USAGE: &str = "mnz-agent — host agent

USAGE:
  mnz-agent init   --state FILE --tenant T --host H
  mnz-agent pubkey --state FILE
  mnz-agent run    --state FILE --file LOG [--follow] [--heartbeat SECS]
                   [--epoch-events N] [--type T] [--severity S]
";

fn die(code: i32, msg: impl std::fmt::Display) -> ! {
    eprintln!("mnz-agent: {msg}");
    exit(code)
}

fn main() {
    // args_os: non-UTF-8 arguments are a clean error, never a panic. The
    // program path (argv[0]) is skipped; the rest are plain data.
    let argv = std::env::args_os().collect(); // nosemgrep
    let a = Args::parse(
        argv,
        &[
            "state",
            "tenant",
            "host",
            "file",
            "heartbeat",
            "epoch-events",
            "type",
            "severity",
        ],
        &["follow"],
    )
    .unwrap_or_else(|e| die(2, format!("{e}\n\n{USAGE}")));
    if a.command.is_empty() || a.command == "help" {
        eprint!("{USAGE}");
        exit(2);
    }
    let state = Path::new(a.req("state").unwrap_or_else(|e| die(2, e))).to_path_buf();
    match a.command.as_str() {
        "init" => {
            let t = a.req("tenant").unwrap_or_else(|e| die(2, e));
            let h = a.req("host").unwrap_or_else(|e| die(2, e));
            let pk = Agent::init(&state, t, h).unwrap_or_else(|e| die(2, e));
            println!("{}", to_hex(&pk));
            eprintln!("register it: mnz-ledger register-host --store DIR --tenant {t} --host {h} --key {}", to_hex(&pk));
        }
        "pubkey" => {
            let ag = Agent::open(&state).unwrap_or_else(|e| die(2, e));
            println!("{}", to_hex(&ag.public_key()));
        }
        "run" => run(&a, &state),
        other => die(2, format!("unknown command '{other}'\n\n{USAGE}")),
    }
}

fn emit(out: &mut impl Write, lines: &[String]) {
    for l in lines {
        // a closed pipe means the ledger went away: stop, state is saved
        if writeln!(out, "{l}").and_then(|_| out.flush()).is_err() {
            die(2, "output closed");
        }
    }
}

fn run(a: &Args, state: &Path) {
    let file = a.req("file").unwrap_or_else(|e| die(2, e));
    let follow = a.flag("follow");
    let heartbeat = a
        .u64_opt("heartbeat")
        .unwrap_or_else(|e| die(2, e))
        .unwrap_or(60);
    let epoch_events = a
        .u64_opt("epoch-events")
        .unwrap_or_else(|e| die(2, e))
        .unwrap_or(1000);
    let typ = a.get("type").unwrap_or("log.line").to_string();
    let sev = a.get("severity").unwrap_or("info").to_string();
    let mut ag = Agent::open(state).unwrap_or_else(|e| die(2, e));
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    emit(&mut out, &ag.startup_lines());

    let mut last_emit = Instant::now();
    loop {
        let mut progressed = false;
        match File::open(file) {
            Ok(mut f) => {
                let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                if len < ag.offset {
                    let p = serde_json::json!({ "file": file, "previous_offset": ag.offset, "size": len });
                    ag.offset = 0;
                    let lines = ag
                        .event(
                            "agent.log-truncated",
                            "warn",
                            &p.to_string(),
                            0,
                            epoch_events,
                        )
                        .unwrap_or_else(|e| die(2, e));
                    emit(&mut out, &lines);
                    progressed = true;
                }
                if len > ag.offset {
                    let mut buf = Vec::new();
                    f.seek(SeekFrom::Start(ag.offset))
                        .and_then(|_| f.take(CHUNK).read_to_end(&mut buf))
                        .unwrap_or_else(|e| die(2, e));
                    let complete = buf.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
                    let full_chunk = buf.len() as u64 == CHUNK;
                    // a line longer than CHUNK is sent in pieces
                    let usable = if complete == 0 && full_chunk {
                        buf.len()
                    } else {
                        complete
                    };
                    for piece in buf[..usable].split_inclusive(|&b| b == b'\n') {
                        let text = String::from_utf8_lossy(piece);
                        let line = text.trim_end_matches(['\n', '\r']);
                        let lines = ag
                            .event(&typ, &sev, line, piece.len() as u64, epoch_events)
                            .unwrap_or_else(|e| die(2, e));
                        emit(&mut out, &lines);
                    }
                    progressed |= usable > 0;
                }
            }
            Err(e) if !follow => die(2, format!("{file}: {e}")),
            Err(_) => {} // file may be mid-rotation; try again
        }
        if progressed {
            last_emit = Instant::now();
            continue;
        }
        if !follow {
            break;
        }
        if heartbeat > 0 && last_emit.elapsed() >= Duration::from_secs(heartbeat) {
            let p = serde_json::json!({ "offset": ag.offset });
            let lines = ag
                .event(
                    AGENT_HEARTBEAT_EVENT,
                    "info",
                    &p.to_string(),
                    0,
                    epoch_events,
                )
                .unwrap_or_else(|e| die(2, e));
            emit(&mut out, &lines);
            last_emit = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
