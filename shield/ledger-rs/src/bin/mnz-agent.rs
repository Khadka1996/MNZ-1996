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
//! the file shrinks, or another file takes its name (log rotation), it
//! reports that as an event and reads from the start. A running agent reads
//! the old file to its end first.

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

/// What tells one file from another under the same name: device, inode, and
/// creation time where the system has it (a new file can get a deleted one's
/// inode). `None` where files have no such numbers.
fn file_id(m: &std::fs::Metadata) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let born = m
            .created()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        Some(format!("{}:{}:{born}", m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        None
    }
}

/// Signs and writes out one event: type, severity, payload, bytes consumed.
type Send<'a> = dyn FnMut(&mut Agent, &str, &str, &str, u64) + 'a;

/// Hand on the lines after `ag.offset`, one chunk at most; false if there
/// was nothing to hand on. A last line without its newline waits for the
/// rest, unless this is the `last` read of the file.
fn read_on(
    f: &mut File,
    ag: &mut Agent,
    last: bool,
    each: &mut dyn FnMut(&mut Agent, &str, u64),
) -> bool {
    let mut buf = Vec::new();
    f.seek(SeekFrom::Start(ag.offset))
        .and_then(|_| f.take(CHUNK).read_to_end(&mut buf))
        .unwrap_or_else(|e| die(2, e));
    let complete = buf.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let full_chunk = buf.len() as u64 == CHUNK;
    let usable = if complete == 0 && (full_chunk || last) {
        buf.len()
    } else {
        complete
    };
    for piece in buf[..usable].split_inclusive(|&b| b == b'\n') {
        let text = String::from_utf8_lossy(piece);
        let line = text.trim_end_matches(['\n', '\r']);
        each(ag, line, piece.len() as u64);
    }
    usable > 0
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

    let mut send = |ag: &mut Agent, typ: &str, sev: &str, payload: &str, consumed: u64| {
        let lines = ag
            .event(typ, sev, payload, consumed, epoch_events)
            .unwrap_or_else(|e| die(2, e));
        emit(&mut out, &lines);
    };
    // A file shorter than the position in it was cut back: say so, and read
    // it from its start. Also for a renamed file that this agent still holds.
    let notice_cut = |f: &File, ag: &mut Agent, send: &mut Send| {
        let len = f.metadata().unwrap_or_else(|e| die(2, e)).len();
        let was = ag.offset;
        if len < was {
            let p = serde_json::json!({ "file": file, "previous_offset": was, "size": len });
            ag.offset = 0;
            send(ag, "agent.log-truncated", "warn", &p.to_string(), 0);
        }
        len < was
    };
    let mut last_emit = Instant::now();
    let mut held: Option<File> = None; // the file `ag.offset` is a position in
    loop {
        let mut progressed = false;
        match File::open(file).and_then(|f| f.metadata().map(|m| (f, m))) {
            Ok((f, m)) => {
                let id = file_id(&m);
                let same = ag.file_id.is_none() || ag.file_id == id;
                if !same {
                    // the old file first, if this agent still has it open
                    if let Some(old) = &mut held {
                        notice_cut(old, &mut ag, &mut send);
                        while read_on(old, &mut ag, true, &mut |ag, line, n| {
                            send(ag, &typ, &sev, line, n)
                        }) {}
                    }
                }
                let (was, len) = (ag.offset, m.len());
                ag.file_id = id;
                if !same {
                    let p = serde_json::json!({
                        "file": file, "previous_offset": was, "size": len,
                        "old_file_read_to_end": held.is_some(),
                    });
                    ag.offset = 0;
                    send(&mut ag, "agent.log-replaced", "warn", &p.to_string(), 0);
                    progressed = true;
                }
                held = Some(f);
            }
            Err(e) if !follow => die(2, format!("{file}: {e}")),
            Err(_) => {} // the file may be mid-rotation; go on with the old one
        }
        if let Some(f) = &mut held {
            progressed |= notice_cut(f, &mut ag, &mut send);
            progressed |= read_on(f, &mut ag, false, &mut |ag, line, n| {
                send(ag, &typ, &sev, line, n)
            });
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
            send(&mut ag, AGENT_HEARTBEAT_EVENT, "info", &p.to_string(), 0);
            last_emit = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
