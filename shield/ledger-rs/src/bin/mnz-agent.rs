//! mnz-agent — host agent MVP (MNZ-1996-SHIELD).
//!
//!   mnz-agent init   --state FILE --tenant T --host H   (prints the key to register)
//!                    [--mldsa44] [--tpm [--tpm-pcrs LIST] [--tpm-tcti TCTI]]
//!   mnz-agent seal   --state FILE [--tpm-pcrs LIST] [--tpm-tcti TCTI]
//!   mnz-agent add-mldsa44 --state FILE
//!   mnz-agent pubkey --state FILE
//!   mnz-agent join   --token TOKEN|- --connect HOST:PORT --server-name NAME --dir DIR
//!                    [--state FILE] [--mldsa44] [--timeout SECS]
//!   mnz-agent run    --state FILE SOURCE [--follow] [--heartbeat SECS]
//!                    [--epoch-events N] [--type T]
//!
//! SOURCE is one of
//!   --file LOG [--severity S]
//!   --journal [--unit U] [--journal-from now|start]
//!   --syslog-udp ADDR and/or --syslog-tcp ADDR [--allow-remote]
//!                     [--syslog-idle SECS]
//!
//! `run` turns each new line of LOG, journal entry or syslog message into a
//! signed event and writes it to stdout immediately (pipe it into
//! `mnz-ledger append`). With `--follow` it keeps watching (syslog always
//! does) and sends a heartbeat after SECS of silence.
//!
//! * A file that shrinks, or another file under its name (log rotation), is
//!   reported as an event and read from its start. A running agent reads the
//!   old file to its end first.
//! * The journal is read with `journalctl -o json`; the cursor of each entry
//!   is saved with its event, and the next run goes on after it. A new agent
//!   starts at the newest entry (`--journal-from start`: the oldest).
//! * Syslog (RFC 5424 or RFC 3164; over TCP octet-counted or one per line)
//!   is taken on loopback addresses only unless `--allow-remote` is given:
//!   anyone who can reach the port can send anything.
//!
//! With `--tpm` (or `seal` later) the state file holds the agent's seed
//! sealed by this machine's TPM 2.0 instead of the seed, sealed again at
//! every new epoch: a copied state file signs nothing on another machine.
//! `--tpm-pcrs 7` also binds it to those PCRs (SHA-256 bank) as they are
//! now: after a firmware or boot change the agent must be enrolled again.
//! The TPM is used through the tpm2-tools programs; `--tpm-tcti` says how
//! they reach it (TPM2TOOLS_TCTI; default: the kernel's /dev/tpmrm0).
//!
//! With `--mldsa44` every event is signed with ML-DSA-44 (FIPS 204) as well
//! as Ed25519, and the key to register is `ED25519+MLDSA44` (hex). The
//! ledger then refuses an event without both. `add-mldsa44` does the same
//! for an agent already enrolled, from its next key on (the next epoch);
//! it can never be undone. Each event grows by about 4.9 KB.
//!
//! `join` enrols this host with a one-time token from `mnz-ledger
//! join-token`: it makes the agent key (`--state`, default DIR/agent.json,
//! unless that file exists already: then its key is enrolled) and a TLS key,
//! both on this machine, and gets a client certificate for the TLS key from
//! mnz-ingest's join address. The server must show the CA the token names.
//! It writes DIR/ca.pem and DIR/client.pem (the TLS key and certificate,
//! readable by this user only), which mnz-send then uses and renews.
//! `--token -` reads the token from stdin, keeping it out of the process
//! list.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{exit, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mnz1996_ledger::agent::Agent;
use mnz1996_ledger::bundle::to_hex;
use mnz1996_ledger::cli::Args;
use mnz1996_ledger::sources::{
    fit_payload, journal_entry, journal_field_in, journal_seq, journal_seq_step, next_frame,
    syslog_message, MAX_JOURNAL_LINE, MAX_SYSLOG_MESSAGE,
};
use mnz1996_ledger::tpm;
use mnz1996_ledger::AGENT_HEARTBEAT_EVENT;

const CHUNK: u64 = 1 << 20;

const USAGE: &str = "mnz-agent — host agent

USAGE:
  mnz-agent init   --state FILE --tenant T --host H
                   [--mldsa44] [--tpm [--tpm-pcrs LIST] [--tpm-tcti TCTI]]
  mnz-agent seal   --state FILE [--tpm-pcrs LIST] [--tpm-tcti TCTI]
  mnz-agent add-mldsa44 --state FILE
  mnz-agent pubkey --state FILE
  mnz-agent join   --token TOKEN|- --connect HOST:PORT --server-name NAME --dir DIR
                   [--state FILE] [--mldsa44] [--timeout SECS]
  mnz-agent run    --state FILE SOURCE [--follow] [--heartbeat SECS]
                   [--epoch-events N] [--type T]

SOURCE, one of:
  --file LOG [--severity S]
  --journal [--unit U] [--journal-from now|start]
  --syslog-udp ADDR and/or --syslog-tcp ADDR [--allow-remote]
                    [--syslog-idle SECS]
";

/// A line on stderr. A closed stderr (a daemon's) is no reason to stop:
/// `eprintln!` would panic, and in a listener thread silently end it.
fn note(msg: impl std::fmt::Display) {
    let _ = writeln!(std::io::stderr(), "mnz-agent: {msg}");
}

fn die(code: i32, msg: impl std::fmt::Display) -> ! {
    note(msg);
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
            "unit",
            "journal-from",
            "syslog-udp",
            "syslog-tcp",
            "syslog-idle",
            "tpm-pcrs",
            "tpm-tcti",
            "token",
            "connect",
            "server-name",
            "dir",
            "timeout",
        ],
        &["follow", "journal", "allow-remote", "tpm", "mldsa44"],
    )
    .unwrap_or_else(|e| die(2, format!("{e}\n\n{USAGE}")));
    if a.command.is_empty() || a.command == "help" {
        eprint!("{USAGE}");
        exit(2);
    }
    if a.command == "join" {
        return join(&a);
    }
    let state = Path::new(a.req("state").unwrap_or_else(|e| die(2, e))).to_path_buf();
    match a.command.as_str() {
        "init" => {
            let t = a.req("tenant").unwrap_or_else(|e| die(2, e));
            let h = a.req("host").unwrap_or_else(|e| die(2, e));
            let tpm = if a.flag("tpm") {
                Some(tpm_args(&a))
            } else if a.get("tpm-pcrs").is_some() || a.get("tpm-tcti").is_some() {
                die(2, "--tpm-pcrs and --tpm-tcti go with --tpm")
            } else {
                None
            };
            let tpm = tpm.as_ref().map(|(p, t)| (p.as_slice(), *t));
            let key = match (a.flag("mldsa44"), tpm) {
                (true, tpm) => Agent::init_hybrid(&state, t, h, tpm),
                (false, Some((pcrs, tcti))) => {
                    Agent::init_sealed(&state, t, h, pcrs, tcti).map(|pk| to_hex(&pk))
                }
                (false, None) => Agent::init(&state, t, h).map(|pk| to_hex(&pk)),
            }
            .unwrap_or_else(|e| die(2, e));
            println!("{key}");
            eprintln!("register it: mnz-ledger register-host --store DIR --tenant {t} --host {h} --key \"$(mnz-agent pubkey --state FILE)\"");
        }
        "pubkey" => {
            let ag = Agent::open(&state).unwrap_or_else(|e| die(2, e));
            println!("{}", ag.key());
        }
        "add-mldsa44" => {
            let mut ag = Agent::open(&state).unwrap_or_else(|e| die(2, e));
            let from = ag.add_mldsa44().unwrap_or_else(|e| die(2, e));
            eprintln!(
                "from epoch {from} (its next key) on, every event is signed with ML-DSA-44 \
                 as well; the ledger learns the key from the announcement"
            );
        }
        "seal" => {
            let (pcrs, tcti) = tpm_args(&a);
            let mut ag = Agent::open(&state).unwrap_or_else(|e| die(2, e));
            ag.seal(&pcrs, tcti).unwrap_or_else(|e| die(2, e));
            eprintln!("the seed is now sealed by this machine's TPM; the key is unchanged");
        }
        "run" => run(&a, &state),
        other => die(2, format!("unknown command '{other}'\n\n{USAGE}")),
    }
}

#[cfg(not(feature = "net"))]
fn join(_: &Args) {
    die(2, "join needs mnz-agent built with the `net` feature")
}

/// `join`: enrol this host and get its client certificate.
#[cfg(feature = "net")]
fn join(a: &Args) {
    use mnz1996_ledger::enroll::Token;
    let req = |n: &str| {
        a.req(n)
            .unwrap_or_else(|e| die(2, format!("{e}\n\n{USAGE}")))
    };
    let token = match req("token") {
        // from stdin: out of the process list
        "-" => {
            let mut line = String::new();
            std::io::stdin()
                .lock()
                .take(4096)
                .read_line(&mut line)
                .unwrap_or_else(|e| die(2, format!("reading the token: {e}")));
            line
        }
        t => t.to_string(),
    };
    let token = Token::parse(&token).unwrap_or_else(|e| die(2, e));
    let (connect, server_name) = (req("connect"), req("server-name"));
    let dir = Path::new(req("dir"));
    let timeout = a
        .u64_opt("timeout")
        .unwrap_or_else(|e| die(2, e))
        .unwrap_or(30)
        .max(1);
    let state = a
        .get("state")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| dir.join("agent.json"));
    let (ca_file, client_file) = (dir.join("ca.pem"), dir.join("client.pem"));
    if client_file.exists() {
        die(
            2,
            format!(
                "{} exists already: this host has joined (give another --dir to join again)",
                client_file.display()
            ),
        );
    }
    std::fs::create_dir_all(dir).unwrap_or_else(|e| die(2, format!("{}: {e}", dir.display())));
    let pk = if state.exists() {
        let key = Agent::open(&state).unwrap_or_else(|e| die(2, e)).key();
        if a.flag("mldsa44") && !key.contains('+') {
            die(
                2,
                format!(
                    "{}: this agent signs with Ed25519 alone (join without --mldsa44, then \
                     mnz-agent add-mldsa44)",
                    state.display()
                ),
            );
        }
        key
    } else if a.flag("mldsa44") {
        Agent::init_hybrid(&state, &token.tenant, &token.host, None).unwrap_or_else(|e| die(2, e))
    } else {
        to_hex(&Agent::init(&state, &token.tenant, &token.host).unwrap_or_else(|e| die(2, e)))
    };
    let joined = mnz1996_ledger::net::join(
        &token,
        connect,
        server_name,
        &pk,
        Duration::from_secs(timeout),
    )
    .unwrap_or_else(|e| die(1, e));
    mnz1996_ledger::enroll::write_atomic(&ca_file, joined.ca_pem.as_bytes(), false)
        .unwrap_or_else(|e| die(2, e));
    mnz1996_ledger::enroll::write_atomic(&client_file, joined.client_pem.as_bytes(), true)
        .unwrap_or_else(|e| die(2, e));
    note(format!(
        "joined as {}/{}: agent key {}{}, client certificate in {}",
        token.tenant,
        token.host,
        pk.split('+').next().unwrap_or_default(),
        if pk.contains('+') {
            " (and its ML-DSA-44 key)"
        } else {
            ""
        },
        client_file.display()
    ));
    note(format!(
        "now: mnz-agent run --state {} SOURCE --heartbeat 60 | mnz-send --connect INGEST-ADDR --server-name {server_name} --ca {} --cert {} --key {}",
        state.display(),
        ca_file.display(),
        client_file.display(),
        client_file.display()
    ));
}

/// `--tpm-pcrs` and `--tpm-tcti`.
fn tpm_args(a: &Args) -> (Vec<u8>, Option<&str>) {
    let pcrs = match a.get("tpm-pcrs") {
        Some(l) => tpm::parse_pcrs(l).unwrap_or_else(|e| die(2, e)),
        None => Vec::new(),
    };
    (pcrs, a.get("tpm-tcti"))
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
type SendEvent<'a> = dyn FnMut(&mut Agent, &str, &str, &str, u64) + 'a;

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

/// What every source shares: how often to beat, when to change keys.
struct Common {
    follow: bool,
    heartbeat: u64,
    epoch_events: u64,
}

impl Common {
    /// How long to wait for the next entry before a heartbeat is due.
    fn wait(&self, last: Instant) -> Duration {
        if self.heartbeat == 0 {
            return Duration::from_secs(3600);
        }
        Duration::from_secs(self.heartbeat).saturating_sub(last.elapsed())
    }
}

/// The agent, bound to `source`, after its unconfirmed lines are out.
fn start(state: &Path, source: &str, out: &mut impl Write) -> Agent {
    let mut ag = Agent::open(state).unwrap_or_else(|e| die(2, e));
    ag.claim_source(source).unwrap_or_else(|e| die(2, e));
    emit(out, &ag.startup_lines());
    ag
}

fn run(a: &Args, state: &Path) {
    let file = a.get("file");
    let journal = a.flag("journal");
    let syslog = a.get("syslog-udp").is_some() || a.get("syslog-tcp").is_some();
    if [file.is_some(), journal, syslog]
        .iter()
        .filter(|&&s| s)
        .count()
        != 1
    {
        die(
            2,
            format!("run reads one source: --file LOG, --journal, or --syslog-udp/--syslog-tcp ADDR\n\n{USAGE}"),
        );
    }
    if file.is_none() && a.get("severity").is_some() {
        die(
            2,
            "--severity is for --file: journal entries and syslog messages carry their own",
        );
    }
    let common = Common {
        follow: a.flag("follow"),
        heartbeat: a
            .u64_opt("heartbeat")
            .unwrap_or_else(|e| die(2, e))
            .unwrap_or(60),
        epoch_events: a
            .u64_opt("epoch-events")
            .unwrap_or_else(|e| die(2, e))
            .unwrap_or(1000),
    };
    match file {
        Some(f) => run_file(a, state, f, &common),
        None if journal => run_journal(a, state, &common),
        None => run_syslog(a, state, &common),
    }
}

fn run_file(a: &Args, state: &Path, file: &str, c: &Common) {
    let (follow, heartbeat, epoch_events) = (c.follow, c.heartbeat, c.epoch_events);
    let typ = a.get("type").unwrap_or("log.line").to_string();
    let sev = a.get("severity").unwrap_or("info").to_string();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut ag = start(state, "file", &mut out);

    let mut send = |ag: &mut Agent, typ: &str, sev: &str, payload: &str, consumed: u64| {
        let lines = ag
            .event(typ, sev, payload, consumed, epoch_events)
            .unwrap_or_else(|e| die(2, e));
        emit(&mut out, &lines);
    };
    // A file shorter than the position in it was cut back: say so, and read
    // it from its start. Also for a renamed file that this agent still holds.
    let notice_cut = |f: &File, ag: &mut Agent, send: &mut SendEvent| {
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

/// `journalctl` printing entries as JSON, every field whole.
fn journalctl(unit: Option<&str>) -> Command {
    let mut c = Command::new("journalctl");
    c.args(["-o", "json", "--all", "--no-pager", "--quiet"])
        .stdin(Stdio::null());
    if let Some(u) = unit {
        c.arg(format!("--unit={u}"));
    }
    c
}

/// What the journal reader hands on.
enum JLine {
    Line(String),
    /// A line longer than [`MAX_JOURNAL_LINE`]: its first bytes, its last
    /// bytes and its length. The rest was read past, not kept.
    Oversized(Vec<u8>, Vec<u8>, u64),
    End,
}

/// The first and the last bytes of an overlong line kept, to find its
/// cursor and number in.
const OVERSIZED_PREFIX: usize = 64 * 1024;

/// Lines from `r`, one by one, none longer than [`MAX_JOURNAL_LINE`] in
/// memory, then `End`.
fn lines_to(r: impl Read + Send + 'static, tx: SyncSender<JLine>) {
    std::thread::spawn(move || {
        let mut r = BufReader::new(r);
        let mut buf = Vec::new();
        let mut tail = Vec::new(); // of a line found too long
        let mut len: u64 = 0; // of the current line, kept or not
        loop {
            let (got, newline) = match r.fill_buf() {
                Ok([]) | Err(_) => break,
                Ok(b) => match b.iter().position(|&c| c == b'\n') {
                    Some(i) => (&b[..i], Some(i + 1)),
                    None => (b, None),
                },
            };
            let was_over = len > MAX_JOURNAL_LINE as u64;
            len += got.len() as u64;
            if len <= MAX_JOURNAL_LINE as u64 {
                buf.extend_from_slice(got);
            } else {
                if !was_over {
                    // too long: keep its first bytes and, from here on, its last
                    tail = buf[buf.len().saturating_sub(OVERSIZED_PREFIX)..].to_vec();
                    buf.truncate(OVERSIZED_PREFIX);
                }
                tail.extend_from_slice(got);
                if tail.len() > 2 * OVERSIZED_PREFIX {
                    tail.drain(..tail.len() - OVERSIZED_PREFIX);
                }
            }
            let used = newline.unwrap_or(got.len());
            r.consume(used);
            if newline.is_none() {
                continue;
            }
            let item = if len > MAX_JOURNAL_LINE as u64 {
                let cut = tail.len().saturating_sub(OVERSIZED_PREFIX);
                tail.drain(..cut);
                JLine::Oversized(std::mem::take(&mut buf), std::mem::take(&mut tail), len)
            } else {
                let line = String::from_utf8_lossy(&buf);
                JLine::Line(line.trim_end_matches('\r').to_string())
            };
            buf.clear();
            len = 0;
            if tx.send(item).is_err() {
                return;
            }
        }
        if !buf.is_empty() {
            let _ = tx.send(JLine::Line(String::from_utf8_lossy(&buf).into_owned()));
        }
        let _ = tx.send(JLine::End);
    });
}

/// Sign the event for a journal entry, after one for any entries gone
/// before it (see [`journal_seq_step`]). `unread` lines since the last entry
/// and entries logged without their number were read, not gone; an entry
/// without its number keeps the count, saved with it, since the lines
/// before it are not read again.
#[allow(clippy::too_many_arguments)]
fn journal_signed(
    ag: &mut Agent,
    unread: &mut u64,
    typ: &str,
    severity: &str,
    payload: &str,
    cursor: &str,
    seq: Option<(String, u64)>,
    epoch_events: u64,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let read = unread.saturating_add(ag.journal_unnumbered);
    let keep = match seq {
        Some((id, n)) => {
            let (said, keep) = journal_seq_step(ag.journal_seq.as_ref(), (&id, n), read);
            if let Some((t, p)) = said {
                out.extend(ag.event(t, "warn", &p, 0, epoch_events)?);
            }
            Some(keep)
        }
        None => {
            ag.journal_unnumbered = read;
            None
        }
    };
    out.extend(ag.journal_event(typ, severity, payload, cursor, keep, epoch_events)?);
    *unread = 0;
    Ok(out)
}

fn run_journal(a: &Args, state: &Path, c: &Common) {
    let typ = a.get("type").unwrap_or("journal.entry");
    let unit = a.get("unit");
    // one unit's entries are not numbered one by one: no gaps to find
    let numbered = unit.is_none();
    // lines read since the last entry logged that could not be read
    let mut unread = 0;
    let from = a.get("journal-from").unwrap_or("now");
    if from != "now" && from != "start" {
        die(2, format!("--journal-from: now or start, not {from}"));
    }
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut ag = start(state, "journal", &mut out);
    if !numbered {
        ag.forget_journal_numbers();
    }
    let failed = |o: &std::process::Output| {
        die(
            2,
            format!(
                "journalctl failed ({}): {}",
                o.status,
                String::from_utf8_lossy(&o.stderr).trim()
            ),
        )
    };
    if ag.cursor.is_none() && from == "now" {
        // a new agent: from the newest entry on, and the log says where
        let o = journalctl(unit)
            .args(["-n", "1"])
            .output()
            .unwrap_or_else(|e| die(2, format!("journalctl: {e}")));
        if !o.status.success() {
            failed(&o);
        }
        let text = String::from_utf8_lossy(&o.stdout);
        let newest = text.lines().rev().find_map(|l| journal_entry(l).ok());
        let cursor = newest.as_ref().map(|e| e.cursor.clone());
        let p = serde_json::json!({ "from": "now", "cursor": cursor }).to_string();
        let lines = match newest {
            Some(e) => {
                let seq = e.seq.filter(|_| numbered);
                let (t, ep) = ("agent.journal-start", c.epoch_events);
                journal_signed(&mut ag, &mut unread, t, "info", &p, &e.cursor, seq, ep)
            }
            None => ag.event("agent.journal-start", "info", &p, 0, c.epoch_events),
        };
        emit(&mut out, &lines.unwrap_or_else(|e| die(2, e)));
    }
    let mut cmd = journalctl(unit);
    if let Some(cur) = &ag.cursor {
        cmd.arg(format!("--after-cursor={cur}"));
    }
    if c.follow {
        cmd.arg("--follow");
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| die(2, format!("journalctl: {e}")));
    let (tx, rx) = sync_channel(1024);
    lines_to(child.stdout.take().expect("piped"), tx);
    let mut errs = child.stderr.take().expect("piped");
    let said = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = errs.read_to_string(&mut s);
        s
    });
    let mut last = Instant::now();
    loop {
        let lines = match rx.recv_timeout(c.wait(last)) {
            Ok(JLine::Line(line)) if line.is_empty() => continue,
            Ok(JLine::Oversized(head, tail, bytes)) => {
                match journal_field_in(&head, &tail, "__CURSOR") {
                    Some(cur) => {
                        let p = serde_json::json!({ "cursor": cur, "bytes": bytes });
                        let p = p.to_string();
                        let field = |k| journal_field_in(&head, &tail, k);
                        let seq = journal_seq(
                            field("__SEQNUM_ID").as_deref(),
                            field("__SEQNUM").as_deref(),
                        )
                        .filter(|_| numbered);
                        let t = "agent.journal-oversized";
                        let ep = c.epoch_events;
                        journal_signed(&mut ag, &mut unread, t, "warn", &p, &cur, seq, ep)
                    }
                    None => {
                        let p = serde_json::json!({
                            "error": format!("an entry of {bytes} bytes, no cursor at its ends"),
                        });
                        let p = p.to_string();
                        unread += 1;
                        ag.event("agent.journal-unreadable", "warn", &p, 0, c.epoch_events)
                    }
                }
            }
            Ok(JLine::Line(line)) => match journal_entry(&line) {
                Ok(e) => {
                    let seq = e.seq.filter(|_| numbered);
                    let (sev, ep) = (e.severity, c.epoch_events);
                    let un = &mut unread;
                    journal_signed(&mut ag, un, typ, sev, &e.payload, &e.cursor, seq, ep)
                }
                // never skipped without a word; the position stays put
                Err(err) => {
                    let mut f = serde_json::Map::new();
                    f.insert("error".into(), err.into());
                    let p = fit_payload(f, &line);
                    unread += 1;
                    ag.event("agent.journal-unreadable", "warn", &p, 0, c.epoch_events)
                }
            },
            Ok(JLine::End) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                if !c.follow || c.heartbeat == 0 {
                    continue;
                }
                let p = serde_json::json!({ "cursor": ag.cursor });
                ag.event(
                    AGENT_HEARTBEAT_EVENT,
                    "info",
                    &p.to_string(),
                    0,
                    c.epoch_events,
                )
            }
        };
        emit(&mut out, &lines.unwrap_or_else(|e| die(2, e)));
        last = Instant::now();
    }
    let status = child
        .wait()
        .unwrap_or_else(|e| die(2, format!("journalctl: {e}")));
    let said = said.join().unwrap_or_default();
    if !status.success() {
        die(2, format!("journalctl failed ({status}): {}", said.trim()));
    }
    if c.follow {
        die(2, format!("journalctl stopped: {}", said.trim()));
    }
}

/// What the syslog listeners hand on.
enum Got {
    Message(String, Vec<u8>),
    /// A TCP stream that cannot be read on; it is closed.
    Broken(String, String),
    /// A TCP connection closed at once: all places were taken.
    Refused(String),
}

/// Refusals are logged at most once a minute, with how many there were.
const REFUSED_EVERY: Duration = Duration::from_secs(60);

/// Connections taken at once over TCP; more are closed at once.
const MAX_TCP: usize = 64;

fn listen_addr(a: &Args, name: &str) -> Option<SocketAddr> {
    let v = a.get(name)?;
    let addr: SocketAddr = v.parse().unwrap_or_else(|_| {
        die(
            2,
            format!("--{name}: not an address like 127.0.0.1:514: {v}"),
        )
    });
    if !addr.ip().is_loopback() && !a.flag("allow-remote") {
        die(
            2,
            format!(
                "--{name} {v}: not a loopback address. Syslog has no authentication: \
                 anyone who reaches the port can send anything. Add --allow-remote \
                 to take messages from other machines"
            ),
        );
    }
    Some(addr)
}

fn udp_listener(sock: UdpSocket, tx: SyncSender<Got>) {
    std::thread::spawn(move || {
        let mut buf = vec![0u8; MAX_SYSLOG_MESSAGE];
        loop {
            match sock.recv_from(&mut buf) {
                Ok((n, peer)) => {
                    if tx
                        .send(Got::Message(format!("udp:{peer}"), buf[..n].to_vec()))
                        .is_err()
                    {
                        return;
                    }
                }
                Err(e) => {
                    note(format!("syslog over udp: {e}"));
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    });
}

fn tcp_stream(mut s: TcpStream, peer: String, tx: SyncSender<Got>, idle: Duration) {
    // a connection that sends nothing for `idle` gives its place back
    if s.set_read_timeout(Some(idle)).is_err() {
        return;
    }
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        while let Some(frame) = next_frame(&mut buf) {
            match frame {
                Ok(f) => {
                    if tx.send(Got::Message(peer.clone(), f)).is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Got::Broken(peer, e));
                    return;
                }
            }
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    // the last message of a stream may lack its newline
    if !buf.is_empty() {
        let _ = tx.send(Got::Message(peer, buf));
    }
}

fn tcp_listener(l: TcpListener, tx: SyncSender<Got>, idle: Duration) {
    let open = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let peer = s
                .peer_addr()
                .map_or_else(|_| "tcp:?".into(), |p| format!("tcp:{p}"));
            if open.fetch_add(1, Ordering::SeqCst) >= MAX_TCP {
                open.fetch_sub(1, Ordering::SeqCst);
                note(format!("{MAX_TCP} syslog connections open: {peer} closed"));
                if tx.send(Got::Refused(peer)).is_err() {
                    return;
                }
                continue;
            }
            let (tx, open) = (tx.clone(), open.clone());
            std::thread::spawn(move || {
                tcp_stream(s, peer, tx, idle);
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
}

fn run_syslog(a: &Args, state: &Path, c: &Common) {
    let typ = a.get("type").unwrap_or("syslog.message");
    let (udp, tcp) = (listen_addr(a, "syslog-udp"), listen_addr(a, "syslog-tcp"));
    let idle = a
        .u64_opt("syslog-idle")
        .unwrap_or_else(|e| die(2, e))
        .unwrap_or(600);
    if idle == 0 {
        die(2, "--syslog-idle: at least 1 second");
    }
    let idle = Duration::from_secs(idle);
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut ag = start(state, "syslog", &mut out);
    let (tx, rx): (SyncSender<Got>, Receiver<Got>) = sync_channel(4096);
    if let Some(addr) = udp {
        let sock =
            UdpSocket::bind(addr).unwrap_or_else(|e| die(2, format!("--syslog-udp {addr}: {e}")));
        let at = sock.local_addr().unwrap_or(addr);
        note(format!("syslog over udp on {at}"));
        udp_listener(sock, tx.clone());
    }
    if let Some(addr) = tcp {
        let l =
            TcpListener::bind(addr).unwrap_or_else(|e| die(2, format!("--syslog-tcp {addr}: {e}")));
        let at = l.local_addr().unwrap_or(addr);
        note(format!("syslog over tcp on {at}"));
        tcp_listener(l, tx.clone(), idle);
    }
    drop(tx);
    let mut taken: u64 = 0;
    let (mut refused, mut refused_said): (u64, Option<Instant>) = (0, None);
    let mut last = Instant::now();
    loop {
        let lines = match rx.recv_timeout(c.wait(last)) {
            Ok(Got::Message(peer, data)) => {
                let m = syslog_message(&data, &peer);
                taken += 1;
                ag.event(typ, m.severity, &m.payload, 0, c.epoch_events)
            }
            Ok(Got::Broken(peer, error)) => {
                let p = serde_json::json!({ "peer": peer, "error": error });
                ag.event(
                    "agent.syslog-stream-broken",
                    "warn",
                    &p.to_string(),
                    0,
                    c.epoch_events,
                )
            }
            Ok(Got::Refused(peer)) => {
                refused += 1;
                if refused_said.is_some_and(|t| t.elapsed() < REFUSED_EVERY) {
                    continue;
                }
                let p = serde_json::json!({ "peer": peer, "refused": refused, "open": MAX_TCP });
                refused = 0;
                refused_said = Some(Instant::now());
                ag.event(
                    "agent.syslog-refused",
                    "warn",
                    &p.to_string(),
                    0,
                    c.epoch_events,
                )
            }
            Err(RecvTimeoutError::Disconnected) => die(2, "syslog listeners stopped"),
            Err(RecvTimeoutError::Timeout) => {
                if c.heartbeat == 0 {
                    continue;
                }
                // refusals not yet logged go with the heartbeat
                let p = serde_json::json!({ "messages": taken, "refused": refused });
                refused = 0;
                ag.event(
                    AGENT_HEARTBEAT_EVENT,
                    "info",
                    &p.to_string(),
                    0,
                    c.epoch_events,
                )
            }
        };
        emit(&mut out, &lines.unwrap_or_else(|e| die(2, e)));
        last = Instant::now();
    }
}
