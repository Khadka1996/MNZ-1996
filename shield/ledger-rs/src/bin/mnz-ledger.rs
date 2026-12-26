//! mnz-ledger — persistent tamper-evident log (MNZ-1996-SHIELD).
//!
//!   mnz-ledger init          --store DIR [--pkcs11-module LIB --pkcs11-token LABEL --pkcs11-key LABEL]
//!   mnz-ledger pubkey        --store DIR
//!   mnz-ledger register-host --store DIR --tenant T --host H --key HEX
//!   mnz-ledger revoke-host   --store DIR --tenant T --host H --reason TEXT
//!   mnz-ledger join-token    --store DIR --tenant T --host H --ca ROOT.pem [--minutes N]
//!   mnz-ledger cancel-join   --store DIR --tenant T --host H
//!   mnz-ledger rotate-key    --store DIR [--pkcs11-module LIB --pkcs11-token LABEL --pkcs11-key NEW-LABEL]
//!   mnz-ledger append        --store DIR [--require-auth] [--checkpoint-every N]   (stdin: JSON lines)
//!   mnz-ledger checkpoint    --store DIR
//!   mnz-ledger archive       --store DIR --keep N
//!   mnz-ledger compress-archive --store DIR
//!   mnz-ledger seal-records  --store DIR      (from now on, payloads stored encrypted)
//!   mnz-ledger erase         --store DIR --tenant T --host H --before YYYY-MM-DD
//!   mnz-ledger prove         --store DIR [--counter C] [--index I] [--from-size M]
//!   mnz-ledger add-cosig     --store DIR [FILE|-]
//!   mnz-ledger verify-store  --store DIR [--witness-head HEAD.json]
//!   mnz-ledger silence       --store DIR --max-silence SECS [--now UNIX]
//!   mnz-ledger clock         --store DIR [--max-skew SECS] [--max-delay SECS]
//!   mnz-ledger alerts        --store DIR [--state FILE] [--exec PROGRAM] [--log FILE]
//!                            [--every SECS] [--max-silence SECS] [--min-free-mb N]
//!                            [--now UNIX] [--rules FILE [--rules-from now|start]]
//!   mnz-ledger metrics       --store DIR [--out FILE] [--every SECS] [--alerts-state FILE]
//!   mnz-ledger export-otlp   --store DIR --endpoint URL --state FILE [--from start|now]
//!                            [--every SECS] [--batch N] [--service-name NAME] [--timeout SECS]
//!                            [--ca FILE [--client-cert FILE --client-key FILE]]
//!   mnz-ledger decoy-new     --store DIR --kind KIND --label TEXT [--value TEXT]
//!   mnz-ledger decoys        --store DIR
//!   mnz-ledger decoy-touches --store DIR
//!   mnz-ledger c2sp-init     --store DIR --origin NAME [--pkcs11-module LIB --pkcs11-token LABEL --pkcs11-key LABEL]
//!   mnz-ledger c2sp-vkeys    --store DIR
//!   mnz-ledger c2sp-checkpoint --store DIR
//!   mnz-ledger c2sp-export   --store DIR --out DIR
//!   mnz-ledger c2sp-witness  --store DIR --url URL --witness-vkeys FILE [--ca CA.pem]
//!                            [--timeout SECS]
//!
//! C2SP interop (c2sp.org): c2sp-init gives the log a C2SP origin and keys
//! (Ed25519 + ML-DSA-44, in STORE/c2sp.json); from then on every checkpoint
//! is also signed as a standard C2SP checkpoint over the RFC 6962 tree.
//! c2sp-vkeys prints the two verifier keys for C2SP clients; c2sp-export
//! writes the log as static tlog-tiles (checkpoint, tiles, entry bundles)
//! for any web server to serve. c2sp-witness gets the latest C2SP checkpoint
//! cosigned by a C2SP witness (c2sp.org/tlog-witness, e.g. `mnz-witness
//! c2sp-serve` or litewitness) and prints it with the cosignatures; every
//! key in FILE (one vkey per line) must have cosigned it.
//!
//! With the `--pkcs11-*` options the log's Ed25519 key is generated inside a
//! PKCS#11 token (HSM) and never leaves it; the PIN is read from
//! `MNZ_PKCS11_PIN_FILE` (a mode-0600 file) or `MNZ_PKCS11_PIN`, and is only
//! needed by commands that sign (init, checkpoint, append, rotate-key).
//!
//! rotate-key: the old and the new key both sign a handover statement, it
//! is logged, the old key signs one last checkpoint covering it, and the new
//! key takes over. Witnesses and auditors that pinned the old key follow the
//! rotation (bundles carry it).
//!
//! archive moves all but the newest N events out of events.jsonl into a new
//! file in STORE/archive/ (nothing is deleted). Proofs, checkpoints and new
//! events go on as before. An archived file may be moved elsewhere; it is
//! needed again only to read its events, for verify-store, and to open the
//! store if its saved index (STORE/index/) is lost.
//!
//! compress-archive replaces each archived file with a gzip copy (NAME.gz,
//! which zcat reads), after decompressing the copy to check it holds the
//! same bytes. The store reads it as before; reading one event in it
//! decompresses the file up to that event.
//!
//! export-otlp sends the log's events to an OpenTelemetry Collector
//! (OTLP/HTTP, JSON), in order, each with its index in the log, its leaf
//! hash and the newest checkpoint covering it. The position is kept in
//! --state, saved once the Collector has taken each batch: after a crash or
//! a busy Collector the same events go again (the index lets a SIEM drop
//! duplicates), and none is skipped. A log that lost or changed an event
//! already sent is refused. https:// needs --ca, the CA that issued the
//! Collector's certificate.
//!
//! register-host, revoke-host, rotate-key, checkpoint, archive and
//! compress-archive also work while
//! `mnz-ingest` runs on the store: they are sent over its local admin socket
//! (STORE/admin/admin.sock) and applied by the server between events.
//!
//! Exit code: 0 = ok, 1 = check failed / refused, 2 = usage or I/O error.

use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};
use std::time::{Duration, Instant};

use mnz1996_ledger::admin::{self, AdminPkcs11, AdminReply, AdminRequest};
use mnz1996_ledger::alerts::{self, free_bytes, Limits, Observed, State, MAX_SEEN_PER_ROUND};
use mnz1996_ledger::approval::{self, AdminKey, DecoyOpening, Role, Roster, Signed};
use mnz1996_ledger::cli::Args;
use mnz1996_ledger::decoy::Kind;
use mnz1996_ledger::enroll;
use mnz1996_ledger::metrics;
use mnz1996_ledger::otlp;
use mnz1996_ledger::rules::Rules;
use mnz1996_ledger::store::{ClockFault, Outcome, Store, StoredCosig, MAX_LINE};

const USAGE: &str = "mnz-ledger — persistent tamper-evident log

USAGE:
  mnz-ledger init          --store DIR [--pkcs11-module LIB --pkcs11-token LABEL --pkcs11-key LABEL]
  mnz-ledger pubkey        --store DIR
  mnz-ledger register-host --store DIR --tenant T --host H --key HEX
  mnz-ledger revoke-host   --store DIR --tenant T --host H --reason TEXT
  mnz-ledger join-token    --store DIR --tenant T --host H --ca ROOT.pem [--minutes N]
  mnz-ledger cancel-join   --store DIR --tenant T --host H
  mnz-ledger rotate-key    --store DIR [--pkcs11-module LIB --pkcs11-token LABEL --pkcs11-key NEW-LABEL]
  mnz-ledger append        --store DIR [--require-auth] [--checkpoint-every N]  (JSON lines on stdin)
  mnz-ledger checkpoint    --store DIR
  mnz-ledger archive       --store DIR --keep N
  mnz-ledger compress-archive --store DIR
  mnz-ledger seal-records  --store DIR      (from now on, payloads stored encrypted)
  mnz-ledger erase         --store DIR --tenant T --host H --before YYYY-MM-DD
  mnz-ledger prove         --store DIR [--counter C] [--index I] [--from-size M]
  mnz-ledger add-cosig     --store DIR [FILE|-]
  mnz-ledger verify-store  --store DIR [--witness-head HEAD.json]   (after a restore)
  mnz-ledger silence       --store DIR --max-silence SECS [--now UNIX]
  mnz-ledger clock         --store DIR [--max-skew SECS] [--max-delay SECS]
  mnz-ledger alerts        --store DIR [--state FILE] [--exec PROGRAM] [--log FILE]
                           [--every SECS] [--max-silence SECS] [--min-free-mb N]
                           [--now UNIX] [--rules FILE [--rules-from now|start]]
  mnz-ledger metrics       --store DIR [--out FILE] [--every SECS] [--alerts-state FILE]
  mnz-ledger export-otlp   --store DIR --endpoint URL --state FILE [--from start|now]
                           [--every SECS] [--batch N] [--service-name NAME] [--timeout SECS]
                           [--ca FILE [--client-cert FILE --client-key FILE]]
  mnz-ledger decoy-new     --store DIR --kind KIND --label TEXT [--value TEXT]
                           (KIND: api-key, cloud-key, db-record, admin-user, config-file)
  mnz-ledger decoys        --store DIR
  mnz-ledger decoy-touches --store DIR
  mnz-ledger c2sp-init     --store DIR --origin NAME [--pkcs11-module LIB --pkcs11-token LABEL --pkcs11-key LABEL]
  mnz-ledger c2sp-vkeys    --store DIR
  mnz-ledger c2sp-checkpoint --store DIR
  mnz-ledger c2sp-export   --store DIR --out DIR
  mnz-ledger c2sp-witness  --store DIR --url URL --witness-vkeys FILE [--ca CA.pem]
                           [--timeout SECS]

NAMED ADMINISTRATORS (once a roster is set, admin commands need approvals):
  mnz-ledger admin-key     --out FILE --name NAME [--roles hosts,keys,decoys,storage,roster]
  mnz-ledger set-roster    --store DIR --roster FILE --propose OUT --admin-key KEY
  mnz-ledger COMMAND ...   --propose OUT --admin-key KEY [--hours N]
                           (any admin command above: write a proposal you sign, instead of acting)
  mnz-ledger show          FILE                   (what a proposal asks for)
  mnz-ledger approve       FILE --admin-key KEY [--yes]  (asks on a terminal; --yes otherwise)
  mnz-ledger submit        --store DIR FILE [--ca ROOT.pem]  (--ca for a join token)
  mnz-ledger roster        --store DIR
  mnz-ledger admin-log     --store DIR
";

/// Exit with `msg`, escaped: it can carry text from a file or an argument.
fn die(code: i32, msg: impl std::fmt::Display) -> ! {
    eprintln!("mnz-ledger: {}", shown(&msg.to_string()));
    exit(code)
}

/// [`die`] with the usage after it, as written.
fn die_usage(msg: impl std::fmt::Display) -> ! {
    eprintln!("mnz-ledger: {}\n\n{USAGE}", shown(&msg.to_string()));
    exit(2)
}

/// A POST to a C2SP witness: path and body in, the response out.
type C2spPost = Box<dyn Fn(&str, &[u8]) -> Result<mnz1996_ledger::http1::Response, String>>;

/// How `c2sp-witness` reaches the witness at `url`: plain HTTP, or HTTPS
/// with `--ca` (the CA that issued the witness's certificate; no system
/// roots).
fn c2sp_transport(url: &str, ca: Option<&str>, timeout: u64) -> C2spPost {
    use mnz1996_ledger::http1::Endpoint;
    let timeout = std::time::Duration::from_secs(timeout);
    if !url.starts_with("https://") {
        if ca.is_some() {
            die(2, "--ca is for an https:// witness");
        }
        let ep = Endpoint::parse(url).unwrap_or_else(|e| die(2, format!("--url: {e}")));
        return Box::new(move |path, body| ep.request("POST", path, Some(body), timeout));
    }
    #[cfg(feature = "net")]
    {
        let ep = Endpoint::parse_https(url).unwrap_or_else(|e| die(2, format!("--url: {e}")));
        let ca = ca.unwrap_or_else(|| {
            die(
                2,
                "--ca: the CA that issued the witness's certificate (https://)",
            )
        });
        let tls = mnz1996_ledger::net::https_client_config(Path::new(ca), None)
            .unwrap_or_else(|e| die(2, format!("--ca: {e}")));
        Box::new(move |path, body| {
            mnz1996_ledger::net::https_request(
                &ep,
                tls.clone(),
                "POST",
                path,
                Some((body, "text/plain")),
                timeout,
            )
        })
    }
    #[cfg(not(feature = "net"))]
    die(
        2,
        "an https:// witness needs mnz-ledger built with the `net` feature",
    )
}

/// `verify-store --witness-head FILE`: does this store hold what the
/// witness countersigned? Ok: a line to print; Err: a problem. A head that
/// cannot be used is an input error (exit 2).
fn witness_head_check(s: &Store, file: &str) -> Result<String, String> {
    use mnz1996_ledger::witness::{compare_head, HeadCheck, WitnessHead};
    let mut text = String::new();
    std::fs::File::open(file)
        .and_then(|f| f.take(1 << 20).read_to_string(&mut text))
        .unwrap_or_else(|e| die(2, format!("{file}: {e}")));
    let h: WitnessHead = serde_json::from_str(&text).unwrap_or_else(|e| {
        die(
            2,
            format!("{file}: not a witness head (mnz-witness head): {e}"),
        )
    });
    let what = compare_head(&h, s.checkpoints()).unwrap_or_else(|e| die(2, format!("{file}: {e}")));
    let then = "do not write to it: its next checkpoint would contradict the witness's, \
                which is the evidence of a rewrite. Get the missing events from the standby \
                or a newer copy; see FAILURE-CASES.md";
    match what {
        HeadCheck::Holds { counter, size } => Ok(format!(
            "witness head: checkpoint {counter} (size {size}) is here, as countersigned by the witness"
        )),
        HeadCheck::Older { last, head: (c, n) } => {
            let ends = match last {
                Some((lc, ls)) => format!("ends at checkpoint {lc} (size {ls})"),
                None => "has no checkpoint".to_string(),
            };
            Err(format!(
                "this store {ends}: it is older than what the witness countersigned \
                 (checkpoint {c}, size {n}). It lacks events the witness saw; {then}"
            ))
        }
        HeadCheck::Differs { counter } => Err(format!(
            "checkpoint {counter} here differs from the one the witness countersigned: \
             this is not the log the witness saw (a restored backup written to since, a \
             rewrite, or the head of another log's witness); {then}"
        )),
    }
}

fn main() {
    // args_os: non-UTF-8 arguments are a clean error, never a panic.
    let argv = std::env::args_os().collect(); // nosemgrep
    let a = Args::parse(
        argv,
        &[
            "store",
            "tenant",
            "host",
            "key",
            "checkpoint-every",
            "counter",
            "index",
            "from-size",
            "max-silence",
            "max-skew",
            "max-delay",
            "kind",
            "label",
            "value",
            "now",
            "reason",
            "pkcs11-module",
            "pkcs11-token",
            "pkcs11-key",
            "origin",
            "out",
            "url",
            "witness-vkeys",
            "timeout",
            "keep",
            "state",
            "exec",
            "log",
            "log-tenant",
            "log-host",
            "every",
            "min-free-mb",
            "rules",
            "rules-from",
            "alerts-state",
            "endpoint",
            "witness-head",
            "from",
            "batch",
            "service-name",
            "ca",
            "client-cert",
            "client-key",
            "minutes",
            "propose",
            "admin-key",
            "hours",
            "roster",
            "name",
            "roles",
            "before",
        ],
        &["require-auth", "yes"],
    )
    .unwrap_or_else(|e| die_usage(e));
    if a.command.is_empty() || a.command == "help" {
        eprint!("{USAGE}");
        exit(2);
    }
    // the commands that need no store: people run them on their own machines
    match a.command.as_str() {
        "admin-key" => return admin_key_cmd(&a),
        "approve" => return approve_cmd(&a),
        "show" => return show_cmd(&a),
        _ => {}
    }
    let store = a.req("store").unwrap_or_else(|e| die(2, e));
    let dir = Path::new(store);
    let num = |n: &str| a.u64_opt(n).unwrap_or_else(|e| die(2, e));

    match a.command.as_str() {
        "init" => {
            let hsm = (
                a.get("pkcs11-module"),
                a.get("pkcs11-token"),
                a.get("pkcs11-key"),
            );
            match hsm {
                (None, None, None) => Store::init(dir),
                (Some(m), Some(t), Some(k)) => Store::init_with_pkcs11(dir, m, t, k),
                _ => die(
                    2,
                    "--pkcs11-module, --pkcs11-token and --pkcs11-key go together",
                ),
            }
            .unwrap_or_else(|e| die(2, e));
            let s = Store::open(dir, true).unwrap_or_else(|e| die(2, e));
            print_pubkey(&s);
            eprintln!(
                "created store {} (Ed25519 key: {}; keys.json is secret: back it up offline)",
                dir.display(),
                s.key_location()
            );
        }
        "pubkey" => print_pubkey(&Store::open(dir, false).unwrap_or_else(|e| die(2, e))),
        "join-token" => join_token(dir, &a),
        "cancel-join" => run_admin(
            dir,
            &a,
            AdminRequest::CancelJoin {
                tenant: a.req("tenant").unwrap_or_else(|e| die(2, e)).into(),
                host: a.req("host").unwrap_or_else(|e| die(2, e)).into(),
            },
        ),
        "revoke-host" => run_admin(
            dir,
            &a,
            AdminRequest::RevokeHost {
                tenant: a.req("tenant").unwrap_or_else(|e| die(2, e)).into(),
                host: a.req("host").unwrap_or_else(|e| die(2, e)).into(),
                reason: a.req("reason").unwrap_or_else(|e| die(2, e)).into(),
            },
        ),
        "rotate-key" => {
            let pkcs11 = match (
                a.get("pkcs11-module"),
                a.get("pkcs11-token"),
                a.get("pkcs11-key"),
            ) {
                (None, None, None) => None,
                (Some(m), Some(t), Some(k)) => Some(AdminPkcs11 {
                    module: m.into(),
                    token: t.into(),
                    key: k.into(),
                }),
                _ => die(
                    2,
                    "--pkcs11-module, --pkcs11-token and --pkcs11-key go together",
                ),
            };
            run_admin(dir, &a, AdminRequest::RotateKey { pkcs11 })
        }
        "register-host" => run_admin(
            dir,
            &a,
            AdminRequest::RegisterHost {
                tenant: a.req("tenant").unwrap_or_else(|e| die(2, e)).into(),
                host: a.req("host").unwrap_or_else(|e| die(2, e)).into(),
                key: a.req("key").unwrap_or_else(|e| die(2, e)).into(),
            },
        ),
        "append" => append(
            dir,
            a.flag("require-auth"),
            num("checkpoint-every").unwrap_or(0),
        ),
        "checkpoint" => run_admin(dir, &a, AdminRequest::Checkpoint {}),
        "archive" => {
            let keep = a
                .u64_opt("keep")
                .and_then(|v| v.ok_or_else(|| "--keep is required".into()))
                .unwrap_or_else(|e| die(2, e));
            run_admin(dir, &a, AdminRequest::Archive { keep })
        }
        "seal-records" => run_admin(dir, &a, AdminRequest::SealRecords {}),
        "erase" => run_admin(
            dir,
            &a,
            AdminRequest::Erase {
                tenant: a.req("tenant").unwrap_or_else(|e| die(2, e)).into(),
                host: a.req("host").unwrap_or_else(|e| die(2, e)).into(),
                before: a.req("before").unwrap_or_else(|e| die(2, e)).into(),
            },
        ),
        "compress-archive" => {
            // the slow part, outside the writer; it only switches files
            Store::prepare_compressed(dir).unwrap_or_else(|e| die(2, e));
            run_admin(dir, &a, AdminRequest::CompressArchive {})
        }
        "prove" => {
            let s = Store::open(dir, false).unwrap_or_else(|e| die(2, e));
            let b = s
                .prove(num("counter"), num("index"), num("from-size"))
                .unwrap_or_else(|e| die(1, e));
            println!("{}", b.to_json());
        }
        "add-cosig" => {
            let src = a.positional.first().map_or("-", String::as_str);
            let text = read_all(src);
            let c: StoredCosig = serde_json::from_str(&text)
                .unwrap_or_else(|e| die(1, format!("bad cosignature: {e}")));
            let mut s = Store::open_for_cosigs(dir).unwrap_or_else(|e| die(2, e));
            match s.add_cosig(c) {
                Ok(true) => eprintln!("cosignature stored"),
                Ok(false) => eprintln!("cosignature already stored"),
                Err(e) => die(1, e),
            }
        }
        "verify-store" => {
            let s = Store::open(dir, false).unwrap_or_else(|e| die(1, format!("FAIL: {e}")));
            let mut r = s.verify();
            let head = a.get("witness-head").map(|f| witness_head_check(&s, f));
            if let Some(Err(p)) = head.as_ref() {
                r.problems.push(p.clone());
            }
            eprintln!(
                "mnz-ledger verify-store: {} events, {} checkpoints",
                r.events, r.checkpoints
            );
            eprintln!(
                "  log key {} (is it the one you were given?)",
                mnz1996_ledger::bundle::to_hex(&s.key_id())
            );
            for v in s.c2sp_vkeys().iter().flatten() {
                eprintln!("  C2SP key {} (likewise)", v.encode());
            }
            for w in &r.warnings {
                eprintln!("  warn: {w}");
            }
            if let Some(Ok(held)) = &head {
                eprintln!("  {held}");
            }
            for p in &r.problems {
                eprintln!("  FAIL: {p}");
            }
            if r.problems.is_empty() {
                eprintln!("  => STORE OK");
            } else {
                eprintln!(
                    "  => STORE TAMPERED OR INVALID ({} problems)",
                    r.problems.len()
                );
                exit(1);
            }
        }
        "silence" => {
            let max = a
                .u64_opt("max-silence")
                .and_then(|v| v.ok_or_else(|| "--max-silence is required".into()))
                .unwrap_or_else(|e| die(2, e));
            let now = num("now").unwrap_or_else(now_secs);
            let s = Store::open(dir, false).unwrap_or_else(|e| die(2, e));
            let silent = s.silent_hosts(max, now);
            for (t, h, age) in &silent {
                println!("SILENT {t}/{h} for {age}s");
            }
            if !silent.is_empty() {
                exit(1);
            }
            eprintln!("all registered hosts reported within {max}s");
        }
        "alerts" => alerts_cmd(&a, dir),
        "metrics" => metrics_cmd(&a, dir),
        "export-otlp" => export_otlp_cmd(&a, dir),
        "clock" => {
            let (skew, delay) = (
                num("max-skew").unwrap_or(300),
                num("max-delay").unwrap_or(3600),
            );
            let s = Store::open(dir, false).unwrap_or_else(|e| die(2, e));
            let found = s.clock_faults(skew, delay).unwrap_or_else(|e| die(2, e));
            for r in &found {
                let what = match r.fault {
                    ClockFault::Ahead => "claims times in the future",
                    ClockFault::Late => "claims times long before its events arrived",
                    ClockFault::Back => "set its clock back",
                };
                println!(
                    "CLOCK {}/{} {what}: {} event(s), first {}, up to {}s",
                    r.tenant_id, r.host_id, r.events, r.first, r.worst
                );
            }
            if !found.is_empty() {
                exit(1);
            }
            eprintln!("every clock within {skew}s, every event within {delay}s");
        }
        "decoy-new" => {
            let get = |n: &str| a.req(n).unwrap_or_else(|e| die(2, e));
            let kind = Kind::parse(get("kind")).unwrap_or_else(|e| die(2, e));
            let (label, value) = (get("label"), a.get("value"));
            if let Some(out) = a.get("propose") {
                // sealed: the proposal names a commitment; the decoy itself
                // goes to the approvers in the file, never to the log
                let o = DecoyOpening::new(kind, label, value).unwrap_or_else(|e| die(2, e));
                let c = o.commitment().unwrap_or_else(|e| die(2, e));
                write_proposal(
                    dir,
                    &a,
                    out,
                    AdminRequest::SealedDecoy { commitment: c },
                    Some(o),
                );
            } else {
                run_admin(
                    dir,
                    &a,
                    AdminRequest::NewDecoy {
                        kind,
                        label: label.into(),
                        value: value.map(String::from),
                    },
                )
            }
        }
        "decoys" => {
            let s = Store::open(dir, false).unwrap_or_else(|e| die(2, e));
            for d in s.decoys() {
                println!("{d}");
            }
            if warn_decoys(&s) {
                exit(1);
            }
        }
        "decoy-touches" => {
            let s = Store::open(dir, false).unwrap_or_else(|e| die(2, e));
            let found = s.decoy_touches().unwrap_or_else(|e| die(2, e));
            for t in &found {
                println!(
                    "TOUCHED {} by {}/{}: {} event(s), first {}",
                    t.decoy, t.tenant_id, t.host_id, t.events, t.first
                );
            }
            if warn_decoys(&s) || !found.is_empty() {
                exit(1);
            }
            eprintln!("none of the {} decoys was touched", s.decoys().len());
        }
        "c2sp-init" => {
            let hsm = match (
                a.get("pkcs11-module"),
                a.get("pkcs11-token"),
                a.get("pkcs11-key"),
            ) {
                (None, None, None) => None,
                (Some(m), Some(t), Some(k)) => Some((m, t, k)),
                _ => die(
                    2,
                    "--pkcs11-module, --pkcs11-token and --pkcs11-key go together",
                ),
            };
            let origin = a.req("origin").unwrap_or_else(|e| die(2, e));
            let vkeys = Store::c2sp_init(dir, origin, hsm).unwrap_or_else(|e| die(1, e));
            for v in &vkeys {
                println!("{}", v.encode());
            }
            eprintln!(
                "C2SP identity {origin} created (c2sp.json is secret: back it up offline); \
                 every checkpoint from now on is also a C2SP checkpoint. Give C2SP clients \
                 the two verifier keys above."
            );
        }
        "c2sp-vkeys" => {
            let s = Store::open(dir, false).unwrap_or_else(|e| die(2, e));
            let vkeys = s
                .c2sp_vkeys()
                .unwrap_or_else(|| die(1, "this store has no C2SP identity (c2sp-init)"));
            for v in &vkeys {
                println!("{}", v.encode());
            }
        }
        "c2sp-checkpoint" => {
            let s = Store::open(dir, false).unwrap_or_else(|e| die(2, e));
            match s.c2sp_checkpoints().last() {
                Some(c) => print!("{}", c.note),
                None => die(1, "no C2SP checkpoint yet (c2sp-init, then checkpoint)"),
            }
        }
        "c2sp-export" => {
            let out = Path::new(a.req("out").unwrap_or_else(|e| die(2, e)));
            let s = Store::open(dir, false).unwrap_or_else(|e| die(2, e));
            let (w, u) = s.c2sp_export(out).unwrap_or_else(|e| die(1, e));
            eprintln!(
                "published to {}: {w} files written, {u} already up to date",
                out.display()
            );
        }
        "c2sp-witness" => {
            use mnz1996_ledger::c2sp::Vkey;
            use mnz1996_ledger::c2sp_witness::submit_via;
            let url = a.req("url").unwrap_or_else(|e| die(2, e));
            let post = c2sp_transport(url, a.get("ca"), num("timeout").unwrap_or(30).max(1));
            let vk_file = a.req("witness-vkeys").unwrap_or_else(|e| die(2, e));
            let text = std::fs::read_to_string(vk_file)
                .unwrap_or_else(|e| die(2, format!("{vk_file}: {e}")));
            let wkeys: Vec<Vkey> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(Vkey::parse)
                .collect::<Result<_, _>>()
                .unwrap_or_else(|e| die(2, format!("{vk_file}: {e}")));
            if wkeys.is_empty() {
                die(2, format!("{vk_file}: no witness key"));
            }
            let s = Store::open(dir, false).unwrap_or_else(|e| die(2, e));
            let note = match s.c2sp_checkpoints().last() {
                Some(c) => c.note.clone(),
                None => die(1, "no C2SP checkpoint yet (c2sp-init, then checkpoint)"),
            };
            let (cosigned, verified) = submit_via(
                &*post,
                &note,
                |old, new| s.c2sp_consistency_proof(old, new),
                &wkeys,
            )
            .unwrap_or_else(|e| die(1, format!("NOT COSIGNED: {e}")));
            print!("{cosigned}");
            for v in &verified {
                eprintln!(
                    "cosigned by {}+{:08x} at {}",
                    v.vkey.name,
                    v.vkey.key_id,
                    v.timestamp.unwrap_or(0)
                );
            }
        }
        "set-roster" => {
            let f = a.req("roster").unwrap_or_else(|e| die(2, e));
            let roster: Roster = serde_json::from_str(&read_all(f))
                .unwrap_or_else(|e| die(2, format!("{f}: not a roster: {e}")));
            roster
                .check()
                .unwrap_or_else(|e| die(2, format!("{f}: {e}")));
            if a.get("propose").is_none() {
                die(
                    2,
                    "a roster is set only with approvals: --propose FILE --admin-key KEY, \
                     then everyone it adds approves (and, if one is in force, as many of the \
                     current roster as it needs)",
                );
            }
            run_admin(dir, &a, AdminRequest::SetRoster { roster })
        }
        "submit" => submit_cmd(dir, &a),
        "roster" => {
            let s = Store::open(dir, false).unwrap_or_else(|e| die(2, e));
            match s.admin_roster() {
                Some(r) => println!("{}", serde_json::to_string_pretty(r).unwrap_or_default()),
                None => die(1, "no roster: whoever can reach the store administers it"),
            }
        }
        "admin-log" => {
            let s = Store::open(dir, false).unwrap_or_else(|e| die(2, e));
            for x in s.admin_actions() {
                let who = if x.names.is_empty() {
                    "(before the roster: nobody named)".to_string()
                } else {
                    x.names.join(", ")
                };
                println!("{}\t{}\t{}\t{who}", x.index, x.time, x.action);
            }
            let problems: Vec<String> = s
                .verify()
                .problems
                .into_iter()
                .filter(|p| p.contains("approv") || p.contains("roster"))
                .collect();
            for p in &problems {
                eprintln!("mnz-ledger: PROBLEM: {p}");
            }
            if !problems.is_empty() {
                exit(1);
            }
        }
        other => die_usage(format!("unknown command '{other}'")),
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Say which decoys are not watched although they should be.
fn warn_decoys(s: &Store) -> bool {
    for n in s.decoy_notes() {
        eprintln!("mnz-ledger: WARNING: {n}");
    }
    !s.decoy_notes().is_empty()
}

/// Open the store for writing. That also logs decoy alerts owed from a
/// crash, which the operator must hear about whatever the command is.
fn open_to_write(dir: &Path) -> Store {
    let mut s = Store::open(dir, true).unwrap_or_else(|e| die(2, e));
    warn_decoys(&s);
    for a in s.take_alerts() {
        eprintln!("mnz-ledger: {a}");
    }
    s
}

fn print_pubkey(s: &Store) {
    let v = admin::pubkey_json(s);
    println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
}

/// A write command: through the running mnz-ingest's admin socket if there
/// is one, else on the store directly. With `--propose OUT`, a proposal
/// signed with `--admin-key` is written to OUT instead.
fn run_admin(dir: &Path, a: &Args, req: AdminRequest) {
    if let Some(out) = a.get("propose") {
        return write_proposal(dir, a, out, req, None);
    }
    finish(admin_reply(dir, req));
}

fn load_admin_key(a: &Args) -> AdminKey {
    let f = a.req("admin-key").unwrap_or_else(|e| die(2, e));
    AdminKey::load(Path::new(f)).unwrap_or_else(|e| die(2, e))
}

fn signed_json(s: &Signed) -> String {
    serde_json::to_string_pretty(s).unwrap_or_default() + "\n"
}

fn read_signed(file: &str) -> Signed {
    serde_json::from_str(&read_all(file))
        .unwrap_or_else(|e| die(2, format!("{file}: not a proposal: {e}")))
}

/// Create `path` (never replacing a file), mode 0600: a sealed decoy's
/// file holds its secrets.
fn write_private(path: &str, text: &str) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()
}

fn write_proposal(
    dir: &Path,
    a: &Args,
    out: &str,
    req: AdminRequest,
    opening: Option<DecoyOpening>,
) {
    let key = load_admin_key(a);
    let hours = a
        .u64_opt("hours")
        .unwrap_or_else(|e| die(2, e))
        .unwrap_or(24);
    if hours == 0 || hours > 168 {
        die(
            2,
            "--hours must be 1..=168 (a proposal is void after at most 7 days)",
        );
    }
    let log = Store::open(dir, false)
        .unwrap_or_else(|e| die(2, e))
        .log_id();
    let op = approval::op_name(&req);
    let mut signed =
        approval::propose(&key, &log, req, now_secs() + hours * 3600).unwrap_or_else(|e| die(2, e));
    if opening.is_some() {
        eprintln!(
            "{out} holds the decoy's label and value: give it only to the approvers, and delete \
             it once submitted (the log never holds them)"
        );
    }
    signed.opening = opening;
    write_private(out, &signed_json(&signed)).unwrap_or_else(|e| die(2, format!("{out}: {e}")));
    eprintln!(
        "proposed {op} in {out}, approved by {}, void in {hours} h.\n\
         next: each approver runs  mnz-ledger approve {out} --admin-key THEIR-KEY\n\
         then anyone runs          mnz-ledger submit --store {} {out}",
        key.name,
        dir.display()
    );
}

/// `admin-key`: a new administrator key, and its roster entry.
fn admin_key_cmd(a: &Args) {
    let out = a.req("out").unwrap_or_else(|e| die(2, e));
    let name = a.req("name").unwrap_or_else(|e| die(2, e));
    let roles: Vec<Role> = a
        .get("roles")
        .map(|r| {
            r.split(',')
                .map(|x| {
                    serde_json::from_value(serde_json::Value::String(x.trim().into()))
                        .unwrap_or_else(|_| {
                            die(
                                2,
                                format!(
                                    "unknown role '{x}' (hosts, keys, decoys, storage, roster)"
                                ),
                            )
                        })
                })
                .collect()
        })
        .unwrap_or_default();
    let k = AdminKey::create(Path::new(out), name).unwrap_or_else(|e| die(2, e));
    println!(
        "{}",
        serde_json::to_string_pretty(&k.person(roles)).unwrap_or_default()
    );
    eprintln!(
        "admin key for {name} written to {out} (secret: keep it on your own machine). \
         Above is the entry for the roster."
    );
}

/// `text` as visible ASCII: anything else (control and invisible
/// characters, letters that look alike) is written as `\u{..}`, so a file
/// cannot rewrite or disguise what the terminal shows.
fn shown(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' || c == '\n' {
                c.to_string()
            } else {
                format!("\\u{{{:x}}}", c as u32)
            }
        })
        .collect()
}

/// What a proposal file asks for, as `show` and `approve` print it.
/// Refused if it is malformed, names someone invalid, or carries a decoy
/// that is not the one its proposal names.
fn describe(signed: &Signed) -> Result<String, String> {
    let p = approval::parse_proposal(&signed.proposal)?;
    for x in &signed.approvals {
        approval::check_name(&x.name)?;
    }
    let mut out = format!(
        "{} on log {}, void after {} (Unix time):\n{}\n",
        approval::op_name(&p.request),
        p.log,
        p.not_after,
        serde_json::to_string_pretty(&p.request).map_err(|e| e.to_string())?
    );
    match &signed.opening {
        Some(o) => {
            o.opens(&p.request)?;
            out += &format!(
                "the decoy (secret, never logged):\n{}\n",
                serde_json::to_string_pretty(o).map_err(|e| e.to_string())?
            );
        }
        None if matches!(p.request, AdminRequest::SealedDecoy { .. }) => {
            out += "the decoy itself is not in this file: do not approve what you cannot see\n";
        }
        None => {}
    }
    let names: Vec<&str> = signed.approvals.iter().map(|x| x.name.as_str()).collect();
    out += &format!(
        "signed so far by (checked when it is submitted): {}",
        names.join(", ")
    );
    Ok(shown(&out))
}

/// `show FILE`: what a proposal asks for, changing nothing.
fn show_cmd(a: &Args) {
    let file = a
        .positional
        .first()
        .unwrap_or_else(|| die(2, "usage: mnz-ledger show FILE"));
    let d = describe(&read_signed(file)).unwrap_or_else(|e| die(1, format!("{file}: {e}")));
    println!("{d}");
}

/// `approve FILE`: add your approval to a proposal, after reading what it
/// does: on a terminal it asks, otherwise `--yes` says you read it (`show`).
fn approve_cmd(a: &Args) {
    use std::io::IsTerminal;
    let file = a
        .positional
        .first()
        .unwrap_or_else(|| die(2, "usage: mnz-ledger approve FILE --admin-key KEY [--yes]"));
    let key = load_admin_key(a);
    let mut signed = read_signed(file);
    let d = describe(&signed).unwrap_or_else(|e| die(1, format!("{file}: {e}")));
    eprintln!("{} is asked to approve {d}", key.name);
    if !a.flag("yes") {
        if !std::io::stdin().is_terminal() {
            die(
                2,
                "not asked on a terminal: read it (mnz-ledger show FILE), then approve with --yes",
            );
        }
        eprint!("approve exactly this? type yes: ");
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .unwrap_or_else(|e| die(2, e));
        if answer.trim() != "yes" {
            die(1, "not approved");
        }
    }
    // the text signed is the text shown
    approval::approve(&mut signed, &key).unwrap_or_else(|e| die(1, e));
    let tmp = format!("{file}.tmp");
    let _ = std::fs::remove_file(&tmp);
    write_private(&tmp, &signed_json(&signed))
        .and_then(|_| std::fs::rename(&tmp, file))
        .unwrap_or_else(|e| die(2, format!("{file}: {e}")));
    eprintln!(
        "approved by {} ({} signatures)",
        key.name,
        signed.approvals.len()
    );
}

/// `submit FILE`: apply an approved proposal.
fn submit_cmd(dir: &Path, a: &Args) {
    let file = a
        .positional
        .first()
        .unwrap_or_else(|| die(2, "usage: mnz-ledger submit --store DIR FILE"));
    let signed = read_signed(file);
    let p = approval::parse_proposal(&signed.proposal).unwrap_or_else(|e| die(2, e));
    let req = AdminRequest::Approved {
        proposal: signed.proposal,
        approvals: signed.approvals,
        opening: signed.opening,
    };
    match p.request {
        AdminRequest::JoinToken { tenant, host, .. } => {
            let ca = token_ca(a);
            let r = admin_reply(dir, req);
            print_token(r, &tenant, &host, ca);
        }
        AdminRequest::CompressArchive {} => {
            Store::prepare_compressed(dir).unwrap_or_else(|e| die(2, e));
            finish(admin_reply(dir, req));
        }
        _ => finish(admin_reply(dir, req)),
    }
}

fn admin_reply(dir: &Path, req: AdminRequest) -> AdminReply {
    #[cfg(unix)]
    match admin::send(dir, &req, std::time::Duration::from_secs(600)) {
        Ok(Some(r)) => {
            eprintln!("(applied by the running mnz-ingest)");
            return r;
        }
        Ok(None) => {}
        Err(e) => die(2, e),
    }
    let mut s = open_to_write(dir);
    admin::apply(&mut s, &req)
}

/// `join-token`: a one-time token for a host to join with, naming the CA
/// (the first certificate of `--ca`) the host must find the server under.
fn join_token(dir: &Path, a: &Args) {
    let tenant = a.req("tenant").unwrap_or_else(|e| die(2, e));
    let host = a.req("host").unwrap_or_else(|e| die(2, e));
    let minutes = a
        .u64_opt("minutes")
        .unwrap_or_else(|e| die(2, e))
        .unwrap_or(enroll::DEFAULT_TOKEN_MINUTES);
    let req = AdminRequest::JoinToken {
        tenant: tenant.into(),
        host: host.into(),
        minutes,
    };
    if a.get("propose").is_some() {
        // the token is made when it is submitted (submit --ca)
        return run_admin(dir, a, req);
    }
    let ca = token_ca(a);
    print_token(admin_reply(dir, req), tenant, host, ca);
}

/// The CA a join token pins (the first certificate of `--ca`), read before
/// anything is asked of the store: a bad file must not cost a token.
fn token_ca(a: &Args) -> [u8; 32] {
    let ca_file = a.req("ca").unwrap_or_else(|e| die(2, e));
    let pem =
        std::fs::read_to_string(ca_file).unwrap_or_else(|e| die(2, format!("{ca_file}: {e}")));
    enroll::ca_pin(&pem).unwrap_or_else(|e| die(2, format!("{ca_file}: {e}")))
}

fn print_token(r: AdminReply, tenant: &str, host: &str, ca: [u8; 32]) {
    if !r.ok {
        die(1, r.message);
    }
    let secret = r
        .output
        .as_ref()
        .and_then(|o| o.get("secret"))
        .and_then(|v| v.as_str())
        .and_then(|h| mnz1996_ledger::bundle::from_hex(h).ok())
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .unwrap_or_else(|| die(2, "no token in the reply"));
    let t = enroll::Token {
        tenant: tenant.into(),
        host: host.into(),
        secret,
        ca,
    };
    println!("{}", t.encode());
    eprintln!("{}", r.message);
    eprintln!(
        "on the host: mnz-agent join --token TOKEN --connect JOIN-ADDR --server-name NAME --dir DIR"
    );
}

fn finish(r: AdminReply) {
    if !r.ok {
        die(1, r.message);
    }
    if let Some(serde_json::Value::String(text)) = &r.output {
        print!("{text}");
    } else if let Some(out) = &r.output {
        println!("{}", serde_json::to_string_pretty(out).unwrap_or_default());
    }
    eprintln!("{}", r.message);
}

fn read_all(src: &str) -> String {
    let reader: Box<dyn Read> = if src == "-" {
        Box::new(std::io::stdin())
    } else {
        Box::new(std::fs::File::open(src).unwrap_or_else(|e| die(2, format!("{src}: {e}"))))
    };
    let mut buf = String::new();
    reader
        .take(MAX_LINE as u64)
        .read_to_string(&mut buf)
        .unwrap_or_else(|e| die(2, e));
    buf
}

/// Stream JSON lines from stdin into the store. Each accepted event is on
/// disk (fsync) before the next line is read.
/// Lines written as one batch by `append`, with one sync.
const APPEND_BATCH: u64 = 256;

/// A write failed: the open batch is gone, input up to line `stored` is kept.
fn batch_lost(e: impl std::fmt::Display, stored: u64) -> ! {
    if stored == 0 {
        die(2, format!("{e}; no line is stored; send them all again"))
    }
    die(
        2,
        format!("{e}; lines 1 to {stored} are stored; send the lines after line {stored} again"),
    )
}

fn append(dir: &Path, require_auth: bool, every: u64) {
    let mut s = open_to_write(dir);
    let mut batched = 0u64;
    // input line number up to which everything is synced to disk
    let mut stored = 0u64;
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let (mut ok, mut dup, mut rej, mut gaps, mut since) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut buf = Vec::new();
    let mut lineno = 0u64;
    loop {
        buf.clear();
        // bounded read: a line longer than MAX_LINE is rejected, not buffered
        let n = (&mut input)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut buf)
            .unwrap_or_else(|e| die(2, e));
        if n == 0 {
            break;
        }
        lineno += 1;
        if buf.last() != Some(&b'\n') && n as u64 > MAX_LINE as u64 {
            // skip the rest of the oversized line
            let mut sink = Vec::new();
            let _ = input.read_until(b'\n', &mut sink);
        }
        let text = String::from_utf8_lossy(&buf);
        let line = text.trim_end_matches(['\n', '\r']);
        if line.trim().is_empty() {
            continue;
        }
        if batched == 0 {
            s.begin_batch().unwrap_or_else(|e| batch_lost(e, stored));
        }
        let outcome = s
            .submit(line, require_auth)
            .unwrap_or_else(|e| batch_lost(e, stored));
        batched += 1;
        if batched == APPEND_BATCH {
            s.commit_batch().unwrap_or_else(|e| batch_lost(e, stored));
            (batched, stored) = (0, lineno);
        }
        for a in s.take_alerts() {
            eprintln!("line {lineno}: {a}");
        }
        match outcome {
            Outcome::Accepted { gap } => {
                ok += 1;
                since += 1;
                if let Some((from, to)) = gap {
                    gaps += 1;
                    eprintln!(
                        "line {lineno}: accepted with sequence GAP (expected {from}, got {to})"
                    );
                }
            }
            Outcome::AlreadyLogged => dup += 1,
            Outcome::Rejected(r) => {
                rej += 1;
                eprintln!("line {lineno}: REJECTED: {r}");
            }
        }
        if every > 0 && since >= every {
            if batched > 0 {
                s.commit_batch().unwrap_or_else(|e| batch_lost(e, stored));
                (batched, stored) = (0, lineno);
            }
            s.checkpoint().unwrap_or_else(|e| die(2, e));
            since = 0;
        }
    }
    if batched > 0 {
        s.commit_batch().unwrap_or_else(|e| batch_lost(e, stored));
    }
    if every > 0 && since > 0 {
        s.checkpoint().unwrap_or_else(|e| die(2, e));
    }
    eprintln!("accepted {ok}, already logged {dup}, rejected {rej}, gaps {gaps}");
}

/// How long a delivery program may take with one alert.
const EXEC_TIMEOUT: Duration = Duration::from_secs(30);

/// One look at the store: the new alerts. The store is opened the first
/// time and refreshed after; after an error it is opened afresh.
fn look(
    store: &mut Option<Store>,
    dir: &Path,
    st: &mut State,
    limits: Limits,
    rules: Option<(&Rules, bool)>,
    now: u64,
) -> Result<Vec<serde_json::Value>, String> {
    match store {
        Some(s) => s.refresh()?,
        None => *store = Some(Store::open(dir, false)?),
    }
    let s = store.as_ref().expect("opened above");
    // the rules on a copy of their counts: if an event cannot be read,
    // nothing of what they counted is kept and the next look starts over;
    // the other checks go on all the same
    let mut found = Vec::new();
    let mut trouble = Vec::new();
    if let Some((rules, from_start)) = rules {
        match search(s, st, rules, from_start, now) {
            Ok(done) => {
                st.events_seen = Some(done.size);
                st.windows = done.windows;
                found = done.alerts;
                trouble = alerts::rules_trouble(st, now, None);
            }
            Err(e) => trouble = alerts::rules_trouble(st, now, Some(&e)),
        }
    }
    let silent = if limits.max_silence > 0 {
        s.silent_hosts(limits.max_silence, now)
    } else {
        Vec::new()
    };
    let seen = Observed {
        now,
        size: s.size(),
        silent: &silent,
        anomalies: s.seq_anomalies(),
        free: free_bytes(s.dir()),
    };
    let mut out = alerts::check(st, limits, &seen);
    out.extend(trouble);
    out.extend(found);
    Ok(out)
}

/// What one search by the detection rules found.
struct Searched {
    /// The log's size searched to.
    size: u64,
    /// The rules' counts after it.
    windows: std::collections::BTreeMap<String, Vec<u64>>,
    alerts: Vec<serde_json::Value>,
}

/// The detection rules over the events not yet searched. Nothing in `st`
/// changes: the caller keeps the result only if all of it was read.
fn search(
    s: &Store,
    st: &State,
    rules: &Rules,
    from_start: bool,
    now: u64,
) -> Result<Searched, String> {
    let size = s.size();
    let mut w = st.windows.clone();
    rules.forget_others(&mut w);
    let from = match st.events_seen {
        Some(n) if n <= size => n,
        Some(_) => {
            w.clear(); // the log shrank: a rollback alert says so
            size
        }
        None if from_start => 0,
        None => size,
    };
    let from = usize::try_from(from).map_err(|_| "size overflow")?;
    let mut found = Vec::new();
    let mut more = 0;
    s.events_opened(from, usize::MAX, |i, e, _| {
        for x in rules.event(&mut w, i, e, now) {
            if found.len() < MAX_SEEN_PER_ROUND {
                found.push(x);
            } else {
                more += 1;
            }
        }
    })?;
    if more > 0 {
        found.push(serde_json::json!({
            "alert": "seen", "kind": "rule", "key": "rule:more", "time": now, "more": more,
            "message": format!("{more} more rule matches in this look"),
        }));
    }
    Ok(Searched {
        size,
        windows: w,
        alerts: found,
    })
}

/// Hand one alert to `prog` on its stdin; Err says why it was not taken.
fn hand_on(prog: &str, alert: &serde_json::Value) -> Result<(), String> {
    let mut c = Command::new(prog)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let line = format!("{alert}\n");
    let wrote = c.stdin.take().expect("piped").write_all(line.as_bytes());
    let start = Instant::now();
    loop {
        if let Some(status) = c.try_wait().map_err(|e| e.to_string())? {
            if !status.success() {
                return Err(status.to_string());
            }
            return wrote.map_err(|e| format!("it did not read the alert: {e}"));
        }
        if start.elapsed() > EXEC_TIMEOUT {
            let _ = c.kill();
            let _ = c.wait();
            return Err(format!("no answer in {} s", EXEC_TIMEOUT.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Watch the store for silence, gaps, a nearly full disk and a log that
/// shrank. Each alert is a JSON line on stdout and, with --exec, given to
/// PROGRAM on its stdin; one it does not take waits in the state file.
/// `mnz-ledger metrics`: the store, and with `--alerts-state` the alerts,
/// as Prometheus text on stdout or, with `--out`, in a file replaced whole
/// (for node_exporter's textfile collector). A store that cannot be read
/// gives `mnz_store_up 0` and exit status 1; a bad alerts state file is a
/// usage error (2), not "no alerts".
fn metrics_cmd(a: &Args, dir: &Path) {
    let every = a.u64_opt("every").unwrap_or_else(|e| die(2, e));
    if every == Some(0) {
        die(2, "--every: at least 1 second");
    }
    if a.get("out") == Some("") {
        die(2, "--out: a file to write the metrics to");
    }
    let out = a.get("out").map(PathBuf::from);
    let alerts_state = a.get("alerts-state").map(PathBuf::from);
    let mut store: Option<Store> = None;
    loop {
        let opened = match store.as_mut() {
            Some(s) => s.refresh(),
            None => Store::open(dir, false).map(|s| store = Some(s)),
        };
        let mut text = match opened {
            Ok(()) => {
                let s = store.as_ref().expect("opened above");
                metrics::of_store(s, free_bytes(s.dir()))
            }
            Err(e) => {
                store = None;
                eprintln!("mnz-ledger metrics: {e}");
                metrics::down()
            }
        };
        let up = store.is_some();
        if let Some(p) = &alerts_state {
            let st = State::load(p).unwrap_or_else(|e| die(2, e));
            text.push_str(&metrics::of_alerts(&st));
        }
        match &out {
            Some(f) => metrics::write_file(f, &text).unwrap_or_else(|e| die(2, e)),
            None => {
                let mut o = std::io::stdout().lock();
                if o.write_all(text.as_bytes())
                    .and_then(|_| o.flush())
                    .is_err()
                {
                    die(2, "output closed");
                }
            }
        }
        let Some(secs) = every else {
            exit(if up { 0 } else { 1 });
        };
        std::thread::sleep(Duration::from_secs(secs));
    }
}

/// Why an export round ended early.
enum Stop {
    /// The store could not be read: maybe later (exit 2 when not following).
    Store(String),
    /// The Collector is busy or unreachable: the same events go again.
    Again(String),
    /// Nothing will get better by trying again.
    Fatal(i32, String),
}

/// The most bytes in one export request.
const OTLP_MAX_BODY: usize = 4 << 20;

fn export_otlp_cmd(a: &Args, dir: &Path) {
    let num = |n: &str| a.u64_opt(n).unwrap_or_else(|e| die(2, e));
    let url = a
        .get("endpoint")
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| {
            die(
            2,
            "--endpoint: the Collector's OTLP/HTTP logs URL, e.g. http://127.0.0.1:4318/v1/logs",
        )
        });
    let state = a
        .get("state")
        .filter(|f| !f.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| die(2, "--state: a file to keep the export's position in"));
    let from_start = match a.get("from") {
        None | Some("start") => true,
        Some("now") => false,
        Some(other) => die(2, format!("--from: start or now, not {other}")),
    };
    let batch = num("batch").unwrap_or(512);
    if !(1..=10_000).contains(&batch) {
        die(2, "--batch: 1 to 10000 records a request");
    }
    let every = num("every");
    if every == Some(0) {
        die(2, "--every: at least 1 second");
    }
    let timeout = num("timeout").unwrap_or(30);
    if timeout == 0 {
        die(2, "--timeout: at least 1 second");
    }
    let service = a.get("service-name").unwrap_or("mnz-ledger");
    if service.is_empty() {
        die(2, "--service-name: the name the records are sent under");
    }
    let client = match (a.get("client-cert"), a.get("client-key")) {
        (Some(c), Some(k)) => Some((Path::new(c), Path::new(k))),
        (None, None) => None,
        _ => die(2, "--client-cert and --client-key go together"),
    };
    let target =
        otlp::Target::new(url, a.get("ca").map(Path::new), client).unwrap_or_else(|e| die(2, e));
    let job = Export {
        state: &state,
        from_start,
        batch: batch as usize,
        service,
        target: &target,
        timeout: Duration::from_secs(timeout),
    };
    let mut store = None;
    loop {
        match job.round(&mut store, dir) {
            Ok(()) => {
                if every.is_none() {
                    exit(0);
                }
            }
            Err(Stop::Fatal(code, e)) => die(code, e),
            Err(Stop::Store(e)) => {
                store = None;
                if every.is_none() {
                    die(2, e);
                }
                eprintln!("mnz-ledger export-otlp: {e}");
            }
            Err(Stop::Again(e)) => {
                if every.is_none() {
                    die(1, format!("{e}; the same events go at the next try"));
                }
                eprintln!("mnz-ledger export-otlp: {e}; trying again");
            }
        }
        std::thread::sleep(Duration::from_secs(every.unwrap_or(1)));
    }
}

struct Export<'a> {
    state: &'a Path,
    from_start: bool,
    batch: usize,
    service: &'a str,
    target: &'a otlp::Target,
    timeout: Duration,
}

impl Export<'_> {
    /// Send every event not sent yet, a batch at a time, saving the
    /// position after each batch the Collector took.
    fn round(&self, store: &mut Option<Store>, dir: &Path) -> Result<(), Stop> {
        match store {
            Some(s) => s.refresh().map_err(Stop::Store)?,
            None => *store = Some(Store::open(dir, false).map_err(Stop::Store)?),
        }
        let s = store.as_ref().expect("opened above");
        let size = s.size();
        let leaf = |i: u64| {
            usize::try_from(i)
                .map_err(|_| "index overflow".to_string())
                .and_then(|i| s.ledger.try_leaf(i))
                .map_err(Stop::Store)
        };
        let fatal = |code| move |e: String| Stop::Fatal(code, e);
        let mut st = match otlp::State::load(self.state).map_err(fatal(2))? {
            Some(st) => st,
            None => {
                // a new export: from the first event, or from the next one
                let st = if self.from_start || size == 0 {
                    otlp::State::new(0, None)
                } else {
                    otlp::State::new(size, Some(&leaf(size - 1)?))
                };
                st.save(self.state).map_err(fatal(2))?;
                st
            }
        };
        if st.next > size {
            return Err(Stop::Fatal(
                1,
                format!(
                    "the log is shorter ({size} events) than what was already exported ({}): \
                     rolled back, or another log than {} was made for?",
                    st.next,
                    self.state.display()
                ),
            ));
        }
        if let Some(last) = st.last() {
            if leaf(st.next - 1)? != last {
                return Err(Stop::Fatal(
                    1,
                    format!(
                        "the log no longer holds the event last exported (index {}): \
                         changed, or another log than {} was made for?",
                        st.next - 1,
                        self.state.display()
                    ),
                ));
            }
        }
        let key = s.key_id();
        let cover = match s.checkpoints().last() {
            Some(c) => Some(otlp::Covering {
                counter: c.checkpoint.counter,
                size: c.checkpoint.size,
                root: mnz1996_ledger::bundle::hash32(&c.checkpoint.root).map_err(Stop::Store)?,
            }),
            None => None,
        };
        while st.next < size {
            let from =
                usize::try_from(st.next).map_err(|_| Stop::Store("index overflow".into()))?;
            let end = from
                .saturating_add(self.batch)
                .min(usize::try_from(size).unwrap_or(usize::MAX));
            let (mut recs, mut bytes, mut full) = (Vec::new(), 0, false);
            s.events_opened(from, end, |i, e, p| {
                if full {
                    return;
                }
                let r = otlp::log_record_of(i as u64, e, p, cover.as_ref());
                let n = r.to_string().len() + 1;
                if !recs.is_empty() && bytes + n > OTLP_MAX_BODY {
                    full = true;
                    return;
                }
                bytes += n;
                recs.push(r);
            })
            .map_err(fatal(1))?;
            let sent = recs.len() as u64;
            if sent == 0 {
                return Err(Stop::Store(format!("event {from} could not be read")));
            }
            let body = otlp::request_body(self.service, &key, recs);
            let upto = st.next + sent;
            match self.target.post(&body, self.timeout) {
                otlp::Outcome::Taken { dropped, message } => {
                    if dropped > 0 {
                        eprintln!(
                            "mnz-ledger export-otlp: the Collector dropped {dropped} of events \
                             {from}..{upto} (it will not take them again): {message}"
                        );
                    }
                    st = otlp::State::new(upto, Some(&leaf(upto - 1)?));
                    st.save(self.state).map_err(fatal(2))?;
                    eprintln!("mnz-ledger export-otlp: sent events {from}..{upto}");
                }
                otlp::Outcome::Again(e) => return Err(Stop::Again(e)),
                otlp::Outcome::Refused(e) => {
                    return Err(Stop::Fatal(
                        1,
                        format!("{e}; events from {from} on are kept for the next try"),
                    ))
                }
            }
        }
        Ok(())
    }
}

/// Write the alerts owed to the `--log` file, in order, each saved as
/// written: a crash between a write and its save writes that one again,
/// and none is lost. The error, if one could not be written.
fn write_owed(f: &Path, st: &mut State, save: &impl Fn(&State)) -> Option<String> {
    while let Some(x) = st.log_outbox.first() {
        if let Err(e) = alerts::log_alert(f, x) {
            eprintln!(
                "mnz-ledger alerts: {e}; {} kept for the next try",
                st.log_outbox.len()
            );
            return Some(e);
        }
        st.log_outbox.remove(0);
        save(st);
    }
    None
}

fn alerts_cmd(a: &Args, dir: &Path) {
    let num = |n: &str| a.u64_opt(n).unwrap_or_else(|e| die(2, e));
    let min_free_mb = num("min-free-mb").unwrap_or(512);
    let limits = Limits {
        max_silence: num("max-silence").unwrap_or(300),
        min_free_bytes: min_free_mb
            .checked_mul(1 << 20)
            .unwrap_or_else(|| die(2, "--min-free-mb: too large")),
    };
    let every = num("every");
    if every == Some(0) {
        die(2, "--every: at least 1 second");
    }
    let exec = a.get("exec");
    if exec == Some("") {
        die(2, "--exec: a program to run");
    }
    let log = a.get("log").map(PathBuf::from);
    if a.get("log") == Some("") {
        die(2, "--log: a file to write the alerts to");
    }
    // the agent that signs the alerts into the log: only its alerts are
    // passed over by the rules (any host could call its events alerts)
    let signer = match (a.get("log-tenant"), a.get("log-host")) {
        (Some(t), Some(h)) if !t.is_empty() && !h.is_empty() => Some((t, h)),
        (None, None) => None,
        _ => die(
            2,
            "--log-tenant and --log-host: the agent that signs the alerts, both",
        ),
    };
    if log.is_some() != signer.is_some() {
        die(
            2,
            "--log goes with --log-tenant and --log-host (the agent that signs the alerts)",
        );
    }
    let fixed_now = num("now");
    let rules = a
        .get("rules")
        .map(|f| Rules::load(Path::new(f)).unwrap_or_else(|e| die(2, e)))
        .map(|r| match signer {
            Some((t, h)) => r.with_alerts_from(t, h),
            None => r,
        });
    let from_start = match a.get("rules-from") {
        None | Some("now") => false,
        Some("start") => true,
        Some(other) => die(2, format!("--rules-from: now or start, not {other}")),
    };
    if a.get("rules-from").is_some() && rules.is_none() {
        die(2, "--rules-from goes with --rules");
    }
    let path = a.get("state").map(PathBuf::from);
    let mut st = match &path {
        Some(p) => State::load(p).unwrap_or_else(|e| die(2, e)),
        None => State {
            version: 1,
            ..State::default()
        },
    };
    let save = |st: &State| {
        if let Some(p) = &path {
            st.save(p).unwrap_or_else(|e| die(2, e));
        }
    };
    if let Some(f) = &log {
        // there from the start, for the agent that follows it; if it cannot
        // be made yet, the alerts wait for it
        if let Err(e) = alerts::prepare_alerts_log(f) {
            eprintln!("mnz-ledger alerts: {e}");
        }
    }
    let mut store = None;
    loop {
        let now = fixed_now.unwrap_or_else(now_secs);
        let r = rules.as_ref().map(|r| (r, from_start));
        let mut new = look(&mut store, dir, &mut st, limits, r, now).unwrap_or_else(|e| {
            store = None;
            eprintln!("mnz-ledger alerts: {e}");
            alerts::unreadable(&mut st, now, &e)
        });
        // said, and owed to the program and to the file
        let tell = |st: &mut State, these: &[serde_json::Value]| {
            let mut out = std::io::stdout().lock();
            for x in these {
                if writeln!(out, "{x}").and_then(|_| out.flush()).is_err() {
                    die(2, "output closed");
                }
            }
            if exec.is_some() {
                st.outbox.extend(these.iter().cloned());
            }
            if log.is_some() {
                st.log_outbox.extend(these.iter().cloned());
            }
            save(st);
        };
        tell(&mut st, &new);
        if let Some(f) = &log {
            let failed = write_owed(f, &mut st, &save);
            let trouble = alerts::log_trouble(&mut st, now, failed.as_deref());
            if !trouble.is_empty() {
                tell(&mut st, &trouble);
                if failed.is_none() {
                    // that it is over goes to the file at once
                    write_owed(f, &mut st, &save);
                }
                new.extend(trouble);
            }
        }
        if let Some(prog) = exec {
            // in order; each one taken is saved at once, so none goes twice
            while let Some(x) = st.outbox.first() {
                if let Err(e) = hand_on(prog, x) {
                    eprintln!(
                        "mnz-ledger alerts: {prog} did not take an alert ({e}); {} kept for the next try",
                        st.outbox.len()
                    );
                    break;
                }
                st.outbox.remove(0);
                save(&st);
            }
        }
        let Some(secs) = every else {
            // news that something is over is not a reason to look
            let only_cleared = new.iter().all(|x| x["alert"] == "cleared");
            let well = st.active.is_empty()
                && only_cleared
                && st.outbox.is_empty()
                && st.log_outbox.is_empty();
            if well {
                eprintln!("mnz-ledger alerts: nothing to report");
            }
            exit(if well { 0 } else { 1 });
        };
        std::thread::sleep(Duration::from_secs(secs));
    }
}
