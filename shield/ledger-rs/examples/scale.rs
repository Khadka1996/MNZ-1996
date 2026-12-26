//! Scale benchmark for the persistent store (`mnz-ledger`).
//!
//!   cargo run --release --example scale -- [EVENTS] [STEP] [DIR]
//!
//! Appends EVENTS events (default 20000) through `Store::submit`, exactly as
//! `mnz-ledger serve` does (one fsync per event), and every STEP events
//! (default EVENTS/10) measures: append rate over the last step, the time
//! to sign a checkpoint, to build an inclusion and a consistency proof for
//! it, and the process's resident memory. At the end it reopens the store
//! (from its saved index) and runs the full self-audit (`verify-store`),
//! then archives all but the newest 65,536 events and reopens again, and
//! compresses the archived file.
//!
//! Events are unauthenticated (no agent signature), so the numbers are the
//! store's own cost. With SIGNED=1 in the environment, eight enrolled agents
//! sign them, as in real use, and reopening is also timed without the log's
//! note of what it has already checked (`replayed.json`). With BATCH=N,
//! events are written in batches of N with one sync each, as `mnz-ingest`
//! does with the events that wait.

use mnz1996_ledger::bundle::to_hex;
use mnz1996_ledger::store::{Outcome, Store, Submission, WireAuth};
use mnz1996_ledger::{agent_public_key, agent_sign, Event};
use std::time::Instant;

fn rss_mb() -> f64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|kb| kb.parse::<f64>().ok())
        .map_or(f64::NAN, |kb| kb / 1024.0)
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let n: u64 = args.get(1).map_or(20_000, |a| a.parse().expect("EVENTS"));
    let step: u64 = args
        .get(2)
        .map_or((n / 10).max(1), |a| a.parse().expect("STEP"));
    let dir = args.get(3).map_or_else(
        || std::env::temp_dir().join(format!("mnz-scale-{}", std::process::id())),
        std::path::PathBuf::from,
    );
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dir = dir.join("store");
    Store::init(&dir).unwrap();
    let mut s = Store::open(&dir, true).unwrap();

    let signed = std::env::var_os("SIGNED").is_some();
    let seed = |h: u64| [h as u8 + 1; 32];
    for h in (0..8).filter(|_| signed) {
        let key = to_hex(&agent_public_key(&seed(h)));
        s.register_host("acme", &format!("web-{h}"), &key).unwrap();
    }

    let batch: u64 = std::env::var("BATCH").map_or(1, |b| b.parse().expect("BATCH"));
    let mut open = 0u64;
    println!("events  append/s  checkpoint_ms  inclusion_ms  consistency_ms  rss_mb");
    let payload = "x".repeat(200); // a typical log line
    let mut t = Instant::now();
    for i in 0..n {
        let e = Event {
            version: 1,
            tenant_id: "acme".into(),
            host_id: format!("web-{}", i % 8),
            seq_no: i / 8,
            agent_time: 1_700_000_000 + i,
            ingest_time: 0,
            event_type: "log.line".into(),
            severity: "info".into(),
            payload: format!("{payload} {i}"),
        };
        let auth = signed.then(|| WireAuth {
            epoch: 0,
            sig: to_hex(&agent_sign(&seed(i % 8), &e, 0)),
            mldsa44: None,
        });
        let line = serde_json::to_string(&Submission::from_event(&e, auth)).unwrap();
        if batch > 1 && open == 0 {
            s.begin_batch().unwrap();
        }
        let r = s.submit(&line, signed).unwrap();
        open += 1;
        if batch > 1 && (open == batch || (i + 1) % step == 0 || i + 1 == n) {
            s.commit_batch().unwrap();
            open = 0;
        }
        assert!(matches!(r, Outcome::Accepted { gap: None }), "{r:?}");
        if (i + 1) % step == 0 {
            let rate = step as f64 / t.elapsed().as_secs_f64();
            let c = Instant::now();
            s.checkpoint().unwrap();
            let cp_ms = ms(c);
            let size = s.ledger.size() as u64;
            let p = Instant::now();
            s.prove(None, Some(size / 2), None).unwrap();
            let inc_ms = ms(p);
            let p = Instant::now();
            s.prove(None, None, Some(size / 2)).unwrap();
            let con_ms = ms(p);
            println!(
                "{:>7}  {:>8.0}  {:>13.1}  {:>12.1}  {:>14.1}  {:>6.0}",
                i + 1,
                rate,
                cp_ms,
                inc_ms,
                con_ms,
                rss_mb()
            );
            t = Instant::now();
        }
    }
    drop(s);
    let o = Instant::now();
    let s = Store::open(&dir, false).unwrap();
    println!(
        "reopen ({} events, from the saved index): {:.0} ms",
        s.ledger.size(),
        ms(o)
    );
    if signed {
        std::fs::remove_file(dir.join("replayed.json")).unwrap();
        let o = Instant::now();
        drop(Store::open(&dir, false).unwrap());
        println!("reopen, every signature checked again: {:.0} ms", ms(o));
    }
    let v = Instant::now();
    let r = s.verify();
    println!(
        "verify-store: {:.0} ms, {} problems, rss {:.0} MB",
        ms(v),
        r.problems.len(),
        rss_mb()
    );
    let bytes: u64 = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok()?.metadata().ok())
        .map(|m| m.len())
        .sum();
    println!(
        "on disk: {:.1} MB ({:.0} bytes/event)",
        bytes as f64 / 1e6,
        bytes as f64 / n as f64
    );
    drop(s);
    let mut w = Store::open(&dir, true).unwrap();
    let a = Instant::now();
    let moved = w.archive(65_536).unwrap();
    let a_ms = ms(a);
    let live = std::fs::metadata(dir.join("events.jsonl")).map_or(0, |m| m.len());
    if let Some(m) = moved {
        println!(
            "archive all but the newest 65536: {a_ms:.0} ms ({} events, {:.1} MB moved; \
             events.jsonl now {:.1} MB)",
            m.end - m.first,
            m.bytes as f64 / 1e6,
            live as f64 / 1e6
        );
    }
    drop(w);
    let o = Instant::now();
    let s = Store::open(&dir, false).unwrap();
    println!("reopen after archiving: {:.0} ms", ms(o));
    let p = Instant::now();
    s.prove(None, Some(3), None).unwrap();
    println!("proof of an archived event: {:.1} ms", ms(p));
    drop(s);
    let c = Instant::now();
    Store::prepare_compressed(&dir).unwrap();
    let c_ms = ms(c);
    let mut w = Store::open(&dir, true).unwrap();
    let c = Instant::now();
    let z = w.compress_archive().unwrap();
    println!(
        "compress the archived file: {c_ms:.0} ms outside the writer, then {:.0} ms in it \
         ({:.1} MB to {:.1} MB)",
        ms(c),
        z.before as f64 / 1e6,
        z.after as f64 / 1e6
    );
    drop(w);
    let s = Store::open(&dir, false).unwrap();
    let last = n.saturating_sub(65_536 + 1);
    for i in [3, last] {
        let p = Instant::now();
        s.prove(None, Some(i), None).unwrap();
        println!("proof of compressed archived event {i}: {:.1} ms", ms(p));
    }
    let _ = std::fs::remove_dir_all(dir.parent().unwrap());
}
