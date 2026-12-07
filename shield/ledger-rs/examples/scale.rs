//! Scale benchmark for the persistent store (`mnz-ledger`).
//!
//!   cargo run --release --example scale -- [EVENTS] [STEP] [DIR]
//!
//! Appends EVENTS events (default 20000) through `Store::submit`, exactly as
//! `mnz-ledger serve` does (one fsync per event), and every STEP events
//! (default EVENTS/10) measures: append rate over the last step, the time
//! to sign a checkpoint, to build an inclusion and a consistency proof for
//! it, and the process's resident memory. At the end it reopens the store
//! (replay from disk) and runs the full self-audit (`verify-store`).
//!
//! Events are unauthenticated (no agent signature), so the numbers are the
//! store's own cost; agent signature checks come on top.

use mnz1996_ledger::store::Store;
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

    println!("events  append/s  checkpoint_ms  inclusion_ms  consistency_ms  rss_mb");
    let payload = "x".repeat(200); // a typical log line
    let mut t = Instant::now();
    for i in 0..n {
        let line = format!(
            r#"{{"version":1,"tenant_id":"acme","host_id":"web-{}","seq_no":{},"agent_time":{},"type":"log.line","severity":"info","payload":"{payload} {i}"}}"#,
            i % 8,
            i / 8,
            1_700_000_000 + i
        );
        s.submit(&line, false).unwrap();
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
        "reopen (replay {} events): {:.0} ms",
        s.ledger.size(),
        ms(o)
    );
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
    let _ = std::fs::remove_dir_all(dir.parent().unwrap());
}
