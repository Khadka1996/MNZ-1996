//! Event submissions from untrusted agents, straight into a store.
//!
//! Each input line is one submission, as `mnz-ingest` passes it on. With
//! authentication required, nothing is accepted from the registered host
//! without its key, and whatever was sent, the store stays verifiable and
//! reads back the same from disk.
#![no_main]
#[path = "common.rs"]
mod common;

use common::{lay_out, line, FILES};
use libfuzzer_sys::fuzz_target;
use mnz1996_ledger::store::{Outcome, Store};

fuzz_target!(|data: &[u8]| {
    let d = lay_out(&FILES);
    let mut s = Store::open(&d, true).unwrap();
    let start = s.ledger.size();
    for l in data.split(|b| *b == b'\n').take(8) {
        let Ok(l) = std::str::from_utf8(l) else {
            continue;
        };
        // an agent's own lines carry its signature; the fuzzer has no key,
        // so only the re-sent genuine line may be acknowledged
        match s.submit(l, true).unwrap() {
            Outcome::Accepted { .. } => panic!("accepted an event no key signed: {l}"),
            Outcome::AlreadyLogged | Outcome::Rejected(_) => {}
        }
    }
    // the honest host is not locked out by what others sent
    assert_eq!(
        s.submit(&line(5, "still here", true), true).unwrap(),
        Outcome::Accepted { gap: None }
    );
    // without required authentication events may be accepted; all the same,
    // the store stays sound
    for l in data.split(|b| *b == b'\n').take(8) {
        if let Ok(l) = std::str::from_utf8(l) {
            s.submit(l, false).unwrap();
        }
    }
    s.checkpoint().unwrap();
    let (size, root) = (s.ledger.size(), s.ledger.root());
    assert!(size > start);
    assert_eq!(s.verify().problems, Vec::<String>::new());
    drop(s);
    let r = Store::open(&d, false).unwrap();
    assert_eq!((r.ledger.size(), r.ledger.root()), (size, root));
    assert_eq!(r.verify().problems, Vec::<String>::new());
});
