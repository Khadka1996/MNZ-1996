//! RFC 3161 tokens (nested DER from an outside party) and PEM files.
//!
//! `fixtures/` holds a genuine token over the sample checkpoint and its TSA
//! root. Any token that verifies must state the genuine TSA time.
#![no_main]
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use mnz1996_ledger::anchor::{pem_certs, token_from_response, verify_token, Stamp};
use mnz1996_ledger::bundle::sample_bundle;
use mnz1996_ledger::Checkpoint;

static TOKEN: &[u8] = include_bytes!("../fixtures/token.der");
static CP: LazyLock<Checkpoint> =
    LazyLock::new(|| sample_bundle(false).checkpoint.to_checkpoint().unwrap());
static ROOTS: LazyLock<Vec<Vec<u8>>> =
    LazyLock::new(|| pem_certs(include_str!("../fixtures/tsa-root.pem")).unwrap());
static GENUINE: LazyLock<Stamp> =
    LazyLock::new(|| verify_token(TOKEN, &CP, &ROOTS).expect("the fixture token verifies"));

fuzz_target!(|data: &[u8]| {
    let want = GENUINE.gen_time;
    let check = |t: &[u8]| {
        if let Ok(s) = verify_token(t, &CP, &ROOTS) {
            assert_eq!(s.gen_time, want, "a time the TSA never stamped");
        }
    };
    check(data);
    if let Ok(t) = token_from_response(data) {
        check(&t);
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = pem_certs(s);
    }
    // point edits (offset, value) deep inside the genuine token
    if data.len() <= 24 {
        let mut t = TOKEN.to_vec();
        for e in data.chunks_exact(3) {
            let at = usize::from(u16::from_le_bytes([e[0], e[1]])) % t.len();
            t[at] = e[2];
        }
        check(&t);
    }
});
