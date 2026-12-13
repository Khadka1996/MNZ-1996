//! The small HTTP/1 reader, as a server (requests from any client) and as a
//! client (responses from any witness).
//!
//! An accepted request keeps its framing: the body has exactly the declared
//! length, within the limit, and nothing was accepted that another HTTP
//! implementation could frame differently (request smuggling).
#![no_main]
use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use mnz1996_ledger::http1::{read_request, read_response, MAX_RESPONSE_BODY};

const MAX_BODY: usize = 4096;

fuzz_target!(|data: &[u8]| {
    let mut r = Cursor::new(data);
    let mut interim = Vec::new();
    while let Ok(Some(q)) = read_request(&mut r, &mut interim, MAX_BODY) {
        assert!(q.body.len() <= MAX_BODY);
        assert!(q.target.starts_with('/'));
        assert!(q.header("transfer-encoding").is_none());
        let lens: Vec<_> = q
            .headers
            .iter()
            .filter(|(n, _)| n == "content-length")
            .collect();
        // copies are allowed only if they agree (RFC 9110, section 8.6)
        for (_, v) in &lens {
            assert_eq!(q.body.len(), v.parse::<usize>().unwrap());
        }
        assert!(!lens.is_empty() || q.body.is_empty());
        if !q.keep_alive {
            break;
        }
    }
    if let Ok(r) = read_response(&mut Cursor::new(data)) {
        assert!(r.body.len() <= MAX_RESPONSE_BODY);
    }
});
