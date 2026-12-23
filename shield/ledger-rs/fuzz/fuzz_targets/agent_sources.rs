//! What `mnz-agent` takes from the network and from journalctl: syslog
//! messages (anyone who reaches the port), TCP syslog framing, journal
//! entries, and the fields of journal entries too long to read whole.
//!
//! Every payload is a JSON object within the ledger's limit, the severity
//! is the one the priority names, and the TCP framing hands on exactly the
//! bytes it was given, in frames no longer than a message may be, however
//! the stream is split.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mnz1996_ledger::sources::{
    journal_entry, journal_field_in, journal_seq, next_frame, severity_name, syslog_message,
    MAX_SYSLOG_MESSAGE, PAYLOAD_LIMIT,
};
use serde_json::Value;

fn object(payload: &str) -> serde_json::Map<String, Value> {
    assert!(
        payload.len() <= PAYLOAD_LIMIT,
        "payload of {} bytes",
        payload.len()
    );
    match serde_json::from_str(payload) {
        Ok(Value::Object(m)) => m,
        other => panic!("not a JSON object: {other:?}"),
    }
}

fn syslog(data: &[u8]) {
    let m = syslog_message(data, "udp:127.0.0.1:1");
    let p = object(&m.payload);
    let pri = p["priority"].as_u64().expect("a priority");
    assert!(pri < 8 && p["facility"].as_u64().expect("a facility") < 24);
    assert_eq!(m.severity, severity_name(pri as u8));
    assert!(p["message"].is_string());
}

fuzz_target!(|data: &[u8]| {
    syslog(data);
    // inputs are kept short; repeated, a short one makes the long header
    // fields a whole datagram can carry (one input in eight: they are slow)
    if data.len() <= 256 && data.first().is_some_and(|b| b % 8 == 0) {
        let long: Vec<u8> = data
            .iter()
            .copied()
            .cycle()
            .take(MAX_SYSLOG_MESSAGE)
            .collect();
        syslog(&long);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(e) = journal_entry(text) {
            assert!(!e.cursor.is_empty());
            assert_eq!(object(&e.payload)["cursor"], e.cursor.as_str());
        }
    }

    // an overlong entry's first and last bytes, cut anywhere
    let cut = usize::from(data.first().copied().unwrap_or(0)).min(data.len());
    let (head, tail) = data.split_at(cut);
    let field = |k| journal_field_in(head, tail, k);
    for v in ["__CURSOR", "__SEQNUM", "__SEQNUM_ID"].map(field).iter().flatten() {
        assert!(!v.is_empty() && !v.contains(['"', '\\']), "{v:?}");
    }
    let _ = journal_seq(field("__SEQNUM_ID").as_deref(), field("__SEQNUM").as_deref());

    // the stream arrives in pieces cut where the first byte says
    let step = usize::from(data.first().copied().unwrap_or(1)).max(1);
    let mut buf = Vec::new();
    let mut fed = 0;
    let mut framed = 0;
    'stream: for piece in data.chunks(step) {
        buf.extend_from_slice(piece);
        fed += piece.len();
        while let Some(f) = next_frame(&mut buf) {
            match f {
                Ok(frame) => {
                    assert!(frame.len() <= MAX_SYSLOG_MESSAGE);
                    framed += frame.len();
                    assert!(framed + buf.len() <= fed, "bytes out of nowhere");
                }
                Err(_) => break 'stream,
            }
        }
    }
});
