//! Where `mnz-agent` reads events from besides a file: the systemd journal
//! (through `journalctl -o json`) and syslog messages sent to it over UDP or
//! TCP. This module only turns what they deliver into event payloads; the
//! agent signs them.
//!
//! A payload is a JSON object that always fits the ledger's limit: an
//! overlong message is cut, never the JSON around it.

use serde_json::{Map, Value};

use crate::store::MAX_PAYLOAD;

/// The longest payload made here; `agent::clip_payload` leaves it alone.
pub const PAYLOAD_LIMIT: usize = MAX_PAYLOAD - 64;

/// The longest syslog message taken (RFC 5425 asks receivers for 8 KiB at
/// least; this is the most one UDP datagram can carry).
pub const MAX_SYSLOG_MESSAGE: usize = 65_535;

/// The longest line taken from journalctl. A longer entry is not read
/// whole: it is logged by its cursor and passed.
pub const MAX_JOURNAL_LINE: usize = 4 << 20;

/// Syslog's names for priorities 0 to 7 (RFC 5424, table 2).
pub fn severity_name(priority: u8) -> &'static str {
    match priority {
        0 => "emerg",
        1 => "alert",
        2 => "crit",
        3 => "err",
        4 => "warning",
        5 => "notice",
        6 => "info",
        7 => "debug",
        _ => "info",
    }
}

/// One journal entry as the agent logs it.
#[derive(Debug, PartialEq)]
pub struct JournalEntry {
    /// The entry's place in the journal, saved with its event.
    pub cursor: String,
    pub severity: &'static str,
    pub payload: String,
    /// `__SEQNUM_ID` and `__SEQNUM`: journald numbers its entries one by
    /// one, so a jump means entries gone before they were read.
    pub seq: Option<(String, u64)>,
}

/// Journal fields kept, and their names in the payload. Fields whose names
/// start with `_` are set by journald itself; the others (message,
/// priority, identifier) are whatever the sender said.
const JOURNAL_FIELDS: [(&str, &str); 13] = [
    ("__CURSOR", "cursor"),
    ("__REALTIME_TIMESTAMP", "time_us"),
    ("PRIORITY", "priority"),
    ("SYSLOG_FACILITY", "facility"),
    ("SYSLOG_IDENTIFIER", "ident"),
    ("_SYSTEMD_UNIT", "unit"),
    ("_PID", "pid"),
    ("_UID", "uid"),
    ("_COMM", "comm"),
    ("_EXE", "exe"),
    ("_HOSTNAME", "hostname"),
    ("_TRANSPORT", "transport"),
    ("_BOOT_ID", "boot"),
];

/// A journal value as text where it can be: journalctl writes binary data
/// as an array of bytes and a field given more than once as an array.
fn readable(v: Value) -> Value {
    match v {
        Value::Array(a)
            if !a.is_empty() && a.iter().all(|x| x.as_u64().is_some_and(|n| n < 256)) =>
        {
            let bytes: Vec<u8> = a
                .iter()
                .filter_map(Value::as_u64)
                .map(|n| n as u8)
                .collect();
            Value::String(String::from_utf8_lossy(&bytes).into_owned())
        }
        Value::Array(a) => Value::Array(a.into_iter().map(readable).collect()),
        other => other,
    }
}

/// One line of `journalctl -o json --all`.
pub fn journal_entry(line: &str) -> Result<JournalEntry, String> {
    let mut m = match serde_json::from_str(line) {
        Ok(Value::Object(m)) => m,
        Ok(_) => return Err("a journal entry must be a JSON object".into()),
        Err(e) => return Err(format!("not a journal entry: {e}")),
    };
    let cursor = match m.get("__CURSOR") {
        Some(Value::String(c)) if !c.is_empty() => c.clone(),
        _ => return Err("journal entry without __CURSOR".into()),
    };
    let mut severity = "info";
    let mut out = Map::new();
    for (field, name) in JOURNAL_FIELDS {
        let Some(v) = m.remove(field).map(readable) else {
            continue;
        };
        let number = v
            .as_str()
            .and_then(|t| t.parse::<u8>().ok())
            .filter(|&n| field == "SYSLOG_FACILITY" || n < 8);
        if field == "PRIORITY" {
            if let Some(n) = number {
                severity = severity_name(n);
            }
        }
        let v = match number {
            Some(n) if field == "PRIORITY" || field == "SYSLOG_FACILITY" => Value::from(n),
            _ => v,
        };
        out.insert(name.into(), v);
    }
    let message = match m.remove("MESSAGE").map(readable) {
        Some(Value::String(t)) => t,
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    };
    let text = |k: &str| m.get(k).and_then(Value::as_str);
    let seq = journal_seq(text("__SEQNUM_ID"), text("__SEQNUM"));
    Ok(JournalEntry {
        cursor,
        severity,
        payload: fit_payload(out, &message),
        seq,
    })
}

/// An entry's place in journald's numbering, from its `__SEQNUM_ID` and
/// `__SEQNUM` fields.
pub fn journal_seq(id: Option<&str>, n: Option<&str>) -> Option<(String, u64)> {
    let id = id.filter(|i| !i.is_empty())?;
    let n = n.filter(|n| n.bytes().all(|b| b.is_ascii_digit()))?;
    Some((id.to_string(), n.parse().ok()?))
}

/// One syslog message as the agent logs it.
#[derive(Debug, PartialEq)]
pub struct SyslogMessage {
    pub severity: &'static str,
    pub payload: String,
}

/// `<PRI>` at the start: its value and the rest. 1 to 3 digits, no leading
/// zero, at most 191 (RFC 5424, 6.2.1).
fn pri(t: &str) -> Option<(u8, &str)> {
    let inner = t.strip_prefix('<')?;
    let close = inner.find('>')?;
    let digits = &inner[..close];
    let ok = (1..=3).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    let n: u8 = digits.parse().ok().filter(|_| ok)?;
    (n <= 191).then(|| (n, &inner[close + 1..]))
}

/// The next space-separated word and what follows it.
fn word(t: &str) -> (&str, &str) {
    match t.find(' ') {
        Some(i) => (&t[..i], &t[i + 1..]),
        None => (t, ""),
    }
}

fn put(m: &mut Map<String, Value>, name: &str, v: &str) {
    if !v.is_empty() && v != "-" {
        m.insert(name.into(), v.into());
    }
}

/// RFC 5424 after `1 `: the header fields into `m`; returns the message.
fn rfc5424<'a>(m: &mut Map<String, Value>, rest: &'a str) -> &'a str {
    let mut rest = rest;
    for name in ["time", "hostname", "app", "pid", "msgid"] {
        let (w, r) = word(rest);
        put(m, name, w);
        rest = r;
    }
    // structured data: "-" or [..][..], where a value may hold \] and \"
    let sd_end = if rest.starts_with('[') {
        let b = rest.as_bytes();
        let (mut i, mut quoted, mut end) = (0, false, None);
        while i < b.len() {
            match b[i] {
                b'\\' if quoted => i += 1,
                b'"' => quoted = !quoted,
                b']' if !quoted && b.get(i + 1) != Some(&b'[') => {
                    end = Some(i + 1);
                    break;
                }
                _ => {}
            }
            i += 1;
        }
        end.unwrap_or(rest.len())
    } else {
        word(rest).0.len()
    };
    put(m, "sd", &rest[..sd_end]);
    let msg = rest[sd_end..].strip_prefix(' ').unwrap_or(&rest[sd_end..]);
    msg.strip_prefix('\u{feff}').unwrap_or(msg)
}

/// `Mmm dd hh:mm:ss`, the RFC 3164 time stamp.
fn bsd_time(t: &str) -> bool {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let b = t.as_bytes();
    b.len() >= 15
        && MONTHS.iter().any(|m| t.starts_with(m))
        && b[3] == b' '
        && (b[4] == b' ' || b[4].is_ascii_digit())
        && b[5].is_ascii_digit()
        && b[6] == b' '
        && [7, 8, 10, 11, 13, 14]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
        && b[9] == b':'
        && b[12] == b':'
        && b.get(15).is_none_or(|&c| c == b' ')
}

/// RFC 3164 after the PRI: time, host name and tag into `m` where they can
/// be read; returns the message.
fn rfc3164<'a>(m: &mut Map<String, Value>, rest: &'a str) -> &'a str {
    if !bsd_time(rest) {
        return rest;
    }
    put(m, "time", &rest[..15]);
    let mut rest = rest.get(16..).unwrap_or("");
    // a host name, unless the tag comes first (messages from a local socket)
    let (w, r) = word(rest);
    if !w.is_empty() && !w.ends_with(':') {
        put(m, "hostname", w);
        rest = r;
    }
    let (w, r) = word(rest);
    let Some(tag) = w.strip_suffix(':') else {
        return rest;
    };
    match tag.strip_suffix(']').and_then(|t| t.split_once('[')) {
        Some((app, pid)) => {
            put(m, "app", app);
            put(m, "pid", pid);
        }
        None => put(m, "app", tag),
    }
    r
}

/// A syslog message in either format (RFC 5424 or RFC 3164), received from
/// `peer`.
pub fn syslog_message(data: &[u8], peer: &str) -> SyslogMessage {
    let data = &data[..data.len().min(MAX_SYSLOG_MESSAGE)];
    let text = String::from_utf8_lossy(data);
    let text = text.trim_end_matches(['\n', '\r', '\0']);
    let mut m = Map::new();
    let (n, message) = match pri(text) {
        Some((n, rest)) => match rest.strip_prefix("1 ") {
            Some(r) => {
                m.insert("format".into(), "rfc5424".into());
                (n, rfc5424(&mut m, r))
            }
            None => {
                m.insert("format".into(), "rfc3164".into());
                (n, rfc3164(&mut m, rest))
            }
        },
        // no PRI that can be read: all of it is the message, user.notice
        // (RFC 3164, 4.3.3)
        None => {
            m.insert("format".into(), "rfc3164".into());
            (13, text)
        }
    };
    m.insert("peer".into(), peer.into());
    m.insert("facility".into(), (n / 8).into());
    m.insert("priority".into(), (n % 8).into());
    SyslogMessage {
        severity: severity_name(n % 8),
        payload: fit_payload(m, message),
    }
}

/// The next message in a TCP syslog stream (RFC 6587): octet-counted
/// (`LEN SP MSG`) or ended by a newline. `None` until a whole one is there.
/// An error means the stream cannot be read on.
pub fn next_frame(buf: &mut Vec<u8>) -> Option<Result<Vec<u8>, String>> {
    let first = *buf.first()?;
    if first.is_ascii_digit() {
        let digits = buf.iter().take_while(|b| b.is_ascii_digit()).count();
        let Some(&after) = buf.get(digits) else {
            return (digits > 10).then(|| Err("octet count too long".into()));
        };
        if after != b' ' {
            return Some(Err("octet count not followed by a space".into()));
        }
        let len = std::str::from_utf8(&buf[..digits])
            .ok()
            .and_then(|d| d.parse::<usize>().ok())
            .filter(|&n| n <= MAX_SYSLOG_MESSAGE);
        let Some(len) = len else {
            return Some(Err(format!(
                "a message longer than {MAX_SYSLOG_MESSAGE} bytes"
            )));
        };
        let end = digits + 1 + len;
        if buf.len() < end {
            return None;
        }
        let frame = buf[digits + 1..end].to_vec();
        buf.drain(..end);
        return Some(Ok(frame));
    }
    match buf.iter().position(|&b| b == b'\n') {
        Some(i) => {
            let mut frame: Vec<u8> = buf.drain(..=i).collect();
            frame.pop();
            if frame.last() == Some(&b'\r') {
                frame.pop();
            }
            Some(Ok(frame))
        }
        None if buf.len() > MAX_SYSLOG_MESSAGE => Some(Err(format!(
            "a message longer than {MAX_SYSLOG_MESSAGE} bytes"
        ))),
        None => None,
    }
}

/// How long `c` is inside a JSON string, as serde_json writes it.
fn json_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

/// A plain text field (`__CURSOR`, `__SEQNUM`, `__SEQNUM_ID`) of a journal
/// entry too long to read whole, from the first or the last bytes of its
/// JSON line: journalctl writes fields in no fixed order, but one huge
/// field cannot hide a small one from both ends.
///
/// A message cannot fake one: inside a JSON string every `"` is escaped, so
/// `"KEY":"` is only ever a field of the entry itself.
pub fn journal_field_in(head: &[u8], tail: &[u8], key: &str) -> Option<String> {
    let find = |b: &[u8]| -> Option<String> {
        let k = format!("\"{key}\":\"");
        let k = k.as_bytes();
        let start = b.windows(k.len()).position(|w| w == k)? + k.len();
        let rest = &b[start..];
        let end = rest.iter().position(|&c| c == b'"' || c == b'\\')?;
        if rest[end] != b'"' || end == 0 {
            return None;
        }
        String::from_utf8(rest[..end].to_vec()).ok()
    };
    find(head).or_else(|| find(tail))
}

/// What reading the entry numbered `next` after the one numbered `prev`,
/// with `unread` lines between that could not be read (and were logged as
/// such), says, and the number to compare the entry after it with.
///
/// journald numbers every entry it writes one by one, so a jump means
/// entries gone before they were read: deleted, rotated or vacuumed away,
/// or lost. A new `__SEQNUM_ID` means journald numbering from new, with
/// all it numbered before gone. A step back (seen where journal files are
/// merged) is passed over, and the highest number kept.
pub fn journal_seq_step(
    prev: Option<&(String, u64)>,
    next: (&str, u64),
    unread: u64,
) -> (Option<(&'static str, String)>, (String, u64)) {
    let (id, n) = next;
    let keep = (id.to_string(), n);
    let Some((pid, pn)) = prev else {
        return (None, keep);
    };
    if pid != id {
        let p = serde_json::json!({
            "seqnum_id": id, "next": n, "after_seqnum_id": pid, "after": pn,
        });
        return (Some(("agent.journal-new-sequence", p.to_string())), keep);
    }
    if n <= *pn {
        return (None, (pid.clone(), *pn));
    }
    let missing = (n - pn - 1).saturating_sub(unread);
    if missing > 0 {
        let p = serde_json::json!({
            "seqnum_id": id, "after": pn, "next": n, "missing": missing,
        });
        return (Some(("agent.journal-gap", p.to_string())), keep);
    }
    (None, keep)
}

/// `fields` plus `"message"`, as JSON of at most [`PAYLOAD_LIMIT`] bytes:
/// the message is cut at a character boundary if it has to be.
pub fn fit_payload(mut fields: Map<String, Value>, message: &str) -> String {
    let mut whole = fields.clone();
    whole.insert("message".into(), message.into());
    let whole = Value::Object(whole).to_string();
    if whole.len() <= PAYLOAD_LIMIT {
        return whole;
    }
    fields.insert("message".into(), "".into());
    // header fields too may be long (a host name, structured data): past
    // half the room, each is cut short, so the message keeps its place
    if Value::Object(fields.clone()).to_string().len() > PAYLOAD_LIMIT / 2 {
        for (k, v) in fields.iter_mut() {
            if k == "message" {
                continue;
            }
            let text = match v {
                Value::String(t) => std::mem::take(t),
                Value::Array(_) | Value::Object(_) => v.to_string(),
                _ => continue,
            };
            *v = Value::String(cut(&text, FIELD_ROOM));
        }
    }
    let others = Value::Object(fields.clone()).to_string().len();
    let room = PAYLOAD_LIMIT.saturating_sub(others);
    fields.insert("message".into(), cut(message, room).into());
    let out = Value::Object(fields).to_string();
    debug_assert!(out.len() <= PAYLOAD_LIMIT, "{}", out.len());
    out
}

/// Room for one header field once fields have to be cut.
const FIELD_ROOM: usize = 1024;

/// `text` whole if it takes at most `room` bytes inside a JSON string, else
/// cut at a character boundary with " [cut N bytes]" after it, all within
/// `room`.
fn cut(text: &str, room: usize) -> String {
    if text.chars().map(json_len).sum::<usize>() <= room {
        return text.to_string();
    }
    // " [cut N bytes]" takes at most 40
    let mut left = room.saturating_sub(40);
    let mut end = 0;
    for (i, c) in text.char_indices() {
        let n = json_len(c);
        if n > left {
            break;
        }
        left -= n;
        end = i + c.len_utf8();
    }
    format!("{} [cut {} bytes]", &text[..end], text.len() - end)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn priorities_have_syslog_names() {
        let names: Vec<_> = (0..8).map(severity_name).collect();
        assert_eq!(
            names,
            ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]
        );
    }

    #[test]
    fn a_journal_entry_keeps_who_sent_it_and_where_it_is() {
        let line = r#"{"__CURSOR":"s=ab;i=10;b=cd;m=1;t=2;x=3","__REALTIME_TIMESTAMP":"1797699378104741",
            "PRIORITY":"3","MESSAGE":"Failed password for root","SYSLOG_IDENTIFIER":"sshd",
            "_SYSTEMD_UNIT":"ssh.service","_PID":"812","_UID":"0","_COMM":"sshd","_EXE":"/usr/sbin/sshd",
            "_HOSTNAME":"web-1","_TRANSPORT":"syslog","_BOOT_ID":"cd","SYSLOG_FACILITY":"4",
            "_CMDLINE":"sshd: root [priv]","__MONOTONIC_TIMESTAMP":"1"}"#;
        let e = journal_entry(line).unwrap();
        assert_eq!(e.cursor, "s=ab;i=10;b=cd;m=1;t=2;x=3");
        assert_eq!(e.severity, "err");
        assert_eq!(
            json(&e.payload),
            json(
                r#"{"cursor":"s=ab;i=10;b=cd;m=1;t=2;x=3","time_us":"1797699378104741",
                "priority":3,"facility":4,"ident":"sshd","unit":"ssh.service","pid":"812",
                "uid":"0","comm":"sshd","exe":"/usr/sbin/sshd","hostname":"web-1",
                "transport":"syslog","boot":"cd","message":"Failed password for root"}"#
            )
        );
    }

    #[test]
    fn odd_journal_values_are_kept_readable() {
        // binary data comes as an array of bytes, a field given twice as an
        // array of values, no PRIORITY means info
        let e = journal_entry(
            r#"{"__CURSOR":"c","MESSAGE":[104,105,255],"SYSLOG_IDENTIFIER":["a","b"]}"#,
        )
        .unwrap();
        assert_eq!(e.severity, "info");
        let p = json(&e.payload);
        assert_eq!(p["message"], "hi\u{fffd}");
        assert_eq!(p["ident"], json(r#"["a","b"]"#));
        assert!(p.get("priority").is_none());
        // a priority out of range is kept, but does not name the severity
        let e = journal_entry(r#"{"__CURSOR":"c","PRIORITY":"9","MESSAGE":"x"}"#).unwrap();
        assert_eq!(e.severity, "info");
        assert_eq!(json(&e.payload)["priority"], "9");
    }

    #[test]
    fn a_journal_line_without_a_cursor_is_refused() {
        assert!(journal_entry(r#"{"MESSAGE":"x"}"#).is_err());
        assert!(journal_entry(r#"{"__CURSOR":5}"#).is_err());
        assert!(journal_entry("not json").is_err());
        assert!(journal_entry("[1]").is_err());
    }

    #[test]
    fn rfc5424_messages_are_taken_apart() {
        let m = syslog_message(
            b"<34>1 2026-12-19T10:00:00.003Z mymachine su 77 ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"App\\]\"] \xEF\xBB\xBF'su root' failed",
            "127.0.0.1:5000",
        );
        assert_eq!(m.severity, "crit");
        assert_eq!(
            json(&m.payload),
            json(
                r#"{"format":"rfc5424","peer":"127.0.0.1:5000","facility":4,"priority":2,
                "time":"2026-12-19T10:00:00.003Z","hostname":"mymachine","app":"su","pid":"77",
                "msgid":"ID47","sd":"[exampleSDID@32473 iut=\"3\" eventSource=\"App\\]\"]",
                "message":"'su root' failed"}"#
            )
        );
        // nil fields are left out; no message at all is an empty one
        let m = syslog_message(b"<165>1 - - - - - -", "p");
        assert_eq!(m.severity, "notice");
        assert_eq!(
            json(&m.payload),
            json(r#"{"format":"rfc5424","peer":"p","facility":20,"priority":5,"message":""}"#)
        );
    }

    #[test]
    fn rfc3164_messages_are_taken_apart() {
        let m = syslog_message(
            b"<38>Dec 19 10:00:01 web-1 sshd[812]: Accepted publickey for ops\n",
            "127.0.0.1:1",
        );
        assert_eq!(m.severity, "info");
        assert_eq!(
            json(&m.payload),
            json(
                r#"{"format":"rfc3164","peer":"127.0.0.1:1","facility":4,"priority":6,
                "time":"Dec 19 10:00:01","hostname":"web-1","app":"sshd","pid":"812",
                "message":"Accepted publickey for ops"}"#
            )
        );
        // from a local socket there is no host name; the tag comes first
        let m = syslog_message(b"<13>Dec  9 01:02:03 cron: job done", "p");
        let p = json(&m.payload);
        assert_eq!(p["time"], "Dec  9 01:02:03");
        assert!(p.get("hostname").is_none());
        assert_eq!(p["app"], "cron");
        assert_eq!(p["message"], "job done");
        // no header that can be read: all of it is the message, user.notice
        let m = syslog_message(b"just text", "p");
        assert_eq!(m.severity, "notice");
        let p = json(&m.payload);
        assert_eq!(p["message"], "just text");
        assert_eq!(p["facility"], 1);
        assert_eq!(p["priority"], 5);
        assert_eq!(p["format"], "rfc3164");
        // a PRI out of range is not a PRI
        assert_eq!(
            json(&syslog_message(b"<192>x", "p").payload)["message"],
            "<192>x"
        );
        assert_eq!(
            json(&syslog_message(b"<0013>x", "p").payload)["message"],
            "<0013>x"
        );
    }

    #[test]
    fn broken_bytes_and_odd_headers_do_not_upset_the_parser() {
        for data in [
            &b""[..],
            b"<",
            b"<1",
            b"<1>",
            b"<1>1",
            b"<1>1 ",
            b"<1>1 a b c d e [unclosed",
            b"<1>1 a b c d e [x a=\"\\",
            b"<1>Dec",
            b"<1>Dec 19 10:00:01",
            b"\xff\xfe<1>",
        ] {
            let m = syslog_message(data, "p");
            assert!(serde_json::from_str::<Value>(&m.payload).is_ok());
        }
    }

    #[test]
    fn tcp_frames_are_counted_or_end_at_a_newline() {
        let mut b = b"11 <13>1 - - -<13>hello\nrest".to_vec();
        assert_eq!(next_frame(&mut b).unwrap().unwrap(), b"<13>1 - - -");
        // the octet count is all of the frame: what follows starts the next
        assert_eq!(next_frame(&mut b).unwrap().unwrap(), b"<13>hello");
        assert!(next_frame(&mut b).is_none());
        assert_eq!(b, b"rest");
        // a count whose frame has not all come yet
        let mut b = b"5 abc".to_vec();
        assert!(next_frame(&mut b).is_none());
        b.extend_from_slice(b"de");
        assert_eq!(next_frame(&mut b).unwrap().unwrap(), b"abcde");
        // CR before the newline is not part of the message
        let mut b = b"<13>x\r\n".to_vec();
        assert_eq!(next_frame(&mut b).unwrap().unwrap(), b"<13>x");
        // more than a message may be: refused, not waited for
        let mut b = format!("{} ", MAX_SYSLOG_MESSAGE + 1).into_bytes();
        assert!(next_frame(&mut b).unwrap().is_err());
        let mut b = vec![b'a'; MAX_SYSLOG_MESSAGE + 1];
        assert!(next_frame(&mut b).unwrap().is_err());
        let mut b = b"99999999999999999999999 x".to_vec();
        assert!(next_frame(&mut b).unwrap().is_err());
        let mut b = b"12x".to_vec();
        assert!(next_frame(&mut b).unwrap().is_err());
    }

    #[test]
    fn huge_header_fields_cannot_push_a_payload_over_the_limit() {
        let big = "h".repeat(MAX_SYSLOG_MESSAGE - 100);
        for data in [
            format!("<13>1 - {big} - - - - msg"),
            format!("<13>1 - - - - - [x a=\"{big}\"] msg"),
            format!("<13>Dec 19 10:00:01 {big} app: msg"),
        ] {
            let m = syslog_message(data.as_bytes(), "p");
            assert!(m.payload.len() <= PAYLOAD_LIMIT, "{}", m.payload.len());
            let v = json(&m.payload);
            assert_eq!(v["priority"], 5);
            assert!(v["message"].as_str().unwrap().starts_with("msg"));
        }
        let mut f = Map::new();
        for k in ["a", "b", "c"] {
            f.insert(k.into(), "\u{1}".repeat(PAYLOAD_LIMIT).into());
        }
        f.insert("n".into(), 7.into());
        let p = fit_payload(f, "hello");
        assert!(p.len() <= PAYLOAD_LIMIT);
        let v = json(&p);
        assert_eq!(v["n"], 7);
        assert_eq!(v["message"], "hello");
        assert!(v["a"].as_str().unwrap().ends_with(" bytes]"));
    }

    #[test]
    fn a_field_is_found_in_either_end_of_an_overlong_entry() {
        // journalctl writes fields in no fixed order: the cursor may come
        // before or after a huge message
        let head = br#"{"__CURSOR":"s=ab;i=10;b=cd","__SEQNUM":"16","MESSAGE":"xxxx"#;
        let tail = br#"xxxx","__SEQNUM_ID":"ab","_PID":"1"}"#;
        assert_eq!(
            journal_field_in(head, tail, "__CURSOR").as_deref(),
            Some("s=ab;i=10;b=cd")
        );
        assert_eq!(
            journal_field_in(tail, head, "__CURSOR").as_deref(),
            Some("s=ab;i=10;b=cd")
        );
        assert_eq!(
            journal_field_in(head, tail, "__SEQNUM").as_deref(),
            Some("16")
        );
        assert_eq!(
            journal_field_in(head, tail, "__SEQNUM_ID").as_deref(),
            Some("ab")
        );
        let none = |b: &[u8]| journal_field_in(b, b"", "__CURSOR");
        assert_eq!(none(br#"{"MESSAGE":"__CURSOR"}"#), None);
        assert_eq!(none(br#"{"__CURSOR":"unended"#), None);
        assert_eq!(none(br#"{"__CURSOR":"a\"b"}"#), None);
        assert_eq!(none(br#"{"__CURSOR":""}"#), None);
        // the key must be the whole key: "__SEQNUM" is not "__SEQNUM_ID"
        assert_eq!(
            journal_field_in(br#"{"__SEQNUM_ID":"ab"}"#, b"", "__SEQNUM"),
            None
        );
    }

    #[test]
    fn entries_gone_before_they_were_read_are_counted() {
        let at = |id: &str, n: u64| Some((id.to_string(), n));
        let step = |prev: Option<(String, u64)>, id: &str, n: u64| {
            let (said, keep) = journal_seq_step(prev.as_ref(), (id, n), 0);
            (said.map(|(t, p)| (t, json(&p))), keep)
        };
        // nothing to compare with, or the next entry: nothing to say
        assert_eq!(step(None, "ab", 7), (None, ("ab".into(), 7)));
        assert_eq!(step(at("ab", 7), "ab", 8), (None, ("ab".into(), 8)));
        // a jump: the entries between are gone
        let (said, keep) = step(at("ab", 8), "ab", 12);
        assert_eq!(keep, ("ab".into(), 12));
        let (typ, p) = said.unwrap();
        assert_eq!(typ, "agent.journal-gap");
        assert_eq!(
            p,
            json(r#"{"seqnum_id":"ab","after":8,"next":12,"missing":3}"#)
        );
        // journald numbering again from new: the old numbers are gone
        let (said, keep) = step(at("ab", 12), "cd", 1);
        assert_eq!(keep, ("cd".into(), 1));
        let (typ, p) = said.unwrap();
        assert_eq!(typ, "agent.journal-new-sequence");
        assert_eq!(
            p,
            json(r#"{"seqnum_id":"cd","next":1,"after_seqnum_id":"ab","after":12}"#)
        );
        // a step back (seen in merged journals) is passed, and the highest
        // number kept, so the entries after it are not counted as gone
        assert_eq!(step(at("ab", 12), "ab", 10), (None, ("ab".into(), 12)));
        assert_eq!(step(at("ab", 12), "ab", 12), (None, ("ab".into(), 12)));
        // entries read but not readable (logged as such) are not gone
        let (said, _) = journal_seq_step(at("ab", 12).as_ref(), ("ab", 16), 1);
        assert_eq!(json(&said.unwrap().1)["missing"], 2);
        assert_eq!(
            journal_seq_step(at("ab", 12).as_ref(), ("ab", 14), 1).0,
            None
        );
        assert_eq!(
            journal_seq_step(at("ab", 12).as_ref(), ("ab", 14), 5).0,
            None
        );
        // one entry gone is a gap too
        let (said, _) = step(at("ab", 12), "ab", 14);
        assert_eq!(said.unwrap().1["missing"], 1);
        // the most there can be, without overflow
        let (said, _) = step(at("ab", 0), "ab", u64::MAX);
        assert_eq!(said.unwrap().1["missing"], u64::MAX - 1);
    }

    #[test]
    fn a_journal_entry_has_its_sequence_number() {
        let e = journal_entry(
            r#"{"__CURSOR":"c","__SEQNUM":"14065660","__SEQNUM_ID":"c33d","MESSAGE":"x"}"#,
        )
        .unwrap();
        assert_eq!(e.seq, Some(("c33d".to_string(), 14065660)));
        assert_eq!(journal_entry(r#"{"__CURSOR":"c"}"#).unwrap().seq, None);
        assert_eq!(journal_seq(Some(""), Some("5")), None);
        assert_eq!(journal_seq(Some("a"), Some("+5")), None);
        assert_eq!(journal_seq(Some("a"), Some("")), None);
        assert_eq!(
            journal_entry(r#"{"__CURSOR":"c","__SEQNUM":"x","__SEQNUM_ID":"a"}"#)
                .unwrap()
                .seq,
            None
        );
        assert_eq!(
            journal_entry(r#"{"__CURSOR":"c","__SEQNUM":"5"}"#)
                .unwrap()
                .seq,
            None
        );
    }

    #[test]
    fn payloads_always_fit_and_stay_json() {
        let mut f = Map::new();
        f.insert("app".into(), "x".into());
        assert_eq!(
            fit_payload(f.clone(), "hi"),
            r#"{"app":"x","message":"hi"}"#
        );
        // control characters grow sixfold in JSON; the cut allows for that
        for msg in [
            "a".repeat(MAX_PAYLOAD * 2),
            "\u{1}".repeat(MAX_PAYLOAD),
            "é".repeat(MAX_PAYLOAD),
            "a".repeat(PAYLOAD_LIMIT - 26),
        ] {
            let p = fit_payload(f.clone(), &msg);
            assert!(p.len() <= PAYLOAD_LIMIT, "{}", p.len());
            let v = json(&p);
            let kept = v["message"].as_str().unwrap();
            assert!(msg.starts_with(kept.split(" [cut ").next().unwrap()));
            if p.len() < PAYLOAD_LIMIT - 64 {
                assert_eq!(kept, msg, "cut although it fitted");
            }
        }
        // one that just fits is kept whole
        let just = "a".repeat(PAYLOAD_LIMIT - 24);
        assert_eq!(
            json(&fit_payload(f.clone(), &just))["message"],
            just.as_str()
        );
        let p = fit_payload(f.clone(), &"a".repeat(PAYLOAD_LIMIT));
        assert!(json(&p)["message"].as_str().unwrap().ends_with(" bytes]"));
    }
}
