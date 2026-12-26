//! OpenTelemetry (OTLP) output: the log's events as OTLP log records, for
//! an OpenTelemetry Collector and through it any SIEM (`mnz-ledger
//! export-otlp`), and the check that a record copied out of a SIEM is the
//! event the log holds (`mnz-verify verify --record`).

use serde_json::{json, Map, Value};

use crate::bundle::{hash32, to_hex, Bundle};
use crate::{Event, Hash};

/// The record's attributes. A SIEM may show them with `_` for `.` (Loki
/// does); [`parse_record`] reads either.
pub const VERSION: &str = "mnz.version";
pub const TENANT: &str = "mnz.tenant_id";
pub const HOST: &str = "mnz.host_id";
pub const SEQ_NO: &str = "mnz.seq_no";
pub const AGENT_TIME: &str = "mnz.agent_time";
pub const INGEST_TIME: &str = "mnz.ingest_time";
pub const EVENT_TYPE: &str = "mnz.event_type";
pub const SEVERITY: &str = "mnz.severity";
/// The proof link: where the log holds the event, its leaf, and the
/// newest checkpoint covering it when it was sent.
pub const LOG_INDEX: &str = "mnz.log_index";
pub const LEAF_HASH: &str = "mnz.leaf_hash";
/// A sealed event's payload as the log stores it (see [`crate::sealed`]):
/// what its leaf hash is over. The body is then the opened payload, which
/// the proof does not cover.
pub const SEALED: &str = "mnz.sealed";
/// Set (true) when a sealed event's key is erased: there is no body.
pub const ERASED: &str = "mnz.erased";
pub const CHECKPOINT_COUNTER: &str = "mnz.checkpoint_counter";
pub const CHECKPOINT_SIZE: &str = "mnz.checkpoint_size";
pub const CHECKPOINT_ROOT: &str = "mnz.checkpoint_root";
/// A resource attribute: the log's key ID.
pub const LOG_KEY: &str = "mnz.log_key";

/// What a record's proof fields point to: the newest signed checkpoint,
/// when it covers the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Covering {
    pub counter: u64,
    pub size: u64,
    pub root: Hash,
}

/// The OpenTelemetry severity number for a severity text (0: unspecified).
/// Syslog's names, as in the OpenTelemetry log data model's mapping.
pub fn severity_number(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "trace" => 1,
        "debug" => 5,
        "info" | "informational" => 9,
        "notice" => 10,
        "warn" | "warning" => 13,
        "err" | "error" => 17,
        "crit" | "critical" => 21,
        "alert" => 23,
        "emerg" | "emergency" => 24,
        _ => 0,
    }
}

fn text(v: &str) -> Value {
    json!({ "stringValue": v })
}

/// OTLP's JSON writes a 64-bit integer as a decimal string; one beyond
/// int64 goes as text, which reads back the same.
fn int(v: u64) -> Value {
    if i64::try_from(v).is_ok() {
        json!({ "intValue": v.to_string() })
    } else {
        text(&v.to_string())
    }
}

fn nanos(secs: u64) -> Option<String> {
    secs.checked_mul(1_000_000_000).map(|n| n.to_string())
}

/// One OTLP log record: the event, field for field (the body is the
/// payload), and where the log holds it.
pub fn log_record(index: u64, e: &Event, cover: Option<&Covering>) -> Value {
    record(index, e, None, false, cover)
}

/// [`log_record`] of an event as [`crate::store::Store::events_opened`]
/// shows it: a sealed one carries its sealed form, which its leaf hash is
/// over ([`SEALED`]), and its opened payload as the body; one whose key is
/// erased has no body ([`ERASED`]).
#[cfg(feature = "tools")]
pub fn log_record_of(
    index: u64,
    e: &Event,
    p: crate::store::Payload<'_>,
    cover: Option<&Covering>,
) -> Value {
    use crate::store::Payload;
    match p {
        Payload::Plain => record(index, e, None, false, cover),
        Payload::Opened { sealed } => record(index, e, Some(sealed), false, cover),
        Payload::Erased { sealed } => record(index, e, Some(sealed), true, cover),
    }
}

fn record(
    index: u64,
    e: &Event,
    sealed: Option<&str>,
    erased: bool,
    cover: Option<&Covering>,
) -> Value {
    let stored = sealed.map(|s| Event {
        payload: s.to_string(),
        ..e.clone()
    });
    let leaf = stored.as_ref().unwrap_or(e).leaf_hash();
    let mut a = vec![
        (LOG_INDEX, int(index)),
        (LEAF_HASH, text(&to_hex(&leaf))),
        (VERSION, int(e.version)),
        (TENANT, text(&e.tenant_id)),
        (HOST, text(&e.host_id)),
        (SEQ_NO, int(e.seq_no)),
        (AGENT_TIME, int(e.agent_time)),
        (INGEST_TIME, int(e.ingest_time)),
        (EVENT_TYPE, text(&e.event_type)),
        (SEVERITY, text(&e.severity)),
    ];
    if let Some(s) = sealed {
        a.push((SEALED, text(s)));
    }
    if erased {
        a.push((ERASED, text("true")));
    }
    if let Some(c) = cover.filter(|c| index < c.size) {
        a.push((CHECKPOINT_COUNTER, int(c.counter)));
        a.push((CHECKPOINT_SIZE, int(c.size)));
        a.push((CHECKPOINT_ROOT, text(&to_hex(&c.root))));
    }
    let mut r = Map::new();
    if let Some(t) = nanos(e.agent_time) {
        r.insert("timeUnixNano".into(), t.into());
    }
    if let Some(t) = nanos(e.ingest_time) {
        r.insert("observedTimeUnixNano".into(), t.into());
    }
    r.insert("severityNumber".into(), severity_number(&e.severity).into());
    r.insert("severityText".into(), e.severity.clone().into());
    if !erased {
        r.insert("body".into(), text(&e.payload));
    }
    r.insert(
        "attributes".into(),
        a.into_iter()
            .map(|(k, v)| json!({ "key": k, "value": v }))
            .collect(),
    );
    Value::Object(r)
}

/// An OTLP/HTTP JSON export request (`POST /v1/logs`) for `records`.
pub fn request_body(service: &str, log_key: &Hash, records: Vec<Value>) -> Vec<u8> {
    json!({ "resourceLogs": [{
        "resource": { "attributes": [
            { "key": "service.name", "value": text(service) },
            { "key": LOG_KEY, "value": text(&to_hex(log_key)) },
        ]},
        "scopeLogs": [{
            "scope": { "name": "mnz1996-ledger", "version": env!("CARGO_PKG_VERSION") },
            "logRecords": records,
        }],
    }]})
    .to_string()
    .into_bytes()
}

/// A record read back: the event and where the log holds it.
#[derive(Debug, PartialEq, Eq)]
pub struct Exported {
    pub index: u64,
    pub event: Event,
    /// the checkpoint it named, if any
    pub checkpoint: Option<Covering>,
    /// the log key it was sent under, if shown
    pub log_key: Option<Hash>,
    /// fields that are not MNZ's (the SIEM's own), by name: not checked
    pub unchecked: Vec<String>,
    /// for a sealed event (whose `event` is as the log stores it, sealed):
    /// its body, the payload opened, which the proof does not cover; `None`
    /// when its key is erased
    pub opened: Option<String>,
    /// a sealed event whose key is erased
    pub erased: bool,
}

/// A name taken from a record, safe to print: anything but visible ASCII
/// and spaces (control characters, terminal escapes, bidirectional
/// overrides, invisible fillers) is written as `\u{..}`.
fn shown(k: &str) -> String {
    k.chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c.to_string()
            } else {
                format!("\\u{{{:x}}}", u32::from(c))
            }
        })
        .collect()
}

/// JSON read refusing an object with a key twice, at any depth: readers
/// differ on which of the two counts, so what a person reads in the file
/// could differ from what is checked.
struct Strict(Value);

impl<'de> serde::Deserialize<'de> for Strict {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> serde::de::Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
        Ok(Value::Bool(b))
    }
    fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
        Ok(n.into())
    }
    fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
        Ok(n.into())
    }
    fn visit_f64<E>(self, n: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(n).map_or(Value::Null, Value::Number))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut v = Vec::new();
        while let Some(Strict(x)) = a.next_element()? {
            v.push(x);
        }
        Ok(Value::Array(v))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut m = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            let Strict(v) = a.next_value()?;
            if m.contains_key(&k) {
                return Err(serde::de::Error::custom(format!(
                    "{} is given twice",
                    shown(&k)
                )));
            }
            m.insert(k, v);
        }
        Ok(Value::Object(m))
    }
}

/// A record as a SIEM gives it back, in either form:
/// - an OTLP log record (`attributes`, `body`), as the Collector writes it;
/// - an object of its fields, each attribute by its name or with `_` for
///   `.` (as Loki shows them), the body as `body`; other fields are
///   ignored.
///
/// A field given twice is refused, and so is a record whose fields do not
/// hash to its `mnz.leaf_hash` (when it has one).
pub fn parse_record(t: &str) -> Result<Exported, String> {
    let v = serde_json::from_str::<Strict>(t)
        .map_err(|e| format!("not a JSON record: {e}"))?
        .0;
    let o = v.as_object().ok_or("a record is a JSON object")?;
    // every field by its name with `_` for `.`
    let mut f: std::collections::BTreeMap<String, Value> = Default::default();
    let mut put = |k: &str, val: Value| -> Result<(), String> {
        if f.insert(k.replace('.', "_"), val).is_some() {
            return Err(format!("{} is given twice", shown(k)));
        }
        Ok(())
    };
    if let Some(attrs) = o.get("attributes") {
        // an OTLP log record
        for a in attrs.as_array().ok_or("attributes: not a list")? {
            let k = a["key"].as_str().ok_or("an attribute without a key")?;
            put(k, one_value(k, a.get("value"), true)?)?;
        }
        // an erased sealed event has none
        if let Some(b) = o.get("body") {
            put("body", one_value("body", Some(b), false)?)?;
        }
        for (k, val) in o {
            if k != "attributes" && k != "body" {
                put(k, val.clone())?;
            }
        }
    } else {
        for (k, val) in o {
            put(k, val.clone())?;
        }
    }
    let norm = |name: &str| name.replace('.', "_");
    let get = |name: &str| -> Result<&Value, String> {
        f.get(&norm(name))
            .ok_or_else(|| format!("{name} is missing"))
    };
    let s = |name: &str| -> Result<String, String> {
        get(name)?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("{name}: not text"))
    };
    let num = |name: &str, v: &Value| -> Result<u64, String> {
        let parsed = match v {
            Value::String(t) => crate::c2sp::decimal(t.as_bytes()),
            Value::Number(x) => x.as_u64(),
            _ => None,
        };
        parsed.ok_or_else(|| format!("{name}: not a whole number"))
    };
    let n = |name: &str| -> Result<u64, String> { num(name, get(name)?) };
    let has = |name: &str| f.contains_key(&norm(name));
    let erased = match has(ERASED) {
        true if s(ERASED)? == "true" => true,
        true => return Err(format!("{ERASED}: only ever \"true\"")),
        false => false,
    };
    // sealed: the leaf is over the sealed form, the body is beside it
    let (payload, opened) = match (has(SEALED), erased, has("body")) {
        (true, false, true) => (s(SEALED)?, Some(s("body")?)),
        (true, true, false) => (s(SEALED)?, None),
        (true, true, true) => return Err("an erased event has no body".into()),
        (false, true, _) => return Err(format!("{ERASED} without {SEALED}")),
        _ => (s("body")?, None),
    };
    let event = Event {
        version: n(VERSION)?,
        tenant_id: s(TENANT)?,
        host_id: s(HOST)?,
        seq_no: n(SEQ_NO)?,
        agent_time: n(AGENT_TIME)?,
        ingest_time: n(INGEST_TIME)?,
        event_type: s(EVENT_TYPE)?,
        severity: s(SEVERITY)?,
        payload,
    };
    // a sealed form must be one: an envelope with its own event's key
    if has(SEALED) {
        crate::envelope::of_event(&event).map_err(|e| format!("{SEALED}: {e}"))?;
    }
    let index = n(LOG_INDEX)?;
    if has(LEAF_HASH) {
        let claimed = hash32(&s(LEAF_HASH)?).map_err(|e| format!("{LEAF_HASH}: {e}"))?;
        if claimed != event.leaf_hash() {
            return Err(format!(
                "the record's fields do not hash to its {LEAF_HASH}: it was changed after it was exported"
            ));
        }
    }
    // what a SIEM shows and sorts by, derived from the event: when there,
    // it must be what the event says (under OTLP's names or Loki's)
    let derived: [(&[&str], Option<u64>); 3] = [
        (
            &["timeUnixNano", "time_unix_nano"],
            event.agent_time.checked_mul(1_000_000_000),
        ),
        (
            &[
                "observedTimeUnixNano",
                "observed_time_unix_nano",
                "observed_timestamp",
            ],
            event.ingest_time.checked_mul(1_000_000_000),
        ),
        (
            &["severityNumber", "severity_number"],
            Some(u64::from(severity_number(&event.severity))),
        ),
    ];
    for (names, want) in derived {
        for name in names {
            if let Some(v) = f.get(*name) {
                // it must read as a number, and be the one the event has
                // (an event whose time has none in nanoseconds has none)
                match (num(name, v), want) {
                    (Ok(got), Some(w)) if got == w => {}
                    _ => return Err(format!("{name} does not match the event")),
                }
            }
        }
    }
    for name in ["severityText", "severity_text"] {
        if let Some(v) = f.get(name) {
            if v.as_str() != Some(event.severity.as_str()) {
                return Err(format!("{name} does not match the event"));
            }
        }
    }
    let checkpoint = match (
        has(CHECKPOINT_COUNTER),
        has(CHECKPOINT_SIZE),
        has(CHECKPOINT_ROOT),
    ) {
        (true, true, true) => Some(Covering {
            counter: n(CHECKPOINT_COUNTER)?,
            size: n(CHECKPOINT_SIZE)?,
            root: hash32(&s(CHECKPOINT_ROOT)?).map_err(|e| format!("{CHECKPOINT_ROOT}: {e}"))?,
        }),
        (false, false, false) => None,
        _ => {
            return Err(format!(
                "{CHECKPOINT_COUNTER}, {CHECKPOINT_SIZE} and {CHECKPOINT_ROOT} go together"
            ))
        }
    };
    let log_key = if has(LOG_KEY) {
        Some(hash32(&s(LOG_KEY)?).map_err(|e| format!("{LOG_KEY}: {e}"))?)
    } else {
        None
    };
    // the rest is the SIEM's own; a field in MNZ's name that MNZ does not
    // write is refused, so none can pass for checked
    let ours: Vec<String> = [
        VERSION,
        TENANT,
        HOST,
        SEQ_NO,
        AGENT_TIME,
        INGEST_TIME,
        EVENT_TYPE,
        SEVERITY,
        LOG_INDEX,
        LEAF_HASH,
        CHECKPOINT_COUNTER,
        CHECKPOINT_SIZE,
        CHECKPOINT_ROOT,
        LOG_KEY,
        SEALED,
        ERASED,
        "body",
        "timeUnixNano",
        "time_unix_nano",
        "observedTimeUnixNano",
        "observed_time_unix_nano",
        "observed_timestamp",
        "severityNumber",
        "severity_number",
        "severityText",
        "severity_text",
    ]
    .iter()
    .map(|k| norm(k))
    .collect();
    let mut unchecked = Vec::new();
    for k in f.keys().filter(|k| !ours.contains(k)) {
        if k.starts_with("mnz_") {
            return Err(format!("{}: not a field MNZ writes", shown(k)));
        }
        unchecked.push(k.clone());
    }
    Ok(Exported {
        index,
        event,
        checkpoint,
        log_key,
        unchecked,
        opened,
        erased,
    })
}

/// An OTLP value: exactly one of `stringValue` and (for an attribute)
/// `intValue`, which must be a whole number; returned as text or number.
fn one_value(k: &str, v: Option<&Value>, int_ok: bool) -> Result<Value, String> {
    let o = v
        .and_then(Value::as_object)
        .filter(|o| o.len() == 1)
        .ok_or_else(|| format!("{}: not one value", shown(k)))?;
    match o.iter().next() {
        Some((t, Value::String(x))) if t == "stringValue" => Ok(Value::String(x.clone())),
        Some((t, Value::String(x))) if t == "intValue" && int_ok => {
            crate::c2sp::decimal(x.as_bytes())
                .map(Value::from)
                .ok_or_else(|| format!("{}: not a whole number", shown(k)))
        }
        _ => Err(format!("{}: not text or a whole number", shown(k))),
    }
}

/// The record is the event the bundle proves, at the same index. Whether
/// the bundle itself verifies is [`crate::bundle::verify_bundle`]'s
/// question.
pub fn check_record(b: &Bundle, r: &Exported) -> Result<Vec<String>, String> {
    let inc = b.inclusion.as_ref().ok_or("the bundle proves no event")?;
    if inc.index as u64 != r.index {
        return Err(format!(
            "the record is at index {}, the bundle proves index {}",
            r.index, inc.index
        ));
    }
    let leaf = match (&inc.event, &inc.leaf) {
        (Some(we), _) => Event::from(we).leaf_hash(),
        (None, Some(h)) => hash32(h)?,
        (None, None) => return Err("the bundle proves no event".into()),
    };
    if leaf != r.event.leaf_hash() {
        return Err(format!(
            "the record is not the event the log holds at index {}",
            r.index
        ));
    }
    let cp = &b.checkpoint;
    let mut notes = Vec::new();
    if r.opened.is_some() {
        notes.push(format!(
            "the event is sealed: the proof covers its sealed form ({SEALED}), not the body \
             beside it, which only the key could check"
        ));
    }
    if r.erased {
        notes.push("the event is sealed and its key is erased: it has no body".into());
    }
    if let Some(c) = &r.checkpoint {
        if c.counter == cp.counter {
            if c.size != cp.size || to_hex(&c.root) != cp.root.to_ascii_lowercase() {
                return Err(format!(
                    "the record's checkpoint fields are not those of checkpoint {}",
                    cp.counter
                ));
            }
        } else {
            notes.push(format!(
                "the record names checkpoint {} and this bundle is of checkpoint {}: its \
                 checkpoint fields are not checked (prove with --counter {} to check them)",
                c.counter, cp.counter, c.counter
            ));
        }
    }
    if let Some(k) = &r.log_key {
        if to_hex(k) != cp.key_id.to_ascii_lowercase() {
            notes.push(format!(
                "the record was sent under log key {}, this checkpoint is signed with key {} \
                 (a key rotation in between?)",
                to_hex(k),
                cp.key_id
            ));
        }
    }
    if !r.unchecked.is_empty() {
        notes.push(format!(
            "not checked (the SIEM's own fields): {}",
            r.unchecked
                .iter()
                .map(|k| shown(k))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(notes)
}

// ================================ export ================================

/// Where the export stands: the next event to send, and the leaf of the
/// last one sent, so a log that lost or changed it is noticed.
#[cfg(feature = "tools")]
#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub version: u32,
    pub next: u64,
    /// hex; empty when nothing was sent (`next` 0)
    pub last_leaf: String,
}

#[cfg(feature = "tools")]
impl State {
    pub fn new(next: u64, last_leaf: Option<&Hash>) -> State {
        State {
            version: 1,
            next,
            last_leaf: last_leaf.map(|h| to_hex(h)).unwrap_or_default(),
        }
    }

    /// `None` if there is no state file yet.
    pub fn load(path: &std::path::Path) -> Result<Option<State>, String> {
        let t = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let st: State = serde_json::from_str(&t)
            .map_err(|e| format!("{}: not an export state: {e}", path.display()))?;
        st.check()
            .map_err(|e| format!("{}: not an export state: {e}", path.display()))?;
        Ok(Some(st))
    }

    fn check(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("version {}", self.version));
        }
        match (self.next, self.last_leaf.as_str()) {
            (0, "") => Ok(()),
            (0, _) => Err("a last leaf before anything was sent".into()),
            (_, h) => hash32(h).map(|_| ()).map_err(|e| format!("last_leaf: {e}")),
        }
    }

    /// The last leaf sent, if any.
    pub fn last(&self) -> Option<Hash> {
        hash32(&self.last_leaf).ok()
    }

    pub fn save(&self, path: &std::path::Path) -> Result<(), String> {
        let t = serde_json::to_string(self).map_err(|e| e.to_string())?;
        crate::fsutil::atomic_write(path, t.as_bytes(), false)
    }
}

#[cfg(feature = "tools")]
/// What became of a batch, from the Collector's answer (OTLP/HTTP).
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Taken; it said it dropped `dropped` records, which must not be sent
    /// again.
    Taken { dropped: u64, message: String },
    /// Busy or unreachable: send the same records again later.
    Again(String),
    /// Refused: sending them again would not help.
    Refused(String),
}

#[cfg(feature = "tools")]
/// A short, printable excerpt of an answer's body.
fn excerpt(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(300)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(feature = "tools")]
/// The Collector's answer: 2xx taken (maybe in part), 429/502/503/504
/// busy, anything else refused.
pub fn outcome(status: u16, body: &[u8]) -> Outcome {
    match status {
        200..=299 => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let ps = &v["partialSuccess"];
            let dropped = match &ps["rejectedLogRecords"] {
                Value::String(t) => t.parse().unwrap_or(0),
                Value::Number(n) => n.as_u64().unwrap_or(0),
                _ => 0,
            };
            let message = ps["errorMessage"]
                .as_str()
                .map(|m| excerpt(m.as_bytes()))
                .unwrap_or_default();
            Outcome::Taken { dropped, message }
        }
        429 | 502 | 503 | 504 => Outcome::Again(format!(
            "the Collector is busy ({status}): {}",
            excerpt(body)
        )),
        _ => Outcome::Refused(format!(
            "the Collector refused the events ({status}): {}",
            excerpt(body)
        )),
    }
}

#[cfg(feature = "tools")]
/// Where the records go: an OTLP/HTTP logs endpoint, over TLS for https.
pub struct Target {
    ep: crate::http1::Endpoint,
    /// appended to the URL's path: `/v1/logs` when it has none
    path: &'static str,
    #[cfg(feature = "net")]
    tls: Option<std::sync::Arc<rustls::ClientConfig>>,
}

#[cfg(feature = "tools")]
impl Target {
    /// `ca` (and a client certificate) only for an `https://` URL, which
    /// needs `ca`.
    pub fn new(
        url: &str,
        ca: Option<&std::path::Path>,
        client: Option<(&std::path::Path, &std::path::Path)>,
    ) -> Result<Target, String> {
        let https = url.starts_with("https://");
        let ep = if https {
            crate::http1::Endpoint::parse_https(url)?
        } else if url.starts_with("http://") {
            if ca.is_some() || client.is_some() {
                return Err(
                    "--ca, --client-cert and --client-key are for https:// endpoints".into(),
                );
            }
            crate::http1::Endpoint::parse(url)?
        } else {
            return Err(format!(
                "--endpoint: an http:// or https:// URL, not {url:?}"
            ));
        };
        let path = if ep.prefix().is_empty() {
            "/v1/logs"
        } else {
            ""
        };
        #[cfg(feature = "net")]
        let tls = if https {
            let ca = ca.ok_or("--ca: the CA that issued the Collector's certificate (https://)")?;
            Some(crate::net::https_client_config(ca, client)?)
        } else {
            None
        };
        #[cfg(not(feature = "net"))]
        if https {
            return Err("https:// needs a build with the `net` feature".into());
        }
        Ok(Target {
            ep,
            path,
            #[cfg(feature = "net")]
            tls,
        })
    }

    /// POST one export request, and what became of it.
    pub fn post(&self, body: &[u8], timeout: std::time::Duration) -> Outcome {
        let b = Some((body, "application/json"));
        #[cfg(feature = "net")]
        let r = match &self.tls {
            Some(t) => {
                crate::net::https_request(&self.ep, t.clone(), "POST", self.path, b, timeout)
            }
            None => self.ep.request_typed("POST", self.path, b, timeout),
        };
        #[cfg(not(feature = "net"))]
        let r = self.ep.request_typed("POST", self.path, b, timeout);
        match r {
            Ok(r) => outcome(r.status, &r.body),
            Err(e) => Outcome::Again(format!("the Collector could not be reached: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::to_hex;
    use serde_json::json;

    #[test]
    fn a_name_is_shown_in_visible_ascii_only() {
        assert_eq!(shown("mnz.log index"), "mnz.log index");
        assert_eq!(
            shown("a\u{1b}[2J\u{202e}\u{3164}\u{e0041}é"),
            "a\\u{1b}[2J\\u{202e}\\u{3164}\\u{e0041}\\u{e9}"
        );
    }

    fn ev() -> Event {
        Event {
            version: 1,
            tenant_id: "acme".into(),
            host_id: "web-1".into(),
            seq_no: 42,
            agent_time: 1_700_000_000,
            ingest_time: 1_700_000_005,
            event_type: "auth".into(),
            severity: "warning".into(),
            payload: "{\"user\":\"root\",\"msg\":\"a\\nb\"}".into(),
        }
    }

    fn exp(index: u64, event: Event) -> Exported {
        Exported {
            index,
            event,
            checkpoint: None,
            log_key: None,
            unchecked: Vec::new(),
            opened: None,
            erased: false,
        }
    }

    fn attrs(r: &Value) -> std::collections::BTreeMap<String, Value> {
        r["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| (a["key"].as_str().unwrap().to_string(), a["value"].clone()))
            .collect()
    }

    #[test]
    fn a_record_carries_the_event_and_where_the_log_holds_it() {
        let e = ev();
        let cover = Covering {
            counter: 3,
            size: 100,
            root: [7; 32],
        };
        let r = log_record(9, &e, Some(&cover));
        assert_eq!(r["timeUnixNano"], "1700000000000000000");
        assert_eq!(r["observedTimeUnixNano"], "1700000005000000000");
        assert_eq!(r["severityText"], "warning");
        assert_eq!(r["severityNumber"], 13);
        assert_eq!(r["body"], json!({ "stringValue": e.payload }));
        let a = attrs(&r);
        assert_eq!(a["mnz.log_index"], json!({ "intValue": "9" }));
        assert_eq!(
            a["mnz.leaf_hash"],
            json!({ "stringValue": to_hex(&e.leaf_hash()) })
        );
        assert_eq!(a["mnz.tenant_id"], json!({ "stringValue": "acme" }));
        assert_eq!(a["mnz.host_id"], json!({ "stringValue": "web-1" }));
        assert_eq!(a["mnz.seq_no"], json!({ "intValue": "42" }));
        assert_eq!(a["mnz.version"], json!({ "intValue": "1" }));
        assert_eq!(a["mnz.agent_time"], json!({ "intValue": "1700000000" }));
        assert_eq!(a["mnz.ingest_time"], json!({ "intValue": "1700000005" }));
        assert_eq!(a["mnz.event_type"], json!({ "stringValue": "auth" }));
        assert_eq!(a["mnz.severity"], json!({ "stringValue": "warning" }));
        assert_eq!(a["mnz.checkpoint_counter"], json!({ "intValue": "3" }));
        assert_eq!(a["mnz.checkpoint_size"], json!({ "intValue": "100" }));
        assert_eq!(
            a["mnz.checkpoint_root"],
            json!({ "stringValue": to_hex(&[7; 32]) })
        );
    }

    #[test]
    fn without_a_covering_checkpoint_there_are_no_checkpoint_fields() {
        let a = attrs(&log_record(9, &ev(), None));
        assert!(a.keys().all(|k| !k.starts_with("mnz.checkpoint")), "{a:?}");
        assert!(a.contains_key("mnz.log_index"));
    }

    #[test]
    fn numbers_beyond_int64_are_sent_as_text_and_times_beyond_nanoseconds_left_out() {
        let mut e = ev();
        e.seq_no = u64::MAX;
        e.agent_time = u64::MAX / 1_000_000_000 + 1; // * 10^9 overflows
        let r = log_record(0, &e, None);
        assert_eq!(
            attrs(&r)["mnz.seq_no"],
            json!({ "stringValue": u64::MAX.to_string() })
        );
        assert!(r.get("timeUnixNano").is_none(), "{r}");
        assert_eq!(r["observedTimeUnixNano"], "1700000005000000000");
        // and it reads back the same
        let back = parse_record(&r.to_string()).unwrap();
        assert_eq!(back.event, e);
    }

    #[test]
    fn severities_map_to_otel_numbers() {
        for (s, n) in [
            ("trace", 1),
            ("debug", 5),
            ("info", 9),
            ("informational", 9),
            ("notice", 10),
            ("warn", 13),
            ("warning", 13),
            ("err", 17),
            ("error", 17),
            ("crit", 21),
            ("critical", 21),
            ("alert", 23),
            ("emerg", 24),
            ("emergency", 24),
            ("WARNING", 13),
            ("whatever", 0),
        ] {
            assert_eq!(severity_number(s), n, "{s}");
        }
    }

    #[test]
    fn a_request_names_the_service_the_scope_and_the_log_key() {
        let body = request_body("mnz-ledger", &[5; 32], vec![log_record(0, &ev(), None)]);
        let v: Value = serde_json::from_slice(&body).unwrap();
        let rl = &v["resourceLogs"][0];
        let res: Vec<_> = rl["resource"]["attributes"].as_array().unwrap().clone();
        assert!(
            res.contains(&json!({"key": "service.name", "value": {"stringValue": "mnz-ledger"}}))
        );
        assert!(res
            .contains(&json!({"key": "mnz.log_key", "value": {"stringValue": to_hex(&[5; 32])}})));
        assert_eq!(rl["scopeLogs"][0]["scope"]["name"], "mnz1996-ledger");
        assert_eq!(
            rl["scopeLogs"][0]["scope"]["version"],
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(
            rl["scopeLogs"][0]["logRecords"].as_array().unwrap().len(),
            1
        );
    }

    #[test]
    fn a_record_reads_back_as_the_event() {
        let r = log_record(9, &ev(), None);
        let back = parse_record(&r.to_string()).unwrap();
        assert_eq!((back.index, back.event), (9, ev()));
    }

    /// As Loki shows a record: its attributes as text, `.` made `_`, the
    /// body as the line; and fields of its own beside them.
    fn flat(e: &Event, index: u64) -> Value {
        json!({
            "service_name": "mnz-ledger",
            "detected_level": "warn",
            "mnz_log_index": index.to_string(),
            "mnz_leaf_hash": to_hex(&e.leaf_hash()),
            "mnz_version": e.version.to_string(),
            "mnz_tenant_id": e.tenant_id,
            "mnz_host_id": e.host_id,
            "mnz_seq_no": e.seq_no.to_string(),
            "mnz_agent_time": e.agent_time.to_string(),
            "mnz_ingest_time": e.ingest_time.to_string(),
            "mnz_event_type": e.event_type,
            "mnz_severity": e.severity,
            "body": e.payload,
        })
    }

    #[test]
    fn a_record_as_a_siem_shows_it_reads_back_too() {
        let back = parse_record(&flat(&ev(), 9).to_string()).unwrap();
        assert_eq!((back.index, back.event), (9, ev()));
        // and with the attributes' own names
        let mut v = flat(&ev(), 9);
        let m = v.as_object_mut().unwrap();
        let ty = m.remove("mnz_event_type").unwrap();
        m.insert("mnz.event_type".into(), ty);
        assert_eq!(parse_record(&v.to_string()).unwrap().event, ev());
    }

    #[test]
    fn a_record_changed_after_export_is_refused() {
        let mut v = flat(&ev(), 9);
        v["body"] = json!("{\"user\":\"alice\"}");
        let err = parse_record(&v.to_string()).unwrap_err();
        assert!(err.contains("mnz.leaf_hash"), "{err}");
        // in OTLP form too
        let mut r = log_record(9, &ev(), None);
        r["body"]["stringValue"] = json!("x");
        assert!(parse_record(&r.to_string())
            .unwrap_err()
            .contains("mnz.leaf_hash"));
    }

    #[test]
    fn a_field_given_twice_is_refused() {
        let mut v = flat(&ev(), 9);
        v["mnz.host_id"] = json!("web-2");
        assert!(parse_record(&v.to_string()).unwrap_err().contains("twice"));
        let mut r = log_record(9, &ev(), None);
        r["attributes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"key": "mnz.seq_no", "value": {"intValue": "43"}}));
        assert!(parse_record(&r.to_string()).unwrap_err().contains("twice"));
    }

    #[test]
    fn a_key_twice_in_the_json_text_is_refused() {
        // JSON readers differ on which of two equal keys counts: refused
        let t = flat(&ev(), 9).to_string();
        let dup = t.replacen('{', "{\"mnz_host_id\":\"web-2\",", 1);
        assert!(parse_record(&dup).unwrap_err().contains("twice"), "{dup}");
        let r = log_record(9, &ev(), None).to_string();
        let dup = r.replacen(
            "{\"stringValue\":",
            "{\"stringValue\":\"x\",\"stringValue\":",
            1,
        );
        assert!(parse_record(&dup).unwrap_err().contains("twice"), "{dup}");
    }

    #[test]
    fn nesting_deep_enough_to_exhaust_the_stack_is_an_error_not_a_crash() {
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(parse_record(&deep).is_err());
        let deep = format!("{}1{}", "{\"a\":".repeat(100_000), "}".repeat(100_000));
        assert!(parse_record(&deep).is_err());
    }

    #[test]
    fn missing_or_malformed_fields_are_refused() {
        for (k, bad) in [
            ("mnz_seq_no", json!("042")),
            ("mnz_seq_no", json!("+42")),
            ("mnz_seq_no", json!("-1")),
            ("mnz_seq_no", json!("")),
            ("mnz_seq_no", json!(4.2)),
            ("mnz_log_index", json!(null)),
            ("mnz_tenant_id", json!(7)),
            ("body", json!({"a": 1})),
            ("mnz_leaf_hash", json!("zz")),
        ] {
            let mut v = flat(&ev(), 9);
            v[k] = bad.clone();
            assert!(parse_record(&v.to_string()).is_err(), "{k}={bad}");
        }
        for k in ["mnz_log_index", "mnz_severity", "body", "mnz_version"] {
            let mut v = flat(&ev(), 9);
            v.as_object_mut().unwrap().remove(k);
            assert!(parse_record(&v.to_string()).is_err(), "without {k}");
        }
        // a number as a JSON number is fine, the leaf hash may be absent
        let mut v = flat(&ev(), 9);
        v["mnz_seq_no"] = json!(42);
        v.as_object_mut().unwrap().remove("mnz_leaf_hash");
        assert_eq!(parse_record(&v.to_string()).unwrap().event, ev());
        assert!(parse_record("[1]").is_err());
        assert!(parse_record("{").is_err());
    }

    #[cfg(feature = "tools")]
    #[test]
    fn the_collectors_answers_mean_taken_busy_or_refused() {
        assert_eq!(
            outcome(200, br#"{"partialSuccess":{}}"#),
            Outcome::Taken {
                dropped: 0,
                message: String::new()
            }
        );
        assert_eq!(
            outcome(200, b""),
            Outcome::Taken {
                dropped: 0,
                message: String::new()
            }
        );
        assert_eq!(
            outcome(
                200,
                br#"{"partialSuccess":{"rejectedLogRecords":"3","errorMessage":"old\nx"}}"#
            ),
            Outcome::Taken {
                dropped: 3,
                message: "old x".into()
            }
        );
        assert_eq!(
            outcome(202, br#"{"partialSuccess":{"rejectedLogRecords":2}}"#),
            Outcome::Taken {
                dropped: 2,
                message: String::new()
            }
        );
        for busy in [429, 502, 503, 504] {
            assert!(
                matches!(outcome(busy, b"x"), Outcome::Again(m) if m.contains(&busy.to_string()))
            );
        }
        for no in [400, 401, 403, 404, 413, 500, 301, 100] {
            assert!(
                matches!(outcome(no, b"why"), Outcome::Refused(m) if m.contains("why")),
                "{no}"
            );
        }
        // a long or binary answer is cut short and printable
        let Outcome::Refused(m) = outcome(400, &[0x1b; 5000]) else {
            panic!()
        };
        assert!(m.len() < 400 && !m.contains('\u{1b}'));
    }

    #[cfg(feature = "tools")]
    #[test]
    fn the_export_state_is_checked_when_read() {
        let d = std::env::temp_dir().join(format!("otlp-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("state.json");
        assert_eq!(State::load(&f).unwrap(), None);
        let st = State::new(5, Some(&[9; 32]));
        st.save(&f).unwrap();
        assert_eq!(State::load(&f).unwrap(), Some(st));
        assert_eq!(State::load(&f).unwrap().unwrap().last(), Some([9; 32]));
        State::new(0, None).save(&f).unwrap();
        assert_eq!(State::load(&f).unwrap().unwrap().last(), None);
        let h = to_hex(&[9; 32]);
        for bad in [
            json!({"version": 2, "next": 0, "last_leaf": ""}),
            json!({"version": 1, "next": 0, "last_leaf": h}),
            json!({"version": 1, "next": 1, "last_leaf": ""}),
            json!({"version": 1, "next": 1, "last_leaf": "abcd"}),
            json!({"version": 1, "next": 1, "last_leaf": h, "more": 1}),
            json!({"version": 1, "next": 1}),
            json!({}),
        ] {
            std::fs::write(&f, bad.to_string()).unwrap();
            assert!(State::load(&f).is_err(), "{bad}");
        }
        std::fs::write(&f, "not json").unwrap();
        assert!(State::load(&f).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(feature = "tools")]
    #[test]
    fn targets_take_the_options_their_scheme_needs() {
        let p = std::path::Path::new("ca.pem");
        assert!(Target::new("http://127.0.0.1:4318/v1/logs", None, None).is_ok());
        assert_eq!(
            Target::new("http://127.0.0.1:4318", None, None)
                .unwrap()
                .path,
            "/v1/logs"
        );
        assert_eq!(
            Target::new("http://127.0.0.1:4318/", None, None)
                .unwrap()
                .path,
            "/v1/logs"
        );
        assert_eq!(
            Target::new("http://127.0.0.1:4318/x/v1/logs", None, None)
                .unwrap()
                .path,
            ""
        );
        assert!(Target::new("http://x/v1/logs", Some(p), None)
            .err()
            .unwrap()
            .contains("https"));
        assert!(Target::new("http://x/v1/logs", None, Some((p, p)))
            .err()
            .unwrap()
            .contains("https"));
        // https needs a CA, or (without TLS built in) is refused outright
        let https = Target::new("https://x/v1/logs", None, None).err().unwrap();
        #[cfg(feature = "net")]
        assert!(https.contains("--ca"), "{https}");
        #[cfg(not(feature = "net"))]
        assert!(https.contains("`net`"), "{https}");
        assert!(Target::new("ftp://x/v1/logs", None, None)
            .err()
            .unwrap()
            .contains("http"));
        assert!(Target::new("x:4318", None, None).is_err());
        assert!(
            Target::new("https://x/v1/logs", Some(p), None).is_err(),
            "no such CA file"
        );
    }

    #[test]
    fn fields_a_siem_shows_must_match_the_event() {
        let r = log_record(9, &ev(), None);
        for (k, bad) in [
            ("timeUnixNano", json!("1")),
            ("observedTimeUnixNano", json!("1")),
            ("severityText", json!("info")),
            ("severityNumber", json!(9)),
            ("timeUnixNano", json!(null)),
        ] {
            let mut x = r.clone();
            x[k] = bad.clone();
            let err = parse_record(&x.to_string()).unwrap_err();
            assert!(err.contains(k), "{k}={bad}: {err}");
        }
        // as numbers too, and absent is fine
        let mut x = r.clone();
        x["timeUnixNano"] = json!(1_700_000_000_000_000_000u64);
        x["severityNumber"] = json!("13");
        x.as_object_mut().unwrap().remove("observedTimeUnixNano");
        parse_record(&x.to_string()).unwrap();
        // as Loki names them
        let mut f = flat(&ev(), 9);
        f["severity_text"] = json!("warning");
        f["severity_number"] = json!("13");
        f["observed_timestamp"] = json!("1700000005000000000");
        parse_record(&f.to_string()).unwrap();
        for (k, bad) in [
            ("severity_text", json!("error")),
            ("severity_number", json!("17")),
            ("observed_timestamp", json!("1700000004000000000")),
            ("time_unix_nano", json!("5")),
        ] {
            let mut x = f.clone();
            x[k] = bad.clone();
            let err = parse_record(&x.to_string()).unwrap_err();
            assert!(err.contains(k), "{k}={bad}: {err}");
        }
        // a time the event cannot have
        let mut e = ev();
        e.agent_time = u64::MAX / 1_000_000_000 + 1;
        let mut x = log_record(0, &e, None);
        x["timeUnixNano"] = json!("0");
        assert!(parse_record(&x.to_string()).is_err());
    }

    #[test]
    fn an_otlp_value_holds_one_text_or_integer() {
        let r = log_record(9, &ev(), None);
        let set = |k: &str, v: Value| {
            let mut x = r.clone();
            for a in x["attributes"].as_array_mut().unwrap() {
                if a["key"] == k {
                    a["value"] = v.clone();
                }
            }
            parse_record(&x.to_string())
        };
        assert!(set(
            "mnz.host_id",
            json!({"stringValue": "web-1", "intValue": "7"})
        )
        .is_err());
        assert!(
            set("mnz.host_id", json!({"intValue": "7"})).is_err(),
            "text as a number"
        );
        assert!(set("mnz.seq_no", json!({"boolValue": true})).is_err());
        assert!(set("mnz.seq_no", json!({"intValue": "x"})).is_err());
        assert!(set("mnz.seq_no", json!({})).is_err());
        assert_eq!(
            set("mnz.seq_no", json!({"stringValue": "42"}))
                .unwrap()
                .event,
            ev()
        );
        // two readings of one number: 42 or 43?
        assert!(set("mnz.seq_no", json!({"intValue": "42", "stringValue": "43"})).is_err());
        // a text field sent as a number, even with its leaf hash right
        let mut e = ev();
        e.host_id = "7".into();
        let mut y = log_record(9, &e, None);
        for a in y["attributes"].as_array_mut().unwrap() {
            if a["key"] == "mnz.host_id" {
                a["value"] = json!({"intValue": "7"});
            }
        }
        assert!(parse_record(&y.to_string())
            .unwrap_err()
            .contains("not text"));
        let mut x = r.clone();
        x["body"] = json!({"stringValue": ev().payload, "intValue": "7"});
        assert!(parse_record(&x.to_string()).is_err());
        x["body"] = json!({"intValue": "7"});
        assert!(parse_record(&x.to_string()).is_err());
    }

    #[test]
    fn unknown_mnz_fields_are_refused_and_the_siems_own_listed() {
        let mut f = flat(&ev(), 9);
        f["mnz_note"] = json!("trust me");
        assert!(parse_record(&f.to_string())
            .unwrap_err()
            .contains("mnz_note"));
        let back = parse_record(&flat(&ev(), 9).to_string()).unwrap();
        assert_eq!(back.unchecked, vec!["detected_level", "service_name"]);
        let mut r = log_record(9, &ev(), None);
        r["flags"] = json!(1);
        assert_eq!(
            parse_record(&r.to_string()).unwrap().unchecked,
            vec!["flags"]
        );
    }

    #[test]
    fn checkpoint_fields_are_checked_against_the_bundles_checkpoint() {
        let b = crate::bundle::sample_bundle(false);
        let inc = b.inclusion.clone().unwrap();
        let e: Event = inc.event.as_ref().unwrap().into();
        let cp = &b.checkpoint;
        let root = hash32(&cp.root).unwrap();
        let rec = |counter, size, root| {
            let c = Covering {
                counter,
                size,
                root,
            };
            parse_record(&log_record(inc.index as u64, &e, Some(&c)).to_string()).unwrap()
        };
        // the same checkpoint: checked
        let notes = check_record(&b, &rec(cp.counter, cp.size, root)).unwrap();
        assert!(notes.iter().all(|n| !n.contains("checkpoint")), "{notes:?}");
        let err = check_record(&b, &rec(cp.counter, cp.size, [1; 32])).unwrap_err();
        assert!(err.contains("checkpoint"), "{err}");
        assert!(check_record(&b, &rec(cp.counter, cp.size + 1, root)).is_err());
        // another checkpoint: said not to be checked
        let notes = check_record(&b, &rec(cp.counter + 1, cp.size + 5, [1; 32])).unwrap();
        assert!(notes.iter().any(|n| n.contains("not checked")), "{notes:?}");
        // all three or none
        let mut f = flat(&e, inc.index as u64);
        f["mnz_checkpoint_size"] = json!("5");
        assert!(parse_record(&f.to_string())
            .unwrap_err()
            .contains("together"));
    }

    #[test]
    fn a_time_the_event_cannot_have_is_refused_however_written() {
        let mut e = ev();
        e.agent_time = u64::MAX / 1_000_000_000 + 1;
        for bad in [json!("garbage"), json!(null), json!(-1), json!("")] {
            let mut x = log_record(0, &e, None);
            x["timeUnixNano"] = bad.clone();
            assert!(parse_record(&x.to_string()).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_from_a_record_are_printed_escaped() {
        let evil = "x\u{1b}[2J\u{202e}\r\n";
        let mut f = flat(&ev(), 9);
        f[evil] = json!("y");
        let notes = check_record(
            &crate::bundle::sample_bundle(false),
            &Exported {
                unchecked: parse_record(&f.to_string()).unwrap().unchecked,
                ..{
                    let b = crate::bundle::sample_bundle(false);
                    let inc = b.inclusion.clone().unwrap();
                    exp(inc.index as u64, inc.event.as_ref().unwrap().into())
                }
            },
        )
        .unwrap();
        let clean = |t: &str| !t.chars().any(|c| c.is_control() || c == '\u{202e}');
        assert!(notes.iter().all(|n| clean(n)), "{notes:?}");
        // and in errors
        for name in [format!("mnz_{evil}"), format!("a_{evil}")] {
            let mut f = flat(&ev(), 9);
            f[&name] = json!("y");
            f[&name.replacen('_', ".", 1)] = json!("z"); // given twice
            let err = parse_record(&f.to_string()).unwrap_err();
            assert!(clean(&err), "{err:?}");
        }
        let mut r = log_record(9, &ev(), None);
        r["attributes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"key": evil, "value": {"boolValue": true}}));
        let err = parse_record(&r.to_string()).unwrap_err();
        assert!(clean(&err), "{err:?}");
        // a key twice in the JSON text itself
        let k = serde_json::to_string(evil).unwrap();
        let err = parse_record(&format!("{{{k}:1,{k}:2}}")).unwrap_err();
        assert!(clean(&err), "{err:?}");
    }

    #[test]
    fn a_log_key_other_than_the_checkpoints_is_noted() {
        let b = crate::bundle::sample_bundle(false);
        let inc = b.inclusion.clone().unwrap();
        let e: Event = inc.event.as_ref().unwrap().into();
        let mut r = exp(inc.index as u64, e);
        r.log_key = Some(hash32(&b.checkpoint.key_id).unwrap());
        assert!(check_record(&b, &r).unwrap().is_empty());
        r.log_key = Some([3; 32]);
        let notes = check_record(&b, &r).unwrap();
        assert!(notes.iter().any(|n| n.contains("log key")), "{notes:?}");
        // and the SIEM's own fields are named
        r.unchecked = vec!["service_name".into()];
        let notes = check_record(&b, &r).unwrap();
        assert!(
            notes.iter().any(|n| n.contains("service_name")),
            "{notes:?}"
        );
        // a sealed event: the body beside it is not what is proven
        r.unchecked.clear();
        r.log_key = None;
        r.opened = Some("what the key opened".into());
        let notes = check_record(&b, &r).unwrap();
        assert!(
            notes.iter().any(|n| n.contains("not the body")),
            "{notes:?}"
        );
        r.opened = None;
        r.erased = true;
        let notes = check_record(&b, &r).unwrap();
        assert!(notes.iter().any(|n| n.contains("erased")), "{notes:?}");
    }

    #[test]
    fn a_record_matches_only_the_event_its_bundle_proves() {
        let mut b = crate::bundle::sample_bundle(false);
        let inc = b.inclusion.clone().unwrap();
        let e: Event = inc.event.as_ref().unwrap().into();
        let rec = exp(inc.index as u64, e.clone());
        check_record(&b, &rec).unwrap();
        // another index
        let other = exp(rec.index + 1, e.clone());
        assert!(check_record(&b, &other).unwrap_err().contains("index"));
        // another event
        let mut changed = e.clone();
        changed.payload.push('!');
        let err = check_record(&b, &exp(rec.index, changed.clone())).unwrap_err();
        assert!(err.contains("not the event"), "{err}");
        // a bundle that proves a leaf only
        let leaf_only = b.inclusion.as_mut().unwrap();
        leaf_only.event = None;
        leaf_only.leaf = Some(to_hex(&e.leaf_hash()));
        check_record(&b, &rec).unwrap();
        assert!(check_record(&b, &exp(rec.index, changed)).is_err());
        // a bundle that proves no event
        b.inclusion = None;
        assert!(check_record(&b, &rec)
            .unwrap_err()
            .contains("proves no event"));
    }

    #[cfg(feature = "tools")]
    #[test]
    fn a_sealed_event_goes_out_with_its_sealed_form_beside_its_body() {
        use crate::store::Payload;
        let e = ev();
        let own = crate::envelope::key_id(&e.tenant_id, &e.host_id, e.ingest_time / 86_400);
        let sealed = &format!(r#"{{"sealed":1,"key":"{own}","nonce":"0b","text":"AA=="}}"#);
        let stored = Event {
            payload: sealed.into(),
            ..e.clone()
        };
        let set = |r: &Value, key: &str, v: Option<Value>| {
            let mut r = r.clone();
            let attrs = r["attributes"].as_array_mut().unwrap();
            attrs.retain(|a| a["key"] != key);
            if let Some(v) = v {
                attrs.push(json!({ "key": key, "value": v }));
            }
            r
        };
        let r = log_record_of(9, &e, Payload::Opened { sealed }, None);
        assert_eq!(r["body"], json!({ "stringValue": e.payload }));
        let back = parse_record(&r.to_string()).unwrap();
        // the event as the log holds it, whose leaf the record names
        assert_eq!(back.event, stored);
        assert_eq!(back.opened.as_deref(), Some(e.payload.as_str()));
        assert!(!back.erased);
        // the sealed form changed: found; the body is not what the proof covers
        let changed = set(
            &r,
            SEALED,
            Some(json!({ "stringValue": sealed.replace("AA", "AB") })),
        );
        assert!(parse_record(&changed.to_string())
            .unwrap_err()
            .contains(LEAF_HASH));
        // its key erased: no body
        let bare = Event {
            payload: String::new(),
            ..e.clone()
        };
        let r = log_record_of(9, &bare, Payload::Erased { sealed }, None);
        assert!(r.get("body").is_none());
        let back = parse_record(&r.to_string()).unwrap();
        assert_eq!(back.event, stored);
        assert!(back.erased && back.opened.is_none());
        // a body on an erased event, erased without its sealed form, or
        // erased as anything but "true": refused
        let mut with_body = r.clone();
        with_body["body"] = json!({ "stringValue": "x" });
        assert!(parse_record(&with_body.to_string()).is_err());
        assert!(parse_record(&set(&r, SEALED, None).to_string()).is_err());
        let plain_erased = set(&set(&with_body, SEALED, None), LEAF_HASH, None);
        assert!(parse_record(&plain_erased.to_string()).is_err());
        let odd = set(&r, ERASED, Some(json!({ "stringValue": "yes" })));
        assert!(parse_record(&odd.to_string()).is_err());
        // a plain event given a "sealed form" (its own payload) in the SIEM,
        // so that its body is no longer what is proven: refused
        let plain = log_record(9, &e, None);
        let posing = set(&plain, SEALED, Some(json!({ "stringValue": e.payload })));
        let err = parse_record(&posing.to_string()).unwrap_err();
        assert!(err.contains(SEALED), "{err}");
        // a sealed form naming another host's or day's key, or on an event
        // that is never sealed: refused
        let other = crate::envelope::key_id(&e.tenant_id, "web-2", e.ingest_time / 86_400);
        let theirs = sealed.replace(&own, &other);
        let moved = log_record_of(9, &e, Payload::Opened { sealed: &theirs }, None);
        assert!(parse_record(&moved.to_string())
            .unwrap_err()
            .contains("not its own"));
        let key = Event {
            event_type: crate::AGENT_KEY_EVENT.into(),
            ..e.clone()
        };
        let r = log_record_of(9, &key, Payload::Opened { sealed }, None);
        assert!(parse_record(&r.to_string())
            .unwrap_err()
            .contains("never sealed"));
        // an event not sealed goes out as before
        assert_eq!(
            log_record_of(9, &e, Payload::Plain, None),
            log_record(9, &e, None)
        );
    }
}
