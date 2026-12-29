//! Alerts for `mnz-ledger alerts`: hosts gone silent, events missing or
//! replayed (sequence gaps), a nearly full disk, and a log that shrank.
//!
//! Each condition is reported once when it starts ("raised") and once when
//! it ends ("cleared"); a gap or a replay is reported once ("seen"). What was
//! already reported is kept in a [`State`], saved between runs, so a run
//! every minute from cron does not repeat itself. Alerts that a delivery
//! program has not yet taken wait in the state's outbox and are tried again.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub use crate::fsutil::free_bytes;
use crate::{SeqAnomaly, SeqAnomalyKind};

/// What to look for. 0 turns a check off.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Seconds a registered host may send nothing, not even a heartbeat.
    pub max_silence: u64,
    /// Free bytes below which the store's disk counts as nearly full.
    pub min_free_bytes: u64,
}

/// At most this many gap or replay alerts in one round; the rest are
/// counted in one more alert. A host that makes thousands of gaps must not
/// make thousands of mails.
pub const MAX_SEEN_PER_ROUND: usize = 100;

/// What was already reported. Saved as JSON between runs.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub version: u64,
    /// Sequence anomalies already reported.
    #[serde(default)]
    pub anomalies_seen: usize,
    /// The log's size at the last look.
    #[serde(default)]
    pub size_seen: u64,
    /// Conditions raised and not yet cleared, by key, with their message.
    #[serde(default)]
    pub active: BTreeMap<String, String>,
    /// Alerts not yet taken by the delivery program, oldest first.
    #[serde(default)]
    pub outbox: Vec<Value>,
    /// Alerts not yet written to the `--log` file, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub log_outbox: Vec<Value>,
    /// Events already searched by the detection rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events_seen: Option<u64>,
    /// Times of matches still counting towards a rule, by rule and host.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub windows: BTreeMap<String, Vec<u64>>,
}

impl State {
    /// The state saved at `path`; a fresh one if there is no file yet.
    pub fn load(path: &Path) -> Result<State, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(State {
                    version: 1,
                    ..State::default()
                })
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let st: State =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if st.version != 1 {
            return Err(format!(
                "{}: unsupported version {}",
                path.display(),
                st.version
            ));
        }
        Ok(st)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        // alerts waiting carry what they matched: the owner's alone
        crate::fsutil::atomic_write(path, &text, true)
    }
}

/// What one look at the store found.
pub struct Observed<'a> {
    pub now: u64,
    /// Events in the log.
    pub size: u64,
    /// (tenant, host, seconds silent) of hosts silent longer than allowed.
    pub silent: &'a [(String, String, u64)],
    /// Every sequence anomaly in the log, oldest first.
    pub anomalies: &'a [SeqAnomaly],
    /// Free bytes on the store's disk, where the system can say.
    pub free: Option<u64>,
}

/// The `--log` file, opened once to append to: made if it is not there,
/// readable by its owner only (alerts carry what they matched). Refused
/// unless it is a plain file of this user with no other name: alerts may
/// run as root, and a link or a second name put in its place would have
/// them written elsewhere. A file others may read is made the owner's
/// alone.
fn open_alerts_log(path: &Path) -> Result<std::fs::File, String> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let plain = || format!("{}: not a plain file of this user", path.display());
    let f = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        // not through a link, and no wait on a pipe put in its place
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(|e| match rustix::io::Errno::from_io_error(&e) {
            Some(rustix::io::Errno::LOOP) => plain(),
            _ => err(e),
        })?;
    // what was opened, not what the name points to now
    let m = f.metadata().map_err(err)?;
    if !m.file_type().is_file() || m.nlink() != 1 {
        return Err(plain());
    }
    if m.uid() != rustix::process::geteuid().as_raw() {
        return Err(plain());
    }
    if m.mode() & 0o077 != 0 {
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(err)?;
    }
    Ok(f)
}

/// Make the `--log` file if it is not there (see [`log_alert`]).
pub fn prepare_alerts_log(path: &Path) -> Result<(), String> {
    open_alerts_log(path).map(|_| ())
}

/// Write one alert to the `--log` file, as one line made durable at once,
/// for an agent to sign into the log (`mnz-agent run --file FILE --type
/// alert`). A line cut short by a crash is ended first, never cut back: the
/// file only grows, as the agent following it expects. A write that fails
/// is taken back.
pub fn log_alert(path: &Path, alert: &Value) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut f = open_alerts_log(path)?;
    let len = f.metadata().map_err(err)?.len();
    let mut line = Vec::new();
    if len > 0 {
        let mut last = [0u8];
        f.read_exact_at(&mut last, len - 1).map_err(err)?;
        if last != *b"\n" {
            line.push(b'\n');
        }
    }
    line.extend_from_slice(alert.to_string().as_bytes());
    line.push(b'\n');
    f.write_all(&line).and_then(|_| f.sync_data()).map_err(|e| {
        let _ = f.set_len(len).and_then(|_| f.sync_all());
        err(e)
    })
}

/// The `--log` file could not be written: raised once, cleared once it
/// could (`None`). The alerts wait in the state meanwhile.
pub fn log_trouble(state: &mut State, now: u64, error: Option<&str>) -> Vec<Value> {
    let mut out = Vec::new();
    match error {
        Some(e) => {
            let message = format!("alerts cannot be written to the log file: {e}");
            let d = json!({ "error": e });
            raise(state, &mut out, now, "log", "log", message, d);
        }
        None => clear_unless(state, &mut out, now, "log", |_| false),
    }
    out
}

/// A tenant and host as one part of a key, unambiguous whatever the names
/// hold: `["a/b","c"]` is not `["a","b/c"]`.
pub fn pair_key(tenant: &str, host: &str) -> String {
    serde_json::to_string(&[tenant, host]).unwrap_or_default()
}

/// One alert: what happened, to what, in words, and the details.
fn alert(now: u64, what: &str, kind: &str, key: &str, message: String, details: Value) -> Value {
    let mut a = json!({
        "alert": what, "kind": kind, "key": key, "message": message, "time": now,
    });
    if let (Value::Object(a), Value::Object(d)) = (&mut a, details) {
        a.extend(d);
    }
    a
}

/// Raise `key` if it is not raised yet.
fn raise(
    st: &mut State,
    out: &mut Vec<Value>,
    now: u64,
    kind: &str,
    key: &str,
    message: String,
    details: Value,
) {
    if !st.active.contains_key(key) {
        st.active.insert(key.into(), message.clone());
        out.push(alert(now, "raised", kind, key, message, details));
    }
}

/// Clear every raised key that `still` does not keep.
fn clear_unless(
    st: &mut State,
    out: &mut Vec<Value>,
    now: u64,
    kind: &str,
    still: impl Fn(&str) -> bool,
) {
    let gone: Vec<String> = st
        .active
        .keys()
        .filter(|k| k.split(':').next() == Some(kind) && !still(k))
        .cloned()
        .collect();
    for key in gone {
        let was = st.active.remove(&key).unwrap_or_default();
        let message = format!("over: {was}");
        out.push(alert(now, "cleared", kind, &key, message, json!({})));
    }
}

/// Compare what was found with what was already reported: the new alerts,
/// in order. `state` is brought up to date.
pub fn check(state: &mut State, limits: Limits, seen: &Observed) -> Vec<Value> {
    let (st, now) = (state, seen.now);
    let mut out = Vec::new();
    clear_unless(st, &mut out, now, "store", |_| false);

    // a log never shrinks, and neither does its list of anomalies
    if seen.size < st.size_seen {
        let message = format!(
            "the log has {} events, fewer than the {} seen before: replaced or rolled back?",
            seen.size, st.size_seen
        );
        let d = json!({ "before": st.size_seen, "now": seen.size });
        out.push(alert(now, "seen", "rollback", "rollback:size", message, d));
    }
    st.size_seen = seen.size;
    if seen.anomalies.len() < st.anomalies_seen {
        let message = format!(
            "the log lists {} sequence anomalies, fewer than the {} seen before: replaced or rolled back?",
            seen.anomalies.len(),
            st.anomalies_seen
        );
        let d = json!({ "before": st.anomalies_seen, "now": seen.anomalies.len() });
        out.push(alert(
            now,
            "seen",
            "rollback",
            "rollback:anomalies",
            message,
            d,
        ));
        st.anomalies_seen = seen.anomalies.len();
    }

    // each new gap or replay, once
    let new = &seen.anomalies[st.anomalies_seen..];
    for a in new.iter().take(MAX_SEEN_PER_ROUND) {
        let (kind, what) = match a.kind {
            SeqAnomalyKind::Gap => ("gap", "events missing before they were logged"),
            SeqAnomalyKind::Duplicate => ("replay", "a sequence number repeated"),
            SeqAnomalyKind::Backwards => ("replay", "sequence numbers went backwards"),
        };
        let key = format!("{kind}:{}:{}", pair_key(&a.tenant_id, &a.host_id), a.index);
        let message = format!(
            "{}/{}: {what} (event {}: expected sequence {}, got {})",
            a.tenant_id, a.host_id, a.index, a.expected, a.got
        );
        let mut d = json!({
            "tenant": a.tenant_id, "host": a.host_id, "event": a.index,
            "expected": a.expected, "got": a.got,
        });
        if a.kind == SeqAnomalyKind::Gap {
            d["missing"] = a.got.saturating_sub(a.expected).into();
        }
        out.push(alert(now, "seen", kind, &key, message, d));
    }
    if new.len() > MAX_SEEN_PER_ROUND {
        let more = new.len() - MAX_SEEN_PER_ROUND;
        let message = format!("{more} more sequence gaps or replays: see mnz-ledger verify-store");
        out.push(alert(
            now,
            "seen",
            "gap",
            "gap:more",
            message,
            json!({ "more": more }),
        ));
    }
    st.anomalies_seen = seen.anomalies.len();

    // hosts gone silent, and back
    let silent: &[(String, String, u64)] = if limits.max_silence > 0 {
        seen.silent
    } else {
        &[]
    };
    let keys: Vec<String> = silent
        .iter()
        .map(|(t, h, _)| format!("silence:{}", pair_key(t, h)))
        .collect();
    clear_unless(st, &mut out, now, "silence", |k| {
        keys.iter().any(|x| x == k)
    });
    for ((t, h, age), key) in silent.iter().zip(&keys) {
        let message = format!(
            "{t}/{h} has sent nothing for {age} s (allowed {} s)",
            limits.max_silence
        );
        let d = json!({ "tenant": t, "host": h, "seconds": age });
        raise(st, &mut out, now, "silence", key, message, d);
    }

    // the store's disk
    match seen.free {
        _ if limits.min_free_bytes == 0 => clear_unless(st, &mut out, now, "disk", |_| false),
        Some(free) if free < limits.min_free_bytes => {
            let message = format!(
                "the store's disk is nearly full: {} MiB free, below {} MiB",
                free >> 20,
                limits.min_free_bytes >> 20
            );
            let d = json!({ "free_bytes": free, "min_free_bytes": limits.min_free_bytes });
            raise(st, &mut out, now, "disk", "disk", message, d);
        }
        // cleared only with a tenth to spare, so it does not flap
        Some(free) if free >= limits.min_free_bytes + limits.min_free_bytes / 10 => {
            clear_unless(st, &mut out, now, "disk", |_| false)
        }
        _ => {}
    }
    out
}

/// The detection rules could not read the new events (`Some(error)`):
/// raised once, and cleared by a look that could (`None`). The other
/// checks go on either way.
pub fn rules_trouble(state: &mut State, now: u64, error: Option<&str>) -> Vec<Value> {
    let mut out = Vec::new();
    match error {
        Some(e) => {
            let message = format!("the detection rules cannot read the new events: {e}");
            let d = json!({ "error": e });
            raise(state, &mut out, now, "rules", "rules", message, d);
        }
        None => clear_unless(state, &mut out, now, "rules", |_| false),
    }
    out
}

/// The store could not be read: raised once, cleared by the next good look
/// ([`check`] clears it).
pub fn unreadable(state: &mut State, now: u64, error: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let message = format!("the store cannot be read: {error}");
    let d = json!({ "error": error });
    raise(state, &mut out, now, "store", "store", message, d);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_alerts_file_is_a_plain_file_of_its_owner() {
        let d = crate::fsutil::test_dir("alerts-log");
        let f = d.join("alerts.jsonl");
        log_alert(&f, &json!({"alert": "seen"})).unwrap();
        log_alert(&f, &json!({"alert": "raised"})).unwrap();
        assert_eq!(
            std::fs::read_to_string(&f).unwrap(),
            "{\"alert\":\"seen\"}\n{\"alert\":\"raised\"}\n"
        );
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&f), 0o600);
        // a line cut short by a crash is ended, not cut back (the agent may
        // have read it) and not left to swallow the next
        let mut torn = std::fs::read_to_string(&f).unwrap();
        torn.push_str("{\"ale");
        std::fs::write(&f, &torn).unwrap();
        // and a file others may read is made the owner's alone
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        log_alert(&f, &json!({"alert": "cleared"})).unwrap();
        assert_eq!(
            std::fs::read_to_string(&f).unwrap(),
            torn + "\n{\"alert\":\"cleared\"}\n"
        );
        assert_eq!(mode(&f), 0o600);
        // a link put in its place is not followed: alerts may run as root
        let other = d.join("other");
        std::fs::write(&other, "").unwrap();
        let link = d.join("link.jsonl");
        std::os::unix::fs::symlink(&other, &link).unwrap();
        let refused = |p: &Path| log_alert(p, &json!({})).unwrap_err();
        assert!(refused(&link).contains("not a plain file"));
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "");
        // nor a second name for another file
        let hard = d.join("hard.jsonl");
        std::fs::hard_link(&other, &hard).unwrap();
        assert!(refused(&hard).contains("not a plain file"));
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "");
        let _ = std::fs::remove_dir_all(&d);
    }

    const OFF: Limits = Limits {
        max_silence: 0,
        min_free_bytes: 0,
    };

    fn look<'a>(
        size: u64,
        silent: &'a [(String, String, u64)],
        anomalies: &'a [SeqAnomaly],
        free: Option<u64>,
    ) -> Observed<'a> {
        Observed {
            now: 1000,
            size,
            silent,
            anomalies,
            free,
        }
    }

    fn gap(index: usize, host: &str, expected: u64, got: u64, kind: SeqAnomalyKind) -> SeqAnomaly {
        SeqAnomaly {
            index,
            tenant_id: "acme".into(),
            host_id: host.into(),
            expected,
            got,
            kind,
        }
    }

    fn said(alerts: &[Value]) -> Vec<String> {
        alerts
            .iter()
            .map(|a| {
                format!(
                    "{} {} {}",
                    a["alert"].as_str().unwrap(),
                    a["kind"].as_str().unwrap(),
                    a["key"].as_str().unwrap()
                )
            })
            .collect()
    }

    #[test]
    fn silence_is_raised_once_and_cleared_when_the_host_is_back() {
        let mut st = State::default();
        let lim = Limits {
            max_silence: 300,
            ..OFF
        };
        let quiet = [("acme".to_string(), "web-1".to_string(), 301)];
        let a = check(&mut st, lim, &look(5, &quiet, &[], None));
        assert_eq!(said(&a), [r#"raised silence silence:["acme","web-1"]"#]);
        assert_eq!(a[0]["seconds"], 301);
        assert_eq!(a[0]["time"], 1000);
        assert!(a[0]["message"].as_str().unwrap().contains("acme/web-1"));
        // still silent: nothing new
        assert!(check(&mut st, lim, &look(5, &quiet, &[], None)).is_empty());
        assert_eq!(st.active.len(), 1);
        let a = check(&mut st, lim, &look(6, &[], &[], None));
        assert_eq!(said(&a), [r#"cleared silence silence:["acme","web-1"]"#]);
        assert!(st.active.is_empty());
        // turned off while raised: cleared, not left hanging
        check(&mut st, lim, &look(6, &quiet, &[], None));
        let a = check(&mut st, OFF, &look(6, &[], &[], None));
        assert_eq!(said(&a), [r#"cleared silence silence:["acme","web-1"]"#]);
    }

    /// Names may hold '/': tenant "a/b" with host "c" is not tenant "a"
    /// with host "b/c", and one cannot hide the other's alert.
    #[test]
    fn hosts_whose_names_run_together_are_told_apart() {
        let mut st = State::default();
        let lim = Limits {
            max_silence: 1,
            ..OFF
        };
        let one = ("a/b".to_string(), "c".to_string(), 9);
        let two = ("a".to_string(), "b/c".to_string(), 9);
        let a = check(&mut st, lim, &look(1, &[one.clone(), two], &[], None));
        assert_eq!(a.len(), 2);
        let a = check(&mut st, lim, &look(1, &[one], &[], None));
        assert_eq!(said(&a), [r#"cleared silence silence:["a","b/c"]"#]);
    }

    #[test]
    fn each_gap_or_replay_is_reported_once() {
        let mut st = State::default();
        let an = [
            gap(3, "web-1", 2, 5, SeqAnomalyKind::Gap),
            gap(7, "web-2", 4, 4, SeqAnomalyKind::Duplicate),
        ];
        let a = check(&mut st, OFF, &look(10, &[], &an[..1], None));
        assert_eq!(said(&a), [r#"seen gap gap:["acme","web-1"]:3"#]);
        assert_eq!(a[0]["missing"], 3);
        assert_eq!(
            (a[0]["expected"].as_u64(), a[0]["got"].as_u64()),
            (Some(2), Some(5))
        );
        let a = check(&mut st, OFF, &look(10, &[], &an, None));
        assert_eq!(said(&a), [r#"seen replay replay:["acme","web-2"]:7"#]);
        assert!(check(&mut st, OFF, &look(10, &[], &an, None)).is_empty());
        assert!(st.active.is_empty()); // nothing to clear later
        assert_eq!(st.anomalies_seen, 2);
    }

    #[test]
    fn a_flood_of_gaps_makes_a_bounded_number_of_alerts() {
        let mut st = State::default();
        let an: Vec<_> = (0..MAX_SEEN_PER_ROUND + 50)
            .map(|i| gap(i, "web-1", 0, 1, SeqAnomalyKind::Gap))
            .collect();
        let a = check(&mut st, OFF, &look(1000, &[], &an, None));
        assert_eq!(a.len(), MAX_SEEN_PER_ROUND + 1);
        assert_eq!(a[MAX_SEEN_PER_ROUND]["kind"], "gap");
        assert_eq!(a[MAX_SEEN_PER_ROUND]["more"], 50);
        assert_eq!(st.anomalies_seen, an.len());
    }

    #[test]
    fn a_nearly_full_disk_is_raised_and_cleared_with_a_margin() {
        let mut st = State::default();
        let lim = Limits {
            min_free_bytes: 1000,
            ..OFF
        };
        let a = check(&mut st, lim, &look(1, &[], &[], Some(999)));
        assert_eq!(said(&a), ["raised disk disk"]);
        assert_eq!(a[0]["free_bytes"], 999);
        // just above the limit is not enough to clear: no flapping
        assert!(check(&mut st, lim, &look(1, &[], &[], Some(1050))).is_empty());
        let a = check(&mut st, lim, &look(1, &[], &[], Some(1100)));
        assert_eq!(said(&a), ["cleared disk disk"]);
        // unknown free space says nothing
        assert!(check(&mut st, lim, &look(1, &[], &[], None)).is_empty());
    }

    #[test]
    fn a_log_that_shrinks_is_reported() {
        let mut st = State::default();
        let an = [gap(3, "web-1", 2, 5, SeqAnomalyKind::Gap)];
        check(&mut st, OFF, &look(10, &[], &an, None));
        let a = check(&mut st, OFF, &look(9, &[], &an, None));
        assert_eq!(said(&a), ["seen rollback rollback:size"]);
        assert_eq!(
            (a[0]["before"].as_u64(), a[0]["now"].as_u64()),
            (Some(10), Some(9))
        );
        let a = check(&mut st, OFF, &look(9, &[], &[], None));
        assert_eq!(said(&a), ["seen rollback rollback:anomalies"]);
        assert!(check(&mut st, OFF, &look(9, &[], &[], None)).is_empty());
    }

    #[test]
    fn an_unreadable_store_is_an_alert_until_it_reads_again() {
        let mut st = State::default();
        let a = unreadable(&mut st, 5, "events.jsonl: permission denied");
        assert_eq!(said(&a), ["raised store store"]);
        assert!(a[0]["message"]
            .as_str()
            .unwrap()
            .contains("permission denied"));
        assert!(unreadable(&mut st, 6, "again").is_empty());
        let a = check(&mut st, OFF, &look(0, &[], &[], None));
        assert_eq!(said(&a), ["cleared store store"]);
    }

    #[test]
    fn trouble_with_the_rules_is_raised_and_cleared() {
        let mut st = State::default();
        let a = rules_trouble(&mut st, 5, Some("event 3 changed"));
        assert_eq!(said(&a), ["raised rules rules"]);
        assert!(rules_trouble(&mut st, 6, Some("again")).is_empty());
        let a = rules_trouble(&mut st, 7, None);
        assert_eq!(said(&a), ["cleared rules rules"]);
        assert!(rules_trouble(&mut st, 8, None).is_empty());
    }

    #[test]
    fn the_state_survives_a_restart_and_a_bad_file_is_refused() {
        let d = crate::fsutil::test_dir("alert-state");
        let p = d.join("alerts.json");
        let mut st = State::load(&p).unwrap();
        assert_eq!(st.version, 1);
        check(
            &mut st,
            Limits {
                max_silence: 1,
                ..OFF
            },
            &look(4, &[("a".into(), "b".into(), 9)], &[], None),
        );
        st.outbox.push(json!({"alert": "raised"}));
        st.save(&p).unwrap();
        let back = State::load(&p).unwrap();
        assert_eq!(back.active, st.active);
        assert_eq!((back.size_seen, back.outbox.len()), (4, 1));
        std::fs::write(&p, "{\"version\":2}").unwrap();
        assert!(State::load(&p).is_err());
        std::fs::write(&p, "{\"version\":1,\"other\":1}").unwrap();
        assert!(State::load(&p).is_err());
        std::fs::write(&p, "not json").unwrap();
        assert!(State::load(&p).unwrap_err().contains("alerts.json"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_state_that_cannot_be_read_is_not_a_fresh_one() {
        let d = crate::fsutil::test_dir("alert-state-unreadable");
        let p = d.join("alerts.json");
        std::fs::create_dir(&p).unwrap();
        assert!(State::load(&p).unwrap_err().contains("alerts.json"));
    }
}
