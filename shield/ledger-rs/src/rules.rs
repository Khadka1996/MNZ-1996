//! Detection rules for `mnz-ledger alerts --rules FILE`: an event that
//! matches a rule, or `count` of them within `window` seconds, makes an
//! alert.
//!
//! ```json
//! {"version": 1, "rules": [
//!   {"name": "ssh-password-guessing",
//!    "match": {"contains": "Failed password", "fields": {"ident": "sshd"}},
//!    "count": 10, "window": 300, "per": "host"},
//!   {"name": "sudo-trouble",
//!    "match": {"fields": {"ident": "sudo"}, "severity_at_least": "err"}}
//! ]}
//! ```
//!
//! All conditions of a rule's `match` must hold: `type`, `tenant`, `host`
//! (exact), `severity_at_least` (syslog's order: emerg, alert, crit, err,
//! warning, notice, info, debug; also critical, error, warn), `contains`
//! (text in the payload, exact case) and `fields` (fields of a JSON payload,
//! such as the journal's and syslog's, equal to the text given). Time is
//! the ledger's clock (`ingest_time`), not the host's: a host cannot slip
//! out of a window by lying about its time. A rule that fires starts
//! counting afresh, so a storm makes a few alerts, not one per event.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use crate::Event;

/// Rules in one file, at most.
pub const MAX_RULES: usize = 1000;

/// Rank of a severity name, 0 the worst; `None` for names outside syslog's.
pub fn severity_rank(name: &str) -> Option<u8> {
    Some(match name {
        "emerg" => 0,
        "alert" => 1,
        "crit" | "critical" => 2,
        "err" | "error" => 3,
        "warning" | "warn" => 4,
        "notice" => 5,
        "info" => 6,
        "debug" => 7,
        _ => return None,
    })
}

/// How much of the matching event's payload an alert carries.
const PAYLOAD_IN_ALERT: usize = 500;

/// The rules of one file, checked.
#[derive(Debug)]
pub struct Rules {
    rules: Vec<Rule>,
    /// The tenant and host of the agent that signs the alerts into the log
    /// (`mnz-ledger alerts --log`): its alerts are passed over by rules
    /// that do not name their type.
    alerts_from: Option<(String, String)>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: u64,
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(rename = "match")]
    when: Match,
    #[serde(default = "one")]
    count: u64,
    #[serde(default)]
    window: u64,
    /// "host" (count each host apart, the default) or "all"
    #[serde(default)]
    per: Option<String>,
}

fn one() -> u64 {
    1
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Match {
    #[serde(rename = "type")]
    event_type: Option<String>,
    tenant: Option<String>,
    host: Option<String>,
    severity_at_least: Option<String>,
    contains: Option<String>,
    #[serde(default)]
    fields: BTreeMap<String, String>,
}

impl Rule {
    fn check(&self) -> Result<(), String> {
        let n = &self.name;
        let name_ok = (1..=64).contains(&n.len())
            && n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        if !name_ok {
            return Err(format!(
                "rule name {n:?}: 1 to 64 letters, digits, '.', '_' or '-'"
            ));
        }
        let m = &self.when;
        let any = m.event_type.is_some()
            || m.tenant.is_some()
            || m.host.is_some()
            || m.severity_at_least.is_some()
            || m.contains.is_some()
            || !m.fields.is_empty();
        if !any {
            return Err(format!("rule {n}: match needs at least one condition"));
        }
        if let Some(s) = &m.severity_at_least {
            if severity_rank(s).is_none() {
                return Err(format!("rule {n}: unknown severity {s:?}"));
            }
        }
        let empty = [&m.event_type, &m.tenant, &m.host, &m.contains]
            .iter()
            .any(|v| v.as_deref() == Some(""))
            || m.fields.keys().any(String::is_empty);
        if empty {
            return Err(format!("rule {n}: a condition is empty"));
        }
        if self.count == 0 {
            return Err(format!("rule {n}: count must be at least 1"));
        }
        if self.count > 1 && self.window == 0 {
            return Err(format!(
                "rule {n}: a count above 1 needs a window (seconds)"
            ));
        }
        if self.count > 100_000 {
            return Err(format!("rule {n}: count at most 100000"));
        }
        match self.per.as_deref() {
            None | Some("host") | Some("all") => Ok(()),
            Some(p) => Err(format!("rule {n}: per: \"host\" or \"all\", not {p:?}")),
        }
    }

    /// Does event `e` match? `own_alert`: it is an alert logged by the
    /// alerts' own agent.
    fn matches(&self, e: &Event, own_alert: bool, payload: &mut Option<Option<Value>>) -> bool {
        let m = &self.when;
        let same = |want: &Option<String>, got: &str| want.as_deref().is_none_or(|w| w == got);
        if !same(&m.event_type, &e.event_type)
            || !same(&m.tenant, &e.tenant_id)
            || !same(&m.host, &e.host_id)
        {
            return false;
        }
        // an alert logged holds what it matched: only a rule naming its
        // type looks at it, or the rule would fire on its own alert
        if m.event_type.is_none() && own_alert {
            return false;
        }
        if let Some(s) = &m.severity_at_least {
            let at_least = match (severity_rank(&e.severity), severity_rank(s)) {
                (Some(got), Some(want)) => got <= want,
                _ => false,
            };
            if !at_least {
                return false;
            }
        }
        if m.contains
            .as_deref()
            .is_some_and(|c| !e.payload.contains(c))
        {
            return false;
        }
        if m.fields.is_empty() {
            return true;
        }
        // parsed once per event, for every rule that asks
        let p = payload.get_or_insert_with(|| serde_json::from_str(&e.payload).ok());
        let Some(Value::Object(p)) = p else {
            return false;
        };
        m.fields.iter().all(|(k, want)| match p.get(k) {
            Some(Value::String(s)) => s == want,
            // "3" is the number 3, "true" is true
            Some(v @ (Value::Number(_) | Value::Bool(_))) => {
                serde_json::from_str::<Value>(want).ok().as_ref() == Some(v)
            }
            _ => false,
        })
    }

    fn per_host(&self) -> bool {
        self.per.as_deref() != Some("all")
    }
}

/// The start of `s`, at most `max` bytes, at a character boundary.
fn shorten(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

/// An event that is an alert logged (`mnz-ledger alerts --log`, signed by
/// an agent run with `--type alert`): of type `alert` or `alert.*`.
pub fn is_alert(event_type: &str) -> bool {
    event_type == "alert" || event_type.starts_with("alert.")
}

impl Rules {
    /// Pass over the alerts logged by the agent of `tenant` and `host`
    /// (signed with its registered key), unless a rule names their type.
    /// Any other host's events are matched whatever their type: a host
    /// cannot hide its events by calling them alerts.
    pub fn with_alerts_from(mut self, tenant: &str, host: &str) -> Rules {
        self.alerts_from = Some((tenant.to_string(), host.to_string()));
        self
    }

    pub fn parse(text: &str) -> Result<Rules, String> {
        let f: File = serde_json::from_str(text).map_err(|e| format!("rules: {e}"))?;
        if f.version != 1 {
            return Err(format!("rules: unsupported version {}", f.version));
        }
        if f.rules.len() > MAX_RULES {
            return Err(format!("rules: at most {MAX_RULES} rules"));
        }
        let mut names = std::collections::HashSet::new();
        for r in &f.rules {
            r.check().map_err(|e| format!("rules: {e}"))?;
            if !names.insert(r.name.as_str()) {
                return Err(format!("rules: rule {} is there twice", r.name));
            }
        }
        Ok(Rules {
            rules: f.rules,
            alerts_from: None,
        })
    }

    pub fn load(path: &Path) -> Result<Rules, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Rules::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Event `index`: the alerts of the rules it completes. `windows` holds
    /// the times of earlier matches, by rule and host; saved between runs.
    pub fn event(
        &self,
        windows: &mut BTreeMap<String, Vec<u64>>,
        index: usize,
        e: &Event,
        now: u64,
    ) -> Vec<Value> {
        let own_alert = is_alert(&e.event_type)
            && self
                .alerts_from
                .as_ref()
                .is_some_and(|(t, h)| *t == e.tenant_id && *h == e.host_id);
        let mut payload = None;
        let mut out = Vec::new();
        for r in &self.rules {
            if !r.matches(e, own_alert, &mut payload) {
                continue;
            }
            let (group, who) = if r.per_host() {
                // unambiguous: tenant "a/b" + host "c" is not "a" + "b/c"
                let g = crate::alerts::pair_key(&e.tenant_id, &e.host_id);
                (g, format!("{}/{}", e.tenant_id, e.host_id))
            } else {
                ("*".to_string(), "all hosts".to_string())
            };
            let t = e.ingest_time;
            if r.count > 1 {
                let times = windows.entry(format!("{}|{group}", r.name)).or_default();
                times.retain(|&x| t.saturating_sub(x) < r.window);
                times.push(t);
                if (times.len() as u64) < r.count {
                    continue;
                }
                windows.remove(&format!("{}|{group}", r.name));
            }
            let what = r.description.as_deref().unwrap_or("matched");
            let message = if r.count > 1 {
                format!(
                    "{}: {what}: {} matching events from {who} within {} s (the last: event {index})",
                    r.name, r.count, r.window
                )
            } else {
                format!(
                    "{}: {what}: event {index} from {}/{}",
                    r.name, e.tenant_id, e.host_id
                )
            };
            out.push(serde_json::json!({
                "alert": "seen",
                "kind": "rule",
                "key": format!("rule:{}:{group}:{index}", r.name),
                "rule": r.name,
                "message": message,
                "time": now,
                "event": index,
                "tenant": e.tenant_id,
                "host": e.host_id,
                "type": e.event_type,
                "severity": e.severity,
                "matches": r.count,
                "window": r.window,
                "payload": shorten(&e.payload, PAYLOAD_IN_ALERT),
            }));
        }
        out
    }

    /// Drop what is counted for rules no longer in the file.
    pub fn forget_others(&self, windows: &mut BTreeMap<String, Vec<u64>>) {
        windows.retain(|k, _| {
            let name = k.split('|').next().unwrap_or("");
            self.rules.iter().any(|r| r.name == name)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(host: &str, typ: &str, sev: &str, payload: &str, t: u64) -> Event {
        Event {
            version: 1,
            tenant_id: "acme".into(),
            host_id: host.into(),
            seq_no: 0,
            agent_time: 0,
            ingest_time: t,
            event_type: typ.into(),
            severity: sev.into(),
            payload: payload.into(),
        }
    }

    const SSH: &str = r#"{"version":1,"rules":[{"name":"ssh-guessing",
        "description":"password guessing over SSH",
        "match":{"contains":"Failed password","fields":{"ident":"sshd"}},
        "count":3,"window":60}]}"#;

    fn fail(t: u64, host: &str) -> Event {
        ev(
            host,
            "journal.entry",
            "info",
            r#"{"ident":"sshd","message":"Failed password for root from 10.0.0.9"}"#,
            t,
        )
    }

    #[test]
    fn severities_are_ranked_like_syslog() {
        let r: Vec<_> = [
            "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
        ]
        .iter()
        .map(|s| severity_rank(s))
        .collect();
        assert_eq!(r, (0..8).map(Some).collect::<Vec<_>>());
        assert_eq!(severity_rank("critical"), Some(2));
        assert_eq!(severity_rank("error"), Some(3));
        assert_eq!(severity_rank("warn"), Some(4));
        assert_eq!(severity_rank("loud"), None);
    }

    #[test]
    fn a_count_within_a_window_fires_once_and_starts_again() {
        let r = Rules::parse(SSH).unwrap();
        let mut w = BTreeMap::new();
        assert!(r.event(&mut w, 0, &fail(100, "web-1"), 0).is_empty());
        assert!(r.event(&mut w, 1, &fail(110, "web-1"), 0).is_empty());
        let a = r.event(&mut w, 2, &fail(159, "web-1"), 7);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0]["alert"], "seen");
        assert_eq!(a[0]["kind"], "rule");
        assert_eq!(a[0]["rule"], "ssh-guessing");
        assert_eq!(a[0]["key"], r#"rule:ssh-guessing:["acme","web-1"]:2"#);
        assert_eq!(
            (a[0]["event"].as_u64(), a[0]["matches"].as_u64()),
            (Some(2), Some(3))
        );
        assert_eq!(a[0]["time"], 7);
        let m = a[0]["message"].as_str().unwrap();
        assert!(
            m.contains("password guessing over SSH") && m.contains("acme/web-1"),
            "{m}"
        );
        assert!(a[0]["payload"]
            .as_str()
            .unwrap()
            .contains("Failed password"));
        // counting starts again after it fired
        assert!(r.event(&mut w, 3, &fail(160, "web-1"), 0).is_empty());
        assert!(r.event(&mut w, 4, &fail(161, "web-1"), 0).is_empty());
        assert_eq!(r.event(&mut w, 5, &fail(162, "web-1"), 0).len(), 1);
    }

    #[test]
    fn old_matches_fall_out_of_the_window_and_hosts_count_apart() {
        let r = Rules::parse(SSH).unwrap();
        let mut w = BTreeMap::new();
        r.event(&mut w, 0, &fail(100, "web-1"), 0);
        r.event(&mut w, 1, &fail(110, "web-1"), 0);
        // 60 s after the first, it no longer counts
        assert!(r.event(&mut w, 2, &fail(160, "web-1"), 0).is_empty());
        // another host's failures are its own
        assert!(r.event(&mut w, 3, &fail(161, "web-2"), 0).is_empty());
        assert!(r.event(&mut w, 4, &fail(162, "web-2"), 0).is_empty());
        assert_eq!(r.event(&mut w, 5, &fail(163, "web-1"), 0).len(), 1);
        // "per": "all" counts every host together
        let all =
            Rules::parse(&SSH.replace(r#""window":60"#, r#""window":60,"per":"all""#)).unwrap();
        let mut w = BTreeMap::new();
        all.event(&mut w, 0, &fail(100, "a"), 0);
        all.event(&mut w, 1, &fail(101, "b"), 0);
        let a = all.event(&mut w, 2, &fail(102, "c"), 0);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0]["key"], "rule:ssh-guessing:*:2");
    }

    #[test]
    fn hosts_whose_names_run_together_count_apart() {
        let r = Rules::parse(SSH).unwrap();
        let mut w = BTreeMap::new();
        let mut at = |tenant: &str, host: &str, i| {
            let mut e = fail(100 + i as u64, host);
            e.tenant_id = tenant.into();
            r.event(&mut w, i, &e, 0)
        };
        assert!(at("a/b", "c", 0).is_empty());
        assert!(at("a", "b/c", 1).is_empty());
        assert!(at("a/b", "c", 2).is_empty()); // two of three for "a/b" + "c"
        assert!(at("a", "b/c", 3).is_empty());
        assert_eq!(at("a/b", "c", 4).len(), 1);
    }

    /// An alert logged (`mnz-ledger alerts --log`, signed by an agent)
    /// holds what it matched: the rule would fire on it again, and again.
    /// Only the alerts' own agent is passed over: any other host calling
    /// its events alerts is matched like any.
    #[test]
    fn alerts_in_the_log_are_matched_only_by_rules_for_them() {
        let r = Rules::parse(
            r#"{"version":1,"rules":[
                {"name":"new-user","match":{"contains":"new user: name="}},
                {"name":"any-alert","match":{"type":"alert"}}]}"#,
        )
        .unwrap()
        .with_alerts_from("acme", "ops");
        let mut w = BTreeMap::new();
        let names = |out: Vec<Value>| -> Vec<String> {
            out.iter()
                .map(|a| a["rule"].as_str().unwrap().to_string())
                .collect()
        };
        let line = r#"{"alert":"seen","rule":"new-user","payload":"new user: name=eve"}"#;
        assert_eq!(
            names(r.event(&mut w, 0, &ev("ops", "alert", "warn", line, 1), 1)),
            ["any-alert"]
        );
        assert!(r
            .event(&mut w, 1, &ev("ops", "alert.seen", "warn", line, 1), 1)
            .is_empty());
        // only alerts: other types that start the same are logs like any
        let other = ev("web-1", "alerting.log", "info", "new user: name=eve", 1);
        assert_eq!(names(r.event(&mut w, 2, &other, 1)), ["new-user"]);
        // a host that is not the alerts' agent cannot hide behind the type
        let forged = ev("web-1", "alert", "warn", "new user: name=eve", 1);
        assert_eq!(
            names(r.event(&mut w, 3, &forged, 1)),
            ["new-user", "any-alert"]
        );
        // nor can a tenant and host whose names run together
        let mut joined = ev("ops", "alert", "warn", "new user: name=eve", 1);
        joined.tenant_id = "acm".into();
        joined.host_id = "eops".into();
        assert_eq!(
            names(r.event(&mut w, 4, &joined, 1)),
            ["new-user", "any-alert"]
        );
        // nor a host of the same name in another tenant
        let mut elsewhere = ev("ops", "alert", "warn", "new user: name=eve", 1);
        elsewhere.tenant_id = "other".into();
        assert_eq!(
            names(r.event(&mut w, 6, &elsewhere, 1)),
            ["new-user", "any-alert"]
        );
        // with no alerts' agent named, every alert is matched like any
        let plain = Rules::parse(
            r#"{"version":1,"rules":[{"name":"new-user","match":{"contains":"new user: name="}}]}"#,
        )
        .unwrap();
        let mine = ev("ops", "alert", "warn", line, 1);
        assert_eq!(names(plain.event(&mut w, 5, &mine, 1)), ["new-user"]);
    }

    #[test]
    fn every_condition_must_hold() {
        let r = Rules::parse(
            r#"{"version":1,"rules":[{"name":"r","match":{"type":"syslog.message",
            "tenant":"acme","host":"db-1","severity_at_least":"err","contains":"denied",
            "fields":{"app":"sudo"}}}]}"#,
        )
        .unwrap();
        let p = r#"{"app":"sudo","message":"permission denied"}"#;
        let hit = |e: &Event| !r.event(&mut BTreeMap::new(), 0, e, 0).is_empty();
        assert!(hit(&ev("db-1", "syslog.message", "err", p, 1)));
        assert!(hit(&ev("db-1", "syslog.message", "crit", p, 1)));
        assert!(!hit(&ev("db-1", "syslog.message", "warning", p, 1)));
        assert!(!hit(&ev("db-1", "syslog.message", "loud", p, 1)));
        assert!(!hit(&ev("db-2", "syslog.message", "err", p, 1)));
        assert!(!hit(&ev("db-1", "log.line", "err", p, 1)));
        assert!(!hit(&ev(
            "db-1",
            "syslog.message",
            "err",
            &p.replace("denied", "ok"),
            1
        )));
        assert!(!hit(&ev(
            "db-1",
            "syslog.message",
            "err",
            &p.replace("sudo", "su"),
            1
        )));
        // fields need a JSON payload; numbers compare as their text
        assert!(!hit(&ev(
            "db-1",
            "syslog.message",
            "err",
            "app=sudo denied",
            1
        )));
        let n = Rules::parse(
            r#"{"version":1,"rules":[{"name":"n","match":{"fields":{"priority":"3"}}}]}"#,
        )
        .unwrap();
        assert_eq!(
            n.event(
                &mut BTreeMap::new(),
                0,
                &ev("h", "x", "err", r#"{"priority":3}"#, 1),
                0
            )
            .len(),
            1
        );
    }

    #[test]
    fn bad_rule_files_are_refused_with_the_reason() {
        for (text, why) in [
            ("{", "rules"),
            (r#"{"version":2,"rules":[]}"#, "version"),
            (r#"{"version":1,"rules":[],"x":1}"#, "unknown field"),
            (
                r#"{"version":1,"rules":[{"name":"a","match":{}}]}"#,
                "at least one condition",
            ),
            (
                r#"{"version":1,"rules":[{"name":"","match":{"host":"h"}}]}"#,
                "name",
            ),
            (
                r#"{"version":1,"rules":[{"name":"a b","match":{"host":"h"}}]}"#,
                "name",
            ),
            (
                r#"{"version":1,"rules":[{"name":"a","match":{"host":"h"}},{"name":"a","match":{"host":"h"}}]}"#,
                "twice",
            ),
            (
                r#"{"version":1,"rules":[{"name":"a","match":{"host":"h"},"count":0}]}"#,
                "count",
            ),
            (
                r#"{"version":1,"rules":[{"name":"a","match":{"host":"h"},"count":2}]}"#,
                "window",
            ),
            (
                r#"{"version":1,"rules":[{"name":"a","match":{"severity_at_least":"loud"}}]}"#,
                "severity",
            ),
            (
                r#"{"version":1,"rules":[{"name":"a","match":{"contains":""}}]}"#,
                "empty",
            ),
            (
                r#"{"version":1,"rules":[{"name":"a","match":{"host":"h"},"per":"tenant"}]}"#,
                "per",
            ),
            (
                r#"{"version":1,"rules":[{"name":"a","match":{"hots":"h"}}]}"#,
                "unknown field",
            ),
        ] {
            let e = Rules::parse(text).unwrap_err();
            assert!(e.contains(why), "{text}: {e}");
        }
        let many = format!(
            r#"{{"version":1,"rules":[{}]}}"#,
            (0..=MAX_RULES)
                .map(|i| format!(r#"{{"name":"r{i}","match":{{"host":"h"}}}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(Rules::parse(&many).unwrap_err().contains("at most"));
    }

    #[test]
    fn the_example_rules_file_is_valid() {
        let r = Rules::parse(include_str!("../rules.example.json")).unwrap();
        assert_eq!(r.rules.len(), 7);
    }

    #[test]
    fn counts_of_rules_taken_out_are_forgotten() {
        let r = Rules::parse(SSH).unwrap();
        let mut w = BTreeMap::new();
        r.event(&mut w, 0, &fail(100, "web-1"), 0);
        w.insert("gone|acme/web-1".into(), vec![1, 2]);
        r.forget_others(&mut w);
        assert_eq!(
            w.keys().collect::<Vec<_>>(),
            [r#"ssh-guessing|["acme","web-1"]"#]
        );
    }

    #[test]
    fn a_long_payload_is_shortened_in_the_alert() {
        let r = Rules::parse(r#"{"version":1,"rules":[{"name":"x","match":{"contains":"boom"}}]}"#)
            .unwrap();
        let long = format!("boom {}", "é".repeat(5000));
        let a = r.event(&mut BTreeMap::new(), 0, &ev("h", "t", "info", &long, 1), 0);
        let p = a[0]["payload"].as_str().unwrap();
        assert!(
            p.len() <= 520 && p.starts_with("boom ") && p.ends_with('…'),
            "{}",
            p.len()
        );
    }
}
