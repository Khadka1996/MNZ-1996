//! Metrics in the Prometheus text format (version 0.0.4): what
//! `mnz-ledger metrics` prints, or writes to a file for node_exporter's
//! textfile collector. No network listener: nothing new to attack.
//!
//! Tenant and host names are label values, which a sender may choose: they
//! are escaped so that no name can end a line or a label and make up a
//! metric of its own.

/// Metric text being written: each family once, with its HELP and TYPE.
#[derive(Default)]
pub struct Text {
    out: String,
}

impl Text {
    pub fn new() -> Text {
        Text::default()
    }

    /// One metric family: `name`, `kind` ("gauge" or "counter"), what it
    /// means, and its samples (labels, value). A family with no samples is
    /// left out.
    ///
    /// Names, kinds, help and label names are this program's own; only
    /// label values come from outside.
    pub fn family(
        &mut self,
        name: &str,
        kind: &str,
        help: &str,
        samples: &[(Vec<(&str, &str)>, u64)],
    ) {
        use std::fmt::Write;
        debug_assert!(is_name(name) && matches!(kind, "gauge" | "counter"));
        debug_assert!(!help.contains(['\\', '\n']));
        if samples.is_empty() {
            return;
        }
        let _ = write!(self.out, "# HELP {name} {help}\n# TYPE {name} {kind}\n");
        for (labels, value) in samples {
            self.out.push_str(name);
            if !labels.is_empty() {
                let l: Vec<String> = labels
                    .iter()
                    .map(|(k, v)| {
                        debug_assert!(is_name(k));
                        format!("{k}=\"{}\"", escape_label(v))
                    })
                    .collect();
                let _ = write!(self.out, "{{{}}}", l.join(","));
            }
            let _ = writeln!(self.out, " {value}");
        }
    }

    pub fn finish(self) -> String {
        self.out
    }
}

/// The store at a glance: its size, its checkpoints, its sequence
/// anomalies, its hosts and the free space of its disk.
pub fn of_store(s: &crate::store::Store, free: Option<u64>) -> String {
    use crate::SeqAnomalyKind as K;
    let one = |v: u64| vec![(Vec::new(), v)];
    let mut t = Text::new();
    t.family(
        "mnz_store_up",
        "gauge",
        "1 if the store could be read.",
        &one(1),
    );
    t.family(
        "mnz_log_events_total",
        "counter",
        "Events in the log.",
        &one(s.size()),
    );
    let bytes = s.stored_bytes();
    t.family(
        "mnz_log_stored_bytes",
        "gauge",
        "Bytes of events.jsonl (archived events not counted).",
        &one(bytes),
    );
    let cps = s.checkpoints();
    t.family(
        "mnz_checkpoints_total",
        "counter",
        "Checkpoints signed.",
        &one(cps.len() as u64),
    );
    if let Some(c) = cps.last() {
        let c = &c.checkpoint;
        t.family(
            "mnz_checkpoint_size",
            "gauge",
            "Events covered by the latest checkpoint.",
            &one(c.size),
        );
        t.family(
            "mnz_checkpoint_timestamp_seconds",
            "gauge",
            "Time of the latest checkpoint.",
            &one(c.timestamp),
        );
    }
    let count = |k: K| s.seq_anomalies().iter().filter(|a| a.kind == k).count() as u64;
    t.family(
        "mnz_seq_anomalies_total",
        "counter",
        "Sequence anomalies: events missing before logging (gap) or sent again (duplicate, backwards).",
        &[
            (vec![("kind", "gap")], count(K::Gap)),
            (vec![("kind", "duplicate")], count(K::Duplicate)),
            (vec![("kind", "backwards")], count(K::Backwards)),
        ],
    );
    let hosts = s.host_activity();
    t.family(
        "mnz_hosts",
        "gauge",
        "Hosts registered, and revoked.",
        &[
            (vec![("state", "registered")], hosts.len() as u64),
            (vec![("state", "revoked")], s.revoked_hosts().len() as u64),
        ],
    );
    let per = |f: fn(&crate::store::HostActivity) -> Option<u64>| -> Vec<(Vec<(&str, &str)>, u64)> {
        hosts
            .iter()
            .filter_map(|h| {
                Some((
                    vec![("tenant", h.tenant.as_str()), ("host", h.host.as_str())],
                    f(h)?,
                ))
            })
            .collect()
    };
    t.family(
        "mnz_host_last_seen_timestamp_seconds",
        "gauge",
        "The ledger's time of the host's last event (of its registration, before it sent any).",
        &per(|h| h.last_seen),
    );
    t.family(
        "mnz_host_last_seq",
        "gauge",
        "The highest sequence number the host sent.",
        &per(|h| h.last_seq),
    );
    if let Some(f) = free {
        t.family(
            "mnz_disk_free_bytes",
            "gauge",
            "Free bytes on the store's disk.",
            &one(f),
        );
    }
    t.finish()
}

/// Replace `path` with `text` whole (a temporary file renamed over it), so
/// a collector never reads it half-written.
pub fn write_file(path: &std::path::Path, text: &str) -> Result<(), String> {
    crate::fsutil::atomic_write(path, text.as_bytes(), false)
}

/// What is said when the store cannot be read.
pub fn down() -> String {
    let mut t = Text::new();
    t.family(
        "mnz_store_up",
        "gauge",
        "1 if the store could be read.",
        &[(Vec::new(), 0)],
    );
    t.finish()
}

/// What `mnz-ledger alerts` has raised and not yet cleared, by kind, and
/// what it still owes to its program and its file.
pub fn of_alerts(st: &crate::alerts::State) -> String {
    let mut kinds = std::collections::BTreeMap::new();
    for key in st.active.keys() {
        *kinds
            .entry(key.split(':').next().unwrap_or(""))
            .or_insert(0u64) += 1;
    }
    let active: Vec<_> = kinds
        .iter()
        .map(|(k, n)| (vec![("kind", *k)], *n))
        .collect();
    let mut t = Text::new();
    t.family(
        "mnz_alerts_active",
        "gauge",
        "Alerts raised and not yet cleared, by kind.",
        &active,
    );
    t.family(
        "mnz_alerts_owed",
        "gauge",
        "Alerts not yet taken by the delivery program, or not yet written to the log file.",
        &[
            (vec![("to", "program")], st.outbox.len() as u64),
            (vec![("to", "file")], st.log_outbox.len() as u64),
        ],
    );
    t.finish()
}

/// A label value as the text format wants it: `\`, `"` and line feeds
/// escaped.
pub fn escape_label(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// A metric or label name of this program: `[a-zA-Z_][a-zA-Z0-9_]*`.
fn is_name(n: &str) -> bool {
    let mut c = n.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_are_written_with_their_help_and_type() {
        let mut t = Text::new();
        t.family("mnz_a_total", "counter", "Things.", &[(vec![], 3)]);
        t.family(
            "mnz_b",
            "gauge",
            "Per host.",
            &[
                (vec![("tenant", "acme"), ("host", "web-1")], 7),
                (vec![("tenant", "acme"), ("host", "web-2")], 0),
            ],
        );
        t.family("mnz_none", "gauge", "Nothing yet.", &[]);
        assert_eq!(
            t.finish(),
            "# HELP mnz_a_total Things.\n# TYPE mnz_a_total counter\nmnz_a_total 3\n\
             # HELP mnz_b Per host.\n# TYPE mnz_b gauge\n\
             mnz_b{tenant=\"acme\",host=\"web-1\"} 7\nmnz_b{tenant=\"acme\",host=\"web-2\"} 0\n"
        );
    }

    /// A host named to forge a metric stays one label value on one line.
    #[test]
    fn a_name_cannot_make_up_a_metric() {
        assert_eq!(escape_label(r#"a\b"c"#), r#"a\\b\"c"#);
        assert_eq!(escape_label("a\nb"), r"a\nb");
        let evil = "x\"} 1\nmnz_store_up 0\n#";
        let mut t = Text::new();
        t.family("mnz_b", "gauge", "Per host.", &[(vec![("host", evil)], 1)]);
        let text = t.finish();
        assert_eq!(text.lines().count(), 3, "{text}");
        assert!(!text.lines().any(|l| l.starts_with("mnz_store_up")));
        assert_eq!(
            text.lines().last().unwrap(),
            r#"mnz_b{host="x\"} 1\nmnz_store_up 0\n#"} 1"#
        );
    }
}
