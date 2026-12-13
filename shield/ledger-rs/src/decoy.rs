//! Honeytokens: credentials and records that are fake, and watched.
//!
//! `mnz-ledger decoy-new` makes a decoy and prints the text to plant: in a
//! configuration file, a database table, a password store. It opens nothing
//! and belongs to nobody, so whoever uses it found it where they had no
//! business looking. The ledger compares every event it accepts with the
//! decoys it knows and logs a `ledger.decoy-touched` event at once.
//!
//! * **The matching is done where the log is kept**, not on the hosts: a
//!   host that is taken over does not hold the list, so the thief cannot
//!   look up which credentials to avoid. The sender is not told either.
//! * **Made before touched, provably:** the log records a commitment to each
//!   decoy when it is made (a hash with a random nonce, which gives nothing
//!   away). Opening it later shows that the bait was bait all along, and
//!   not chosen afterwards to fit somebody.
//! * A decoy is noticed when its text appears in an event, so it works where
//!   the thing it imitates would leave a trace in a log that an agent sends.
//!   URL and JSON escapes and HTTP basic logins are decoded first; a text
//!   that was hashed, encrypted or encoded in another way is not found.
//!
//! Only our own log is read. A decoy does not call home and runs nothing on
//! anybody's machine (shield/docs/DECEPTION.md, RULES.md).

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::bundle::{from_hex, to_hex};
use crate::fsutil::{atomic_write, random32, read_secret};
use crate::{put_lp, Hash};

const DOMAIN_DECOY: &[u8] = b"SHIELD-v1-DECOY";
/// Most decoys in one store: every event is compared with each of them.
pub const MAX_DECOYS: usize = 100;
/// Longest label and longest `--value`.
const MAX_TEXT: usize = 100;
/// Shortest `--value`: a shorter one would turn up by chance.
const MIN_VALUE: usize = 8;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// an API key
    ApiKey,
    /// a cloud access key: id and secret
    CloudKey,
    /// the id of a customer who does not exist
    DbRecord,
    /// the name of an administrator who does not exist
    AdminUser,
    /// a settings file with a database login and an API key
    ConfigFile,
}

impl Kind {
    pub const ALL: [(&'static str, Kind); 5] = [
        ("api-key", Kind::ApiKey),
        ("cloud-key", Kind::CloudKey),
        ("db-record", Kind::DbRecord),
        ("admin-user", Kind::AdminUser),
        ("config-file", Kind::ConfigFile),
    ];

    pub fn name(self) -> &'static str {
        Self::ALL.iter().find(|k| k.1 == self).map_or("", |k| k.0)
    }

    pub fn parse(s: &str) -> Result<Kind, String> {
        Self::ALL
            .iter()
            .find(|k| k.0 == s)
            .map(|k| k.1)
            .ok_or_else(|| {
                let all: Vec<_> = Self::ALL.iter().map(|k| k.0).collect();
                format!("unknown kind '{s}': one of {}", all.join(", "))
            })
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Decoy {
    pub id: String,
    pub kind: Kind,
    /// where it was planted, for the operator
    pub label: String,
    /// any of these in an event is a touch
    values: Vec<String>,
    /// hides the rest in the commitment
    nonce: String,
}

/// Without the values: they must not end up in a server's log.
impl std::fmt::Display for Decoy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}, {})", self.id, self.kind.name(), self.label)
    }
}

/// `n` characters from `set`, each equally likely.
fn random_text(set: &[u8], n: usize) -> Result<String, String> {
    let fair = 256 - 256 % set.len();
    let mut out = String::new();
    while out.len() < n {
        for &b in random32()?.iter() {
            if usize::from(b) < fair && out.len() < n {
                out.push(char::from(set[usize::from(b) % set.len()]));
            }
        }
    }
    Ok(out)
}

const ALNUM: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const LOWER: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

impl Decoy {
    /// A new decoy, and the text to plant. `value`: use this text instead of
    /// a random one, e.g. a key in your own format. It must not be real.
    pub fn new(kind: Kind, label: &str, value: Option<&str>) -> Result<(Decoy, String), String> {
        if label.is_empty() || label.len() > MAX_TEXT || label.chars().any(char::is_control) {
            return Err(format!(
                "the label must be 1..={MAX_TEXT} bytes without control characters"
            ));
        }
        if let Some(v) = value {
            if matches!(kind, Kind::CloudKey | Kind::ConfigFile) {
                return Err(format!("a {} has several values: no --value", kind.name()));
            }
            if v.len() < MIN_VALUE || v.len() > MAX_TEXT || !v.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(format!(
                    "the value must be {MIN_VALUE}..={MAX_TEXT} visible ASCII characters"
                ));
            }
        }
        let one = |prefix: &str, set, n| -> Result<(Vec<String>, String), String> {
            let v = match value {
                Some(v) => v.to_string(),
                None => format!("{prefix}{}", random_text(set, n)?),
            };
            Ok((vec![v.clone()], format!("{v}\n")))
        };
        let (values, plant) = match kind {
            Kind::ApiKey => one("key_live_", ALNUM, 40)?,
            Kind::DbRecord => one("cus_", ALNUM, 16)?,
            Kind::AdminUser => one("svc-backup-", LOWER, 6)?,
            Kind::CloudKey => {
                let id = format!("AKIA{}", random_text(BASE32, 16)?);
                let secret = random_text(ALNUM, 40)?;
                let text = format!("aws_access_key_id = {id}\naws_secret_access_key = {secret}\n");
                (vec![id, secret], text)
            }
            Kind::ConfigFile => {
                let user = format!("app_{}", random_text(LOWER, 10)?);
                let password = random_text(ALNUM, 24)?;
                let key = format!("key_live_{}", random_text(ALNUM, 40)?);
                let text = format!(
                    "DB_HOST=127.0.0.1\nDB_USER={user}\nDB_PASSWORD={password}\nAPI_KEY={key}\n"
                );
                (vec![user, password, key], text)
            }
        };
        let d = Decoy {
            id: format!("d-{}", random_text(b"0123456789abcdef", 12)?),
            kind,
            label: label.into(),
            values,
            nonce: to_hex(&random32()?[..]),
        };
        Ok((d, plant))
    }

    /// What the log records when the decoy is made.
    pub fn commitment(&self) -> Result<Hash, String> {
        let mut b = DOMAIN_DECOY.to_vec();
        put_lp(&mut b, &from_hex(&self.nonce)?);
        for t in [&self.id, self.kind.name(), &self.label] {
            put_lp(&mut b, t.as_bytes());
        }
        for v in &self.values {
            put_lp(&mut b, v.as_bytes());
        }
        Ok(Sha3_256::digest(&b).into())
    }

    /// Whether an event with this text mentions the decoy, plainly or encoded.
    pub fn found_in(&self, text: &str) -> bool {
        self.found_in_any(&forms(text))
    }

    /// The same for an event's [`forms`], made once for all decoys.
    pub fn found_in_any(&self, forms: &[String]) -> bool {
        forms.iter().any(|t| self.in_form(t))
    }

    /// A user name counts only as a whole word, in any case: `svc-backup-1`
    /// is not in `svc-backup-12`.
    fn in_form(&self, text: &str) -> bool {
        if self.kind != Kind::AdminUser {
            return self.values.iter().any(|v| text.contains(v.as_str()));
        }
        let text = text.to_ascii_lowercase();
        let part = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || "-_".contains(c));
        self.values.iter().any(|v| {
            let v = v.to_ascii_lowercase();
            text.match_indices(&v).any(|(i, _)| {
                !part(text[..i].chars().next_back()) && !part(text[i + v.len()..].chars().next())
            })
        })
    }
}

/// Most times a text is decoded: encoded by the client, the proxy, the log.
const MAX_DECODE: usize = 3;

/// The ways to read a logged text: as it is, with URL and JSON escapes
/// decoded up to [`MAX_DECODE`] times, and the login of HTTP basic
/// authentication.
pub fn forms(text: &str) -> Vec<String> {
    let mut out = vec![text.to_string()];
    for i in 0..MAX_DECODE {
        match unescape(&out[i]) {
            Some(t) => out.push(t),
            None => break,
        }
    }
    let logins: Vec<String> = out.iter().flat_map(|t| basic_logins(t)).collect();
    out.extend(logins);
    out
}

/// Escapes such as `%41`, `\x41`, `\u0041`, `\n` and `\/` decoded once; None
/// if there are none.
fn unescape(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let hex = |from: usize, n: usize| {
        let d = b.get(from..from + n)?;
        let s = std::str::from_utf8(d).ok()?;
        let all = d.iter().all(u8::is_ascii_hexdigit);
        all.then(|| u32::from_str_radix(s, 16).ok()).flatten()
    };
    let mut out = Vec::with_capacity(b.len());
    let (mut i, mut changed) = (0, false);
    while i < b.len() {
        let (code, len) = match (b[i], b.get(i + 1)) {
            (b'%', _) => (hex(i + 1, 2), 3),
            (b'\\', Some(b'x')) => (hex(i + 2, 2), 4),
            (b'\\', Some(b'u')) => (hex(i + 2, 4), 6),
            (b'\\', Some(&c @ (b'/' | b'"' | b'\\'))) => (Some(u32::from(c)), 2),
            (b'\\', Some(b'n')) => (Some(0x0a), 2),
            (b'\\', Some(b't')) => (Some(0x09), 2),
            (b'\\', Some(b'r')) => (Some(0x0d), 2),
            (b'\\', Some(b'b')) => (Some(0x08), 2),
            (b'\\', Some(b'f')) => (Some(0x0c), 2),
            _ => (None, 1),
        };
        match code {
            // %C3%A9 is one character: keep the bytes, join them later
            Some(c) if c < 256 && b[i + 1] != b'u' => out.push(c as u8),
            Some(c) => {
                let c = char::from_u32(c).unwrap_or(char::REPLACEMENT_CHARACTER);
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
            None => {
                out.push(b[i]);
                i += 1;
                continue;
            }
        }
        changed = true;
        i += len;
    }
    changed.then(|| String::from_utf8_lossy(&out).into_owned())
}

/// What follows each `Basic` in `text`, decoded.
fn basic_logins(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    lower
        .match_indices("basic")
        .flat_map(|(i, m)| {
            let rest = &text[i + m.len()..];
            let login = rest.trim_start_matches([' ', '\t']);
            if login.len() == rest.len() {
                return Vec::new();
            }
            let end = login.find(|c: char| c.is_whitespace() || "\"',".contains(c));
            let login = &login[..end.unwrap_or(login.len())];
            [Junk::Ends, Junk::Skipped, Junk::PaddingRestarts]
                .map(|j| loose_base64(login, j))
                .into()
        })
        .collect()
}

/// What a decoder does at a character that is not base64. Servers differ.
#[derive(Clone, Copy, PartialEq)]
enum Junk {
    /// the login ends there
    Ends,
    /// it is left out, `=` too
    Skipped,
    /// it is left out, but after `=` a new encoding begins
    PaddingRestarts,
}

/// Base64 read as generously as servers do: either alphabet, with or without
/// padding, leftover bits ignored. (The strict decoder used for signatures
/// would let a login through unread.)
fn loose_base64(text: &str, junk: Junk) -> String {
    let (mut out, mut bits, mut n) = (Vec::new(), 0u32, 0);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ if junk == Junk::Ends => break,
            b'=' if junk == Junk::PaddingRestarts => {
                n = 0;
                continue;
            }
            _ => continue,
        };
        bits = bits << 6 | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The decoys of a store (`decoys.json`, mode 0600).
pub fn load(path: &Path) -> Result<Vec<Decoy>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&read_secret(path)?).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn save(path: &Path, decoys: &[&Decoy]) -> Result<(), String> {
    let text = serde_json::to_string(decoys).map_err(|e| e.to_string())?;
    atomic_write(path, text.as_bytes(), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn made(kind: Kind) -> (Decoy, String) {
        Decoy::new(kind, "on web-1", None).unwrap()
    }

    #[test]
    fn every_kind_is_found_by_each_of_its_values() {
        for (name, kind) in Kind::ALL {
            assert_eq!((Kind::parse(name).unwrap(), kind.name()), (kind, name));
            let (d, plant) = made(kind);
            let (other, _) = made(kind);
            for v in &d.values {
                assert!(plant.contains(v.as_str()), "{name}: {plant}");
                let line = format!("GET /v1/items?k={v}&x=1 HTTP/1.1");
                assert!(d.found_in(&line), "{name}");
                assert!(!other.found_in(&line), "{name}");
                // one character short is something else
                assert!(!d.found_in(&line.replace(v.as_str(), &v[1..])));
                assert!(!d.to_string().contains(v.as_str()), "shown: {d}");
            }
            assert!(!d.found_in(""));
        }
        assert!(Kind::parse("api").unwrap_err().contains("config-file"));
    }

    #[test]
    fn user_names_are_whole_words() {
        let d = Decoy::new(Kind::AdminUser, "x", Some("svc-root1"))
            .unwrap()
            .0;
        for hit in [
            "svc-root1",
            "Failed password for invalid user svc-root1 from 192.0.2.1",
            "user=SVC-Root1,",
            "svc-root12 svc-root1",
            "é svc-root1 é",
        ] {
            assert!(d.found_in(hit), "{hit}");
        }
        for miss in [
            "svc-root12",
            "xsvc-root1",
            "svc-root1-a",
            "a_svc-root1",
            "ésvc-root1",
        ] {
            assert!(!d.found_in(miss), "{miss}");
        }
    }

    #[test]
    fn encoded_mentions_are_found() {
        let key = Decoy::new(Kind::ApiKey, "x", Some("key_ab+/9")).unwrap().0;
        for hit in [
            "/?k=key_ab%2B%2f9",
            "/?k=%6b%65y_ab%2B/9",
            "/?k=key_ab%252B%252F9",     // encoded twice
            "/?k=key_ab%25252B%25252F9", // three times
            r#"{\"k\":\"key_ab+\/9\"}"#,
            r"\x6bey_ab\u002b/9",
            r"key_ab\\u002b/9",                          // JSON within JSON
            "authorization: basic YXBwOmtleV9hYisvOQ==", // app:key_ab+/9
            "Authorization: Basic YXBwOmtleV9hYisvOQ",   // without padding
        ] {
            assert!(key.found_in(hit), "{hit}");
        }
        for miss in [
            "",
            "%",
            "%%%2",
            "\\",
            "\\x6",
            "\\u00",
            "\\ud800",
            "100% basic",
            "Basic !!",
            "Basic YXBw",
            "key_ab%2B%2",
            "é%é\\é",
        ] {
            assert!(!key.found_in(miss), "{miss}");
        }
        let user = Decoy::new(Kind::AdminUser, "x", Some("svc-root1"))
            .unwrap()
            .0;
        for c in ["n", "t", "r", "b", "f"] {
            let line = format!(r#"{{"log":"failed for\{c}svc-root1\{c}"}}"#);
            assert!(user.found_in(&line), "{line}");
        }
        assert!(user.found_in("user=%20svc-root1%20"));
        assert!(!user.found_in("user=%61svc-root1"));
    }

    /// What servers accept as a basic login, though it is not canonical.
    #[test]
    fn loose_basic_logins_are_read() {
        let key = Decoy::new(Kind::ApiKey, "x", Some("key_ab+/9")).unwrap().0;
        for hit in [
            "Authorization: Basic   YXBwOmtleV9hYisvOQ==",
            "Authorization: Basic\tYXBwOmtleV9hYisvOQ==",
            "Authorization: Basic YXBwOmtleV9hYisvOR==", // stray last bits
            "Basic Pj4_OmtleV9hYisvOQ",                  // URL-safe alphabet
            "Basic Basic YXBwOmtleV9hYisvOQ",
            "Basic YXBw!Omtl*eV9h.YisvOQ==", // junk that many decoders skip
            "Basic YXBw=OmtleV=9hYisvOQ==",  // padding skipped
            "Basic YQ==OmtleV9hYisvOQ==",    // two encodings joined
            r#"{"auth":"Basic YXBwOmtleV9hYisvOQ==","x":"AAAA"}"#,
        ] {
            assert!(key.found_in(hit), "{hit}");
        }
    }

    proptest::proptest! {
        #[test]
        fn any_text_can_be_read(text in r#"([%\\xu/"0-9a-f=+ ]|Basic |\\PC){0,60}"#) {
            let f = forms(&text);
            proptest::prop_assert_eq!(&f[0], &text);
            // decoding only ever shortens, so the work is bounded
            let total: usize = f.iter().map(String::len).sum();
            proptest::prop_assert!(total <= 3 * 8 * (text.len() + 1), "{total}");
        }

        #[test]
        fn any_mix_of_escapes_is_found(
            how in proptest::collection::vec(proptest::collection::vec(0..4u8, 80), 0..=3),
        ) {
            let d = Decoy::new(Kind::ApiKey, "x", Some("key_ab+/9")).unwrap().0;
            let mut text = "key_ab+/9".to_string();
            for round in &how {
                text = text
                    .bytes()
                    .enumerate()
                    .map(|(i, b)| match round[i % round.len()] {
                        1 => format!("%{b:02x}"),
                        2 => format!("\\x{b:02X}"),
                        3 => format!("\\u{b:04x}"),
                        // an encoder that escapes anything escapes these
                        _ if b == b'%' => "%25".into(),
                        _ if b == b'\\' => "\\\\".into(),
                        _ => char::from(b).to_string(),
                    })
                    .collect();
            }
            proptest::prop_assert!(d.found_in(&format!("k={text}&x")), "{text}");
        }
    }

    #[test]
    fn similar_traffic_touches_nothing() {
        let grid: Vec<Decoy> = Kind::ALL.iter().map(|k| made(k.1).0).collect();
        for _ in 0..500 {
            for (_, k) in Kind::ALL {
                // other values of exactly the same form
                let line = made(k).1;
                assert!(!grid.iter().any(|d| d.found_in(&line)), "{line}");
            }
        }
    }

    #[test]
    fn labels_and_values_are_checked() {
        let new = |label: &str, v: Option<&str>| Decoy::new(Kind::ApiKey, label, v).is_ok();
        assert!(new(&"l".repeat(100), Some("12345678")));
        assert!(new("l", Some(&"v".repeat(100))));
        assert!(!new("", None) && !new("a\nb", None) && !new(&"l".repeat(101), None));
        for bad in ["1234567", "with space", "tab\tbed12", "caf\u{e9}12345"] {
            assert!(!new("l", Some(bad)), "{bad}");
        }
        assert!(!new("l", Some(&"v".repeat(101))));
        for k in [Kind::CloudKey, Kind::ConfigFile] {
            assert!(Decoy::new(k, "l", Some("12345678")).is_err());
        }
    }

    #[test]
    fn the_commitment_covers_every_field() {
        let (d, _) = made(Kind::CloudKey);
        let c = d.commitment().unwrap();
        assert_eq!(c, d.clone().commitment().unwrap());
        let change: [&dyn Fn(&mut Decoy); 6] = [
            &|d| d.id.push('0'),
            &|d| d.kind = Kind::ApiKey,
            &|d| d.label.push('!'),
            &|d| d.values[1].push('0'),
            &|d| d.values.swap(0, 1),
            &|d| d.nonce = "00".repeat(32),
        ];
        for (i, f) in change.iter().enumerate() {
            let mut e = d.clone();
            f(&mut e);
            assert_ne!(e.commitment().unwrap(), c, "change {i}");
        }
    }

    #[test]
    fn random_text_uses_the_whole_set_evenly() {
        let t = random_text(ALNUM, 62_000).unwrap();
        assert_eq!(t.len(), 62_000);
        for &c in ALNUM {
            let n = t.bytes().filter(|&b| b == c).count();
            assert!((800..1200).contains(&n), "{}: {n}", char::from(c));
        }
    }

    #[test]
    fn a_full_list_can_be_read_back() {
        let d = crate::fsutil::test_dir("decoys");
        let f = d.join("decoys.json");
        assert_eq!(load(&f).unwrap().len(), 0);
        // the largest there can be: every character escaped
        let all: Vec<Decoy> = (0..MAX_DECOYS)
            .map(|_| {
                let t = "\"".repeat(MAX_TEXT);
                Decoy::new(Kind::ApiKey, &t, Some(&t)).unwrap().0
            })
            .collect();
        save(&f, &all.iter().collect::<Vec<_>>()).unwrap();
        assert!(load(&f).unwrap() == all);
        let _ = std::fs::remove_dir_all(&d);
    }
}
