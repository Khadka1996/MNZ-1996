//! Joining a host with a one-time token.
//!
//! `mnz-ledger join-token` makes a token for one tenant/host. It works once,
//! expires (an hour by default), and names the CA the host must find the
//! server under, so the host needs nothing else to join. The store keeps
//! only the SHA-256 of each token's secret, in `STORE/join-tokens.json`;
//! a token is removed when it is used or after it expires.

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::bundle::{from_hex, to_hex};

/// What every token starts with (and its format version).
pub const TOKEN_PREFIX: &str = "mnzjoin1";
/// Where a store keeps its unused tokens.
pub const TOKENS_FILE: &str = "join-tokens.json";
/// How long a token stays usable unless told otherwise.
pub const DEFAULT_TOKEN_MINUTES: u64 = 60;
/// The longest a token may stay usable: a week.
pub const MAX_TOKEN_MINUTES: u64 = 7 * 24 * 60;
/// Unused tokens a store keeps at most.
pub const MAX_TOKENS: usize = 10_000;

/// A DNS label as client certificate names need it: lowercase letters,
/// digits and '-', 1..=63 characters, no '-' at either end.
pub fn dns_label_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// A join token: who may join, its secret, and the SHA-256 of the CA
/// certificate (DER) the server's certificate chains to.
#[derive(Clone, PartialEq, Eq)]
pub struct Token {
    pub tenant: String,
    pub host: String,
    pub secret: [u8; 32],
    pub ca: [u8; 32],
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("tenant", &self.tenant)
            .field("host", &self.host)
            .field("secret", &"(hidden)")
            .field("ca", &to_hex(&self.ca))
            .finish()
    }
}

impl Token {
    /// `mnzjoin1.TENANT.HOST.SECRET.CA` (the last two in hex). Tenant and
    /// host are DNS labels, so the dots are unambiguous.
    pub fn encode(&self) -> String {
        format!(
            "{TOKEN_PREFIX}.{}.{}.{}.{}",
            self.tenant,
            self.host,
            to_hex(&self.secret),
            to_hex(&self.ca)
        )
    }

    pub fn parse(s: &str) -> Result<Token, String> {
        let bad = || "this is not a join token (mnzjoin1.TENANT.HOST.SECRET.CA)".to_string();
        let parts: Vec<&str> = s.trim().split('.').collect();
        let [prefix, tenant, host, secret, ca] = parts[..] else {
            return Err(bad());
        };
        if prefix != TOKEN_PREFIX || !dns_label_ok(tenant) || !dns_label_ok(host) {
            return Err(bad());
        }
        let hex32 = |h: &str| -> Result<[u8; 32], String> {
            if h.len() != 64 || h.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(bad());
            }
            from_hex(h)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(bad)
        };
        Ok(Token {
            tenant: tenant.into(),
            host: host.into(),
            secret: hex32(secret)?,
            ca: hex32(ca)?,
        })
    }
}

/// Replace a file atomically (temp file, fsync, rename); with `secret`,
/// readable by this user only. For the certificate and key files a host
/// writes when it joins or renews.
pub fn write_atomic(path: &Path, data: &[u8], secret: bool) -> Result<(), String> {
    crate::fsutil::atomic_write(path, data, secret)
}

/// The SHA-256 of the first certificate in a PEM file: the CA a token
/// names.
pub fn ca_pin(pem: &str) -> Result<[u8; 32], String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem.find(BEGIN).ok_or("no certificate in the CA file")? + BEGIN.len();
    let len = pem[start..]
        .find(END)
        .ok_or("no certificate in the CA file")?;
    let b64: String = pem[start..start + len]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let der = <base64ct::Base64 as base64ct::Encoding>::decode_vec(&b64)
        .map_err(|_| "the CA file's certificate is not valid base64")?;
    if der.is_empty() {
        return Err("no certificate in the CA file".into());
    }
    Ok(Sha256::digest(&der).into())
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Entry {
    /// SHA-256 of the secret, hex
    sha256: String,
    tenant: String,
    host: String,
    /// Unix seconds after which the token is refused
    expires: u64,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Book {
    version: u32,
    tokens: Vec<Entry>,
}

fn secret_id(secret: &[u8; 32]) -> String {
    to_hex(&Sha256::digest(secret))
}

fn load(dir: &Path) -> Result<Book, String> {
    let path = dir.join(TOKENS_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Book {
                version: 1,
                tokens: Vec::new(),
            })
        }
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let b: Book = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if b.version != 1 {
        return Err(format!(
            "{}: unsupported version {}",
            path.display(),
            b.version
        ));
    }
    Ok(b)
}

fn save(dir: &Path, mut b: Book, now: u64) -> Result<(), String> {
    b.tokens.retain(|e| e.expires > now);
    let text = serde_json::to_string_pretty(&b).map_err(|e| e.to_string())?;
    crate::fsutil::atomic_write(&dir.join(TOKENS_FILE), text.as_bytes(), true)
}

/// Make a token for `tenant`/`host`, usable for `minutes` from `now`.
/// Returns its secret and when it expires. The caller checks that the host
/// is not enrolled already.
pub fn new_token(
    dir: &Path,
    tenant: &str,
    host: &str,
    minutes: u64,
    now: u64,
) -> Result<([u8; 32], u64), String> {
    if !dns_label_ok(tenant) || !dns_label_ok(host) {
        return Err(format!(
            "'{tenant}/{host}' is not DNS-safe (lowercase letters, digits, '-'), so it cannot get a certificate"
        ));
    }
    if minutes == 0 || minutes > MAX_TOKEN_MINUTES {
        return Err(format!("a token lasts 1..={MAX_TOKEN_MINUTES} minutes"));
    }
    let mut b = load(dir)?;
    // one live token per host: a new one replaces the one before
    b.tokens
        .retain(|e| e.expires > now && (e.tenant != tenant || e.host != host));
    if b.tokens.len() >= MAX_TOKENS {
        return Err(format!(
            "{MAX_TOKENS} unused tokens already; wait for some to expire"
        ));
    }
    let mut secret = [0u8; 32];
    getrandom::getrandom(&mut secret).map_err(|e| format!("randomness: {e}"))?;
    let expires = now + minutes * 60;
    b.tokens.push(Entry {
        sha256: secret_id(&secret),
        tenant: tenant.into(),
        host: host.into(),
        expires,
    });
    save(dir, b, now)?;
    Ok((secret, expires))
}

/// Is `secret` an unused, unexpired token for `tenant`/`host`? The token
/// stays usable: [`use_token`] once the join has succeeded.
pub fn check_token(
    dir: &Path,
    secret: &[u8; 32],
    tenant: &str,
    host: &str,
    now: u64,
) -> Result<(), String> {
    let id = secret_id(secret);
    let b = load(dir)?;
    let e = b
        .tokens
        .iter()
        .find(|e| e.sha256 == id)
        .ok_or("unknown or already used join token")?;
    if e.expires <= now {
        return Err("the join token has expired".into());
    }
    if e.tenant != tenant || e.host != host {
        return Err("the join token is for another host".into());
    }
    Ok(())
}

/// Remove a token: it has been used.
pub fn use_token(dir: &Path, secret: &[u8; 32], now: u64) -> Result<(), String> {
    let id = secret_id(secret);
    let mut b = load(dir)?;
    b.tokens.retain(|e| e.sha256 != id);
    save(dir, b, now)
}

/// What mnz-ingest issued: every intermediate it has issued from, and per
/// host the certificates that still work. A certificate from one of those
/// intermediates works only if it is listed here, for the host's current
/// enrolment.
pub const ISSUED_FILE: &str = "issued-certs.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Issued {
    tenant: String,
    host: String,
    /// log index of the registration the certificates belong to
    enrolment: u64,
    /// at most two serials: the one before (if any), then the newest
    serials: Vec<String>,
    /// has the newest been used on a connection?
    #[serde(default)]
    newest_used: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuedBook {
    version: u32,
    /// the intermediates' certificates (DER, hex)
    #[serde(default)]
    issuers: Vec<String>,
    hosts: Vec<Issued>,
}

/// Where a certificate stands in its host's current enrolment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// the newest: it sends, and it renews
    Newest,
    /// the one before the newest: it sends; it renews only while the
    /// newest has not been used (its answer may have been lost)
    Previous,
    /// from an earlier enrolment, or replaced twice: refused
    Gone,
}

fn load_issued(dir: &Path) -> Result<IssuedBook, String> {
    let path = dir.join(ISSUED_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(IssuedBook {
                version: 1,
                issuers: Vec::new(),
                hosts: Vec::new(),
            })
        }
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let b: IssuedBook =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if b.version != 1 {
        return Err(format!(
            "{}: unsupported version {}",
            path.display(),
            b.version
        ));
    }
    Ok(b)
}

fn save_issued(dir: &Path, b: &IssuedBook) -> Result<(), String> {
    let text = serde_json::to_string_pretty(b).map_err(|e| e.to_string())?;
    crate::fsutil::atomic_write(&dir.join(ISSUED_FILE), text.as_bytes(), true)
}

fn entry<'a>(b: &'a mut IssuedBook, tenant: &str, host: &str) -> Option<&'a mut Issued> {
    b.hosts
        .iter_mut()
        .find(|e| e.tenant == tenant && e.host == host)
}

fn standing_in(b: &IssuedBook, tenant: &str, host: &str, enrolment: u64, serial: &str) -> Standing {
    let Some(e) = b
        .hosts
        .iter()
        .find(|e| e.tenant == tenant && e.host == host && e.enrolment == enrolment)
    else {
        return Standing::Gone;
    };
    match e.serials.iter().rposition(|s| s == serial) {
        Some(i) if i + 1 == e.serials.len() => Standing::Newest,
        Some(_) => Standing::Previous,
        None => Standing::Gone,
    }
}

/// The refusal for a certificate that is [`Standing::Gone`].
pub fn gone(tenant: &str, host: &str) -> String {
    format!(
        "this certificate is from an earlier enrolment of {tenant}/{host}, or was replaced by newer ones"
    )
}

/// Note the intermediate (its certificate, DER) mnz-ingest issues from.
pub fn note_issuer(dir: &Path, der: &[u8]) -> Result<(), String> {
    let mut b = load_issued(dir)?;
    let hex = crate::bundle::to_hex(der);
    if b.issuers.contains(&hex) {
        return Ok(());
    }
    b.issuers.push(hex);
    save_issued(dir, &b)
}

/// Every intermediate mnz-ingest has issued from (DER).
pub fn issuers(dir: &Path) -> Result<Vec<Vec<u8>>, String> {
    load_issued(dir)?
        .issuers
        .iter()
        .map(|h| crate::bundle::from_hex(h))
        .collect()
}

/// A host joined: certificate `serial` is its only one, in the enrolment
/// registered at log index `enrolment`. Every certificate of an earlier
/// enrolment stops working.
pub fn record_issued(
    dir: &Path,
    tenant: &str,
    host: &str,
    enrolment: u64,
    serial: &str,
) -> Result<(), String> {
    let mut b = load_issued(dir)?;
    let fresh = Issued {
        tenant: tenant.into(),
        host: host.into(),
        enrolment,
        serials: vec![serial.to_string()],
        newest_used: false,
    };
    match entry(&mut b, tenant, host) {
        Some(e) => *e = fresh,
        None => b.hosts.push(fresh),
    }
    save_issued(dir, &b)
}

/// Where certificate `serial` of `tenant`/`host` stands, in the enrolment
/// registered at log index `enrolment`.
pub fn standing(
    dir: &Path,
    tenant: &str,
    host: &str,
    enrolment: u64,
    serial: &str,
) -> Result<Standing, String> {
    Ok(standing_in(
        &load_issued(dir)?,
        tenant,
        host,
        enrolment,
        serial,
    ))
}

/// Certificate `serial` was used on a connection: if it is the newest,
/// the one before no longer renews.
pub fn note_used(
    dir: &Path,
    tenant: &str,
    host: &str,
    enrolment: u64,
    serial: &str,
) -> Result<(), String> {
    let mut b = load_issued(dir)?;
    if standing_in(&b, tenant, host, enrolment, serial) != Standing::Newest {
        return Ok(());
    }
    match entry(&mut b, tenant, host) {
        Some(e) if !e.newest_used => {
            e.newest_used = true;
            save_issued(dir, &b)
        }
        _ => Ok(()),
    }
}

/// Certificate `old` of `tenant`/`host` was renewed into `new`. Refused
/// unless `old` is the newest, or the one before while the newest has
/// never been used (then the unused one is dropped).
pub fn record_renewal(
    dir: &Path,
    tenant: &str,
    host: &str,
    enrolment: u64,
    old: &str,
    new: &str,
) -> Result<(), String> {
    let mut b = load_issued(dir)?;
    let standing = standing_in(&b, tenant, host, enrolment, old);
    let Some(e) = entry(&mut b, tenant, host) else {
        return Err(gone(tenant, host));
    };
    match standing {
        Standing::Gone => return Err(gone(tenant, host)),
        Standing::Previous if e.newest_used => {
            return Err(format!(
                "this certificate of {tenant}/{host} was replaced by a newer one, which is in use: only that one renews (if the host did not renew it, its key may be copied: revoke the host)"
            ))
        }
        Standing::Previous | Standing::Newest => {}
    }
    e.serials = vec![old.to_string(), new.to_string()];
    e.newest_used = false;
    save_issued(dir, &b)
}

/// Remove every token for `tenant`/`host` (it was enrolled, or its join
/// is called off). Returns how many there were.
pub fn drop_tokens(dir: &Path, tenant: &str, host: &str, now: u64) -> Result<usize, String> {
    let mut b = load(dir)?;
    let before = b.tokens.len();
    b.tokens.retain(|e| e.tenant != tenant || e.host != host);
    let n = before - b.tokens.len();
    if n > 0 {
        save(dir, b, now)?;
    }
    Ok(n)
}

/// Remove every unused join token; how many there were.
pub fn drop_all_tokens(dir: &Path, now: u64) -> Result<usize, String> {
    let mut b = load(dir)?;
    let n = b.tokens.len();
    if n > 0 {
        b.tokens.clear();
        save(dir, b, now)?;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("mnz-enroll-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn token() -> Token {
        Token {
            tenant: "acme".into(),
            host: "web-1".into(),
            secret: [7; 32],
            ca: [9; 32],
        }
    }

    #[test]
    fn tokens_round_trip_and_hide_their_secret() {
        let t = token();
        let s = t.encode();
        assert!(s.starts_with("mnzjoin1.acme.web-1."), "{s}");
        assert_eq!(Token::parse(&s).unwrap(), t);
        assert_eq!(Token::parse(&format!(" {s}\n")).unwrap(), t);
        assert!(!format!("{t:?}").contains(&to_hex(&t.secret)));
    }

    #[test]
    fn malformed_tokens_are_refused() {
        let good = token().encode();
        let parts: Vec<&str> = good.split('.').collect();
        let with = |i: usize, v: &str| {
            let mut p = parts.clone();
            p[i] = v;
            p.join(".")
        };
        for bad in [
            String::new(),
            with(0, "mnzjoin2"),
            with(1, "Acme"),
            with(2, "web_1"),
            with(2, "-web"),
            with(3, &"0".repeat(62)),
            with(3, &"A".repeat(64)),
            with(3, &"g".repeat(64)),
            with(4, &"0".repeat(66)),
            format!("{good}.x"),
            parts[..4].join("."),
        ] {
            assert!(Token::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_token_works_once_for_its_own_host_until_it_expires() {
        let d = tmp("once");
        let (secret, expires) = new_token(&d, "acme", "web-1", 60, 1000).unwrap();
        assert_eq!(expires, 1000 + 3600);
        // only its hash is kept
        let text = std::fs::read_to_string(d.join(TOKENS_FILE)).unwrap();
        assert!(!text.contains(&to_hex(&secret)), "{text}");
        assert!(text.contains(&secret_id(&secret)));

        assert!(check_token(&d, &secret, "acme", "web-1", 1000).is_ok());
        assert!(check_token(&d, &secret, "acme", "web-1", expires - 1).is_ok());
        let e = check_token(&d, &secret, "acme", "web-1", expires).unwrap_err();
        assert!(e.contains("expired"), "{e}");
        let e = check_token(&d, &secret, "acme", "web-2", 1000).unwrap_err();
        assert!(e.contains("another host"), "{e}");
        let e = check_token(&d, &secret, "other", "web-1", 1000).unwrap_err();
        assert!(e.contains("another host"), "{e}");
        let e = check_token(&d, &[1; 32], "acme", "web-1", 1000).unwrap_err();
        assert!(e.contains("unknown"), "{e}");

        use_token(&d, &secret, 1000).unwrap();
        let e = check_token(&d, &secret, "acme", "web-1", 1000).unwrap_err();
        assert!(e.contains("unknown or already used"), "{e}");
    }

    #[test]
    fn tokens_are_independent_and_expired_ones_are_dropped() {
        let d = tmp("many");
        let (a, _) = new_token(&d, "acme", "web-1", 1, 1000).unwrap();
        let (b, _) = new_token(&d, "acme", "web-2", 60, 1000).unwrap();
        assert_ne!(a, b);
        use_token(&d, &b, 1000).unwrap();
        assert!(check_token(&d, &a, "acme", "web-1", 1000).is_ok());
        // a later write drops the expired one from the file
        let (_c, _) = new_token(&d, "acme", "web-3", 60, 2000).unwrap();
        let text = std::fs::read_to_string(d.join(TOKENS_FILE)).unwrap();
        assert!(!text.contains(&secret_id(&a)), "{text}");
        assert!(!text.contains("web-1"), "{text}");
        // so does using a token
        let (d1, _) = new_token(&d, "acme", "web-4", 1, 2000).unwrap();
        let (d2, _) = new_token(&d, "acme", "web-5", 60, 2000).unwrap();
        use_token(&d, &d2, 3000).unwrap();
        let text = std::fs::read_to_string(d.join(TOKENS_FILE)).unwrap();
        assert!(!text.contains(&secret_id(&d1)), "{text}");
        assert!(text.contains("web-3"), "{text}");
    }

    #[test]
    fn a_certificate_works_in_its_enrolment_and_only_the_newest_renews() {
        use Standing::*;
        let d = tmp("issued");
        let dir = d.as_path();
        let st = |e: u64, s: &str| standing(dir, "acme", "web-1", e, s).unwrap();
        // nothing issued yet
        assert_eq!(st(7, "aa"), Gone);
        record_issued(dir, "acme", "web-1", 7, "aa").unwrap();
        assert_eq!(st(7, "aa"), Newest);
        // bound to the host and to the enrolment
        assert_eq!(standing(dir, "acme", "web-2", 7, "aa").unwrap(), Gone);
        assert_eq!(standing(dir, "beta", "web-1", 7, "aa").unwrap(), Gone);
        assert_eq!(st(8, "aa"), Gone);
        // a renewal keeps the one before for sending
        record_renewal(dir, "acme", "web-1", 7, "aa", "bb").unwrap();
        assert_eq!((st(7, "aa"), st(7, "bb")), (Previous, Newest));
        // the new one never used (its answer lost): the one before renews
        // again, and the unused one is dropped
        record_renewal(dir, "acme", "web-1", 7, "aa", "cc").unwrap();
        assert_eq!(
            (st(7, "aa"), st(7, "bb"), st(7, "cc")),
            (Previous, Gone, Newest)
        );
        // once the newest is used, only it renews
        note_used(dir, "acme", "web-1", 7, "aa").unwrap(); // the one before: no effect
        record_renewal(dir, "acme", "web-1", 7, "aa", "x1").unwrap();
        note_used(dir, "acme", "web-1", 7, "x1").unwrap();
        let err = record_renewal(dir, "acme", "web-1", 7, "aa", "dd").unwrap_err();
        assert!(err.contains("may be copied"), "{err}");
        assert_eq!(
            (st(7, "aa"), st(7, "x1"), st(7, "dd")),
            (Previous, Newest, Gone)
        );
        let err = record_renewal(dir, "acme", "web-1", 7, "bb", "dd").unwrap_err();
        assert!(err.contains("earlier enrolment"), "{err}");
        record_renewal(dir, "acme", "web-1", 7, "x1", "e0").unwrap();
        assert_eq!(
            (st(7, "aa"), st(7, "x1"), st(7, "e0")),
            (Gone, Previous, Newest)
        );
        // a new renewal starts unused again: its answer lost, x1 retries
        record_renewal(dir, "acme", "web-1", 7, "x1", "ee").unwrap();
        assert_eq!(
            (st(7, "x1"), st(7, "e0"), st(7, "ee")),
            (Previous, Gone, Newest)
        );
        // another host is kept apart
        record_issued(dir, "acme", "web-2", 9, "w2").unwrap();
        assert!(record_renewal(dir, "acme", "web-2", 9, "ee", "zz").is_err());
        // a new enrolment starts again: nothing from the one before works
        record_issued(dir, "acme", "web-1", 12, "gg").unwrap();
        assert_eq!(
            (st(7, "ee"), st(12, "ee"), st(12, "gg")),
            (Gone, Gone, Newest)
        );
        assert!(record_renewal(dir, "acme", "web-1", 12, "ee", "hh").is_err());
        assert!(record_renewal(dir, "acme", "web-1", 7, "ee", "hh").is_err());
        assert_eq!(standing(dir, "acme", "web-2", 9, "w2").unwrap(), Newest);
        // every intermediate used is kept, once
        assert!(issuers(dir).unwrap().is_empty());
        note_issuer(dir, &[1, 2, 3]).unwrap();
        note_issuer(dir, &[1, 2, 3]).unwrap();
        note_issuer(dir, &[4]).unwrap();
        assert_eq!(issuers(dir).unwrap(), vec![vec![1, 2, 3], vec![4]]);
        assert_eq!(st(12, "gg"), Newest);
        // the file is private and fails closed when unreadable
        use std::os::unix::fs::PermissionsExt;
        let f = dir.join(ISSUED_FILE);
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::write(&f, "{").unwrap();
        assert!(standing(dir, "acme", "web-1", 12, "gg").is_err());
        assert!(issuers(dir).is_err());
        assert!(record_issued(dir, "acme", "web-1", 12, "ff").is_err());
        std::fs::write(&f, r#"{"version":2,"issuers":[],"hosts":[]}"#).unwrap();
        assert!(issuers(dir).is_err());
    }

    #[test]
    fn a_host_has_one_live_token_at_a_time() {
        let d = tmp("onelive");
        let (a, _) = new_token(&d, "acme", "web-1", 60, 1000).unwrap();
        let (b, _) = new_token(&d, "acme", "web-1", 60, 1000).unwrap();
        let (c, _) = new_token(&d, "acme", "web-2", 60, 1000).unwrap();
        let (x, _) = new_token(&d, "other", "web-1", 60, 1000).unwrap();
        assert!(check_token(&d, &a, "acme", "web-1", 1000).is_err());
        assert!(check_token(&d, &b, "acme", "web-1", 1000).is_ok());
        // dropping a host's tokens leaves the others
        assert_eq!(drop_tokens(&d, "acme", "web-1", 1000).unwrap(), 1);
        assert!(check_token(&d, &b, "acme", "web-1", 1000).is_err());
        assert!(check_token(&d, &c, "acme", "web-2", 1000).is_ok());
        assert!(check_token(&d, &x, "other", "web-1", 1000).is_ok());
        assert_eq!(drop_tokens(&d, "acme", "web-1", 1000).unwrap(), 0);
        // and nothing to drop is no error, even without a file
        let empty = tmp("onelive-empty");
        assert_eq!(drop_tokens(&empty, "acme", "web-1", 0).unwrap(), 0);
    }

    #[test]
    fn token_limits() {
        let d = tmp("limits");
        assert!(new_token(&d, "Acme", "web-1", 60, 0).is_err());
        assert!(new_token(&d, "acme", "web.1", 60, 0).is_err());
        assert!(new_token(&d, "acme", "web-1", 0, 0).is_err());
        assert!(new_token(&d, "acme", "web-1", MAX_TOKEN_MINUTES + 1, 0).is_err());
        assert!(new_token(&d, "acme", "web-1", MAX_TOKEN_MINUTES, 0).is_ok());
        // a damaged token file is an error, never "no tokens" or "any token"
        std::fs::write(d.join(TOKENS_FILE), "{").unwrap();
        assert!(new_token(&d, "acme", "web-1", 60, 0).is_err());
        assert!(check_token(&d, &[0; 32], "acme", "web-1", 0).is_err());
    }

    #[test]
    fn a_book_that_cannot_be_read_is_not_an_empty_one() {
        let d = tmp("unreadable");
        assert_eq!(drop_tokens(&d, "acme", "web-1", 1).unwrap(), 0);
        std::fs::create_dir(d.join(TOKENS_FILE)).unwrap();
        std::fs::create_dir(d.join(ISSUED_FILE)).unwrap();
        let e = drop_tokens(&d, "acme", "web-1", 1).unwrap_err();
        assert!(e.contains(TOKENS_FILE), "{e}");
        let e = issuers(&d).unwrap_err();
        assert!(e.contains(ISSUED_FILE), "{e}");
    }
}
