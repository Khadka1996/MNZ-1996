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
    b.tokens.retain(|e| e.expires > now);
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
}
