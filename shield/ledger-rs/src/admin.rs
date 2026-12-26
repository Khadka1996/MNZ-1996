//! Administering a store while `mnz-ingest` runs.
//!
//! The ingest server holds the store's write lock. Instead of stopping it,
//! `mnz-ledger` sends its write commands (register or revoke a host, rotate
//! the log key, make a decoy, sign a checkpoint) over a local Unix socket,
//! `STORE/admin/admin.sock`, and the server's single writer applies them
//! between events, so admin changes and events never interleave.
//!
//! Who may use the socket is decided by the operating system: the `admin`
//! directory is created mode 0700 and is refused if anyone else can enter
//! it or if it is a symbolic link. Whoever can write to the store directory
//! could change the store anyway; nobody else can reach the socket. Requests
//! are one JSON line of at most [`MAX_REQUEST`] bytes.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::bundle::to_hex;
use crate::decoy::Kind;
use crate::store::Store;

/// Longest accepted request line.
pub const MAX_REQUEST: usize = 256 * 1024;

/// A write command for the store.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum AdminRequest {
    RegisterHost {
        tenant: String,
        host: String,
        key: String,
    },
    RevokeHost {
        tenant: String,
        host: String,
        reason: String,
    },
    RotateKey {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pkcs11: Option<AdminPkcs11>,
    },
    NewDecoy {
        kind: Kind,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<String>,
    },
    // a struct variant: serde ignores deny_unknown_fields on unit variants
    Checkpoint {},
    /// From now on, store payloads sealed (see [`crate::sealed`]).
    SealRecords {},
    /// Destroy the keys of what `tenant`/`host` logged on the days before
    /// `before` (`YYYY-MM-DD`).
    Erase {
        tenant: String,
        host: String,
        before: String,
    },
    /// Move all but the newest `keep` events to `archive/`.
    Archive {
        keep: u64,
    },
    /// Put the compressed copies of archived files (made beforehand by
    /// [`Store::prepare_compressed`], outside the writer) in their place.
    CompressArchive {},
    /// A one-time token for a host that is not enrolled to join with (see
    /// [`crate::enroll`]). The reply's output holds its secret.
    JoinToken {
        tenant: String,
        host: String,
        minutes: u64,
    },
    /// Call off a host's unused join token.
    CancelJoin {
        tenant: String,
        host: String,
    },
    /// Put a roster of named administrators in force (see
    /// [`crate::approval`]). Only ever as an approved request.
    SetRoster {
        roster: crate::approval::Roster,
    },
    /// A decoy, proposed without its secrets: a salted commitment to its
    /// kind, label and value (see [`crate::approval::DecoyOpening`]). Only
    /// in proposals.
    SealedDecoy {
        commitment: String,
    },
    /// Any of the above, approved by the people a roster names: the
    /// proposal's exact text and their signatures over it, and for a sealed
    /// decoy what it commits to (checked, used, never logged).
    Approved {
        proposal: String,
        approvals: Vec<crate::approval::Approval>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        opening: Option<crate::approval::DecoyOpening>,
    },
}

/// Where to generate the new log key inside a PKCS#11 token.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminPkcs11 {
    pub module: String,
    pub token: String,
    pub key: String,
}

/// The answer: what happened, and for some commands a JSON result (the new
/// public keys, the checkpoint).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AdminReply {
    pub ok: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<serde_json::Value>,
}

impl AdminReply {
    fn ok(message: String, output: Option<serde_json::Value>) -> Self {
        AdminReply {
            ok: true,
            message,
            output,
        }
    }

    fn fail(message: String) -> Self {
        AdminReply {
            ok: false,
            message,
            output: None,
        }
    }
}

/// The log's public keys as `mnz-ledger pubkey` prints them.
pub fn pubkey_json(s: &Store) -> serde_json::Value {
    let (kid, keys) = s.public_keys();
    let sched = s.schedule();
    serde_json::json!({
        "key_id": to_hex(&kid),
        "log_keys": keys,
        "first_key_id": to_hex(&sched.first()),
        "rotations": sched.rotations(),
    })
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Apply one command to a store opened for writing. With a roster in
/// force, every command but `checkpoint` must come approved.
pub fn apply(s: &mut Store, req: &AdminRequest) -> AdminReply {
    match req {
        AdminRequest::Approved {
            proposal,
            approvals,
            opening,
        } => {
            // what to do, decided before anything is logged: a sealed
            // decoy's opening must fit its proposal
            let todo = match crate::approval::parse_proposal(proposal) {
                Ok(p) => match (opening, p.request) {
                    (Some(o), r) => o.opens(&r),
                    (None, AdminRequest::SealedDecoy { .. }) => Err(
                        "a sealed decoy needs its opening (the proposal file decoy-new --propose wrote)"
                            .to_string(),
                    ),
                    (None, r) => Ok(r),
                },
                Err(e) => Err(e),
            };
            let todo = match todo {
                Ok(t) => t,
                Err(e) => return AdminReply::fail(format!("not approved: {e}")),
            };
            let first_roster = s.admin_roster().is_none();
            let signed = crate::approval::Signed {
                proposal: proposal.clone(),
                approvals: approvals.clone(),
                opening: None,
            };
            let c = match s.approve_admin(&signed) {
                Ok(c) => c,
                Err(e) => return AdminReply::fail(format!("not approved: {e}")),
            };
            if first_roster {
                // join tokens made before the roster were approved by nobody
                if let Err(e) = crate::enroll::drop_all_tokens(s.dir(), unix_now()) {
                    return AdminReply::fail(format!(
                        "the roster is in force, but the join tokens made before it could not \
                         be removed (they do not work: joins need an approved token): {e}"
                    ));
                }
            }
            let mut r = act(s, &todo);
            r.message = format!("approved by {}: {}", c.names.join(", "), r.message);
            r
        }
        AdminRequest::Checkpoint {} => act(s, req),
        AdminRequest::SetRoster { .. } => AdminReply::fail(
            "a roster is set only as an approved request, signed by everyone it adds \
             (set-roster --propose FILE --admin-key KEY, then approve, then submit)"
                .into(),
        ),
        _ if s.admin_roster().is_some() => {
            let op = crate::approval::op_name(req);
            AdminReply::fail(format!(
                "this store has a roster: {op} needs approvals \
                 (mnz-ledger {op} ... --propose FILE --admin-key KEY, then approve, then submit)"
            ))
        }
        _ => act(s, req),
    }
}

/// Do what `req` asks; whether it may was decided by [`apply`].
fn act(s: &mut Store, req: &AdminRequest) -> AdminReply {
    match req {
        AdminRequest::JoinToken {
            tenant,
            host,
            minutes,
        } => {
            if s.is_enrolled(tenant, host) {
                return AdminReply::fail(format!(
                    "{tenant}/{host} is already enrolled; revoke it first (revoke-host) to join it again"
                ));
            }
            match crate::enroll::new_token(s.dir(), tenant, host, *minutes, unix_now()) {
                Ok((secret, expires)) => AdminReply::ok(
                    format!(
                        "join token for {tenant}/{host}: works once, until {expires} (Unix time)"
                    ),
                    Some(serde_json::json!({ "secret": to_hex(&secret), "expires": expires })),
                ),
                Err(e) => AdminReply::fail(e),
            }
        }
        AdminRequest::RegisterHost { tenant, host, key } => {
            if let Err(e) = s.register_host(tenant, host, key) {
                return AdminReply::fail(e);
            }
            // a token made for it must not enrol it again later
            match crate::enroll::drop_tokens(s.dir(), tenant, host, unix_now()) {
                Ok(_) => AdminReply::ok(format!("registered {tenant}/{host}"), None),
                Err(e) => AdminReply::fail(format!(
                    "registered {tenant}/{host}, but its join token could not be removed (cancel-join): {e}"
                )),
            }
        }
        AdminRequest::CancelJoin { tenant, host } => {
            match crate::enroll::drop_tokens(s.dir(), tenant, host, unix_now()) {
                Ok(0) => AdminReply::fail(format!("no unused join token for {tenant}/{host}")),
                Ok(_) => AdminReply::ok(format!("join token for {tenant}/{host} called off"), None),
                Err(e) => AdminReply::fail(e),
            }
        }
        AdminRequest::RevokeHost {
            tenant,
            host,
            reason,
        } => {
            if let Err(e) = s.revoke_host(tenant, host, reason) {
                return AdminReply::fail(e);
            }
            match s.checkpoint() {
                Ok(c) => AdminReply::ok(
                    format!(
                        "revoked {tenant}/{host}; checkpoint {} records it",
                        c.checkpoint.counter
                    ),
                    None,
                ),
                Err(e) => AdminReply::fail(format!(
                    "revoked {tenant}/{host}, but checkpoint failed: {e}"
                )),
            }
        }
        AdminRequest::RotateKey { pkcs11 } => {
            let old = s.key_location();
            let hsm = pkcs11
                .as_ref()
                .map(|p| (p.module.as_str(), p.token.as_str(), p.key.as_str()));
            match s.rotate_key(hsm) {
                Ok(r) => AdminReply::ok(
                    format!(
                        "rotated the log key after checkpoint {} (old key: {old}; new key: {}).\n\
                         Witnesses and auditors that pinned the old key follow the rotation.\n\
                         The old key must never sign again: destroy it (a token key: delete it from the token).",
                        r.handover_counter,
                        s.key_location()
                    ),
                    Some(pubkey_json(s)),
                ),
                Err(e) => AdminReply::fail(e),
            }
        }
        AdminRequest::NewDecoy { kind, label, value } => {
            match s.new_decoy(*kind, label, value.as_deref()) {
                Ok((d, plant)) => AdminReply::ok(format!("watching decoy {d}"), Some(plant.into())),
                Err(e) => AdminReply::fail(e),
            }
        }
        AdminRequest::Checkpoint {} => match s.checkpoint() {
            Ok(c) => AdminReply::ok(
                format!("checkpoint {}", c.checkpoint.counter),
                serde_json::to_value(&c).ok(),
            ),
            Err(e) => AdminReply::fail(e),
        },
        AdminRequest::Archive { keep } => {
            let keep = usize::try_from(*keep).unwrap_or(usize::MAX);
            match s.archive(keep) {
                Ok(None) => AdminReply::ok("nothing to archive".into(), None),
                Ok(Some(a)) => AdminReply::ok(
                    format!(
                        "archived events {} to {} ({} bytes) in {}; events.jsonl now starts \
                         at event {}",
                        a.first,
                        a.end - 1,
                        a.bytes,
                        a.file.strip_prefix(s.dir()).unwrap_or(&a.file).display(),
                        a.end
                    ),
                    None,
                ),
                Err(e) => AdminReply::fail(e),
            }
        }
        // logged and in force with its approval
        AdminRequest::SetRoster { roster } => AdminReply::ok(
            format!(
                "roster in force: {}",
                roster
                    .people
                    .iter()
                    .map(|p| p.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            None,
        ),
        AdminRequest::Approved { .. } => AdminReply::fail("approvals do not nest".into()),
        AdminRequest::SealedDecoy { .. } => {
            AdminReply::fail("a sealed decoy is made only from an approved proposal".into())
        }
        AdminRequest::SealRecords {} => match s.seal_records() {
            Ok(i) => AdminReply::ok(
                format!(
                    "events from {i} on are stored sealed (XChaCha20-Poly1305, one key per \
                     tenant, host and UTC day, in {}/): `erase` destroys a day's keys",
                    crate::sealed::VAULT
                ),
                None,
            ),
            Err(e) => AdminReply::fail(e),
        },
        AdminRequest::Erase {
            tenant,
            host,
            before,
        } => match s.erase(tenant, host, before) {
            Ok(keys) => {
                let day = |d: Option<u64>| crate::sealed::date_of(d.unwrap_or(0));
                let (lo, hi) = (
                    day(keys.iter().map(|k| k.day).min()),
                    day(keys.iter().map(|k| k.day).max()),
                );
                let days = if lo == hi {
                    lo
                } else {
                    format!("{lo} to {hi}")
                };
                let n = keys.len();
                let what = format!(
                    "erased {n} key{} of {tenant}/{host} ({days}): what they sealed can no \
                     longer be read",
                    if n == 1 { "" } else { "s" }
                );
                match s.checkpoint() {
                    Ok(c) => AdminReply::ok(
                        format!("{what}; checkpoint {} records it", c.checkpoint.counter),
                        None,
                    ),
                    Err(e) => AdminReply::fail(format!("{what}, but the checkpoint failed: {e}")),
                }
            }
            Err(e) => AdminReply::fail(e),
        },
        AdminRequest::CompressArchive {} => match s.compress_archive() {
            Ok(c) if c.files == 0 => AdminReply::ok("nothing to compress".into(), None),
            Ok(c) => AdminReply::ok(
                format!(
                    "compressed {} archived file{} ({} bytes, now {})",
                    c.files,
                    if c.files == 1 { "" } else { "s" },
                    c.before,
                    c.after
                ),
                None,
            ),
            Err(e) => AdminReply::fail(e),
        },
    }
}

/// `STORE/admin/admin.sock`
pub fn socket_path(store: &Path) -> PathBuf {
    store.join("admin").join("admin.sock")
}

/// Read one request line (bounded) and parse it.
pub fn read_request(r: impl Read) -> Result<AdminRequest, String> {
    let mut buf = Vec::new();
    BufReader::new(r)
        .take(MAX_REQUEST as u64 + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > MAX_REQUEST {
        return Err(format!("request longer than {MAX_REQUEST} bytes"));
    }
    let text = std::str::from_utf8(&buf).map_err(|_| "request is not UTF-8".to_string())?;
    serde_json::from_str(text.trim_end()).map_err(|e| format!("bad request: {e}"))
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    use std::os::unix::net::{UnixListener, UnixStream};

    /// The private `admin` directory: created 0700, or refused if it is a
    /// link, not a directory, or open to other users.
    fn private_dir(store: &Path) -> Result<PathBuf, String> {
        let d = store.join("admin");
        match std::fs::DirBuilder::new().mode(0o700).create(&d) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", d.display())),
        }
        let m = std::fs::symlink_metadata(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        if !m.is_dir() {
            return Err(format!("{} is not a directory", d.display()));
        }
        if m.mode() & 0o077 != 0 {
            return Err(format!(
                "{} is accessible by other users (mode {:o}); it must be 0700",
                d.display(),
                m.mode() & 0o777
            ));
        }
        // planted by someone else: refuse to talk through it
        let owner = std::fs::metadata(store)
            .map_err(|e| format!("{}: {e}", store.display()))?
            .uid();
        if m.uid() != owner {
            return Err(format!(
                "{} is owned by uid {}, not by the store's owner (uid {owner})",
                d.display(),
                m.uid()
            ));
        }
        Ok(d)
    }

    /// Socket paths are limited to about 100 bytes. A longer one is reached
    /// through the admin directory's open handle (`/proc/self/fd/N/...`,
    /// Linux), which names the same file.
    fn via_short_path<T>(
        store: &Path,
        f: impl FnOnce(&Path) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        let p = socket_path(store);
        if p.as_os_str().len() < 100 {
            return f(&p);
        }
        if !Path::new("/proc/self/fd").is_dir() {
            return Err(std::io::Error::other(
                "the store path is too long for a Unix socket on this system",
            ));
        }
        let dir = std::fs::File::open(store.join("admin"))?;
        let short = PathBuf::from(format!(
            "/proc/self/fd/{}/admin.sock",
            std::os::fd::AsRawFd::as_raw_fd(&dir)
        ));
        let r = f(&short);
        drop(dir);
        r
    }

    /// Listen on the admin socket. Call only while holding the store's
    /// write lock: a socket file left by a dead server is replaced.
    pub fn listen(store: &Path) -> Result<UnixListener, String> {
        private_dir(store)?;
        let p = socket_path(store);
        match std::fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", p.display())),
        }
        via_short_path(store, |p| UnixListener::bind(p))
            .map_err(|e| format!("{}: {e}", p.display()))
    }

    /// Send a request to a running server. `Ok(None)`: no server is
    /// listening (no socket, or a stale one), so open the store directly.
    pub fn send(
        store: &Path,
        req: &AdminRequest,
        timeout: Duration,
    ) -> Result<Option<AdminReply>, String> {
        let p = socket_path(store);
        if !p.exists() {
            return Ok(None);
        }
        // refuse to talk through a directory others could have tampered with
        private_dir(store)?;
        let mut s = match via_short_path(store, |p| UnixStream::connect(p)) {
            Ok(s) => s,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) =>
            {
                return Ok(None)
            }
            Err(e) => return Err(format!("{}: {e}", p.display())),
        };
        s.set_read_timeout(Some(timeout))
            .and_then(|_| s.set_write_timeout(Some(timeout)))
            .map_err(|e| e.to_string())?;
        let line = serde_json::to_string(req).map_err(|e| e.to_string())?;
        s.write_all(line.as_bytes())
            .and_then(|_| s.write_all(b"\n"))
            .and_then(|_| s.flush())
            .map_err(|e| format!("admin socket: {e}"))?;
        let mut buf = Vec::new();
        BufReader::new(&mut s)
            .take(1 << 20)
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("admin socket: {e}"))?;
        let reply: AdminReply =
            serde_json::from_slice(&buf).map_err(|e| format!("admin socket: bad reply: {e}"))?;
        Ok(Some(reply))
    }
}

#[cfg(unix)]
pub use unix::{listen, send};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_parse_strictly() {
        let r = read_request(&br#"{"op":"revoke-host","tenant":"a","host":"b","reason":"c"}"#[..])
            .unwrap();
        assert_eq!(
            r,
            AdminRequest::RevokeHost {
                tenant: "a".into(),
                host: "b".into(),
                reason: "c".into()
            }
        );
        assert_eq!(
            read_request(&b"{\"op\":\"checkpoint\"}\n"[..]).unwrap(),
            AdminRequest::Checkpoint {}
        );
        assert_eq!(
            read_request(&br#"{"op":"rotate-key"}"#[..]).unwrap(),
            AdminRequest::RotateKey { pkcs11: None }
        );
        assert_eq!(
            read_request(&br#"{"op":"archive","keep":100}"#[..]).unwrap(),
            AdminRequest::Archive { keep: 100 }
        );
        assert_eq!(
            read_request(&br#"{"op":"compress-archive"}"#[..]).unwrap(),
            AdminRequest::CompressArchive {}
        );
        assert_eq!(
            read_request(&br#"{"op":"seal-records"}"#[..]).unwrap(),
            AdminRequest::SealRecords {}
        );
        assert_eq!(
            read_request(&br#"{"op":"erase","tenant":"t","host":"h","before":"2026-01-01"}"#[..])
                .unwrap(),
            AdminRequest::Erase {
                tenant: "t".into(),
                host: "h".into(),
                before: "2026-01-01".into()
            }
        );
        for bad in [
            &br#"{"op":"erase","tenant":"t","host":"h"}"#[..],
            br#"{"op":"seal-records","from":0}"#,
        ] {
            assert!(read_request(bad).is_err(), "{bad:?}");
        }
        for bad in [
            &br#"{"op":"delete-everything"}"#[..],
            br#"{"op":"checkpoint","x":1}"#,
            br#"{"op":"archive"}"#,
            br#"{"op":"register-host","tenant":"a","host":"b"}"#,
            b"\xff\xfe",
            b"",
        ] {
            assert!(read_request(bad).is_err(), "{bad:?}");
        }
        // a real request with a long token-library path (paths may be up to
        // 4096 bytes) fits comfortably
        let long = format!(
            r#"{{"op":"rotate-key","pkcs11":{{"module":"/{}","token":"t","key":"k"}}}}"#,
            "m".repeat(4096)
        );
        assert!(matches!(
            read_request(long.as_bytes()),
            Ok(AdminRequest::RotateKey { pkcs11: Some(_) })
        ));
        // exactly the limit is read; one byte more is refused
        let pad = |n: usize| {
            let mut v = br#"{"op":"checkpoint"}"#.to_vec();
            v.resize(n, b' ');
            v
        };
        assert!(read_request(&pad(MAX_REQUEST)[..]).is_ok());
        assert!(read_request(&pad(MAX_REQUEST + 1)[..])
            .unwrap_err()
            .contains("longer than"));
    }

    #[cfg(unix)]
    #[test]
    fn the_admin_directory_must_be_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = crate::fsutil::test_dir("admin-dir");
        // no server: the caller opens the store itself
        assert_eq!(
            send(&d, &AdminRequest::Checkpoint {}, Duration::from_secs(1)).unwrap(),
            None
        );
        let l = listen(&d).unwrap();
        let m = std::fs::metadata(d.join("admin")).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o700);
        // a socket left behind by a dead server is not a server
        drop(l);
        assert_eq!(
            send(&d, &AdminRequest::Checkpoint {}, Duration::from_secs(1)).unwrap(),
            None
        );
        // ... and is replaced by the next one
        let _l = listen(&d).unwrap();
        // a live socket the caller may not use is an error, not "no server"
        // (falling back to the store would hide a misconfigured server)
        let sock = d.join("admin").join("admin.sock");
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o000)).unwrap();
        let denied = send(&d, &AdminRequest::Checkpoint {}, Duration::from_secs(1));
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        // (root ignores the mode: check only as an ordinary user)
        if std::fs::read_dir("/root").is_err() {
            assert!(denied.is_err(), "{denied:?}");
        }
        // a directory others can enter is refused on both sides
        std::fs::set_permissions(d.join("admin"), std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(listen(&d).unwrap_err().contains("0700"));
        assert!(
            send(&d, &AdminRequest::Checkpoint {}, Duration::from_secs(1))
                .unwrap_err()
                .contains("0700")
        );
        // a symbolic link in its place is refused too
        let e = crate::fsutil::test_dir("admin-link");
        std::os::unix::fs::symlink(d.join("admin"), e.join("admin")).unwrap();
        assert!(listen(&e).unwrap_err().contains("not a directory"));
    }
}
