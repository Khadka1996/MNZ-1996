//! Network ingest over mutual TLS (used by `mnz-ingest` and `mnz-send`).
//!
//! * **TLS 1.3 only**, via rustls (memory-safe) with the aws-lc-rs provider;
//!   post-quantum hybrid key exchange (X25519MLKEM768) preferred.
//! * **Client certificates are required** and must chain to the operator's
//!   CA. A certificate is valid only for its own host: it must carry the DNS
//!   name `HOST.TENANT.mnz`, and every event on that connection must claim
//!   exactly that tenant and host. Anything else is rejected and logged.
//! * The protocol is JSON lines: the client sends one [`Submission`] per
//!   line, the server answers one [`Reply`] per line after the event is on
//!   disk (fsync), so "accepted" means durable. A client may send ahead
//!   ([`Pipeline`]); answers come in the order of the lines, and what has
//!   arrived is stored as one batch. After a line that could not be stored
//!   the connection ends, and no line sent after it on that connection is
//!   stored.
//! * **Revocation:** an optional CRL file (PEM, one or more CRLs signed by
//!   the CA). The server re-reads its CA, certificate, key and CRL when they
//!   change, without a restart; open connections re-check their client
//!   certificate against the new CRL (and every `cert_recheck`), so a
//!   revoked or expired certificate is cut off mid-connection. A CRL past its
//!   `nextUpdate` refuses everyone (fail closed): keep it fresh.
//! * **Short-lived certificates only:** a client chain that would still be
//!   valid `max_cert_validity` from now (default 7 days) is refused, so a
//!   stolen certificate stops working on its own soon, even if nobody
//!   revokes it.
//! * Abuse limits: a cap on concurrent connections, in all and per host, and
//!   a rate per host, however many connections it opens (the server slows the
//!   sender down rather than dropping events), so one compromised host cannot
//!   crowd out the others; a cap on rejections per connection, a
//!   deadline for the handshake, an idle timeout, and the store's line-length
//!   limit. Connections without a certificate yet have a pool of their own.
//!
//! * **Administration without a restart:** `mnz-ledger register-host`,
//!   `revoke-host`, `rotate-key` and `checkpoint` reach the running server
//!   through its local admin socket (see [`crate::admin`]); the single
//!   writer applies them between events.
//!
//! mTLS is transport security. It does not replace the agent's own event
//! signatures, which still prove which host produced each event.
//!
//! [`Submission`]: crate::store::Submission

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime,
};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use rustls::{StreamOwned, ALL_VERSIONS};
use serde::{Deserialize, Serialize};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::bundle::{from_hex, to_hex};
use crate::enroll::Token;
use crate::fsutil::read_secret;
use crate::issuer::{
    cert_pem, check_proof, new_host_key, prove, public_key_of, CertIssuer, JOIN_CONTEXT,
    RENEW_CONTEXT,
};
use crate::store::{Outcome, Store, Submission, MAX_LINE};
use crate::timed::Timed;

// ------------------------------ configuration ------------------------------

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn tls13_only() -> Vec<&'static rustls::SupportedProtocolVersion> {
    ALL_VERSIONS
        .iter()
        .copied()
        .filter(|v| v.version == rustls::ProtocolVersion::TLSv1_3)
        .collect()
}

/// All certificates in a PEM file (at least one).
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificates found", path.display()));
    }
    Ok(certs)
}

/// A private key from a PEM file. Like every secret here, the file must not
/// be readable by other users.
pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let pem = read_secret(path)?;
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))
}

fn roots(ca: &Path) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    for c in load_certs(ca)? {
        roots.add(c).map_err(|e| format!("{}: {e}", ca.display()))?;
    }
    Ok(roots)
}

/// All CRLs in a PEM file (at least one).
pub fn load_crls(path: &Path) -> Result<Vec<CertificateRevocationListDer<'static>>, String> {
    let crls = CertificateRevocationListDer::pem_file_iter(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if crls.is_empty() {
        return Err(format!("{}: no CRLs found", path.display()));
    }
    Ok(crls)
}

/// The server's TLS files: re-read whenever one of them changes.
#[derive(Clone, Debug)]
pub struct TlsFiles {
    /// CA that client certificates must chain to
    pub ca: PathBuf,
    /// server certificate chain and key
    pub cert: PathBuf,
    pub key: PathBuf,
    /// optional CRLs from the CA
    pub crl: Option<PathBuf>,
}

impl TlsFiles {
    fn paths(&self) -> Vec<&Path> {
        let mut v = vec![self.ca.as_path(), self.cert.as_path(), self.key.as_path()];
        v.extend(self.crl.as_deref());
        v
    }

    /// Cheap change detection: length + modification time of each file.
    fn fingerprint(&self) -> Vec<Option<(u64, std::time::SystemTime)>> {
        self.paths()
            .iter()
            .map(|p| {
                std::fs::metadata(p)
                    .ok()
                    .and_then(|m| Some((m.len(), m.modified().ok()?)))
            })
            .collect()
    }
}

/// One loaded generation of the server's TLS material.
pub struct TlsState {
    pub config: Arc<ServerConfig>,
    verifier: Arc<dyn ClientCertVerifier>,
    /// the same CA without CRLs: asks only "is this chain valid at time T"
    pub(crate) lifetime: Arc<dyn ClientCertVerifier>,
    generation: u64,
}

fn client_verifier(
    files: &TlsFiles,
    crls: bool,
    issuing: bool,
) -> Result<Arc<dyn ClientCertVerifier>, String> {
    let mut b =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots(&files.ca)?), provider());
    if let (Some(crl), true) = (&files.crl, crls) {
        // a stale CRL is an error, not "not revoked": fail closed
        b = b.with_crls(load_crls(crl)?).enforce_revocation_expiration();
        if issuing {
            // the certificates this server issues have no CRL: they last a
            // day, and a revoked host is refused renewal. The intermediate
            // itself is still checked against the root's CRL.
            b = b.allow_unknown_revocation_status();
        }
    }
    b.build().map_err(|e| format!("client verifier: {e}"))
}

/// Load the server's TLS material.
pub fn load_server_tls(files: &TlsFiles) -> Result<TlsState, String> {
    load_server_tls_for(files, false)
}

/// [`load_server_tls`]; `issuing`: this server issues client certificates
/// from an intermediate CA (see [`Issuing`]).
pub(crate) fn load_server_tls_for(files: &TlsFiles, issuing: bool) -> Result<TlsState, String> {
    let verifier = client_verifier(files, true, issuing)?;
    let lifetime = client_verifier(files, false, issuing)?;
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&tls13_only())
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(verifier.clone())
        .with_single_cert(load_certs(&files.cert)?, load_key(&files.key)?)
        .map_err(|e| format!("server certificate: {e}"))?;
    Ok(TlsState {
        config: Arc::new(cfg),
        verifier,
        lifetime,
        generation: 0,
    })
}

/// Server side: our certificate + key, and the CA that client certs must
/// chain to (no CRL).
pub fn server_config(ca: &Path, cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    let files = TlsFiles {
        ca: ca.into(),
        cert: cert.into(),
        key: key.into(),
        crl: None,
    };
    Ok(load_server_tls(&files)?.config)
}

/// Is this client chain still acceptable now (revocation, expiry)? Runs the
/// same verifier as the handshake.
fn still_valid(
    verifier: &dyn ClientCertVerifier,
    chain: &[CertificateDer<'static>],
) -> Result<(), String> {
    let (ee, rest) = chain.split_first().ok_or("no client certificate")?;
    verifier
        .verify_client_cert(ee, rest, UnixTime::now())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Refuse a client chain that is still valid `max` after `now`. The check
/// asks the CA verifier (without CRLs) to verify the chain at `now + max`:
/// if it passes, the chain would outlive the limit; if it fails, the
/// end-entity certificate (or an intermediate) expires sooner. Nothing else
/// can fail there, because the same chain verified at the handshake. (As at
/// the handshake, a trust anchor's own expiry date is not checked.)
pub(crate) fn lifetime_ok(
    verifier: &dyn ClientCertVerifier,
    chain: &[CertificateDer<'static>],
    now: UnixTime,
    max: Duration,
) -> Result<(), String> {
    let (ee, rest) = chain.split_first().ok_or("no client certificate")?;
    let later = UnixTime::since_unix_epoch(Duration::from_secs(
        now.as_secs().saturating_add(max.as_secs()),
    ));
    if verifier.verify_client_cert(ee, rest, later).is_ok() {
        return Err(format!(
            "the client certificate is valid for more than {}s from now; this server accepts only certificates that expire sooner (issue short-lived ones)",
            max.as_secs()
        ));
    }
    Ok(())
}

/// Client side: the CA the server cert must chain to, and our cert + key.
pub fn client_config(ca: &Path, cert: &Path, key: &Path) -> Result<Arc<ClientConfig>, String> {
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&tls13_only())
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots(ca)?)
        .with_client_auth_cert(load_certs(cert)?, load_key(key)?)
        .map_err(|e| format!("client certificate: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Server side of plain HTTPS (TLS 1.3, no client certificates), for
/// `mnz-witness c2sp-serve --tls-cert`: `cert` holds the chain, leaf first.
pub fn https_server_config(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&tls13_only())
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(load_certs(cert)?, load_key(key)?)
        .map_err(|e| format!("server certificate: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Client side for a server that is not `mnz-ingest` (an OpenTelemetry
/// Collector): its certificate must chain to `ca` (no system roots), and a
/// client certificate is shown only if given.
pub fn https_client_config(
    ca: &Path,
    client: Option<(&Path, &Path)>,
) -> Result<Arc<ClientConfig>, String> {
    let b = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&tls13_only())
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots(ca)?);
    let cfg = match client {
        Some((cert, key)) => b
            .with_client_auth_cert(load_certs(cert)?, load_key(key)?)
            .map_err(|e| format!("client certificate: {e}"))?,
        None => b.with_no_client_auth(),
    };
    Ok(Arc::new(cfg))
}

/// One request to an `https://` endpoint, on a fresh TLS 1.3 connection;
/// sending it and reading the whole response may take `timeout`.
pub fn https_request(
    ep: &crate::http1::Endpoint,
    tls: Arc<ClientConfig>,
    method: &str,
    path: &str,
    body: Option<(&[u8], &str)>,
    timeout: Duration,
) -> Result<crate::http1::Response, String> {
    let name = ServerName::try_from(ep.host().to_string())
        .map_err(|e| format!("server name {}: {e}", ep.host()))?;
    let tcp = ep.connect(timeout)?;
    let conn = ClientConnection::new(tls, name).map_err(|e| e.to_string())?;
    ep.exchange(StreamOwned::new(conn, tcp), method, path, body)
}

// ------------------------------- identity -------------------------------

use crate::enroll::dns_label_ok;

/// The DNS name a client certificate must carry to send events for
/// `tenant`/`host`: `HOST.TENANT.mnz`. `None` if they are not DNS-safe
/// (lowercase letters, digits, '-'; 1–63 characters), since such hosts
/// cannot be bound to a certificate.
pub fn identity_name(tenant: &str, host: &str) -> Option<String> {
    (dns_label_ok(tenant) && dns_label_ok(host)).then(|| format!("{host}.{tenant}.mnz"))
}

/// Does this (already chain-verified) client certificate belong to
/// `tenant`/`host`?
pub fn cert_allows(cert: &CertificateDer<'_>, tenant: &str, host: &str) -> Result<(), String> {
    let name = identity_name(tenant, host).ok_or_else(|| {
        format!("'{tenant}/{host}' is not DNS-safe, so it cannot be bound to a client certificate")
    })?;
    let ee =
        webpki::EndEntityCert::try_from(cert).map_err(|e| format!("client certificate: {e:?}"))?;
    let sn = ServerName::try_from(name.as_str()).map_err(|e| e.to_string())?;
    ee.verify_is_valid_for_subject_name(&sn)
        .map_err(|_| format!("the client certificate is not issued for {name}"))
}

// -------------------------------- protocol --------------------------------

/// The server's answer to one submitted line.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    /// "accepted", "already_logged" or "rejected": what became of the
    /// event. "error" (the server could not store it) and "closed" (the
    /// connection is refused) say nothing about it: send it again.
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<(u64, u64)>,
    /// a new certificate (PEM, then its CA chain): the answer to a join
    /// ("joined") or a renewal ("renewed")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<String>,
}

impl Reply {
    fn from_outcome(o: Result<Outcome, String>) -> Reply {
        let (result, reason, gap) = match o {
            Ok(Outcome::Accepted { gap }) => ("accepted", None, gap),
            Ok(Outcome::AlreadyLogged) => ("already_logged", None, None),
            Ok(Outcome::Rejected(r)) => ("rejected", Some(r), None),
            Err(e) => ("error", Some(e), None),
        };
        Reply {
            result: result.into(),
            reason,
            gap,
            cert: None,
        }
    }
}

/// Read one line of at most `max` bytes (newline excluded). `Ok(None)` at a
/// clean end of stream; an over-long line is an error (the connection is
/// then closed, since its framing can no longer be trusted).
pub(crate) fn read_line_bounded(
    r: &mut impl BufRead,
    max: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = r.take(max as u64 + 2).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    if buf.len() > max {
        return Err(std::io::Error::other(format!(
            "line longer than {max} bytes"
        )));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| std::io::Error::other("line is not UTF-8"))
}

/// A connected host asks for a new certificate for a new key, made on the
/// host: `tls_key` is its public key (uncompressed P-256, hex), `proof` a
/// signature with it (hex) over [`RENEW_CONTEXT`] and `tls_key`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RenewRequest {
    /// "renew"
    pub op: String,
    pub tls_key: String,
    pub proof: String,
}

/// A host joins: the tenant, host and secret of its token, the agent key to
/// enrol, and a new TLS key made on the host with a proof that the host
/// holds it: a signature (hex) over [`JOIN_CONTEXT`], tenant, host,
/// agent key and TLS key.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JoinRequest {
    /// "join"
    pub op: String,
    pub tenant: String,
    pub host: String,
    pub secret: String,
    pub agent_key: String,
    pub tls_key: String,
    pub proof: String,
}

impl std::fmt::Debug for JoinRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinRequest")
            .field("op", &self.op)
            .field("tenant", &self.tenant)
            .field("host", &self.host)
            .field("secret", &"(hidden)")
            .field("agent_key", &self.agent_key)
            .field("tls_key", &self.tls_key)
            .finish_non_exhaustive()
    }
}

impl JoinRequest {
    /// The request for `token`, enrolling `agent_key` (as `mnz-agent init`
    /// prints it), with the TLS key `key` (`public` is its public key).
    pub fn new(
        token: &Token,
        agent_key: &str,
        key: &rcgen::KeyPair,
        public: &[u8; 65],
    ) -> Result<JoinRequest, String> {
        let (agent_key, tls_key) = (agent_key.to_ascii_lowercase(), to_hex(public));
        let proof = to_hex(&prove(
            key,
            JOIN_CONTEXT,
            &[&token.tenant, &token.host, &agent_key, &tls_key],
        )?);
        Ok(JoinRequest {
            op: "join".into(),
            tenant: token.tenant.clone(),
            host: token.host.clone(),
            secret: to_hex(&token.secret),
            agent_key,
            tls_key,
            proof,
        })
    }
}

/// Longest join request line.
const MAX_JOIN_LINE: usize = 16 * 1024;

fn hex_exact<const N: usize>(what: &str, h: &str) -> Result<[u8; N], String> {
    from_hex(h)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| format!("{what}: {N} bytes in hex expected"))
}

fn hex_proof(h: &str) -> Result<Vec<u8>, String> {
    match from_hex(h) {
        Ok(v) if !v.is_empty() && v.len() <= 80 => Ok(v),
        _ => Err("proof: a signature in hex expected".into()),
    }
}

/// `HOST.TENANT.mnz` back to (tenant, host); `None` for anything that is
/// not exactly that.
fn identity_of(name: &str) -> Option<(String, String)> {
    let (h, rest) = name.split_once('.')?;
    let (t, _) = rest.split_once('.')?;
    (identity_name(t, h)? == name).then(|| (t.to_string(), h.to_string()))
}

/// `s` with control characters escaped, for the log: what strangers send
/// must not move the operator's terminal.
fn printable(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() {
                format!("\\u{{{:x}}}", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// --------------------------------- server ---------------------------------

const MIB: u64 = 1 << 20;

/// Server settings.
#[derive(Clone, Debug)]
pub struct IngestConfig {
    pub require_auth: bool,
    /// lines per second per host, over all its connections (0 = unlimited)
    pub rate: u64,
    /// bytes the log may grow by per day for each host (0 = unlimited): what it has not
    /// used adds up to one day's worth
    pub host_bytes_per_day: u64,
    /// take no events while the store's disk has less free space than this,
    /// so that there is always room to sign, revoke and rotate (0 = off)
    pub min_free_bytes: u64,
    /// concurrent connections of all hosts; as many again may be waiting to
    /// identify themselves, a quarter of them from one address
    pub max_conns: usize,
    /// concurrent connections per host
    pub max_conns_per_host: usize,
    /// close a connection after this many rejected lines
    pub max_rejects: u64,
    /// for the whole TLS handshake
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    /// sign a checkpoint after this many accepted events (0 = never)
    pub checkpoint_every: u64,
    /// ... or this often, if anything new arrived (0 = never)
    pub checkpoint_interval: Duration,
    /// how often to look for changed TLS files (CA, cert, key, CRL)
    pub reload_interval: Duration,
    /// re-check each open connection's client certificate this often (and
    /// at once after a reload)
    pub cert_recheck: Duration,
    /// refuse client certificates still valid this long from now (None =
    /// accept any lifetime)
    pub max_cert_validity: Option<Duration>,
    /// keep a standby copy there (see [`crate::standby`])
    pub standby: Option<StandbyTarget>,
}

/// Where the standby copy goes, and how to reach it: over mutual TLS, to a
/// server certificate for `name` from `ca`, with the primary's own `cert`.
#[derive(Clone, Debug)]
pub struct StandbyTarget {
    pub addr: String,
    pub name: String,
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// CRLs from `ca` the standby's certificate is checked against
    pub crl: Option<PathBuf>,
}

/// How long the primary waits on its standby (to connect: a tenth of it).
const STANDBY_TIMEOUT: Duration = Duration::from_secs(30);

impl StandbyTarget {
    /// What copies the store in `dir` to this standby: over connections
    /// from [`StandbyTarget::connect`], each copy sent only while the
    /// standby's certificate is still accepted (the CA and CRL files as
    /// they are then: revoked or expired since it connected, it gets
    /// nothing more).
    pub fn mirror(&self, dir: &Path) -> crate::standby::Mirror {
        type Chain = Vec<CertificateDer<'static>>;
        let shown: Arc<Mutex<Option<Chain>>> = Arc::default();
        let mut m = crate::standby::Mirror::new(dir, self.connect_showing(shown.clone()));
        let t = self.clone();
        let files = |t: &StandbyTarget| {
            let at = |p: &Path| {
                std::fs::metadata(p)
                    .ok()
                    .and_then(|m| Some((m.len(), m.modified().ok()?)))
            };
            (at(&t.ca), t.crl.as_deref().map(at))
        };
        let mut loaded = None;
        m.check_before_sending(Box::new(move || {
            let Some(chain) = shown.lock().unwrap_or_else(PoisonError::into_inner).clone() else {
                return Ok(());
            };
            let now = files(&t);
            let v = match &loaded {
                Some((seen, v)) if *seen == now => Arc::clone(v),
                _ => {
                    let v = standby_verifier(&t)?;
                    loaded = Some((now, v.clone()));
                    v
                }
            };
            let name = ServerName::try_from(t.name.clone())
                .map_err(|e| format!("--standby-name {}: {e}", t.name))?;
            let (ee, rest) = chain
                .split_first()
                .ok_or("the standby showed no certificate")?;
            use rustls::client::danger::ServerCertVerifier;
            v.verify_server_cert(ee, rest, &name, &[], UnixTime::now())
                .map(|_| ())
                .map_err(|e| format!("the standby's certificate is no longer accepted: {e}"))
        }));
        m
    }

    /// Connections to the standby. The files are read again for each, so
    /// renewed ones are taken up.
    pub fn connect(&self) -> crate::standby::Connect {
        self.connect_showing(Arc::default())
    }

    /// [`StandbyTarget::connect`], keeping the certificates each new
    /// connection's standby showed in `shown`.
    fn connect_showing(
        &self,
        shown: Arc<Mutex<Option<Vec<CertificateDer<'static>>>>>,
    ) -> crate::standby::Connect {
        let t = self.clone();
        Box::new(move || {
            let cfg = standby_client_config(&t)?;
            let name = ServerName::try_from(t.name.clone())
                .map_err(|e| format!("--standby-name {}: {e}", t.name))?;
            let addr = t
                .addr
                .to_socket_addrs()
                .map_err(|e| format!("{}: {e}", t.addr))?
                .next()
                .ok_or_else(|| format!("{}: no address", t.addr))?;
            let tcp = TcpStream::connect_timeout(&addr, STANDBY_TIMEOUT / 10)
                .map_err(|e| format!("{}: {e}", t.addr))?;
            let io = |e: std::io::Error| format!("{}: {e}", t.addr);
            tcp.set_read_timeout(Some(STANDBY_TIMEOUT)).map_err(io)?;
            tcp.set_write_timeout(Some(STANDBY_TIMEOUT)).map_err(io)?;
            let _ = tcp.set_nodelay(true);
            let conn = ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
            let mut s = StreamOwned::new(conn, tcp);
            while s.conn.is_handshaking() {
                s.conn
                    .complete_io(&mut s.sock)
                    .map_err(|e| format!("{}: handshake: {e}", t.addr))?;
            }
            let chain = s
                .conn
                .peer_certificates()
                .map(|c| c.iter().map(|c| c.clone().into_owned()).collect());
            *shown.lock().unwrap_or_else(PoisonError::into_inner) = chain;
            Ok(Box::new(s) as Box<dyn crate::standby::Conn>)
        })
    }
}

/// The primary's side of a connection to its standby: the standby's
/// certificate must chain to the CA and, with CRLs, not be revoked (a stale
/// CRL is an error: the store's keys go over this connection).
fn standby_client_config(t: &StandbyTarget) -> Result<Arc<ClientConfig>, String> {
    let verifier = standby_verifier(t)?;
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&tls13_only())
        .map_err(|e| e.to_string())?
        .with_webpki_verifier(verifier)
        .with_client_auth_cert(load_certs(&t.cert)?, load_key(&t.key)?)
        .map_err(|e| format!("client certificate: {e}"))?;
    Ok(Arc::new(cfg))
}

/// How the standby's certificate is checked: against the CA and, with
/// CRLs, for revocation.
fn standby_verifier(
    t: &StandbyTarget,
) -> Result<Arc<rustls::client::WebPkiServerVerifier>, String> {
    let roots = Arc::new(roots(&t.ca)?);
    let mut b = rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider());
    if let Some(crl) = &t.crl {
        b = b.with_crls(load_crls(crl)?).enforce_revocation_expiration();
    }
    b.build().map_err(|e| format!("standby verifier: {e}"))
}

impl Default for IngestConfig {
    fn default() -> Self {
        IngestConfig {
            require_auth: true,
            rate: 1000,
            host_bytes_per_day: 1 << 30,
            min_free_bytes: 512 * MIB,
            max_conns: 256,
            max_conns_per_host: 8,
            max_rejects: 100,
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(300),
            checkpoint_every: 1000,
            checkpoint_interval: Duration::from_secs(60),
            reload_interval: Duration::from_secs(5),
            cert_recheck: Duration::from_secs(60),
            max_cert_validity: Some(Duration::from_secs(7 * 24 * 3600)),
            standby: None,
        }
    }
}

impl IngestConfig {
    /// The `mnz-ingest serve` options (with a value) that set the config.
    pub const OPTIONS: &'static [&'static str] = &[
        "rate",
        "host-mb-per-day",
        "min-free-mb",
        "max-conns",
        "max-conns-per-host",
        "max-rejects",
        "idle-timeout",
        "checkpoint-every",
        "checkpoint-interval",
        "reload-interval",
        "cert-recheck",
        "max-cert-days",
        "standby",
        "standby-name",
        "standby-cert",
        "standby-key",
    ];
    /// The switches that set the config.
    pub const SWITCHES: &'static [&'static str] = &["allow-unregistered"];

    /// The config `mnz-ingest serve` runs with: defaults, overridden by
    /// command-line options.
    pub fn from_args(a: &crate::cli::Args) -> Result<IngestConfig, String> {
        let num = |n: &str| a.u64_opt(n);
        let secs = |n: &str, d: Duration, min: u64| -> Result<Duration, String> {
            Ok(num(n)?.map_or(d, |v| Duration::from_secs(v.max(min))))
        };
        let mib = |n: &str, d: u64| -> Result<u64, String> {
            num(n)?.map_or(Ok(d), |v| {
                v.checked_mul(MIB)
                    .ok_or_else(|| format!("--{n} is too large"))
            })
        };
        let d = IngestConfig::default();
        Ok(IngestConfig {
            require_auth: !a.flag("allow-unregistered"),
            rate: num("rate")?.unwrap_or(d.rate),
            host_bytes_per_day: mib("host-mb-per-day", d.host_bytes_per_day)?,
            min_free_bytes: mib("min-free-mb", d.min_free_bytes)?,
            max_conns: num("max-conns")?.map_or(d.max_conns, |v| v as usize),
            max_conns_per_host: num("max-conns-per-host")?
                .map_or(d.max_conns_per_host, |v| v as usize)
                .max(1),
            max_rejects: num("max-rejects")?.unwrap_or(d.max_rejects).max(1),
            idle_timeout: secs("idle-timeout", d.idle_timeout, 0)?,
            checkpoint_every: num("checkpoint-every")?.unwrap_or(d.checkpoint_every),
            checkpoint_interval: secs("checkpoint-interval", d.checkpoint_interval, 0)?,
            reload_interval: secs("reload-interval", d.reload_interval, 1)?,
            cert_recheck: secs("cert-recheck", d.cert_recheck, 1)?,
            max_cert_validity: match num("max-cert-days")? {
                None => d.max_cert_validity,
                Some(0) => None,
                Some(days) => Some(Duration::from_secs(
                    days.checked_mul(86_400)
                        .ok_or("--max-cert-days is too large")?,
                )),
            },
            standby: match a.get("standby") {
                Some(addr) => Some(StandbyTarget {
                    addr: addr.into(),
                    name: a.req("standby-name")?.into(),
                    ca: a.req("ca")?.into(),
                    cert: a.req("standby-cert")?.into(),
                    key: a.req("standby-key")?.into(),
                    crl: a.get("crl").map(Into::into),
                }),
                None if ["standby-name", "standby-cert", "standby-key"]
                    .iter()
                    .any(|n| a.get(n).is_some()) =>
                {
                    return Err(
                        "--standby-name, --standby-cert and --standby-key go with --standby".into(),
                    )
                }
                None => None,
            },
            ..d
        })
    }
}

struct Job {
    line: String,
    peer: Arc<CertificateDer<'static>>,
    /// the answer, and how many bytes the log grew by
    reply: mpsc::Sender<(Reply, u64)>,
    conn: Arc<Conn>,
}

/// What a connection shares with the writer.
#[derive(Default)]
struct Conn {
    /// set once a line of this connection is not stored, and when the
    /// connection ends: the lines it sent after that one are not stored
    /// either, since storing them first would turn that line, sent again,
    /// into a step back (a "replay")
    failed: AtomicBool,
    /// its lines rejected (each a record in the log): once there are
    /// `max_rejects`, no more of its lines are stored, however many it sent
    /// ahead of their answers
    rejects: AtomicU64,
}

/// Work for the single writer: an event from a client, or an admin command.
enum Work {
    Event(Job),
    Admin(
        crate::admin::AdminRequest,
        mpsc::Sender<crate::admin::AdminReply>,
    ),
    /// something else to do with the store, between events (a join, the
    /// check before a renewal)
    Call(StoreCall),
}

/// Something to do with the store; given a way to copy it to the standby.
type StoreCall = Box<dyn FnOnce(&mut Store, &dyn Fn() -> Result<(), String>) + Send>;

/// Run `f` on the store in the writer, and wait for its answer. With a
/// standby, only once the standby has what came before, and its answer only
/// once the standby has what it did.
fn on_store<T: Send + 'static>(
    jobs: &mpsc::Sender<Work>,
    f: impl FnOnce(&mut Store) -> T + Send + 'static,
) -> Result<T, String> {
    let (tx, rx) = mpsc::channel();
    jobs.send(Work::Call(Box::new(
        move |s: &mut Store, copy: &dyn Fn() -> Result<(), String>| {
            let r = copy().map(|_| f(s)).and_then(|v| copy().map(|_| v));
            let _ = tx.send(r);
        },
    )))
    .map_err(|_| "ledger writer stopped")?;
    rx.recv().map_err(|_| "ledger writer stopped".to_string())?
}

/// The standby copy, as the writer keeps it. While it fails, the writer
/// takes nothing and signs nothing; it tries again at most every
/// [`COPY_RETRY`].
struct Copy {
    mirror: crate::standby::Mirror,
    /// since when, and why, copying fails
    down: Option<(Instant, String)>,
    /// for the log
    notes: Vec<String>,
}

const COPY_RETRY: Duration = Duration::from_secs(1);

impl Copy {
    fn new(mirror: crate::standby::Mirror) -> Arc<Mutex<Copy>> {
        Arc::new(Mutex::new(Copy {
            mirror,
            down: None,
            notes: Vec::new(),
        }))
    }

    /// Copy what changed, and `extra` (see [`crate::standby::Mirror::sync_with`]).
    fn sync_with(&mut self, extra: &[(&str, &[u8])]) -> Result<(), String> {
        if let Some((at, e)) = &self.down {
            if at.elapsed() < COPY_RETRY {
                return Err(e.clone());
            }
        }
        match self.mirror.sync_with(extra) {
            Ok(_) => {
                if self.down.take().is_some() {
                    self.notes
                        .push("STANDBY: copied again; taking events again".into());
                }
                Ok(())
            }
            Err(e) => {
                let e = format!("not copied to the standby: {e}");
                if self.down.is_none() {
                    self.notes.push(format!(
                        "STANDBY COPY FAILED, taking no events and signing nothing until it works again: {e}"
                    ));
                }
                self.down = Some((Instant::now(), e.clone()));
                Err(e)
            }
        }
    }
}

fn lock_copy(c: &Mutex<Copy>) -> MutexGuard<'_, Copy> {
    c.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A store to serve ([`serve_with`]), with its standby copy if it has one.
pub struct Serving {
    store: Store,
    copy: Option<Arc<Mutex<Copy>>>,
}

impl From<Store> for Serving {
    fn from(store: Store) -> Self {
        Serving { store, copy: None }
    }
}

/// Open the store in `dir` for [`serve_with`]. With a standby, every
/// checkpoint is copied to it before it is written here from the start,
/// including one that opening signs itself (finishing a key rotation): if
/// the standby cannot be reached then, nothing is signed and this fails.
pub fn open_serving(dir: &Path, cfg: &IngestConfig) -> Result<Serving, String> {
    let Some(t) = &cfg.standby else {
        return Ok(Store::open(dir, true)?.into());
    };
    let copy = Copy::new(t.mirror(dir));
    let c = copy.clone();
    let store = Store::open_publishing(dir, Box::new(move |l| lock_copy(&c).sync_with(l)))?;
    Ok(Serving {
        store,
        copy: Some(copy),
    })
}

/// Whether the writer should sign a checkpoint now: `since` events arrived
/// since the last one, `elapsed` time passed, `closing` at shutdown.
fn checkpoint_due(cfg: &IngestConfig, since: u64, elapsed: Duration, closing: bool) -> bool {
    if since == 0 {
        return false;
    }
    let by_count = cfg.checkpoint_every > 0 && since >= cfg.checkpoint_every;
    let by_time = !cfg.checkpoint_interval.is_zero() && elapsed >= cfg.checkpoint_interval;
    by_count || by_time || closing
}

/// Most events written as one batch, with one disk sync for all of them.
const MAX_BATCH: usize = 256;

/// Events of the open batch, each waiting for its answer.
type Pending = Vec<(
    mpsc::Sender<(Reply, u64)>,
    Result<Outcome, String>,
    u64,
    Arc<Conn>,
)>;

/// The single writer: owns the store, applies jobs in arrival order, signs
/// checkpoints on count or time. The events waiting when it looks are
/// written as one batch and made durable with one sync; only then are their
/// senders told what became of them.
fn writer(
    mut store: Store,
    jobs: mpsc::Receiver<Work>,
    cfg: IngestConfig,
    copy: Option<Arc<Mutex<Copy>>>,
    log: impl Fn(&str),
) {
    for m in store.decoy_notes() {
        log(&format!("WARNING: {m}"));
    }
    for a in store.take_alerts() {
        log(&a);
    }
    if let Some(c) = &copy {
        // a checkpoint is on the standby before it is here
        let c = c.clone();
        store.set_before_publishing(Some(Box::new(move |lines| lock_copy(&c).sync_with(lines))));
    }
    let sync = || {
        copy.as_ref()
            .map_or(Ok(()), |c| lock_copy(c).sync_with(&[]))
    };
    // while copying fails: why (tried again at most every COPY_RETRY)
    let fenced = || {
        copy.as_ref()
            .filter(|c| lock_copy(c).down.is_some())
            .and_then(|_| sync().err())
    };
    let notes = || {
        copy.as_ref()
            .map_or(Vec::new(), |c| std::mem::take(&mut lock_copy(c).notes))
    };
    if copy.is_some() {
        if sync().is_ok() {
            log("standby: copy up to date");
        }
        for n in notes() {
            log(&n);
        }
    }
    let mut disk_low = false;
    let mut since = 0u64;
    let mut last_cp = Instant::now();
    let tick = if cfg.checkpoint_interval.is_zero() {
        Duration::from_secs(3600)
    } else {
        cfg.checkpoint_interval.min(Duration::from_secs(1))
    };
    // what other programs add (cosignatures, anchors) is copied too
    let tick = if copy.is_some() {
        tick.min(COPY_RETRY)
    } else {
        tick
    };
    loop {
        let first = jobs.recv_timeout(tick);
        let closing = matches!(first, Err(mpsc::RecvTimeoutError::Disconnected));
        let mut work: Vec<Work> = first.into_iter().collect();
        while work.len() < MAX_BATCH {
            match jobs.try_recv() {
                Ok(w) => work.push(w),
                Err(_) => break,
            }
        }
        let idle = work.is_empty();
        let mut pending = Pending::new();
        for w in work {
            match w {
                Work::Admin(req, reply) => {
                    // the events before it are on disk first
                    since += commit(&mut store, &mut pending, &sync, &log);
                    let r = match fenced() {
                        Some(e) => crate::admin::AdminReply {
                            ok: false,
                            message: format!("refused: {e}"),
                            output: None,
                        },
                        None => {
                            let r = crate::admin::apply(&mut store, &req);
                            match sync() {
                                Ok(()) => r,
                                Err(e) => crate::admin::AdminReply {
                                    ok: false,
                                    message: format!(
                                        "{}\ndone here, but {e}: it is copied once the standby works again",
                                        r.message
                                    ),
                                    output: r.output,
                                },
                            }
                        }
                    };
                    log(&format!(
                        "admin {}: {}",
                        if r.ok { "done" } else { "REFUSED" },
                        r.message.lines().next().unwrap_or("")
                    ));
                    let _ = reply.send(r);
                }
                Work::Call(f) => {
                    since += commit(&mut store, &mut pending, &sync, &log);
                    f(&mut store, &sync);
                }
                Work::Event(j) => {
                    if pending.is_empty() && store.begin_batch().is_err() {
                        // a failed batch whose store could not be opened again
                        if let Err(e) = store.reopen() {
                            log(&format!("STORAGE ERROR: opening the store again: {e}"));
                        }
                        let _ = store.begin_batch();
                    }
                    let peer = &*j.peer;
                    let check = |s: &Submission| cert_allows(peer, &s.tenant_id, &s.host_id);
                    let free = crate::fsutil::free_bytes(store.dir()).unwrap_or(u64::MAX);
                    let low = free < cfg.min_free_bytes;
                    if low != disk_low {
                        disk_low = low;
                        log(&if low {
                            format!(
                                "DISK NEARLY FULL: {} MiB free, taking no events below {} MiB (--min-free-mb)",
                                free / MIB,
                                cfg.min_free_bytes / MIB
                            )
                        } else {
                            format!("DISK: {} MiB free, taking events again", free / MIB)
                        });
                    }
                    let before = store.stored_bytes();
                    let out = if j.conn.failed.load(Ordering::SeqCst) {
                        Err("an earlier line on this connection was not stored: \
                             send again from that one"
                            .to_string())
                    } else if j.conn.rejects.load(Ordering::SeqCst) >= cfg.max_rejects {
                        Err(format!(
                            "{} lines on this connection were rejected (--max-rejects)",
                            cfg.max_rejects
                        ))
                    } else if let Some(e) = fenced() {
                        Err(format!("{e}; send again later"))
                    } else if low {
                        Err("the server's disk is nearly full".to_string())
                    } else {
                        store.submit_with(&j.line, cfg.require_auth, &check)
                    };
                    if out.is_err() {
                        j.conn.failed.store(true, Ordering::SeqCst);
                    }
                    if let Ok(Outcome::Rejected(r)) = &out {
                        j.conn.rejects.fetch_add(1, Ordering::SeqCst);
                        log(&format!("rejected: {r}"));
                    }
                    for a in store.take_alerts() {
                        log(&a);
                    }
                    let grown = store.stored_bytes().saturating_sub(before);
                    pending.push((j.reply, out, grown, j.conn));
                }
            }
        }
        since += commit(&mut store, &mut pending, &sync, &log);
        if checkpoint_due(&cfg, since, last_cp.elapsed(), closing) {
            match store.checkpoint() {
                Ok(c) => log(&format!(
                    "checkpoint {} (size {})",
                    c.checkpoint.counter, c.checkpoint.size
                )),
                Err(e) => log(&format!("CHECKPOINT ERROR: {e}")),
            }
            since = 0;
            last_cp = Instant::now();
        }
        if idle {
            let _ = sync();
        }
        for n in notes() {
            log(&n);
        }
        if closing {
            return;
        }
    }
}

/// Make the open batch durable, then answer its senders. If that fails,
/// nothing of it is kept and every sender is told to send again (an
/// "error" answer); the store is opened again from its files. Returns how
/// many events were accepted.
fn commit(
    store: &mut Store,
    pending: &mut Pending,
    copy: &dyn Fn() -> Result<(), String>,
    log: &impl Fn(&str),
) -> u64 {
    if pending.is_empty() {
        return 0;
    }
    let done = store.commit_batch();
    // the standby has them before anyone is told
    let copied = match &done {
        Ok(()) => copy(),
        Err(_) => Ok(()),
    };
    let mut accepted = 0;
    for (reply, out, grown, conn) in pending.drain(..) {
        let (out, grown) = match (&done, &copied) {
            (Ok(()), Ok(())) => (out, grown),
            (Err(e), _) => {
                conn.failed.store(true, Ordering::SeqCst);
                (Err(e.clone()), 0)
            }
            (Ok(()), Err(e)) if out.is_ok() => {
                conn.failed.store(true, Ordering::SeqCst);
                (Err(format!("stored here, but {e}: send again")), grown)
            }
            (Ok(()), Err(_)) => (out, grown),
        };
        match &out {
            Ok(Outcome::Accepted { .. }) => accepted += 1,
            Err(e)
                if done.is_ok()
                    && !e.contains("disk is nearly full")
                    && !e.contains("an earlier line on this connection")
                    && !e.contains("--max-rejects")
                    && !e.contains("to the standby") =>
            {
                log(&format!("STORAGE ERROR: {e}"))
            }
            _ => {}
        }
        let _ = reply.send((Reply::from_outcome(out), grown));
    }
    if let Err(e) = done {
        log(&format!(
            "STORAGE ERROR: {e}; none of the batch was kept, its senders send again"
        ));
        match store.reopen() {
            Ok(()) => log("store opened again"),
            Err(e) => log(&format!("STORAGE ERROR: opening the store again: {e}")),
        }
    }
    accepted
}

/// Token bucket: `rate` lines per second, bursts up to one second's worth
/// (`rate` 0 = unlimited).
struct Bucket {
    rate: u64,
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn new(rate: u64, now: Instant) -> Self {
        Bucket {
            rate,
            tokens: rate as f64,
            at: now,
        }
    }

    /// Take one token at `now`; returns how long the caller must wait first.
    fn take(&mut self, now: Instant) -> Duration {
        if self.rate == 0 {
            return Duration::ZERO;
        }
        let rate = self.rate as f64;
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate).min(rate);
        self.at = self.at.max(now); // later than now while others wait
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return Duration::ZERO;
        }
        // wait until one whole token has built up, and spend it; behind any
        // other connection of this host that is already waiting
        let behind = self.at.saturating_duration_since(now);
        let wait = behind + Duration::from_secs_f64((1.0 - self.tokens) / rate);
        self.tokens = 0.0;
        self.at = now + wait;
        wait
    }
}

const DAY: f64 = 86_400.0;

/// Bytes the log may still grow by for a host (refusals are logged too):
/// `per_day` at most, refilled evenly over the day. A line is charged its
/// length when it is read, and what it really cost once it is stored, so
/// the lines a connection has sent ahead may overdraw it by what their
/// records add; the next line waits until that is made up for.
struct Quota {
    per_day: u64,
    left: f64,
    at: Instant,
}

impl Quota {
    fn new(per_day: u64, now: Instant) -> Self {
        Quota {
            per_day,
            left: per_day as f64,
            at: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let passed = now.saturating_duration_since(self.at).as_secs_f64();
        let full = self.per_day as f64;
        self.left = (self.left + passed * full / DAY).min(full);
        self.at = self.at.max(now);
    }

    /// Whether anything is left, or after how many seconds to ask again.
    fn check(&mut self, now: Instant) -> Result<(), u64> {
        if self.per_day == 0 {
            return Ok(());
        }
        self.refill(now);
        if self.left <= 0.0 {
            let wait = (1.0 - self.left) * DAY / self.per_day as f64;
            return Err(wait.ceil() as u64);
        }
        Ok(())
    }

    fn spend(&mut self, bytes: u64) {
        if self.per_day > 0 {
            self.left -= bytes as f64;
        }
    }

    /// A line charged `reserved` when it was read cost `used`.
    fn settle(&mut self, reserved: u64, used: u64) {
        if self.per_day > 0 {
            self.left += reserved as f64 - used as f64;
        }
    }

    /// Nothing used: forgetting this host changes nothing.
    fn is_full(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.left >= self.per_day as f64
    }
}

/// What each connected host is using, shared by all connections.
#[derive(Default)]
struct Hosts(Mutex<HashMap<String, HostUse>>);

struct HostUse {
    conns: usize,
    bucket: Bucket,
    quota: Quota,
}

/// One connection's place among its host's; given back on drop.
struct HostSlot {
    hosts: Arc<Hosts>,
    name: String,
}

impl Hosts {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, HostUse>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count a new connection from `name`, unless it has as many as a host
    /// may have, or all hosts together do.
    fn enter(self: &Arc<Self>, name: &str, cfg: &IngestConfig) -> Result<HostSlot, String> {
        let (max, rate) = (cfg.max_conns_per_host, cfg.rate);
        let now = Instant::now();
        let mut m = self.lock();
        // a host that left is forgotten only once its bucket and its quota
        // would be full again, so reconnecting does not buy a new burst
        m.retain(|_, h| {
            h.conns > 0 || now < h.bucket.at + Duration::from_secs(1) || !h.quota.is_full(now)
        });
        if m.values().map(|h| h.conns).sum::<usize>() >= cfg.max_conns {
            return Err(format!("the server has {} connections open", cfg.max_conns));
        }
        let h = m.entry(name.into()).or_insert_with(|| HostUse {
            conns: 0,
            bucket: Bucket::new(rate, now),
            quota: Quota::new(cfg.host_bytes_per_day, now),
        });
        if h.conns >= max {
            return Err(format!("{name} already has {max} connections open"));
        }
        h.conns += 1;
        Ok(HostSlot {
            hosts: self.clone(),
            name: name.into(),
        })
    }
}

impl HostSlot {
    /// Take one line from the host's rate; returns how long to wait first.
    fn take(&self) -> Duration {
        let mut m = self.hosts.lock();
        m.get_mut(&self.name)
            .map_or(Duration::ZERO, |h| h.bucket.take(Instant::now()))
    }

    /// Charge a line's length to the host's daily quota when it is read.
    fn spend(&self, bytes: u64) {
        if let Some(h) = self.hosts.lock().get_mut(&self.name) {
            h.quota.spend(bytes);
        }
    }

    /// Once it is stored: charge what the log grew by instead.
    fn settle(&self, reserved: u64, used: u64) {
        if let Some(h) = self.hosts.lock().get_mut(&self.name) {
            h.quota.settle(reserved, used);
        }
    }

    /// Whether the host has any of its daily quota left.
    fn check_quota(&self) -> Result<(), String> {
        let mut m = self.hosts.lock();
        let Some(h) = m.get_mut(&self.name) else {
            return Ok(());
        };
        let per_day = h.quota.per_day;
        h.quota.check(Instant::now()).map_err(|s| {
            format!(
                "{} has used its {per_day} bytes a day (--host-mb-per-day); try again in {s} s",
                self.name
            )
        })
    }
}

impl Drop for HostSlot {
    fn drop(&mut self) {
        if let Some(h) = self.hosts.lock().get_mut(&self.name) {
            h.conns -= 1;
        }
    }
}

/// Connections that have not shown a certificate yet, per address. They are
/// counted apart from the hosts', so strangers cannot take a host's place.
#[derive(Default)]
struct Waiting(Mutex<HashMap<IpAddr, usize>>);

struct WaitingSlot {
    waiting: Arc<Waiting>,
    ip: IpAddr,
}

impl Waiting {
    fn lock(&self) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// At most `max` in all, and a quarter of that from one address.
    fn enter(self: &Arc<Self>, ip: IpAddr, max: usize) -> Result<WaitingSlot, String> {
        // one IPv6 customer has a whole /64
        let ip = match ip.to_canonical() {
            IpAddr::V6(a) => IpAddr::V6((a.to_bits() >> 64 << 64).into()),
            v4 => v4,
        };
        let mut m = self.lock();
        let here = m.get(&ip).copied().unwrap_or(0);
        if here >= max.div_ceil(4) || m.values().sum::<usize>() >= max {
            return Err(format!("refused, {here} connections waiting from {ip}"));
        }
        m.insert(ip, here + 1);
        Ok(WaitingSlot {
            waiting: self.clone(),
            ip,
        })
    }
}

impl Drop for WaitingSlot {
    fn drop(&mut self) {
        let mut m = self.waiting.lock();
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

/// The names a client certificate speaks for, as one key.
fn cert_names(cert: &CertificateDer<'_>) -> Result<String, String> {
    let ee =
        webpki::EndEntityCert::try_from(cert).map_err(|e| format!("client certificate: {e:?}"))?;
    let mut names: Vec<String> = ee.valid_dns_names().map(str::to_ascii_lowercase).collect();
    names.sort();
    names.dedup();
    Ok(names.join(","))
}

fn write_reply(w: &mut impl Write, reply: &Reply) -> Result<(), String> {
    let text = serde_json::to_string(reply).map_err(|e| e.to_string())?;
    w.write_all(text.as_bytes())
        .and_then(|_| w.write_all(b"\n"))
        .and_then(|_| w.flush())
        .map_err(|e| e.to_string())
}

/// Tell the client why its connection is being closed. Not "rejected": the
/// event it sent has not been looked at, and must not be given up.
/// Refuse a connection just after its handshake: take its first line
/// first (bounded, within the handshake timeout), so the refusal is its
/// answer. Closing with that line unread could reset the connection and
/// lose the reason.
fn refuse(s: &mut StreamOwned<ServerConnection, Timed>, why: String) -> Result<(), String> {
    // briefly: a refused peer holds nothing for long
    s.sock.restart(REFUSE_WAIT);
    let _ = read_line_bounded(&mut BufReader::new(&mut *s), MAX_LINE);
    s.sock.restart(REFUSE_WAIT);
    hang_up(s, why)
}

/// How long a refused connection is waited on, for its first line and then
/// for the refusal to go out.
const REFUSE_WAIT: Duration = Duration::from_secs(1);

fn hang_up(w: &mut impl Write, why: String) -> Result<(), String> {
    let closed = Reply {
        result: "closed".into(),
        reason: Some(why.clone()),
        gap: None,
        cert: None,
    };
    let _ = write_reply(w, &closed);
    Err(format!("closed: {why}"))
}

pub(crate) type SharedTls = Arc<RwLock<Arc<TlsState>>>;

pub(crate) fn current(tls: &SharedTls) -> Arc<TlsState> {
    match tls.read() {
        Ok(g) => g.clone(),
        Err(p) => p.into_inner().clone(),
    }
}

#[allow(clippy::too_many_arguments)] // one connection's whole context
fn handle(
    tcp: TcpStream,
    waiting: WaitingSlot,
    tls: SharedTls,
    jobs: mpsc::Sender<Work>,
    hosts: &Arc<Hosts>,
    cfg: &IngestConfig,
    issuer: Option<&CertIssuer>,
    log: &dyn Fn(&str),
) -> Result<(), String> {
    // answers go out as they are ready, not held for the next (Nagle):
    // a client sending ahead waits on each of them
    let _ = tcp.set_nodelay(true);
    let tcp = Timed::new(tcp, cfg.handshake_timeout);
    let at_start = current(&tls);
    let mut checked = (at_start.generation, Instant::now());
    let conn = ServerConnection::new(at_start.config.clone()).map_err(|e| e.to_string())?;
    drop(at_start);
    let mut s = StreamOwned::new(conn, tcp);
    while s.conn.is_handshaking() {
        s.conn
            .complete_io(&mut s.sock)
            .map_err(|e| format!("handshake: {e}"))?;
    }
    let chain: Vec<CertificateDer<'static>> = s
        .conn
        .peer_certificates()
        .ok_or("no client certificate")?
        .iter()
        .map(|c| c.clone().into_owned())
        .collect();
    let peer = Arc::new(chain.first().ok_or("no client certificate")?.clone());
    if let Some(max) = cfg.max_cert_validity {
        if let Err(e) = lifetime_ok(&*current(&tls).lifetime, &chain, UnixTime::now(), max) {
            return refuse(&mut s, e);
        }
    }
    let names = cert_names(&peer)?;
    // a certificate this server issued works only while it is current;
    // checked before the host's connection slots are counted, so a refused
    // one takes none of them
    if let Err(e) = check_issued(&peer, &jobs, true) {
        return refuse(&mut s, e);
    }
    let slot = match hosts.enter(&names, cfg) {
        Ok(slot) => slot,
        Err(e) => return refuse(&mut s, e),
    };
    log(&format!(
        "connected: {names} (certificate serial {})",
        crate::issuer::serial_of(&peer).unwrap_or_else(|_| "?".into())
    ));
    drop(waiting);
    s.sock.idle(cfg.idle_timeout).map_err(|e| e.to_string())?;
    let mut r = BufReader::new(s);
    let mut ahead = Ahead::new(&slot);
    let mut rejects = 0u64;
    let mut renewed = false;
    loop {
        // answer the oldest line, unless another can be read at once and
        // stored with it
        if ahead.answer_first(!r.buffer().is_empty()) {
            ahead.answer(r.get_mut(), &mut rejects, cfg)?;
            continue;
        }
        let line = match read_line_bounded(&mut r, MAX_LINE) {
            Ok(Some(l)) => l,
            Ok(None) => {
                // the client stopped sending; its answers may still be read
                let _ = ahead.drain(r.get_mut(), &mut rejects, cfg);
                return Ok(());
            }
            Err(e) => return Err(e.to_string()),
        };
        if line.trim().is_empty() {
            continue;
        }
        // a certificate revoked (new CRL) or expired since the handshake is
        // cut off before its next line reaches the log
        let now_tls = current(&tls);
        if now_tls.generation != checked.0 || checked.1.elapsed() >= cfg.cert_recheck {
            if let Err(e) = still_valid(&*now_tls.verifier, &chain) {
                ahead.drain(r.get_mut(), &mut rejects, cfg)?;
                let why = format!("client certificate no longer valid: {e}");
                return hang_up(r.get_mut(), why);
            }
            if let Err(e) = check_issued(&peer, &jobs, false) {
                ahead.drain(r.get_mut(), &mut rejects, cfg)?;
                return hang_up(r.get_mut(), e);
            }
            checked = (now_tls.generation, Instant::now());
        }
        drop(now_tls);
        if let Err(e) = slot.check_quota() {
            ahead.drain(r.get_mut(), &mut rejects, cfg)?;
            return hang_up(r.get_mut(), e);
        }
        // slow the sender down instead of dropping its events (no-op when
        // a token is available)
        std::thread::sleep(slot.take());
        if let Ok(req) = serde_json::from_str::<RenewRequest>(&line) {
            // answered in turn, after the lines before it
            ahead.drain(r.get_mut(), &mut rejects, cfg)?;
            let reply = match renew(&req, &peer, issuer, &jobs, renewed) {
                Ok((name, pem)) => {
                    renewed = true;
                    log(&format!("renewed the certificate of {name}"));
                    Reply {
                        result: "renewed".into(),
                        reason: None,
                        gap: None,
                        cert: Some(pem),
                    }
                }
                Err(e) => {
                    log(&format!("renewal refused: {}", printable(&e)));
                    rejects += 1;
                    Reply {
                        result: "rejected".into(),
                        reason: Some(e),
                        gap: None,
                        cert: None,
                    }
                }
            };
            write_reply(r.get_mut(), &reply)?;
            if rejects >= cfg.max_rejects {
                return Err(format!("closed after {rejects} rejected lines"));
            }
            continue;
        }
        let len = line.len();
        let (tx, rx) = mpsc::channel();
        jobs.send(Work::Event(Job {
            line,
            peer: peer.clone(),
            reply: tx,
            conn: ahead.conn.clone(),
        }))
        .map_err(|_| "ledger writer stopped")?;
        slot.spend(len as u64);
        ahead.bytes += len;
        ahead.waiting.push_back((rx, len));
    }
}

/// Most bytes of a connection's lines waiting for their answers. A client
/// may send ahead without waiting for each answer (pipelining); what has
/// arrived is stored as one batch, and a connection still holds little more
/// memory than one line's worth.
const AHEAD_BYTES: usize = 256 * 1024;
/// Most lines of a connection waiting for their answers (one batch's worth,
/// and the most `mnz-send --window` sends ahead), however short they are.
const AHEAD_LINES: usize = MAX_BATCH;

/// One connection's lines sent to the writer, oldest first. Dropped, it
/// stops the writer storing those not stored yet and charges the host for
/// those that were, answered or not.
struct Ahead<'a> {
    slot: &'a HostSlot,
    waiting: VecDeque<(mpsc::Receiver<(Reply, u64)>, usize)>,
    bytes: usize,
    conn: Arc<Conn>,
}

impl Drop for Ahead<'_> {
    fn drop(&mut self) {
        self.conn.failed.store(true, Ordering::SeqCst);
        for (rx, len) in self.waiting.drain(..) {
            if let Ok((_, grown)) = rx.recv() {
                self.slot.settle(len as u64, grown);
            }
        }
    }
}

impl<'a> Ahead<'a> {
    fn new(slot: &'a HostSlot) -> Self {
        Ahead {
            slot,
            waiting: VecDeque::new(),
            bytes: 0,
            conn: Arc::default(),
        }
    }

    /// Whether to answer the oldest line before reading another: when no
    /// more has arrived (`more`: read without waiting on the network), or
    /// enough is waiting.
    fn answer_first(&self, more: bool) -> bool {
        !self.waiting.is_empty()
            && (self.bytes >= AHEAD_BYTES || self.waiting.len() >= AHEAD_LINES || !more)
    }

    /// Wait for the oldest line's answer and send it. A line that could not
    /// be stored ends the connection: the lines after it are not stored
    /// either, and the client sends them again from that one.
    fn answer(
        &mut self,
        w: &mut impl Write,
        rejects: &mut u64,
        cfg: &IngestConfig,
    ) -> Result<(), String> {
        let Some((rx, len)) = self.waiting.pop_front() else {
            return Ok(());
        };
        self.bytes -= len;
        let (reply, grown) = rx.recv().map_err(|_| "ledger writer stopped")?;
        self.slot.settle(len as u64, grown);
        write_reply(w, &reply)?;
        match reply.result.as_str() {
            "rejected" => {
                *rejects += 1;
                if *rejects >= cfg.max_rejects {
                    return Err(format!("closed after {rejects} rejected lines"));
                }
            }
            "error" => {
                return Err(format!(
                    "closed after a line that was not stored: {}",
                    printable(reply.reason.as_deref().unwrap_or(""))
                ))
            }
            _ => {}
        }
        Ok(())
    }

    /// Answer every line waiting.
    fn drain(
        &mut self,
        w: &mut impl Write,
        rejects: &mut u64,
        cfg: &IngestConfig,
    ) -> Result<(), String> {
        while !self.waiting.is_empty() {
            self.answer(w, rejects, cfg)?;
        }
        Ok(())
    }
}

/// A connected host's renewal: a certificate for the name its current one
/// carries, if the host is still enrolled. Returns the name and the new
/// certificate chain.
fn renew(
    req: &RenewRequest,
    peer: &CertificateDer<'_>,
    issuer: Option<&CertIssuer>,
    jobs: &mpsc::Sender<Work>,
    renewed: bool,
) -> Result<(String, String), String> {
    let issuer = issuer.ok_or("this server does not issue certificates")?;
    if req.op != "renew" {
        return Err(format!("unknown request '{}'", req.op));
    }
    if renewed {
        return Err("one renewal per connection: connect again with the new certificate".into());
    }
    let key: [u8; 65] = hex_exact("tls_key", &req.tls_key)?;
    check_proof(
        &key,
        RENEW_CONTEXT,
        &[&req.tls_key],
        &hex_proof(&req.proof)?,
    )?;
    let name = cert_names(peer)?;
    identity_of(&name).ok_or_else(|| format!("'{name}' is not one HOST.TENANT.mnz name"))?;
    // made first, never sent unless the old one may renew
    let pem = issuer.issue(&name, &key)?;
    let new = crate::issuer::pem_serial(&pem)?;
    let leaf = peer.clone().into_owned();
    on_store(jobs, move |s| -> Result<(), String> {
        let (tenant, host, old) = ours(s, &leaf)?.ok_or(
            "only certificates this server issued are renewed: join with a token (mnz-agent join)",
        )?;
        let enrolment = s
            .enrolment(&tenant, &host)
            .ok_or_else(|| format!("host {tenant}/{host} is not enrolled (revoked?)"))?;
        crate::enroll::record_renewal(s.dir(), &tenant, &host, enrolment, &old, &new)
    })??;
    Ok((name, pem))
}

/// For a certificate from an intermediate this server has issued from (now
/// or before): its tenant, host and serial. `None` for one from elsewhere.
fn ours(s: &Store, leaf: &CertificateDer<'_>) -> Result<Option<(String, String, String)>, String> {
    let issuers = crate::enroll::issuers(s.dir())?;
    if !issuers.iter().any(|ca| crate::issuer::issued_by(leaf, ca)) {
        return Ok(None);
    }
    let name = cert_names(leaf)?;
    let (tenant, host) =
        identity_of(&name).ok_or_else(|| format!("'{name}' is not one HOST.TENANT.mnz name"))?;
    Ok(Some((tenant, host, crate::issuer::serial_of(leaf)?)))
}

/// A certificate this server issued works only while its host is enrolled,
/// in the enrolment it was issued in, and it has not been replaced twice
/// since. `first`: a new connection (the newest certificate is then in
/// use, and the one before no longer renews). Other certificates are left
/// to the CA checks.
fn check_issued(
    peer: &CertificateDer<'_>,
    jobs: &mpsc::Sender<Work>,
    first: bool,
) -> Result<(), String> {
    let leaf = peer.clone().into_owned();
    on_store(jobs, move |s| -> Result<(), String> {
        let Some((tenant, host, serial)) = ours(s, &leaf)? else {
            return Ok(());
        };
        let enrolment = s
            .enrolment(&tenant, &host)
            .ok_or_else(|| format!("host {tenant}/{host} is not enrolled (revoked?)"))?;
        match crate::enroll::standing(s.dir(), &tenant, &host, enrolment, &serial)? {
            crate::enroll::Standing::Gone => Err(crate::enroll::gone(&tenant, &host)),
            _ if first => crate::enroll::note_used(s.dir(), &tenant, &host, enrolment, &serial),
            _ => Ok(()),
        }
    })?
}

/// A join: check the request, issue the certificate, then (in the writer)
/// check and use up the token and enrol the agent key. Returns the name and
/// the certificate chain.
fn join_request(
    line: &str,
    store_dir: &Path,
    issuer: &CertIssuer,
    jobs: &mpsc::Sender<Work>,
) -> Result<(String, String), String> {
    let req: JoinRequest =
        serde_json::from_str(line).map_err(|e| format!("bad join request: {e}"))?;
    if req.op != "join" {
        return Err(format!("unknown request '{}'", req.op));
    }
    let name =
        identity_name(&req.tenant, &req.host).ok_or("the tenant and host must be DNS-safe")?;
    let secret: [u8; 32] = hex_exact("secret", &req.secret)?;
    // a wrong token is refused here, by reading the token file (replaced
    // atomically by the writer): before a signature is checked or made, and
    // without the writer, which strangers must not keep busy
    crate::enroll::check_token(store_dir, &secret, &req.tenant, &req.host, unix_now())?;
    let key: [u8; 65] = hex_exact("tls_key", &req.tls_key)?;
    check_proof(
        &key,
        JOIN_CONTEXT,
        &[&req.tenant, &req.host, &req.agent_key, &req.tls_key],
        &hex_proof(&req.proof)?,
    )?;
    // made before the token is used up, never sent unless the join succeeds
    let pem = issuer.issue(&name, &key)?;
    let serial = crate::issuer::pem_serial(&pem)?;
    let (t, h, a) = (req.tenant, req.host, req.agent_key);
    on_store(jobs, move |s| -> Result<(), String> {
        let now = unix_now();
        crate::enroll::check_token(s.dir(), &secret, &t, &h, now)?;
        // with a roster, its token was approved (a token made before the
        // roster was not)
        s.may_join(&t, &h, now)?;
        // used up first: a token never works twice, even if what follows fails
        crate::enroll::use_token(s.dir(), &secret, now)?;
        s.register_host(&t, &h, &a)?;
        // the certificate belongs to this enrolment, and works only in it
        let enrolment = s
            .enrolment(&t, &h)
            .ok_or("registered, but not enrolled: impossible")?;
        crate::enroll::record_issued(s.dir(), &t, &h, enrolment, &serial).map_err(|e| {
            format!("{t}/{h} is enrolled, but its certificate could not be recorded (revoke it and join again): {e}")
        })
    })??;
    Ok((name, pem))
}

/// The join listener's TLS: a server certificate only (hosts that join
/// have none yet), and the CA certificates after it, so the host can find
/// the one its token names. Read for each join, so it follows the files.
fn join_tls(files: &TlsFiles) -> Result<Arc<ServerConfig>, String> {
    let mut chain = load_certs(&files.cert)?;
    for c in load_certs(&files.ca)? {
        if !chain.contains(&c) {
            chain.push(c);
        }
    }
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&tls13_only())
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, load_key(&files.key)?)
        .map_err(|e| format!("server certificate: {e}"))?;
    Ok(Arc::new(cfg))
}

fn handle_join(
    tcp: TcpStream,
    files: &TlsFiles,
    store_dir: &Path,
    issuer: &CertIssuer,
    jobs: &mpsc::Sender<Work>,
    cfg: &IngestConfig,
) -> Result<String, String> {
    // one deadline for the whole exchange
    let tcp = Timed::new(tcp, cfg.handshake_timeout);
    let conn = ServerConnection::new(join_tls(files)?).map_err(|e| e.to_string())?;
    let mut s = StreamOwned::new(conn, tcp);
    while s.conn.is_handshaking() {
        s.conn
            .complete_io(&mut s.sock)
            .map_err(|e| format!("handshake: {e}"))?;
    }
    let mut r = BufReader::new(s);
    let line = read_line_bounded(&mut r, MAX_JOIN_LINE)
        .map_err(|e| e.to_string())?
        .ok_or("closed without a request")?;
    let res = join_request(&line, store_dir, issuer, jobs);
    let reply = match &res {
        Ok((_, pem)) => Reply {
            result: "joined".into(),
            reason: None,
            gap: None,
            cert: Some(pem.clone()),
        },
        Err(e) => Reply {
            result: "rejected".into(),
            reason: Some(e.clone()),
            gap: None,
            cert: None,
        },
    };
    let w = r.get_mut();
    write_reply(w, &reply)?;
    w.conn.send_close_notify();
    let _ = w.flush();
    res.map(|(name, _)| name)
}

fn join_loop(
    listener: TcpListener,
    files: TlsFiles,
    store_dir: PathBuf,
    issuer: Arc<CertIssuer>,
    jobs: mpsc::Sender<Work>,
    cfg: IngestConfig,
    log: Arc<dyn Fn(&str) + Send + Sync>,
) {
    let waiting = Arc::new(Waiting::default());
    for stream in listener.incoming() {
        let Ok(tcp) = stream else { continue };
        let Ok(peer_addr) = tcp.peer_addr() else {
            continue;
        };
        let slot = match waiting.enter(peer_addr.ip(), cfg.max_conns) {
            Ok(slot) => slot,
            Err(e) => {
                log(&format!("{peer_addr}: join: {e}"));
                continue;
            }
        };
        let (files, store_dir, issuer, jobs, cfg, log) = (
            files.clone(),
            store_dir.clone(),
            issuer.clone(),
            jobs.clone(),
            cfg.clone(),
            log.clone(),
        );
        std::thread::spawn(move || {
            let _slot = slot;
            match handle_join(tcp, &files, &store_dir, &issuer, &jobs, &cfg) {
                Ok(name) => log(&format!("{peer_addr}: joined: {name}")),
                Err(e) => log(&format!("{peer_addr}: join refused: {}", printable(&e))),
            }
        });
    }
}

/// Client certificates the server issues itself, from an intermediate CA
/// that the root in [`TlsFiles::ca`] signed, name-constrained to `.mnz`.
#[derive(Clone, Debug)]
pub struct Issuing {
    /// the intermediate's certificate and key
    pub cert: PathBuf,
    pub key: PathBuf,
    /// how long issued certificates last (shorter than
    /// [`IngestConfig::max_cert_validity`])
    pub lifetime: Duration,
    /// where hosts join with a token (None: connected hosts renew only)
    pub join_listen: Option<String>,
}

/// Where a server listens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    pub ingest: SocketAddr,
    pub join: Option<SocketAddr>,
}

/// Run the ingest server until the listener fails. Sends the bound address
/// on `ready` once listening (useful with port 0). The TLS files are loaded
/// now (an error here is fatal) and reloaded whenever they change.
pub fn serve(
    store: Store,
    listen: &str,
    files: TlsFiles,
    cfg: IngestConfig,
    ready: Option<mpsc::Sender<SocketAddr>>,
    log: impl Fn(&str) + Send + Sync + 'static,
) -> Result<(), String> {
    let ready = ready.map(|tx| {
        Box::new(move |b: Bound| {
            let _ = tx.send(b.ingest);
        }) as Box<dyn FnOnce(Bound) + Send>
    });
    serve_with(store, listen, files, None, cfg, ready, log)
}

/// [`serve`], issuing client certificates too if `issuing` says how:
/// renewals for connected hosts, and joins on their own address.
pub fn serve_with(
    store: impl Into<Serving>,
    listen: &str,
    files: TlsFiles,
    issuing: Option<Issuing>,
    cfg: IngestConfig,
    ready: Option<Box<dyn FnOnce(Bound) + Send>>,
    log: impl Fn(&str) + Send + Sync + 'static,
) -> Result<(), String> {
    let Serving { store, copy } = store.into();
    let tls: SharedTls = Arc::new(RwLock::new(Arc::new(load_server_tls_for(
        &files,
        issuing.is_some(),
    )?)));
    let issuer = match &issuing {
        None => None,
        Some(i) => {
            let st = current(&tls);
            let max = cfg.max_cert_validity;
            let check = |chain: &[CertificateDer<'static>]| {
                if let Some(max) = max {
                    lifetime_ok(&*st.lifetime, chain, UnixTime::now(), max)?;
                }
                still_valid(&*st.verifier, chain)
            };
            let issuer = CertIssuer::load(&i.cert, &i.key, i.lifetime, check)?;
            // its certificates stay checked after it is replaced
            crate::enroll::note_issuer(store.dir(), issuer.ca_der())?;
            Some(Arc::new(issuer))
        }
    };
    let listener = TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let join_listener = match issuing.as_ref().and_then(|i| i.join_listen.as_deref()) {
        Some(j) => Some(TcpListener::bind(j).map_err(|e| format!("{j}: {e}"))?),
        None => None,
    };
    let log: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(log);
    log(&format!(
        "listening on {addr} (TLS 1.3, client certificates required{})",
        if files.crl.is_some() {
            ", CRL checked"
        } else {
            ""
        }
    ));
    {
        let (tls, log, every) = (tls.clone(), log.clone(), cfg.reload_interval);
        let (files, issuing) = (files.clone(), issuing.is_some());
        std::thread::spawn(move || reloader(files, tls, every, issuing, move |m| log(m)));
    }
    let (jtx, jrx) = mpsc::channel::<Work>();
    let mut join = None;
    if let (Some(jl), Some(issuer)) = (join_listener, &issuer) {
        let jaddr = jl.local_addr().map_err(|e| e.to_string())?;
        log(&format!(
            "hosts join on {jaddr} (TLS 1.3, one-time token; their certificates last {}h and are renewed over the connection)",
            issuer.lifetime().as_secs() / 3600
        ));
        let (files, store_dir, issuer, jobs, cfg, log) = (
            files.clone(),
            store.dir().to_path_buf(),
            issuer.clone(),
            jtx.clone(),
            cfg.clone(),
            log.clone(),
        );
        std::thread::spawn(move || join_loop(jl, files, store_dir, issuer, jobs, cfg, log));
        join = Some(jaddr);
    }
    #[cfg(unix)]
    {
        let admin = crate::admin::listen(store.dir())?;
        log(&format!(
            "admin socket {}",
            crate::admin::socket_path(store.dir()).display()
        ));
        let (jobs, log) = (jtx.clone(), log.clone());
        std::thread::spawn(move || admin_loop(admin, jobs, move |m| log(m)));
    }
    {
        let copy = copy.or_else(|| {
            cfg.standby
                .as_ref()
                .map(|t| Copy::new(t.mirror(store.dir())))
        });
        if let Some(t) = &cfg.standby {
            log(&format!(
                "copying to the standby {} ({}) before answering",
                t.addr, t.name
            ));
        }
        let cfg = cfg.clone();
        let log = log.clone();
        std::thread::spawn(move || writer(store, jrx, cfg, copy, move |m| log(m)));
    }
    // last: whoever waits for this may use the admin socket too
    if let Some(r) = ready {
        r(Bound { ingest: addr, join });
    }
    let waiting = Arc::new(Waiting::default());
    let hosts = Arc::new(Hosts::default());
    for stream in listener.incoming() {
        let Ok(tcp) = stream else { continue };
        let Ok(peer_addr) = tcp.peer_addr() else {
            continue; // gone already
        };
        let slot = match waiting.enter(peer_addr.ip(), cfg.max_conns) {
            Ok(slot) => slot,
            Err(e) => {
                log(&format!("{peer_addr}: {e}"));
                continue; // dropping the socket closes it
            }
        };
        let (tls, jobs, hosts, cfg, log, issuer) = (
            tls.clone(),
            jtx.clone(),
            hosts.clone(),
            cfg.clone(),
            log.clone(),
            issuer.clone(),
        );
        std::thread::spawn(move || {
            let said = |m: &str| log(&format!("{peer_addr}: {m}"));
            if let Err(e) = handle(tcp, slot, tls, jobs, &hosts, &cfg, issuer.as_deref(), &said) {
                said(&e);
            }
        });
    }
    Ok(())
}

/// Serve the admin socket: one request per connection, applied by the
/// writer, answered, closed.
#[cfg(unix)]
fn admin_loop(
    listener: std::os::unix::net::UnixListener,
    jobs: mpsc::Sender<Work>,
    log: impl Fn(&str) + Send + Sync + 'static,
) {
    let log = Arc::new(log);
    for conn in listener.incoming() {
        let Ok(mut c) = conn else { continue };
        let (jobs, log) = (jobs.clone(), log.clone());
        std::thread::spawn(move || {
            let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
            let reply = match crate::admin::read_request(&mut c) {
                Err(e) => {
                    log(&format!("admin request refused: {e}"));
                    crate::admin::AdminReply {
                        ok: false,
                        message: e,
                        output: None,
                    }
                }
                Ok(req) => {
                    let (tx, rx) = mpsc::channel();
                    if jobs.send(Work::Admin(req, tx)).is_err() {
                        return;
                    }
                    match rx.recv() {
                        Ok(r) => r,
                        Err(_) => return,
                    }
                }
            };
            if let Ok(text) = serde_json::to_string(&reply) {
                let _ = c
                    .write_all(text.as_bytes())
                    .and_then(|_| c.write_all(b"\n"))
                    .and_then(|_| c.flush());
            }
        });
    }
}

/// Serve as the standby of `primary` (see [`crate::standby`]): over TLS 1.3,
/// to a client certificate from the CA for that name. A new connection
/// from it takes over from the one before (a primary started again).
/// The TLS files are read again for each connection. Runs until the
/// listener fails; sends the bound address on `ready`.
pub fn serve_standby(
    standby: crate::standby::Standby,
    listen: &str,
    files: &TlsFiles,
    primary: &str,
    cfg: &IngestConfig,
    ready: Option<mpsc::Sender<SocketAddr>>,
    log: impl Fn(&str) + Send + Sync + 'static,
) -> Result<(), String> {
    load_server_tls(files)?;
    let listener = TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    log(&format!(
        "standby of {primary} in {}, on {addr} (TLS 1.3, client certificates required)",
        standby.dir().display()
    ));
    if let Some(r) = ready {
        let _ = r.send(addr);
    }
    let log: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(log);
    let standby = Arc::new(Mutex::new(standby));
    // the connection being served, cut when another one is
    let current: Arc<Mutex<Option<TcpStream>>> = Arc::default();
    // connections that have not shown a certificate yet, as at the ingest port
    let waiting = Arc::new(Waiting::default());
    for stream in listener.incoming() {
        let Ok(tcp) = stream else { continue };
        let Ok(peer) = tcp.peer_addr() else { continue };
        let slot = match waiting.enter(peer.ip(), cfg.max_conns) {
            Ok(slot) => slot,
            Err(e) => {
                log(&format!("{peer}: {e}"));
                continue; // dropping the socket closes it
            }
        };
        let (files, primary, log) = (files.clone(), primary.to_string(), log.clone());
        let (standby, current) = (standby.clone(), current.clone());
        let handshake = cfg.handshake_timeout;
        let log_failed = log.clone();
        let spawned = std::thread::Builder::new().spawn(move || {
            let said = |m: &str| log(&format!("{peer}: {m}"));
            let r = (|| -> Result<(), String> {
                // noted before loading: files replaced while they load are
                // seen as changed, and loaded again, at the next copy
                let mut seen = files.fingerprint();
                let mut tls = load_server_tls(&files)?;
                let handle = tcp.try_clone().map_err(|e| e.to_string())?;
                // one deadline for the whole handshake
                let tcp = Timed::new(tcp, handshake);
                let conn = ServerConnection::new(tls.config.clone()).map_err(|e| e.to_string())?;
                let mut s = StreamOwned::new(conn, tcp);
                while s.conn.is_handshaking() {
                    s.conn
                        .complete_io(&mut s.sock)
                        .map_err(|e| format!("handshake: {e}"))?;
                }
                let chain: Vec<CertificateDer<'static>> = s
                    .conn
                    .peer_certificates()
                    .ok_or("no client certificate")?
                    .iter()
                    .map(|c| c.clone().into_owned())
                    .collect();
                let names = cert_names(chain.first().ok_or("no client certificate")?)?;
                if !names.split(',').any(|n| n == primary) {
                    return Err(format!("{names} is not the primary ({primary}): refused"));
                }
                drop(slot);
                if let Some(old) = current
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .replace(handle)
                {
                    let _ = old.shutdown(std::net::Shutdown::Both);
                }
                // the primary sends when its store changes, however long
                // that takes
                s.sock
                    .waiting_for_reads(STANDBY_TIMEOUT)
                    .map_err(|e| e.to_string())?;
                said(&format!("connected: {names}"));
                // revoked (a new CRL) or expired since the handshake: no
                // copy from it is applied any more
                let mut trusted = || {
                    let now = files.fingerprint();
                    if now != seen {
                        tls = load_server_tls(&files)?;
                        seen = now;
                    }
                    still_valid(&*tls.verifier, &chain).map_err(|e| {
                        format!("the primary's certificate is no longer accepted ({e}): refused")
                    })
                };
                let mut sb = standby.lock().unwrap_or_else(PoisonError::into_inner);
                sb.serve_checked(&mut s, &mut trusted)
            })();
            match r {
                Ok(()) => said("closed"),
                Err(e) => said(&e),
            }
        });
        if let Err(e) = spawned {
            log_failed(&format!("{peer}: not served: {e}"));
        }
    }
    Ok(())
}

// --------------------------------- client ---------------------------------

type ClientStream = BufReader<StreamOwned<ClientConnection, TcpStream>>;

/// Watch the TLS files; on a change, load them and swap them in. A load that
/// fails keeps the previous material (and says so loudly).
pub(crate) fn reloader(
    files: TlsFiles,
    tls: SharedTls,
    every: Duration,
    issuing: bool,
    log: impl Fn(&str),
) {
    let mut seen = files.fingerprint();
    loop {
        std::thread::sleep(every.max(Duration::from_millis(50)));
        let now = files.fingerprint();
        if now == seen {
            continue;
        }
        seen = now;
        match load_server_tls_for(&files, issuing) {
            Ok(mut st) => {
                let mut g = match tls.write() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                st.generation = g.generation + 1;
                log(&format!(
                    "TLS files changed: reloaded (generation {}); open connections re-check their certificates",
                    st.generation
                ));
                *g = Arc::new(st);
            }
            Err(e) => log(&format!(
                "TLS RELOAD FAILED, still using the previous files: {e}"
            )),
        }
    }
}

/// A reconnecting mTLS client: one line out, one [`Reply`] back.
pub struct Client {
    addr: String,
    server_name: ServerName<'static>,
    tls: Arc<ClientConfig>,
    timeout: Duration,
    conn: Option<ClientStream>,
}

impl Client {
    pub fn new(
        addr: &str,
        server_name: &str,
        tls: Arc<ClientConfig>,
        timeout: Duration,
    ) -> Result<Client, String> {
        Ok(Client {
            addr: addr.into(),
            server_name: ServerName::try_from(server_name.to_string())
                .map_err(|e| format!("server name: {e}"))?,
            tls,
            timeout,
            conn: None,
        })
    }

    fn connect(&mut self) -> Result<&mut ClientStream, String> {
        if self.conn.is_none() {
            let sa = self
                .addr
                .to_socket_addrs()
                .map_err(|e| format!("{}: {e}", self.addr))?
                .next()
                .ok_or_else(|| format!("{}: no address", self.addr))?;
            let tcp = TcpStream::connect_timeout(&sa, self.timeout)
                .map_err(|e| format!("{}: {e}", self.addr))?;
            tcp.set_read_timeout(Some(self.timeout))
                .and_then(|_| tcp.set_write_timeout(Some(self.timeout)))
                .map_err(|e| e.to_string())?;
            let _ = tcp.set_nodelay(true);
            let conn = ClientConnection::new(self.tls.clone(), self.server_name.clone())
                .map_err(|e| e.to_string())?;
            let mut s = StreamOwned::new(conn, tcp);
            while s.conn.is_handshaking() {
                s.conn
                    .complete_io(&mut s.sock)
                    .map_err(|e| format!("TLS handshake with {}: {e}", self.addr))?;
            }
            self.conn = Some(BufReader::new(s));
        }
        Ok(self.conn.as_mut().expect("connected above"))
    }

    /// Send one line and wait for what became of it. On an error (of the
    /// network, or the server could not take the line) the connection is
    /// dropped and the caller should send the line again: it may or may not
    /// be in the ledger, which treats an exact re-send as a no-op.
    pub fn send(&mut self, line: &str) -> Result<Reply, String> {
        self.post(line)?;
        self.receive()
    }

    /// Send one line without waiting for its answer: answers come back in
    /// the order the lines were sent ([`Client::receive`], [`Pipeline`]).
    /// On an error the connection is dropped.
    pub fn post(&mut self, line: &str) -> Result<(), String> {
        let res = (|| {
            let w = self.connect()?.get_mut();
            w.write_all(line.as_bytes())
                .and_then(|_| w.write_all(b"\n"))
                .and_then(|_| w.flush())
                .map_err(|e| format!("send: {e}"))
        })();
        if res.is_err() {
            self.conn = None;
        }
        res
    }

    /// What became of the oldest line sent and not answered yet: accepted,
    /// already logged or rejected. Anything else is an error, after which
    /// the connection is dropped and the lines not answered should be sent
    /// again.
    pub fn receive(&mut self) -> Result<Reply, String> {
        let res = self.read_reply().and_then(|r| match r.result.as_str() {
            "accepted" | "already_logged" | "rejected" => Ok(r),
            other => Err(format!(
                "server: {other}: {}",
                r.reason.as_deref().unwrap_or("no reason given")
            )),
        });
        if res.is_err() {
            self.conn = None;
        }
        res
    }

    /// The next answer, whatever it says.
    fn read_reply(&mut self) -> Result<Reply, String> {
        let res = (|| {
            let c = self.conn.as_mut().ok_or("not connected")?;
            let text = read_line_bounded(c, MAX_LINE)
                .map_err(|e| format!("receive: {e}"))?
                .ok_or("server closed the connection")?;
            serde_json::from_str::<Reply>(&text).map_err(|e| format!("bad reply: {e}"))
        })();
        if res.is_err() {
            self.conn = None;
        }
        res
    }

    /// One line out, one reply back, whatever it says.
    fn exchange(&mut self, line: &str) -> Result<Reply, String> {
        self.post(line)?;
        self.read_reply()
    }

    /// Ask the server for a new certificate, for a new key made here.
    /// Returns the new key, then the certificate and its CA chain (PEM),
    /// for one file. The connection keeps its certificate until
    /// [`Client::set_tls`].
    pub fn renew(&mut self) -> Result<Zeroizing<String>, String> {
        let (key, public) = new_host_key()?;
        let tls_key = to_hex(&public);
        let proof = to_hex(&prove(&key, RENEW_CONTEXT, &[&tls_key])?);
        let line = serde_json::to_string(&RenewRequest {
            op: "renew".into(),
            tls_key,
            proof,
        })
        .map_err(|e| e.to_string())?;
        let r = self.exchange(&line)?;
        match (r.result.as_str(), &r.cert) {
            ("renewed", Some(pem)) => {
                if public_key_of(pem)? != public {
                    return Err("the server sent a certificate for another key".into());
                }
                Ok(Zeroizing::new(format!("{}{pem}", key.serialize_pem())))
            }
            (other, _) => {
                if other != "rejected" {
                    self.conn = None;
                }
                Err(format!(
                    "renewal {other}: {}",
                    r.reason.as_deref().unwrap_or("no certificate")
                ))
            }
        }
    }

    /// Use other TLS settings (a renewed certificate) from the next
    /// connection on; the current one is closed.
    pub fn set_tls(&mut self, tls: Arc<ClientConfig>) {
        if let Some(mut c) = self.conn.take() {
            let s = c.get_mut();
            s.conn.send_close_notify();
            let _ = s.flush();
        }
        self.tls = tls;
    }
}

/// Most bytes of lines a [`Pipeline`] keeps waiting for their answers.
pub const PIPELINE_BYTES: usize = 4 << 20;

/// Lines sent ahead on one [`Client`]: at most `window` (and
/// [`PIPELINE_BYTES`]) wait for their answers, so the network's delay is
/// paid once per window, not once per line. Each line is kept until it is
/// answered: after any error, [`Pipeline::resend`] sends again, in order,
/// every line that may not be in the log (an exact re-send is a no-op
/// there). `T` tags each line for its answer, a line number say.
pub struct Pipeline<T> {
    client: Client,
    window: usize,
    flight: VecDeque<(T, String)>,
    bytes: usize,
    /// an error since the last [`Pipeline::resend`]: nothing more may go
    /// out before the lines in flight, or it would overtake them
    broken: bool,
}

impl<T> Pipeline<T> {
    pub fn new(client: Client, window: usize) -> Pipeline<T> {
        Pipeline {
            client,
            window: window.max(1),
            flight: VecDeque::new(),
            bytes: 0,
            broken: false,
        }
    }

    /// Lines sent and not answered yet.
    pub fn in_flight(&self) -> usize {
        self.flight.len()
    }

    /// The oldest line's tag.
    pub fn oldest(&self) -> Option<&T> {
        self.flight.front().map(|(t, _)| t)
    }

    /// Whether to wait for an answer before sending more.
    pub fn full(&self) -> bool {
        self.flight.len() >= self.window || self.bytes >= PIPELINE_BYTES
    }

    /// Send `line`. It is kept, and goes out with the others after an
    /// error ([`Pipeline::resend`]).
    pub fn push(&mut self, tag: T, line: String) -> Result<(), String> {
        self.bytes += line.len();
        self.flight.push_back((tag, line));
        if self.broken {
            return Err("lines in flight must be sent again first".into());
        }
        let line = &self.flight.back().expect("pushed above").1;
        let res = self.client.post(line);
        self.broken = res.is_err();
        res
    }

    /// The oldest line's answer (accepted, already logged or rejected),
    /// with its tag. On an error the line stays in flight.
    pub fn answer(&mut self) -> Result<(T, Reply), String> {
        if self.flight.is_empty() {
            return Err("no line in flight".into());
        }
        // after an error the connection is gone: this fails too
        match self.client.receive() {
            Ok(reply) => {
                let (tag, line) = self.flight.pop_front().expect("not empty");
                self.bytes -= line.len();
                Ok((tag, reply))
            }
            Err(e) => {
                self.broken = true;
                Err(e)
            }
        }
    }

    /// On a new connection (an error dropped the old one), send every line
    /// in flight again, in order.
    pub fn resend(&mut self) -> Result<(), String> {
        self.broken = true;
        for (_, line) in &self.flight {
            self.client.post(line)?;
        }
        self.broken = false;
        Ok(())
    }

    /// The connection, for what must not be pipelined (a renewal: only
    /// with nothing in flight).
    pub fn client(&mut self) -> &mut Client {
        &mut self.client
    }
}

// ---------------------------------- join -----------------------------------

/// Accepts the server's certificate only if it chains to the CA the join
/// token names (by SHA-256), which the server shows after its own
/// certificate. Everything else is rustls-webpki's ordinary server check
/// against that one CA.
#[derive(Debug)]
struct PinnedCa {
    pin: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
    found: Mutex<Option<CertificateDer<'static>>>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedCa {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let general = |m: String| rustls::Error::General(m);
        let ca = intermediates
            .iter()
            .find(|c| Sha256::digest(c.as_ref()).as_slice() == self.pin)
            .ok_or_else(|| general("the server did not show the CA its join token names".into()))?;
        let mut roots = RootCertStore::empty();
        roots
            .add(ca.clone().into_owned())
            .map_err(|e| general(e.to_string()))?;
        let v = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            self.provider.clone(),
        )
        .build()
        .map_err(|e| general(e.to_string()))?;
        let ok = v.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        *self.found.lock().unwrap_or_else(PoisonError::into_inner) = Some(ca.clone().into_owned());
        Ok(ok)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Send a join request to `connect`, whose certificate must be for
/// `server_name` and chain to the CA with SHA-256 `ca_pin`. Returns the
/// server's reply and that CA certificate.
pub fn send_join(
    ca_pin: &[u8; 32],
    connect: &str,
    server_name: &str,
    req: &JoinRequest,
    timeout: Duration,
) -> Result<(Reply, CertificateDer<'static>), String> {
    let provider = provider();
    let pinned = Arc::new(PinnedCa {
        pin: *ca_pin,
        provider: provider.clone(),
        found: Mutex::new(None),
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&tls13_only())
        .map_err(|e| e.to_string())?
        .dangerous() // not to accept anything: to pin the CA (PinnedCa)
        .with_custom_certificate_verifier(pinned.clone())
        .with_no_client_auth();
    let mut c = Client::new(connect, server_name, Arc::new(cfg), timeout)?;
    let line = serde_json::to_string(req).map_err(|e| e.to_string())?;
    let reply = c.exchange(&line)?;
    let ca = pinned
        .found
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .ok_or("the server's CA was not checked")?;
    Ok((reply, ca))
}

/// What a host gets for joining: the CA to check the server against (PEM),
/// and its new private key, certificate and CA chain, for one file.
pub struct Joined {
    pub ca_pem: String,
    pub client_pem: Zeroizing<String>,
}

/// Join with `token`: make a TLS key here, enrol `agent_key` (Ed25519 hex,
/// or `ED25519+MLDSA44`), and get a certificate for the key. The key never
/// leaves this machine.
pub fn join(
    token: &Token,
    connect: &str,
    server_name: &str,
    agent_key: &str,
    timeout: Duration,
) -> Result<Joined, String> {
    let (key, public) = new_host_key()?;
    let req = JoinRequest::new(token, agent_key, &key, &public)?;
    let (reply, ca) = send_join(&token.ca, connect, server_name, &req, timeout)?;
    let pem = match (reply.result.as_str(), reply.cert) {
        ("joined", Some(pem)) => pem,
        (other, _) => {
            return Err(format!(
                "join {other}: {}",
                reply.reason.as_deref().unwrap_or("no certificate")
            ))
        }
    };
    if public_key_of(&pem)? != public {
        return Err("the server sent a certificate for another key".into());
    }
    Ok(Joined {
        ca_pem: cert_pem(&ca),
        client_pem: Zeroizing::new(format!("{}{pem}", key.serialize_pem())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ingest_cfg(args: &[&str]) -> Result<IngestConfig, String> {
        let argv = ["mnz-ingest", "serve"]
            .iter()
            .chain(args)
            .map(|s| std::ffi::OsString::from(*s))
            .collect();
        let a = crate::cli::Args::parse(argv, IngestConfig::OPTIONS, IngestConfig::SWITCHES)?;
        IngestConfig::from_args(&a)
    }

    #[test]
    fn every_ingest_option_reaches_the_config() {
        // no options: the defaults, registration required
        let d = ingest_cfg(&[]).unwrap();
        let def = IngestConfig::default();
        assert!(d.require_auth);
        assert_eq!(d.rate, def.rate);
        assert_eq!(d.max_cert_validity, def.max_cert_validity);
        // each option changes exactly its own setting
        let c = ingest_cfg(&[
            "--allow-unregistered",
            "--rate",
            "7",
            "--host-mb-per-day",
            "3",
            "--min-free-mb",
            "4",
            "--max-conns",
            "8",
            "--max-conns-per-host",
            "5",
            "--max-rejects",
            "9",
            "--idle-timeout",
            "10",
            "--checkpoint-every",
            "11",
            "--checkpoint-interval",
            "12",
            "--reload-interval",
            "13",
            "--cert-recheck",
            "14",
            "--max-cert-days",
            "15",
        ])
        .unwrap();
        let s = Duration::from_secs;
        assert!(!c.require_auth);
        assert_eq!(
            (c.rate, c.max_conns, c.max_rejects, c.checkpoint_every),
            (7, 8, 9, 11)
        );
        assert_eq!(c.max_conns_per_host, 5);
        assert_eq!((c.host_bytes_per_day, c.min_free_bytes), (3 << 20, 4 << 20));
        assert!(ingest_cfg(&["--min-free-mb", "99999999999999"]).is_err());
        assert_eq!(c.idle_timeout, s(10));
        assert_eq!(c.checkpoint_interval, s(12));
        assert_eq!(c.reload_interval, s(13));
        assert_eq!(c.cert_recheck, s(14));
        assert_eq!(c.max_cert_validity, Some(s(15 * 86_400)));
        assert_eq!(c.handshake_timeout, def.handshake_timeout);
        // floors and special values
        let z = ingest_cfg(&[
            "--max-rejects",
            "0",
            "--reload-interval",
            "0",
            "--cert-recheck",
            "0",
            "--idle-timeout",
            "0",
            "--checkpoint-interval",
            "0",
            "--max-cert-days",
            "0",
        ])
        .unwrap();
        assert_eq!(
            ingest_cfg(&["--max-conns-per-host", "0"])
                .unwrap()
                .max_conns_per_host,
            1
        );
        assert_eq!(z.max_rejects, 1, "at least one reject before hanging up");
        assert_eq!((z.reload_interval, z.cert_recheck), (s(1), s(1)));
        assert_eq!((z.idle_timeout, z.checkpoint_interval), (s(0), s(0)));
        assert_eq!(z.max_cert_validity, None, "0 = no lifetime limit");
        // nonsense is refused, never silently defaulted
        assert!(ingest_cfg(&["--max-cert-days", "999999999999999"]).is_err());
        assert!(ingest_cfg(&["--rate", "fast"]).is_err());
        assert!(ingest_cfg(&["--allow-unregistred"]).is_err());
    }

    #[test]
    fn identity_names_are_strict_dns_labels() {
        assert_eq!(
            identity_name("acme", "web-1").as_deref(),
            Some("web-1.acme.mnz")
        );
        for (t, h) in [
            ("Acme", "web-1"),
            ("acme", "web_1"),
            ("acme", "-web"),
            ("acme", "web-"),
            ("", "web"),
            ("acme", "a.b"),
            ("acme", "é"),
        ] {
            assert!(identity_name(t, h).is_none(), "{t}/{h}");
        }
        assert!(identity_name("acme", &"a".repeat(63)).is_some());
        assert!(identity_name("acme", &"a".repeat(64)).is_none());
    }

    #[test]
    fn bounded_line_reader() {
        let mut r = std::io::Cursor::new(b"abc\r\nde\n".to_vec());
        assert_eq!(
            read_line_bounded(&mut r, 3).unwrap().as_deref(),
            Some("abc")
        );
        assert_eq!(read_line_bounded(&mut r, 3).unwrap().as_deref(), Some("de"));
        assert_eq!(read_line_bounded(&mut r, 3).unwrap(), None);
        let mut r = std::io::Cursor::new(b"abcd\n".to_vec());
        assert!(read_line_bounded(&mut r, 3).is_err());
        let mut r = std::io::Cursor::new(b"abcdefgh".to_vec());
        assert!(read_line_bounded(&mut r, 3).is_err());
        let mut r = std::io::Cursor::new(b"\xff\n".to_vec());
        assert!(read_line_bounded(&mut r, 3).is_err());
    }

    #[test]
    fn line_limits_are_exact() {
        let rd = |s: &[u8], max| read_line_bounded(&mut std::io::BufReader::new(s), max);
        assert_eq!(rd(b"abcd\n", 4).unwrap().as_deref(), Some("abcd"));
        assert_eq!(rd(b"abcd\r\n", 4).unwrap().as_deref(), Some("abcd"));
        assert_eq!(rd(b"abcd", 4).unwrap().as_deref(), Some("abcd")); // at EOF
        assert!(rd(b"abcde\n", 4).is_err());
        assert!(rd(b"abcde", 4).is_err());
        assert_eq!(rd(b"a\r\n", 1).unwrap().as_deref(), Some("a"));
        assert!(rd(b"ab\n", 1).is_err());
        assert_eq!(rd(b"", 4).unwrap(), None);
        assert!(rd(b"\xff\n", 4).is_err());
        // a second line is left for the next read
        let mut r = std::io::BufReader::new(&b"ab\ncd\n"[..]);
        assert_eq!(read_line_bounded(&mut r, 2).unwrap().as_deref(), Some("ab"));
        assert_eq!(read_line_bounded(&mut r, 2).unwrap().as_deref(), Some("cd"));
    }

    #[test]
    fn checkpoint_schedule_boundaries() {
        let s = Duration::from_secs;
        let cfg = IngestConfig {
            checkpoint_every: 3,
            checkpoint_interval: s(10),
            ..IngestConfig::default()
        };
        assert!(!checkpoint_due(&cfg, 0, s(99), true)); // nothing new: never
        assert!(!checkpoint_due(&cfg, 2, s(9), false));
        assert!(checkpoint_due(&cfg, 3, s(0), false)); // count reached
        assert!(checkpoint_due(&cfg, 4, s(0), false));
        assert!(checkpoint_due(&cfg, 1, s(10), false)); // interval reached
        assert!(checkpoint_due(&cfg, 1, s(0), true)); // shutting down
        let never = IngestConfig {
            checkpoint_every: 0,
            checkpoint_interval: s(0),
            ..cfg.clone()
        };
        assert!(!checkpoint_due(&never, 5, s(99), false));
        assert!(checkpoint_due(&never, 5, s(0), true));
        let count_only = IngestConfig {
            checkpoint_interval: s(0),
            ..cfg.clone()
        };
        assert!(!checkpoint_due(&count_only, 2, s(99), false));
        let time_only = IngestConfig {
            checkpoint_every: 0,
            ..cfg
        };
        assert!(!checkpoint_due(&time_only, 99, s(9), false));
        assert!(checkpoint_due(&time_only, 1, s(10), false));
    }

    #[test]
    fn quota_boundaries() {
        let t = Instant::now();
        let s = Duration::from_secs;
        let mut q = Quota::new(86_400, t); // one byte a second
        assert!(q.is_full(t));
        q.spend(86_399);
        assert!(!q.is_full(t));
        // the last byte lets one more line in, whatever its length
        assert_eq!(q.check(t), Ok(()));
        q.spend(101);
        assert_eq!(q.check(t), Err(101));
        assert_eq!(q.check(t + s(100)), Err(1));
        assert_eq!(q.check(t + s(101)), Ok(()));
        // unused bytes add up to one day's worth, no more
        assert!(q.is_full(t + s(10 * 86_400)));
        assert_eq!(q.left, 86_400.0);
        // a line is charged its length when read, and what it cost once
        // stored
        let mut q = Quota::new(86_400, t);
        q.spend(500);
        q.settle(500, 800);
        assert_eq!(q.left, 86_400.0 - 800.0);
        q.spend(500);
        q.settle(500, 0); // nothing stored: nothing charged
        assert_eq!(q.left, 86_400.0 - 800.0);
        // 0: no quota
        let mut q = Quota::new(0, t);
        q.spend(u64::MAX);
        q.settle(0, u64::MAX);
        assert_eq!(q.check(t), Ok(()));
        assert!(q.is_full(t));
    }

    #[test]
    fn token_bucket_boundaries() {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut b = Bucket::new(10, t0);
        for _ in 0..10 {
            assert_eq!(b.take(t0), Duration::ZERO); // a full second's burst
        }
        assert_eq!(b.take(t0), ms(100)); // then one line per 1/rate
        assert_eq!(b.take(t0 + ms(100)), ms(100)); // the wait was spent
                                                   // exactly one token built up: no wait
        assert_eq!(b.take(t0 + ms(300)), Duration::ZERO);
        // half a token: wait for the other half
        assert_eq!(b.take(t0 + ms(350)), ms(50));
        // a long idle refills at most one second's worth
        let t1 = t0 + Duration::from_secs(60);
        for _ in 0..10 {
            assert_eq!(b.take(t1), Duration::ZERO);
        }
        assert_eq!(b.take(t1), ms(100));
        // others asking meanwhile (more connections of the host) queue up
        // behind that one instead of waiting side by side
        assert_eq!(b.take(t1), ms(200));
        assert_eq!(b.take(t1 + ms(50)), ms(250));
        // rate 0 is unlimited
        let mut u = Bucket::new(0, t0);
        for _ in 0..1000 {
            assert_eq!(u.take(t0), Duration::ZERO);
        }
    }

    #[test]
    fn a_hosts_connections_share_one_limit() {
        let hosts = Arc::new(Hosts::default());
        let cfg = IngestConfig {
            max_conns: 4,
            max_conns_per_host: 2,
            rate: 10,
            ..Default::default()
        };
        let a1 = hosts.enter("a", &cfg).unwrap();
        let a2 = hosts.enter("a", &cfg).unwrap();
        assert!(hosts.enter("a", &cfg).is_err());
        let b = hosts.enter("b", &cfg).unwrap(); // another host is free
        for _ in 0..5 {
            assert_eq!(a1.take() + a2.take(), Duration::ZERO);
        }
        // the burst is spent for both connections, not for the other host
        assert!(a1.take() > Duration::ZERO && a2.take() > Duration::ZERO);
        assert_eq!(b.take(), Duration::ZERO);
        // leaving and coming back frees the place, not a new burst
        drop((a1, a2));
        let again = hosts.enter("a", &cfg).unwrap();
        assert!(again.take() > Duration::ZERO);
        // a host that left is forgotten once its bucket would be full again
        drop(b);
        hosts.lock().get_mut("b").unwrap().bucket.at -= Duration::from_secs(1);
        drop(hosts.enter("c", &cfg).unwrap());
        assert!(!hosts.lock().contains_key("b"));
        assert!(hosts.lock().contains_key("a"));
        // four connections in all: `again` and three more
        let more: Vec<_> = ["b", "c", "d"]
            .iter()
            .map(|h| hosts.enter(h, &cfg).unwrap())
            .collect();
        assert!(hosts.enter("e", &cfg).is_err());
        drop(more);
        assert!(hosts.enter("e", &cfg).is_ok());
    }

    #[test]
    fn strangers_share_a_pool_of_their_own() {
        let w = Arc::new(Waiting::default());
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // 8 in all, 2 from one address
        let a = w.enter(ip("192.0.2.1"), 8).unwrap();
        let _a2 = w.enter(ip("::ffff:192.0.2.1"), 8).unwrap();
        assert!(w.enter(ip("192.0.2.1"), 8).is_err());
        drop(a);
        let _a = w.enter(ip("192.0.2.1"), 8).unwrap();
        // an IPv6 customer is its /64
        let _b = w.enter(ip("2001:db8:0:1::1"), 8).unwrap();
        let _b2 = w.enter(ip("2001:db8:0:1:ffff::2"), 8).unwrap();
        assert!(w.enter(ip("2001:db8:0:1::3"), 8).is_err());
        let _c: Vec<_> = ["2001:db8:0:2::1", "192.0.2.2", "192.0.2.3"]
            .iter()
            .map(|s| w.enter(ip(s), 8).unwrap())
            .collect();
        let d = w.enter(ip("192.0.2.4"), 8).unwrap();
        assert!(w.enter(ip("192.0.2.5"), 8).is_err(), "9 waiting");
        drop(d);
        assert!(w.enter(ip("192.0.2.5"), 8).is_ok());
        assert_eq!(w.lock().len(), 5, "addresses with nothing open are gone");
        // even the smallest server lets one in
        assert!(Arc::new(Waiting::default()).enter(ip("::1"), 1).is_ok());
    }

    #[test]
    fn a_pipeline_keeps_every_line_until_it_is_answered() {
        let tls = Arc::new(
            ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(&tls13_only())
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth(),
        );
        // nothing listens there: every send fails
        let gone = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let client = || {
            Client::new(
                &gone.to_string(),
                "localhost",
                tls.clone(),
                Duration::from_secs(1),
            )
            .unwrap()
        };
        let mut p = Pipeline::new(client(), 3);
        assert!(p.push(1, "a".into()).is_err());
        // after an error nothing goes out before the lines in flight
        let e = p.push(2, "b".into()).unwrap_err();
        assert!(e.contains("sent again first"), "{e}");
        assert!(p.answer().is_err());
        assert!(p.resend().is_err());
        assert_eq!((p.in_flight(), p.oldest()), (2, Some(&1)));
        assert!(!p.full());
        let _ = p.push(3, "c".into());
        assert!(p.full());
        // full by bytes as well as by lines
        let mut q = Pipeline::new(client(), 1000);
        let _ = q.push(1, "x".repeat(PIPELINE_BYTES - 1));
        assert!(!q.full());
        let _ = q.push(2, "x".into());
        assert!(q.full());
        assert!(Pipeline::<u8>::new(client(), 0).window == 1);
    }

    #[test]
    fn a_connection_reads_ahead_only_so_far() {
        let hosts = Arc::new(Hosts::default());
        let slot = hosts.enter("web-1.acme", &IngestConfig::default()).unwrap();
        let mut a = Ahead::new(&slot);
        assert!(!a.answer_first(false)); // nothing to answer
        let (_tx, rx) = mpsc::channel();
        a.waiting.push_back((rx, 10));
        a.bytes = 10;
        assert!(!a.answer_first(true)); // more has arrived: read it too
        assert!(a.answer_first(false));
        a.bytes = AHEAD_BYTES;
        assert!(a.answer_first(true)); // enough is waiting
        a.bytes = 10;
        assert!(!a.answer_first(true));
        while a.waiting.len() < AHEAD_LINES {
            let (tx, rx) = mpsc::channel();
            tx.send((Reply::from_outcome(Ok(Outcome::AlreadyLogged)), 0))
                .unwrap();
            a.waiting.push_back((rx, 1));
        }
        assert!(a.answer_first(true)); // enough lines, however short
        a.waiting.pop_front();
        drop(_tx);
    }

    /// A batch that fails takes every line in it, so every connection with
    /// a line in it is marked, not only the one whose write failed.
    #[test]
    fn a_failed_batch_marks_every_connection_in_it() {
        const ME: &str = "net::tests::a_failed_batch_marks_every_connection_in_it";
        if std::env::var_os("MNZ_NET_FSIZE_CHILD").is_none() {
            // files may grow to about 20 KiB only
            let o = std::process::Command::new("sh")
                .args(["-c", "trap '' XFSZ; ulimit -S -f 40; exec \"$@\"", "sh"])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", ME, "--nocapture"])
                .env("MNZ_NET_FSIZE_CHILD", "1")
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&o.stdout);
            assert!(
                o.status.success() && out.contains("1 passed"),
                "{out}\n{}",
                String::from_utf8_lossy(&o.stderr)
            );
            return;
        }
        let d = std::env::temp_dir().join(format!("mnz-net-batch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Store::init(&d).unwrap();
        let far = rcgen::date_time_ymd(2100, 1, 1);
        let peer = Arc::new(chain_valid_until(far, far).1.remove(0));
        let line = |seq: u64, size: usize| {
            format!(
                "{{\"version\":1,\"tenant_id\":\"acme\",\"host_id\":\"web-1\",\"seq_no\":{seq},\
                 \"agent_time\":1,\"type\":\"log.line\",\"severity\":\"info\",\"payload\":\"{}\"}}",
                "x".repeat(size)
            )
        };
        let cfg = IngestConfig {
            require_auth: false,
            ..IngestConfig::default()
        };
        let (tx, rx) = mpsc::channel();
        let job = |seq, size, conn: &Arc<Conn>| {
            let (rtx, rrx) = mpsc::channel();
            tx.send(Work::Event(Job {
                line: line(seq, size),
                peer: peer.clone(),
                reply: rtx,
                conn: Arc::clone(conn),
            }))
            .unwrap();
            rrx
        };
        let (a, b, c) = (Arc::default(), Arc::default(), Arc::default());
        // one batch: b's line is written, a's is too big for the file
        let first = job(0, 10, &b);
        let big = job(1, 60_000, &a);
        let st = Store::open(&d, true).unwrap();
        let w = std::thread::spawn(move || writer(st, rx, cfg, None, |_: &str| {}));
        assert_eq!(first.recv().unwrap().0.result, "error");
        assert_eq!(big.recv().unwrap().0.result, "error");
        assert!(
            b.failed.load(Ordering::SeqCst),
            "b's line was in the failed batch"
        );
        let pid = std::process::id().to_string();
        let lifted = std::process::Command::new("prlimit")
            .args(["--pid", &pid, "--fsize=unlimited"])
            .status()
            .unwrap();
        assert!(lifted.success());
        // b's next line is refused: line 0 must be sent again first
        assert_eq!(job(1, 10, &b).recv().unwrap().0.result, "error");
        assert_eq!(job(0, 10, &c).recv().unwrap().0.result, "accepted");
        assert_eq!(job(1, 10, &c).recv().unwrap().0.result, "accepted");
        drop(tx);
        w.join().unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn once_a_line_is_not_stored_none_after_it_on_its_connection_is() {
        let d = std::env::temp_dir().join(format!("mnz-net-poison-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Store::init(&d).unwrap();
        let far = rcgen::date_time_ymd(2100, 1, 1);
        let peer = Arc::new(chain_valid_until(far, far).1.remove(0));
        let line = |seq: u64, payload: &str| {
            format!(
                "{{\"version\":1,\"tenant_id\":\"acme\",\"host_id\":\"web-1\",\"seq_no\":{seq},\
                 \"agent_time\":1,\"type\":\"log.line\",\"severity\":\"info\",\"payload\":\"{payload}\"}}"
            )
        };
        // the writer, given these lines in turn: what became of each
        let run = |cfg: IngestConfig, todo: &[(u64, &Arc<Conn>)]| -> Vec<String> {
            let todo: Vec<_> = todo.iter().map(|(n, c)| (line(*n, "x"), *c)).collect();
            run_lines(&d, &peer, cfg, &todo)
        };
        let cfg = IngestConfig {
            require_auth: false,
            ..IngestConfig::default()
        };
        let (a, b, c) = (Arc::default(), Arc::default(), Arc::default());
        assert_eq!(run(cfg.clone(), &[(0, &c)]), ["accepted"]);
        // line 1 is not stored (no room): its connection is marked
        let full = IngestConfig {
            min_free_bytes: u64::MAX,
            ..cfg.clone()
        };
        assert_eq!(run(full, &[(1, &a)]), ["error"]);
        assert!(a.failed.load(Ordering::SeqCst));
        // with room again, line 2 sent ahead on that connection is not
        // stored either: line 1 must go first, on a new connection
        assert_eq!(
            run(cfg, &[(2, &a), (1, &b), (2, &b)]),
            ["error", "accepted", "accepted"]
        );
        assert!(!b.failed.load(Ordering::SeqCst));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The writer, given these lines in turn on a store in `d`: what became
    /// of each.
    fn run_lines(
        d: &Path,
        peer: &Arc<CertificateDer<'static>>,
        cfg: IngestConfig,
        todo: &[(String, &Arc<Conn>)],
    ) -> Vec<String> {
        let (tx, rx) = mpsc::channel();
        let st = Store::open(d, true).unwrap();
        let w = std::thread::spawn(move || writer(st, rx, cfg, None, |_: &str| {}));
        let mut out = Vec::new();
        for (line, conn) in todo {
            let (rtx, rrx) = mpsc::channel();
            tx.send(Work::Event(Job {
                line: line.clone(),
                peer: peer.clone(),
                reply: rtx,
                conn: Arc::clone(conn),
            }))
            .unwrap();
            out.push(rrx.recv().unwrap().0.result);
        }
        drop(tx);
        w.join().unwrap();
        out
    }

    #[test]
    fn a_connection_adds_no_more_rejections_than_it_may_have() {
        let d = std::env::temp_dir().join(format!("mnz-net-rejects-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Store::init(&d).unwrap();
        let far = rcgen::date_time_ymd(2100, 1, 1);
        let peer = Arc::new(chain_valid_until(far, far).1.remove(0));
        let cfg = IngestConfig {
            require_auth: false,
            max_rejects: 2,
            ..IngestConfig::default()
        };
        let (a, b) = (Arc::default(), Arc::default());
        let junk = |c| ("junk".to_string(), c);
        assert_eq!(
            run_lines(
                &d,
                &peer,
                cfg.clone(),
                &[junk(&a), junk(&a), junk(&a), junk(&b)]
            ),
            ["rejected", "rejected", "error", "rejected"]
        );
        let st = Store::open(&d, false).unwrap();
        let mut rejected = 0;
        st.events_from(0, |_, e| {
            rejected += usize::from(e.event_type == "ledger.rejected")
        })
        .unwrap();
        assert_eq!(rejected, 3, "two of a's, one of b's");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A test standby's ends of the connections to it, and how many were
    /// asked for.
    #[cfg(unix)]
    #[derive(Default)]
    struct Links {
        open: Vec<std::os::unix::net::UnixStream>,
        tries: usize,
    }

    #[cfg(unix)]
    type Ends = Arc<Mutex<Links>>;

    /// Connections to a standby in `dir`, while `on`; the standby's ends
    /// of them in `ends`.
    #[cfg(unix)]
    fn standby_link(dir: &Path, on: &Arc<AtomicBool>, ends: &Ends) -> crate::standby::Connect {
        let sb = Arc::new(Mutex::new(crate::standby::Standby::open(dir).unwrap()));
        let (on, ends) = (on.clone(), ends.clone());
        Box::new(move || {
            ends.lock().unwrap().tries += 1;
            if !on.load(Ordering::SeqCst) {
                return Err("the standby is away".into());
            }
            let (a, mut b) = std::os::unix::net::UnixStream::pair().map_err(|e| e.to_string())?;
            ends.lock().unwrap().open.push(b.try_clone().unwrap());
            let sb = sb.clone();
            std::thread::spawn(move || {
                let _ = sb.lock().unwrap().serve(&mut b);
            });
            Ok(Box::new(a) as Box<dyn crate::standby::Conn>)
        })
    }

    #[test]
    fn a_server_whose_standby_cannot_be_reached_signs_nothing_on_opening() {
        let d = crate::fsutil::test_dir("net-open-serving");
        Store::init(&d).unwrap();
        let mut s = Store::open(&d, true).unwrap();
        s.checkpoint().unwrap();
        s.leave_rotation_unfinished(2);
        drop(s);
        let cps = std::fs::read(d.join("checkpoints.jsonl")).unwrap();
        let cfg = IngestConfig {
            standby: Some(StandbyTarget {
                addr: "127.0.0.1:1".into(),
                name: "standby.mnz".into(),
                ca: d.join("no-ca.pem"),
                cert: d.join("no.pem"),
                key: d.join("no-key.pem"),
                crl: None,
            }),
            ..IngestConfig::default()
        };
        let e = open_serving(&d, &cfg).err().unwrap();
        assert!(e.contains("standby"), "{e}");
        assert_eq!(std::fs::read(d.join("checkpoints.jsonl")).unwrap(), cps);
        // without a standby, opening finishes the rotation at once
        let s = open_serving(&d, &IngestConfig::default()).unwrap();
        assert_eq!(s.store.checkpoints().len(), 2);
    }

    #[test]
    #[cfg(unix)]
    fn nothing_is_answered_or_signed_before_the_standby_has_it() {
        let d = crate::fsutil::test_dir("net-standby");
        let (primary, standby) = (d.join("primary"), d.join("standby"));
        Store::init(&primary).unwrap();
        let on = Arc::new(AtomicBool::new(false));
        let ends = Ends::default();
        let mirror = crate::standby::Mirror::new(&primary, standby_link(&standby, &on, &ends));
        // the standby goes away, its connections with it
        let away = || {
            on.store(false, Ordering::SeqCst);
            for c in ends.lock().unwrap().open.drain(..) {
                let _ = c.shutdown(std::net::Shutdown::Both);
            }
        };
        let far = rcgen::date_time_ymd(2100, 1, 1);
        let peer = Arc::new(chain_valid_until(far, far).1.remove(0));
        let cfg = IngestConfig {
            require_auth: false,
            checkpoint_every: 0,
            checkpoint_interval: Duration::ZERO,
            ..IngestConfig::default()
        };
        let logged: Arc<Mutex<Vec<String>>> = Arc::default();
        // the standby is back once the writer has copied to it again (it
        // tries at most every COPY_RETRY, on its own tick): wait for that,
        // not for a fixed time, which a slow machine can outlast
        let back = || {
            let again = || {
                let l = logged.lock().unwrap();
                l.iter().filter(|m| m.contains("copied again")).count()
            };
            let before = again();
            on.store(true, Ordering::SeqCst);
            let until = Instant::now() + Duration::from_secs(30);
            while again() == before {
                assert!(
                    Instant::now() < until,
                    "the standby was not copied to again"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let (tx, rx) = mpsc::channel();
        let st = Store::open(&primary, true).unwrap();
        let w = {
            let logged = logged.clone();
            std::thread::spawn(move || {
                writer(st, rx, cfg, Some(Copy::new(mirror)), move |m: &str| {
                    logged.lock().unwrap().push(m.to_string())
                })
            })
        };
        let event = |seq: u64| {
            let (rtx, rrx) = mpsc::channel();
            let line = format!(
                "{{\"version\":1,\"tenant_id\":\"acme\",\"host_id\":\"web-1\",\"seq_no\":{seq},\
                 \"agent_time\":1,\"type\":\"log.line\",\"severity\":\"info\",\"payload\":\"x\"}}"
            );
            tx.send(Work::Event(Job {
                line,
                peer: peer.clone(),
                reply: rtx,
                conn: Arc::default(),
            }))
            .unwrap();
            rrx.recv().unwrap().0
        };
        let admin_checkpoint = || {
            let (rtx, rrx) = mpsc::channel();
            tx.send(Work::Admin(crate::admin::AdminRequest::Checkpoint {}, rtx))
                .unwrap();
            rrx.recv().unwrap()
        };
        let read = |dir: &Path, f: &str| std::fs::read(dir.join(f)).unwrap_or_default();
        // the standby is away: nothing is taken, nothing signed
        let r = event(0);
        assert_eq!(r.result, "error");
        assert!(r.reason.unwrap().contains("standby"));
        assert!(!String::from_utf8_lossy(&read(&primary, "events.jsonl")).contains("web-1"));
        let a = admin_checkpoint();
        assert!(!a.ok, "{}", a.message);
        assert!(read(&primary, "checkpoints.jsonl").is_empty());
        let token = || {
            let (rtx, rrx) = mpsc::channel();
            let req = crate::admin::AdminRequest::JoinToken {
                tenant: "acme".into(),
                host: "web-9".into(),
                minutes: 10,
            };
            tx.send(Work::Admin(req, rtx)).unwrap();
            rrx.recv().unwrap()
        };
        let tokens = |d: &Path| d.join(crate::enroll::TOKENS_FILE).exists();
        let a = token();
        assert!(!a.ok && a.message.starts_with("refused"), "{}", a.message);
        assert!(!tokens(&primary), "not done");
        // tried again at most once a second, however much arrives
        let (tries, since) = (ends.lock().unwrap().tries, Instant::now());
        for n in 0..20 {
            assert_eq!(event(n).result, "error");
        }
        let seconds = (since.elapsed().as_millis() / COPY_RETRY.as_millis()) as usize;
        assert!(ends.lock().unwrap().tries <= tries + 1 + seconds);
        // back: once it has caught up, events are answered, and each is on
        // the standby when it is
        back();
        assert_eq!(event(0).result, "accepted");
        assert!(String::from_utf8_lossy(&read(&standby, "events.jsonl")).contains("web-1"));
        let a = admin_checkpoint();
        assert!(a.ok, "{}", a.message);
        assert!(!read(&standby, "checkpoints.jsonl").is_empty());
        assert_eq!(
            read(&standby, "checkpoints.jsonl"),
            read(&primary, "checkpoints.jsonl")
        );
        // gone while a checkpoint is signed: it is not written here
        let had = read(&primary, "checkpoints.jsonl");
        away();
        let a = admin_checkpoint();
        assert!(!a.ok, "{}", a.message);
        assert_eq!(read(&primary, "checkpoints.jsonl"), had);
        // gone unseen, then an admin command: done here, not answered so
        back();
        away();
        let a = token();
        assert!(!a.ok && a.message.contains("done here"), "{}", a.message);
        assert!(tokens(&primary) && !tokens(&standby));
        // gone while a batch is stored: stored here, but not answered so
        back();
        away();
        let r = event(1);
        assert_eq!(r.result, "error");
        assert!(r.reason.unwrap().contains("stored here"));
        let seq1 = "\"seq_no\":1,";
        assert!(String::from_utf8_lossy(&read(&primary, "events.jsonl")).contains(seq1));
        assert!(!String::from_utf8_lossy(&read(&standby, "events.jsonl")).contains(seq1));
        back();
        assert_eq!(event(1).result, "already_logged");
        assert!(String::from_utf8_lossy(&read(&standby, "events.jsonl")).contains(seq1));
        // what other programs write in the store is copied too
        std::fs::write(primary.join("cosigs.jsonl"), b"{}\n").unwrap();
        let until = Instant::now() + Duration::from_secs(30);
        while read(&standby, "cosigs.jsonl") != b"{}\n" {
            assert!(Instant::now() < until, "cosigs.jsonl was not copied");
            std::thread::sleep(Duration::from_millis(20));
        }
        // other work on the store (a join): answered once the standby has it
        let wrote = |name: &'static str| {
            on_store(&tx, move |s: &mut Store| {
                std::fs::write(s.dir().join(name), b"{}").unwrap()
            })
        };
        wrote("joined.json").unwrap();
        assert!(standby.join("joined.json").exists());
        // gone unseen (nothing to copy, so nothing was sent): done here, but
        // not answered as done
        away();
        assert!(wrote("unanswered.json").is_err());
        assert!(primary.join("unanswered.json").exists());
        assert!(!standby.join("unanswered.json").exists());
        // known to be gone: not done at all
        assert!(wrote("refused.json").is_err());
        assert!(!primary.join("refused.json").exists(), "not done");
        // tried again while it is away, but said once
        std::thread::sleep(COPY_RETRY * 3);
        drop(tx);
        w.join().unwrap();
        let logged = logged.lock().unwrap();
        let count = |what: &str| logged.iter().filter(|l| l.contains(what)).count();
        // once each time it goes, and comes back
        assert_eq!(count("STANDBY COPY FAILED"), 5, "{logged:?}");
        assert_eq!(count("copied again"), 4, "{logged:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn lines_a_connection_leaves_are_not_stored_but_charged() {
        let hosts = Arc::new(Hosts::default());
        let cfg = IngestConfig {
            host_bytes_per_day: 10_000,
            ..IngestConfig::default()
        };
        let slot = hosts.enter("web-1.acme", &cfg).unwrap();
        let left = || hosts.lock().get("web-1.acme").unwrap().quota.left;
        let mut a = Ahead::new(&slot);
        let conn = a.conn.clone();
        // a line of 10 bytes read, which the log grew by 1,000 for
        let (tx, rx) = mpsc::channel();
        slot.spend(10);
        a.waiting.push_back((rx, 10));
        tx.send((Reply::from_outcome(Ok(Outcome::AlreadyLogged)), 1000))
            .unwrap();
        assert_eq!(left(), 9_990.0);
        drop(a);
        assert!(conn.failed.load(Ordering::SeqCst));
        assert!((left() - 9_000.0).abs() < 1.0, "{}", left());
    }

    /// (CA verifier without CRLs, [leaf]) with fixed validity dates.
    fn chain_valid_until(
        leaf_until: time::OffsetDateTime,
        ca_until: time::OffsetDateTime,
    ) -> (Arc<dyn ClientCertVerifier>, Vec<CertificateDer<'static>>) {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
            KeyUsagePurpose,
        };
        let start = rcgen::date_time_ymd(2029, 1, 1);
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        (ca.not_before, ca.not_after) = (start, ca_until);
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(vec!["web-1.acme.mnz".to_string()]).unwrap();
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        (p.not_before, p.not_after) = (start, leaf_until);
        let leaf = p.signed_by(&key, &issuer).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let v = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap();
        (v, vec![leaf.der().clone()])
    }

    #[test]
    fn certificate_lifetime_limit_is_exact() {
        let day = Duration::from_secs(86_400);
        let t = rcgen::date_time_ymd(2030, 1, 11);
        let at = |secs: i64| UnixTime::since_unix_epoch(Duration::from_secs(secs as u64));
        let now = at(t.unix_timestamp() - 5 * 86_400);
        let (v, chain) = chain_valid_until(t, rcgen::date_time_ymd(2040, 1, 1));
        // the chain is still valid exactly `max` from now: refused
        let e = lifetime_ok(&*v, &chain, now, 5 * day).unwrap_err();
        assert!(e.contains("432000s"), "{e}");
        assert!(lifetime_ok(&*v, &chain, now, 4 * day).is_err());
        // one second later it has expired: accepted
        assert!(lifetime_ok(&*v, &chain, now, 5 * day + Duration::from_secs(1)).is_ok());
        assert!(lifetime_ok(&*v, &chain, now, 6 * day).is_ok());
        // a root CA's own expiry is not checked (as at the handshake), so a
        // root that expires sooner does not shorten the client's lifetime
        let (v, chain) = chain_valid_until(t, rcgen::date_time_ymd(2030, 1, 8));
        assert!(lifetime_ok(&*v, &chain, now, 3 * day).is_err());
        assert!(lifetime_ok(&*v, &chain, now, 6 * day).is_ok());
        // no overflow at the end of time, and no chain at all is an error
        assert!(lifetime_ok(&*v, &chain, at(i64::MAX), Duration::MAX).is_ok());
        assert!(lifetime_ok(&*v, &[], now, day).is_err());
    }

    #[test]
    fn a_connected_host_is_never_forgotten() {
        let hosts = Arc::new(Hosts::default());
        let cfg = IngestConfig {
            max_conns_per_host: 1,
            rate: 10,
            ..Default::default()
        };
        let open = hosts.enter("a", &cfg).unwrap();
        // idle for long: its bucket and quota are full, but it is connected
        hosts.lock().get_mut("a").unwrap().bucket.at -= Duration::from_secs(60);
        drop(hosts.enter("b", &cfg).unwrap());
        assert!(hosts.enter("a", &cfg).is_err());
        drop(open);
        assert!(hosts.enter("a", &cfg).is_ok());
    }

    #[test]
    fn an_answered_line_no_longer_counts_as_waiting() {
        let hosts = Arc::new(Hosts::default());
        let cfg = IngestConfig::default();
        let slot = hosts.enter("web-1.acme", &cfg).unwrap();
        let mut a = Ahead::new(&slot);
        for len in [100, 40] {
            let (tx, rx) = mpsc::channel();
            tx.send((Reply::from_outcome(Ok(Outcome::AlreadyLogged)), 0))
                .unwrap();
            a.waiting.push_back((rx, len));
            a.bytes += len;
        }
        let (mut out, mut rejects) = (Vec::new(), 0);
        a.answer(&mut out, &mut rejects, &cfg).unwrap();
        assert_eq!((a.bytes, a.waiting.len()), (40, 1));
        a.answer(&mut out, &mut rejects, &cfg).unwrap();
        assert_eq!((a.bytes, a.waiting.len()), (0, 0));
        assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 2);
    }

    #[test]
    fn a_proof_is_a_signature_of_a_possible_length() {
        assert_eq!(hex_proof(&"ab".repeat(80)).unwrap().len(), 80);
        assert_eq!(hex_proof("ab").unwrap(), [0xab]);
        for bad in ["", "xy", &"ab".repeat(81)] {
            assert!(hex_proof(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn standby_options_without_a_standby_are_refused() {
        for o in ["--standby-name", "--standby-cert", "--standby-key"] {
            let e = ingest_cfg(&[o, "x"]).err().unwrap();
            assert!(e.contains("go with --standby"), "{o}: {e}");
        }
    }
}
