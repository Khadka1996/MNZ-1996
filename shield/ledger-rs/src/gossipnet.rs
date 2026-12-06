//! Witness gossip over the network (used by `mnz-gossip`).
//!
//! Two read-only services, both over **mutual TLS 1.3** with certificates
//! from the operator's CA (the same rustls setup as [`crate::net`]):
//!
//! * a witness serves its latest signed head (`head.json`, written by
//!   `mnz-witness` after every accepted checkpoint). The server reads that
//!   file only: it never touches the witness's key or state;
//! * the log serves **consistency proofs** between two of its checkpoints
//!   (`mnz-ledger prove --counter C --from-size M`), opening the store
//!   read-only. A proof holds hashes and signed checkpoints, never events.
//!
//! A witness then gossips by itself: fetch a peer's head, compare it with
//! its own view, and when the log must prove that one tree extends the
//! other, fetch that proof from the log. Everything fetched is signed and
//! checked as before (see [`crate::witness::Witness::gossip`]); TLS adds
//! that the peer is who it claims to be, so nobody in the middle can feed
//! a witness someone else's (or an old) view.
//!
//! Protocol: one JSON [`Request`] line per connection, answered by one JSON
//! [`Response`] line, then closed. Requests are at most [`MAX_REQUEST`]
//! bytes; responses at most [`MAX_RESPONSE`].

use std::io::{BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, RwLock};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::net::{
    current, lifetime_ok, load_server_tls, read_line_bounded, reloader, SharedTls, TlsFiles,
};

/// Largest request line accepted by a server.
pub const MAX_REQUEST: usize = 4 * 1024;
/// Largest response line accepted by a client (a head or a proof bundle is
/// tens of KB; rotations and cosignatures add a few KB each).
pub const MAX_RESPONSE: usize = 16 * 1024 * 1024;

/// What a client asks for.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    /// a witness's latest signed head
    Head {},
    /// the log's checkpoint `counter`, with a consistency proof from its
    /// tree of size `from_size`
    Prove { counter: u64, from_size: u64 },
}

/// The answer: `body` when `ok`, else `error`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
}

impl Response {
    fn from_result(r: Result<Value, String>) -> Response {
        match r {
            Ok(v) => Response {
                ok: true,
                error: None,
                body: Some(v),
            },
            Err(e) => Response {
                ok: false,
                error: Some(e),
                body: None,
            },
        }
    }
}

/// Server limits.
#[derive(Clone, Debug)]
pub struct ServeConfig {
    /// connections served at once; more are closed at once
    pub max_conns: usize,
    /// for the handshake, the request and the response together
    pub timeout: Duration,
    /// refuse client chains still valid this long from now (None = off)
    pub max_cert_validity: Option<Duration>,
    /// how often to look for changed TLS files (CA, certificate, key, CRL)
    pub reload_interval: Duration,
}

impl Default for ServeConfig {
    fn default() -> Self {
        ServeConfig {
            max_conns: 16,
            timeout: Duration::from_secs(10),
            max_cert_validity: Some(Duration::from_secs(7 * 24 * 3600)),
            reload_interval: Duration::from_secs(5),
        }
    }
}

/// Parse one request line strictly.
pub fn parse_request(line: &str) -> Result<Request, String> {
    serde_json::from_str(line).map_err(|e| format!("bad request: {e}"))
}

fn answer(
    tcp: TcpStream,
    tls: &SharedTls,
    cfg: &ServeConfig,
    handler: &(dyn Fn(&Request) -> Result<Value, String> + Send + Sync),
) -> Result<String, String> {
    tcp.set_read_timeout(Some(cfg.timeout))
        .and_then(|_| tcp.set_write_timeout(Some(cfg.timeout)))
        .map_err(|e| e.to_string())?;
    let st = current(tls);
    let conn = ServerConnection::new(st.config.clone()).map_err(|e| e.to_string())?;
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
    let mut r = BufReader::new(s);
    let (resp, what) = match cfg.max_cert_validity.map_or(Ok(()), |max| {
        lifetime_ok(&*st.lifetime, &chain, UnixTime::now(), max)
    }) {
        Err(e) => (
            Response::from_result(Err(e.clone())),
            format!("refused: {e}"),
        ),
        Ok(()) => match read_request_line(&mut r) {
            Err(e) => return Err(e.to_string()),
            Ok(None) => return Err("closed without a request".into()),
            Ok(Some(line)) => match parse_request(&line) {
                Err(e) => (Response::from_result(Err(e.clone())), e),
                Ok(req) => {
                    let res = handler(&req);
                    let what = match &res {
                        Ok(_) => format!("{req:?}: ok"),
                        Err(e) => format!("{req:?}: {e}"),
                    };
                    (Response::from_result(res), what)
                }
            },
        },
    };
    let text = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
    let w = r.get_mut();
    w.write_all(text.as_bytes())
        .and_then(|_| w.write_all(b"\n"))
        .and_then(|_| w.flush())
        .map_err(|e| e.to_string())?;
    w.conn.send_close_notify();
    let _ = w.flush();
    Ok(what)
}

/// The one request line of a connection, at most [`MAX_REQUEST`] bytes.
fn read_request_line(r: &mut impl std::io::BufRead) -> std::io::Result<Option<String>> {
    read_line_bounded(r, MAX_REQUEST)
}

/// Serve requests with `handler` until the listener fails. Sends the bound
/// address on `ready` once listening (useful with port 0). The TLS files
/// are loaded now (an error here is fatal) and reloaded when they change.
pub fn serve(
    listen: &str,
    files: TlsFiles,
    cfg: ServeConfig,
    ready: Option<mpsc::Sender<SocketAddr>>,
    handler: impl Fn(&Request) -> Result<Value, String> + Send + Sync + 'static,
    log: impl Fn(&str) + Send + Sync + 'static,
) -> Result<(), String> {
    let tls: SharedTls = Arc::new(RwLock::new(Arc::new(load_server_tls(&files)?)));
    let listener = TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let log = Arc::new(log);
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
        std::thread::spawn(move || reloader(files, tls, every, move |m| log(m)));
    }
    if let Some(r) = ready {
        let _ = r.send(addr);
    }
    let handler = Arc::new(handler);
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(tcp) = stream else { continue };
        let peer = tcp.peer_addr().map(|a| a.to_string()).unwrap_or_default();
        if active.fetch_add(1, Ordering::SeqCst) >= cfg.max_conns {
            active.fetch_sub(1, Ordering::SeqCst);
            log(&format!(
                "{peer}: refused, {} connections open",
                cfg.max_conns
            ));
            continue;
        }
        let (tls, cfg, active, log, handler) = (
            tls.clone(),
            cfg.clone(),
            active.clone(),
            log.clone(),
            handler.clone(),
        );
        std::thread::spawn(move || {
            match answer(tcp, &tls, &cfg, &*handler) {
                Ok(m) => log(&format!("{peer}: {m}")),
                Err(e) => log(&format!("{peer}: {e}")),
            }
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

/// Ask a server: connect, check its certificate against `server_name`,
/// send `req`, return the body of a successful answer (a refusal is an
/// `Err` carrying the server's reason).
pub fn fetch(
    addr: &str,
    server_name: &str,
    tls: Arc<ClientConfig>,
    req: &Request,
    timeout: Duration,
) -> Result<Value, String> {
    let name =
        ServerName::try_from(server_name.to_string()).map_err(|e| format!("server name: {e}"))?;
    let sa = addr
        .to_socket_addrs()
        .map_err(|e| format!("{addr}: {e}"))?
        .next()
        .ok_or_else(|| format!("{addr}: no address"))?;
    let tcp = TcpStream::connect_timeout(&sa, timeout).map_err(|e| format!("{addr}: {e}"))?;
    tcp.set_read_timeout(Some(timeout))
        .and_then(|_| tcp.set_write_timeout(Some(timeout)))
        .map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(tls, name).map_err(|e| e.to_string())?;
    let mut s = StreamOwned::new(conn, tcp);
    while s.conn.is_handshaking() {
        s.conn
            .complete_io(&mut s.sock)
            .map_err(|e| format!("TLS handshake with {addr}: {e}"))?;
    }
    let line = serde_json::to_string(req).map_err(|e| e.to_string())?;
    s.write_all(line.as_bytes())
        .and_then(|_| s.write_all(b"\n"))
        .and_then(|_| s.flush())
        .map_err(|e| format!("{addr}: send: {e}"))?;
    let mut r = BufReader::new(s);
    let text = read_line_bounded(&mut r, MAX_RESPONSE)
        .map_err(|e| format!("{addr}: receive: {e}"))?
        .ok_or_else(|| format!("{addr}: closed without an answer"))?;
    let resp: Response =
        serde_json::from_str(&text).map_err(|e| format!("{addr}: bad answer: {e}"))?;
    match (resp.ok, resp.body, resp.error) {
        (true, Some(b), None) => Ok(b),
        (false, None, Some(e)) => Err(format!("{addr} refused: {e}")),
        _ => Err(format!("{addr}: malformed answer")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_read_up_to_4_kib() {
        // a valid request padded to exactly the limit is read and parses;
        // one byte more is refused before parsing
        let req = r#"{"op":"head"}"#;
        for (len, ok) in [(MAX_REQUEST, true), (MAX_REQUEST + 1, false)] {
            let line = format!("{req}{}\n", " ".repeat(len - req.len()));
            let got = read_request_line(&mut std::io::Cursor::new(line));
            assert_eq!(got.is_ok(), ok, "{len}");
            if let Ok(Some(l)) = got {
                assert_eq!(parse_request(&l), Ok(Request::Head {}));
            }
        }
        assert_eq!(MAX_REQUEST, 4096);
    }

    #[test]
    fn requests_parse_strictly() {
        assert_eq!(parse_request(r#"{"op":"head"}"#), Ok(Request::Head {}));
        assert_eq!(
            parse_request(r#"{"op":"prove","counter":3,"from_size":7}"#),
            Ok(Request::Prove {
                counter: 3,
                from_size: 7
            })
        );
        for bad in [
            r#"{"op":"head","x":1}"#,
            r#"{"op":"prove","counter":3}"#,
            r#"{"op":"prove","counter":3,"from_size":7,"index":0}"#,
            r#"{"op":"events"}"#,
            r#"{"op":"prove","counter":-1,"from_size":0}"#,
            "",
            "head",
        ] {
            assert!(parse_request(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn responses_carry_a_body_or_an_error() {
        let ok = Response::from_result(Ok(serde_json::json!({"a": 1})));
        assert!(ok.ok && ok.error.is_none() && ok.body.is_some());
        let no = Response::from_result(Err("nope".into()));
        assert!(!no.ok && no.error.as_deref() == Some("nope") && no.body.is_none());
    }
}
