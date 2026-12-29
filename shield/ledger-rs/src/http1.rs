//! A minimal, strict HTTP/1.1 subset for the C2SP witness protocol
//! (`mnz-witness c2sp-serve` and `mnz-ledger c2sp-witness`), on the
//! standard library alone.
//!
//! Server side ([`read_request`], [`write_response`]): request bodies only
//! with `Content-Length` (a `Transfer-Encoding` header is refused with 501,
//! so there is no chunked parsing to disagree with a proxy about), at most
//! [`MAX_HEAD`] bytes and [`MAX_HEADERS`] header lines, CRLF line endings,
//! no obsolete line folding, no whitespace before a header's colon, exactly
//! one `Host`, conflicting `Content-Length` headers refused. Each of these
//! is a request-smuggling vector elsewhere; here each is an error. Keep-alive
//! and `Expect: 100-continue` (sent by curl) are supported.
//!
//! Client side ([`Endpoint`], [`Endpoint::request`]): plain `http://`, one
//! request per connection. TLS is not offered: a witness response is a
//! signature that the client verifies (see `tlog_witness::cosigned_note`),
//! so the transport is not trusted for integrity. Put a TLS proxy in front
//! of the witness if confidentiality of the (public) checkpoints matters.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::timed::Timed;

/// Largest request or response head (request line / status line + headers).
pub const MAX_HEAD: usize = 8 * 1024;
/// Most header lines in a head.
pub const MAX_HEADERS: usize = 64;
/// Largest response body the client reads.
pub const MAX_RESPONSE_BODY: usize = 1024 * 1024;
/// Most interim (1xx) responses skipped before the real one.
const MAX_INTERIM: usize = 8;

/// A request was refused: answer with `status`, then close the connection.
/// `status` 0 means the peer went away: close without answering.
#[derive(Debug, PartialEq, Eq)]
pub struct HttpError {
    pub status: u16,
    pub msg: String,
}

fn err(status: u16, msg: impl Into<String>) -> HttpError {
    HttpError {
        status,
        msg: msg.into(),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// the request target as sent (an origin-form path, maybe with a query)
    pub target: String,
    /// header names lowercased
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// whether the connection may serve another request after this one
    pub keep_alive: bool,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

fn is_tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

/// Read the lines of a head (up to and excluding the empty line), each
/// ending in CRLF. `Ok(None)`: the peer closed before sending anything.
fn read_head<R: BufRead>(r: &mut R, eof_ok: bool) -> Result<Option<Vec<String>>, HttpError> {
    let mut lines = Vec::new();
    let mut used = 0usize;
    loop {
        let mut line = Vec::new();
        let n = r
            .by_ref()
            .take((MAX_HEAD + 1 - used) as u64)
            .read_until(b'\n', &mut line)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => err(
                    if lines.is_empty() && used == 0 {
                        0
                    } else {
                        408
                    },
                    "timed out",
                ),
                _ => err(0, e.to_string()),
            })?;
        if n == 0 && used == 0 && eof_ok {
            return Ok(None);
        }
        used += n;
        if used > MAX_HEAD {
            return Err(err(431, "head too large"));
        }
        if !line.ends_with(b"\n") {
            return Err(err(0, "connection closed mid-head"));
        }
        let Some(text) = line.strip_suffix(b"\r\n") else {
            return Err(err(400, "lines must end with CRLF"));
        };
        if text.is_empty() {
            if lines.is_empty() {
                return Err(err(400, "empty line before the request line"));
            }
            return Ok(Some(lines));
        }
        if lines.len() > MAX_HEADERS {
            return Err(err(431, "too many header lines"));
        }
        let text = String::from_utf8(text.to_vec()).map_err(|_| err(400, "head is not UTF-8"))?;
        lines.push(text);
    }
}

/// Parse `name: value` header lines strictly; names are lowercased.
fn parse_headers(lines: &[String]) -> Result<Vec<(String, String)>, HttpError> {
    let mut out = Vec::with_capacity(lines.len());
    for l in lines {
        if l.starts_with([' ', '\t']) {
            return Err(err(400, "obsolete header line folding"));
        }
        let (name, value) = l
            .split_once(':')
            .ok_or_else(|| err(400, format!("malformed header line {l:?}")))?;
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(err(400, format!("malformed header name {name:?}")));
        }
        let value = value.trim_matches([' ', '\t']);
        if value.bytes().any(|c| (c < 0x20 && c != b'\t') || c == 0x7f) {
            return Err(err(400, "control character in a header value"));
        }
        out.push((name.to_ascii_lowercase(), value.to_string()));
    }
    Ok(out)
}

/// The one `Content-Length` of a head (all copies must agree), if any.
fn content_length(h: &[(String, String)]) -> Result<Option<u64>, HttpError> {
    let mut found: Option<u64> = None;
    for (_, v) in h.iter().filter(|(n, _)| n == "content-length") {
        if v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) || v.len() > 19 {
            return Err(err(400, "invalid Content-Length"));
        }
        let n: u64 = v.parse().map_err(|_| err(400, "invalid Content-Length"))?;
        if found.is_some_and(|f| f != n) {
            return Err(err(400, "conflicting Content-Length headers"));
        }
        found = Some(n);
    }
    Ok(found)
}

fn has_token(h: &[(String, String)], name: &str, token: &str) -> bool {
    h.iter()
        .filter(|(n, _)| n == name)
        .flat_map(|(_, v)| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case(token))
}

/// Read one request from `r`. `w` receives a `100 Continue` when the client
/// asks for one. `Ok(None)`: the client closed the connection cleanly
/// between requests.
pub fn read_request<R: BufRead, W: Write>(
    r: &mut R,
    w: &mut W,
    max_body: usize,
) -> Result<Option<Request>, HttpError> {
    let Some(lines) = read_head(r, true)? else {
        return Ok(None);
    };
    let parts: Vec<&str> = lines[0].split(' ').collect();
    let [method, target, version] = parts[..] else {
        return Err(err(400, "malformed request line"));
    };
    if method.is_empty() || !method.bytes().all(|c| c.is_ascii_uppercase()) {
        return Err(err(400, "malformed method"));
    }
    if !target.starts_with('/') || target.bytes().any(|c| c <= 0x20 || c == 0x7f) {
        return Err(err(400, "the request target must be a path"));
    }
    let http11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(err(505, "only HTTP/1.1 and HTTP/1.0 are supported")),
    };
    let headers = parse_headers(&lines[1..])?;
    let hosts = headers.iter().filter(|(n, _)| n == "host").count();
    if (http11 && hosts != 1) || hosts > 1 {
        return Err(err(400, "a request needs exactly one Host header"));
    }
    if headers.iter().any(|(n, _)| n == "transfer-encoding") {
        return Err(err(
            501,
            "Transfer-Encoding is not supported: send Content-Length",
        ));
    }
    let len = content_length(&headers)?;
    if method == "POST" && len.is_none() {
        return Err(err(411, "POST needs Content-Length"));
    }
    let len = len.unwrap_or(0);
    if len > max_body as u64 {
        return Err(err(413, format!("body larger than {max_body} bytes")));
    }
    if let Some(e) = header(&headers, "expect") {
        if !e.eq_ignore_ascii_case("100-continue") {
            return Err(err(417, "unsupported Expect"));
        }
        if http11 {
            w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .and_then(|_| w.flush())
                .map_err(|e| err(0, e.to_string()))?;
        }
    }
    let mut body = vec![0; len as usize];
    r.read_exact(&mut body).map_err(|e| match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => err(408, "timed out"),
        _ => err(0, "connection closed mid-body"),
    })?;
    let keep_alive = http11 && !has_token(&headers, "connection", "close");
    Ok(Some(Request {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        body,
        keep_alive,
    }))
}

pub fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        417 => "Expectation Failed",
        422 => "Unprocessable Content",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Status",
    }
}

/// Write a complete response with `Content-Length`.
pub fn write_response<W: Write>(
    w: &mut W,
    status: u16,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n",
        reason(status),
        body.len()
    );
    for (n, v) in extra_headers {
        head.push_str(&format!("{n}: {v}\r\n"));
    }
    if !keep_alive {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    w.write_all(&out)?;
    w.flush()
}

// ================================ the client ================================

/// An `http://host[:port][/prefix]` URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    host: String,
    port: u16,
    host_header: String,
    /// path prefix, without a trailing slash ("" for the root)
    prefix: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl Endpoint {
    pub fn parse(url: &str) -> Result<Endpoint, String> {
        if url.starts_with("https://") {
            return Err(
                "https:// is not supported: use http:// (the client verifies every \
                 cosignature, so it does not rely on the transport) or a local TLS proxy"
                    .into(),
            );
        }
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| format!("not an http:// URL: {url:?}"))?;
        Self::parse_rest(url, rest, 80)
    }

    /// An `https://host[:port][/prefix]` URL (port 443 by default), for a
    /// caller that brings its own TLS (see `net::https_request`).
    pub fn parse_https(url: &str) -> Result<Endpoint, String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| format!("not an https:// URL: {url:?}"))?;
        Self::parse_rest(url, rest, 443)
    }

    fn parse_rest(url: &str, rest: &str, default_port: u16) -> Result<Endpoint, String> {
        if rest
            .bytes()
            .any(|c| c <= 0x20 || c == 0x7f || b"@?#\\".contains(&c))
        {
            return Err(format!(
                "unsupported URL {url:?}: no credentials, query or fragment"
            ));
        }
        let (auth, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let (host, port) = if let Some(v6) = auth.strip_prefix('[') {
            let (h, p) = v6.split_once(']').ok_or("unterminated IPv6 address")?;
            (h, p)
        } else {
            match auth.rfind(':') {
                Some(i) => (&auth[..i], &auth[i..]),
                None => (auth, ""),
            }
        };
        let port = match port {
            "" => default_port,
            p => p
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p != 0)
                .ok_or_else(|| format!("invalid port in {url:?}"))?,
        };
        if host.is_empty() {
            return Err(format!("no host in {url:?}"));
        }
        Ok(Endpoint {
            host: host.to_string(),
            port,
            host_header: auth.to_string(),
            prefix: path.trim_end_matches('/').to_string(),
        })
    }

    /// The host name or address (an IPv6 address without brackets).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The path prefix, without a trailing slash ("" for the root).
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// A fresh connection, with all of `timeout` for everything sent and
    /// read on it.
    pub(crate) fn connect(&self, timeout: Duration) -> Result<Timed, String> {
        let addrs: Vec<_> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| format!("{}: {e}", self.host))?
            .collect();
        let mut last = format!("{}: no address", self.host);
        for a in addrs {
            match TcpStream::connect_timeout(&a, timeout) {
                Ok(s) => return Ok(Timed::new(s, timeout)),
                Err(e) => last = format!("{a}: {e}"),
            }
        }
        Err(last)
    }

    /// One request on a fresh connection; `path` is appended to the prefix.
    /// Sending it and reading the whole response may take `timeout`.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Response, String> {
        self.request_typed(method, path, body.map(|b| (b, "text/plain")), timeout)
    }

    /// [`Endpoint::request`] with a body of the given content type.
    pub fn request_typed(
        &self,
        method: &str,
        path: &str,
        body: Option<(&[u8], &str)>,
        timeout: Duration,
    ) -> Result<Response, String> {
        let s = self.connect(timeout)?;
        self.exchange(s, method, path, body)
    }

    /// Send one request on `s` (a connection to this endpoint, maybe
    /// through TLS) and read the response.
    pub fn exchange<S: Read + Write>(
        &self,
        mut s: S,
        method: &str,
        path: &str,
        body: Option<(&[u8], &str)>,
    ) -> Result<Response, String> {
        let mut head = format!(
            "{method} {}{path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: mnz1996\r\nConnection: close\r\n",
            self.prefix, self.host_header
        );
        if let Some((b, ty)) = body {
            if ty.bytes().any(|c| c < 0x20 || c == 0x7f) {
                return Err(format!("bad content type {ty:?}"));
            }
            head.push_str(&format!(
                "Content-Type: {ty}\r\nContent-Length: {}\r\n",
                b.len()
            ));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(body.map(|b| b.0).unwrap_or_default());
        s.write_all(&out)
            .and_then(|_| s.flush())
            .map_err(|e| format!("sending: {e}"))?;
        read_response(&mut BufReader::new(s))
    }
}

/// Read a response (skipping at most [`MAX_INTERIM`] interim 1xx responses).
pub fn read_response<R: BufRead>(r: &mut R) -> Result<Response, String> {
    let fail = |e: HttpError| format!("invalid response: {}", e.msg);
    for _ in 0..=MAX_INTERIM {
        let lines = read_head(r, false).map_err(fail)?.ok_or("no response")?;
        let mut parts = lines[0].splitn(3, ' ');
        let version = parts.next().unwrap_or_default();
        let code = parts.next().unwrap_or_default();
        if !matches!(version, "HTTP/1.1" | "HTTP/1.0")
            || code.len() != 3
            || !code.bytes().all(|c| c.is_ascii_digit())
        {
            return Err(format!("invalid status line {:?}", lines[0]));
        }
        let status: u16 = code.parse().map_err(|_| "invalid status")?;
        let headers = parse_headers(&lines[1..]).map_err(fail)?;
        if (100..200).contains(&status) {
            continue;
        }
        let content_type = header(&headers, "content-type").map(str::to_string);
        let body = if has_token(&headers, "transfer-encoding", "chunked") {
            read_chunked(r)?
        } else if headers.iter().any(|(n, _)| n == "transfer-encoding") {
            return Err("unsupported Transfer-Encoding".into());
        } else if let Some(n) = content_length(&headers).map_err(fail)? {
            if n > MAX_RESPONSE_BODY as u64 {
                return Err("response too large".into());
            }
            let mut b = vec![0; n as usize];
            r.read_exact(&mut b)
                .map_err(|e| format!("reading response: {e}"))?;
            b
        } else {
            let mut b = Vec::new();
            r.take(MAX_RESPONSE_BODY as u64 + 1)
                .read_to_end(&mut b)
                .map_err(|e| format!("reading response: {e}"))?;
            if b.len() > MAX_RESPONSE_BODY {
                return Err("response too large".into());
            }
            b
        };
        return Ok(Response {
            status,
            content_type,
            body,
        });
    }
    Err("too many interim responses".into())
}

fn read_chunked<R: BufRead>(r: &mut R) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    let line = |r: &mut R| -> Result<String, String> {
        let mut l = Vec::new();
        r.by_ref()
            .take(1024)
            .read_until(b'\n', &mut l)
            .map_err(|e| e.to_string())?;
        let l = l.strip_suffix(b"\r\n").ok_or("malformed chunk")?;
        String::from_utf8(l.to_vec()).map_err(|_| "malformed chunk".to_string())
    };
    loop {
        let size_line = line(r)?;
        let size = size_line.split(';').next().unwrap_or_default().trim();
        // digits only: from_str_radix would also take a leading '+'
        if !size.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("malformed chunk size".into());
        }
        let n = usize::from_str_radix(size, 16).map_err(|_| "malformed chunk size")?;
        if n == 0 {
            // trailers, until the empty line
            for _ in 0..MAX_HEADERS {
                if line(r)?.is_empty() {
                    return Ok(body);
                }
            }
            return Err("too many trailers".into());
        }
        // a subtraction: `body.len() + n` can overflow on a hostile size
        if n > MAX_RESPONSE_BODY - body.len() {
            return Err("response too large".into());
        }
        let start = body.len();
        body.resize(start + n, 0);
        r.read_exact(&mut body[start..])
            .map_err(|e| e.to_string())?;
        if !line(r)?.is_empty() {
            return Err("malformed chunk".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(raw: &str) -> (Result<Option<Request>, HttpError>, Vec<u8>) {
        let mut out = Vec::new();
        let r = read_request(&mut raw.as_bytes(), &mut out, 100);
        (r, out)
    }

    fn status(raw: &str) -> u16 {
        match req(raw).0 {
            Ok(_) => 200,
            Err(e) => e.status,
        }
    }

    #[test]
    fn parses_requests() {
        let (r, out) =
            req("POST /add-checkpoint HTTP/1.1\r\nHost: w\r\nContent-Length: 5\r\n\r\nhello");
        let r = r.unwrap().unwrap();
        assert_eq!(
            (r.method.as_str(), r.target.as_str()),
            ("POST", "/add-checkpoint")
        );
        assert_eq!(r.body, b"hello");
        assert!(r.keep_alive && out.is_empty());
        let (r, out) = req(
            "POST / HTTP/1.1\r\nHost: w\r\nContent-Length: 2\r\nExpect: 100-continue\r\nConnection: close\r\n\r\nhi",
        );
        assert!(!r.unwrap().unwrap().keep_alive);
        assert_eq!(out, b"HTTP/1.1 100 Continue\r\n\r\n");
        assert_eq!(req("").0, Ok(None));
        let g = req("GET /x/checkpoint HTTP/1.0\r\n\r\n")
            .0
            .unwrap()
            .unwrap();
        assert!(!g.keep_alive && g.body.is_empty());
        // two requests on one connection
        let raw = "GET /a HTTP/1.1\r\nHost: w\r\n\r\nGET /b HTTP/1.1\r\nHost: w\r\n\r\n";
        let mut rd = raw.as_bytes();
        let mut sink = Vec::new();
        assert_eq!(
            read_request(&mut rd, &mut sink, 10)
                .unwrap()
                .unwrap()
                .target,
            "/a"
        );
        assert_eq!(
            read_request(&mut rd, &mut sink, 10)
                .unwrap()
                .unwrap()
                .target,
            "/b"
        );
        assert_eq!(read_request(&mut rd, &mut sink, 10), Ok(None));
    }

    #[test]
    fn refuses_ambiguous_or_oversized_requests() {
        let p = |h: &str| format!("POST / HTTP/1.1\r\nHost: w\r\n{h}\r\nab");
        assert_eq!(status(&p("Transfer-Encoding: chunked\r\n")), 501);
        assert_eq!(
            status(&p("Content-Length: 2\r\nTransfer-Encoding: chunked\r\n")),
            501
        );
        assert_eq!(
            status(&p("Content-Length: 2\r\nContent-Length: 3\r\n")),
            400
        );
        assert_eq!(
            status(&p("Content-Length: 2\r\nContent-Length: 2\r\n")),
            200
        );
        assert_eq!(status(&p("Content-Length: +2\r\n")), 400);
        assert_eq!(status(&p("Content-Length: 2 2\r\n")), 400);
        assert_eq!(status(&p("Content-Length : 2\r\n")), 400);
        assert_eq!(status(&p("Content-Length: 2\r\n X: folded\r\n")), 400);
        assert_eq!(status(&p("Content-Length: 101\r\n")), 413);
        assert_eq!(status(&p("Content-Length: 99999999999999999999\r\n")), 400);
        assert_eq!(status(&p("")), 411);
        assert_eq!(status(&p("Content-Length: 2\r\nExpect: magic\r\n")), 417);
        assert_eq!(status(&p("Content-Length: 2\r\nX: a\x01b\r\n")), 400);
        assert_eq!(status("POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n"), 400); // no Host
        assert_eq!(status("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"), 400);
        assert_eq!(status("GET / HTTP/1.1\nHost: a\n\n"), 400); // bare LF
        assert_eq!(status("GET / HTTP/2.0\r\nHost: a\r\n\r\n"), 505);
        assert_eq!(status("GET  / HTTP/1.1\r\nHost: a\r\n\r\n"), 400);
        assert_eq!(status("get / HTTP/1.1\r\nHost: a\r\n\r\n"), 400);
        assert_eq!(status("GET http://x/ HTTP/1.1\r\nHost: a\r\n\r\n"), 400);
        assert_eq!(status("\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"), 400);
        let big = format!(
            "GET / HTTP/1.1\r\nHost: a\r\nX: {}\r\n\r\n",
            "a".repeat(MAX_HEAD)
        );
        assert_eq!(status(&big), 431);
        let many = format!(
            "GET / HTTP/1.1\r\nHost: a\r\n{}\r\n",
            "X: a\r\n".repeat(MAX_HEADERS + 1)
        );
        assert_eq!(status(&many), 431);
        // truncated: the peer went away, nothing to answer
        assert_eq!(status("GET / HTTP/1.1\r\nHost: a\r\n"), 0);
        assert_eq!(status(&p("Content-Length: 5\r\n")), 0);
    }

    #[test]
    fn reads_responses() {
        let r = read_response(
            &mut "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 409 Conflict\r\nContent-Type: text/x.tlog.size\r\nContent-Length: 3\r\n\r\n12\n"
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            (r.status, r.content_type.as_deref()),
            (409, Some("text/x.tlog.size"))
        );
        assert_eq!(r.body, b"12\n");
        let r = read_response(
            &mut "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\nT: v\r\n\r\n"
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(r.body, b"abcde");
        let r = read_response(&mut "HTTP/1.0 200 OK\r\n\r\nuntil eof".as_bytes()).unwrap();
        assert_eq!(r.body, b"until eof");
        for bad in [
            "HTTP/1.1 20 OK\r\n\r\n",
            "HTTP/9 200 OK\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
        ] {
            assert!(read_response(&mut bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    /// Regression: a chunk size near usize::MAX after a first chunk
    /// overflowed the size check, and a hostile server crashed the client.
    #[test]
    fn hostile_chunk_sizes_are_refused() {
        for size in [
            "ffffffffffffffff",
            "fffffffffffffffe",
            "10000000000000000",
            "100000",
            "+1",
            "-1",
            "",
        ] {
            let raw = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n{size}\r\nb\r\n0\r\n\r\n"
            );
            assert!(read_response(&mut raw.as_bytes()).is_err(), "{size:?}");
        }
    }

    /// A server cannot hold the client forever with interim responses.
    #[test]
    fn interim_responses_are_limited() {
        let after = |n: usize| {
            let raw = "HTTP/1.1 100 Continue\r\n\r\n".repeat(n)
                + "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            read_response(&mut raw.as_bytes()).map(|r| r.status)
        };
        assert_eq!(after(MAX_INTERIM), Ok(200));
        assert!(after(MAX_INTERIM + 1).is_err());
    }

    #[test]
    fn parses_urls() {
        let e = Endpoint::parse("http://127.0.0.1:7380").unwrap();
        assert_eq!(
            (e.host.as_str(), e.port, e.prefix.as_str()),
            ("127.0.0.1", 7380, "")
        );
        let e = Endpoint::parse("http://w.example/witness/").unwrap();
        assert_eq!(
            (e.port, e.prefix.as_str(), e.host_header.as_str()),
            (80, "/witness", "w.example")
        );
        let e = Endpoint::parse("http://[::1]:8080/p").unwrap();
        assert_eq!((e.host.as_str(), e.port), ("::1", 8080));
        for bad in [
            "https://w.example",
            "ftp://w",
            "http://",
            "http://u:p@w/",
            "http://w/?q",
            "http://w:0/",
            "http://w:99999/",
            "http://w:x/",
            "http://[::1/",
            "http://w /",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn writes_responses() {
        let mut out = Vec::new();
        write_response(&mut out, 409, "text/x.tlog.size", b"3\n", false, &[]).unwrap();
        let r = read_response(&mut out.as_slice()).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (409, &b"3\n"[..]));
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("Connection: close\r\n"));
    }

    #[test]
    fn a_head_may_be_as_large_as_the_limits_and_no_larger() {
        let sized = |n: usize| {
            let start = "GET / HTTP/1.1\r\nHost: a\r\nX: ";
            format!("{start}{}\r\n\r\n", "x".repeat(n - start.len() - 4))
        };
        assert_eq!(sized(8192).len(), 8192);
        assert_eq!(status(&sized(8192)), 200);
        assert_eq!(status(&sized(8193)), 431);
        assert_eq!(status(&sized(8194)), 431);
        // the Host line and `n - 1` more
        let lines = |n: usize| {
            let more = "X: y\r\n".repeat(n - 1);
            format!("GET / HTTP/1.1\r\nHost: a\r\n{more}\r\n")
        };
        assert_eq!(status(&lines(MAX_HEADERS)), 200);
        assert_eq!(status(&lines(MAX_HEADERS + 1)), 431);
        assert_eq!(status(&lines(MAX_HEADERS + 2)), 431);
    }

    #[test]
    fn a_body_may_be_as_large_as_the_limit_and_no_larger() {
        let post = |len: &str, body: usize| {
            let body = "b".repeat(body);
            status(&format!(
                "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {len}\r\n\r\n{body}"
            ))
        };
        assert_eq!(post("100", 100), 200);
        assert_eq!(post("101", 101), 413);
        // a length has at most 19 digits, however small the number
        assert_eq!(post("0000000000000000005", 5), 200);
        assert_eq!(post("00000000000000000005", 5), 400);
        assert_eq!(post("000000000000000000005", 5), 400);
    }

    #[test]
    fn a_target_with_a_control_character_is_refused() {
        assert_eq!(status("GET /a HTTP/1.1\r\nHost: a\r\n\r\n"), 200);
        assert_eq!(status("GET /a\u{7f} HTTP/1.1\r\nHost: a\r\n\r\n"), 400);
        assert_eq!(status("GET /a\tb HTTP/1.1\r\nHost: a\r\n\r\n"), 400);
        assert_eq!(status("GET a HTTP/1.1\r\nHost: a\r\n\r\n"), 400);
    }

    /// Gives what it has, then has nothing more in time.
    struct Slow<'a>(&'a [u8], std::io::ErrorKind);

    impl Read for Slow<'_> {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(self.1.into());
            }
            self.0.read(b)
        }
    }

    #[test]
    fn a_request_cut_short_by_the_clock_is_answered_408() {
        use std::io::ErrorKind::{ConnectionReset, TimedOut, WouldBlock};
        let whole = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nab";
        let got = |raw: &str, kind| {
            let mut r = BufReader::new(Slow(raw.as_bytes(), kind));
            read_request(&mut r, &mut Vec::new(), 100)
                .unwrap_err()
                .status
        };
        for kind in [TimedOut, WouldBlock] {
            assert_eq!(got(whole, kind), 408, "in the body");
            assert_eq!(got(&whole[..30], kind), 408, "in the head");
            assert_eq!(got("", kind), 0, "idle between requests: no answer");
        }
        assert_eq!(got(whole, ConnectionReset), 0);
        assert_eq!(got(&whole[..30], ConnectionReset), 0);
    }

    #[test]
    fn every_status_sent_has_its_name() {
        for (status, name) in [
            (100, "Continue"),
            (200, "OK"),
            (400, "Bad Request"),
            (403, "Forbidden"),
            (404, "Not Found"),
            (405, "Method Not Allowed"),
            (408, "Request Timeout"),
            (409, "Conflict"),
            (411, "Length Required"),
            (413, "Content Too Large"),
            (417, "Expectation Failed"),
            (422, "Unprocessable Content"),
            (431, "Request Header Fields Too Large"),
            (500, "Internal Server Error"),
            (501, "Not Implemented"),
            (503, "Service Unavailable"),
            (505, "HTTP Version Not Supported"),
            (299, "Status"),
        ] {
            assert_eq!(reason(status), name);
        }
    }

    #[test]
    fn a_response_may_be_as_large_as_the_limit_and_no_larger() {
        const MAX: usize = MAX_RESPONSE_BODY;
        let read = |head: String, body: usize| {
            let mut raw = head.into_bytes();
            raw.resize(raw.len() + body, b'b');
            read_response(&mut raw.as_slice()).map(|r| r.body.len())
        };
        let with_length =
            |n: usize| read(format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n"), n);
        let to_the_end = |n: usize| read("HTTP/1.1 200 OK\r\n\r\n".into(), n);
        for of in [&with_length as &dyn Fn(usize) -> _, &to_the_end] {
            assert_eq!(of(MAX), Ok(MAX));
            for n in [MAX + 1, MAX + 2] {
                assert_eq!(of(n), Err("response too large".to_string()));
            }
        }
        let chunks = |sizes: &[usize]| {
            let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            for n in sizes {
                raw.extend_from_slice(format!("{n:x}\r\n").as_bytes());
                raw.resize(raw.len() + n, b'b');
                raw.extend_from_slice(b"\r\n");
            }
            raw.extend_from_slice(b"0\r\n\r\n");
            read_response(&mut raw.as_slice()).map(|r| r.body.len())
        };
        assert_eq!(chunks(&[MAX]), Ok(MAX));
        assert_eq!(chunks(&[MAX - 1, 1]), Ok(MAX));
        for sizes in [&[MAX + 1][..], &[MAX, 1], &[MAX - 1, 2]] {
            assert_eq!(chunks(sizes), Err("response too large".to_string()));
        }
    }

    #[test]
    fn a_content_type_cannot_add_a_header() {
        /// Answers 200 to whatever it is sent, and keeps it.
        struct Peer(std::io::Cursor<Vec<u8>>, Vec<u8>);
        impl Read for Peer {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                self.0.read(b)
            }
        }
        impl Write for Peer {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.1.write(b)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let ep = Endpoint::parse("http://a.example/x").unwrap();
        let send = |ty: &str| {
            let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
            let mut p = Peer(std::io::Cursor::new(ok), Vec::new());
            let r = ep.exchange(&mut p, "POST", "/", Some((b"b", ty)));
            (r.is_ok(), String::from_utf8(p.1).unwrap())
        };
        let (ok, sent) = send("text/plain; charset=utf-8");
        assert!(ok && sent.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n"));
        for bad in ["a\r\nX: y", "a\nb", "a\u{1f}b", "a\u{7f}b"] {
            assert_eq!(send(bad), (false, String::new()), "{bad:?}");
        }
    }
}
