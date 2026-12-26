// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! A minimal HTTP/1.1 client, with or without TLS: one request per connection, no redirects.

use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Where a server listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub tls: bool,
    /// A name or an address, without brackets.
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    /// Parses `https://host[:port]`, `http://host[:port]`, or `host[:port]`, which has no TLS.
    /// `default_port` is for addresses without TLS.
    pub fn parse(url: &str, default_port: u16) -> Result<Self, String> {
        let bad =
            || format!("invalid address '{url}': expected http://host:port or https://host[:port]");
        let rest = url.trim();
        let (tls, rest) = match rest.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => (true, rest),
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => (false, rest),
            Some(_) => return Err(bad()),
            None => (false, rest),
        };
        let rest = rest.trim_end_matches('/');
        let (host, port) = match rest.strip_prefix('[') {
            Some(rest) => {
                let (host, port) = rest.split_once(']').ok_or_else(bad)?;
                host.parse::<std::net::Ipv6Addr>().map_err(|_| bad())?;
                let port = match port.strip_prefix(':') {
                    None if !port.is_empty() => return Err(bad()),
                    port => port,
                };
                (host, port)
            }
            None => match rest.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (rest, None),
            },
        };
        let port = match port {
            Some(port) => port.parse().map_err(|_| bad())?,
            None if tls => 443,
            None => default_port,
        };
        // What follows a host in a URL is not supported, and must not end up in a header.
        let in_name = |b: u8| b.is_ascii_alphanumeric() || b"-._:".contains(&b);
        if host.is_empty() || !host.bytes().all(in_name) {
            return Err(bad());
        }
        Ok(Self {
            tls,
            host: host.to_string(),
            port,
        })
    }

    fn bracketed_host(&self) -> String {
        match self.host.contains(':') {
            true => format!("[{}]", self.host),
            false => self.host.clone(),
        }
    }

    /// The `Host` header, without the port if it is the one of the scheme. S3 signatures depend
    /// on it.
    pub fn host_header(&self) -> String {
        match (self.tls, self.port) {
            (true, 443) | (false, 80) => self.bracketed_host(),
            _ => format!("{}:{}", self.bracketed_host(), self.port),
        }
    }

    /// The name that the certificate must be valid for.
    pub fn server_name(&self) -> io::Result<ServerName<'static>> {
        ServerName::try_from(self.host.clone()).map_err(io::Error::other)
    }
}

/// `host:port`, or `https://host:port`.
impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.tls { "https://" } else { "" };
        write!(f, "{scheme}{}:{}", self.bracketed_host(), self.port)
    }
}

/// Trusts the certificate authorities of the system, or those in `SSL_CERT_FILE` and
/// `SSL_CERT_DIR` instead. They are read once.
pub fn tls_config() -> io::Result<Arc<ClientConfig>> {
    static CONFIG: Mutex<Option<Arc<ClientConfig>>> = Mutex::new(None);
    let mut cached = CONFIG.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(config) = &*cached {
        return Ok(config.clone());
    }
    let found = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(found.certs);
    if roots.is_empty() {
        let why = found.errors.first().map(|e| format!(" ({e})"));
        return Err(io::Error::other(format!(
            "no trusted certificates found{}: install the package ca-certificates, or set SSL_CERT_FILE",
            why.unwrap_or_default()
        )));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(cached.insert(Arc::new(config)).clone())
}

#[derive(Debug, PartialEq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    /// Parses everything received on a connection. `closed_cleanly` is false if TLS cannot tell
    /// the end of the response from a lost connection.
    ///
    /// Errors are of kind `InvalidData`.
    pub fn parse(raw: &[u8], closed_cleanly: bool) -> io::Result<Self> {
        let bad = |what: &str| io::Error::new(ErrorKind::InvalidData, what.to_string());
        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| bad("malformed HTTP response"))?;
        let head = String::from_utf8_lossy(&raw[..header_end]);
        let mut lines = head.lines();
        let status = lines
            .next()
            .filter(|l| l.starts_with("HTTP/1."))
            .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
            .ok_or_else(|| bad("malformed HTTP response"))?;
        let mut chunked = false;
        let mut length = None;
        for (name, value) in lines.filter_map(|l| l.split_once(':')) {
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding") {
                chunked = value.to_ascii_lowercase().contains("chunked");
            } else if name.eq_ignore_ascii_case("content-length") {
                length = Some(value.parse().map_err(|_| bad("invalid Content-Length"))?);
            }
        }
        let rest = &raw[header_end + 4..];
        let body = if chunked {
            decode_chunks(rest).ok_or_else(|| bad("incomplete or malformed chunked response"))?
        } else if let Some(length) = length {
            let body: Option<&[u8]> = rest.get(..length);
            body.ok_or_else(|| bad("incomplete HTTP response"))?
                .to_vec()
        } else if closed_cleanly || status == 204 {
            rest.to_vec()
        } else {
            return Err(bad("the connection was lost during the response"));
        };
        Ok(Self { status, body })
    }
}

/// `None` if the last chunk is missing, or any is malformed.
fn decode_chunks(mut raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    loop {
        let line_end = raw.windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&raw[..line_end]).ok()?;
        let len = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        raw = &raw[line_end + 2..];
        if len == 0 {
            return Some(out);
        }
        out.extend_from_slice(raw.get(..len)?);
        raw = raw[len..].strip_prefix(b"\r\n")?;
    }
}

/// Sends `head`, which ends with an empty line and asks to close the connection, and `body`.
///
/// Errors are of kind `InvalidData` if the server gave an answer, but not a valid one.
pub fn request(
    endpoint: &Endpoint,
    head: &str,
    body: &[u8],
    max_response_bytes: u64,
) -> io::Result<Response> {
    let context =
        |what: &str, e: io::Error| io::Error::new(e.kind(), format!("{what} failed: {e}"));
    let mut tcp = connect(endpoint).map_err(|e| context(&format!("connect {endpoint}"), e))?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(60)))?;
    if !endpoint.tls {
        return exchange(tcp, endpoint, head, body, max_response_bytes);
    }
    let mut tls =
        ClientConnection::new(tls_config()?, endpoint.server_name()?).map_err(io::Error::other)?;
    while tls.is_handshaking() {
        // Not `InvalidData`: a server with a wrong certificate gave no answer.
        tls.complete_io(&mut tcp)
            .map_err(|e| io::Error::other(format!("TLS with {endpoint} failed: {e}")))?;
    }
    exchange(
        StreamOwned::new(tls, tcp),
        endpoint,
        head,
        body,
        max_response_bytes,
    )
}

fn connect(endpoint: &Endpoint) -> io::Result<TcpStream> {
    let mut last = ErrorKind::AddrNotAvailable.into();
    for addr in (endpoint.host.as_str(), endpoint.port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn exchange(
    mut stream: impl Read + Write,
    endpoint: &Endpoint,
    head: &str,
    body: &[u8],
    max_response_bytes: u64,
) -> io::Result<Response> {
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    let mut raw = Vec::with_capacity(4096);
    let read = stream.take(max_response_bytes + 1).read_to_end(&mut raw);
    let closed_cleanly = check_end(read.map(|_| ()))?;
    if raw.len() as u64 > max_response_bytes {
        let message = format!("the response of {endpoint} is over {max_response_bytes} bytes");
        return Err(io::Error::new(ErrorKind::InvalidData, message));
    }
    if raw.is_empty() {
        let message = format!("{endpoint} closed the connection without an answer");
        return Err(io::Error::new(ErrorKind::UnexpectedEof, message));
    }
    Response::parse(&raw, closed_cleanly)
}

/// Whether reading until the end ended cleanly. Many servers close TLS connections without the
/// message that announces it.
pub fn check_end(read: io::Result<()>) -> io::Result<bool> {
    match read {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints() {
        for (url, shown, host_header) in [
            ("http://a:3900/", "a:3900", "a:3900"),
            ("a", "a:5080", "a:5080"),
            (" a:80", "a:80", "a"),
            (
                "https://s3.eu-west-1.amazonaws.com",
                "https://s3.eu-west-1.amazonaws.com:443",
                "s3.eu-west-1.amazonaws.com",
            ),
            ("HTTPS://a:8443", "https://a:8443", "a:8443"),
            ("https://a:80", "https://a:80", "a:80"),
            ("http://[::1]:3900", "[::1]:3900", "[::1]:3900"),
            (
                "https://[2001:db8::1]",
                "https://[2001:db8::1]:443",
                "[2001:db8::1]",
            ),
        ] {
            let endpoint = Endpoint::parse(url, 5080).unwrap();
            assert_eq!(endpoint.to_string(), shown);
            assert_eq!(endpoint.host_header(), host_header);
            assert_eq!(Endpoint::parse(shown, 1).unwrap(), endpoint);
            assert!(endpoint.server_name().is_ok(), "{url}");
        }
        for url in [
            "",
            "https://",
            "ftp://a",
            "http://a/b",
            "http://u:p@a",
            "http://u@a",
            "a:b",
            "a:70000",
            "::1",
            "[::1",
            "[::1]x",
            "[a]:1",
            "a?b",
            "a\r\nX: y",
        ] {
            assert!(Endpoint::parse(url, 1).is_err(), "{url}");
        }
    }

    #[test]
    fn responses() {
        let body = |raw: &str, clean| Response::parse(raw.as_bytes(), clean).ok().map(|r| r.body);
        let some = |s: &str| Some(s.as_bytes().to_vec());
        const OK: &str = "HTTP/1.1 200 OK\r\n";
        for clean in [true, false] {
            let sized = format!("{OK}content-length: 3\r\n\r\nabc");
            assert_eq!(body(&sized, clean), some("abc"));
            assert_eq!(body(&sized[..sized.len() - 1], clean), None);
            let chunked =
                format!("{OK}Transfer-Encoding: chunked\r\n\r\n2;x=y\r\nab\r\n1\r\nc\r\n0\r\n\r\n");
            assert_eq!(body(&chunked, clean), some("abc"));
            for cut in [5, 6, 9] {
                assert_eq!(body(&chunked[..chunked.len() - cut], clean), None, "{cut}");
            }
            assert_eq!(body("HTTP/1.1 204 No Content\r\n\r\n", clean), some(""));
        }
        assert_eq!(body(&format!("{OK}\r\nabc"), true), some("abc"));
        assert_eq!(body(&format!("{OK}\r\nabc"), false), None);
        assert_eq!(body("SSH-2.0-x\r\n\r\n", true), None);
        let huge = format!("{OK}Transfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\na");
        assert_eq!(body(&huge, true), None);
    }
}
