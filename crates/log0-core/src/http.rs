// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! A minimal HTTP/1.1 client, with or without TLS. It does not follow redirects.

use std::fmt;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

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

/// How the end of a response is known.
#[derive(PartialEq)]
enum End {
    /// From the response, after which the server accepts another request.
    KeepsOpen,
    /// From the response.
    Closes,
    /// The server closes the connection.
    IsClose,
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, what.to_string())
}

impl Response {
    /// Parses everything received on a connection. `closed_cleanly` is false if TLS cannot tell
    /// the end of the response from a lost connection.
    ///
    /// Errors are of kind `InvalidData`.
    pub fn parse(raw: &[u8], closed_cleanly: bool) -> io::Result<Self> {
        let (response, end) = Self::read(&mut &raw[..], raw.len() as u64)?;
        if end == End::IsClose && !closed_cleanly {
            return Err(invalid("incomplete HTTP response"));
        }
        Ok(response)
    }

    /// Reads one response, and nothing after it.
    ///
    /// Errors are of kind `InvalidData`, unless it is the connection that fails.
    fn read(reader: &mut impl BufRead, max_body_bytes: u64) -> io::Result<(Self, End)> {
        Self::read_framed(reader, max_body_bytes).map_err(|e| match e.kind() {
            ErrorKind::UnexpectedEof => invalid("incomplete HTTP response"),
            _ => e,
        })
    }

    fn read_framed(reader: &mut impl BufRead, max_body_bytes: u64) -> io::Result<(Self, End)> {
        const MAX_HEAD_BYTES: u64 = 64 * 1024;
        let mut head = reader.take(MAX_HEAD_BYTES);
        let first = read_line(&mut head)?;
        let status = Some(&first)
            .filter(|l| l.starts_with("HTTP/1."))
            .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
            .ok_or_else(|| invalid("malformed HTTP response"))?;
        let mut end = match first.starts_with("HTTP/1.0") {
            true => End::Closes,
            false => End::KeepsOpen,
        };
        let mut chunked = false;
        let mut length = None;
        loop {
            let line = read_line(&mut head)?;
            if line.is_empty() {
                break;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim().to_ascii_lowercase();
            if name.eq_ignore_ascii_case("transfer-encoding") {
                chunked = value.contains("chunked");
            } else if name.eq_ignore_ascii_case("content-length") {
                length = Some(
                    value
                        .parse()
                        .map_err(|_| invalid("invalid Content-Length"))?,
                );
            } else if name.eq_ignore_ascii_case("connection") && value.contains("close") {
                end = End::Closes;
            }
        }
        if status == 204 {
            (chunked, length) = (false, Some(0));
        }

        let mut body = Vec::new();
        let mut read_exactly = |reader: &mut dyn BufRead, len: u64| {
            if len > max_body_bytes - body.len() as u64 {
                return Err(invalid("the response is too large"));
            }
            match reader.take(len).read_to_end(&mut body)? as u64 == len {
                true => Ok(()),
                false => Err(ErrorKind::UnexpectedEof.into()),
            }
        };
        if chunked {
            loop {
                let line = read_line(&mut reader.take(MAX_HEAD_BYTES))?;
                let size = line.split(';').next().unwrap_or("").trim();
                let size = u64::from_str_radix(size, 16)
                    .map_err(|_| invalid("malformed chunked response"))?;
                if size == 0 {
                    break;
                }
                read_exactly(reader, size)?;
                if !read_line(&mut reader.take(2))?.is_empty() {
                    return Err(invalid("malformed chunked response"));
                }
            }
            let mut trailers = reader.take(MAX_HEAD_BYTES);
            while !read_line(&mut trailers)?.is_empty() {}
        } else if let Some(length) = length {
            read_exactly(reader, length)?;
        } else {
            end = End::IsClose;
            reader.take(max_body_bytes + 1).read_to_end(&mut body)?;
            if body.len() as u64 > max_body_bytes {
                return Err(invalid("the response is too large"));
            }
        }
        Ok((Self { status, body }, end))
    }
}

/// Without the line break, which must be there.
fn read_line(reader: &mut impl BufRead) -> io::Result<String> {
    let mut line = Vec::new();
    reader.read_until(b'\n', &mut line)?;
    if line.pop() != Some(b'\n') {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

type Connection = BufReader<Box<dyn Stream>>;

struct Idle {
    endpoint: Endpoint,
    connection: Connection,
    since: Instant,
}

/// Open connections without a request, the last used at the end.
static IDLE: Mutex<Vec<Idle>> = Mutex::new(Vec::new());
const MAX_IDLE: usize = 32;
const MAX_IDLE_TIME: Duration = Duration::from_secs(60);

fn idle() -> MutexGuard<'static, Vec<Idle>> {
    IDLE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn take_idle(endpoint: &Endpoint) -> Option<Connection> {
    let mut idle = idle();
    idle.retain(|c| c.since.elapsed() < MAX_IDLE_TIME);
    let found = idle.iter().rposition(|c| c.endpoint == *endpoint)?;
    Some(idle.remove(found).connection)
}

fn put_idle(endpoint: &Endpoint, connection: Connection) {
    let mut idle = idle();
    if idle.len() == MAX_IDLE {
        idle.remove(0);
    }
    idle.push(Idle {
        endpoint: endpoint.clone(),
        connection,
        since: Instant::now(),
    });
}

/// Sends `head`, which ends with an empty line and asks to close the connection, and `body`.
///
/// Errors are of kind `InvalidData` if the server gave an answer, but not a valid one.
pub fn request(
    endpoint: &Endpoint,
    head: &str,
    body: &[u8],
    max_body_bytes: u64,
) -> io::Result<Response> {
    let mut connection = open(endpoint)?;
    send(&mut connection, endpoint, head, body)?;
    Ok(Response::read(&mut connection, max_body_bytes)?.0)
}

/// Like `request`, but `head` does not ask to close the connection: later requests use it again.
///
/// The server may receive the request twice, so this is only for those that can be repeated.
pub fn repeatable_request(
    endpoint: &Endpoint,
    head: &str,
    body: &[u8],
    max_body_bytes: u64,
) -> io::Result<Response> {
    let reused = take_idle(endpoint).and_then(|mut connection| {
        match send(&mut connection, endpoint, head, body) {
            Ok(()) => Some(Ok(connection)),
            // The server is there, but slow.
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                Some(Err(e))
            }
            // Servers close idle connections at any time. The others are probably closed too.
            Err(_) => {
                idle().retain(|c| c.endpoint != *endpoint);
                None
            }
        }
    });
    let mut connection = match reused {
        Some(connection) => connection?,
        None => {
            let mut connection = open(endpoint)?;
            send(&mut connection, endpoint, head, body)?;
            connection
        }
    };
    let (response, end) = Response::read(&mut connection, max_body_bytes)?;
    // Anything after the response would be taken for the next one.
    if end == End::KeepsOpen && connection.buffer().is_empty() {
        put_idle(endpoint, connection);
    }
    Ok(response)
}

/// Acknowledges what it receives at once. On a reused connection Linux waits up to 40 ms, and some
/// servers, such as Garage, do not send the body of a response before that.
struct Tcp(TcpStream);

impl Read for Tcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Linux forgets this setting by itself. It only affects speed, so errors do not matter.
        #[cfg(target_os = "linux")]
        let _ = std::os::linux::net::TcpStreamExt::set_quickack(&self.0, true);
        self.0.read(buf)
    }
}

impl Write for Tcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn open(endpoint: &Endpoint) -> io::Result<Connection> {
    let tcp = connect(endpoint)
        .map_err(|e| io::Error::new(e.kind(), format!("connect {endpoint} failed: {e}")))?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(60)))?;
    // Otherwise the end of a request can wait for the server to acknowledge the start.
    tcp.set_nodelay(true)?;
    let mut tcp = Tcp(tcp);
    if !endpoint.tls {
        return Ok(BufReader::new(Box::new(tcp)));
    }
    let mut tls =
        ClientConnection::new(tls_config()?, endpoint.server_name()?).map_err(io::Error::other)?;
    while tls.is_handshaking() {
        // Not `InvalidData`: a server with a wrong certificate gave no answer.
        tls.complete_io(&mut tcp)
            .map_err(|e| io::Error::other(format!("TLS with {endpoint} failed: {e}")))?;
    }
    Ok(BufReader::new(Box::new(StreamOwned::new(tls, tcp))))
}

/// Sends a request, and waits for the answer to begin.
fn send(
    connection: &mut Connection,
    endpoint: &Endpoint,
    head: &str,
    body: &[u8],
) -> io::Result<()> {
    let stream = connection.get_mut();
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    check_end(connection.fill_buf().map(|_| ()))?;
    if !connection.buffer().is_empty() {
        return Ok(());
    }
    let message = format!("{endpoint} closed the connection without an answer");
    Err(io::Error::new(ErrorKind::UnexpectedEof, message))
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
            for cut in [1, 2, 5, 6, 9] {
                assert_eq!(body(&chunked[..chunked.len() - cut], clean), None, "{cut}");
            }
            assert_eq!(body("HTTP/1.1 204 No Content\r\n\r\n", clean), some(""));
        }
        assert_eq!(body(&format!("{OK}\r\nabc"), true), some("abc"));
        assert_eq!(body(&format!("{OK}\r\nabc"), false), None);
        // The next response is not part of this one.
        for (raw, keeps_open, rest) in [
            ("Content-Length: 1\r\n\r\nabc", true, "bc"),
            (
                "Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX: y\r\n\r\nbc",
                true,
                "bc",
            ),
            ("Connection: Close\r\nContent-Length: 1\r\n\r\na", false, ""),
            ("\r\na", false, ""),
        ] {
            let raw = format!("{OK}{raw}");
            let mut reader = raw.as_bytes();
            let (response, end) = Response::read(&mut reader, 1).unwrap();
            assert_eq!((response.body, reader), (b"a".to_vec(), rest.as_bytes()));
            assert_eq!(end == End::KeepsOpen, keeps_open, "{raw}");
            let too_large = Response::read(&mut raw.as_bytes(), 0);
            assert_eq!(too_large.err().unwrap().kind(), ErrorKind::InvalidData);
        }
        assert_eq!(body("SSH-2.0-x\r\n\r\n", true), None);
        let huge = format!("{OK}Transfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\na");
        assert_eq!(body(&huge, true), None);
    }
}
