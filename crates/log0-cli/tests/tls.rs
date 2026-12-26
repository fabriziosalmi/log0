// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! Peers and OpenObserve over HTTPS, with the real binary.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;
use tokio_rustls::rustls::{ServerConfig, ServerConnection, StreamOwned};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Server(Child, u16);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn log0(certificates: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_log0"));
    cmd.env_remove("SSL_CERT_DIR")
        .env("SSL_CERT_FILE", certificates)
        .env("OPENOBSERVE_USER", "user")
        .env("OPENOBSERVE_PASSWORD", "password");
    cmd
}

fn serve(certificates: &Path, db: &Path, args: &[&str]) -> Server {
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let mut cmd = log0(certificates);
    cmd.args(["serve", "--listen", &format!("127.0.0.1:{port}"), "--db"]);
    cmd.arg(db).args(args).stdout(Stdio::null());
    let server = Server(cmd.spawn().unwrap(), port);
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "log0 serve did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    server
}

fn post(port: u16, path: &str, body: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let len = body.len();
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {len}\r\n\r\n{body}"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

/// Answers requests to OpenObserve, and passes others on to `backend`. Returns its port and the
/// first lines of the requests. Like many servers, it does not announce the end of a connection.
fn https_proxy(config: Arc<ServerConfig>, backend: u16) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let tls = ServerConnection::new(config.clone()).unwrap();
            let mut reader = BufReader::new(StreamOwned::new(tls, tcp.unwrap()));
            let mut head = String::new();
            // Clients that do not trust the certificate go away.
            while !head.ends_with("\r\n\r\n") && reader.read_line(&mut head).is_ok_and(|n| n > 0) {}
            if head.is_empty() {
                continue;
            }
            let lower = head.to_ascii_lowercase();
            let len = lower.split_once("content-length: ").unwrap().1;
            let len = len.lines().next().unwrap().parse().unwrap();
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            let request = head.lines().next().unwrap().to_string();
            let mut answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec();
            if !request.contains("/api/") {
                let mut backend = TcpStream::connect(("127.0.0.1", backend)).unwrap();
                backend.write_all(head.as_bytes()).unwrap();
                backend.write_all(&body).unwrap();
                answer.clear();
                backend.read_to_end(&mut answer).unwrap();
            }
            seen.lock().unwrap().push(request);
            reader.get_mut().write_all(&answer).unwrap();
            reader.get_mut().flush().unwrap();
        }
    });
    (port, requests)
}

#[test]
fn peers_and_openobserve_over_https() {
    let dir = Dir(std::env::temp_dir().join(format!("log0-tls-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let new_certificate = |file: &str| {
        let key = rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
        let path = dir.0.join(file);
        std::fs::write(&path, key.cert.pem()).unwrap();
        (key, path)
    };
    let (key, trusted) = new_certificate("trusted.pem");
    let (_, other) = new_certificate("other.pem");
    let private_key = PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into());
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![key.cert.der().clone()], private_key)
        .unwrap();

    let peer_db = dir.0.join("peer");
    let peer = serve(&trusted, &peer_db, &[]);
    let (port, requests) = https_proxy(Arc::new(config), peer.1);
    let row = r#"{"ts":"2026-01-01T00:00:00Z","msg":"hello"}"#;
    assert!(post(peer.1, "/insert/ndjson", row).starts_with("HTTP/1.1 200"));
    assert!(post(peer.1, "/internal/flush", "").starts_with("HTTP/1.1 200"));

    // The certificate must be trusted, and be for this name.
    for (certificates, host, ok) in [
        (&trusted, "localhost", true),
        (&trusted, "127.0.0.1", false),
        (&other, "localhost", false),
    ] {
        let url = format!("https://{host}:{port}");
        let node = serve(certificates, &dir.0.join("node"), &["--peers", &url]);
        let response = post(node.1, "/query", "* | count");
        let count = if ok { 1 } else { 0 };
        assert!(
            response.contains(&format!(r#""count":{count}"#)),
            "{response}"
        );
        assert_eq!(response.contains("TLS with https://"), !ok, "{response}");
        drop(node);

        let export = |url: &str| -> Output {
            let mut cmd = log0(certificates);
            cmd.args(["export", "--openobserve-url", url, "--db"]);
            cmd.arg(&peer_db).output().unwrap()
        };
        let out = export(&url);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), ok, "{stderr}");
        assert_eq!(stderr.contains("TLS with https://"), !ok, "{stderr}");
    }
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(requests[1].starts_with("POST /api/default/log0/_multi "));

    // Without any certificate authority, `serve` says so at the start.
    let mut cmd = log0(&dir.0.join("missing.pem"));
    cmd.args([
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--peers",
        "https://localhost",
        "--db",
    ]);
    let out = cmd.arg(dir.0.join("node")).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("no trusted certificates"),
        "{stderr}"
    );
}
