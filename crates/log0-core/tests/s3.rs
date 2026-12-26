// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! Every S3 object must be deleted with its segment, also after crashes and outages. A test of
//! its own because the credentials come from the environment.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::PrivateKeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use log0_core::{
    Database, IngestConfig, QueryOptions, QueryOutput, archive_segments_to_s3, compact_segments,
    empty_trash, ingest_ndjson_reader, lock_for_serving, prune_before,
};

const OK: usize = 0;
/// Stores the object, then drops the connection.
const LOSE_RESPONSE: usize = 1;
/// Accepts connections and closes them.
const DOWN: usize = 2;
/// Reads the request, then closes the connection.
const NO_RESPONSE: usize = 3;
/// Answers one request per connection, without saying so.
const CLOSE: usize = 4;

trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

#[derive(Default)]
struct FakeS3 {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    mode: AtomicUsize,
    connections: AtomicUsize,
}

impl FakeS3 {
    /// With `tls`, for the name `localhost`.
    fn start(tls: Option<Arc<ServerConfig>>) -> (Arc<Self>, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = match (listener.local_addr().unwrap(), &tls) {
            (addr, None) => format!("http://{addr}"),
            (addr, Some(_)) => format!("https://localhost:{}", addr.port()),
        };
        let s3 = Arc::new(Self::default());
        let server = s3.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                server.connections.fetch_add(1, Ordering::SeqCst);
                if server.mode.load(Ordering::SeqCst) == DOWN {
                    continue;
                }
                let stream: Box<dyn Stream> = match &tls {
                    None => Box::new(stream.unwrap()),
                    Some(config) => {
                        let tls = ServerConnection::new(config.clone()).unwrap();
                        Box::new(StreamOwned::new(tls, stream.unwrap()))
                    }
                };
                let server = server.clone();
                std::thread::spawn(move || {
                    let mut connection = BufReader::new(stream);
                    while server.answer(&mut connection).is_some() {}
                });
            }
        });
        (s3, endpoint)
    }

    /// `None` if the connection is to be closed.
    fn answer(&self, connection: &mut BufReader<Box<dyn Stream>>) -> Option<()> {
        let mut head = Vec::new();
        loop {
            let mut line = String::new();
            // Fails if the client does not trust the certificate, or is gone.
            connection.read_line(&mut line).ok()?;
            if line.trim().is_empty() {
                break;
            }
            head.push(line.trim().to_ascii_lowercase());
        }
        let header = |name: &str| head.iter().find_map(|l| l.strip_prefix(name));
        let len = header("content-length: ").map_or(0, |v| v.parse().unwrap());
        let mut body = vec![0; len];
        connection.read_exact(&mut body).unwrap();
        let mode = self.mode.load(Ordering::SeqCst);
        if matches!(mode, DOWN | NO_RESPONSE) {
            return None;
        }
        let mut request = head.first()?.split(' ');
        let (method, path) = (request.next().unwrap(), request.next().unwrap());
        let mut objects = self.objects.lock().unwrap();
        let content = match method {
            "put" => {
                objects.insert(path.to_string(), body);
                Vec::new()
            }
            "delete" => {
                objects.remove(path);
                Vec::new()
            }
            _ => {
                let range = header("range: bytes=").unwrap();
                let (from, to) = range.split_once('-').unwrap();
                let (from, to): (usize, usize) = (from.parse().unwrap(), to.parse().unwrap());
                objects[path][from..=to].to_vec()
            }
        };
        if mode == LOSE_RESPONSE {
            return None;
        }
        let status = if method == "get" { 206 } else { 200 };
        let length = content.len();
        let head = format!("HTTP/1.1 {status} OK\r\nContent-Length: {length}\r\n\r\n");
        let stream = connection.get_mut();
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&content).unwrap();
        stream.flush().unwrap();
        (mode != CLOSE).then_some(())
    }

    fn count(&self) -> usize {
        self.objects.lock().unwrap().len()
    }

    fn set(&self, mode: usize) {
        self.mode.store(mode, Ordering::SeqCst);
    }
}

struct TestDb(PathBuf);

impl TestDb {
    fn new(name: &str, segments: i64) -> Self {
        let dir = std::env::temp_dir().join(format!("log0-s3-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for i in 0..segments {
            let line = format!("{{\"ts\":{},\"n\":{i}}}\n", 1_767_225_600 + i);
            ingest_ndjson_reader(&mut line.as_bytes(), &dir, &IngestConfig::default()).unwrap();
        }
        Self(dir)
    }

    fn count(&self) -> u64 {
        let db = Database::open(&self.0).unwrap();
        assert!(db.unreadable.is_empty());
        match db
            .execute_query("n>=0 | count", QueryOptions::default())
            .unwrap()
            .0
        {
            QueryOutput::Count { count } => count,
            other => panic!("{other:?}"),
        }
    }

    fn files(&self, name: &str) -> Vec<PathBuf> {
        let dirs = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().path());
        dirs.map(|d| d.join(name)).filter(|p| p.exists()).collect()
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn objects_go_away_with_their_segments() {
    // Safety: this is the only test here, so no other thread reads the environment.
    unsafe {
        std::env::set_var("LOG0_S3_ACCESS_KEY_ID", "id");
        std::env::set_var("LOG0_S3_SECRET_ACCESS_KEY", "secret");
    }
    archive_over_https();
    let (s3, endpoint) = FakeS3::start(None);
    let archive = |db: &Path| archive_segments_to_s3(db, &endpoint, "r", "b", "p", 0);
    let compact = |db: &Path| compact_segments(db, 1000, i64::MAX, &IngestConfig::default());

    // The upload succeeds, but the process never knows. Then the segment is merged.
    let db = TestDb::new("lost", 2);
    s3.set(LOSE_RESPONSE);
    assert!(archive(&db.0).is_err());
    assert_eq!((s3.count(), db.count()), (1, 2));
    s3.set(OK);
    assert_eq!(compact(&db.0).unwrap().segments_after, 1);
    assert_eq!((s3.count(), db.count()), (0, 2));

    // The process stops before deleting the local copy.
    let db = TestDb::new("half", 2);
    let local = db.files("data.l0b");
    let copies: Vec<_> = local.iter().map(|p| std::fs::read(p).unwrap()).collect();
    assert_eq!(archive(&db.0).unwrap().segments_archived, 2);
    for (path, data) in local.iter().zip(&copies) {
        std::fs::write(path, data).unwrap();
    }
    assert_eq!(compact(&db.0).unwrap().segments_after, 2);
    assert!(db.files("data.l0b").is_empty());
    assert_eq!((s3.count(), db.count()), (2, 2));

    // While S3 is down, one attempt is enough to know, however the connection ends.
    for (mode, removed) in [(DOWN, 2), (NO_RESPONSE, 0)] {
        s3.set(mode);
        let before = s3.connections.load(Ordering::SeqCst);
        let rep = prune_before(&db.0, i64::MAX).unwrap();
        assert_eq!((rep.segments_removed, rep.s3_deletes_pending), (removed, 2));
        assert!(rep.s3_error.is_some());
        assert_eq!(s3.connections.load(Ordering::SeqCst) - before, 1);
    }
    assert_eq!((s3.count(), db.count()), (2, 0));
    s3.set(OK);
    let trash = empty_trash(&db.0).unwrap();
    assert_eq!((trash.left, s3.count()), (0, 0));

    // A server may still be reading the objects.
    let db = TestDb::new("served", 1);
    archive(&db.0).unwrap();
    let snapshot = Database::open(&db.0).unwrap();
    let serving = lock_for_serving(&db.0).unwrap().unwrap();
    assert!(lock_for_serving(&db.0).unwrap().is_none());
    let rep = prune_before(&db.0, i64::MAX).unwrap();
    assert_eq!((rep.s3_deletes_pending, rep.s3_error), (1, None));
    let count = snapshot.execute_query("n>=0 | count", QueryOptions::default());
    assert!(matches!(count.unwrap().0, QueryOutput::Count { count: 1 }));
    // Later.
    let trash = db
        .files("remote.json")
        .remove(0)
        .parent()
        .unwrap()
        .to_path_buf();
    std::fs::rename(&trash, db.0.join("tmp_trash_1_2_3")).unwrap();
    assert_eq!((empty_trash(&db.0).unwrap().left, s3.count()), (0, 0));
    drop(serving);
}

fn archive_over_https() {
    let key = rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
    let db = TestDb::new("https", 2);
    let certificates = db.0.with_extension("pem");
    std::fs::write(&certificates, key.cert.pem()).unwrap();
    // Safety: see the caller.
    unsafe {
        std::env::remove_var("SSL_CERT_DIR");
        std::env::set_var("SSL_CERT_FILE", &certificates);
    }
    let private_key = PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into());
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![key.cert.der().clone()], private_key)
        .unwrap();
    let (s3, endpoint) = FakeS3::start(Some(Arc::new(config)));
    // The certificate is for another name.
    let wrong = endpoint.replace("localhost", "127.0.0.1");
    let result = archive_segments_to_s3(&db.0, &wrong, "r", "b", "p", 0);
    let error = result.unwrap_err().to_string();
    assert!(error.contains("TLS with https://127.0.0.1"), "{error}");
    assert_eq!((s3.count(), db.count()), (0, 2));

    // One connection is enough for all requests that follow each other.
    let before = s3.connections.load(Ordering::SeqCst);
    archive_segments_to_s3(&db.0, &endpoint, "r", "b", "p", 0).unwrap();
    assert!(db.files("data.l0b").is_empty());
    assert_eq!(s3.connections.load(Ordering::SeqCst) - before, 1);
    assert_eq!((s3.count(), db.count()), (2, 2));
    // The fake server sends the head and the body of a response separately, like Garage. Waiting
    // for delayed acknowledgements would take 40 ms for each request.
    #[cfg(target_os = "linux")]
    {
        let start = std::time::Instant::now();
        for _ in 0..50 {
            assert_eq!(db.count(), 2);
        }
        assert!(start.elapsed().as_millis() < 1500, "{:?}", start.elapsed());
    }
    // The server closes connections that the client keeps for later.
    s3.set(CLOSE);
    for _ in 0..3 {
        assert_eq!(db.count(), 2);
    }
    let rep = prune_before(&db.0, i64::MAX).unwrap();
    assert_eq!((rep.s3_deletes_pending, s3.count()), (0, 0));
    std::fs::remove_file(certificates).unwrap();
}
