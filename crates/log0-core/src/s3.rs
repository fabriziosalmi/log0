// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::segment::{SegmentError, SegmentManifest};
use crate::store::{MaintenanceLock, dir_name, list_segment_dirs, sync_dir, write_atomic};

type HmacSha256 = Hmac<Sha256>;

/// On-disk pointer file (`remote.json`) stored in a segment directory once
/// `data.l0b` has been offloaded to S3. Credentials are NEVER stored here;
/// they are resolved at runtime from environment variables.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteSegmentPointer {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub key: String,
    pub data_bytes: u64,
}

impl RemoteSegmentPointer {
    /// Path of the object in a request, percent-encoded as SigV4 requires.
    fn uri_path(&self) -> String {
        let path = format!(
            "/{}/{}",
            self.bucket.trim_matches('/'),
            self.key.trim_start_matches('/')
        );
        let mut out = String::with_capacity(path.len());
        for b in path.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                    out.push(b as char);
                }
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
        out
    }
}

/// Where the data of an archived segment is.
pub(crate) const REMOTE: &str = "remote.json";
/// The same, while the upload may be incomplete. The local copy is the valid one.
const UPLOADING: &str = "uploading.json";

/// The file naming the S3 object that belongs to a segment, if there may be one.
pub(crate) fn remote_pointer(seg_dir: &Path) -> Option<PathBuf> {
    let paths = [REMOTE, UPLOADING].map(|name| seg_dir.join(name));
    paths.into_iter().find(|p| p.exists())
}

/// Deletes the S3 object of the offloaded segment in `seg_dir`, if it is one. An object that is
/// already gone is not an error.
pub(crate) fn delete_remote_data(seg_dir: &Path) -> Result<(), SegmentError> {
    let Some(pointer) = remote_pointer(seg_dir) else {
        return Ok(());
    };
    let raw = fs::read(pointer)?;
    let pointer: RemoteSegmentPointer = serde_json::from_slice(&raw)?;
    let host_port = parse_http_host_port(&pointer.endpoint)?;
    let creds = S3Credentials::from_env()?;
    let path = pointer.uri_path();
    s3_http_request(
        &host_port,
        &pointer.region,
        &creds,
        "DELETE",
        &path,
        None,
        &[],
    )?;
    Ok(())
}

#[derive(Clone)]
pub struct S3Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl std::fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .finish()
    }
}

impl S3Credentials {
    pub fn from_env() -> Result<Self, SegmentError> {
        let access_key_id = std::env::var("LOG0_S3_ACCESS_KEY_ID")
            .or_else(|_| std::env::var("AWS_ACCESS_KEY_ID"))
            .map_err(|_| {
                SegmentError::Invalid(
                    "missing S3 access key (set LOG0_S3_ACCESS_KEY_ID or AWS_ACCESS_KEY_ID)".into(),
                )
            })?;
        let secret_access_key = std::env::var("LOG0_S3_SECRET_ACCESS_KEY")
            .or_else(|_| std::env::var("AWS_SECRET_ACCESS_KEY"))
            .map_err(|_| {
                SegmentError::Invalid(
                    "missing S3 secret key (set LOG0_S3_SECRET_ACCESS_KEY or AWS_SECRET_ACCESS_KEY)"
                        .into(),
                )
            })?;
        Ok(Self {
            access_key_id,
            secret_access_key,
        })
    }
}

/// Thread-safe handle for reading byte ranges of an offloaded `data.l0b` from S3.
#[derive(Debug)]
pub struct S3ObjectHandle {
    pub pointer: RemoteSegmentPointer,
    pub host_port: String,
    pub range_requests: AtomicU64,
    pub range_bytes: AtomicU64,
}

impl S3ObjectHandle {
    pub fn new(pointer: RemoteSegmentPointer) -> Result<Self, SegmentError> {
        let host_port = parse_http_host_port(&pointer.endpoint)?;
        Ok(Self {
            pointer,
            host_port,
            range_requests: AtomicU64::new(0),
            range_bytes: AtomicU64::new(0),
        })
    }

    pub fn get_range(&self, start: u64, len: u64) -> Result<Vec<u8>, SegmentError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end_inclusive = start
            .checked_add(len)
            .and_then(|v| v.checked_sub(1))
            .ok_or_else(|| SegmentError::Invalid("S3 range overflow".into()))?;
        let creds = S3Credentials::from_env()?;
        let range_hdr = format!("bytes={start}-{end_inclusive}");
        let body = s3_http_request(
            &self.host_port,
            &self.pointer.region,
            &creds,
            "GET",
            &self.pointer.uri_path(),
            Some(&range_hdr),
            &[],
        )?;
        if body.len() as u64 != len {
            return Err(SegmentError::Invalid(format!(
                "S3 range length mismatch: expected {len} bytes, got {}",
                body.len()
            )));
        }
        self.range_requests.fetch_add(1, Ordering::Relaxed);
        self.range_bytes.fetch_add(len, Ordering::Relaxed);
        Ok(body)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ArchiveReport {
    pub segments_archived: usize,
    pub segments_skipped: usize,
    pub local_bytes_freed: u64,
    pub bucket: String,
    pub prefix: String,
}

/// Uploads `data.l0b` for eligible local segments to S3 (SigV4 PUT), atomically commits
/// `remote.json`, and removes the local `data.l0b` while keeping `manifest.json` + `index.l0i` local.
pub fn archive_segments_to_s3(
    db_dir: &Path,
    endpoint: &str,
    region: &str,
    bucket: &str,
    prefix: &str,
    keep_recent_local: usize,
) -> Result<ArchiveReport, SegmentError> {
    let creds = S3Credentials::from_env()?;
    let host_port = parse_http_host_port(endpoint)?;

    let _lock = MaintenanceLock::acquire(db_dir)?;

    // Directory names do not reflect age once segments have been compacted: order by time.
    let mut seg_dirs = Vec::new();
    for dir in list_segment_dirs(db_dir)? {
        // `Database` reports those that cannot be read.
        if let Ok(manifest) = SegmentManifest::read(&dir) {
            seg_dirs.push((manifest.max_ts_ns, dir));
        }
    }
    seg_dirs.sort();

    let eligible_count = seg_dirs.len().saturating_sub(keep_recent_local);
    let mut archived = 0usize;
    let mut skipped = 0usize;
    let mut freed = 0u64;

    let clean_prefix = prefix.trim_matches('/');
    let clean_bucket = bucket.trim_matches('/');

    for (_, seg_dir) in seg_dirs.into_iter().take(eligible_count) {
        let data_path = seg_dir.join("data.l0b");
        let remote_path = seg_dir.join(REMOTE);
        if remote_path.exists() {
            skipped += 1;
            continue;
        }
        let payload = fs::read(&data_path)?;
        let data_bytes = payload.len() as u64;
        // Several databases may share a bucket and prefix, and old segments have generic names
        // such as `seg_000000`: the hash keeps them from overwriting each other.
        let name = format!("{}-{}", dir_name(&seg_dir), &sha256_hex(&payload)[..16]);
        let key = format!("{clean_prefix}/{name}/data.l0b");
        let pointer = RemoteSegmentPointer {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            region: region.to_string(),
            bucket: clean_bucket.to_string(),
            key: key.trim_start_matches('/').to_string(),
            data_bytes,
        };

        // 1. Record where the object goes, so that it can be deleted whatever happens next.
        let uploading_path = seg_dir.join(UPLOADING);
        write_atomic(&uploading_path, &serde_json::to_vec_pretty(&pointer)?)?;

        // 2. Upload data.l0b with SigV4 content SHA-256 verification.
        let path = pointer.uri_path();
        s3_http_request(&host_port, region, &creds, "PUT", &path, None, &payload)?;

        // 3. The object is complete: refer to it.
        fs::rename(&uploading_path, &remote_path)?;
        sync_dir(&seg_dir)?;

        // 4. Remove local data.l0b (manifest.json + index.l0i remain local).
        fs::remove_file(&data_path)?;
        archived += 1;
        freed = freed.saturating_add(data_bytes);
    }

    Ok(ArchiveReport {
        segments_archived: archived,
        segments_skipped: skipped,
        local_bytes_freed: freed,
        bucket: clean_bucket.to_string(),
        prefix: clean_prefix.to_string(),
    })
}

fn parse_http_host_port(endpoint: &str) -> Result<String, SegmentError> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if trimmed.starts_with("https://") {
        return Err(SegmentError::Invalid(
            "HTTPS S3 endpoints are not yet enabled in the zero-TLS minimal client; use http:// or a local TLS tunnel"
                .into(),
        ));
    }
    let rest = trimmed.strip_prefix("http://").unwrap_or(trimmed);
    if rest.is_empty() || rest.contains('/') {
        return Err(SegmentError::Invalid(format!(
            "invalid S3 endpoint '{endpoint}' (expected http://host:port)"
        )));
    }
    if rest.contains(':') {
        Ok(rest.to_string())
    } else {
        Ok(format!("{rest}:80"))
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_lower(&hasher.finalize())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

/// Converts Unix epoch seconds into `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC.
fn utc_amz_timestamps() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let hour = tod / 3600;
    let min = (tod % 3600) / 60;
    let sec = tod % 60;

    // Howard Hinnant civil-from-days algorithm (exact UTC calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (date_stamp, amz_date)
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, SegmentError> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        let rel = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| SegmentError::Invalid("malformed chunked S3 response".into()))?;
        let line = std::str::from_utf8(&raw[pos..pos + rel])
            .map_err(|e| SegmentError::Invalid(format!("invalid chunk utf8: {e}")))?;
        let hex = line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex, 16)
            .map_err(|e| SegmentError::Invalid(format!("invalid chunk size '{hex}': {e}")))?;
        pos += rel + 2;
        if len == 0 {
            break;
        }
        let end = pos
            .checked_add(len)
            .ok_or_else(|| SegmentError::Invalid("chunked S3 length overflow".into()))?;
        let slice = raw
            .get(pos..end)
            .ok_or_else(|| SegmentError::Invalid("truncated chunked S3 body".into()))?;
        out.extend_from_slice(slice);
        pos = end;
        if pos.checked_add(2).is_some_and(|e| e <= raw.len()) && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok(out)
}

fn connect(host_port: &str) -> std::io::Result<TcpStream> {
    let mut last = ErrorKind::AddrNotAvailable.into();
    for addr in host_port.to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Fails with `SegmentError::Io` if there was no answer at all: the next request would not get one
/// either.
fn s3_http_request(
    host_port: &str,
    region: &str,
    creds: &S3Credentials,
    method: &str,
    uri_path: &str,
    range_header: Option<&str>,
    body: &[u8],
) -> Result<Vec<u8>, SegmentError> {
    let (date_stamp, amz_date) = utc_amz_timestamps();
    let payload_hash = sha256_hex(body);

    let (canonical_headers, signed_headers, extra_hdr) = if let Some(rng) = range_header {
        (
            format!(
                "host:{host_port}\nrange:{rng}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
            ),
            "host;range;x-amz-content-sha256;x-amz-date",
            format!("Range: {rng}\r\n"),
        )
    } else {
        (
            format!(
                "host:{host_port}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
            ),
            "host;x-amz-content-sha256;x-amz-date",
            String::new(),
        )
    };

    let canonical_request =
        format!("{method}\n{uri_path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", creds.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        creds.access_key_id, credential_scope, signed_headers, signature
    );

    let req_head = format!(
        "{method} {uri_path} HTTP/1.1\r\nHost: {host_port}\r\n{extra_hdr}x-amz-content-sha256: {payload_hash}\r\nx-amz-date: {amz_date}\r\nAuthorization: {authorization}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );

    let mut stream = connect(host_port).map_err(|e| {
        std::io::Error::new(e.kind(), format!("S3 connect {host_port} failed: {e}"))
    })?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(60)))?;
    stream.write_all(req_head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()?;

    const MAX_S3_RESP_BYTES: u64 = 128 * 1024 * 1024 + 65_536;
    let mut resp = Vec::with_capacity(4096);
    stream.take(MAX_S3_RESP_BYTES + 1).read_to_end(&mut resp)?;
    if resp.len() as u64 > MAX_S3_RESP_BYTES {
        return Err(SegmentError::Invalid(
            "S3 response exceeded maximum allowed size".into(),
        ));
    }

    if resp.is_empty() {
        let message = format!("S3 host {host_port} closed the connection without an answer");
        return Err(std::io::Error::new(ErrorKind::UnexpectedEof, message).into());
    }
    let header_end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| SegmentError::Invalid(format!("malformed S3 response from {host_port}")))?;
    let head = std::str::from_utf8(&resp[..header_end])
        .map_err(|e| SegmentError::Invalid(format!("invalid S3 response header utf8: {e}")))?;
    let status_code = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let is_chunked = head.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    let raw_body = &resp[header_end + 4..];
    let resp_body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    let deleted = method == "DELETE" && matches!(status_code, 204 | 404);
    if !matches!(status_code, 200 | 206) && !deleted {
        let msg = String::from_utf8_lossy(&resp_body);
        return Err(SegmentError::Invalid(format!(
            "S3 {method} {uri_path} failed with HTTP {status_code}: {msg}"
        )));
    }
    Ok(resp_body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `empty_trash` gives up on the other objects only for this kind of error.
    #[test]
    fn unreachable_host_is_an_io_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let host = listener.local_addr().unwrap().to_string();
        drop(listener);
        let creds = S3Credentials {
            access_key_id: "id".into(),
            secret_access_key: "secret".into(),
        };
        let result = s3_http_request(&host, "r", &creds, "DELETE", "/b/k", None, &[]);
        let Err(SegmentError::Io(e)) = result else {
            panic!("{result:?}")
        };
        assert!(e.to_string().starts_with("S3 connect"));
    }
}
