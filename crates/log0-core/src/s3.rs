// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::http::{self, Endpoint, Response};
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
    let endpoint = parse_endpoint(&pointer.endpoint)?;
    let creds = S3Credentials::from_env()?;
    let path = pointer.uri_path();
    s3_http_request(
        &endpoint,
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
    /// Part of temporary credentials.
    pub session_token: Option<String>,
}

impl std::fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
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
        // The token of other credentials would make these invalid.
        let own = std::env::var_os("LOG0_S3_ACCESS_KEY_ID").is_some();
        let session_token = match own {
            true => std::env::var("LOG0_S3_SESSION_TOKEN"),
            false => std::env::var("AWS_SESSION_TOKEN"),
        };
        let session_token = session_token.ok().filter(|t| !t.is_empty());
        Ok(Self {
            access_key_id,
            secret_access_key,
            session_token,
        })
    }
}

/// Thread-safe handle for reading byte ranges of an offloaded `data.l0b` from S3.
#[derive(Debug)]
pub struct S3ObjectHandle {
    pub pointer: RemoteSegmentPointer,
    endpoint: Endpoint,
    pub range_requests: AtomicU64,
    pub range_bytes: AtomicU64,
}

impl S3ObjectHandle {
    pub fn new(pointer: RemoteSegmentPointer) -> Result<Self, SegmentError> {
        let endpoint = parse_endpoint(&pointer.endpoint)?;
        Ok(Self {
            pointer,
            endpoint,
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
            &self.endpoint,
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
    let server = parse_endpoint(endpoint)?;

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
        s3_http_request(&server, region, &creds, "PUT", &path, None, &payload)?;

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

fn parse_endpoint(endpoint: &str) -> Result<Endpoint, SegmentError> {
    Endpoint::parse(endpoint, 80).map_err(|e| SegmentError::Invalid(format!("S3: {e}")))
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

/// Fails with `SegmentError::Io` if there was no answer at all: the next request would not get one
/// either.
fn s3_http_request(
    endpoint: &Endpoint,
    region: &str,
    creds: &S3Credentials,
    method: &str,
    uri_path: &str,
    range_header: Option<&str>,
    body: &[u8],
) -> Result<Vec<u8>, SegmentError> {
    let host = endpoint.host_header();
    let (date_stamp, amz_date) = utc_amz_timestamps();
    let payload_hash = sha256_hex(body);

    // In alphabetical order, as the signature requires.
    let mut headers = vec![("host", host.as_str())];
    headers.extend(range_header.map(|range| ("range", range)));
    headers.push(("x-amz-content-sha256", &payload_hash));
    headers.push(("x-amz-date", &amz_date));
    let token = creds.session_token.as_deref();
    headers.extend(token.map(|token| ("x-amz-security-token", token)));
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = headers
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(";");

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

    let sent_headers: String = headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}\r\n"))
        .collect();
    let req_head = format!(
        "{method} {uri_path} HTTP/1.1\r\n{sent_headers}Authorization: {authorization}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );

    const MAX_S3_RESP_BYTES: u64 = 128 * 1024 * 1024 + 65_536;
    let Response { status, body } = http::request(endpoint, &req_head, body, MAX_S3_RESP_BYTES)
        .map_err(|e| {
            let message = format!("S3: {e}");
            match e.kind() {
                ErrorKind::InvalidData => SegmentError::Invalid(message),
                kind => std::io::Error::new(kind, message).into(),
            }
        })?;

    let deleted = method == "DELETE" && matches!(status, 204 | 404);
    if !matches!(status, 200 | 206) && !deleted {
        let msg = String::from_utf8_lossy(&body);
        return Err(SegmentError::Invalid(format!(
            "S3 {method} {uri_path} failed with HTTP {status}: {msg}"
        )));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `empty_trash` gives up on the other objects only for this kind of error.
    #[test]
    fn unreachable_host_is_an_io_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let host = parse_endpoint(&listener.local_addr().unwrap().to_string()).unwrap();
        drop(listener);
        let creds = S3Credentials {
            access_key_id: "id".into(),
            secret_access_key: "secret".into(),
            session_token: None,
        };
        let result = s3_http_request(&host, "r", &creds, "DELETE", "/b/k", None, &[]);
        let Err(SegmentError::Io(e)) = result else {
            panic!("{result:?}")
        };
        assert!(e.to_string().starts_with("S3: connect"));
    }
}
