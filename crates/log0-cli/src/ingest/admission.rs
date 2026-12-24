// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! Keeps the memory used by requests in progress within limits, whatever clients send.
//!
//! A request goes through these queues, always in this order, so they cannot deadlock: for the
//! memory of its body, for its turn if it is large, for a CPU to decode it, and for the memory of
//! its rows.
//!
//! How large a request is once decoded is known only by decoding it, so each is first tried as a
//! small one. Otherwise the memory needed would grow with the number of CPUs.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use log0_core::{MAX_ROW_BYTES, ParsedRow};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::server::AppState;

/// Largest request body, as sent.
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Memory for the bodies of all requests, as sent.
const BODIES_BYTES: usize = 256 * 1024 * 1024;
/// Memory for the rows of all requests, and therefore of any request.
const ROWS_BYTES: usize = 512 * 1024 * 1024;
/// A stalled client must not keep others waiting for the memory set aside for its body.
const BODY_TIMEOUT: Duration = Duration::from_secs(60);

pub struct Admission {
    /// In KiB.
    bodies: Arc<Semaphore>,
    /// One request at a time.
    large: Arc<Semaphore>,
    /// In requests.
    working: Arc<Semaphore>,
    /// In KiB.
    rows: Arc<Semaphore>,
}

fn kib(bytes: usize) -> u32 {
    u32::try_from(bytes.div_ceil(1024).max(1)).unwrap_or(u32::MAX)
}

async fn acquire(semaphore: &Arc<Semaphore>, n: u32) -> OwnedSemaphorePermit {
    let permit = semaphore.clone().acquire_many_owned(n).await;
    permit.expect("the semaphore is never closed")
}

impl Admission {
    pub fn new() -> Self {
        let cpus = std::thread::available_parallelism().map_or(2, |n| n.get().max(2));
        Self {
            bodies: Arc::new(Semaphore::new(BODIES_BYTES / 1024)),
            large: Arc::new(Semaphore::new(1)),
            working: Arc::new(Semaphore::new(cpus)),
            rows: Arc::new(Semaphore::new(ROWS_BYTES / 1024)),
        }
    }

    pub async fn large(&self) -> OwnedSemaphorePermit {
        acquire(&self.large, 1).await
    }

    pub async fn work(&self) -> OwnedSemaphorePermit {
        acquire(&self.working, 1).await
    }

    /// Waits until rows of `bytes` fit next to those not yet in the buffer.
    pub async fn rows(&self, bytes: usize) -> OwnedSemaphorePermit {
        acquire(&self.rows, kib(bytes.min(ROWS_BYTES))).await
    }
}

/// The body of a request, with its share of the memory for bodies.
pub struct Body {
    pub bytes: Bytes,
    _permit: OwnedSemaphorePermit,
}

#[cfg(test)]
impl Body {
    pub fn of(bytes: Vec<u8>) -> Self {
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned();
        Self {
            bytes: bytes.into(),
            _permit: permit.unwrap(),
        }
    }
}

impl FromRequest<Arc<AppState>> for Body {
    type Rejection = Response;

    async fn from_request(req: Request, state: &Arc<AppState>) -> Result<Self, Response> {
        let declared = req.headers().get(header::CONTENT_LENGTH);
        let declared = declared.and_then(|v| v.to_str().ok()?.parse::<usize>().ok());
        // The length of a chunked body is known only at the end.
        let expected = declared.map_or(MAX_BODY_BYTES, |n| n.min(MAX_BODY_BYTES));
        let mut permit = acquire(&state.admission.bodies, kib(expected)).await;
        let bytes = tokio::time::timeout(BODY_TIMEOUT, Bytes::from_request(req, state))
            .await
            .map_err(|_| (StatusCode::REQUEST_TIMEOUT, "the body is late").into_response())?
            .map_err(IntoResponse::into_response)?;
        let excess = kib(expected).saturating_sub(kib(bytes.len()));
        drop(permit.split(excess as usize));
        Ok(Self {
            bytes,
            _permit: permit,
        })
    }
}

/// What one request may use while it is decoded.
#[derive(Clone, Copy)]
pub struct Size {
    /// Largest decompressed body.
    pub body: usize,
    pub rows: usize,
}

pub const SMALL: Size = Size {
    body: 16 * 1024 * 1024,
    rows: 32 * 1024 * 1024,
};
pub const LARGE: Size = Size {
    body: 128 * 1024 * 1024,
    rows: ROWS_BYTES,
};

/// Memory that one request may still use once decoded. Small bodies can describe very large
/// rows, for example with labels shared by many lines.
pub struct Budget {
    left: AtomicUsize,
    exceeded: AtomicBool,
}

impl Budget {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::of(ROWS_BYTES)
    }

    pub fn of(bytes: usize) -> Self {
        Self {
            left: AtomicUsize::new(bytes),
            exceeded: AtomicBool::new(false),
        }
    }

    /// Whether the request failed because it is too large, and not because it is malformed.
    pub fn is_exceeded(&self) -> bool {
        self.exceeded.load(Ordering::Relaxed)
    }

    pub fn spend(&self, bytes: usize) -> Result<(), String> {
        // `fetch_update` is deprecated for a method that the minimum supported Rust lacks.
        let mut left = self.left.load(Ordering::Relaxed);
        while let Some(rest) = left.checked_sub(bytes) {
            let swapped =
                self.left
                    .compare_exchange_weak(left, rest, Ordering::Relaxed, Ordering::Relaxed);
            match swapped {
                Ok(_) => return Ok(()),
                Err(current) => left = current,
            }
        }
        Err(self.exceed("the request takes too much memory: send fewer rows".into()))
    }

    /// Accounts for a JSON document that is about to be read as a whole.
    pub fn spend_json(&self, body: &[u8]) -> Result<(), String> {
        self.spend(body.len().saturating_mul(8))
    }

    fn exceed(&self, message: String) -> String {
        self.exceeded.store(true, Ordering::Relaxed);
        message
    }

    /// Checks the size of a row before it is parsed.
    pub fn check_line<'a>(&self, line: &'a str) -> Result<&'a str, String> {
        self.check_row(line.len())?;
        Ok(line)
    }

    fn check_row(&self, bytes: usize) -> Result<(), String> {
        if bytes > MAX_ROW_BYTES {
            return Err(self.exceed(format!(
                "a row of {bytes} bytes is over the limit of {MAX_ROW_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Accepts a row if it can be stored and fits in the request.
    pub fn accept(&self, row: ParsedRow) -> Result<ParsedRow, String> {
        let bytes = row.mem_bytes();
        self.check_row(bytes)?;
        self.spend(bytes)?;
        Ok(row)
    }
}
