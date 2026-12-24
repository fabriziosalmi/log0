// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! The storage side of `log0 serve`: the segments being served, the buffer of rows on their way
//! to a segment, and background compaction.

use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use log0_core::{
    CompactReport, Database, IngestConfig, ParsedRow, SegmentBuilder, SegmentError, Wal, WalSync,
    compact_segments, count_compactable, prune_before, wal, write_segment,
};
use tokio::sync::{Semaphore, SemaphorePermit, mpsc, oneshot};
use tokio::task::JoinHandle;

#[derive(Default)]
pub struct Metrics {
    pub ingested_rows: AtomicU64,
    pub ingested_bytes: AtomicU64,
    pub flushed_segments: AtomicU64,
    pub compactions_total: AtomicU64,
    pub queries_total: AtomicU64,
    pub blocks_scanned: AtomicU64,
    pub blocks_pruned: AtomicU64,
    pub flush_errors: AtomicU64,
    pub compact_errors: AtomicU64,
    pub peer_errors: AtomicU64,
    pub wal_errors: AtomicU64,
    pub rejected_rows: AtomicU64,
    pub buffered_rows: AtomicU64,
}

impl Metrics {
    pub fn count_ingested(&self, rows: usize, bytes: usize) {
        self.ingested_rows.fetch_add(rows as u64, Ordering::Relaxed);
        self.ingested_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

/// Keeps other `log0 serve` processes away from the write-ahead log of `db_dir`. Held until the
/// returned file is dropped.
pub fn lock_for_serving(db_dir: &Path) -> Result<File, Box<dyn std::error::Error>> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(db_dir.join("serve.lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(format!(
            "{} is already served by another log0 process",
            db_dir.display()
        )
        .into()),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

/// The segments being served. Queries work on a snapshot, so they neither block nor are blocked
/// by flushes and compactions.
pub struct Store {
    dir: PathBuf,
    current: RwLock<Arc<Database>>,
    /// Orders refreshes, so that an older listing never overwrites a newer one.
    refreshing: Mutex<()>,
}

impl Store {
    pub fn open(dir: PathBuf) -> Result<Self, SegmentError> {
        Ok(Self {
            current: RwLock::new(Arc::new(Database::open(&dir)?)),
            refreshing: Mutex::new(()),
            dir,
        })
    }

    pub fn snapshot(&self) -> Arc<Database> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Picks up segments added, merged, archived, or removed by this or any other process.
    pub fn refresh(&self) -> Result<(), SegmentError> {
        let _guard = self
            .refreshing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let next = Arc::new(self.snapshot().refreshed(&self.dir)?);
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = next;
        Ok(())
    }
}

/// Background compaction settings.
pub struct Compactor {
    pub target_rows: usize,
    pub max_span_ns: i64,
    pub ingest: IngestConfig,
}

impl Compactor {
    pub fn run(&self, store: &Store, metrics: &Metrics) -> Result<CompactReport, String> {
        let res = compact_segments(&store.dir, self.target_rows, self.max_span_ns, &self.ingest);
        let refreshed = store.refresh();
        let res = res.and_then(|rep| refreshed.map(|()| rep));
        match &res {
            Ok(rep) if rep.rows_compacted > 0 => {
                metrics.compactions_total.fetch_add(1, Ordering::Relaxed);
            }
            Ok(_) => {}
            Err(_) => _ = metrics.compact_errors.fetch_add(1, Ordering::Relaxed),
        }
        res.map_err(|e| format!("compact failed: {e}"))
    }
}

pub async fn run_auto_compaction(
    store: Arc<Store>,
    compactor: Arc<Compactor>,
    metrics: Arc<Metrics>,
    interval: Duration,
    min_segments: usize,
) {
    loop {
        tokio::time::sleep(interval).await;
        let (store, compactor, metrics) = (store.clone(), compactor.clone(), metrics.clone());
        let res = tokio::task::spawn_blocking(move || {
            let small = count_compactable(
                &store.snapshot(),
                compactor.target_rows,
                compactor.max_span_ns,
                compactor.ingest.max_segment_bytes,
            );
            if small >= min_segments.max(2) {
                compactor.run(&store, &metrics)?;
            }
            Ok::<_, String>(())
        })
        .await;
        if let Ok(Err(e)) = res {
            eprintln!("[log0 serve] auto-compact error: {e}");
        }
    }
}

/// Drops segments once all their rows are older than `retention`.
pub async fn run_retention(store: Arc<Store>, retention: Duration) {
    // Often enough to be exact to 1%, without scanning needlessly.
    let interval = (retention / 100).clamp(Duration::from_secs(1), Duration::from_secs(3600));
    loop {
        let store = store.clone();
        let res = tokio::task::spawn_blocking(move || {
            let cutoff_ns = crate::server::now_ns().saturating_sub(retention.as_nanos() as i64);
            let rep = prune_before(&store.dir, cutoff_ns)?;
            if rep.segments_removed > 0 {
                println!(
                    "[log0 serve] retention: dropped {} segments ({} rows)",
                    rep.segments_removed, rep.rows_removed
                );
                store.refresh()?;
            }
            if let Some(e) = rep.s3_error {
                eprintln!(
                    "[log0 serve] retention: {} S3 objects still to delete: {e}",
                    rep.s3_deletes_pending
                );
            }
            Ok::<_, SegmentError>(())
        })
        .await;
        if let Ok(Err(e)) = res {
            eprintln!("[log0 serve] retention error: {e}");
        }
        tokio::time::sleep(interval).await;
    }
}

/// Rows of one request, with their encoding for the write-ahead log.
pub struct Batch {
    rows: Vec<ParsedRow>,
    frame: Vec<u8>,
}

impl Batch {
    pub fn new(rows: Vec<ParsedRow>) -> Self {
        let frame = wal::encode_frame(&rows);
        Self { rows, frame }
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }
}

type Reply<T> = oneshot::Sender<Result<T, String>>;

enum Msg {
    Store(Batch, Option<Reply<()>>),
    Flush(Reply<usize>),
}

/// The way into the buffer.
#[derive(Clone)]
pub struct IngestQueue {
    tx: mpsc::Sender<Msg>,
    /// KiB of request bodies being processed.
    in_flight: Arc<Semaphore>,
}

impl IngestQueue {
    const MAX_IN_FLIGHT_KIB: u32 = 128 * 1024;

    /// Waits until a body of `bytes` fits in the memory set aside for ingestion.
    pub async fn reserve(&self, bytes: usize) -> Option<SemaphorePermit<'_>> {
        let kib = u32::try_from(bytes / 1024 + 1).unwrap_or(u32::MAX);
        let kib = kib.min(Self::MAX_IN_FLIGHT_KIB);
        self.in_flight.acquire_many(kib).await.ok()
    }

    /// Returns once the rows survive a crash.
    pub async fn store(&self, batch: Batch) -> Result<(), String> {
        if batch.rows.is_empty() {
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        self.request(Msg::Store(batch, Some(tx)), rx).await
    }

    /// Returns once the rows are queued.
    pub async fn store_unacknowledged(&self, batch: Batch) -> Result<(), String> {
        if batch.rows.is_empty() {
            return Ok(());
        }
        let sent = self.tx.send(Msg::Store(batch, None)).await;
        sent.map_err(|_| "the server is shutting down".into())
    }

    /// Writes buffered rows into a segment, making them visible to queries.
    pub async fn flush(&self) -> Result<usize, String> {
        let (tx, rx) = oneshot::channel();
        self.request(Msg::Flush(tx), rx).await
    }

    async fn request<T>(
        &self,
        msg: Msg,
        reply: oneshot::Receiver<Result<T, String>>,
    ) -> Result<T, String> {
        let closed = || "the server is shutting down".to_string();
        self.tx.send(msg).await.map_err(|_| closed())?;
        reply.await.map_err(|_| closed())?
    }
}

/// Rows accepted but not in a segment yet. They are logged first, so that a crash cannot lose
/// what a client was told is stored.
pub struct Buffer {
    store: Arc<Store>,
    metrics: Arc<Metrics>,
    cfg: IngestConfig,
    wal: Wal,
    builder: SegmentBuilder,
    /// Set after a failed flush: writing a segment only to fail again is expensive.
    retry_at: Option<Instant>,
}

impl Buffer {
    const RETRY_DELAY: Duration = Duration::from_secs(1);

    pub fn new(
        store: Arc<Store>,
        metrics: Arc<Metrics>,
        cfg: IngestConfig,
        sync: WalSync,
    ) -> std::io::Result<Self> {
        Ok(Self {
            wal: Wal::new(&store.dir, sync)?,
            builder: cfg.new_builder(),
            retry_at: None,
            store,
            metrics,
            cfg,
        })
    }

    /// Runs until every `IngestQueue` is dropped.
    pub fn spawn(mut self, flush_every: Duration) -> (IngestQueue, JoinHandle<()>) {
        const MAX_GROUP: usize = 64;
        let (tx, mut rx) = mpsc::channel(MAX_GROUP);
        let queue = IngestQueue {
            tx,
            in_flight: Arc::new(Semaphore::new(IngestQueue::MAX_IN_FLIGHT_KIB as usize)),
        };
        let writer = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(flush_every);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut msgs = Vec::with_capacity(MAX_GROUP);
            loop {
                tokio::select! {
                    n = rx.recv_many(&mut msgs, MAX_GROUP) => {
                        if n == 0 {
                            break;
                        }
                        tokio::task::block_in_place(|| self.handle(msgs.drain(..)));
                    }
                    _ = ticker.tick() => tokio::task::block_in_place(|| {
                        self.flush_logged();
                        // Changes made by other processes.
                        if let Err(e) = self.store.refresh() {
                            eprintln!("[log0 serve] refresh error: {e}");
                        }
                    }),
                }
            }
            tokio::task::block_in_place(|| self.flush_logged());
        });
        (queue, writer)
    }

    fn handle(&mut self, msgs: impl Iterator<Item = Msg>) {
        let mut group = Vec::new();
        for msg in msgs {
            match msg {
                Msg::Store(batch, reply) => group.push((batch, reply)),
                Msg::Flush(reply) => {
                    self.accept(std::mem::take(&mut group));
                    let _ = reply.send(self.flush());
                }
            }
        }
        self.accept(group);
    }

    /// Logs a group of batches with a single fsync, then buffers and acknowledges them.
    fn accept(&mut self, group: Vec<(Batch, Option<Reply<()>>)>) {
        if group.is_empty() {
            return;
        }
        // Full, or without a usable log, because of an earlier failure.
        if self.must_flush() && self.retry_at.is_none_or(|t| t <= Instant::now()) {
            self.flush_logged();
        }
        let logged = if self.must_flush() {
            Err("segments cannot be written: see the server log".to_string())
        } else {
            let frames = group.iter().map(|(batch, _)| batch.frame.as_slice());
            self.wal.append(frames).map_err(|e| {
                self.metrics.wal_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!("[log0 serve] write-ahead log error: {e}");
                format!("write-ahead log: {e}")
            })
        };
        for (batch, reply) in group {
            if logged.is_ok() {
                for row in batch.rows {
                    self.builder
                        .push_row(row.ts_ns, &row.stream, row.severity, row.fields);
                }
            } else {
                let rejected = batch.rows.len() as u64;
                self.metrics
                    .rejected_rows
                    .fetch_add(rejected, Ordering::Relaxed);
            }
            if let Some(reply) = reply {
                let _ = reply.send(logged.clone());
            }
        }
        self.count_buffered();
        if logged.is_ok() && self.must_flush() {
            self.flush_logged();
        }
    }

    fn must_flush(&self) -> bool {
        self.cfg.is_full(&self.builder) || self.wal.is_broken()
    }

    fn count_buffered(&self) {
        let rows = self.builder.len() as u64;
        self.metrics.buffered_rows.store(rows, Ordering::Relaxed);
    }

    fn flush_logged(&mut self) {
        if let Err(e) = self.flush() {
            eprintln!("[log0 serve] {e}");
        }
    }

    /// Moves the buffered rows into a segment. On error they stay buffered and logged.
    fn flush(&mut self) -> Result<usize, String> {
        let rows = self.builder.len();
        if rows > 0 {
            self.builder.wal_ids = self.wal.current_id().map(Into::into).into_iter().collect();
            if let Err(e) = write_segment(&self.store.dir, &self.builder) {
                self.retry_at = Some(Instant::now() + Self::RETRY_DELAY);
                self.metrics.flush_errors.fetch_add(1, Ordering::Relaxed);
                return Err(format!("segment flush failed: {e}"));
            }
            self.builder = self.cfg.new_builder();
            self.metrics
                .flushed_segments
                .fetch_add(1, Ordering::Relaxed);
            self.count_buffered();
        }
        self.retry_at = None;
        if (rows > 0 || self.wal.is_broken())
            && let Err(e) = self.wal.rotate()
        {
            // Harmless: the segment tells that the file must not be replayed.
            eprintln!("[log0 serve] cannot delete a write-ahead log file: {e}");
        }
        if rows > 0 {
            self.store
                .refresh()
                .map_err(|e| format!("segment open failed: {e}"))?;
        }
        Ok(rows)
    }
}
