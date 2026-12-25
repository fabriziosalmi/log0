// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! The storage side of `log0 serve`: the segments being served, the buffer of rows on their way
//! to a segment, and background compaction.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use log0_core::{
    CompactReport, Database, IngestConfig, ParsedRow, SegmentBuilder, SegmentError, Wal, WalSync,
    compact_segments, count_compactable, empty_trash, prune_before, wal, write_segment,
};
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};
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
        let db = Database::open(&dir)?;
        report_unreadable(&Database::default(), &db);
        Ok(Self {
            current: RwLock::new(Arc::new(db)),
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
        let current = self.snapshot();
        let next = Arc::new(current.refreshed(&self.dir)?);
        report_unreadable(&current, &next);
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = next;
        Ok(())
    }
}

/// Logs the segments that were readable in `old`, or not there.
fn report_unreadable(old: &Database, new: &Database) {
    for (dir, e) in &new.unreadable {
        if !old.unreadable.iter().any(|(known, _)| known == dir) {
            eprintln!(
                "[log0 serve] WARNING: {} cannot be read, and its rows are missing from results: {e}",
                dir.display()
            );
        }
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

/// Deletes the S3 objects of segments that were removed, once no query can need them.
pub async fn run_cleanup(store: Arc<Store>) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let store = store.clone();
        let res = tokio::task::spawn_blocking(move || empty_trash(&store.dir)).await;
        let error = match res {
            Ok(Ok(trash)) => trash.error,
            Ok(Err(e)) => Some(e),
            Err(_) => None,
        };
        if let Some(e) = error {
            eprintln!("[log0 serve] cannot delete the S3 objects of removed segments: {e}");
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
    bytes: usize,
    /// The share of memory that the rows take until they are in the buffer.
    pub permit: Option<OwnedSemaphorePermit>,
}

impl Batch {
    pub fn new(rows: Vec<ParsedRow>) -> Self {
        let frame = wal::encode_frame(&rows);
        Self {
            bytes: rows.iter().map(ParsedRow::mem_bytes).sum(),
            rows,
            frame,
            permit: None,
        }
    }

    /// Memory taken by the rows, roughly.
    pub fn mem_bytes(&self) -> usize {
        self.bytes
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
}

impl IngestQueue {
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
///
/// While one full buffer is written as a segment in the background, the next one is filled.
pub struct Buffer {
    store: Arc<Store>,
    metrics: Arc<Metrics>,
    cfg: IngestConfig,
    wal: Wal,
    builder: SegmentBuilder,
    sealed: Option<Sealed>,
}

/// A buffer that takes no more rows, on its way to a segment.
struct Sealed {
    builder: Arc<SegmentBuilder>,
    state: Writing,
}

enum Writing {
    Running(std::thread::JoinHandle<Result<(), String>>),
    /// Writing a segment only to fail again is expensive.
    Failed {
        error: String,
        retry_at: Instant,
    },
}

/// Writes `builder` as a segment, and makes it visible to queries.
fn write_sealed(store: &Store, metrics: &Metrics, builder: &SegmentBuilder) -> Result<(), String> {
    write_segment(&store.dir, builder).map_err(|e| format!("segment flush failed: {e}"))?;
    metrics.flushed_segments.fetch_add(1, Ordering::Relaxed);
    metrics
        .buffered_rows
        .fetch_sub(builder.len() as u64, Ordering::Relaxed);
    for id in &builder.wal_ids {
        if let Err(e) = wal::forget(&store.dir, id) {
            // Harmless: the segment tells that the file must not be replayed.
            eprintln!("[log0 serve] cannot delete a write-ahead log file: {e}");
        }
    }
    // The rows are stored, so this must not lead to a retry. Every tick refreshes again.
    if let Err(e) = store.refresh() {
        eprintln!("[log0 serve] segment open failed: {e}");
    }
    Ok(())
}

impl Buffer {
    const RETRY_DELAY: Duration = Duration::from_secs(1);
    /// Two buffers larger than this must not be in memory at the same time.
    const MAX_BACKGROUND_BYTES: usize = 256 * 1024 * 1024;

    pub fn new(
        store: Arc<Store>,
        metrics: Arc<Metrics>,
        cfg: IngestConfig,
        sync: WalSync,
    ) -> std::io::Result<Self> {
        Ok(Self {
            wal: Wal::new(&store.dir, sync)?,
            builder: cfg.new_builder(),
            sealed: None,
            store,
            metrics,
            cfg,
        })
    }

    /// Runs until every `IngestQueue` is dropped.
    pub fn spawn(mut self, flush_every: Duration) -> (IngestQueue, JoinHandle<()>) {
        const MAX_GROUP: usize = 64;
        let (tx, mut rx) = mpsc::channel(MAX_GROUP);
        let queue = IngestQueue { tx };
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
                        self.flush_in_background();
                        // Changes made by other processes.
                        if let Err(e) = self.store.refresh() {
                            eprintln!("[log0 serve] refresh error: {e}");
                        }
                    }),
                }
            }
            // Errors are already logged.
            let _ = tokio::task::block_in_place(|| self.flush());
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

    /// Logs a group of batches with a single fsync, then acknowledges and buffers them.
    fn accept(&mut self, group: Vec<(Batch, Option<Reply<()>>)>) {
        if group.is_empty() {
            return;
        }
        // Full while the previous buffer was still being written, or without a usable log.
        if self.must_flush() {
            self.settle(false);
            self.flush_in_background();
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
        let mut batches = Vec::with_capacity(group.len());
        for (batch, reply) in group {
            // The rows are safe: the client can go on while they are buffered.
            if let Some(reply) = reply {
                let _ = reply.send(logged.clone());
            }
            batches.push(batch);
        }
        let rows = batches.iter().map(|b| b.rows.len() as u64).sum::<u64>();
        if logged.is_err() {
            self.metrics
                .rejected_rows
                .fetch_add(rows, Ordering::Relaxed);
            return;
        }
        for batch in batches {
            for row in batch.rows {
                self.builder
                    .push_row(row.ts_ns, &row.stream, row.severity, row.fields);
            }
        }
        self.metrics
            .buffered_rows
            .fetch_add(rows, Ordering::Relaxed);
        if self.must_flush() {
            self.flush_in_background();
        }
    }

    fn must_flush(&self) -> bool {
        self.cfg.is_full(&self.builder) || self.wal.is_broken()
    }

    /// Starts to write the buffered rows, unless the previous buffer is not written yet.
    fn flush_in_background(&mut self) {
        self.poll();
        if self.sealed.is_none() {
            let large = self.builder.mem_bytes() > Self::MAX_BACKGROUND_BYTES;
            self.seal();
            if large {
                self.settle(false);
            }
        }
    }

    /// Hands the buffered rows over to the background. Nothing else may be there.
    fn seal(&mut self) {
        if self.builder.is_empty() {
            if self.wal.is_broken()
                && let Err(e) = self.wal.rotate()
            {
                eprintln!("[log0 serve] cannot delete a write-ahead log file: {e}");
            }
            return;
        }
        let mut builder = std::mem::replace(&mut self.builder, self.cfg.new_builder());
        builder.wal_ids = self.wal.seal().into_iter().collect();
        self.write(Arc::new(builder));
    }

    fn write(&mut self, builder: Arc<SegmentBuilder>) {
        let job = {
            let (store, metrics) = (self.store.clone(), self.metrics.clone());
            let builder = builder.clone();
            move || write_sealed(&store, &metrics, &builder)
        };
        let thread = std::thread::Builder::new().name("log0-flush".into());
        let state = match thread.spawn(job) {
            Ok(thread) => Writing::Running(thread),
            Err(e) => self.failed(format!("cannot start a thread: {e}")),
        };
        self.sealed = Some(Sealed { builder, state });
    }

    fn failed(&self, error: String) -> Writing {
        self.metrics.flush_errors.fetch_add(1, Ordering::Relaxed);
        eprintln!("[log0 serve] {error}");
        Writing::Failed {
            error,
            retry_at: Instant::now() + Self::RETRY_DELAY,
        }
    }

    /// Takes note of a finished write, and starts a failed one again when it is time.
    fn poll(&mut self) {
        match &self.sealed {
            Some(Sealed {
                state: Writing::Running(thread),
                ..
            }) if thread.is_finished() => self.settle(false),
            Some(Sealed {
                state: Writing::Failed { retry_at, .. },
                builder,
            }) if *retry_at <= Instant::now() => self.write(builder.clone()),
            _ => {}
        }
    }

    /// Waits for the write in progress. With `retry`, a write that failed before is repeated.
    fn settle(&mut self, retry: bool) {
        if let Some(Sealed {
            state: Writing::Failed { retry_at, .. },
            builder,
        }) = &self.sealed
            && (retry || *retry_at <= Instant::now())
        {
            self.write(builder.clone());
        }
        if let Some(Sealed { state, builder }) = self.sealed.take() {
            let state = match state {
                Writing::Running(thread) => match thread.join() {
                    Ok(Ok(())) => return,
                    Ok(Err(e)) => self.failed(e),
                    Err(_) => self.failed("segment flush failed: it panicked".into()),
                },
                failed => failed,
            };
            self.sealed = Some(Sealed { builder, state });
        }
    }

    /// Moves all rows into segments, and waits for them to be visible. Returns how many they
    /// were. On error they stay buffered and logged.
    fn flush(&mut self) -> Result<usize, String> {
        let mut rows = 0;
        for next in [false, true] {
            if next {
                self.seal();
            }
            rows += self.sealed.as_ref().map_or(0, |s| s.builder.len());
            self.settle(true);
            if let Some(Sealed {
                state: Writing::Failed { error, .. },
                ..
            }) = &self.sealed
            {
                return Err(error.clone());
            }
        }
        self.store
            .refresh()
            .map_err(|e| format!("segment open failed: {e}"))?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        dir: PathBuf,
        store: Arc<Store>,
        metrics: Arc<Metrics>,
        queue: IngestQueue,
        writer: JoinHandle<()>,
    }

    fn start(name: &str, max_rows: usize) -> Fixture {
        let dir = std::env::temp_dir().join(format!("log0-engine-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(dir.clone()).unwrap());
        let metrics = Arc::new(Metrics::default());
        let cfg = IngestConfig {
            max_segment_rows: max_rows,
            ..IngestConfig::default()
        };
        let buffer = Buffer::new(store.clone(), metrics.clone(), cfg, WalSync::Off).unwrap();
        let (queue, writer) = buffer.spawn(Duration::from_secs(3600));
        Fixture {
            dir,
            store,
            metrics,
            queue,
            writer,
        }
    }

    fn batch(n: i64) -> Batch {
        let row = |i| ParsedRow {
            ts_ns: i,
            stream: "s".into(),
            severity: 3,
            fields: Vec::new(),
        };
        Batch::new((n * 10..n * 10 + 10).map(row).collect())
    }

    fn stored_rows(store: &Store) -> usize {
        let db = store.snapshot();
        db.segments.iter().map(|s| s.manifest.rows).sum()
    }

    fn logs(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir.join("wal")).map_or(0, Iterator::count)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn full_buffers_are_written_while_others_fill() {
        let f = start("background", 25);
        for n in 0..100 {
            f.queue.store(batch(n)).await.unwrap();
        }
        assert!(f.metrics.flushed_segments.load(Ordering::Relaxed) > 10);
        f.queue.flush().await.unwrap();
        assert_eq!(stored_rows(&f.store), 1000);
        assert_eq!(f.metrics.buffered_rows.load(Ordering::Relaxed), 0);
        assert_eq!(logs(&f.dir), 0);

        // What is still buffered at shutdown is written too.
        f.queue.store(batch(100)).await.unwrap();
        drop(f.queue);
        f.writer.await.unwrap();
        assert_eq!(stored_rows(&f.store), 1010);
        assert_eq!(logs(&f.dir), 0);
        std::fs::remove_dir_all(&f.dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failed_background_writes_lose_and_repeat_nothing() {
        let f = start("failing", 25);
        let away = f.dir.with_extension("away");
        let _ = std::fs::remove_dir_all(&away);
        f.queue.store(batch(0)).await.unwrap();

        // No segment can be written, and no log can be started.
        std::fs::rename(&f.dir, &away).unwrap();
        std::fs::write(&f.dir, "").unwrap();
        assert!(f.queue.flush().await.is_err());
        let mut accepted = 1;
        for n in 1..20 {
            accepted += usize::from(f.queue.store(batch(n)).await.is_ok());
        }
        assert!(accepted < 20);
        assert_eq!(stored_rows(&f.store), 0);
        assert!(f.metrics.flush_errors.load(Ordering::Relaxed) > 0);

        std::fs::remove_file(&f.dir).unwrap();
        std::fs::rename(&away, &f.dir).unwrap();
        f.queue.flush().await.unwrap();
        assert_eq!(stored_rows(&f.store), accepted * 10);
        f.queue.store(batch(20)).await.unwrap();
        f.queue.flush().await.unwrap();
        assert_eq!(stored_rows(&f.store), (accepted + 1) * 10);
        assert_eq!(f.metrics.buffered_rows.load(Ordering::Relaxed), 0);
        assert_eq!(logs(&f.dir), 0);
        std::fs::remove_dir_all(&f.dir).unwrap();
    }
}
