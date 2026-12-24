// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! How segments enter and leave a database directory. Several processes may share it
//! (`log0 serve`, `log0 ingest`, `log0 compact`), and any of them may crash at any point.
//!
//! - Every change of the visible set is a single directory rename.
//! - Segment names are never reused.
//! - Segments are built in, and deleted from, `tmp_*` directories, which readers ignore.
//! - A compacted segment lists the segments it replaces in `replaces.json`. Readers hide those
//!   from the moment it appears, so rows are never missing or served twice. The file goes away
//!   once the replaced segments are deleted.

use std::collections::HashSet;
use std::fs::{self, File, TryLockError};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::s3::{REMOTE, delete_remote_data, remote_pointer};
use crate::segment::{SegmentBuilder, SegmentError, SegmentManifest};

const REPLACES: &str = "replaces.json";
const LOCK_FILE: &str = "maintenance.lock";
/// Pruned segments whose S3 object is still to be deleted.
pub(crate) const TRASH_PREFIX: &str = "tmp_trash_";
/// Temporary directories untouched for this long belong to a crashed process.
const STALE_TMP: Duration = Duration::from_secs(3600);

/// Makes creations, renames, and deletions inside `dir` durable.
pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
    // Directories cannot be opened as files on Windows.
    if cfg!(unix) {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Writes a small file so that it is either complete and durable, or absent.
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    sync_dir(path.parent().unwrap_or(Path::new(".")))
}

fn read_replaces(seg_dir: &Path) -> Result<Vec<String>, SegmentError> {
    match fs::read(seg_dir.join(REPLACES)) {
        Ok(raw) => Ok(serde_json::from_slice(&raw)?),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Subdirectories of `db_dir`, by name.
fn list_dirs(db_dir: &Path) -> Result<Vec<(String, PathBuf)>, SegmentError> {
    let mut dirs = Vec::new();
    for entry in fs::read_dir(db_dir)? {
        let entry = entry?;
        if entry.path().is_dir() {
            let name = entry.file_name().to_string_lossy().into_owned();
            dirs.push((name, entry.path()));
        }
    }
    dirs.sort();
    Ok(dirs)
}

fn is_tmp(name: &str) -> bool {
    name.starts_with("tmp_") || name.contains(".tmp")
}

/// Visible segment directories, sorted by name. Fails if `db_dir` does not exist.
pub(crate) fn list_segment_dirs(db_dir: &Path) -> Result<Vec<PathBuf>, SegmentError> {
    let list = || {
        let mut dirs = list_dirs(db_dir)?;
        dirs.retain(|(name, _)| !is_tmp(name));
        Ok::<_, SegmentError>(dirs)
    };
    let mut dirs = list()?;
    loop {
        let mut replaced = HashSet::new();
        for (_, path) in &dirs {
            replaced.extend(read_replaces(path)?);
        }
        let visible = dirs
            .iter()
            .filter(|(name, path)| !replaced.contains(name) && path.join("manifest.json").exists())
            .map(|(_, path)| path.clone())
            .collect();
        // Reading a directory is not atomic: a compaction that commits meanwhile could show
        // neither its result nor its sources.
        let again = list()?;
        if again == dirs {
            return Ok(visible);
        }
        dirs = again;
    }
}

/// A path under `db_dir` that no thread or process has used or will use. Names sort by creation
/// time.
pub(crate) fn unique_dir(db_dir: &Path, prefix: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    db_dir.join(format!("{prefix}{nanos}_{}_{n}", std::process::id()))
}

/// Writes `builder` as a new segment. The segment is durable and visible on return, and nothing
/// is visible on error.
pub fn write_segment(
    db_dir: &Path,
    builder: &SegmentBuilder,
) -> Result<(PathBuf, SegmentManifest, u64), SegmentError> {
    publish(db_dir, builder, &[])
}

/// Writes `builder` as a segment that takes the place of `replaced`, in one atomic step.
pub(crate) fn replace_segments(
    db_dir: &Path,
    builder: &SegmentBuilder,
    replaced: &[PathBuf],
) -> Result<(), SegmentError> {
    let (dir, ..) = publish(db_dir, builder, replaced)?;
    finish_replacement(db_dir, &dir)
}

fn publish(
    db_dir: &Path,
    builder: &SegmentBuilder,
    replaced: &[PathBuf],
) -> Result<(PathBuf, SegmentManifest, u64), SegmentError> {
    let tmp = unique_dir(db_dir, "tmp_seg_");
    let dir = unique_dir(db_dir, "seg_");
    let commit = || -> Result<_, SegmentError> {
        let written = builder.flush(&tmp)?;
        if !replaced.is_empty() {
            let names: Vec<String> = replaced.iter().map(|p| dir_name(p)).collect();
            write_atomic(&tmp.join(REPLACES), &serde_json::to_vec(&names)?)?;
        }
        fs::rename(&tmp, &dir)?;
        // Not known to be durable: take it back, or a caller that retries would store it twice.
        sync_dir(db_dir).inspect_err(|_| _ = fs::rename(&dir, &tmp))?;
        Ok(written)
    };
    let (manifest, bytes) = commit().inspect_err(|_| _ = fs::remove_dir_all(&tmp))?;
    Ok((dir, manifest, bytes))
}

/// Deletes the segments replaced by `seg_dir`, which are already hidden.
fn finish_replacement(db_dir: &Path, seg_dir: &Path) -> Result<(), SegmentError> {
    let names = read_replaces(seg_dir)?;
    if names.is_empty() {
        return Ok(());
    }
    for name in names {
        let dir = db_dir.join(name);
        if dir.exists() {
            remove_segment(db_dir, &dir)?;
        }
    }
    fs::remove_file(seg_dir.join(REPLACES))?;
    sync_dir(seg_dir)?;
    Ok(())
}

/// Hides a segment atomically, and leaves it to `empty_trash`.
pub(crate) fn trash_segment(db_dir: &Path, seg_dir: &Path) -> Result<(), SegmentError> {
    fs::rename(seg_dir, unique_dir(db_dir, TRASH_PREFIX))?;
    sync_dir(db_dir)?;
    Ok(())
}

/// How long the S3 objects of removed segments are kept while the database is being served, for
/// the queries that started before. Local files need no such care: open ones stay readable.
const REMOTE_GRACE: Duration = Duration::from_secs(300);

/// S3 objects left to delete by `empty_trash`.
#[derive(Debug, Default)]
pub struct Trash {
    pub left: usize,
    /// Why, unless they are only waiting for running queries.
    pub error: Option<SegmentError>,
}

/// Deletes removed segments, including their S3 objects. Those whose object cannot be deleted
/// now stay for the next call: their directory is the only record of the object.
pub fn empty_trash(db_dir: &Path) -> Result<Trash, SegmentError> {
    let is_trash = |(name, _): &(String, PathBuf)| name.starts_with(TRASH_PREFIX);
    if !list_dirs(db_dir)?.iter().any(is_trash) {
        return Ok(Trash::default());
    }
    empty_trash_locked(db_dir, &MaintenanceLock::acquire(db_dir)?)
}

pub(crate) fn empty_trash_locked(
    db_dir: &Path,
    _lock: &MaintenanceLock,
) -> Result<Trash, SegmentError> {
    let mut trash = Trash::default();
    let mut offline = false;
    let min_age = match is_served(db_dir)? {
        true => REMOTE_GRACE,
        false => Duration::ZERO,
    };
    for (name, path) in list_dirs(db_dir)? {
        let Some(id) = name.strip_prefix(TRASH_PREFIX) else {
            continue;
        };
        if remote_pointer(&path).is_some() {
            if offline || age_of(id) < min_age {
                trash.left += 1;
                continue;
            }
            if let Err(e) = delete_remote_data(&path) {
                // Without a connection each of the others would take as long to fail.
                offline = matches!(e, SegmentError::Io(_));
                trash.left += 1;
                trash.error = Some(e);
                continue;
            }
        }
        fs::remove_dir_all(&path)?;
    }
    Ok(trash)
}

/// Time since `unique_dir` made a name that ends in `id`.
fn age_of(id: &str) -> Duration {
    let nanos = id.split('_').next().and_then(|n| n.parse().ok());
    let created = UNIX_EPOCH + Duration::from_nanos(nanos.unwrap_or(0));
    created.elapsed().unwrap_or_default()
}

const SERVE_LOCK: &str = "serve.lock";

/// Marks the database as served by this process until the returned file is dropped. `None` if
/// another one serves it: two would replay each other's write-ahead log.
pub fn lock_for_serving(db_dir: &Path) -> Result<Option<File>, SegmentError> {
    // `is_served` takes the lock for an instant.
    for _ in 0..20 {
        if let Some(file) = try_serve_lock(db_dir)? {
            return Ok(Some(file));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(None)
}

fn try_serve_lock(db_dir: &Path) -> Result<Option<File>, SegmentError> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(db_dir.join(SERVE_LOCK))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

fn is_served(db_dir: &Path) -> Result<bool, SegmentError> {
    Ok(try_serve_lock(db_dir)?.is_none())
}

/// Hides a segment atomically, then deletes its files. If it may have an S3 object, that is left
/// to `empty_trash`.
pub(crate) fn remove_segment(db_dir: &Path, seg_dir: &Path) -> Result<(), SegmentError> {
    if remote_pointer(seg_dir).is_some() {
        return trash_segment(db_dir, seg_dir);
    }
    let tmp = unique_dir(db_dir, "tmp_del_");
    fs::rename(seg_dir, &tmp)?;
    sync_dir(db_dir)?;
    fs::remove_dir_all(&tmp)?;
    Ok(())
}

pub(crate) fn dir_name(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Serializes the operations that rewrite or delete segments, across threads and processes.
/// Released on drop, or by the OS when the process dies.
pub struct MaintenanceLock(File);

impl MaintenanceLock {
    /// Waits for the lock, then completes what a crashed process left halfway.
    pub fn acquire(db_dir: &Path) -> Result<Self, SegmentError> {
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(db_dir.join(LOCK_FILE))?;
        file.lock()?;
        let lock = Self(file);
        for (name, path) in list_dirs(db_dir)? {
            if !is_tmp(&name) {
                finish_replacement(db_dir, &path)?;
                // An archival that stopped before removing the local copy.
                let data = path.join("data.l0b");
                if path.join(REMOTE).exists() && data.exists() {
                    fs::remove_file(data)?;
                }
            } else if !name.starts_with(TRASH_PREFIX) && is_stale(&path) {
                fs::remove_dir_all(&path)?;
            }
        }
        Ok(lock)
    }
}

impl Drop for MaintenanceLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn is_stale(dir: &Path) -> bool {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    let newest = entries
        .map(|e| e.path())
        .chain([dir.to_path_buf()])
        .filter_map(|p| fs::metadata(p).and_then(|m| m.modified()).ok())
        .max();
    newest.is_some_and(|t| t.elapsed().is_ok_and(|age| age > STALE_TMP))
}
