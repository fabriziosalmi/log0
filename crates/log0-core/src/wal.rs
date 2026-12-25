// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! Write-ahead log: rows accepted by `log0 serve` that are not in a segment yet.
//!
//! `<db>/wal/<id>.wal` holds the rows of the in-memory buffer. When the buffer becomes a
//! segment, the segment records the file's id in its manifest, and then the file is deleted. A
//! file whose id is in a manifest is therefore already stored, and is not replayed after a crash.
//!
//! A file is a magic number followed by frames of
//! `[u32 length][u32 CRC-32 of the payload][u32 CRC-32 of these 8 bytes][payload]`.
//! Without the second checksum, a damaged length would look like a write cut short by a crash.
//!
//! The payload is a sequence of `[u32 length][LZ4 block]`, so that several threads can compress
//! it. Files of version 1.1.0, with another magic number, have a single block without length.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

use rayon::prelude::*;

use crate::fast_json::{MAX_ROW_BYTES, ParsedRow};
use crate::ingest::IngestConfig;
use crate::segment::{SegmentError, SegmentManifest};
use crate::store::{MaintenanceLock, list_segment_dirs, sync_dir, unique_dir, write_segment};
use crate::types::CellValue;

const MAGIC: &[u8; 8] = b"l0wal\x02\r\n";
const MAGIC_1_1_0: &[u8; 8] = b"l0wal\x01\r\n";
const FRAME_HEADER: usize = 12;

/// When an append is considered done.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WalSync {
    /// Once on stable storage: survives power loss.
    Always,
    /// Once handed to the operating system: survives a crash of the process only.
    Os,
    /// Nothing is logged.
    Off,
}

fn wal_dir(db_dir: &Path) -> PathBuf {
    db_dir.join("wal")
}

fn wal_path(db_dir: &Path, id: &str) -> PathBuf {
    wal_dir(db_dir).join(format!("{id}.wal"))
}

/// Whether rows logged under `id` could still be replayed.
pub(crate) fn exists(db_dir: &Path, id: &str) -> bool {
    wal_path(db_dir, id).exists()
}

/// Deletes the log `id`, whose rows are no longer needed.
pub fn forget(db_dir: &Path, id: &str) -> io::Result<()> {
    match fs::remove_file(wal_path(db_dir, id)) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        res => res,
    }
}

/// Encodes rows as one frame. A frame is replayed entirely or not at all.
pub fn encode_frame(rows: &[ParsedRow]) -> Vec<u8> {
    const BLOCK_ROWS: usize = 1024;
    let blocks: Vec<Vec<u8>> = match rows.len() > BLOCK_ROWS {
        true => rows.par_chunks(BLOCK_ROWS).map(encode_block).collect(),
        false => vec![encode_block(rows)],
    };
    let mut frame = vec![0; FRAME_HEADER];
    frame.reserve_exact(blocks.iter().map(|b| 4 + b.len()).sum());
    for block in blocks {
        frame.extend((block.len() as u32).to_le_bytes());
        frame.extend(block);
    }
    let (header, payload) = frame.split_at_mut(FRAME_HEADER);
    header[..4].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    header[4..8].copy_from_slice(&crc32fast::hash(payload).to_le_bytes());
    let header_crc = crc32fast::hash(&header[..8]);
    header[8..].copy_from_slice(&header_crc.to_le_bytes());
    frame
}

fn encode_block(rows: &[ParsedRow]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(rows.len() * 256);
    let put_str = |raw: &mut Vec<u8>, s: &str| {
        raw.extend((s.len() as u32).to_le_bytes());
        raw.extend(s.as_bytes());
    };
    for row in rows {
        raw.extend(row.ts_ns.to_le_bytes());
        raw.push(row.severity);
        put_str(&mut raw, &row.stream);
        raw.extend((row.fields.len() as u32).to_le_bytes());
        for (name, value) in &row.fields {
            put_str(&mut raw, name);
            match value {
                CellValue::Null => raw.push(0),
                CellValue::Int64(v) => {
                    raw.push(1);
                    raw.extend(v.to_le_bytes());
                }
                CellValue::Float64(v) => {
                    raw.push(2);
                    raw.extend(v.to_le_bytes());
                }
                CellValue::Bool(v) => raw.extend([3, u8::from(*v)]),
                CellValue::Str(s) => {
                    raw.push(4);
                    put_str(&mut raw, s);
                }
            }
        }
    }
    lz4_flex::compress_prepend_size(&raw)
}

/// Reads the fields written by `encode_frame`.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }

    fn u32(&mut self) -> Option<usize> {
        Some(u32::from_le_bytes(self.array()?) as usize)
    }

    fn string(&mut self) -> Option<String> {
        let len = self.u32()?;
        String::from_utf8(self.bytes(len)?.to_vec()).ok()
    }

    fn row(&mut self) -> Option<ParsedRow> {
        let ts_ns = i64::from_le_bytes(self.array()?);
        let [severity] = self.array()?;
        let stream = self.string()?;
        let mut fields = Vec::new();
        for _ in 0..self.u32()? {
            let name = self.string()?;
            let value = match self.array()? {
                [0u8] => CellValue::Null,
                [1] => CellValue::Int64(i64::from_le_bytes(self.array()?)),
                [2] => CellValue::Float64(f64::from_le_bytes(self.array()?)),
                [3] => CellValue::Bool(self.array()? != [0u8]),
                [4] => CellValue::Str(self.string()?),
                _ => return None,
            };
            fields.push((name, value));
        }
        Some(ParsedRow {
            ts_ns,
            stream,
            severity,
            fields,
        })
    }
}

fn decode_payload(payload: &[u8]) -> Option<Vec<ParsedRow>> {
    let mut blocks = Reader(payload);
    let mut rows = Vec::new();
    while !blocks.0.is_empty() {
        let len = blocks.u32()?;
        rows.extend(decode_block(blocks.bytes(len)?)?);
    }
    Some(rows)
}

fn decode_block(block: &[u8]) -> Option<Vec<ParsedRow>> {
    let raw = lz4_flex::decompress_size_prepended(block).ok()?;
    let mut reader = Reader(&raw);
    let mut rows = Vec::new();
    while !reader.0.is_empty() {
        rows.push(reader.row()?);
    }
    Some(rows)
}

/// Decodes a whole file, passing on the rows of each intact frame. Returns whether damage was
/// found, and the size of an incomplete write at the end.
fn read_frames(data: &[u8], mut on_rows: impl FnMut(Vec<ParsedRow>)) -> (bool, usize) {
    let (frames, decode): (_, fn(&[u8]) -> _) = if let Some(frames) = data.strip_prefix(MAGIC) {
        (frames, decode_payload)
    } else if let Some(frames) = data.strip_prefix(MAGIC_1_1_0) {
        (frames, decode_block)
    } else {
        let cut_short = [MAGIC, MAGIC_1_1_0].iter().any(|m| m.starts_with(data));
        return (!cut_short, 0);
    };
    let mut reader = Reader(frames);
    let mut damaged = false;
    loop {
        let rest = reader.0;
        let Some(header) = reader.array::<8>() else {
            return (damaged, rest.len());
        };
        let Some(header_crc) = reader.array() else {
            return (damaged, rest.len());
        };
        if crc32fast::hash(&header) != u32::from_le_bytes(header_crc) {
            // Some file systems leave zeros instead of a shorter file. For anything else, where
            // the next frame starts is unknown.
            return match rest.iter().all(|&b| b == 0) {
                true => (damaged, rest.len()),
                false => (true, 0),
            };
        }
        let mut header = Reader(&header);
        let (Some(len), Some(crc)) = (header.u32(), header.u32()) else {
            unreachable!("8 bytes")
        };
        // A write cut short by a crash, which nobody was told about.
        let Some(payload) = reader.bytes(len) else {
            return (damaged, rest.len());
        };
        let intact = crc32fast::hash(payload) as usize == crc;
        match intact.then(|| decode(payload)).flatten() {
            Some(rows) => on_rows(rows),
            None => damaged = true,
        }
    }
}

/// What `recover` did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    pub rows: usize,
    /// Bytes of writes cut short by the crash, which were never acknowledged.
    pub incomplete_bytes: usize,
    /// Files with unreadable parts, kept aside. Their intact rows were recovered.
    pub damaged: Vec<PathBuf>,
}

/// Turns what a previous process left in the log into segments. No other process may be
/// appending to the log.
///
/// An unwritable segment is an error, and leaves the log as it is. Rows that no segment could
/// ever hold are treated as damage, as they would otherwise prevent every start.
pub fn recover(db_dir: &Path, cfg: &IngestConfig) -> Result<Recovery, SegmentError> {
    let mut recovery = Recovery::default();
    let mut ids = Vec::new();
    match fs::read_dir(wal_dir(db_dir)) {
        Ok(entries) => {
            for entry in entries {
                let name = entry?.file_name().to_string_lossy().into_owned();
                ids.extend(name.strip_suffix(".wal").map(str::to_string));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(recovery),
        Err(e) => return Err(e.into()),
    }
    ids.sort();
    // Segments must not be merged or deleted between reading their manifests and the logs.
    let _lock = MaintenanceLock::acquire(db_dir)?;

    let mut stored = HashSet::new();
    if !ids.is_empty() {
        for dir in list_segment_dirs(db_dir)? {
            // If the manifest is damaged, the log has the only readable copy of the rows.
            if let Ok(manifest) = SegmentManifest::read(&dir) {
                stored.extend(manifest.wal_ids);
            }
        }
    }
    for id in ids {
        let path = wal_path(db_dir, &id);
        let is_stored = stored.contains(&id);
        let mut builder = cfg.new_builder();
        let mut oversized = false;
        // Read even if it is stored: a crash may have come before a damaged file was set aside.
        let (damaged, incomplete) = read_frames(&fs::read(&path)?, |rows| {
            for row in rows {
                if row.mem_bytes() > MAX_ROW_BYTES {
                    oversized = true;
                } else if !is_stored {
                    builder.push_row(row.ts_ns, &row.stream, row.severity, row.fields);
                }
            }
        });
        if !is_stored {
            recovery.incomplete_bytes += incomplete;
        }
        if !builder.is_empty() {
            recovery.rows += builder.len();
            builder.wal_ids.push(id);
            write_segment(db_dir, &builder)?;
        }
        if damaged || oversized {
            let kept = path.with_extension("wal.damaged");
            fs::rename(&path, &kept)?;
            recovery.damaged.push(kept);
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(recovery)
}

struct OpenFile {
    id: String,
    file: File,
    len: u64,
}

/// The log of one writer. Its file holds exactly the rows of the writer's current buffer.
pub struct Wal {
    db_dir: PathBuf,
    sync: WalSync,
    /// Created on the first append.
    current: Option<OpenFile>,
    /// The end of the file is unknown, so nothing may be appended after it.
    broken: bool,
}

impl Wal {
    pub fn new(db_dir: &Path, sync: WalSync) -> io::Result<Self> {
        if sync != WalSync::Off {
            fs::create_dir_all(wal_dir(db_dir))?;
            sync_dir(db_dir)?;
        }
        Ok(Self {
            db_dir: db_dir.to_path_buf(),
            sync,
            current: None,
            broken: false,
        })
    }

    /// Logs frames, all or none, and waits for them as `WalSync` demands.
    pub fn append<'a>(&mut self, frames: impl Iterator<Item = &'a [u8]>) -> io::Result<()> {
        if self.sync == WalSync::Off {
            return Ok(());
        }
        if self.broken {
            return Err(io::Error::other(
                "the write-ahead log is unusable until the buffer is flushed",
            ));
        }
        if self.current.is_none() {
            self.current = Some(self.create()?);
        }
        let Some(cur) = &mut self.current else {
            unreachable!("just created")
        };
        let mut len = cur.len;
        let write = || {
            for frame in frames {
                cur.file.write_all(frame)?;
                len += frame.len() as u64;
            }
            Ok(())
        };
        if let Err(e) = write() {
            // Usually a full disk. Later frames must not follow half a frame.
            self.broken = cur.file.set_len(cur.len).is_err();
            return Err(e);
        }
        if self.sync == WalSync::Always
            && let Err(e) = cur.file.sync_data()
        {
            // After a failed fsync the kernel may drop the data, even if a later one succeeds.
            let _ = cur.file.set_len(cur.len);
            self.broken = true;
            return Err(e);
        }
        cur.len = len;
        Ok(())
    }

    fn create(&self) -> io::Result<OpenFile> {
        let path = unique_dir(&wal_dir(&self.db_dir), "").with_extension("wal");
        let id = path.file_stem().map(|s| s.to_string_lossy().into_owned());
        // Appending, so that a truncated file does not get a hole.
        let mut file = File::options().append(true).create_new(true).open(&path)?;
        let init = file.write_all(MAGIC).and_then(|()| {
            if self.sync == WalSync::Always {
                sync_dir(&wal_dir(&self.db_dir))?;
            }
            Ok(())
        });
        init.inspect_err(|_| _ = fs::remove_file(&path))?;
        Ok(OpenFile {
            id: id.unwrap_or_default(),
            file,
            len: MAGIC.len() as u64,
        })
    }

    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// Id to record in the segment that stores the logged rows.
    pub fn current_id(&self) -> Option<&str> {
        self.current.as_ref().map(|c| c.id.as_str())
    }

    /// Starts a new file with the next append. Returns the id of the current one, to be passed to
    /// `forget` once its rows are in a segment.
    pub fn seal(&mut self) -> Option<String> {
        self.broken = false;
        self.current.take().map(|cur| cur.id)
    }

    /// Drops the log of rows that are now in a segment, or that were never accepted.
    pub fn rotate(&mut self) -> io::Result<()> {
        self.seal().map_or(Ok(()), |id| forget(&self.db_dir, &id))
    }
}
