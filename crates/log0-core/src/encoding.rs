// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rustc_hash::FxHashMap;
use thiserror::Error;

use crate::types::{CompressionCodec, format_canonical_uuid, parse_canonical_uuid};

thread_local! {
    static ZSTD_DECOMPRESSOR: RefCell<zstd::bulk::Decompressor<'static>> =
        RefCell::new(zstd::bulk::Decompressor::new().expect("zstd decompressor init"));
}

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("CRC32 mismatch: expected {expected:#010x}, got {actual:#010x}")]
    ChecksumMismatch { expected: u32, actual: u32 },
    #[error("truncated or corrupt encoded buffer: {0}")]
    Corrupt(&'static str),
    #[error("compression/decompression error: {0}")]
    Compression(String),
}

// ---------------------------------------------------------------------------
// Zigzag + LEB128 varint helpers
// ---------------------------------------------------------------------------
#[inline]
fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

#[inline]
pub fn put_varint_u64(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Top bit of each byte of a word: clear in the last byte of a varint.
const VARINT_MORE: u64 = 0x8080_8080_8080_8080;

fn word_at(buf: &[u8], pos: usize) -> Option<u64> {
    let bytes = buf.get(pos..)?.first_chunk::<8>()?;
    Some(u64::from_le_bytes(*bytes))
}

/// Joins the groups of 7 bits of a varint of up to 8 bytes.
#[inline]
fn join_varint(v: u64) -> u64 {
    let v = (v & 0x007f_007f_007f_007f) | ((v & 0x7f00_7f00_7f00_7f00) >> 1);
    let v = (v & 0x0000_3fff_0000_3fff) | ((v & 0x3fff_0000_3fff_0000) >> 2);
    (v & 0x0fff_ffff) | ((v & 0x0fff_ffff_0000_0000) >> 4)
}

/// Calls `f` with the next `count` varints. Reads 8 bytes at a time: a branch for each byte is
/// hard to predict when lengths vary.
#[inline]
fn for_each_varint(
    buf: &[u8],
    pos: &mut usize,
    count: usize,
    mut f: impl FnMut(u64),
) -> Result<(), CodecError> {
    let mut left = count;
    while left > 0 {
        let ends = word_at(buf, *pos).map(|word| (word, !word & VARINT_MORE));
        match ends {
            // Four varints of 2 bytes, as with HTTP status codes.
            Some((word, 0x8000_8000_8000_8000)) if left >= 4 => {
                for shift in [0, 16, 32, 48] {
                    let v = word >> shift;
                    f((v & 0x7f) | ((v >> 1) & 0x3f80));
                }
                *pos += 8;
                left -= 4;
            }
            Some((mut word, mut ends)) if ends != 0 => {
                let n = left.min(ends.count_ones() as usize);
                for _ in 0..n {
                    let bits = ends.trailing_zeros();
                    f(join_varint(word & (u64::MAX >> (63 - bits))));
                    // In two steps, because a shift by 64 is not valid.
                    word = word >> bits >> 1;
                    ends = ends >> bits >> 1;
                    *pos += bits as usize / 8 + 1;
                }
                left -= n;
            }
            // Near the end of the buffer, or a varint of more than 8 bytes.
            _ => {
                f(get_varint_u64(buf, pos)?);
                left -= 1;
            }
        }
    }
    Ok(())
}

/// Moves past `count` varints without decoding them.
fn skip_varints(buf: &[u8], pos: &mut usize, mut count: usize) -> Result<(), CodecError> {
    while count > 0 {
        if let Some(word) = word_at(buf, *pos) {
            let mut ends = !word & VARINT_MORE;
            let n = ends.count_ones() as usize;
            if n < count {
                count -= n;
                *pos += 8;
                continue;
            }
            for _ in 1..count {
                ends &= ends - 1;
            }
            *pos += ends.trailing_zeros() as usize / 8 + 1;
            return Ok(());
        }
        let byte = buf.get(*pos);
        *pos += 1;
        match byte {
            Some(b) if b & 0x80 == 0 => count -= 1,
            Some(_) => {}
            None => return Err(CodecError::Corrupt("unexpected EOF in varint")),
        }
    }
    Ok(())
}

#[inline]
pub fn get_varint_u64(buf: &[u8], pos: &mut usize) -> Result<u64, CodecError> {
    let mut out = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err(CodecError::Corrupt("unexpected EOF in varint"));
        }
        let b = buf[*pos];
        *pos += 1;
        out |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(out);
        }
        shift += 7;
        if shift >= 64 {
            return Err(CodecError::Corrupt("varint overflow"));
        }
    }
}

// ---------------------------------------------------------------------------
// Chunk wrapper: CRC32 + LZ4 / Zstd compression
// ---------------------------------------------------------------------------
pub fn compress_chunk(
    raw: &[u8],
    codec: CompressionCodec,
    zstd_level: i32,
) -> Result<(Vec<u8>, u32), CodecError> {
    if raw.len() > MAX_CHUNK_RAW_LEN {
        // `decompress_chunk` would refuse it: fail now rather than commit an unreadable segment.
        return Err(CodecError::Corrupt(
            "chunk raw_len exceeds MAX_CHUNK_RAW_LEN",
        ));
    }
    let crc = crc32fast::hash(raw);
    let compressed = match codec {
        CompressionCodec::Zstd => zstd::bulk::compress(raw, zstd_level)
            .map_err(|e| CodecError::Compression(e.to_string()))?,
        CompressionCodec::Lz4 => lz4_flex::compress_prepend_size(raw),
    };
    Ok((compressed, crc))
}

/// Hard ceiling on uncompressed chunk payload size (128 MiB) to prevent OOM on untrusted/tampered chunks.
pub const MAX_CHUNK_RAW_LEN: usize = 128 * 1024 * 1024;

pub fn decompress_chunk(
    compressed: &[u8],
    codec: CompressionCodec,
    raw_len: usize,
    expected_crc: u32,
) -> Result<Vec<u8>, CodecError> {
    if raw_len > MAX_CHUNK_RAW_LEN {
        return Err(CodecError::Corrupt(
            "chunk raw_len exceeds MAX_CHUNK_RAW_LEN",
        ));
    }
    let raw = match codec {
        CompressionCodec::Zstd => ZSTD_DECOMPRESSOR.with(|cell| {
            cell.borrow_mut()
                .decompress(compressed, raw_len)
                .map_err(|e| CodecError::Compression(e.to_string()))
        })?,
        CompressionCodec::Lz4 => {
            if compressed.len() < 4 {
                return Err(CodecError::Corrupt("lz4 chunk too short for size prefix"));
            }
            let declared = u32::from_le_bytes(compressed[0..4].try_into().unwrap()) as usize;
            if declared > MAX_CHUNK_RAW_LEN || declared > raw_len.saturating_add(64) {
                return Err(CodecError::Corrupt("lz4 declared size exceeds limit"));
            }
            lz4_flex::decompress_size_prepended(compressed)
                .map_err(|e| CodecError::Compression(e.to_string()))?
        }
    };
    let actual_crc = crc32fast::hash(&raw);
    if actual_crc != expected_crc {
        return Err(CodecError::ChecksumMismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }
    Ok(raw)
}

// ---------------------------------------------------------------------------
// Envelope encoders: ts (delta-of-delta), stream_id (RLE u32), severity (RLE u8)
// ---------------------------------------------------------------------------
pub fn encode_ts_dod(values: &[i64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 3);
    if values.is_empty() {
        return out;
    }
    out.extend_from_slice(&values[0].to_le_bytes());
    if values.len() == 1 {
        return out;
    }
    let mut prev_delta = values[1].wrapping_sub(values[0]);
    put_varint_u64(zigzag_encode(prev_delta), &mut out);
    for i in 2..values.len() {
        let delta = values[i].wrapping_sub(values[i - 1]);
        let dod = delta.wrapping_sub(prev_delta);
        put_varint_u64(zigzag_encode(dod), &mut out);
        prev_delta = delta;
    }
    out
}

pub fn decode_ts_dod(buf: &[u8], count: usize) -> Result<Vec<i64>, CodecError> {
    let mut out = Vec::with_capacity(count);
    if count == 0 {
        return Ok(out);
    }
    if buf.len() < 8 {
        return Err(CodecError::Corrupt("ts_dod header"));
    }
    let first = i64::from_le_bytes(buf[0..8].try_into().unwrap());
    out.push(first);
    if count == 1 {
        return Ok(out);
    }
    let mut pos = 8;
    let mut prev_delta = zigzag_decode(get_varint_u64(buf, &mut pos)?);
    let mut prev = first.wrapping_add(prev_delta);
    out.push(prev);
    for_each_varint(buf, &mut pos, count - 2, |dod| {
        prev_delta = prev_delta.wrapping_add(zigzag_decode(dod));
        prev = prev.wrapping_add(prev_delta);
        out.push(prev);
    })?;
    Ok(out)
}

pub fn encode_rle_u32(values: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    let mut i = 0;
    while i < values.len() {
        let val = values[i];
        let mut run = 1u64;
        while i + (run as usize) < values.len() && values[i + (run as usize)] == val {
            run += 1;
        }
        put_varint_u64(val as u64, &mut out);
        put_varint_u64(run, &mut out);
        i += run as usize;
    }
    out
}

pub fn decode_rle_u32(buf: &[u8], count: usize) -> Result<Vec<u32>, CodecError> {
    let mut out = Vec::with_capacity(count);
    let mut pos = 0;
    while out.len() < count {
        let val = get_varint_u64(buf, &mut pos)? as u32;
        let run = get_varint_u64(buf, &mut pos)? as usize;
        if run > count - out.len() {
            return Err(CodecError::Corrupt("rle_u32 overrun"));
        }
        out.resize(out.len() + run, val);
    }
    Ok(out)
}

pub fn encode_rle_u8(values: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() / 4 + 16);
    let mut i = 0;
    while i < values.len() {
        let val = values[i];
        let mut run = 1u64;
        while i + (run as usize) < values.len() && values[i + (run as usize)] == val {
            run += 1;
        }
        out.push(val);
        put_varint_u64(run, &mut out);
        i += run as usize;
    }
    out
}

pub fn decode_rle_u8(buf: &[u8], count: usize) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::with_capacity(count);
    let mut pos = 0;
    while out.len() < count {
        if pos >= buf.len() {
            return Err(CodecError::Corrupt("rle_u8 EOF"));
        }
        let val = buf[pos];
        pos += 1;
        let run = get_varint_u64(buf, &mut pos)? as usize;
        if run > count - out.len() {
            return Err(CodecError::Corrupt("rle_u8 overrun"));
        }
        out.resize(out.len() + run, val);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Null bitmap (1 bit/row, omitted completely if all non-null)
// ---------------------------------------------------------------------------
pub fn encode_null_bitmap(is_present: &[bool], out: &mut Vec<u8>) {
    let all_present = is_present.iter().all(|&p| p);
    if all_present {
        out.push(0); // flag: no bitmap stored
        return;
    }
    out.push(1); // flag: bitmap follows
    let nbytes = is_present.len().div_ceil(8);
    let start = out.len();
    out.resize(start + nbytes, 0);
    for (i, &p) in is_present.iter().enumerate() {
        if p {
            out[start + (i >> 3)] |= 1 << (i & 7);
        }
    }
}

pub fn decode_null_bitmap(
    buf: &[u8],
    count: usize,
    pos: &mut usize,
) -> Result<Vec<bool>, CodecError> {
    if *pos >= buf.len() {
        return Err(CodecError::Corrupt("null bitmap flag"));
    }
    let flag = buf[*pos];
    *pos += 1;
    if flag == 0 {
        return Ok(vec![true; count]);
    }
    let nbytes = count.div_ceil(8);
    if *pos + nbytes > buf.len() {
        return Err(CodecError::Corrupt("null bitmap body"));
    }
    let slice = &buf[*pos..*pos + nbytes];
    *pos += nbytes;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(((slice[i >> 3] >> (i & 7)) & 1) == 1);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Typed column encoders
// ---------------------------------------------------------------------------
pub fn encode_i64_col(values: &[Option<i64>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 2);
    let present: Vec<bool> = values.iter().map(Option::is_some).collect();
    encode_null_bitmap(&present, &mut out);
    for v in values.iter().flatten() {
        put_varint_u64(zigzag_encode(*v), &mut out);
    }
    out
}

pub fn decode_i64_col(buf: &[u8], count: usize) -> Result<Vec<Option<i64>>, CodecError> {
    let mut pos = 0;
    let present = read_null_bitmap_slice(buf, count, &mut pos)?;
    let mut out = Vec::with_capacity(count);
    for_each_varint(buf, &mut pos, bitmap_popcount(present, count), |v| {
        while !bitmap_get(present, out.len()) {
            out.push(None);
        }
        out.push(Some(zigzag_decode(v)));
    })?;
    out.resize(count, None);
    Ok(out)
}

pub fn encode_f64_col(values: &[Option<f64>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 8 + 8);
    let present: Vec<bool> = values.iter().map(Option::is_some).collect();
    encode_null_bitmap(&present, &mut out);
    for v in values.iter().flatten() {
        out.extend_from_slice(&v.to_bits().to_le_bytes());
    }
    out
}

pub fn decode_f64_col(buf: &[u8], count: usize) -> Result<Vec<Option<f64>>, CodecError> {
    let mut pos = 0;
    let present = decode_null_bitmap(buf, count, &mut pos)?;
    let mut out = Vec::with_capacity(count);
    for p in present {
        if p {
            if pos + 8 > buf.len() {
                return Err(CodecError::Corrupt("f64 EOF"));
            }
            let bits = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
            pos += 8;
            out.push(Some(f64::from_bits(bits)));
        } else {
            out.push(None);
        }
    }
    Ok(out)
}

pub fn encode_bool_col(values: &[Option<bool>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() / 4 + 8);
    let present: Vec<bool> = values.iter().map(Option::is_some).collect();
    encode_null_bitmap(&present, &mut out);
    let non_null: Vec<bool> = values.iter().flatten().copied().collect();
    let nbytes = non_null.len().div_ceil(8);
    let start = out.len();
    out.resize(start + nbytes, 0);
    for (i, &b) in non_null.iter().enumerate() {
        if b {
            out[start + (i >> 3)] |= 1 << (i & 7);
        }
    }
    out
}

pub fn decode_bool_col(buf: &[u8], count: usize) -> Result<Vec<Option<bool>>, CodecError> {
    let mut pos = 0;
    let present = decode_null_bitmap(buf, count, &mut pos)?;
    let non_null_cnt = present.iter().filter(|&&p| p).count();
    let nbytes = non_null_cnt.div_ceil(8);
    if pos + nbytes > buf.len() {
        return Err(CodecError::Corrupt("bool bits EOF"));
    }
    let bits = &buf[pos..pos + nbytes];
    let mut out = Vec::with_capacity(count);
    let mut idx = 0usize;
    for p in present {
        if p {
            out.push(Some(((bits[idx >> 3] >> (idx & 7)) & 1) == 1));
            idx += 1;
        } else {
            out.push(None);
        }
    }
    Ok(out)
}

pub fn encode_ip_col(values: &[Option<IpAddr>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 5);
    let present: Vec<bool> = values.iter().map(Option::is_some).collect();
    encode_null_bitmap(&present, &mut out);
    let non_null: Vec<IpAddr> = values.iter().flatten().copied().collect();
    // 1-bit v6 bitmap (0 = IPv4, 1 = IPv6)
    let tag_bytes = non_null.len().div_ceil(8);
    let tag_start = out.len();
    out.resize(tag_start + tag_bytes, 0);
    for (i, ip) in non_null.iter().enumerate() {
        if matches!(ip, IpAddr::V6(_)) {
            out[tag_start + (i >> 3)] |= 1 << (i & 7);
        }
    }
    for ip in non_null {
        match ip {
            IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
        }
    }
    out
}

pub fn decode_ip_col(buf: &[u8], count: usize) -> Result<Vec<Option<IpAddr>>, CodecError> {
    let mut pos = 0;
    let present = decode_null_bitmap(buf, count, &mut pos)?;
    let non_null_cnt = present.iter().filter(|&&p| p).count();
    let tag_bytes = non_null_cnt.div_ceil(8);
    if pos + tag_bytes > buf.len() {
        return Err(CodecError::Corrupt("ip tag EOF"));
    }
    let tags = &buf[pos..pos + tag_bytes];
    pos += tag_bytes;

    let mut out = Vec::with_capacity(count);
    let mut idx = 0usize;
    for p in present {
        if p {
            let is_v6 = ((tags[idx >> 3] >> (idx & 7)) & 1) == 1;
            idx += 1;
            if is_v6 {
                if pos + 16 > buf.len() {
                    return Err(CodecError::Corrupt("ipv6 EOF"));
                }
                let oct: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
                pos += 16;
                out.push(Some(IpAddr::V6(Ipv6Addr::from(oct))));
            } else {
                if pos + 4 > buf.len() {
                    return Err(CodecError::Corrupt("ipv4 EOF"));
                }
                let oct: [u8; 4] = buf[pos..pos + 4].try_into().unwrap();
                pos += 4;
                out.push(Some(IpAddr::V4(Ipv4Addr::from(oct))));
            }
        } else {
            out.push(None);
        }
    }
    Ok(out)
}

/// Stores canonical lowercase UUIDs in 16 raw bytes (saving 20 B/row of ASCII hex),
/// while preserving any non-UUID string (e.g. planted needle IDs) losslessly.
pub fn encode_uuid_or_str_col(values: &[Option<&str>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 17);
    let present: Vec<bool> = values.iter().map(Option::is_some).collect();
    encode_null_bitmap(&present, &mut out);
    let non_null: Vec<&str> = values.iter().flatten().copied().collect();

    let tag_bytes = non_null.len().div_ceil(8);
    let tag_start = out.len();
    out.resize(tag_start + tag_bytes, 0);

    let mut parsed: Vec<Option<[u8; 16]>> = Vec::with_capacity(non_null.len());
    for (i, s) in non_null.iter().enumerate() {
        if let Some(u) = parse_canonical_uuid(s) {
            out[tag_start + (i >> 3)] |= 1 << (i & 7);
            parsed.push(Some(u));
        } else {
            parsed.push(None);
        }
    }

    for (i, item) in parsed.into_iter().enumerate() {
        if let Some(u) = item {
            out.extend_from_slice(&u);
        } else {
            let b = non_null[i].as_bytes();
            put_varint_u64(b.len() as u64, &mut out);
            out.extend_from_slice(b);
        }
    }
    out
}

pub fn decode_uuid_or_str_col(buf: &[u8], count: usize) -> Result<Vec<Option<String>>, CodecError> {
    let mut pos = 0;
    let present = decode_null_bitmap(buf, count, &mut pos)?;
    let non_null_cnt = present.iter().filter(|&&p| p).count();
    let tag_bytes = non_null_cnt.div_ceil(8);
    if pos + tag_bytes > buf.len() {
        return Err(CodecError::Corrupt("uuid tag EOF"));
    }
    let tags = &buf[pos..pos + tag_bytes];
    pos += tag_bytes;

    let mut out = Vec::with_capacity(count);
    let mut idx = 0usize;
    for p in present {
        if p {
            let is_uuid = ((tags[idx >> 3] >> (idx & 7)) & 1) == 1;
            idx += 1;
            if is_uuid {
                if pos + 16 > buf.len() {
                    return Err(CodecError::Corrupt("uuid bytes EOF"));
                }
                let raw: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
                pos += 16;
                out.push(Some(format_canonical_uuid(&raw)));
            } else {
                let len = get_varint_u64(buf, &mut pos)? as usize;
                if len > buf.len().saturating_sub(pos) {
                    return Err(CodecError::Corrupt("uuid fallback str EOF"));
                }
                let s = std::str::from_utf8(&buf[pos..pos + len])
                    .map_err(|_| CodecError::Corrupt("invalid utf8"))?;
                pos += len;
                out.push(Some(s.to_string()));
            }
        } else {
            out.push(None);
        }
    }
    Ok(out)
}

pub fn encode_dict_str_col(values: &[Option<&str>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 2 + 256);
    let present: Vec<bool> = values.iter().map(Option::is_some).collect();
    encode_null_bitmap(&present, &mut out);

    let mut dict_map: HashMap<&str, u32> = HashMap::new();
    let mut dict: Vec<&str> = Vec::new();
    let mut ids: Vec<u32> = Vec::with_capacity(values.len());

    for s in values.iter().flatten() {
        if let Some(&id) = dict_map.get(s) {
            ids.push(id);
        } else {
            let id = dict.len() as u32;
            dict_map.insert(s, id);
            dict.push(s);
            ids.push(id);
        }
    }

    put_varint_u64(dict.len() as u64, &mut out);
    for entry in &dict {
        let b = entry.as_bytes();
        put_varint_u64(b.len() as u64, &mut out);
        out.extend_from_slice(b);
    }

    // Use 1 byte/id if dict <= 256, 2 bytes/id if <= 65536, else varint
    if dict.len() <= 256 {
        out.push(1);
        for id in ids {
            out.push(id as u8);
        }
    } else if dict.len() <= 65_536 {
        out.push(2);
        for id in ids {
            out.extend_from_slice(&(id as u16).to_le_bytes());
        }
    } else {
        out.push(4);
        for id in ids {
            put_varint_u64(id as u64, &mut out);
        }
    }
    out
}

/// Code of a null row in a decoded dictionary column.
pub const NULL_CODE: u32 = u32::MAX;

fn resolve_codes<T: Clone>(dict: &[T], codes: &[u32]) -> Vec<Option<T>> {
    codes
        .iter()
        .map(|&c| dict.get(c as usize).cloned())
        .collect()
}

pub fn decode_dict_str_col(buf: &[u8], count: usize) -> Result<Vec<Option<String>>, CodecError> {
    let (dict, codes) = decode_dict_str_codes(buf, count)?;
    Ok(resolve_codes(&dict, &codes))
}

/// Decodes a string dictionary column without expanding it: `(dictionary, code per row)`.
pub fn decode_dict_str_codes(
    buf: &[u8],
    count: usize,
) -> Result<(Vec<String>, Vec<u32>), CodecError> {
    let mut pos = 0;
    let present = decode_null_bitmap(buf, count, &mut pos)?;
    let dict_len = get_varint_u64(buf, &mut pos)? as usize;
    if dict_len > buf.len().saturating_sub(pos) {
        return Err(CodecError::Corrupt("dict_len exceeds remaining buffer"));
    }
    let mut dict = Vec::with_capacity(dict_len);
    for _ in 0..dict_len {
        let len = get_varint_u64(buf, &mut pos)? as usize;
        if len > buf.len().saturating_sub(pos) {
            return Err(CodecError::Corrupt("dict entry EOF"));
        }
        let s = std::str::from_utf8(&buf[pos..pos + len])
            .map_err(|_| CodecError::Corrupt("dict utf8"))?;
        pos += len;
        dict.push(s.to_string());
    }
    if pos >= buf.len() {
        return Err(CodecError::Corrupt("dict width flag"));
    }
    let width = buf[pos];
    pos += 1;

    let mut out = Vec::with_capacity(count);
    for p in present {
        if p {
            let id = match width {
                1 => {
                    if pos >= buf.len() {
                        return Err(CodecError::Corrupt("dict u8 EOF"));
                    }
                    let v = buf[pos] as usize;
                    pos += 1;
                    v
                }
                2 => {
                    if pos + 2 > buf.len() {
                        return Err(CodecError::Corrupt("dict u16 EOF"));
                    }
                    let v = u16::from_le_bytes(buf[pos..pos + 2].try_into().unwrap()) as usize;
                    pos += 2;
                    v
                }
                4 => get_varint_u64(buf, &mut pos)? as usize,
                _ => return Err(CodecError::Corrupt("invalid dict width")),
            };
            if id >= dict.len() {
                return Err(CodecError::Corrupt("dict id OOB"));
            }
            out.push(id as u32);
        } else {
            out.push(NULL_CODE);
        }
    }
    Ok((dict, out))
}

pub fn encode_raw_str_col(values: &[Option<&str>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 24);
    let present: Vec<bool> = values.iter().map(Option::is_some).collect();
    encode_null_bitmap(&present, &mut out);
    for s in values.iter().flatten() {
        let b = s.as_bytes();
        put_varint_u64(b.len() as u64, &mut out);
        out.extend_from_slice(b);
    }
    out
}

pub fn decode_raw_str_col(buf: &[u8], count: usize) -> Result<Vec<Option<String>>, CodecError> {
    let mut pos = 0;
    let present = decode_null_bitmap(buf, count, &mut pos)?;
    let mut out = Vec::with_capacity(count);
    for p in present {
        if p {
            let len = get_varint_u64(buf, &mut pos)? as usize;
            if len > buf.len().saturating_sub(pos) {
                return Err(CodecError::Corrupt("raw_str EOF"));
            }
            let s = std::str::from_utf8(&buf[pos..pos + len])
                .map_err(|_| CodecError::Corrupt("raw_str utf8"))?;
            pos += len;
            out.push(Some(s.to_string()));
        } else {
            out.push(None);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Zero-allocation streaming column scanners (used by hot query paths)
// ---------------------------------------------------------------------------

#[inline]
fn read_null_bitmap_slice<'a>(
    buf: &'a [u8],
    count: usize,
    pos: &mut usize,
) -> Result<Option<&'a [u8]>, CodecError> {
    if *pos >= buf.len() {
        return Err(CodecError::Corrupt("null bitmap flag"));
    }
    let flag = buf[*pos];
    *pos += 1;
    if flag == 0 {
        return Ok(None);
    }
    let nbytes = count.div_ceil(8);
    if *pos + nbytes > buf.len() {
        return Err(CodecError::Corrupt("null bitmap body"));
    }
    let slice = &buf[*pos..*pos + nbytes];
    *pos += nbytes;
    Ok(Some(slice))
}

#[inline]
fn bitmap_get(bitmap: Option<&[u8]>, idx: usize) -> bool {
    match bitmap {
        None => true,
        Some(b) => ((b[idx >> 3] >> (idx & 7)) & 1) == 1,
    }
}

#[inline]
fn bitmap_popcount(bitmap: Option<&[u8]>, count: usize) -> usize {
    match bitmap {
        None => count,
        Some(b) => {
            let full = count / 8;
            let mut total: usize = b[..full].iter().map(|x| x.count_ones() as usize).sum();
            let rem = count % 8;
            if rem > 0 {
                let mask = (1u8 << rem) - 1;
                total += (b[full] & mask).count_ones() as usize;
            }
            total
        }
    }
}

/// Zero-allocation exact-match counter on a `UuidOrStr` column buffer.
pub fn count_uuid_or_str_eq(buf: &[u8], count: usize, needle: &str) -> Result<u64, CodecError> {
    let mut pos = 0usize;
    let present = read_null_bitmap_slice(buf, count, &mut pos)?;
    let non_null_cnt = bitmap_popcount(present, count);
    let tag_bytes = non_null_cnt.div_ceil(8);
    if pos + tag_bytes > buf.len() {
        return Err(CodecError::Corrupt("uuid tag EOF"));
    }
    let tags = &buf[pos..pos + tag_bytes];
    pos += tag_bytes;

    let target_uuid = parse_canonical_uuid(needle);
    let needle_bytes = needle.as_bytes();
    let mut cnt = 0u64;

    for idx in 0..non_null_cnt {
        let is_uuid = ((tags[idx >> 3] >> (idx & 7)) & 1) == 1;
        if is_uuid {
            if pos + 16 > buf.len() {
                return Err(CodecError::Corrupt("uuid bytes EOF"));
            }
            if let Some(ref tu) = target_uuid
                && &buf[pos..pos + 16] == tu
            {
                cnt += 1;
            }
            pos += 16;
        } else {
            let len = get_varint_u64(buf, &mut pos)? as usize;
            if len > buf.len().saturating_sub(pos) {
                return Err(CodecError::Corrupt("uuid fallback str EOF"));
            }
            if target_uuid.is_none() && &buf[pos..pos + len] == needle_bytes {
                cnt += 1;
            }
            pos += len;
        }
    }
    Ok(cnt)
}

/// Zero-allocation exact-match counter on an `IpAddr` column buffer.
pub fn count_ip_eq(buf: &[u8], count: usize, target: IpAddr) -> Result<u64, CodecError> {
    let mut pos = 0usize;
    let present = read_null_bitmap_slice(buf, count, &mut pos)?;
    let non_null_cnt = bitmap_popcount(present, count);
    let tag_bytes = non_null_cnt.div_ceil(8);
    if pos + tag_bytes > buf.len() {
        return Err(CodecError::Corrupt("ip tag EOF"));
    }
    let tags = &buf[pos..pos + tag_bytes];
    pos += tag_bytes;

    let mut cnt = 0u64;
    match target {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            for idx in 0..non_null_cnt {
                let is_v6 = ((tags[idx >> 3] >> (idx & 7)) & 1) == 1;
                if is_v6 {
                    pos += 16;
                } else {
                    if pos + 4 > buf.len() {
                        return Err(CodecError::Corrupt("ipv4 EOF"));
                    }
                    if buf[pos..pos + 4] == oct {
                        cnt += 1;
                    }
                    pos += 4;
                }
            }
        }
        IpAddr::V6(v6) => {
            let oct = v6.octets();
            for idx in 0..non_null_cnt {
                let is_v6 = ((tags[idx >> 3] >> (idx & 7)) & 1) == 1;
                if is_v6 {
                    if pos + 16 > buf.len() {
                        return Err(CodecError::Corrupt("ipv6 EOF"));
                    }
                    if buf[pos..pos + 16] == oct {
                        cnt += 1;
                    }
                    pos += 16;
                } else {
                    pos += 4;
                }
            }
        }
    }
    Ok(cnt)
}

/// Zero-allocation `IpAddr` frequency aggregation directly into `FxHashMap<u32, u64>` / `FxHashMap<u128, u64>`.
pub fn agg_ip_counts_fx(
    buf: &[u8],
    count: usize,
    v4_map: &mut FxHashMap<u32, u64>,
    v6_map: &mut FxHashMap<u128, u64>,
) -> Result<(), CodecError> {
    let mut pos = 0usize;
    let present = read_null_bitmap_slice(buf, count, &mut pos)?;
    let non_null_cnt = bitmap_popcount(present, count);
    let tag_bytes = non_null_cnt.div_ceil(8);
    if pos + tag_bytes > buf.len() {
        return Err(CodecError::Corrupt("ip tag EOF"));
    }
    let tags = &buf[pos..pos + tag_bytes];
    pos += tag_bytes;

    for idx in 0..non_null_cnt {
        let is_v6 = ((tags[idx >> 3] >> (idx & 7)) & 1) == 1;
        if is_v6 {
            if pos + 16 > buf.len() {
                return Err(CodecError::Corrupt("ipv6 EOF"));
            }
            let u = u128::from_be_bytes(buf[pos..pos + 16].try_into().unwrap());
            pos += 16;
            *v6_map.entry(u).or_insert(0) += 1;
        } else {
            if pos + 4 > buf.len() {
                return Err(CodecError::Corrupt("ipv4 EOF"));
            }
            let u = u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap());
            pos += 4;
            *v4_map.entry(u).or_insert(0) += 1;
        }
    }
    Ok(())
}

/// Zero-allocation lockstep streaming scan of `ts` + `IpAddr` for CIDR + time-window predicate.
pub fn count_ip_cidr_with_ts(
    ts_buf: &[u8],
    ip_buf: &[u8],
    count: usize,
    start_ns: i64,
    end_ns: i64,
    net: u32,
    mask: u32,
) -> Result<u64, CodecError> {
    if count == 0 {
        return Ok(0);
    }
    let mut ip_pos = 0usize;
    let ip_present = read_null_bitmap_slice(ip_buf, count, &mut ip_pos)?;
    let non_null_cnt = bitmap_popcount(ip_present, count);
    let tag_bytes = non_null_cnt.div_ceil(8);
    if ip_pos + tag_bytes > ip_buf.len() {
        return Err(CodecError::Corrupt("ip tag EOF"));
    }
    let tags = &ip_buf[ip_pos..ip_pos + tag_bytes];
    ip_pos += tag_bytes;

    if ts_buf.len() < 8 {
        return Err(CodecError::Corrupt("ts_dod header"));
    }
    let mut ts_pos = 8usize;
    let mut cur_ts = i64::from_le_bytes(ts_buf[0..8].try_into().unwrap());
    let mut prev_delta = 0i64;

    let mut cnt = 0u64;
    let mut nn_idx = 0usize;

    for row in 0..count {
        if row == 1 {
            prev_delta = zigzag_decode(get_varint_u64(ts_buf, &mut ts_pos)?);
            cur_ts = cur_ts.wrapping_add(prev_delta);
        } else if row > 1 {
            let dod = zigzag_decode(get_varint_u64(ts_buf, &mut ts_pos)?);
            let delta = prev_delta.wrapping_add(dod);
            cur_ts = cur_ts.wrapping_add(delta);
            prev_delta = delta;
        }

        if bitmap_get(ip_present, row) {
            let is_v6 = ((tags[nn_idx >> 3] >> (nn_idx & 7)) & 1) == 1;
            nn_idx += 1;
            if is_v6 {
                if ip_pos + 16 > ip_buf.len() {
                    return Err(CodecError::Corrupt("ipv6 EOF"));
                }
                ip_pos += 16;
            } else {
                if ip_pos + 4 > ip_buf.len() {
                    return Err(CodecError::Corrupt("ipv4 EOF"));
                }
                if cur_ts >= start_ns && cur_ts < end_ns {
                    let u = u32::from_be_bytes(ip_buf[ip_pos..ip_pos + 4].try_into().unwrap());
                    if (u & mask) == net {
                        cnt += 1;
                    }
                }
                ip_pos += 4;
            }
        }
    }
    Ok(cnt)
}

/// Zero-allocation lockstep streaming scan of two `Int64` columns (`st >= min_st && lat > min_lat`).
pub fn count_i64_pair_range(
    st_buf: &[u8],
    lat_buf: &[u8],
    count: usize,
    min_st: i64,
    min_lat: i64,
) -> Result<u64, CodecError> {
    let mut st_pos = 0usize;
    let st_present = read_null_bitmap_slice(st_buf, count, &mut st_pos)?;
    let mut lat_pos = 0usize;
    let lat_present = read_null_bitmap_slice(lat_buf, count, &mut lat_pos)?;

    let mut cnt = 0u64;
    if st_present.is_none() && lat_present.is_none() {
        // Without a branch, so that the cost does not depend on the data.
        let mut rows = vec![0u32; count + 1];
        let (mut row, mut n) = (0, 0);
        for_each_varint(st_buf, &mut st_pos, count, |v| {
            rows[n] = row;
            n += usize::from(zigzag_decode(v) >= min_st);
            row += 1;
        })?;
        let mut next = 0;
        for &row in &rows[..n] {
            skip_varints(lat_buf, &mut lat_pos, (row - next) as usize)?;
            cnt += u64::from(zigzag_decode(get_varint_u64(lat_buf, &mut lat_pos)?) > min_lat);
            next = row + 1;
        }
    } else {
        for row in 0..count {
            let sp = bitmap_get(st_present, row);
            let lp = bitmap_get(lat_present, row);
            let sv = if sp {
                Some(zigzag_decode(get_varint_u64(st_buf, &mut st_pos)?))
            } else {
                None
            };
            let lv = if lp {
                Some(zigzag_decode(get_varint_u64(lat_buf, &mut lat_pos)?))
            } else {
                None
            };
            if let (Some(s), Some(l)) = (sv, lv)
                && s >= min_st
                && l > min_lat
            {
                cnt += 1;
            }
        }
    }
    Ok(cnt)
}

// ---------------------------------------------------------------------------
// DictIpAddr: per-block binary IPv4/IPv6 dictionary + u16/u32 IDs
// Enables zero-hash array-indexed Q8 top-k and dictionary-first Q2/Q3!
// ---------------------------------------------------------------------------

pub fn encode_dict_ip_col(values: &[Option<IpAddr>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 3 + 1024);
    let present: Vec<bool> = values.iter().map(Option::is_some).collect();
    encode_null_bitmap(&present, &mut out);

    let mut dict_map: FxHashMap<IpAddr, u32> =
        FxHashMap::with_capacity_and_hasher(4096, Default::default());
    let mut dict: Vec<IpAddr> = Vec::with_capacity(4096);
    let mut ids: Vec<u32> = Vec::with_capacity(values.len());

    for &ip in values.iter().flatten() {
        if let Some(&id) = dict_map.get(&ip) {
            ids.push(id);
        } else {
            let id = dict.len() as u32;
            dict_map.insert(ip, id);
            dict.push(ip);
            ids.push(id);
        }
    }

    put_varint_u64(dict.len() as u64, &mut out);
    // 1-bit v6 bitmap for dictionary entries
    let dtag_bytes = dict.len().div_ceil(8);
    let dtag_start = out.len();
    out.resize(dtag_start + dtag_bytes, 0);
    for (i, ip) in dict.iter().enumerate() {
        if matches!(ip, IpAddr::V6(_)) {
            out[dtag_start + (i >> 3)] |= 1 << (i & 7);
        }
    }
    for ip in &dict {
        match ip {
            IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
        }
    }

    if dict.len() <= 65_536 {
        out.push(2); // u16 IDs
        for id in ids {
            out.extend_from_slice(&(id as u16).to_le_bytes());
        }
    } else {
        out.push(4); // u32 IDs
        for id in ids {
            out.extend_from_slice(&id.to_le_bytes());
        }
    }
    out
}

type DictIpHeader<'a> = (Option<&'a [u8]>, usize, Vec<IpAddr>, u8, &'a [u8]);

fn parse_dict_ip_header(buf: &[u8], count: usize) -> Result<DictIpHeader<'_>, CodecError> {
    let mut pos = 0usize;
    let present = read_null_bitmap_slice(buf, count, &mut pos)?;
    let non_null_cnt = bitmap_popcount(present, count);
    let dict_len = get_varint_u64(buf, &mut pos)? as usize;
    if dict_len > buf.len().saturating_sub(pos) {
        return Err(CodecError::Corrupt("dict_ip len exceeds buffer"));
    }
    let dtag_bytes = dict_len.div_ceil(8);
    if dtag_bytes > buf.len().saturating_sub(pos) {
        return Err(CodecError::Corrupt("dict_ip tag EOF"));
    }
    let dtags = &buf[pos..pos + dtag_bytes];
    pos += dtag_bytes;

    let mut dict = Vec::with_capacity(dict_len);
    for i in 0..dict_len {
        let is_v6 = ((dtags[i >> 3] >> (i & 7)) & 1) == 1;
        if is_v6 {
            if 16 > buf.len().saturating_sub(pos) {
                return Err(CodecError::Corrupt("dict_ip v6 EOF"));
            }
            let oct: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
            pos += 16;
            dict.push(IpAddr::V6(Ipv6Addr::from(oct)));
        } else {
            if 4 > buf.len().saturating_sub(pos) {
                return Err(CodecError::Corrupt("dict_ip v4 EOF"));
            }
            let oct: [u8; 4] = buf[pos..pos + 4].try_into().unwrap();
            pos += 4;
            dict.push(IpAddr::V4(Ipv4Addr::from(oct)));
        }
    }

    if pos >= buf.len() {
        return Err(CodecError::Corrupt("dict_ip width flag EOF"));
    }
    let width = buf[pos];
    pos += 1;
    let id_bytes_needed = match width {
        2 => non_null_cnt
            .checked_mul(2)
            .ok_or(CodecError::Corrupt("dict_ip overflow"))?,
        4 => non_null_cnt
            .checked_mul(4)
            .ok_or(CodecError::Corrupt("dict_ip overflow"))?,
        _ => return Err(CodecError::Corrupt("dict_ip invalid width")),
    };
    if id_bytes_needed > buf.len().saturating_sub(pos) {
        return Err(CodecError::Corrupt("dict_ip ids EOF"));
    }
    Ok((
        present,
        non_null_cnt,
        dict,
        width,
        &buf[pos..pos + id_bytes_needed],
    ))
}

pub fn decode_dict_ip_col(buf: &[u8], count: usize) -> Result<Vec<Option<IpAddr>>, CodecError> {
    let (dict, codes) = decode_dict_ip_codes(buf, count)?;
    Ok(resolve_codes(&dict, &codes))
}

/// Decodes an IP dictionary column without expanding it: `(dictionary, code per row)`.
pub fn decode_dict_ip_codes(
    buf: &[u8],
    count: usize,
) -> Result<(Vec<IpAddr>, Vec<u32>), CodecError> {
    let (present, _nn, dict, width, id_bytes) = parse_dict_ip_header(buf, count)?;
    let mut out = Vec::with_capacity(count);
    let mut idx = 0usize;
    for row in 0..count {
        if bitmap_get(present, row) {
            let id = if width == 2 {
                u16::from_le_bytes([id_bytes[idx * 2], id_bytes[idx * 2 + 1]]) as usize
            } else {
                u32::from_le_bytes(id_bytes[idx * 4..idx * 4 + 4].try_into().unwrap()) as usize
            };
            idx += 1;
            if id >= dict.len() {
                return Err(CodecError::Corrupt("dict_ip id OOB"));
            }
            out.push(id as u32);
        } else {
            out.push(NULL_CODE);
        }
    }
    Ok((dict, out))
}

/// Dictionary-first exact IP counter: finds target in small block dictionary once,
/// then counts `u16` IDs in a tight branchless-friendly loop.
pub fn count_dict_ip_eq(buf: &[u8], count: usize, target: IpAddr) -> Result<u64, CodecError> {
    let (_present, _nn, dict, width, id_bytes) = parse_dict_ip_header(buf, count)?;
    let Some(target_id) = dict.iter().position(|&ip| ip == target) else {
        return Ok(0);
    };
    let mut cnt = 0u64;
    if width == 2 {
        let tid = target_id as u16;
        for chunk in id_bytes.as_chunks::<2>().0 {
            if u16::from_le_bytes([chunk[0], chunk[1]]) == tid {
                cnt += 1;
            }
        }
    } else {
        let tid = target_id as u32;
        for chunk in id_bytes.as_chunks::<4>().0 {
            if u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) == tid {
                cnt += 1;
            }
        }
    }
    Ok(cnt)
}

/// Calls `f` with each distinct IP and its number of rows. Rows are counted by dictionary ID,
/// without hashing.
pub fn for_each_dict_ip_count(
    buf: &[u8],
    count: usize,
    mut f: impl FnMut(IpAddr, u64),
) -> Result<(), CodecError> {
    let (_present, _nn, dict, width, id_bytes) = parse_dict_ip_header(buf, count)?;
    let mut local = vec![0u64; dict.len()];
    if width == 2 {
        for chunk in id_bytes.as_chunks::<2>().0 {
            let id = u16::from_le_bytes([chunk[0], chunk[1]]) as usize;
            if let Some(slot) = local.get_mut(id) {
                *slot += 1;
            } else {
                return Err(CodecError::Corrupt("dict_ip id OOB"));
            }
        }
    } else {
        for chunk in id_bytes.as_chunks::<4>().0 {
            let id = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as usize;
            if let Some(slot) = local.get_mut(id) {
                *slot += 1;
            } else {
                return Err(CodecError::Corrupt("dict_ip id OOB"));
            }
        }
    }
    for (ip, cnt) in dict.into_iter().zip(local) {
        if cnt > 0 {
            f(ip, cnt);
        }
    }
    Ok(())
}

/// Dictionary-precomputed CIDR + timestamp window counter.
pub fn count_dict_ip_cidr_with_ts(
    ts_buf: &[u8],
    ip_buf: &[u8],
    count: usize,
    start_ns: i64,
    end_ns: i64,
    net: u32,
    mask: u32,
) -> Result<u64, CodecError> {
    if count == 0 {
        return Ok(0);
    }
    let (ip_present, _nn, dict, width, id_bytes) = parse_dict_ip_header(ip_buf, count)?;
    let mut dict_in_cidr = Vec::with_capacity(dict.len());
    let mut any_match = false;
    for ip in &dict {
        let m = match ip {
            IpAddr::V4(v4) => (u32::from(*v4) & mask) == net,
            IpAddr::V6(_) => false,
        };
        if m {
            any_match = true;
        }
        dict_in_cidr.push(m);
    }
    if !any_match {
        return Ok(0);
    }

    if ts_buf.len() < 8 {
        return Err(CodecError::Corrupt("ts_dod header"));
    }
    let mut ts_pos = 8usize;
    let mut cur_ts = i64::from_le_bytes(ts_buf[0..8].try_into().unwrap());
    let mut prev_delta = 0i64;
    let mut cnt = 0u64;
    let mut nn_idx = 0usize;

    for row in 0..count {
        if row == 1 {
            prev_delta = zigzag_decode(get_varint_u64(ts_buf, &mut ts_pos)?);
            cur_ts = cur_ts.wrapping_add(prev_delta);
        } else if row > 1 {
            let dod = zigzag_decode(get_varint_u64(ts_buf, &mut ts_pos)?);
            let delta = prev_delta.wrapping_add(dod);
            cur_ts = cur_ts.wrapping_add(delta);
            prev_delta = delta;
        }

        if bitmap_get(ip_present, row) {
            let id = if width == 2 {
                u16::from_le_bytes([id_bytes[nn_idx * 2], id_bytes[nn_idx * 2 + 1]]) as usize
            } else {
                u32::from_le_bytes(id_bytes[nn_idx * 4..nn_idx * 4 + 4].try_into().unwrap())
                    as usize
            };
            nn_idx += 1;
            if cur_ts >= start_ns
                && cur_ts < end_ns
                && *dict_in_cidr
                    .get(id)
                    .ok_or(CodecError::Corrupt("dict_ip id OOB"))?
            {
                cnt += 1;
            }
        }
    }
    Ok(cnt)
}
