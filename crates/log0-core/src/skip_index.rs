// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

/// Per-block min/max zone map for numeric and IP columns.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ZoneMap {
    Int64 { min: i64, max: i64 },
    Float64 { min: f64, max: f64 },
    Ipv4 { min: u32, max: u32, has_v6: bool },
}

/// Cache-line-friendly Split-block Bloom Filter (Parquet / Putze et al. 256-bit blocks).
/// Each lookup touches exactly one 32-byte block (8 x u32) with 8 salt multipliers ->
/// ~1% FPR at ~10 bits per distinct key, zero allocations, 1 cache-line access.
#[derive(Clone, Debug)]
pub struct SplitBlockBloom {
    /// Each block is 8 x u32 = 32 bytes.
    blocks: Vec<[u32; 8]>,
}

const SALT: [u32; 8] = [
    0x47b6137b, 0x44974d91, 0x8824ad5b, 0xa2b7289d, 0x705495c7, 0x2df1424b, 0x9efc4947, 0x5c6bfb31,
];

/// Fast 64-bit hash (FNV-1a + SplitMix64 finalizer) — zero external dependencies,
/// excellent avalanche for both short binary IPs/UUIDs and arbitrary strings.
#[inline]
pub fn hash_bytes_64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // SplitMix64 finalizer for strong bit dispersion
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

impl SplitBlockBloom {
    /// Allocates a filter sized for `distinct_keys` at ~10 bits/key (~1% FPR).
    pub fn with_capacity(distinct_keys: usize) -> Self {
        let bits = (distinct_keys.max(1) * 10).max(256);
        let num_blocks = bits.div_ceil(256).next_power_of_two().max(1);
        Self {
            blocks: vec![[0u32; 8]; num_blocks],
        }
    }

    #[inline]
    fn block_index(&self, hash: u64) -> usize {
        // Upper 32 bits select block (power-of-two mask)
        ((hash >> 32) as usize) & (self.blocks.len() - 1)
    }

    #[inline]
    pub fn insert_hash(&mut self, hash: u64) {
        let idx = self.block_index(hash);
        let key = hash as u32;
        let block = &mut self.blocks[idx];
        for i in 0..8 {
            let bit = key.wrapping_mul(SALT[i]) >> 27;
            block[i] |= 1u32 << bit;
        }
    }

    #[inline]
    pub fn insert_bytes(&mut self, data: &[u8]) {
        self.insert_hash(hash_bytes_64(data));
    }

    #[inline]
    pub fn might_contain_hash(&self, hash: u64) -> bool {
        let idx = self.block_index(hash);
        let key = hash as u32;
        let block = &self.blocks[idx];
        for i in 0..8 {
            let bit = key.wrapping_mul(SALT[i]) >> 27;
            if (block[i] & (1u32 << bit)) == 0 {
                return false;
            }
        }
        true
    }

    #[inline]
    pub fn might_contain_bytes(&self, data: &[u8]) -> bool {
        self.might_contain_hash(hash_bytes_64(data))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.blocks.len() * 32);
        for blk in &self.blocks {
            for &word in blk {
                out.extend_from_slice(&word.to_le_bytes());
            }
        }
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.is_empty() || !raw.len().is_multiple_of(32) {
            return None;
        }
        let n = raw.len() / 32;
        if !n.is_power_of_two() {
            return None;
        }
        let mut blocks = Vec::with_capacity(n);
        for chunk in raw.as_chunks::<32>().0 {
            let mut blk = [0u32; 8];
            for i in 0..8 {
                blk[i] = u32::from_le_bytes(chunk[i * 4..(i + 1) * 4].try_into().unwrap());
            }
            blocks.push(blk);
        }
        Some(Self { blocks })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_block_bloom_zero_false_negatives_and_low_fpr() {
        let n = 10_000usize;
        let mut bf = SplitBlockBloom::with_capacity(n);
        for i in 0..n {
            bf.insert_bytes(format!("key-{i}").as_bytes());
        }
        // Round-trip serialization
        let bytes = bf.to_bytes();
        let bf2 = SplitBlockBloom::from_bytes(&bytes).unwrap();
        // Zero false negatives
        for i in 0..n {
            assert!(bf2.might_contain_bytes(format!("key-{i}").as_bytes()));
        }
        // Measure FPR on 10,000 unseen keys (must be < 3%)
        let mut fp = 0usize;
        for i in n..(n * 2) {
            if bf2.might_contain_bytes(format!("key-{i}").as_bytes()) {
                fp += 1;
            }
        }
        let fpr = (fp as f64) / (n as f64);
        assert!(fpr < 0.03, "FPR too high: {:.4}", fpr);
    }
}
