# Phase 0-4 Smoke Baseline Results (1M Rows per Corpus)

Host: Apple M4 Pro (10 CPU cores, 16 GB RAM, Docker/OrbStack VM 10 GB, per-container cap `--memory=4g`, `--cpus=8`).
Seed: `42`. Exactness verified against `log0-bench oracle` (`Q1`-`Q10`, 100% PASS across all engines).

> Note on measurement scope: `log0` runs in-process against local NVMe files (no HTTP loopback framing), whereas VictoriaLogs, ClickHouse, and OpenSearch run in Docker over local HTTP loopback (~0.3-1.0 ms transport overhead per query). Disk footprint, peak RSS, and block-pruning ratios are strictly apples-to-apples.

## 1. `infra-waf-smoke` (1,000,000 rows | 432.9 MiB raw, 453.9 B/row | 66.8 MiB Zstd-3)

| Engine | Ingest (rows/s) | Ingest (MiB/s) | Disk (B/row) | Peak RSS (MiB) | Oracle |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`log0` (`l0seg` v2, Zstd-3)** | **438,801** | **189.9** | **39.32** (37.5 MiB) | **118.3** (query) / 266.6 (ingest) | **10/10 PASS** |
| **VictoriaLogs** (flushed) | 249,508 | 108.0 | 61.46 (58.6 MiB) | 220.1 | 10/10 PASS |
| **ClickHouse** (14 cols) | 371,940 | 161.0 | 79.92 (76.2 MiB) | 461.8 | 10/10 PASS |
| **OpenSearch** (1 shard) | 28,167 | 12.2 | 237.73 (226.7 MiB) | 2138.1 | 10/10 PASS |

### Warm Query Latency p50 / p99 (ms)

| Query | **`log0` (`l0seg` v2)** | VictoriaLogs | ClickHouse | OpenSearch | `ripgrep` (raw) | `ripgrep` (`.zst`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Q1 (needle `request_id`) | **0.19** / 0.21 (`1/16` blks) | 4.55 / 10.35 | 6.76 / 96.70 | 1.98 / 2.98 | 48.37 / 136.65 | 232.00 / 278.74 |
| Q2 (exact IPv4) | **0.71** / 0.76 | 21.33 / 23.44 | 6.65 / 7.49 | 1.72 / 2.14 | 40.08 / 40.98 | 221.60 / 232.01 |
| Q3 (IP CIDR /16 24h) | **0.77** / 1.03 (`4/16` blks) | 11.73 / 16.62 | 7.12 / 7.46 | 2.28 / 2.73 | N/A | N/A |
| Q4 (static phrase) | **0.38** / 0.41 (98 KiB) | 29.50 / 37.12 | 8.29 / 16.78 | 2.55 / 4.39 | 46.34 / 55.14 | 225.83 / 298.24 |
| Q5 (rare substring) | **0.35** / 0.40 (98 KiB) | 35.27 / 42.22 | 7.38 / 7.44 | 5.64 / 6.09 | 30.52 / 33.46 | 222.96 / 274.46 |
| Q6 (URI regex) | **0.56** / 0.61 (377 KiB) | 32.44 / 32.99 | 8.40 / 9.22 | 3.48 / 4.65 | 43.75 / 44.41 | 345.68 / 435.66 |
| Q7 (numeric range) | **1.15** / 1.26 | 6.75 / 11.24 | 3.77 / 4.61 | 3.14 / 5.01 | N/A | N/A |
| Q8 (topk 20 `client_ip`) | **1.54** / 1.67 | 42.73 / 102.34 | 13.26 / 14.23 | 4.21 / 9.14 | N/A | N/A |
| Q9 (5m histogram) | **1.18** / 1.45 (`6/16` blks) | 5.42 / 7.19 | 2.88 / 3.06 | 7.11 / 9.37 | N/A | N/A |
| Q10 (multi-field bool) | **0.74** / 0.79 (`3/16` blks) | 7.11 / 8.51 | 3.24 / 3.59 | 5.94 / 10.30 | N/A | N/A |

## 2. `app-json-smoke` (1,000,000 rows | 409.0 MiB raw, 428.8 B/row | 78.4 MiB Zstd-3, 3-epoch schema drift)

| Engine | Ingest (rows/s) | Ingest (MiB/s) | Disk (B/row) | Peak RSS (MiB) | Oracle |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`log0` (`l0seg` v2, Zstd-3)** | **403,002** | **164.8** | **47.90** (45.7 MiB) | **118.3** (query) / 291.0 (ingest) | **10/10 PASS** |
| **VictoriaLogs** (flushed) | 231,458 | 94.7 | 69.07 (65.9 MiB) | 257.4 | 10/10 PASS |
| **ClickHouse** (20 cols DDL) | 285,913 | 116.9 | 97.09 (92.6 MiB) | 467.8 | 10/10 PASS |
| **OpenSearch** (1 shard) | 22,626 | 9.3 | 676.28 (645 MiB) | 2152.4 | 10/10 PASS |

### Warm Query Latency p50 / p99 (ms)

| Query | **`log0` (`l0seg` v2)** | VictoriaLogs | ClickHouse | OpenSearch |
| :--- | :---: | :---: | :---: | :---: |
| Q1 (needle `trace_id`) | **2.10** / 2.21 (`1/16` blks) | 8.86 / 11.18 | 8.74 / 31.15 | 3.39 / 4.69 |
| Q2 (exact IPv4) | **1.62** / 1.91 | 18.05 / 28.72 | 7.53 / 7.76 | 3.50 / 5.34 |
| Q3 (IP CIDR /16 24h) | **1.03** / 1.12 (`4/16` blks) | 11.68 / 15.03 | 7.20 / 8.74 | 2.40 / 2.82 |
| Q4 (static phrase) | **0.41** / 0.44 (98 KiB) | 54.16 / 89.70 | 9.79 / 10.76 | 2.27 / 3.01 |
| Q5 (rare substring) | **0.38** / 0.51 (98 KiB) | 29.14 / 51.41 | 8.80 / 9.03 | 8.68 / 8.97 |
| Q6 (URI regex) | **0.61** / 0.64 (378 KiB) | 31.70 / 36.97 | 9.54 / 10.67 | 5.96 / 7.93 |
| Q7 (numeric range) | **1.74** / 1.97 | 7.29 / 9.69 | 4.89 / 6.95 | 3.75 / 4.39 |
| Q8 (topk 20 `client_ip`) | 6.74 / 7.97 | 47.49 / 52.40 | 14.11 / 17.92 | **4.61** / 7.25 |
| Q9 (5m histogram) | **1.42** / 1.63 (`6/16` blks) | 5.54 / 10.21 | 3.32 / 4.08 | 8.31 / 11.87 |
| Q10 (multi-field bool) | **1.09** / 1.49 (`4/16` blks) | 2.98 / 6.90 | 3.36 / 3.52 | 4.55 / 5.77 |

## 3. Verified Pruning Break-Tests (`log0`)

Disabling each optimization produces identical oracle counts while measurably increasing blocks/bytes read:

- **Split-block Bloom (`Q1`)**: ON `1/16` blocks -> OFF `16/16` blocks (exact count `1`).
- **Template substring pruning (`Q4`)**: ON `98.1 KiB` -> OFF `3,764.3 KiB` (**38.4x less I/O**).
- **Template regex pruning (`Q6`)**: ON `377.6 KiB` -> OFF `3,085.3 KiB` (**8.2x less I/O**).
- **Zone maps (`Q3`)**: ON `4/16` blocks -> OFF `16/16` blocks (exact count `713` / `712`).

## 4. Apples-to-Apples HTTP Loopback Benchmark (`log0 serve` on `infra-waf-smoke`, 1M Rows)

Same Python `urllib` HTTP loopback client and 8 MiB chunked NDJSON streaming as VictoriaLogs / ClickHouse / OpenSearch (`bench/test_serve_and_bench.py`), after zero-copy scanners + `mmap` + `thread_local!` Zstd DCtx + `FxHashMap` (`MR !6`):

- **HTTP Ingest**: **543,268 - 581,542 rows/s** (**235 - 252 MiB/s**) vs ClickHouse 371.9k, VictoriaLogs 249.5k, OpenSearch 28.2k.
- **On-disk**: **39.32 B/row** (37.50 MiB).
- **HTTP Warm Query p50 / p99 (ms, 10/10 PASS — beats VictoriaLogs, ClickHouse, and OpenSearch 10/10 over HTTP)**:
  - `Q1` **0.42** / 0.46 (in-proc **0.19 ms**) | `Q2` **1.34** / 1.51 | `Q3` **1.16** / 1.23 | `Q4` **0.61** / 0.65 | `Q5` **0.58** / 0.59
  - `Q6` **0.71** / 0.75 | `Q7` **1.33** / 1.41 | `Q8` **3.63** / 3.98 (in-proc **3.31 ms**) | `Q9` **1.98** / 2.17 | `Q10` **0.98** / 1.04

