# Phase 0 Baseline Predictions (Written Before Measurement)

Host: Apple M4 Pro (10 CPU cores, 16 GB RAM, Docker/OrbStack VM 10 GB, per-container cap 4 GB).
Tier: `smoke` (1,000,000 rows per corpus: `infra-waf` and `app-json`, seed 42).

## Predicted Dataset Footprint

| Corpus | Raw Size (MiB) | Bytes/Row | Zstd -3 Size (MiB) |
| :--- | :---: | :---: | :---: |
| `infra-waf-smoke` | 350 - 440 | 370 - 460 | 40 - 70 |
| `app-json-smoke` | 280 - 380 | 300 - 400 | 35 - 60 |

## Predicted Engine Baselines (`smoke`, 1M rows, warm page cache)

| Engine | Ingest (rows/s) | Disk (B/row) | Peak RSS | Warm p50 Q1/Q2 (needle/IP) | Warm p50 Q4/Q5 (phrase/sub) | Warm p50 Q7/Q8/Q9 (num/agg) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **VictoriaLogs** | 150k - 350k | 45 - 85 | 200 - 600 MiB | 15 - 60 ms | 20 - 100 ms | 40 - 250 ms |
| **ClickHouse** | 200k - 500k | 45 - 90 | 400 - 1200 MiB | 30 - 200 ms | 30 - 200 ms | 10 - 60 ms |
| **OpenSearch** | 20k - 60k | 250 - 550 | 1.5 - 2.8 GiB | 5 - 30 ms | 150 - 1500 ms | 20 - 120 ms |
| **ripgrep (raw)** | N/A | 350 - 440 | < 50 MiB | 80 - 250 ms | 80 - 250 ms | N/A |
| **ripgrep (.zst)** | N/A | 40 - 70 | < 60 MiB | 200 - 600 ms | 200 - 600 ms | N/A |

## Key Falsifiable Hypotheses

1. **OpenSearch** will have the smallest warm `Q1` latency (inverted index on `keyword`) but 5x-10x higher disk usage, 5x-10x slower ingest, and 3x-8x higher peak RSS than VictoriaLogs/ClickHouse.
2. **ClickHouse** will win `Q7`/`Q8`/`Q9` (native typed columns + vectorized aggregation), while paying a full-column scan penalty on `Q1`/`Q2`/`Q5` without manual skip indexes.
3. **VictoriaLogs** will deliver the best balance of compact disk, low RSS, and fast full-text token queries (`Q1`/`Q4`), while trailing ClickHouse on typed numeric/CIDR/aggregation queries (`Q3`/`Q7`/`Q8`).
4. **ripgrep** will be fast on warm raw `Q1`/`Q4` at 1M rows (~380 MiB) because the whole file fits in OS page cache, but degrades linearly with file size and cannot execute structured `Q3`/`Q7`/`Q8`/`Q9`/`Q10`.
