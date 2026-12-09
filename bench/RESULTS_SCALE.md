# Phase 7 Scale Benchmark Report (50,000,000 Rows, Mac mini M4)

Host: Apple M4 (10 CPU cores, 16 GB RAM, macOS).
Corpus: `infra-waf`, 50,000,000 rows, seed `42`, streamed directly via OS pipe into `log0-core` (`l0seg` v2, Zstd-3, 65,536-row micro-blocks, `max_segment_rows = 524,288`).

## Storage, Ingest, and Memory

| Metric | Phase 7 Baseline | After Fast Ingest + `DictIpAddr` + `try_fold` (MR !8-!12) |
| :--- | :---: | :---: |
| Raw NDJSON stream | 21.14 GiB | **21.14 GiB** |
| On-disk `l0seg` v2 (`du -sh` verified) | 1.80 GiB (38.70 B/row, 11.73x) | **1.77 GiB** (**38.07 B/row**, **11.92x**) |
| Segments / Micro-blocks | 96 segments / 763 micro-blocks | **96 segments / 763 micro-blocks** |
| Sustained ingest throughput | 450,556 rows/s (195.0 MiB/s, 110.97s) | **593k - 629.5k rows/s** (**257 - 272.5 MiB/s**) |
| Peak memory footprint (`time -l`) | 749.3 MiB (0 swaps) | **515.1 MiB** (**0 swaps**, **-31% RAM**) |
| Open 50M-row DB (96 segments + 763 Blooms) | 17.13 ms | **17.47 ms** |

## Query Latency across 50,000,000 Rows (Warm p50 / p99, 5 runs + 1 warmup)

| Query | Matched Rows | p50 (ms) | p99 (ms) | Blocks Scanned | Pruned | Compressed Read |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Q1** (needle UUID) | 1 | **0.20** | **0.22** | 1 / 763 | **99.87%** | 1.00 MiB |
| **Q2** (exact IPv4, `DictIpAddr`) | 9,985 | **20.98** | **21.14** | 763 / 763 | 0.0% | 150.3 MiB |
| **Q3** (IP CIDR /16 24h) | 35,690 | **11.69** | **11.92** | 115 / 763 | **84.9%** | 51.7 MiB |
| **Q4** (static phrase `_msg`) | 847,148 | **10.24** | **10.36** | 763 / 763 | template | **4.78 MiB** |
| **Q5** (rare substring `_msg`) | 15,035 | **9.59** | **9.62** | 763 / 763 | template | **4.78 MiB** |
| **Q6** (URI regex) | 2,001,570 | **14.20** | **14.29** | 763 / 763 | template | **18.4 MiB** |
| **Q7** (numeric range) | 349,596 | **37.65** | **37.91** | 763 / 763 | 0.0% | 56.7 MiB |
| **Q8** (`topk(20)` `client_ip`, `DictIpAddr` + `try_fold`) | top1=553,168 | **45.19** | **46.38** | 763 / 763 | 0.0% | 150.3 MiB |
| **Q9** (5m histogram) | 137,744 | **15.92** | **16.09** | 201 / 763 | **73.7%** | 50.9 MiB |
| **Q10** (multi-field bool) | 160,877 | **6.44** | **6.60** | 58 / 763 | **92.4%** | 17.9 MiB |

## Break-Test Verification at 50M Rows

- **Bloom Filter (`Q1`)**: ON `1 / 763` blocks (**99.87% pruned**, `0.14 ms`) -> OFF `763 / 763` blocks (exact count `1`).

---

## 100,000,000-Row Scale Validation (42.27 GiB Raw, Mac mini M4 16 GB RAM)

Same deterministic `infra-waf` generator (`seed=42`) streamed via OS pipe (`max_segment_rows = 524,288`, `l0seg` v2, Zstd-3):

- **Raw NDJSON stream**: `42.27 GiB` (`100,000,000` rows)
- **On-disk `l0seg` v2 (`du -sh` verified: `3.5G`)**: **`3.54 GiB`** (**`37.97 B/row`**, **`11.95x`** compression, 191 segments / 1,526 micro-blocks)
- **Sustained ingest throughput**: **`620,493.6 rows/s`** (**`268.59 MiB/s`**, `161.16s` wall time)
- **Peak memory footprint (`time -l`)**: **`499.2 MiB`** (`523,404,128` bytes, **`0 swaps`**)
- **Open 100M-row DB** (191 segments + 1,526 Blooms): **`36.17 ms`**

| Query | Matched Rows | p50 (ms) | p99 (ms) | Blocks Scanned | Pruned | Compressed Read |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Q1** (needle UUID) | 1 | **0.18** | **0.23** | 2 / 1,526 | **99.87%** | 2.00 MiB |
| **Q2** (exact IPv4, `DictIpAddr`) | 20,166 | **41.99** | **42.11** | 1,526 / 1,526 | 0.0% | 300.6 MiB |
| **Q3** (IP CIDR /16 24h) | 71,325 | **20.38** | **20.44** | 222 / 1,526 | **85.5%** | 98.5 MiB |
| **Q4** (static phrase `_msg`) | 1,693,854 | **20.80** | **20.93** | 1,526 / 1,526 | template | **9.57 MiB** |
| **Q5** (rare substring `_msg`) | 29,751 | **19.15** | **19.33** | 1,526 / 1,526 | template | **9.57 MiB** |
| **Q6** (URI regex) | 4,000,909 | **28.56** | **28.80** | 1,526 / 1,526 | template | **36.8 MiB** |
| **Q7** (numeric range) | 699,344 | **75.00** | **75.52** | 1,526 / 1,526 | 0.0% | 113.4 MiB |
| **Q8** (`topk(20)` `client_ip`, `DictIpAddr` + `try_fold`) | top1=1,104,523 | **87.26** | **88.48** | 1,526 / 1,526 | 0.0% | 300.6 MiB |
| **Q9** (5m histogram) | 275,643 | **28.11** | **29.27** | 398 / 1,526 | **73.9%** | 98.8 MiB |
| **Q10** (multi-field bool) | 322,239 | **11.94** | **12.27** | 115 / 1,526 | **92.5%** | 35.1 MiB |

- **Bloom Filter Break-Test at 100M Rows (`Q1`)**: ON `2 / 1,526` blocks (**99.87% pruned**) -> OFF `1,526 / 1,526` blocks (exact count `1`).

---

## Cold-Cache CLI Benchmark (1M Rows, Linux Guest `POSIX_FADV_DONTNEED`)

Measured inside an unprivileged Linux `aarch64` container (OrbStack VM) using the published `v0.2.0` release binary (`log0-v0.2.0-aarch64-unknown-linux-gnu.tar.gz`, `SHA256SUMS.txt` verified). Before each cold run, `posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED)` evicts all 12 segment files from the Linux guest page cache; timings include full CLI process spawn + DB open + query execution (note: host macOS APFS page cache sits underneath virtiofs).

| Query | Cold CLI p50 (ms) | Warm CLI p50 (ms) | Cold / Warm |
| :--- | :---: | :---: | :---: |
| **Q1** (needle UUID) | **9.84** | 3.76 | 2.62x |
| **Q2** (exact IPv4) | **6.88** | 4.41 | 1.56x |
| **Q3** (IP CIDR /16 24h) | **5.22** | 4.30 | 1.22x |
| **Q4** (static phrase) | **3.66** | 3.91 | 0.94x |
| **Q5** (rare substring) | **4.23** | 3.43 | 1.23x |
| **Q6** (URI regex) | **4.10** | 4.52 | 0.91x |
| **Q7** (numeric range) | **4.81** | 4.36 | 1.10x |
| **Q8** (`topk(20)` `client_ip`) | **7.39** | 6.09 | 1.21x |
| **Q9** (5m histogram) | **4.58** | 3.75 | 1.22x |
| **Q10** (multi-field bool) | **4.31** | 3.54 | 1.22x |
