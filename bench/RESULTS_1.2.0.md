# log0 1.2.0 against VictoriaLogs, ClickHouse, and OpenSearch

December 2026, on a cloud VM with 4 cores (Intel Xeon 2.1 GHz) and 15 GB of memory, running Linux.

Corpus: `infra-waf-smoke`, 1,000,000 generated rows, 454 MB of NDJSON, seed `42`.

| | log0 1.2.0 | VictoriaLogs 1.56.0 | ClickHouse 26.12.6 | OpenSearch 3.10.1 |
| :--- | :---: | :---: | :---: | :---: |
| Ingest (rows/s) | **404k** | 178k | 264k | 25k |
| On disk (bytes/row) | **38.8** | 61.7 | 73.6 | 275.0 |
| Peak memory (MiB) | 586 | **366** | 393 | 2136 |
| Mean of Q1-Q10 | **2.3 ms** | 18.6 ms | 9.0 ms | 5.0 ms |
| Q1 (needle UUID) | **1.1 ms** | 2.3 ms | 3.7 ms | 4.3 ms |
| Q2 (exact IPv4) | **2.3 ms** | 12.1 ms | 8.8 ms | 3.9 ms |
| Q3 (IP CIDR /16 24h) | **2.3 ms** | 11.5 ms | 7.1 ms | 4.4 ms |
| Q4 (static phrase) | **1.4 ms** | 24.8 ms | 10.9 ms | 4.0 ms |
| Q5 (rare substring) | **1.3 ms** | 20.1 ms | 11.3 ms | 6.6 ms |
| Q6 (URI regex) | **1.6 ms** | 26.2 ms | 12.1 ms | 3.8 ms |
| Q7 (numeric range) | **2.4 ms** | 9.0 ms | 5.3 ms | 3.8 ms |
| Q8 (`topk(20)` IP) | **4.4 ms** | 71.7 ms | 20.1 ms | 5.4 ms |
| Q9 (5m histogram) | **3.5 ms** | 5.3 ms | 4.7 ms | 9.1 ms |
| Q10 (multi-field bool) | **2.4 ms** | 2.6 ms | 6.3 ms | 5.1 ms |

- Each engine ran alone in Docker with 4 CPUs and 4 GB of memory, and was loaded and queried over HTTP by the same client, one request at a time. `log0` ran with default settings, built from the code of this version as its release is.
- Every answer was checked against the oracle.
- Query times are the median of 15 runs after a warm-up, averaged over two rounds. Differences of less than about 20% are within the noise: it covers Q10 against VictoriaLogs.
- The two rounds ingested 366k and 441k rows/s with `log0`, and about 5% apart at most with the other engines.
- Disk use is measured once it stops changing. OpenSearch deletes merged files with a delay, and before that it takes twice as much.
- All engines use their default durability. `log0` and OpenSearch sync each ingestion request to disk before they confirm it. ClickHouse and VictoriaLogs do not.
- One million rows is a small test, and says little about much larger volumes.

Version 1.1.0 on the same machine: [RESULTS_1.1.0.md](RESULTS_1.1.0.md).

To repeat it, as root on Linux with Docker:

```bash
cargo run --release -p log0-bench -- generate --corpus infra-waf
cargo run --release -p log0-bench -- oracle --manifest bench-data/infra-waf-smoke.manifest.json \
  --out bench-data/infra-waf-smoke.oracle.json
python3 bench/run_baselines.py --manifest bench-data/infra-waf-smoke.manifest.json \
  --oracle bench-data/infra-waf-smoke.oracle.json --runs 15 --out bench-data/results.json \
  --engines log0,victorialogs,clickhouse,opensearch
```
