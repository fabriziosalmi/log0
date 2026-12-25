# log0 1.1.0 against VictoriaLogs, ClickHouse, and OpenSearch

December 2026, on a cloud VM with 4 cores (Intel Xeon 2.1 GHz) and 15 GB of memory, running Linux.

Corpus: `infra-waf-smoke`, 1,000,000 generated rows, 454 MB of NDJSON, seed `42`.

| | log0 1.1.0 | VictoriaLogs 1.56.0 | ClickHouse 26.12.6 | OpenSearch 3.10.1 |
| :--- | :---: | :---: | :---: | :---: |
| Ingest (rows/s) | 139k | 174k | **250k** | 24k |
| On disk (bytes/row) | **38.9** | 61.7 | 73.6 | 275.1 |
| Mean of Q1-Q10 | **2.9 ms** | 18.7 ms | 9.4 ms | 4.5 ms |
| Q1 (needle UUID) | **1.5 ms** | 2.1 ms | 3.5 ms | 4.1 ms |
| Q2 (exact IPv4) | **2.5 ms** | 12.5 ms | 9.3 ms | 3.8 ms |
| Q3 (IP CIDR /16 24h) | **2.9 ms** | 11.8 ms | 8.2 ms | 4.1 ms |
| Q4 (static phrase) | **1.6 ms** | 22.9 ms | 11.6 ms | 3.9 ms |
| Q5 (rare substring) | **1.5 ms** | 19.9 ms | 11.7 ms | 5.7 ms |
| Q6 (URI regex) | **1.9 ms** | 26.7 ms | 12.9 ms | 3.7 ms |
| Q7 (numeric range) | 3.9 ms | 8.4 ms | 5.6 ms | **3.3 ms** |
| Q8 (`topk(20)` IP) | 5.8 ms | 73.9 ms | 20.1 ms | **4.6 ms** |
| Q9 (5m histogram) | **4.7 ms** | 5.7 ms | 5.1 ms | 7.5 ms |
| Q10 (multi-field bool) | 2.9 ms | **2.9 ms** | 6.3 ms | 4.7 ms |

- Each engine ran alone in Docker with 4 CPUs and 4 GB of memory, and was loaded and queried over HTTP by the same client, one request at a time. `log0` ran the binary of the release with default settings.
- Every answer was checked against the oracle.
- Query times are the median of 15 runs after a warm-up, averaged over two rounds. The second round ran the engines in reverse order. Differences of less than about 20% are within the noise: it covers Q10, Q9 against ClickHouse, and Q7 against OpenSearch.
- Disk use is measured once it stops changing. OpenSearch deletes merged files with a delay, and before that it takes twice as much.
- All engines use their default durability. `log0` and OpenSearch sync each ingestion request to disk before they confirm it. ClickHouse and VictoriaLogs do not.
- One million rows is a small test, and says little about much larger volumes.

To repeat it, as root on Linux with Docker:

```bash
cargo run --release -p log0-bench -- generate --corpus infra-waf
cargo run --release -p log0-bench -- oracle --manifest bench-data/infra-waf-smoke.manifest.json \
  --out bench-data/infra-waf-smoke.oracle.json
python3 bench/run_baselines.py --manifest bench-data/infra-waf-smoke.manifest.json \
  --oracle bench-data/infra-waf-smoke.oracle.json --runs 15 --out bench-data/results.json \
  --engines log0,victorialogs,clickhouse,opensearch
```
