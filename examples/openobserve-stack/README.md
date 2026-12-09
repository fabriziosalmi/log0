# log0 + OpenObserve Bidirectional Integration

Run `log0` (`:9420`) alongside **OpenObserve** (`:5080`) for sub-millisecond edge/local search paired with centralized SQL dashboards, alerting, and Parquet storage.

## Start Both Services

```bash
cd examples/openobserve-stack
docker compose up -d --build
```

## 1. Ship to `log0` Using Standard OpenObserve Endpoints

Any shipper already configured for OpenObserve (`Vector`, `Fluent Bit`, `OTel Collector`) can target `log0` directly with zero config changes:

- `POST /api/{org}/{stream}/_json` (JSON array, supports `gzip` / `zstd`)
- `POST /api/{org}/{stream}/_multi` (NDJSON, supports `gzip` / `zstd`)
- `POST /api/{org}/_bulk` (Bulk NDJSON)
- `POST /api/{org}/v1/logs` (OTLP/HTTP JSON)

```bash
curl -sS -X POST http://127.0.0.1:9420/api/default/waf/_json \
  -H 'Content-Type: application/json' \
  -d '[{"severity":"error","client_ip":"198.51.100.7","status":504,"log":"upstream timed out"}]'
```

## 2. Export Filtered or Full Local Batches from `log0` to OpenObserve

```bash
OPENOBSERVE_USER=admin@example.com OPENOBSERVE_PASSWORD='ChangeMe#2026' \
  log0 export --db ./my-logs \
    --openobserve-url http://127.0.0.1:5080 \
    --org default \
    --stream log0_edge \
    --query 'severity=error'
```

Batches are compressed with `Content-Encoding: zstd` and sent via `POST /api/{org}/{stream}/_multi`.

## 3. OpenObserve OSS Alert Webhooks into `log0`

Point an OpenObserve Alert Destination webhook to `http://log0:9420/api/default/alerts/_json` to index fired alerts alongside raw service logs for unified `log0 query` and `log0 mcp` correlation.
