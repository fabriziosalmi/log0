# log0 + Grafana Drop-in Stack

Starts `log0 serve` (`:9420` HTTP, `:5514/udp` Syslog) alongside Grafana (`:3000`) with a pre-provisioned Loki-compatible datasource and live overview dashboard.

## Run

```bash
cd examples/grafana-stack
docker compose up -d --build
```

Open `http://127.0.0.1:3000` (anonymous admin enabled for local exploration). The ports are open on this machine only: before you expose them, set `--auth-token` and turn off anonymous access.

## Send Sample Logs

```bash
NOW=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
curl -sS -X POST http://127.0.0.1:9420/insert/ndjson --data-binary "
{\"ts\":\"${NOW}\",\"stream\":\"edge-eu-01/caddy\",\"severity\":\"info\",\"client_ip\":\"203.0.113.10\",\"status\":200,\"msg\":\"GET /api/v2/items/42 ok\"}
{\"ts\":\"${NOW}\",\"stream\":\"edge-eu-01/caddy\",\"severity\":\"error\",\"client_ip\":\"198.51.100.7\",\"status\":504,\"msg\":\"upstream timed out connecting to backend\"}
"
curl -sS -X POST http://127.0.0.1:9420/internal/flush
```

The dashboard shows them at once. In **Explore**, try `{severity="error"} |= "timed out"` or `sum by (stream) (count_over_time({status=~"5.."} [5m]))`.

## Stop and Clean Up

```bash
docker compose down -v
```
