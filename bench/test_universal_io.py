#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
# SPDX-License-Identifier: Apache-2.0
"""
End-to-end verification for Block A (Universal I/O, Grafana Loki Query API, and MCP server):
1. `.gz` ingestion with mixed NDJSON + Nginx CLF + plain text auto-detect.
2. HTTP `Content-Encoding: gzip` + `/_bulk` Elastic shim.
3. Grafana Loki Query API (`/loki/api/v1/labels`, `/label/stream/values`, `/query_range`).
4. Native stdio MCP server (`log0 mcp`: `initialize`, `tools/list`, `log0_inspect`, `log0_templates`, `log0_query`).
"""

import gzip
import json
import shutil
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path


def http_req(url, method="GET", data=None, headers=None, timeout=15):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read()


def wait_health(base_url, timeout_s=15):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            st, _ = http_req(f"{base_url}/health", timeout=2)
            if st == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError("log0 serve did not become healthy")


def main():
    bin_path = Path("target/release/log0")
    work_dir = Path("bench-data/universal-io-test")
    db_dir = work_dir / "db"
    shutil.rmtree(work_dir, ignore_errors=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    # 1. Test `.gz` + mixed NDJSON + Nginx CLF + plain text auto-detect via `log0 ingest`
    gz_path = work_dir / "mixed.log.gz"
    mixed_lines = [
        '{"ts":"2026-01-01T00:00:01Z","stream":"app/api","severity":"info","client_ip":"198.51.100.77","msg":"upstream timed out after 500ms"}',
        '198.51.100.77 - - [01/Jan/2026:00:00:02 +0000] "GET /api/v1/orders/42 HTTP/2.0" 502 1234 "-" "curl/8.11"',
        '2026-01-01T00:00:03Z ERROR kernel watchdog timeout on eth0',
    ]
    with gzip.open(gz_path, "wb") as f:
        f.write(("\n".join(mixed_lines) + "\n").encode())

    subprocess.run(
        [str(bin_path), "ingest", "--db", str(db_dir), str(gz_path)],
        check=True,
    )

    # 2. Start `log0 serve` on the same DB and test gzip Content-Encoding + /_bulk + Grafana Loki Query API
    port = 19425
    base = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [str(bin_path), "serve", "--db", str(db_dir), "--listen", f"127.0.0.1:{port}", "--flush-secs", "30"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        wait_health(base)

        # Gzip-compressed NDJSON
        gz_payload = gzip.compress(
            b'{"ts":"2026-01-01T00:00:04Z","stream":"edge/caddy","severity":"warn","msg":"gzip body accepted"}\n'
        )
        st, raw = http_req(
            f"{base}/insert/ndjson",
            "POST",
            gz_payload,
            {"Content-Encoding": "gzip"},
        )
        assert st == 200 and json.loads(raw)["ingested"] == 1

        # Elastic / OpenSearch `/_bulk` shim (gzipped!)
        bulk_payload = gzip.compress(
            b'{"index":{"_index":"logs"}}\n'
            b'{"ts":"2026-01-01T00:00:05Z","stream":"filebeat/host1","severity":"error","msg":"elastic bulk accepted"}\n'
        )
        st, raw = http_req(
            f"{base}/_bulk",
            "POST",
            bulk_payload,
            {"Content-Encoding": "gzip", "Content-Type": "application/x-ndjson"},
        )
        assert st == 200 and json.loads(raw)["errors"] is False and json.loads(raw)["ingested"] == 1

        http_req(f"{base}/internal/flush", "POST", b"")

        # Total rows must be 5
        _, qr = http_req(f"{base}/query", "POST", b"* | count")
        assert json.loads(qr)["output"]["count"] == 5, f"expected 5 rows, got {qr}"

        # Verify CLF parsed structured fields (`status=502`, `method=GET`, `client_ip=198.51.100.77`)
        _, qr = http_req(f"{base}/query", "POST", b'stream="access/clf" status>=500 | count')
        assert json.loads(qr)["output"]["count"] == 1, f"CLF query failed: {qr}"

        # Grafana Loki Query API: /labels, /label/stream/values, /query_range
        st, raw = http_req(f"{base}/loki/api/v1/labels")
        labels = json.loads(raw)["data"]
        assert st == 200 and "stream" in labels and "client_ip" in labels

        st, raw = http_req(f"{base}/loki/api/v1/label/stream/values")
        streams = json.loads(raw)["data"]
        assert st == 200 and "access/clf" in streams and "filebeat/host1" in streams

        q_param = urllib.parse.urlencode({"query": '{stream="access/clf"} |= "orders"', "limit": "10"})
        st, raw = http_req(f"{base}/loki/api/v1/query_range?{q_param}")
        loki_resp = json.loads(raw)
        assert st == 200 and loki_resp["status"] == "success"
        assert loki_resp["data"]["resultType"] == "streams"
        assert len(loki_resp["data"]["result"]) == 1
        assert "/api/v1/orders/42" in loki_resp["data"]["result"][0]["values"][0][1]

        # Test live compaction via POST /internal/compact (2 segments -> 1 segment while serving)
        st, raw = http_req(f"{base}/internal/compact", "POST", b"")
        crep = json.loads(raw)
        assert st == 200 and crep["segments_before"] == 2 and crep["segments_after"] == 1
        assert crep["rows_compacted"] == 5
        _, qr = http_req(f"{base}/query", "POST", b"* | count")
        assert json.loads(qr)["output"]["count"] == 5
        _, mraw = http_req(f"{base}/metrics")
        assert "log0_compactions_total 1" in mraw.decode()
        print("HTTP + GZIP + /_bulk + GRAFANA LOKI API + LIVE COMPACT PASS (5/5 rows, 2->1 seg)")
    finally:
        proc.terminate()
        proc.wait(timeout=10)

    # 3. Test native stdio MCP server (`log0 mcp --db <dir>`)
    mcp_requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "log0_inspect", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "log0_templates", "arguments": {"limit": 50}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "log0_query", "arguments": {"query": 'msg~"upstream timed out" | count'}}},
    ]
    stdin_payload = "\n".join(json.dumps(r) for r in mcp_requests) + "\n"
    res = subprocess.run(
        [str(bin_path), "mcp", "--db", str(db_dir)],
        input=stdin_payload.encode(),
        capture_output=True,
        check=True,
    )
    responses = [json.loads(l) for l in res.stdout.decode().strip().splitlines()]
    assert len(responses) == 5, f"expected 5 JSON-RPC responses, got {len(responses)}"
    assert responses[0]["result"]["serverInfo"]["name"] == "log0"
    tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
    assert tool_names == ["log0_inspect", "log0_templates", "log0_query"]

    inspect_data = json.loads(responses[2]["result"]["content"][0]["text"])
    assert inspect_data["total_rows"] == 5

    tpl_data = json.loads(responses[3]["result"]["content"][0]["text"])
    assert tpl_data["total_unique_templates"] >= 3

    q_data = json.loads(responses[4]["result"]["content"][0]["text"])
    assert q_data["output"]["count"] == 1
    print(f"MCP STDIO SERVER PASS | tools={tool_names} | templates={tpl_data['total_unique_templates']} | rows={inspect_data['total_rows']}")

    shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
