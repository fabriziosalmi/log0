#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
# SPDX-License-Identifier: Apache-2.0
"""Phase 8B: 3-node stateless --peers federation oracle (10/10) + partial-failure break-test."""

import json
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


def http_req(url: str, method: str = "GET", body: bytes | None = None):
    req = urllib.request.Request(url, data=body, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def wait_health(base: str, timeout_s: float = 10.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            st, _ = http_req(f"{base}/health")
            if st == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"node {base} did not become healthy")


def ns_to_rfc3339(ts_ns: int) -> str:
    secs = ts_ns // 1_000_000_000
    nanos = ts_ns % 1_000_000_000
    tm = time.gmtime(secs)
    return time.strftime("%Y-%m-%dT%H:%M:%S", tm) + f".{nanos:09d}Z"


def main():
    root = Path(__file__).resolve().parent.parent
    log0_bin = root / "target/release/log0"
    bench_bin = root / "target/release/log0-bench"

    work = Path(tempfile.mkdtemp(prefix="log0-peers-test-"))
    procs: list[subprocess.Popen] = []
    try:
        gen_dir = work / "gen"
        gen_dir.mkdir()
        subprocess.run(
            [str(bench_bin), "generate", "--corpus", "infra-waf", "--tier", "smoke", "--seed", "42", "--out", str(gen_dir)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        ndjson_path = gen_dir / "infra-waf-smoke.ndjson"
        manifest_path = gen_dir / "infra-waf-smoke.manifest.json"
        oracle_path = work / "oracle.json"
        subprocess.run(
            [str(bench_bin), "oracle", "--manifest", str(manifest_path), "--out", str(oracle_path)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        manifest = json.loads(manifest_path.read_text())
        oracle = json.loads(oracle_path.read_text())

        # Shard 1,000,000 rows round-robin into 3 separate files -> 3 independent DBs
        shard_files = [work / f"shard_{i}.ndjson" for i in range(3)]
        handles = [p.open("wb") for p in shard_files]
        try:
            with ndjson_path.open("rb") as src:
                for idx, line in enumerate(src):
                    handles[idx % 3].write(line)
        finally:
            for h in handles:
                h.close()
        ndjson_path.unlink()

        db_dirs = [work / f"db_{i}" for i in range(3)]
        for i in range(3):
            subprocess.run(
                [str(log0_bin), "ingest", "--db", str(db_dirs[i]), str(shard_files[i])],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            shard_files[i].unlink()

        # Start 3 independent log0 serve instances (node0 fans out to node1 + node2)
        p1 = subprocess.Popen(
            [str(log0_bin), "serve", "--db", str(db_dirs[1]), "--listen", "127.0.0.1:19521", "--compact-interval-secs", "0"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        p2 = subprocess.Popen(
            [str(log0_bin), "serve", "--db", str(db_dirs[2]), "--listen", "127.0.0.1:19522", "--compact-interval-secs", "0"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        p0 = subprocess.Popen(
            [
                str(log0_bin), "serve", "--db", str(db_dirs[0]),
                "--listen", "127.0.0.1:19520",
                "--peers", "127.0.0.1:19521,127.0.0.1:19522",
                "--peer-timeout-ms", "5000",
                "--compact-interval-secs", "0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        procs.extend([p0, p1, p2])
        for port in (19521, 19522, 19520):
            wait_health(f"http://127.0.0.1:{port}")

        qp = manifest["query_params"]
        q3_s, q3_e = ns_to_rfc3339(qp["q3_window_start_ns"]), ns_to_rfc3339(qp["q3_window_end_ns"])
        q10_s, q10_e = ns_to_rfc3339(qp["q10_window_start_ns"]), ns_to_rfc3339(qp["q10_window_end_ns"])

        queries = [
            ("Q1", f'{qp["q1_needle_field"]}="{qp["q1_needle_value"]}" | count', oracle["q1_needle_count"]),
            ("Q2", f'client_ip="{qp["q2_exact_ip"]}" | count', oracle["q2_exact_ip_count"]),
            ("Q3", f'ts>={q3_s} ts<{q3_e} client_ip in {qp["q3_cidr"]} | count', oracle["q3_cidr_24h_count"]),
            ("Q4", f'msg~"{qp["q4_static_phrase"]}" | count', oracle["q4_static_phrase_count"]),
            ("Q5", f'msg~"{qp["q5_substring_a"]}" msg~"{qp["q5_substring_b"]}" | count', oracle["q5_rare_substring_count"]),
            ("Q6", f'uri=~"{qp["q6_uri_regex"]}" | count', oracle["q6_uri_regex_count"]),
            ("Q7", f'latency_ms>{qp["q7_min_latency_ms"]} status>={qp["q7_min_status"]} | count', oracle["q7_numeric_range_count"]),
            ("Q8", '* | topk 20 client_ip', oracle["q8_topk_client_ip"]),
            ("Q9", f'stream="{qp["q9_stream"]}" severity="{qp["q9_severity"]}" | histogram 5m', oracle["q9_time_histogram"]["total_matched_rows"]),
            ("Q10", f'stream="{qp["q10_stream"]}" ts>={q10_s} ts<{q10_e} latency_ms>{qp["q10_min_latency_ms"]} msg~"{qp["q10_msg_substring"]}" | count', oracle["q10_multi_field_count"]),
        ]

        print("=== 3-NODE FEDERATED ORACLE VERIFICATION (1,000,000 ROWS SHARDED 3 WAYS) ===")
        for name, q_str, exp in queries:
            st, raw = http_req("http://127.0.0.1:19520/query", "POST", q_str.encode())
            assert st == 200, f"{name}: HTTP {st}: {raw}"
            resp = json.loads(raw)
            assert resp.get("peers_queried") == 2, f"{name}: expected peers_queried=2, got {resp}"
            assert resp.get("peers_succeeded") == 2, f"{name}: expected peers_succeeded=2, got {resp}"
            assert not resp.get("partial", False), f"{name}: unexpected partial=true"

            out = resp["output"]
            if name == "Q8":
                got_top = [[e[0], e[1]] for e in out["entries"]]
                exp_top = [[e["key"], e["count"]] for e in exp]
                assert got_top == exp_top, f"Q8 mismatch:\n got={got_top[:5]}\n exp={exp_top[:5]}"
                print(f"  {name:3s}: PASS (top1={got_top[0][0]}:{got_top[0][1]}, 20/20 exact | {resp['query_ms']:.2f} ms)")
            elif name == "Q9":
                assert out["total"] == exp, f"Q9 mismatch: got={out['total']} exp={exp}"
                print(f"  {name:3s}: PASS (total={out['total']}, buckets={len(out['buckets'])} | {resp['query_ms']:.2f} ms)")
            else:
                assert out["count"] == exp, f"{name} mismatch: got={out['count']} exp={exp}"
                print(f"  {name:3s}: PASS (count={out['count']} | {resp['query_ms']:.2f} ms)")

        # Also test rows merge-sort across 3 nodes
        st, raw = http_req("http://127.0.0.1:19520/query", "POST", b"severity=error | limit 15")
        assert st == 200
        rows_resp = json.loads(raw)
        rows = rows_resp["output"]["rows"]
        assert len(rows) == 15
        timestamps = [r["ts"] for r in rows]
        assert timestamps == sorted(timestamps), "merged rows not sorted chronologically by ts"
        print(f"  ROWS: PASS (15 chronologically merged rows | {rows_resp['query_ms']:.2f} ms)")

        # BREAK-TEST 1: Kill node2 -> partial=true + failed_peers explicitly reported
        p2.terminate()
        p2.wait(timeout=5)
        st, raw = http_req("http://127.0.0.1:19520/query", "POST", b"* | count")
        assert st == 200, f"expected 200 partial, got {st}: {raw}"
        part = json.loads(raw)
        assert part.get("partial") is True, f"expected partial=true, got {part}"
        assert part.get("peers_queried") == 2 and part.get("peers_succeeded") == 1
        assert len(part.get("failed_peers", [])) == 1
        assert part["failed_peers"][0]["peer"] == "127.0.0.1:19522"
        assert part["output"]["count"] < 1_000_000 and part["output"]["count"] > 600_000
        print(f"  BREAK-TEST (partial failure): PASS (partial=true, failed_peers=['127.0.0.1:19522'], count={part['output']['count']})")

        # BREAK-TEST 2: Strict mode with node2 down -> HTTP 502 Bad Gateway
        # A database directory can only be served by one process at a time.
        p0.terminate()
        p0.wait(timeout=10)
        p_strict = subprocess.Popen(
            [
                str(log0_bin), "serve", "--db", str(db_dirs[0]),
                "--listen", "127.0.0.1:19523",
                "--peers", "127.0.0.1:19521,127.0.0.1:19522",
                "--peer-timeout-ms", "1500",
                "--peer-strict",
                "--compact-interval-secs", "0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        procs.append(p_strict)
        wait_health("http://127.0.0.1:19523")
        st, raw = http_req("http://127.0.0.1:19523/query", "POST", b"* | count")
        assert st == 502, f"expected HTTP 502 in strict mode, got {st}: {raw}"
        assert b"127.0.0.1:19522" in raw
        print("  BREAK-TEST (strict mode): PASS (HTTP 502 with failing peer identified)")
        print("ALL PHASE 8B FEDERATION TESTS PASSED (10/10 ORACLE + ROWS + 2 BREAK-TESTS)")
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
