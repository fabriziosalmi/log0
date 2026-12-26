#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
# SPDX-License-Identifier: Apache-2.0
"""Phase 8C: End-to-end S3 cold tiering integration & break-test against real Garage S3 (dxflrs/garage)."""

import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


def http_req(url: str, method: str = "GET", body: bytes | None = None):
    req = urllib.request.Request(url, data=body, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def wait_health(base: str, timeout_s: float = 15.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            st, _ = http_req(f"{base}/health")
            if st == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"service {base} did not become healthy")


def ns_to_rfc3339(ts_ns: int) -> str:
    secs = ts_ns // 1_000_000_000
    nanos = ts_ns % 1_000_000_000
    tm = time.gmtime(secs)
    return time.strftime("%Y-%m-%dT%H:%M:%S", tm) + f".{nanos:09d}Z"


def dir_size(p: Path) -> int:
    return sum(f.stat().st_size for f in p.rglob("*") if f.is_file())


def main():
    root = Path(__file__).resolve().parent.parent
    log0_bin = root / "target/release/log0"
    bench_bin = root / "target/release/log0-bench"

    work = Path(tempfile.mkdtemp(prefix="log0-garage-s3-"))
    cname = f"log0-garage-test-{os.getpid()}"
    serve_proc: subprocess.Popen | None = None
    try:
        # 1. Start real Garage S3 container (dxflrs/garage:v1.0.1)
        garage_cfg = work / "garage.toml"
        rpc_secret = secrets.token_hex(32)
        garage_cfg.write_text(
            f"""metadata_dir = "/tmp/meta"
data_dir = "/tmp/data"
db_engine = "sqlite"
replication_factor = 1

rpc_bind_addr = "[::]:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "{rpc_secret}"

[s3_api]
s3_region = "garage"
api_bind_addr = "[::]:3900"
root_domain = ".s3.garage.localhost"
"""
        )

        subprocess.run(
            [
                "docker", "run", "-d", "--name", cname,
                "-p", "127.0.0.1:13900:3900",
                "-v", f"{garage_cfg}:/etc/garage.toml:ro",
                "dxflrs/garage:v1.0.1",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )

        # Wait for Garage daemon to respond to /garage status
        node_id = None
        for _ in range(40):
            r = subprocess.run(["docker", "exec", cname, "/garage", "status"], capture_output=True, text=True)
            if r.returncode == 0:
                m = re.search(r"([0-9a-f]{16})", r.stdout)
                if m:
                    node_id = m.group(1)
                    break
            time.sleep(0.25)
        assert node_id, "Garage S3 did not report node ID"

        subprocess.run(["docker", "exec", cname, "/garage", "layout", "assign", "-z", "dc1", "-c", "2G", node_id], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["docker", "exec", cname, "/garage", "layout", "apply", "--version", "1"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["docker", "exec", cname, "/garage", "bucket", "create", "log0-cold"], check=True, stdout=subprocess.DEVNULL)

        key_out = subprocess.check_output(["docker", "exec", cname, "/garage", "key", "create", "log0-test"], text=True)
        m_id = re.search(r"Key ID:\s+(\S+)", key_out)
        m_sec = re.search(r"Secret key:\s+(\S+)", key_out)
        assert m_id and m_sec, "failed to parse Garage S3 key creation output"
        s3_env = os.environ.copy()
        s3_env["LOG0_S3_ACCESS_KEY_ID"] = m_id.group(1)
        s3_env["LOG0_S3_SECRET_ACCESS_KEY"] = m_sec.group(1)

        subprocess.run(
            ["docker", "exec", cname, "/garage", "bucket", "allow", "--read", "--write", "log0-cold", "--key", "log0-test"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        print("GARAGE S3 READY: dxflrs/garage:v1.0.1 bucket=log0-cold region=garage")

        # 2. Generate 1M infra-waf smoke corpus + exact oracle + ingest local DB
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

        db_dir = work / "db"
        subprocess.run([str(log0_bin), "ingest", "--db", str(db_dir), str(ndjson_path)], check=True, stdout=subprocess.DEVNULL)
        ndjson_path.unlink()

        local_before = dir_size(db_dir)
        # 3. Offload ALL segments to Garage S3 via `log0 archive`
        arch_out = subprocess.check_output(
            [
                str(log0_bin), "archive",
                "--db", str(db_dir),
                "--s3-endpoint", "http://127.0.0.1:13900",
                "--s3-bucket", "log0-cold",
                "--s3-region", "garage",
                "--s3-prefix", "infra-waf",
                "--keep-local", "0",
            ],
            env=s3_env,
            text=True,
        ).strip()
        print(f"ARCHIVE: {arch_out}")

        local_after = dir_size(db_dir)
        remaining_l0b = list(db_dir.rglob("data.l0b"))
        remote_ptrs = list(db_dir.rglob("remote.json"))
        assert len(remaining_l0b) == 0, f"expected 0 local data.l0b files, found {remaining_l0b}"
        assert len(remote_ptrs) == 4, f"expected 4 remote.json pointers, found {len(remote_ptrs)}"
        # Verify no secrets leaked into remote.json
        for rp in remote_ptrs:
            txt = rp.read_text()
            assert m_sec.group(1) not in txt and m_id.group(1) not in txt, "credentials leaked into remote.json!"
        reduction_pct = (1.0 - local_after / local_before) * 100.0
        print(f"LOCAL NVME FOOTPRINT: {local_before/1048576:.2f} MiB -> {local_after/1048576:.2f} MiB ({reduction_pct:.1f}% freed, 0 data.l0b remaining)")

        # 4. Start `log0 serve` over the S3-offloaded DB and verify 10/10 oracle match + S3 byte pruning
        def start_server() -> subprocess.Popen:
            proc = subprocess.Popen(
                [str(log0_bin), "serve", "--db", str(db_dir), "--listen", "127.0.0.1:19530", "--compact-interval-secs", "0"],
                env=s3_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            wait_health("http://127.0.0.1:19530")
            return proc

        serve_proc = start_server()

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

        print("=== GARAGE S3 COLD-TIER ORACLE VERIFICATION (1,000,000 ROWS, ZERO LOCAL data.l0b) ===")
        for name, q_str, exp in queries:
            st, raw = http_req("http://127.0.0.1:19530/query", "POST", q_str.encode())
            assert st == 200, f"{name}: HTTP {st}: {raw}"
            resp = json.loads(raw)
            out = resp["output"]
            kb = resp["bytes_read"] / 1024.0
            if name == "Q8":
                got_top = [[e[0], e[1]] for e in out["entries"]]
                exp_top = [[e["key"], e["count"]] for e in exp]
                assert got_top == exp_top, f"Q8 mismatch on S3"
                print(f"  {name:3s}: PASS (20/20 exact | S3 read={kb:7.1f} KiB | {resp['query_ms']:6.2f} ms)")
            elif name == "Q9":
                assert out["total"] == exp, f"Q9 mismatch on S3: {out['total']} vs {exp}"
                print(f"  {name:3s}: PASS (total={out['total']:<6} | S3 read={kb:7.1f} KiB | {resp['query_ms']:6.2f} ms)")
            else:
                assert out["count"] == exp, f"{name} mismatch on S3: {out['count']} vs {exp}"
                print(f"  {name:3s}: PASS (count={out['count']:<6} | S3 read={kb:7.1f} KiB | {resp['query_ms']:6.2f} ms)")
            if name == "Q1":
                assert resp["blocks_scanned"] == 1 and resp["blocks_total"] == 16, f"Q1 Bloom pruning failed on S3: {resp}"
            if name == "Q4":
                assert resp["bytes_read"] < 200_000, f"Q4 template pruning failed on S3: read {resp['bytes_read']} bytes"

        # 5. Prune the oldest segment while Garage is up: its object must be deleted too, but not
        # under the queries of a running server.
        def bucket_objects() -> int:
            info = subprocess.check_output(["docker", "exec", cname, "/garage", "bucket", "info", "log0-cold"], text=True)
            return int(re.search(r"Objects:\s+(\d+)", info).group(1))

        def prune(before: str) -> subprocess.CompletedProcess:
            return subprocess.run([str(log0_bin), "prune", "--db", str(db_dir), "--before", before], env=s3_env, text=True, capture_output=True)

        assert bucket_objects() == 4, f"expected 4 objects, found {bucket_objects()}"
        segs = sorted(json.loads(p.read_text())["max_ts_ns"] for p in db_dir.glob("seg_*/manifest.json"))
        pr = prune(ns_to_rfc3339(segs[0] + 1))
        assert pr.returncode == 0 and "pruned 1 segments" in pr.stdout, pr
        assert bucket_objects() == 4, "object deleted while the database is being served"
        serve_proc.terminate()
        serve_proc.wait(timeout=10)
        pr = prune("2000-01-01T00:00:00Z")
        assert pr.returncode == 0, pr
        assert bucket_objects() == 3, f"object of the pruned segment not deleted: {bucket_objects()} left"
        print("  PRUNE: PASS (segment and its S3 object deleted, 3 objects left)")

        # 6. BREAK-TEST: Stop Garage S3 container -> query MUST fail with S3 connection error (proving zero local cache cheat)
        serve_proc = start_server()
        subprocess.run(["docker", "rm", "-f", cname], check=True, stdout=subprocess.DEVNULL)
        st, raw = http_req("http://127.0.0.1:19530/query", "POST", queries[0][1].encode())
        assert st >= 400 and b"S3: connect" in raw, f"expected S3 connect failure after stopping Garage, got HTTP {st}: {raw}"
        print("  BREAK-TEST (Garage S3 stopped): PASS (explicit S3 connect error, zero local data.l0b cheat)")
        serve_proc.terminate()
        serve_proc.wait(timeout=10)

        # 7. With S3 down, prune hides the segment, reports the failure, and keeps the pointer for a retry.
        pr = prune(ns_to_rfc3339(segs[1] + 1))
        assert pr.returncode != 0 and "run prune again" in pr.stderr, pr
        assert len(list(db_dir.glob("tmp_trash_*/remote.json"))) == 1
        print("  PRUNE WITH S3 DOWN: PASS (reported, pointer kept for retry)")
        print("ALL PHASE 8C GARAGE S3 COLD-TIERING TESTS PASSED (10/10 ORACLE + BYTE PRUNING + BREAK-TEST)")
    finally:
        if serve_proc and serve_proc.poll() is None:
            serve_proc.terminate()
            try:
                serve_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                serve_proc.kill()
        subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
