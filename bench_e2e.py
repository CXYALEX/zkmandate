#!/usr/bin/env python3
"""End-to-end MCP latency benchmark for zk-Mandate (github-mcp-server backend).

For each of several real, read-only GitHub tools we measure:
  * baseline   : agent -> github-mcp-server directly (no authorization layer)
  * zk-Mandate : agent -> zkmandate-proxy (verifies ZK proof + nullifier) -> github
  * the gateway authorization overhead (parse + ZK verify + nullifier), captured
    in-process via ZKM_TIMING -- this is backend-independent and low-variance.

The point of using tools with very different backend latencies is to show that the
authorization overhead is a fixed constant (~13 ms), i.e. NOT an artifact of any one
slow call, while remaining a small fraction of every real tool invocation.

Requires: GITHUB_PERSONAL_ACCESS_TOKEN, a built github-mcp-server, and
          target/release/{zkmandate-cli,zkmandate-proxy}.
Output: results/e2e/e2e.csv  (+ console summary and LaTeX rows)
Env knobs: E2E_N (default 20), E2E_WARMUP (default 3)
"""

import os
import sys
import json
import csv
import time
import statistics
import subprocess
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CLI = ROOT / "target" / "release" / "zkmandate-cli"
PROXY = ROOT / "target" / "release" / "zkmandate-proxy"
GITHUB = ROOT / "backends" / "github-mcp-server" / "github-mcp-server"
REGISTRY = ROOT / "registry.json"
MANDATES = ROOT / "mandates.json"
OUTDIR = ROOT / "results" / "e2e"
GH_CMD = f"{GITHUB} stdio"

N = int(os.environ.get("E2E_N", "20"))
WARMUP = int(os.environ.get("E2E_WARMUP", "3"))

# (display name, tool name, arguments). All read-only.
TOOLS = [
    ("get_me",              "get_me",              {}),
    ("get_file_contents",   "get_file_contents",   {"owner": "github", "repo": "github-mcp-server", "path": "README.md"}),
    ("search_repositories", "search_repositories", {"query": "mcp stars:>1000"}),
]


def fail(msg):
    print(f"[FATAL] {msg}", file=sys.stderr)
    sys.exit(1)


def check_prereqs():
    if not os.environ.get("GITHUB_PERSONAL_ACCESS_TOKEN"):
        fail("GITHUB_PERSONAL_ACCESS_TOKEN not set")
    for p in (CLI, PROXY, GITHUB):
        if not Path(p).exists():
            fail(f"missing binary: {p}")


def cli_call(req, timeout=120):
    r = subprocess.run([str(CLI)], input=json.dumps(req),
                       capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        fail(f"zkmandate-cli failed: {r.stderr}")
    return json.loads(r.stdout)


def send(proc, obj, read_response=True):
    proc.stdin.write(json.dumps(obj) + "\n")
    proc.stdin.flush()
    if not read_response:
        return None
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError("backend closed connection")
    return json.loads(line)


def mcp_initialize(proc, next_id):
    send(proc, {"jsonrpc": "2.0", "method": "initialize", "id": next_id(),
                "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                           "clientInfo": {"name": "zkmandate-bench", "version": "0.1"}}})
    send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"}, read_response=False)


def drain(stream, sink):
    for line in iter(stream.readline, ""):
        sink.append(line)
    try:
        stream.close()
    except Exception:
        pass


def agg(xs):
    xs = sorted(xs)
    return {"mean": statistics.mean(xs), "p50": statistics.median(xs),
            "stdev": (statistics.pstdev(xs) if len(xs) > 1 else 0.0)}


def gen_mandates(scope):
    res = cli_call({"command": "setup_e2e_batch", "num_attrs": 20,
                    "threshold_t": 2, "threshold_n": 3, "count": N + WARMUP,
                    "scope": scope, "registry_out": str(REGISTRY),
                    "mandates_out": str(MANDATES)})
    if res.get("status") != "ok":
        fail(f"setup_e2e_batch failed: {res}")
    return res, json.loads(Path(MANDATES).read_text())


def run_baseline(tool, args):
    proc = subprocess.Popen([str(GITHUB), "stdio"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, env=os.environ.copy())
    _id = [0]
    nxt = lambda: (_id.__setitem__(0, _id[0] + 1) or _id[0])
    times = []
    try:
        mcp_initialize(proc, nxt)
        for i in range(N + WARMUP):
            t0 = time.perf_counter()
            r = send(proc, {"jsonrpc": "2.0", "method": "tools/call", "id": nxt(),
                            "params": {"name": tool, "arguments": args}})
            dt = (time.perf_counter() - t0) * 1000.0
            if r.get("result", {}).get("isError"):
                fail(f"{tool} returned error: {r['result']['content'][0]['text'][:120]}")
            if i >= WARMUP:
                times.append(dt)
    finally:
        try: proc.stdin.close()
        except Exception: pass
        proc.wait()
    return times


def run_zkpath(tool, args, blocks):
    db = OUTDIR / "e2e_nullifiers.db"
    if db.exists():
        db.unlink()
    env = os.environ.copy()
    env["ZKM_TIMING"] = "1"
    proxy = subprocess.Popen(
        [str(PROXY), "--backend-cmd", GH_CMD, "--db-path", str(db), "--registry", str(REGISTRY)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=env)
    errs = []
    threading.Thread(target=drain, args=(proxy.stderr, errs), daemon=True).start()
    _id = [0]
    nxt = lambda: (_id.__setitem__(0, _id[0] + 1) or _id[0])
    totals = []
    try:
        mcp_initialize(proxy, nxt)
        for i in range(N + WARMUP):
            req = {"jsonrpc": "2.0", "method": "tools/call", "id": nxt(),
                   "params": {"name": tool, "arguments": args,
                              "_meta": {"zkmandate": blocks[i]}}}
            t0 = time.perf_counter()
            r = send(proxy, req)
            dt = (time.perf_counter() - t0) * 1000.0
            if "result" in r and i >= WARMUP:
                totals.append(dt)
    finally:
        try: proxy.stdin.close()
        except Exception: pass
        proxy.wait()
    stages = {"parse": [], "verify": [], "nullifier": [], "backend": []}
    for ln in errs:
        if ln.startswith("ZKM_TIMING"):
            for tok in ln.split()[1:]:
                k, _, v = tok.partition("=")
                if k in stages:
                    try: stages[k].append(float(v))
                    except ValueError: pass
    for k in stages:
        if len(stages[k]) > N:
            stages[k] = stages[k][-N:]
    return totals, stages


def main():
    check_prereqs()
    OUTDIR.mkdir(parents=True, exist_ok=True)
    rows = []
    print(f"E2E benchmark: N={N} (+{WARMUP} warmup) per tool, live github-mcp-server\n")
    for disp, tool, args in TOOLS:
        print(f"[{disp}] generating mandates ...")
        setup_res, blocks = gen_mandates(tool)
        print(f"[{disp}] baseline (direct github) ...")
        base = agg(run_baseline(tool, args))
        print(f"[{disp}] zk-Mandate path (proxy verify -> github) ...")
        zk_tot, st = run_zkpath(tool, args, blocks)
        zk = agg(zk_tot)
        parse = statistics.mean(st["parse"]) if st["parse"] else float("nan")
        verify = statistics.mean(st["verify"]) if st["verify"] else float("nan")
        nullf = statistics.mean(st["nullifier"]) if st["nullifier"] else float("nan")
        auth = parse + verify + nullf
        overhead_pct = auth / (base["mean"] + auth) * 100.0
        rows.append({
            "tool": disp, "backend_mean": base["mean"], "backend_p50": base["p50"],
            "backend_stdev": base["stdev"], "parse": parse, "verify": verify,
            "nullifier": nullf, "auth_overhead": auth, "zk_total_mean": zk["mean"],
            "overhead_pct": overhead_pct, "mandate_gen": float(setup_res["mean_gen_ms"]),
            "proof_size": int(setup_res["proof_size_bytes"]),
        })

    print("\n==================== E2E RESULTS ====================")
    hdr = f"{'tool':22s} {'backend(ms)':>12s} {'auth(ms)':>9s} {'zk_total(ms)':>13s} {'overhead%':>10s}"
    print(hdr)
    for r in rows:
        print(f"{r['tool']:22s} {r['backend_mean']:12.1f} {r['auth_overhead']:9.2f} "
              f"{r['zk_total_mean']:13.1f} {r['overhead_pct']:9.2f}%")
    a = rows[0]
    print(f"\n  authorization breakdown (constant): parse={a['parse']:.3f}  "
          f"verify={a['verify']:.3f}  nullifier={a['nullifier']:.3f} ms")
    print(f"  mandate generation (off critical path): {a['mandate_gen']:.2f} ms")
    print(f"  request size (Private Mandate): {a['proof_size']} B")
    print("=====================================================\n")

    csv_path = OUTDIR / "e2e.csv"
    with open(csv_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["tool", "backend_mean_ms", "backend_p50_ms", "backend_stdev_ms",
                    "parse_ms", "verify_ms", "nullifier_ms", "auth_overhead_ms",
                    "zk_total_mean_ms", "overhead_pct", "mandate_gen_ms", "proof_size_B"])
        for r in rows:
            w.writerow([r["tool"], f"{r['backend_mean']:.3f}", f"{r['backend_p50']:.3f}",
                        f"{r['backend_stdev']:.3f}", f"{r['parse']:.4f}", f"{r['verify']:.4f}",
                        f"{r['nullifier']:.4f}", f"{r['auth_overhead']:.4f}",
                        f"{r['zk_total_mean']:.3f}", f"{r['overhead_pct']:.3f}",
                        f"{r['mandate_gen']:.4f}", r["proof_size"]])
    print(f"Saved {csv_path}")


if __name__ == "__main__":
    main()
