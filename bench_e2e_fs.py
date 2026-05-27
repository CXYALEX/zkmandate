#!/usr/bin/env python3
"""End-to-end MCP latency benchmark for zk-Mandate over a LOCAL filesystem backend.

Companion to bench_e2e.py (which targets the github-mcp-server over the WAN).
Here the backend is the rust-mcp-filesystem MCP server running locally, so the
backend latency is sub-millisecond. This makes the (backend-independent) gateway
authorization overhead visible as a large fraction of a fast local tool call --
the honest counterpart to the WAN GitHub numbers.

For each read-only filesystem tool we measure:
  * baseline   : agent -> rust-mcp-filesystem directly (no authorization layer)
  * zk-Mandate : agent -> zkmandate-proxy (verifies ZK proof + nullifier) -> backend
  * the gateway authorization overhead (parse + ZK verify + nullifier), captured
    in-process via ZKM_TIMING.

Requires: built target/release/{zkmandate-cli,zkmandate-proxy} and
          backends/rust-mcp-filesystem/target/release/rust-mcp-filesystem.
Output: results/e2e/e2e_fs.csv (+ console summary and LaTeX rows)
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
FS_BIN = ROOT / "backends" / "rust-mcp-filesystem" / "target" / "release" / "rust-mcp-filesystem"
REGISTRY = ROOT / "registry.json"
MANDATES = ROOT / "mandates.json"
OUTDIR = ROOT / "results" / "e2e"
DATADIR = OUTDIR / "fsdata"
SAMPLE = DATADIR / "sample.txt"
FS_CMD = f"{FS_BIN} {DATADIR}"

N = int(os.environ.get("E2E_N", "20"))
WARMUP = int(os.environ.get("E2E_WARMUP", "3"))

# (display name, tool name, arguments). All read-only filesystem operations.
TOOLS = [
    ("read_text_file",  "read_text_file",  {"path": str(SAMPLE)}),
    ("list_directory",  "list_directory",  {"path": str(DATADIR)}),
    ("get_file_info",   "get_file_info",   {"path": str(SAMPLE)}),
]


def fail(msg):
    print(f"[FATAL] {msg}", file=sys.stderr)
    sys.exit(1)


def check_prereqs():
    for p in (CLI, PROXY, FS_BIN):
        if not Path(p).exists():
            fail(f"missing binary: {p}")
    DATADIR.mkdir(parents=True, exist_ok=True)
    if not SAMPLE.exists():
        # ~4 KB of deterministic text, representative of a small source/config file.
        SAMPLE.write_text("".join(f"line {i:04d}: zk-mandate filesystem backend sample content\n"
                                  for i in range(64)))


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


def describe_attrs(attrs):
    if not attrs:
        return "not reported"
    if attrs == list(range(len(attrs))):
        return f"{attrs[0]}..{attrs[-1]}"
    return ", ".join(str(x) for x in attrs[:8]) + ("..." if len(attrs) > 8 else "")


def print_issuance_summary(tool, setup_res, blocks):
    attrs = setup_res.get("attribute_values", [])
    print(
        f"[{tool}]   setup: ephemeral issuer, regulator={setup_res.get('threshold', '2-of-3')}, "
        "dynamic accumulator"
    )
    print(
        f"[{tool}]   credential issued: {setup_res.get('num_attrs')} "
        f"{setup_res.get('attribute_model', 'attributes')} [{describe_attrs(attrs)}], "
        f"issue+accumulator={float(setup_res.get('credential_issue_ms', 0.0)):.3f} ms"
    )
    print(
        f"[{tool}]   registry: post-issuance accumulator published; "
        f"mandates={len(blocks)}, mean_mandate_gen={float(setup_res.get('mean_gen_ms', 0.0)):.3f} ms, "
        f"proof_size={setup_res.get('proof_size_bytes')} B"
    )


def run_baseline(tool, args):
    proc = subprocess.Popen([str(FS_BIN), str(DATADIR)], stdin=subprocess.PIPE,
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
    db = OUTDIR / "e2e_fs_nullifiers.db"
    if db.exists():
        db.unlink()
    env = os.environ.copy()
    env["ZKM_TIMING"] = "1"
    proxy = subprocess.Popen(
        [str(PROXY), "--backend-cmd", FS_CMD, "--db-path", str(db), "--registry", str(REGISTRY)],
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
    print(f"E2E filesystem benchmark: N={N} (+{WARMUP} warmup) per tool, local rust-mcp-filesystem\n")
    for disp, tool, args in TOOLS:
        print(f"[{disp}] issuer setup, credential issuance, and mandate generation ...")
        setup_res, blocks = gen_mandates(tool)
        print_issuance_summary(disp, setup_res, blocks)
        print(f"[{disp}] baseline (direct filesystem backend) ...")
        base = agg(run_baseline(tool, args))
        print(f"[{disp}] zk-Mandate path (proxy verify -> filesystem) ...")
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

    print("\n================== E2E FILESYSTEM RESULTS ==================")
    hdr = f"{'tool':20s} {'backend(ms)':>12s} {'auth(ms)':>9s} {'zk_total(ms)':>13s} {'overhead%':>10s}"
    print(hdr)
    for r in rows:
        print(f"{r['tool']:20s} {r['backend_mean']:12.3f} {r['auth_overhead']:9.2f} "
              f"{r['zk_total_mean']:13.2f} {r['overhead_pct']:9.2f}%")
    print("\nLaTeX rows (Baseline E2E | zk-Mandate E2E | Added | Overhead):")
    for r in rows:
        base_ms = r["backend_mean"]
        added = r["auth_overhead"]
        zke = base_ms + added
        print(f"    \\texttt{{filesystem/{r['tool']}}} & {base_ms:.2f} ms & {zke:.1f} ms "
              f"& {added:.1f} ms & {r['overhead_pct']:.1f}\\% \\\\")
    print("===========================================================\n")

    csv_path = OUTDIR / "e2e_fs.csv"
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
