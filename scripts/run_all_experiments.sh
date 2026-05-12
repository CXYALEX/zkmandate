#!/bin/bash
set -e

echo "============================================"
echo "  zk-mandate: Full Experiment Suite"
echo "============================================"
echo ""

START_TIME=$(date +%s)

mkdir -p results/e5_sybil results/e6_replay results/e7_revocation_scale results/e8_baselines results/figures data_raw

echo "[1/7] E1: Microbenchmarks (Table 1, Fig 7a-d) — bench_micro_ops"
cargo run --release -p zkmandate-core --bin bench_micro_ops
echo ""

echo "[2/7] E1: Boxplot data (Fig 7a-d) — exp_boxplots"
cargo run --release -p zkmandate-core --bin exp_boxplots
echo ""

echo "[3/7] Vanilla BBS+ baseline (Table 1) — experiment_vanilla_20attrs"
cargo run --release -p zkmandate-core --bin experiment_vanilla_20attrs
echo ""

echo "[4/7] E5: Sybil / Rate-Limit Violation (Section 6.3)"
cargo run --release -p zkmandate-core --bin e5_sybil
echo ""

echo "[5/7] E6: Replay Attack (Section 6.4)"
cargo run --release -p zkmandate-core --bin e6_replay
echo ""

echo "[6/7] E7: Revocation Scale (Fig 7e) — up to 100k elements"
cargo run --release -p zkmandate-core --bin e7_revocation_scale
echo ""

echo "[7/7] E8: Baseline Comparison (Table 1)"
cargo run --release -p zkmandate-core --bin e8_baselines
echo ""

END_TIME=$(date +%s)
ELAPSED=$(( END_TIME - START_TIME ))
MINUTES=$(( ELAPSED / 60 ))
SECONDS=$(( ELAPSED % 60 ))

echo "============================================"
echo "  All experiments complete (${MINUTES}m ${SECONDS}s)"
echo "============================================"
echo ""
echo "Output files:"
echo "  data_raw/exp_*.csv                     — boxplot data (E1)"
echo "  results/e5_sybil/results.json          — sybil test"
echo "  results/e6_replay/results.json         — replay test"
echo "  results/e7_revocation_scale/scale.csv  — revocation scale"
echo "  results/e8_baselines/comparison.csv    — baseline comparison"
echo ""
echo "To generate figures: python3 scripts/plot_results.py"
