#!/bin/bash
set -e
cd "$(dirname "$0")/../.."
echo "=== E8: Baseline Comparison ==="
cargo run --release -p zkmandate-core --bin e8_baselines
echo "Results: results/e8_baselines/"
