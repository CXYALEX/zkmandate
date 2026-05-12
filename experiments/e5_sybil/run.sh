#!/bin/bash
set -e
cd "$(dirname "$0")/../.."
echo "=== E5: Sybil / Rate-Limit Violation ==="
cargo run --release -p zkmandate-core --bin e5_sybil
echo "Results: results/e5_sybil/"
