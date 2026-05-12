#!/bin/bash
set -e
cd "$(dirname "$0")/../.."
echo "=== E7: Revocation Scale ==="
cargo run --release -p zkmandate-core --bin e7_revocation_scale
echo "Results: results/e7_revocation_scale/"
