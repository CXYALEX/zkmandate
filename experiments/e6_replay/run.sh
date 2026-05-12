#!/bin/bash
set -e
cd "$(dirname "$0")/../.."
echo "=== E6: Mandate Replay Attack ==="
cargo run --release -p zkmandate-core --bin e6_replay
echo "Results: results/e6_replay/"
