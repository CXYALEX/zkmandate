#!/bin/bash
set -e

echo "=== zk-mandate: Setup ==="

# Check Rust
if ! command -v cargo &> /dev/null; then
    echo "ERROR: Rust/Cargo not found. Install via: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    exit 1
fi
echo "[ok] Rust $(rustc --version | awk '{print $2}')"

# Check Python
PYTHON=""
for cmd in python3 python; do
    if command -v "$cmd" &> /dev/null; then
        PYTHON="$cmd"
        break
    fi
done
if [ -z "$PYTHON" ]; then
    echo "ERROR: Python 3.11+ not found."
    exit 1
fi
echo "[ok] Python $($PYTHON --version | awk '{print $2}')"

# Build Rust crates
echo ""
echo "--- Building Rust crates (release) ---"
cargo build --release

# Python venv + SDK
echo ""
echo "--- Setting up Python SDK ---"
if [ ! -d ".venv" ]; then
    $PYTHON -m venv .venv
fi
source .venv/bin/activate
pip install --quiet --upgrade pip
cd python && pip install --quiet -e '.[dev]' && cd ..
pip install --quiet pandas matplotlib seaborn

# Quick verification
echo ""
echo "--- Verification ---"
echo '{"command":"setup","num_attrs":5}' | cargo run --release -p zkmandate-cli 2>/dev/null && echo "[ok] CLI bridge"
$PYTHON -m pytest python/zkmandate_sdk/tests/ -q 2>/dev/null && echo "[ok] Python tests"

echo ""
echo "=== Setup complete ==="
