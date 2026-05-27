#!/usr/bin/env bash
set -euo pipefail

WITH_BACKENDS=0
for arg in "$@"; do
    case "$arg" in
        --with-backends)
            WITH_BACKENDS=1
            ;;
        -h|--help)
            echo "Usage: bash scripts/setup.sh [--with-backends]"
            echo "  --with-backends  also initialize and build optional MCP backend submodules"
            exit 0
            ;;
        *)
            echo "ERROR: unknown option: $arg" >&2
            echo "Usage: bash scripts/setup.sh [--with-backends]" >&2
            exit 1
            ;;
    esac
done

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

# Check minimum Python version early.
"$PYTHON" - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit("ERROR: Python 3.11+ is required")
PY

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

if [ "$WITH_BACKENDS" -eq 1 ]; then
    echo ""
    echo "--- Optional MCP backends ---"
    git submodule update --init --recursive backends/github-mcp-server backends/rust-mcp-filesystem

    echo ""
    echo "--- Building rust-mcp-filesystem ---"
    cargo build --release --manifest-path backends/rust-mcp-filesystem/Cargo.toml
    echo "[ok] rust-mcp-filesystem"

    if command -v go &> /dev/null; then
        echo ""
        echo "--- Building github-mcp-server ---"
        (cd backends/github-mcp-server && go build -o github-mcp-server ./cmd/github-mcp-server)
        echo "[ok] github-mcp-server"
    else
        echo "[skip] Go not found; github-mcp-server was not built."
        echo "       Install Go 1.22+ and run: cd backends/github-mcp-server && go build -o github-mcp-server ./cmd/github-mcp-server"
    fi
fi

echo ""
echo "=== Setup complete ==="
