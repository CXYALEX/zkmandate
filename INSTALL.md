# Installation

## Prerequisites

| Tool | Version | Required For |
|------|---------|-------------|
| Rust | 1.78+ | Core library, proxy, CLI |
| Python | 3.11+ | SDK, plotting |
| SQLite | 3.40+ | Nullifier store (bundled via rusqlite) |

## Steps

### 1. Rust toolchain

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup update stable
```

### 2. Build all Rust crates

```bash
cargo build --release
```

This builds:
- `zkmandate-core` (library + experiment binaries)
- `zkmandate-cli` (JSON-RPC bridge)
- `zkmandate-proxy` (MCP authorization proxy)

### 3. Python SDK

```bash
python3 -m venv .venv
source .venv/bin/activate
cd python && pip install -e '.[dev]'
```

### 4. Plotting dependencies

```bash
pip install pandas matplotlib seaborn
```

### 5. Verify installation

```bash
# Rust
cargo run --release -p zkmandate-core --bin experiment

# CLI
echo '{"command":"setup","num_attrs":5}' | cargo run --release -p zkmandate-cli

# Python
cd python && python -m pytest zkmandate_sdk/tests/ -v
```

## 6. Backend MCP Servers

### github-mcp-server (Go)

The GitHub MCP server is included as a git submodule pinned to `v1.0.4`.

```bash
# Initialize submodule
git submodule update --init backends/github-mcp-server

# Build (requires Go 1.22+)
cd backends/github-mcp-server
go build -o github-mcp-server ./cmd/github-mcp-server
cd ../..
```

**Required**: A GitHub Personal Access Token (classic or fine-grained) with repo access.

```bash
export GITHUB_PERSONAL_ACCESS_TOKEN="ghp_..."
```

**Launch (stdio mode)**:

```bash
./backends/github-mcp-server/github-mcp-server stdio
```

**Note**: Never commit your token. Use environment variables or a `.env` file (already in `.gitignore`).

### rust-mcp-filesystem (Rust)

The Rust filesystem MCP server is included as a git submodule pinned to `v0.4.1`.

```bash
# Initialize submodule
git submodule update --init backends/rust-mcp-filesystem

# Build (requires Rust 1.78+)
cd backends/rust-mcp-filesystem
cargo build --release
cd ../..
```

**Launch (stdio mode)** with a sandbox directory:

```bash
./backends/rust-mcp-filesystem/target/release/rust-mcp-filesystem --allowed-path experiments/sandbox
```

Create the sandbox directory for experiments:

```bash
mkdir -p experiments/sandbox
```

## One-command setup

```bash
bash scripts/setup.sh
```
