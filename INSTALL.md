# Installation

The default setup builds the artifact code needed for the core experiments and fast tests. Optional MCP backend servers can be initialized and built with `--with-backends`.

## Prerequisites

| Tool | Version | Required For |
|------|---------|-------------|
| Rust | 1.78+ | Core library, proxy, CLI |
| Python | 3.11+ | SDK, plotting |
| SQLite | 3.40+ | Nullifier store (bundled via rusqlite) |
| Go | 1.22+ | Optional GitHub MCP backend only |

Tested on Ubuntu 22.04 and 24.04. A typical full experiment run needs about 2 GB of free disk space for Rust build artifacts and generated data.

## One-command setup

```bash
bash install.sh
```

Equivalent:

```bash
bash scripts/setup.sh
```

To also build the optional MCP backend submodules:

```bash
git submodule update --init --recursive
bash install.sh --with-backends
```

## Manual Steps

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

## 6. Optional Backend MCP Servers

The core artifact experiments do not require external MCP backends. The proxy prototype can be exercised with either of the following pinned submodules.

The backend benchmarks use `zkmandate-cli setup_e2e_batch` to generate a consistent `registry.json` and mandate batch, then send those mandates through `zkmandate-proxy --registry registry.json`.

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

**Required for live GitHub tests only**: A GitHub Personal Access Token (classic or fine-grained) with read access to the resources being tested.

```bash
export GITHUB_PERSONAL_ACCESS_TOKEN="<reviewer-provided-token>"
```

**Launch (stdio mode)**:

```bash
./backends/github-mcp-server/github-mcp-server stdio
```

**Note**: Never commit your token. Use environment variables or a local `.env` file; both `.env` and token-like local files are ignored by git.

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
./backends/rust-mcp-filesystem/target/release/rust-mcp-filesystem experiments/sandbox
```

Create the sandbox directory for experiments:

```bash
mkdir -p experiments/sandbox
```

## Docker

```bash
docker compose up --build
```

Docker runs `scripts/run_all_experiments.sh` and writes generated results to mounted `./results/` and `./data_raw/` directories.
