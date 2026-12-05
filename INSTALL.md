# Installation

Install a recent stable Rust toolchain and Python 3.11 or newer. From the
repository root, build the CLI and gateway and exercise them with a local echo
backend:

```bash
cargo build --workspace --release --locked
python3 test_e2e.py
```

Install the Python SDK into an isolated environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e 'python[dev]'
python -m pytest python/zkmandate_sdk/tests/ -q
```

For the one-command setup, run `bash install.sh`. To also build the optional
pinned MCP backend submodules, run `bash install.sh --with-backends`. The
GitHub backend additionally requires Go; using it requires a GitHub token.
