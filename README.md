# zk-mandate

**Privacy-Preserving and Accountable Authorization for the Agentic Web**

This repository contains the code and experiments for zk-mandate. The main pieces are a Rust implementation of the protocol, a small MCP proxy, a Python wrapper used for end-to-end tests, and scripts for reproducing the evaluation.

Most commands below do not need any private account or token. The GitHub MCP experiment is the only part that needs a `GITHUB_PERSONAL_ACCESS_TOKEN`.

## Architecture

```
User / Wallet          Issuer            MCP Tool Server
     |                   |                     |
     |-- blind issue --->|                     |
     |<-- credential ----|                     |
     |                                         |
     |------- zk-mandate proof -------------->|
     |        (via zkmandate-proxy)            |
     |<------ tool result --------------------|
```

## What Runs

There are three paths in the repo:

1. `zkmandate-core` implements the protocol mechanics: blind BBS+-style credential issuance, private mandate proof generation and verification, CRLN nullifier tags and identity recovery, accumulator membership for non-revocation, and threshold audit reconstruction.
2. `zkmandate-cli` is a JSON-over-stdio bridge used by Python and the benchmark scripts. Its `full_mandate` command is a local demo: it creates fresh issuer, accumulator, regulator, user, credential, witness, and mandate state in one call.
3. `zkmandate-proxy` is the MCP gateway. For `tools/call`, it extracts `_meta.zkmandate`, optionally verifies the proof against a `registry.json`, checks the SQLite nullifier store, strips the mandate from `_meta`, and forwards the cleaned MCP request to the backend.

For the proxy experiments, use `bench_e2e_fs.py` or `bench_e2e.py`. These scripts call `setup_e2e_batch`, which creates one registry after the credential is inserted into the accumulator, generates a batch of mandates, and sends them through the proxy. `test_e2e.py` is only a quick smoke test.

**Core primitives** (all on BLS12-381 via arkworks):
- BBS+ blind signatures for anonymous credentials
- CRLN (Collective Rate-Limiting Nullifiers) for per-scope rate limits with identity recovery on violation
- Dynamic pairing-based accumulator for credential revocation
- Threshold ElGamal encryption (Shamir t-of-n) for regulator audit

## Layout

```
crates/
  zkmandate-core/     Core crypto library + experiment binaries
  zkmandate-cli/      JSON-RPC-over-stdio bridge for cross-language use
  zkmandate-proxy/    MCP authorization proxy (stdio pipe, SQLite nullifier store)
python/
  zkmandate_sdk/      Python SDK: wallet, policy engine, MCP client wrapper
plots/                Plotting scripts (boxplots for Fig 7)
scripts/              Setup and experiment automation
experiments/          Per-experiment directories with run scripts
backends/             Optional MCP backend submodules (GitHub and filesystem)
README.txt            Plain-text entry point
ARTIFACT.md           Artifact checklist
```

Generated outputs are written to `results/`, `data_raw/`, `figures/`, and `figures_box/`. These directories are ignored by git.

## Quick Start

```bash
# One-command native setup
bash install.sh
```

See [INSTALL.md](INSTALL.md) for detailed prerequisites and [REPRODUCE.md](REPRODUCE.md) for the experiment-to-paper mapping.

## End-to-End Filesystem Experiment

The filesystem experiment is the main end-to-end run. It exercises the proxy in front of a local MCP filesystem server:

```text
filesystem MCP client -> zkmandate-proxy -> rust-mcp-filesystem backend
```

The script prints the setup steps before measuring latency: issuer setup, blind credential issuance, issued attributes (`0..19` by default), accumulator registration, registry publication, mandate generation, baseline backend latency, and proxy latency.

Run it with:

```bash
git submodule update --init --recursive
bash install.sh --with-backends
E2E_N=20 E2E_WARMUP=3 python3 bench_e2e_fs.py
```

Output:

```text
results/e2e/e2e_fs.csv
```

The GitHub MCP benchmark is optional:

```bash
export GITHUB_PERSONAL_ACCESS_TOKEN="<reviewer-provided-token>"
E2E_N=20 E2E_WARMUP=3 python3 bench_e2e.py
```

## Core Reproduction

```bash
# Run all core experiments (~30 min on a 4-core workstation)
bash scripts/run_all_experiments.sh

# Generate figures
python3 scripts/plot_results.py
```

## Smoke Tests

After setup, run the fast checks:

```bash
cargo test --workspace
python3 -m pytest python/zkmandate_sdk/tests/ -q
python3 test_e2e.py
```

`test_e2e.py` checks the CLI bridge and policy engine. The GitHub part is skipped unless `GITHUB_PERSONAL_ACCESS_TOKEN` is set. It is a smoke test, not the main latency experiment.

## Experiments

| ID | Paper Reference | What it measures |
|----|----------------|-----------------|
| E1 | Table 1, Fig 7(a-d) | Microbenchmarks: issuance, prove, verify vs. attribute count |
| E5 | Section 6.3 | Sybil/rate-limit: 100% identity recovery on violation |
| E6 | Section 6.4 | Replay attack: 100% rejection (re-bind + exact replay) |
| E7 | Fig 7(e) | Revocation scale: constant mandate time up to 100k elements |
| E8 | Table 1 | Baseline comparison: OAuth, AP2 EdDSA, Vanilla BBS+, zk-mandate |

## Prototype MCP Backends

The `backends/` directory contains git submodules pinned to known revisions:

- `github-mcp-server`: optional live GitHub backend; requires Go 1.22+ and `GITHUB_PERSONAL_ACCESS_TOKEN`.
- `rust-mcp-filesystem`: optional local filesystem backend; requires Rust and no external account.

Initialize them only when running the MCP experiments:

```bash
git submodule update --init --recursive
bash install.sh --with-backends
```

Generated backend binaries, local tokens, registry files, nullifier databases, and experiment outputs are ignored by git.
