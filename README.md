# zk-mandate Artifact

**Privacy-Preserving and Accountable Authorization for the Agentic Web**

This repository contains the artifact for an ACSAC 2026 submission. It includes a prototype cryptographic authorization layer for the Model Context Protocol (MCP), a Rust implementation of the core protocol, a Python SDK, an MCP authorization proxy, and scripts for reproducing the quantitative evaluation.

The artifact is intentionally self-contained for review. The default path does not require private accounts, API tokens, or author-specific machine paths. Optional end-to-end tests against live GitHub MCP tools require a reviewer-provided GitHub token.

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

## What This Prototype Actually Runs

The artifact has three related execution paths:

1. `zkmandate-core` implements the protocol mechanics: blind BBS+-style credential issuance, private mandate proof generation and verification, CRLN nullifier tags and identity recovery, accumulator membership for non-revocation, and threshold audit reconstruction.
2. `zkmandate-cli` is a JSON-over-stdio bridge used by Python and benchmark scripts. Its `full_mandate` command is a self-contained demo that generates fresh issuer, accumulator, regulator, user, credential, witness, and mandate state in one call.
3. `zkmandate-proxy` is the MCP gateway. For `tools/call`, it extracts `_meta.zkmandate`, optionally verifies the proof against a `registry.json`, checks the SQLite nullifier store, strips the mandate from `_meta`, and forwards the cleaned MCP request to the backend.

For cryptographically verified proxy experiments, use `setup_e2e_batch` through `bench_e2e_fs.py` or `bench_e2e.py`. That path creates one consistent registry after the credential is added to the accumulator, pre-generates non-colliding mandates, and then runs them through the proxy. The Python SDK smoke test path exercises wallet policy and proof injection, but by default it runs the proxy in nullifier-only mode unless a benchmark-generated registry/mandate batch is used.

**Core primitives** (all on BLS12-381 via arkworks):
- BBS+ blind signatures for anonymous credentials
- CRLN (Collective Rate-Limiting Nullifiers) for per-scope rate limits with identity recovery on violation
- Dynamic pairing-based accumulator for credential revocation
- Threshold ElGamal encryption (Shamir t-of-n) for regulator audit

## Artifact Inventory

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
README.txt            Plain-text ACSAC artifact entry point
ARTIFACT.md           Artifact checklist and reviewer notes
```

Generated outputs are written to `results/`, `data_raw/`, `figures/`, and `figures_box/`. These directories are ignored by git.

## Quick Start

```bash
# One-command native setup
bash install.sh
```

See [INSTALL.md](INSTALL.md) for detailed prerequisites and [REPRODUCE.md](REPRODUCE.md) for the experiment-to-paper mapping.

## Primary End-to-End Experiment

The most important prototype experiment is the local filesystem MCP end-to-end run. It exercises the actual gateway path:

```text
filesystem MCP client -> zkmandate-proxy -> rust-mcp-filesystem backend
```

It also prints the setup and issuance story for reviewers: ephemeral issuer setup, blind credential issuance, issued attributes (`0..19` by default), accumulator registration, registry publication, mandate generation, baseline backend latency, and zk-mandate proxy latency.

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

The live GitHub MCP benchmark is optional and requires a reviewer-provided token:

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

`test_e2e.py` always exercises the CLI bridge and policy engine. Its live GitHub MCP path is skipped unless `GITHUB_PERSONAL_ACCESS_TOKEN` is set; that smoke path is intended as an integration check, not as the registry-verified benchmark path.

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

Initialize them only when running the optional MCP prototype workflows:

```bash
git submodule update --init --recursive
bash install.sh --with-backends
```

The downloaded backend source trees, generated backend binaries, local tokens, registry files, nullifier databases, and experiment results are excluded from normal commits through `.gitignore`.
