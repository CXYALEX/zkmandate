# zk-mandate

**Privacy-Preserving and Accountable Authorization for the Agentic Web**

Artifact repository for the ACSAC 2026 paper. zk-mandate is a cryptographic authorization layer for the Model Context Protocol (MCP) that enables AI agents to prove they hold valid, scoped permissions without revealing user identity, while supporting rate-limiting, revocation, and threshold audit.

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

**Core primitives** (all on BLS12-381 via arkworks):
- BBS+ blind signatures for anonymous credentials
- CRLN (Collective Rate-Limiting Nullifiers) for per-scope rate limits with identity recovery on violation
- Dynamic pairing-based accumulator for credential revocation
- Threshold ElGamal encryption (Shamir t-of-n) for regulator audit

## Project Structure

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
results/              Output CSVs, JSONs, and figures
```

## Quick Start

```bash
# One-command setup
bash scripts/setup.sh

# Run all experiments (~30 min)
bash scripts/run_all_experiments.sh

# Generate figures
python3 scripts/plot_results.py
```

See [INSTALL.md](INSTALL.md) for detailed prerequisites and [REPRODUCE.md](REPRODUCE.md) for the experiment-to-paper mapping.

## Experiments

| ID | Paper Reference | What it measures |
|----|----------------|-----------------|
| E1 | Table 1, Fig 7(a-d) | Microbenchmarks: issuance, prove, verify vs. attribute count |
| E5 | Section 6.3 | Sybil/rate-limit: 100% identity recovery on violation |
| E6 | Section 6.4 | Replay attack: 100% rejection (re-bind + exact replay) |
| E7 | Fig 7(e) | Revocation scale: constant mandate time up to 100k elements |
| E8 | Table 1 | Baseline comparison: OAuth, AP2 EdDSA, Vanilla BBS+, zk-mandate |

## Docker

```bash
docker compose up
# Results appear in ./results/
```

## Citation

```bibtex
@inproceedings{zkmandate2026,
  title     = {zk-mandate: Privacy-Preserving and Accountable Authorization for the Agentic Web},
  booktitle = {ACSAC 2026},
  year      = {2026},
}
```

## License

See [LICENSE](LICENSE) for details.
