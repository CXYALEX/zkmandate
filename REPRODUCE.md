# Reproducing Paper Results

Each experiment maps to a specific figure or table in the paper.

Start from a clean checkout:

```bash
bash install.sh
```

## Experiment Map

| Experiment | Paper Reference | Command | Output |
|-----------|----------------|---------|--------|
| E1 | Table 1, Fig 7(a-d) | `cargo run --release -p zkmandate-core --bin bench_micro_ops` | stdout (LaTeX table) |
| E1 (boxplots) | Fig 7(a-d) | `cargo run --release -p zkmandate-core --bin exp_boxplots` | `data_raw/exp_*.csv` |
| E5 | Section 6.3 | `cargo run --release -p zkmandate-core --bin e5_sybil` | `results/e5_sybil/results.json` |
| E6 | Section 6.4 | `cargo run --release -p zkmandate-core --bin e6_replay` | `results/e6_replay/results.json` |
| E7 | Fig 7(e) | `cargo run --release -p zkmandate-core --bin e7_revocation_scale` | `results/e7_revocation_scale/scale.csv` |
| E8 | Table 1 (comparison) | `cargo run --release -p zkmandate-core --bin e8_baselines` | `results/e8_baselines/comparison.csv` |
| Vanilla BBS+ | Table 1 (baseline) | `cargo run --release -p zkmandate-core --bin experiment_vanilla_20attrs` | stdout |

## One-command reproduction

```bash
bash scripts/run_all_experiments.sh
```

Expected runtime: ~30 minutes on a modern workstation (E7 with 100k elements dominates).

## Generate figures

```bash
# After running scripts/run_all_experiments.sh:
python3 scripts/plot_results.py
# Output: results/figures/*.pdf
```

The legacy standalone boxplot script is also available:

```bash
python3 plots/plot_boxplots.py
```

## Expected results

- **E5**: 100% identity recovery (1000/1000 trials)
- **E6**: 100% replay rejection (1000/1000 trials for both re-bind and exact replay)
- **E7**: Constant mandate generation time (~7-8ms) across revocation sizes 100-100k (CV < 15%)
- **E8**: zk-mandate ~8ms prove, ~10ms verify (20 attrs); overhead is ~2x over vanilla BBS+ but adds rate-limiting, audit, and revocation

## Optional MCP Prototype Checks

These checks are not required for the core quantitative reproduction, but they exercise the prototype proxy path.

```bash
bash install.sh --with-backends
python3 test_e2e.py
```

Optional latency benchmarks for the proxy path are available after building the backend submodules:

```bash
# Local filesystem backend, no external account required
E2E_N=20 E2E_WARMUP=3 python3 bench_e2e_fs.py

# Live GitHub backend, requires GITHUB_PERSONAL_ACCESS_TOKEN
E2E_N=20 E2E_WARMUP=3 python3 bench_e2e.py
```

The filesystem benchmark prints the full setup story for each tool: ephemeral issuer setup, blind credential issuance, the demo credential attributes (`0..19` by default), accumulator registration, registry publication, mandate generation, baseline backend latency, and zk-mandate proxy latency.

For live GitHub backend testing:

```bash
export GITHUB_PERSONAL_ACCESS_TOKEN="<reviewer-provided-token>"
python3 test_e2e.py
```

Generated `registry.json`, `mandates.json`, `nullifiers.db`, backend binaries, and `results/` outputs are local runtime artifacts and are ignored by git.
