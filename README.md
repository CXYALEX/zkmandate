# zk-mandate

**Privacy-Preserving and Accountable Authorization for the Agentic Web**

This repository provides the zk-mandate research prototype for authorizing MCP
tool calls with privacy-preserving credentials.

- `crates/zkmandate-core` implements blind BBS+ credential issuance, selective
  disclosure, pairing-based non-membership proofs for revocation, CRLN
  nullifiers and identity tracing, and threshold opening.
- `crates/zkmandate-cli` exposes issuance, wallet proof generation, agent
  signing, revocation, and audit operations over JSON on standard input and
  output.
- `crates/zkmandate-proxy` verifies Ed25519 request signatures, matches the action
  to the approved intent, verifies the mandate against current revocation state,
  and checks a SQLite nullifier store before forwarding the MCP call.
- `python/zkmandate_sdk` provides the wallet, local policy, and MCP client.

The released prototype profile is **0.3-no-range**. It detects slot reuse
and supports tracing, while the proof of `1 <= k <= L` described in the paper
is deferred. A finite per-scope quota is therefore not cryptographically enforced.
The prototype uses a software wallet and local Shamir setup.

## Build and try locally

With Rust and Python 3.11+ installed, run:

```bash
cargo build --workspace --release --locked
python3 test_e2e.py
```

The test runs through the CLI and proxy against a local echo backend. It requires
no external service or account. See [installation](INSTALL.md) for SDK setup,
[the protocol implementation](docs/equation8-implementation.md) for the proof
relations and interfaces, and [the revocation notes](docs/vb2022-nonmembership.md)
for witness generation and refresh.
