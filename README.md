<p align="center"><img src="docs/img/banner.png" alt="SIGPACT" width="100%"></p>

<p align="center">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  <img alt="Status" src="https://img.shields.io/badge/status-prototype-orange">
  <img alt="Security" src="https://img.shields.io/badge/security%20review-not%20done-red">
  <img alt="Rust" src="https://img.shields.io/badge/core-Rust-b7410e">
  <img alt="Rust tests" src="https://img.shields.io/badge/rust%20tests-86%20passing-brightgreen">
  <img alt="SDKs" src="https://img.shields.io/badge/SDKs-Python%20%7C%20TypeScript-3776ab">
  <img alt="A2A" src="https://img.shields.io/badge/A2A-v1.0-7c3aed">
  <img alt="MCP" src="https://img.shields.io/badge/MCP-supported-7c3aed">
</p>

<p align="center">
  English | <a href="README_AR.md">العربية</a> | <a href="docs/EXPLAINER.md">Plain-language explainer (EN + AR)</a>
</p>

# SIGPACT

**SIGPACT is an open protocol and a Rust reference implementation for running one transaction across several independent AI agents, with signed proof of who did what.**

When agents from different organisations work together (book, pay, ship, approve), nobody can easily answer: *who agreed to what, which step really happened, and what do we do when a step fails halfway?* SIGPACT answers that with signed messages, a strict state machine, human approval gates, undo steps (compensation), and an evidence file that anyone can check offline.

> [!WARNING]
> **Prototype.** SIGPACT has **not been security reviewed**. Do not use it for real money or real data. Resource providers in the tests are simulated. See [Honest gaps](#honest-gaps).

> Formerly named AWCP. Renamed because that name was already used by another project (SII-Holos/awcp). The original draft is kept in [`specification/`](specification/).

## What you get

| Piece | What it does |
|---|---|
| `sigpact-core` | Canonical CBOR, Ed25519 signed envelopes (37 message types), 19-state machine, role checks, hash-chained event log, evidence bundle and verifier |
| `sigpact-node` | Coordinator, participant, SQLite store, HTTP/HTTPS binding (rustls, mutual TLS), fault injection, A2A and MCP adapters |
| `sigpact-cli` | `sigpact demo-ai` (three organisations, two LLM agents) and `sigpact verify bundle.cbor` |
| `sdk/python`, `sdk/typescript` | Clients that sign and send envelopes, cross-checked against the Rust core |
| COSE and OAuth | COSE_Sign1 wrapper (checked against pycose) and OAuth 2.0 JWT bearer validation |

## Architecture

<p align="center"><img src="docs/img/architecture.png" alt="SIGPACT architecture" width="100%"></p>

- **Initiator** starts a transaction. **Coordinator** drives the state machine. **Participants** do the steps and sign receipts. **Approver** is a human who approves risky steps.
- **A2A** and **MCP** adapters let generic agent clients talk to a coordinator. They hold **no keys**: they relay messages that someone already signed.

## Life of a signed transaction

<p align="center"><img src="docs/img/flow.png" alt="Flow of a signed transaction" width="100%"></p>

Every arrow is a signed envelope. The coordinator checks the signature, the sender's role and the current state before it accepts anything. When a step fails or its outcome is unknown, the transaction goes to reconciliation, then undo steps, or stops safely for a human operator.

## State machine

<p align="center"><img src="docs/img/states.png" alt="State machine" width="100%"></p>

19 states, 6 of them terminal. Transitions come from the spec table plus a documented extra profile (`sigpact-0.1-core`), see `crates/sigpact-core/src/state.rs`.

## Quick start

You need Rust (stable). From the repo root:

```bash
cargo test --workspace            # 86 Rust tests (+1 ignored soak), about 3 minutes
cargo run -p sigpact-cli -- demo-ai /tmp/bundle.cbor   # three organisations, two LLM agents
cargo run -p sigpact-cli -- verify /tmp/bundle.cbor    # check the evidence offline
```

Other checks:

```bash
# official A2A and MCP clients against the adapters (setup is in the script header)
cargo build -p sigpact-node --examples && sh tests/interop/run.sh

# long fault-injection soak (raise the open-file limit first)
ulimit -n 4096
SIGPACT_SOAK_N=30 cargo test -p sigpact-node --test netchaos soak -- --ignored --nocapture
```

Python SDK tests: 12. TypeScript SDK tests: 8. Details in [`sdk/README.md`](sdk/README.md).

## What was really tested

| Real | Simulated |
|---|---|
| Ed25519 signing, canonical CBOR, SQLite persistence and restart recovery | Resource providers (a SQLite ledger) |
| HTTP and HTTPS over loopback, TLS handshakes, mutual TLS, cert reload | The network is loopback: no WAN latency, loss or congestion |
| TCP faults on loopback: reset, truncation, byte flips, delay, stall | Organisations are threads in one process |
| Official A2A and MCP SDK clients (Python and Node) | Faults come from a seeded random generator |
| Two real LLM calls in `demo-ai` | |

## Honest gaps

- **Not security reviewed.** No independent audit. No certificate revocation (CRL/OCSP), no automatic certificate issuance.
- Interop was tried only with the **Python and Node** SDKs of A2A and MCP. No Go, Java or .NET client, no production agent platform. No second independent implementation of SIGPACT.
- The HTTPS server is minimal: no HTTP/2, no chunked request bodies, not load tested. No performance numbers.
- Adapters: no gRPC binding, no push notifications, no MCP progress events.
- The A2A status and error mappings follow the official Python SDK's table, not a second source.
- Storage is SQLite only. No PostgreSQL.
- The name SIGPACT was checked on GitHub and crates.io only. **No trademark or patent search.** Fallback names: keelpact, tessapact.

The full engineering log is in [`docs/STATUS.md`](docs/STATUS.md).

## Documentation

- [Plain-language explainer, English and Arabic](docs/EXPLAINER.md)
- [README بالعربية](README_AR.md)
- [Detailed status log](docs/STATUS.md)
- [Spec findings](specification/spec-findings.md) and [prior art](specification/prior-art.md)
- [Original draft (old name AWCP)](specification/draft-original-AWCP-name.txt)

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE).
