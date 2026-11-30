# Contributing to SIGPACT

Thanks for looking. SIGPACT is an early prototype, so small, clear changes are the easiest to review.

## Before you start
- Open an issue first for anything big (new message type, new state, new transport).
- Do not report security problems in a public issue. See [SECURITY.md](SECURITY.md).

## Setup
- Rust stable (`rustup`). Python 3.10+ and Node 20+ only if you touch the SDKs or interop tests.
- Raise the open-file limit before the long tests: `ulimit -n 4096`.

## Check your change
```bash
cargo fmt --all
cargo clippy --workspace --all-targets
cargo test --workspace
```
SDKs: `cd sdk/python && python -m pytest` and `cd sdk/typescript && npm ci && npm test`.

## Rules
- Add a test for every behaviour change. Protocol changes also need a note in `specification/spec-findings.md`.
- Keep the honest-gaps list true. If you add a feature, say what is and is not tested. If something is simulated, say so.
- Do not add keys, tokens or real credentials to the repo, even test ones that look real. Test keys must be clearly fake and generated for tests.
- Keep pull requests small and focused. Describe what changed and why.

## License
By contributing you agree that your contribution is licensed under Apache-2.0, the same as the project.
