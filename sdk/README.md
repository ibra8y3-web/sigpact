# SIGPACT SDKs (Python, TypeScript)

Both implement: canonical CBOR (strict decode: only the canonical byte form is accepted), signed envelope seal/open with Ed25519,
the 37 message types, and the HTTP client binding (POST /sigpact, optional private CA and mutual TLS).
Not included: the coordinator/participant state machines, transactions, evidence bundles and verifier (those exist in Rust only).

## Run the tests (needs the Rust binary: `cargo build --release -p sigpact-cli`)
    cd sdk/python && pip install cryptography && PYTHONPATH=. python3 -m unittest discover -s tests
    cd sdk/typescript && npm install && npm test

## What the tests prove
- Shared vectors (`vectors/canon.json`): 15 accepted encodings and 24 rejected ones (non-shortest ints/lengths, unsorted/duplicate keys,
  floats, tags, indefinite lengths, trailing/truncated bytes, bad UTF-8). Python, TypeScript and Rust give the same accept/reject answer on every one.
- A message sealed by Rust opens in Python and TypeScript; messages sealed by Python and TypeScript open in Rust; a flipped byte fails everywhere.
- Python and TypeScript derive the same Ed25519 public key from the same seed and open each other's messages.
- Clients talk to a live Rust node over HTTP, protocol errors map to error codes, a dead node raises a transport error.

## Known limits
TypeScript decode supports text map keys only. Clients are tested over plain HTTP against the Rust node; TLS/mTLS from the SDKs is untested.
No retry/idempotency helper, no async Python client, not published to PyPI/npm, no fuzzing of the SDK decoders, no performance work.
