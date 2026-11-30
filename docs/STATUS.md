# SIGPACT detailed status log (v0.3 to v0.4)

This is the full engineering log that used to be the README. The short README is ../README.md.

Rust implementation of the core of the SIGPACT draft (spec text: `specification/draft-original-AWCP-name.txt (original draft, written under the old name AWCP)`).
License: Apache-2.0 (add the full LICENSE text before publishing).

## What is implemented and tested
- `sigpact-core`: canonical CBOR (deterministic, no floats/tags), signed envelope (Ed25519) with all 37 message types
  in the spec, size/depth limits, version check, critical-extension rule, payload hash; transaction model, contract
  (hash-bound to the plan), effect classes, idempotency-key derivation (tx + step + op + input hash); 19-state machine
  (spec table + a documented extra profile); role-to-message authorization; hash-chained signed event log;
  portable evidence bundle and an independent verifier.
- `sigpact-node`: SQLite store; coordinator (create, propose, assign, execute, approval gates, unknown-outcome
  reconciliation, saga compensation in reverse order, cancel, expiry, commit, restart recovery, operator manual
  resolution); participant (admission checks, leases, idempotency, replay/duplicate handling, receipts, reconcile,
  compensation, approval enforcement done independently of the coordinator); HTTP+CBOR binding; fault injection
  at the spec's boundaries; simulated resource provider (with and without idempotency/status API); LLM-agent executor.
- `sigpact-cli`: `sigpact demo-ai` (three organisations, two real LLM agents) and `sigpact verify bundle.cbor`.

## v0.3 additions
- Responsibility transfer: coordinator side + 8 tests (incl. restart mid-transfer, forged checkpoint, successor down).
- TLS: `serve_tls` / https:// endpoints via rustls (free, no OpenSSL). `trust_root_pem` adds a private CA.
- Real-socket fault tests (`tests/netchaos.rs`): TCP proxy that resets, cuts requests/responses, flips bytes, delays,
  stalls; chains and transfers, plain and TLS; plus an ignored `soak` test. Found and fixed one real bug (see spec-findings 11).
- Prior-art review: `specification/prior-art.md`. It shows the old name AWCP was already taken (SII-Holos/awcp), which is why the project was renamed. Name checks were GitHub and crates.io search only: no trademark or patent search.
- Optional second LLM vendor hook (`SIGPACT_LLM2_URL/KEY/MODEL`). Run once live against Groq (openai/gpt-oss-120b): state COMPLETED, evidence verified. OpenRouter's free tier hit its daily limit, so it was not tested.

## v0.4 stage 1: production TLS
- Own TLS server loop on rustls 0.23 (TLS 1.2/1.3), replacing tiny_http's old rustls 0.20: `serve_tls_with(TlsServerOptions)`.
- Mutual TLS (`client_ca_pem`), certificate hot-reload (`ServerHandle::reload_tls`, invalid material refused, old cert stays),
  client options `TlsClientOptions` (private roots only, client identity) via `post_with`.
- Limits: 16 KB headers, Content-Length only (chunked refused), 10 s read/write timeouts, 256 connections, truncated body never reaches the handler.
- 3 new tests (mTLS accept/reject, rotation, limits): 69 total. Not done: revocation (CRL/OCSP), ACME/automatic issuance, HTTP keep-alive and HTTP/2, load testing, independent audit, mTLS identity binding to message sender.

## v0.4 stage 2: SDKs
- `sdk/python`, `sdk/typescript`: canonical CBOR, signed envelopes, HTTP client; cross-checked against the Rust core (see sdk/README.md).

## v0.4 stage 3: COSE and OAuth
- `sigpact-core::cose`: COSE_Sign1 (RFC 9052, tag 18, EdDSA -8) wrapper around the envelope bytes. Interop proven both ways with pycose
  (independent library; use `cbor2==5.6.5`, pycose 1.1.0 breaks with cbor2 6): `sdk/python/tests/test_cose.py`.
- `sigpact-node::oauth`: OAuth 2.0 JWT bearer tokens (RFC 9068 profile) for the HTTP binding: EdDSA, ES256, RS256 against a static JWKS, issuer/audience/scope/exp/nbf checks,
  alg none/HS* refused. `Authorizer` hook on `serve_auth` and TLS `auth`; client `TlsClientOptions.bearer`. Tokens in `tests/fixtures/oauth.json` were signed by Python `cryptography`.
- Tests: 74 Rust (+1 ignored soak), 12 Python, 8 TypeScript.
- Not done: JWKS fetch/rotation, token introspection (RFC 7662), DPoP / mTLS-bound tokens (RFC 9449/8705), OAuth flows themselves (the node only validates tokens),
  mapping token subject to a participant id/role, COSE_Sign (multi-signer), COSE_Encrypt, COSE keys/X.509 in headers, COSE in the TS SDK, RS256 with other key sizes, PS256/ES384.

## Really tested vs simulated
Real: Ed25519 signing, canonical CBOR, SQLite persistence and restart recovery, HTTP and HTTPS over loopback TCP,
TLS handshakes (self-signed cert; wrong-name and untrusted cert rejected), TCP faults on loopback (reset, truncation,
byte flips, delay, stall), two real LLM calls in `demo-ai` (one vendor, free Pollinations endpoint).
Simulated: the resource providers (a SQLite ledger), clocks in some tests, the "network" is loopback (no WAN latency,
MTU, congestion, packet loss below TCP), faults come from a seeded RNG, organisations are threads in one process.
Not done: a second independent implementation, PostgreSQL, performance numbers, load testing, independent security review, patent search,
revocation (CRL/OCSP), automatic certificate issuance, SDKs beyond Python and TypeScript.
Safe-stop note: when an outcome cannot be proven the transaction stops in MANUAL_INTERVENTION for an operator.

## Run
    cargo test --workspace                       # 86 Rust tests (+1 ignored soak), about 3 min; run in chunks if your shell limits command time
    cargo build -p sigpact-node --examples && sh tests/interop/run.sh   # official A2A/MCP SDK clients (setup in the script header)
    SIGPACT_SOAK_N=30 cargo test -p sigpact-node --test netchaos soak -- --ignored --nocapture   # raise `ulimit -n 4096` first
    cargo run -p sigpact-cli -- demo-ai /tmp/bundle.cbor
    cargo run -p sigpact-cli -- verify /tmp/bundle.cbor

## Stage 4: A2A and MCP adapters

`crates/sigpact-node/src/adapters.rs` exposes a coordinator to generic agent clients. The adapters hold no protocol keys: they relay envelopes that a trusted
participant already signed, and they show status. The coordinator checks signature, role and state exactly as on the native binding. A free-text message
cannot start or change a transaction, and approvals still need the human approver's own signature.

**A2A v1.0** (`A2a`, `serve_a2a`, `serve_a2a_tls`)
- HTTP+JSON binding: `GET /.well-known/agent-card.json`, `POST /message:send`, `POST /message:stream`, `GET|POST /tasks/{id}:subscribe`, `GET /tasks/{id}`, `GET /tasks` (ListTasks with pageSize, pageToken, status, contextId), `POST /tasks/{id}:cancel`.
- JSON-RPC 2.0 binding at `POST /jsonrpc`: SendMessage, SendStreamingMessage, GetTask, ListTasks, CancelTask, SubscribeToTask. Same rules, errors in the `error` member.
- Streaming is SSE: the first event is the task, then status updates. The stream closes at a final state or at INPUT_REQUIRED (a human approval is pending); `:subscribe` resumes it. Keep-alive comments every 15 s. No push notifications.
- State mapping: WAITING_APPROVAL becomes INPUT_REQUIRED; the exact SIGPACT state is always in `metadata.sigpact`.
- Error reasons, HTTP statuses and gRPC statuses for the A2A-defined errors follow the mapping table in the official Python SDK (a2a/utils/errors.py, a2a-sdk 1.4.0). SIGPACT's own error codes keep their own domain `sigpact`.
- Signed Agent Card: JWS (EdDSA, flattened, JCS payload) with a separate card key; JWK at `/.well-known/sigpact-card-key.json`.
- CancelTask: the gateway has no keys, so the caller supplies a TRANSACTION_CANCEL envelope signed by the initiator, in `metadata["sigpact.envelope"]` or the `X-Sigpact-Envelope` header (the stock TS client sends no body). Only a cancel for that same task is relayed. Wrong type, wrong task id, wrong signer or a finished task are refused. Without an envelope: UnsupportedOperation.
- Optional bearer auth hook (see `oauth.rs`). HTTPS: rustls, optional mutual TLS, HTTP/1.1 keep-alive.

**MCP** (`Mcp`, `serve_mcp_stdio`, `serve_mcp_http`, `serve_mcp_http_tls`)
- 2026-07-28 over stdio and Streamable HTTP (`POST /mcp`; Origin check, `MCP-Protocol-Version`/`Mcp-Method`/`Mcp-Name` validation, optional bearer hook, GET gives 405). Older clients (2025-11-25) are served statelessly: no session id.
- Tools: `sigpact_transaction_status` (read only) and `sigpact_submit_signed_message`. The submit tool's description tells the model to ask the human first.
- Replies are JSON, or a one-event SSE stream when the client accepts only text/event-stream.

**Tested with independent clients** (`tests/interop/run.sh`, plus `tests/interop/ts/README.txt`):
- Python: a2a-sdk 1.4.0 (REST and JSON-RPC, streaming, list, cancel errors, signed card, over HTTPS), mcp 2.3.0 (stdio auto/legacy, Streamable HTTP).
- Node: @a2a-js/sdk 1.3.0 (REST, streaming, list, signed card, signed cancel, over HTTPS), @modelcontextprotocol/sdk 1.32.2 (stdio, Streamable HTTP).
- Rust: 11 adapter tests (`tests/adapters.rs`).

## Honest gaps (whole project)
- Adapters: no gRPC binding, no push notifications, no MCP progress events, `subscriptions/listen` or tasks extension (the tool list never changes and calls are instant, so there is nothing to stream).
- The HTTPS server is minimal: no HTTP/2, no chunked request bodies, 100 requests per connection. Not load tested.
- The signed-card payload follows how the official SDKs canonicalize (protobuf JSON, JCS). Other implementations may differ. Whoever holds the card key can sign a card.
- The status and error mappings come from the Python SDK's table, not from a second independent source. The JSON-RPC mapping of errors to `data` is my own.
- Only the Python and Node SDKs of A2A and MCP were tried. No Go, Java or .NET client and no production agent platform.
- Simulated resource providers, loopback network, organisations as threads in one process. Prototype: not security reviewed, no revocation, no automatic certificate issuance.
- Name SIGPACT was checked on GitHub and crates.io only. No trademark or patent search. Candidates if it must change: keelpact, tessapact.
