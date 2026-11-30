# Gaps found in the SIGPACT draft while implementing it

1. `REJECTED` appears in the 5.2 transition table but not in the 5.1 state list. Treated as terminal.
2. 5.2 has no transition for: a definitive step failure (EXECUTING to COMPENSATING or FAILED), cancel
   (CANCEL_REQUESTED has no outgoing edge), expiry, return from WAITING_* to EXECUTING, leaving
   MANUAL_INTERVENTION_REQUIRED, failed compensation. `state.rs` PROFILE_TRANSITIONS adds these (profile sigpact-0.1-core).
3. Effect classes (7.1) are "declare one of", but REVERSIBLE and IDEMPOTENT_WRITE are independent properties.
   A reversible non-idempotent write is the common case. Implemented as: only READ_ONLY and IDEMPOTENT_WRITE are retry-safe.
4. 10.x lists 37 message types. There is no generic error message, no reply type for RETRY_REQUEST/TRANSFER_COMMIT,
   no wire message for how an approval request reaches the approver, none for operator resolution of manual intervention.
5. Idempotency key (7.2) is bound to the static input hash. Steps that consume other steps' outputs need a second
   fingerprint (done: key + hash(input + dependency outputs); reuse with different context is rejected).
6. Section 9 says approvals bind to the exact operation; the draft does not say who checks. Here both coordinator and
   participant check, so a coordinator that skips approval is refused by the participant.
7. 20.7 requires two independent implementations. Only one exists here.
8. (v0.2) 6.2 lists seven transfer steps but not the order of release vs. activation, nor what happens if the
   process dies between them. Implemented: previous participant is released first, then the successor is activated,
   so there is never a moment with two owners; an unfinished transfer is persisted and resumed.
9. (v0.2) Canonical encoding (11.x) says "deterministic CBOR" but not that receivers must reject non-canonical input.
   Without that rule a relay can re-encode a signed message (found by the fuzz test). v0.2 rejects non-canonical bytes.
10. (v0.2) 6.2 does not say who may start a transfer or that the contract must allow it. v0.2: only the coordinator,
   only if the contract says transferable, only for assigned-but-not-started steps, and both parties check it.
11. (v0.3) A response that is corrupt, badly signed or uncorrelated must be treated as "outcome unknown", not as a
   refusal. Found by the TCP chaos test: a flipped byte in a StepStart response made the coordinator mark the step failed
   although the participant had performed the effect. Fixed in `Coordinator::call`.
12. (v0.3) The draft says nothing about transport security. v0.3 speaks HTTPS (rustls) when the endpoint is https://;
   a failed TLS handshake is classed "not delivered" because no request byte was sent.
