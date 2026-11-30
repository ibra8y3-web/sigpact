# AWCP Stage 0: prior-art review (v0.3, 30 Nov 2026)

Method: web search plus reading the fetched pages listed below. Depth is a first pass by one reviewer, not a
legal or patent search. Items marked "not read in depth" were only seen in search results.

## 1. Naming conflict (important)
"AWCP" is already used. `SII-Holos/awcp` (Apache-2.0, JavaScript/TypeScript, created 2026-01-27) is the "Agent
Workspace Collaboration Protocol", with an arXiv paper "AWCP: A Workspace Delegation Protocol for Deep-Engagement
Collaboration across Remote Agents" (arXiv 2602.20493). It is about one agent working inside another's workspace.
This project is about transactional execution. Same acronym, different problem. Rename before publishing.
- https://github.com/SII-Holos/awcp/
- https://arxiv.org/html/2602.20493

## 2. Agent communication protocols (messaging, not transactions)
| Item | What it covers | Relation to AWCP |
|---|---|---|
| A2A v1.0 (Linux Foundation, from Google) https://a2a-protocol.org/latest/specification/ | agent-to-agent messaging and tasks | The fetched spec page (about 50 KB) contains none of the words idempotency, compensation, saga, rollback, transaction. AWCP could ride on A2A as a transport/adapter. Adapter not built. |
| MCP, revision 2025-11-25 https://modelcontextprotocol.io/specification/2025-11-25 | agent-to-tool calls | Only the index page was read. No claim made about its transaction features. |
| ANP, Agent Network Protocol https://agent-network-protocol.com/ , https://github.com/agent-network-protocol/agentnetworkprotocol | DID-based identity (did:wba), discovery, meta-protocol | Identity/discovery layer. AWCP uses plain Ed25519 keys with no DID. Overlap on identity only. Not read in depth beyond the overview. |
| IETF agentproto WG (charter approved, active) https://datatracker.ietf.org/wg/agentproto/charter/ ; architecture draft https://www.ietf.org/ietf-ftp/internet-drafts/draft-manyfolks-agentproto-arch-00.html ; use cases https://datatracker.ietf.org/doc/draft-ietf-agentproto-usecases-requirements/ | dialog correlation and context propagation between users, agents, tools | A standards venue where an AWCP-like contribution would go. Charter text is about dialog management; transactions are not in what was read. |

## 3. Closest prior art for what AWCP does (transactions, evidence, recovery)
- ATP, Agent Transaction Protocol, draft-bates-atp-01 (Independent Submission, 2 Nov 2026, expires 6 May 2027):
  signed DAG of agent actions, tamper-evident lineage. Overlaps AWCP's signed hash-chained event log and evidence
  bundle. Does not (in the abstract read) define sagas, approvals or reconciliation. https://www.ietf.org/archive/id/draft-bates-atp-01.html
- draft-das-execution-finality-enforcement-00 and draft-das-distributed-effect-recovery-00 (Part 8 of a twelve-part
  series by one independent author, Oct 2026): approval bound to the actual pending operation, execution-time
  revalidation, replay prevention, indeterminate outcomes contained until reconciled, effect-intent journals. This
  is the nearest conceptual match to AWCP's unknown-outcome handling and participant-side approval check. The draft
  states it is not a complete wire protocol. The author cites a patent application (PCT/IB2026/053385) for the
  foundation: get legal advice before reusing ideas. https://datatracker.ietf.org/doc/draft-das-execution-finality-enforcement/00/ ,
  https://datatracker.ietf.org/doc/html/draft-das-distributed-effect-recovery-00
- Others seen in search only (not read): draft-mccormack-ztip-00 (governed, verified agent transactions),
  draft-singla-agent-identity-protocol-03 (DID + delegation), draft-paxton-aicp-00 (infrastructure control).
- Academic, abstracts read: SagaLLM (arXiv 2503.11951, Saga pattern + persistent memory for multi-agent LLM
  planning); "Tracking State Footprints: How Agents Can Transact" (arXiv 2610.03140, PVLDB vision paper);
  also seen, not read: ALAS (2511.03094), Cordon (2606.17573), CoAgent (2606.15376), "Agentic Transaction: Towards
  ACID-Compliant Agent Systems" (2608.13900). These are research frameworks inside one orchestrator, not an
  interoperable wire protocol between organisations.

## 4. Classical foundations AWCP builds on
- Sagas, Garcia-Molina and Salem, SIGMOD 1987: long transaction = steps + compensations. https://dl.acm.org/doi/10.1145/38713.38742
- OASIS WS-AtomicTransaction 1.2 and WS-BusinessActivity 1.2 (2009): the standardised web-service transaction
  protocols, including compensation-based business activities. Closest standards precedent, XML/SOAP, not agent-aware.
  https://docs.oasis-open.org/ws-tx/wstx-wsat-1.2-spec.html , https://www.oasis-open.org/standard/ws-businessactivity/
- Temporal durable execution and its Saga pattern page (workflow engine, not a protocol; tells users to use
  idempotency keys because activities may run more than once): https://docs.temporal.io/design-patterns/saga-pattern ,
  https://temporal.io/blog/idempotency-and-durable-execution

## 5. Honest novelty assessment
Not new: sagas, idempotency keys, signed logs, approval gates, reconciliation of unknown outcomes.
Possibly useful niche: ONE small, concrete, testable wire protocol that combines contract-bound plan, per-step
effect classes, participant-side approval enforcement, mid-flight responsibility transfer, and a portable
independently verifiable evidence bundle, across organisations. The IETF Das drafts cover several of these ideas
conceptually, so the claim "nobody has this idea" would be false. The defensible claim is "a small working
reference implementation with tests". Patents were not searched. No second implementation exists.
