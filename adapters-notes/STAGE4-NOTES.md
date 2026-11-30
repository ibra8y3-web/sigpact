# Stage 4 notes (A2A + MCP adapters), spec facts read on 2026-11-30 (sources below)
Design: adapters are gateways with NO keys. They relay already-signed SIGPACT envelopes to the coordinator (`coord.http_handler()`),
and show transaction status. They cannot sign, approve or cancel. Approvals stay with the human approver key.
Module: crates/sigpact-node/src/adapters.rs (trait Gateway{submit(&[u8])->Result<Vec<u8>,SigpactError>, view(tx)->TxView}), CoordGateway over Arc<Coordinator>.
State map: Created/Proposed/Negotiating/Accepted->SUBMITTED; Preparing/Executing/Committing/Reconciling/Compensating/WaitingParticipant/CancelRequested->WORKING;
WaitingApproval, ManualIntervention->INPUT_REQUIRED; Completed->COMPLETED; PartiallyCompleted/Failed/Expired->FAILED; Cancelled->CANCELED; Rejected->REJECTED. Exact state in metadata.sigpact.
## A2A v1.0 (a2a-protocol.org/latest/specification, /definitions, /whats-new-v1)
- Card at GET /.well-known/agent-card.json: name, description, supportedInterfaces[{url,protocolBinding:"HTTP+JSON",protocolVersion:"1.0"}], version, capabilities{streaming,pushNotifications,extendedAgentCard},
  defaultInputModes, defaultOutputModes, skills[{id,name,description,tags}], securitySchemes{ name:{httpAuthSecurityScheme:{scheme:"Bearer",bearerFormat:"JWT"}} }, securityRequirements[{schemes:{name:{list:[]}}}]
- HTTP+JSON: POST /message:send, GET /tasks/{id}, POST /tasks/{id}:cancel, GET /tasks. Header A2A-Version: 1.0 (missing = 0.3 assumed; unsupported -> VersionNotSupportedError).
- SendMessageRequest{message{messageId,role:"ROLE_USER",parts[{raw(base64)|text|url|data, mediaType, filename}]}}; response {task:{id,contextId,status{state:"TASK_STATE_*",timestamp ISO ms},artifacts,metadata}} or {message}.
- Errors: google.rpc.Status JSON {"error":{"code":404,"status":"NOT_FOUND","message":..,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TASK_NOT_FOUND","domain":"a2a-protocol.org"}]}}. Exact HTTP code table NOT verified (404/400/415 are my picks).
- v1.0.1 (2026-05-26) prefers content type application/a2a+json.
## MCP 2026-07-28 (modelcontextprotocol.io/specification/2026-07-28/...)
- Stateless: no initialize. Every request has params._meta {"io.modelcontextprotocol/protocolVersion","io.modelcontextprotocol/clientInfo"(SHOULD),"io.modelcontextprotocol/clientCapabilities"}.
- Unsupported version -> JSON-RPC error code -32022 "Unsupported protocol version", data{supported:[..],requested}.
- server/discover result: {resultType:"complete",supportedVersions:[..],capabilities:{tools:{}},_meta:{"io.modelcontextprotocol/serverInfo":{name,version}},instructions,ttlMs,cacheScope:"public"}.
- tools/list result: {resultType:"complete",tools:[{name,title,description,inputSchema,outputSchema?,annotations?}],ttlMs,cacheScope}. Deterministic order.
- tools/call result: {resultType:"complete",content:[{type:"text",text}],structuredContent?,isError}. Unknown tool or bad args -> JSON-RPC -32602. stdio = newline-delimited JSON.
- Removed: ping, logging/setLevel, roots list_changed. Legacy (2025-11-25) clients use initialize handshake; plan: also answer `initialize` for them (untested against a real client).
Sources: https://a2a-protocol.org/latest/specification/ ; https://a2a-protocol.org/latest/definitions/ ; https://a2a-protocol.org/latest/whats-new-v1/ ;
https://modelcontextprotocol.io/specification/2026-07-28/server/tools ; .../server/discover ; .../basic/lifecycle ; .../basic/transports ; changelog raw github main docs/specification/2026-07-28/changelog.mdx
## Status: research done, nothing implemented yet. Clean stage-3 zip is /downloads/sigpact-v0.4-stage3-cose-oauth.zip (147 KB; the first copy sent to main wrongly contained pip wheels).
