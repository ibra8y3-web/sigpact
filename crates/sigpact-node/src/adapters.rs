//! Gateways that expose a SIGPACT coordinator to other agent ecosystems: A2A v1.0 (HTTP+JSON binding) and MCP 2026-07-28 (stdio).
//!
//! Safety design: the adapters hold NO keys. They (1) relay envelopes that were already signed by a trusted participant and
//! (2) show transaction status. They cannot create, approve, deny or cancel anything by themselves: the coordinator verifies
//! every relayed envelope exactly as it would over the native binding, and approvals still need the human approver's signature.
use crate::net::Authorizer;
use serde_json::{json, Value as J};
use sigpact_core::canon::{decode_limited, map_get};
use sigpact_core::{SigpactError, Value};
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const SIGPACT_MEDIA_TYPE: &str = "application/sigpact+cbor";
pub const A2A_CONTENT_TYPE: &str = "application/a2a+json";

#[derive(Clone, Debug)]
pub struct StepView {
    pub step_id: String,
    pub participant: String,
    pub operation: String,
    pub state: String,
    pub approval: Option<String>,
}
#[derive(Clone, Debug)]
pub struct TxView {
    pub id: String,
    pub state: String,
    pub reason: Option<String>,
    pub steps: Vec<StepView>,
}
pub trait Gateway: Send + Sync {
    /// Relay a signed envelope to the coordinator. Ok = the coordinator's signed reply bytes.
    fn submit(&self, envelope: &[u8]) -> Result<Vec<u8>, SigpactError>;
    fn view(&self, tx: &str) -> Result<TxView, SigpactError>;
    /// All known transactions, sorted by id.
    fn list(&self) -> Result<Vec<TxView>, SigpactError> {
        Err(SigpactError::new("E_UNSUPPORTED", "listing is not supported by this gateway"))
    }
}
pub struct CoordGateway(pub Arc<crate::coordinator::Coordinator>);
impl Gateway for CoordGateway {
    fn submit(&self, envelope: &[u8]) -> Result<Vec<u8>, SigpactError> {
        match (self.0.http_handler())(envelope) {
            crate::net::Reply::Bytes(b) => Ok(b),
            crate::net::Reply::Error(e) => Err(e),
            crate::net::Reply::Hang(_) => Err(SigpactError::new("E_REMOTE", "no reply")),
        }
    }
    fn list(&self) -> Result<Vec<TxView>, SigpactError> {
        let mut v: Vec<crate::coordinator::CTx> = self.0.store.list("ctx")?;
        v.sort_by(|a, b| a.txid.cmp(&b.txid));
        Ok(v.iter().map(ctx_view).collect())
    }
    fn view(&self, tx: &str) -> Result<TxView, SigpactError> {
        let c = self.0.load(tx)?;
        Ok(ctx_view(&c))
    }
}
fn ctx_view(c: &crate::coordinator::CTx) -> TxView {
    {
        TxView {
            id: c.txid.clone(),
            state: c.state.as_str().into(),
            reason: c.reason.clone(),
            steps: c.steps.iter().map(|s| StepView { step_id: s.spec.step_id.clone(), participant: s.spec.participant_id.clone(), operation: s.spec.operation_type.clone(), state: s.state.clone(), approval: s.approval.as_ref().map(|a| a.status.clone()) }).collect(),
        }
    }
}
fn view_json(v: &TxView) -> J {
    json!({"transaction_id": v.id, "state": v.state, "reason": v.reason, "steps": v.steps.iter().map(|s| json!({"step_id": s.step_id, "participant": s.participant, "operation": s.operation, "state": s.state, "approval": s.approval})).collect::<Vec<_>>()})
}
fn tx_of_envelope(b: &[u8]) -> Option<String> {
    let v = decode_limited(b).ok()?;
    match map_get(&v, "transaction_id") {
        Some(Value::Text(t)) => Some(t.clone()),
        _ => None,
    }
}
/// SIGPACT transaction state -> A2A v1.0 TaskState. The exact SIGPACT state always travels in metadata.sigpact.state.
pub fn a2a_state(s: &str) -> &'static str {
    match s {
        "CREATED" | "PROPOSED" | "NEGOTIATING" | "ACCEPTED" => "TASK_STATE_SUBMITTED",
        "PREPARING" | "EXECUTING" | "COMMITTING" | "RECONCILING" | "COMPENSATING" | "WAITING_PARTICIPANT" | "CANCEL_REQUESTED" => "TASK_STATE_WORKING",
        "WAITING_APPROVAL" | "MANUAL_INTERVENTION_REQUIRED" => "TASK_STATE_INPUT_REQUIRED",
        "COMPLETED" => "TASK_STATE_COMPLETED",
        "PARTIALLY_COMPLETED" | "FAILED" | "EXPIRED" => "TASK_STATE_FAILED",
        "CANCELLED" => "TASK_STATE_CANCELED",
        "REJECTED" => "TASK_STATE_REJECTED",
        _ => "TASK_STATE_UNSPECIFIED",
    }
}
// ---------- small helpers: base64 (standard alphabet), ISO time ----------
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub fn b64_encode(b: &[u8]) -> String {
    let mut o = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        o.push(B64[(n >> 18) as usize & 63] as char);
        o.push(B64[(n >> 12) as usize & 63] as char);
        o.push(if c.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        o.push(if c.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    o
}
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in s.bytes() {
        let v = B64.iter().position(|x| *x == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if bits >= 6 { None } else { Some(out) }
}
fn iso_now() -> String {
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
    let (days, rem) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", y, m, d, rem / 3_600_000, rem / 60_000 % 60, rem / 1000 % 60, rem % 1000)
}

// ======================= A2A =======================
pub struct A2a {
    pub gw: Arc<dyn Gateway>,
    /// Public base URL advertised in the Agent Card.
    pub base_url: String,
    /// When set, every route except the Agent Card needs `Authorization` accepted by this check (see `oauth::validate`).
    pub auth: Option<Authorizer>,
    /// Optional Ed25519 key that signs the Agent Card (JWS, JCS payload). It is a separate key: it signs nothing else and is not a SIGPACT participant key.
    pub card_key: Option<Arc<sigpact_core::identity::Keypair>>,
}
fn b64url(b: &[u8]) -> String {
    b64_encode(b).replace('+', "-").replace('/', "_").trim_end_matches('=').to_string()
}
/// RFC 8785 style canonical JSON for the value shapes used in the card (strings, bools, arrays, objects; no floats).
fn jcs(v: &J) -> String {
    match v {
        J::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            format!("{{{}}}", keys.iter().map(|k| format!("{}:{}", J::String((*k).clone()), jcs(&m[*k]))).collect::<Vec<_>>().join(","))
        }
        J::Array(a) => format!("[{}]", a.iter().map(jcs).collect::<Vec<_>>().join(",")),
        o => o.to_string(),
    }
}
fn grpc_status(http: u16) -> &'static str {
    match http {
        400 | 415 | 422 => "INVALID_ARGUMENT",
        401 => "UNAUTHENTICATED",
        403 => "PERMISSION_DENIED",
        404 => "NOT_FOUND",
        409 => "ABORTED",
        410 => "FAILED_PRECONDITION",
        501 => "UNIMPLEMENTED",
        _ => "UNKNOWN",
    }
}
fn a2a_err(http: u16, reason: &str, domain: &str, msg: &str) -> (u16, Vec<u8>) {
    let status = match reason {
        "TASK_NOT_CANCELABLE" | "UNSUPPORTED_OPERATION" | "VERSION_NOT_SUPPORTED" | "PUSH_NOTIFICATION_NOT_SUPPORTED" => "FAILED_PRECONDITION",
        "CONTENT_TYPE_NOT_SUPPORTED" | "INVALID_PARAMS" | "INVALID_REQUEST" => "INVALID_ARGUMENT",
        _ => grpc_status(http),
    };
    let b = json!({"error": {"code": http, "status": status, "message": msg, "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason, "domain": domain}]}});
    (http, b.to_string().into_bytes())
}
fn sigpact_http(code: &str) -> u16 {
    match code {
        "E_UNAUTHENTICATED" => 401,
        "E_BAD_SIGNATURE" | "E_UNKNOWN_SENDER" | "E_UNAUTHORIZED_ROLE" | "E_FORBIDDEN" => 403,
        "E_UNKNOWN_TX" => 404,
        "E_REPLAY" | "E_BAD_STATE" | "E_IDEMPOTENCY_CONFLICT" => 409,
        "E_EXPIRED" | "E_LEASE_EXPIRED" => 410,
        _ => 422,
    }
}
fn sig_err(e: &SigpactError) -> (u16, Vec<u8>) {
    if e.code == "E_UNKNOWN_TX" {
        return a2a_err(404, "TASK_NOT_FOUND", "a2a-protocol.org", "Task not found");
    }
    a2a_err(sigpact_http(e.code), e.code, "sigpact", &e.msg)
}
impl A2a {
    pub fn agent_card(&self) -> J {
        let mut c = json!({
            "name": "SIGPACT gateway",
            "description": "Relays already-signed SIGPACT transaction messages to a SIGPACT coordinator and reports transaction status. Holds no keys: it cannot sign, approve or cancel.",
            "supportedInterfaces": [{"url": self.base_url, "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0"}, {"url": format!("{}/jsonrpc", self.base_url), "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
            "version": "0.4.0",
            "capabilities": {"streaming": true},
            "defaultInputModes": [SIGPACT_MEDIA_TYPE],
            "defaultOutputModes": ["application/json"],
            "skills": [
                {"id": "relay-signed-message", "name": "Relay a signed SIGPACT message", "description": "Send one signed SIGPACT envelope (create, approval grant/deny, cancel...) as a raw part with mediaType application/sigpact+cbor. The coordinator verifies the signature and the sender's role.", "tags": ["transactions", "signed-messages"], "inputModes": [SIGPACT_MEDIA_TYPE], "outputModes": ["application/json"]},
                {"id": "transaction-status", "name": "Transaction status", "description": "GET /tasks/{transaction_id}. Task state is derived from the SIGPACT state; WAITING_APPROVAL shows as TASK_STATE_INPUT_REQUIRED.", "tags": ["status"]}
            ]
        });
        if self.auth.is_some() {
            c["securitySchemes"] = json!({"bearerAuth": {"httpAuthSecurityScheme": {"scheme": "Bearer", "bearerFormat": "JWT"}}});
            c["securityRequirements"] = json!([{"schemes": {"bearerAuth": {"list": ["sigpact:message"]}}}]);
        }
        if let Some(k) = &self.card_key {
            let prot = b64url(json!({"alg": "EdDSA", "kid": k.id, "typ": "JOSE"}).to_string().as_bytes());
            // Official SDKs canonicalize through protobuf JSON, which drops empty messages such as `capabilities: {}`; sign that form.
            let mut payload = c.clone();
            if payload["capabilities"].as_object().map(|m| m.is_empty()) == Some(true) {
                payload.as_object_mut().unwrap().remove("capabilities");
            }
            let signing_input = format!("{prot}.{}", b64url(jcs(&payload).as_bytes()));
            c["signatures"] = json!([{"protected": prot, "signature": b64url(&k.sign(signing_input.as_bytes()))}]);
        }
        c
    }
    /// Public key of the card-signing key as a JWK (OKP / Ed25519).
    pub fn card_jwk(&self) -> Option<J> {
        self.card_key.as_ref().map(|k| json!({"kty": "OKP", "crv": "Ed25519", "kid": k.id, "alg": "EdDSA", "use": "sig", "x": b64url(&k.public())}))
    }
    fn task(&self, v: &TxView) -> J {
        json!({"id": v.id, "contextId": v.id, "status": {"state": a2a_state(&v.state), "timestamp": iso_now()}, "artifacts": [], "metadata": {"sigpact": view_json(v)}})
    }
    fn precheck(&self, path: &str, version_header: Option<&str>, authz: Option<&str>) -> Result<(), (u16, Vec<u8>)> {
        let query = path.split_once('?').map(|x| x.1).unwrap_or("");
        if let Some(a) = &self.auth {
            if let Err(e) = a(authz) {
                return Err(sig_err(&e));
            }
        }
        let ver = version_header.map(String::from).or_else(|| query.split('&').find_map(|kv| kv.strip_prefix("A2A-Version=").map(String::from)));
        if ver.as_deref() != Some("1.0") {
            return Err(a2a_err(400, "VERSION_NOT_SUPPORTED", "a2a-protocol.org", "this gateway speaks A2A 1.0 only; send A2A-Version: 1.0"));
        }
        Ok(())
    }
    fn list_tasks(&self, query: &str) -> (u16, Vec<u8>) {
        let q = |k: &str| query.split('&').find_map(|kv| kv.strip_prefix(&format!("{k}=")).map(String::from));
        let size = q("pageSize").and_then(|v| v.parse::<usize>().ok()).unwrap_or(50).clamp(1, 100);
        let after = q("pageToken").unwrap_or_default();
        let (status, ctx) = (q("status").unwrap_or_default(), q("contextId").unwrap_or_default());
        let all = match self.gw.list() {
            Ok(v) => v,
            Err(e) => return a2a_err(400, "UNSUPPORTED_OPERATION", "a2a-protocol.org", &e.msg),
        };
        let matching: Vec<&TxView> = all.iter().filter(|v| (status.is_empty() || a2a_state(&v.state) == status) && (ctx.is_empty() || v.id == ctx)).collect();
        let page: Vec<&&TxView> = matching.iter().filter(|v| after.is_empty() || v.id.as_str() > after.as_str()).take(size).collect();
        let next = if page.len() == size && matching.last().map(|l| l.id.as_str()) != page.last().map(|l| l.id.as_str()) { page.last().map(|l| l.id.clone()).unwrap_or_default() } else { String::new() };
        (200, json!({"tasks": page.iter().map(|v| self.task(v)).collect::<Vec<_>>(), "nextPageToken": next, "pageSize": page.len(), "totalSize": matching.len()}).to_string().into_bytes())
    }
    /// JSON-RPC 2.0 binding (A2A 1.0 method names: SendMessage, SendStreamingMessage, GetTask, ListTasks, CancelTask, SubscribeToTask).
    /// Same rules and same mapping as the HTTP+JSON binding; errors travel in the JSON-RPC `error` member with HTTP 200.
    pub fn jsonrpc(&self, version_header: Option<&str>, authz: Option<&str>, body: &[u8]) -> A2aOut {
        let rpc_err = |id: &J, code: i64, msg: &str, reason: &str| -> A2aOut {
            let e = json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg, "data": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason, "domain": "a2a-protocol.org"}]}});
            A2aOut::Plain(200, e.to_string().into_bytes())
        };
        let v: J = match serde_json::from_slice::<J>(body) {
            Ok(v) if v.is_object() => v,
            _ => return rpc_err(&J::Null, -32700, "parse error", "INVALID_REQUEST"),
        };
        let id = v.get("id").cloned().unwrap_or(J::Null);
        if let Err((c, b)) = self.precheck("/", version_header, authz) {
            let j: J = serde_json::from_slice(&b).unwrap_or(J::Null);
            let reason = j["error"]["details"][0]["reason"].as_str().unwrap_or("");
            let _ = c;
            return rpc_err(&id, if reason == "VERSION_NOT_SUPPORTED" { -32009 } else { -32600 }, j["error"]["message"].as_str().unwrap_or("error"), reason);
        }
        let params = v.get("params").cloned().unwrap_or(json!({}));
        let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let pbody = params.to_string().into_bytes();
        let sid = || params.get("id").and_then(|i| i.as_str()).unwrap_or("").to_string();
        let ok = |res: J| A2aOut::Plain(200, json!({"jsonrpc": "2.0", "id": id, "result": res}).to_string().into_bytes());
        // convert an HTTP-style (status, body) error into a JSON-RPC error
        let conv = |c: u16, b: Vec<u8>| -> A2aOut {
            let j: J = serde_json::from_slice(&b).unwrap_or(J::Null);
            let reason = j["error"]["details"][0]["reason"].as_str().unwrap_or("INTERNAL_ERROR").to_string();
            let code = match reason.as_str() {
                "TASK_NOT_FOUND" => -32001,
                "TASK_NOT_CANCELABLE" => -32002,
                "UNSUPPORTED_OPERATION" => -32004,
                "CONTENT_TYPE_NOT_SUPPORTED" => -32005,
                "VERSION_NOT_SUPPORTED" => -32009,
                "INVALID_PARAMS" => -32602,
                "INVALID_REQUEST" => -32600,
                "METHOD_NOT_FOUND" => -32601,
                _ if c == 401 || c == 403 => -32600,
                _ => -32603,
            };
            rpc_err(&id, code, j["error"]["message"].as_str().unwrap_or("error"), &reason)
        };
        match method {
            "SendMessage" => {
                let (c, b) = self.send(&pbody);
                if c == 200 { ok(serde_json::from_slice(&b).unwrap_or(J::Null)) } else { conv(c, b) }
            }
            "SendStreamingMessage" => match self.stream_inner(false, "/message:stream", &pbody) {
                A2aOut::Sse(mut s) => {
                    s.rpc_id = Some(id.clone());
                    A2aOut::Sse(s)
                }
                A2aOut::Plain(200, b) => ok(serde_json::from_slice(&b).unwrap_or(J::Null)),
                A2aOut::Plain(c, b) => conv(c, b),
            },
            "SubscribeToTask" => match self.stream_inner(true, &format!("/tasks/{}:subscribe", sid()), b"") {
                A2aOut::Sse(mut s) => {
                    s.rpc_id = Some(id.clone());
                    A2aOut::Sse(s)
                }
                A2aOut::Plain(c, b) => conv(c, b),
            },
            "GetTask" => match self.gw.view(&sid()) {
                Ok(t) => ok(self.task(&t)),
                Err(e) => {
                    let (c, b) = sig_err(&e);
                    conv(c, b)
                }
            },
            "ListTasks" => {
                let mut q: Vec<String> = vec![];
                for (k, key) in [("pageSize", "pageSize"), ("pageToken", "pageToken"), ("status", "status"), ("contextId", "contextId")] {
                    if let Some(x) = params.get(key) {
                        q.push(format!("{k}={}", x.as_str().map(String::from).unwrap_or_else(|| x.to_string())));
                    }
                }
                let (c, b) = self.list_tasks(&q.join("&"));
                if c == 200 { ok(serde_json::from_slice(&b).unwrap_or(J::Null)) } else { conv(c, b) }
            }
            "CancelTask" => {
                let (c, b) = self.cancel(&sid(), &pbody);
                if c == 200 { ok(serde_json::from_slice(&b).unwrap_or(J::Null)) } else { conv(c, b) }
            }
            _ => rpc_err(&id, -32601, "method not found", "METHOD_NOT_FOUND"),
        }
    }
    /// Like `route`, but also recognises the two streaming endpoints (`POST /message:stream`, `GET /tasks/{id}:subscribe`).
    pub fn route_ex(&self, method: &str, path: &str, version_header: Option<&str>, authz: Option<&str>, body: &[u8]) -> A2aOut {
        let p = path.split('?').next().unwrap_or("");
        if method == "POST" && p == "/jsonrpc" {
            return self.jsonrpc(version_header, authz, body);
        }
        let sub = (method == "GET" || method == "POST") && p.starts_with("/tasks/") && p.ends_with(":subscribe");
        if !(sub || (method == "POST" && p == "/message:stream")) {
            let (c, b) = self.route(method, path, version_header, authz, body);
            return A2aOut::Plain(c, b);
        }
        if let Err((c, b)) = self.precheck(path, version_header, authz) {
            return A2aOut::Plain(c, b);
        }
        self.stream_inner(sub, p, body)
    }
    fn stream_inner(&self, sub: bool, p: &str, body: &[u8]) -> A2aOut {
        if sub {
            let id = &p["/tasks/".len()..p.len() - ":subscribe".len()];
            return match self.gw.view(id) {
                Err(e) => {
                    let (c, b) = sig_err(&e);
                    A2aOut::Plain(c, b)
                }
                Ok(v) if is_final(a2a_state(&v.state)) => {
                    let (c, b) = a2a_err(400, "UNSUPPORTED_OPERATION", "a2a-protocol.org", "task is in a terminal state; use GetTask");
                    A2aOut::Plain(c, b)
                }
                Ok(v) => A2aOut::Sse(A2aStream { tx: id.to_string(), first: json!({"task": self.task(&v)}), rpc_id: None }),
            };
        }
        let (c, b) = self.send(body);
        let j: J = serde_json::from_slice(&b).unwrap_or(J::Null);
        match (c, j.get("task")) {
            (200, Some(t)) => A2aOut::Sse(A2aStream { tx: t["id"].as_str().unwrap_or("").to_string(), first: json!({"task": t}), rpc_id: None }),
            _ => A2aOut::Plain(c, b),
        }
    }
    /// Emit SSE events until the task is terminal or needs input (stream then closes; resubscribe with `:subscribe`). `emit` returns false when the client left.
    pub fn run_stream(&self, s: &A2aStream, emit: &mut dyn FnMut(&[u8]) -> bool) {
        let wrap = |ev: &J| -> String {
            match &s.rpc_id {
                Some(id) => format!("data: {}\n\n", json!({"jsonrpc": "2.0", "id": id, "result": ev})),
                None => format!("data: {ev}\n\n"),
            }
        };
        if !emit(wrap(&s.first).as_bytes()) {
            return;
        }
        let mut last = s.first["task"]["status"]["state"].as_str().unwrap_or("").to_string();
        let (start, mut ka) = (std::time::Instant::now(), std::time::Instant::now());
        while !is_final(&last) && last != "TASK_STATE_INPUT_REQUIRED" && start.elapsed() < std::time::Duration::from_secs(600) {
            std::thread::sleep(std::time::Duration::from_millis(50));
            match self.gw.view(&s.tx) {
                Ok(v) => {
                    let st = a2a_state(&v.state);
                    if st != last {
                        last = st.to_string();
                        let ev = json!({"statusUpdate": {"taskId": v.id, "contextId": v.id, "status": {"state": st, "timestamp": iso_now()}, "metadata": {"sigpact": view_json(&v)}}});
                        if !emit(wrap(&ev).as_bytes()) {
                            return;
                        }
                    }
                }
                Err(_) => return,
            }
            if ka.elapsed() > std::time::Duration::from_secs(15) {
                ka = std::time::Instant::now();
                if !emit(b": keep-alive\n\n") {
                    return;
                }
            }
        }
    }
    /// Pure routing function: (HTTP status, JSON body). `path` may include a query string.
    pub fn route(&self, method: &str, path: &str, version_header: Option<&str>, authz: Option<&str>, body: &[u8]) -> (u16, Vec<u8>) {
        let (p, query) = path.split_once('?').unwrap_or((path, ""));
        if method == "GET" && p == "/.well-known/agent-card.json" {
            return (200, self.agent_card().to_string().into_bytes());
        }
        if method == "GET" && p == "/.well-known/sigpact-card-key.json" {
            return match self.card_jwk() {
                Some(j) => (200, j.to_string().into_bytes()),
                None => a2a_err(404, "NOT_FOUND", "a2a-protocol.org", "card is not signed"),
            };
        }
        if let Err(r) = self.precheck(path, version_header, authz) {
            return r;
        }
        match (method, p) {
            ("POST", "/message:send") => self.send(body),
            ("GET", "/tasks") => self.list_tasks(query),
            ("GET", t) if t.starts_with("/tasks/") && !t.contains(':') => match self.gw.view(&t["/tasks/".len()..]) {
                Ok(v) => (200, self.task(&v).to_string().into_bytes()),
                Err(e) => sig_err(&e),
            },
            ("POST", t) if t.starts_with("/tasks/") && t.ends_with(":cancel") => self.cancel(&t["/tasks/".len()..t.len() - ":cancel".len()], body),
            _ => a2a_err(404, "METHOD_NOT_FOUND", "a2a-protocol.org", "no such route"),
        }
    }
    /// CancelTask. The gateway holds no keys, so it cannot cancel by itself. The caller must put a TRANSACTION_CANCEL envelope,
    /// already signed by the initiator, in request `metadata["sigpact.envelope"]` (base64), or in the `X-Sigpact-Envelope` header when the client sends no body. It must be a cancel for this very task.
    /// The coordinator then checks signature, role and state like any other message. Without it: 501 UnsupportedOperation.
    fn cancel(&self, id: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let req: J = serde_json::from_slice(body).unwrap_or(J::Null);
        let env = match req.pointer("/metadata/sigpact.envelope").and_then(|e| e.as_str()).and_then(b64_decode) {
            Some(e) if !e.is_empty() => e,
            _ => return a2a_err(400, "UNSUPPORTED_OPERATION", "a2a-protocol.org", "CancelTask needs a TRANSACTION_CANCEL envelope signed by the initiator in metadata[\"sigpact.envelope\"] (base64); this gateway has no keys and cannot cancel by itself"),
        };
        let v = decode_limited(&env).ok();
        let mt = v.as_ref().and_then(|v| match map_get(v, "message_type") {
            Some(Value::Text(t)) => Some(t.clone()),
            _ => None,
        });
        if mt.as_deref() != Some("SIGPACT_TRANSACTION_CANCEL") || tx_of_envelope(&env).as_deref() != Some(id) {
            return a2a_err(400, "INVALID_PARAMS", "a2a-protocol.org", "envelope must be a SIGPACT_TRANSACTION_CANCEL for this task id");
        }
        if let Err(e) = self.gw.submit(&env) {
            if e.code == "E_BAD_STATE" {
                return a2a_err(400, "TASK_NOT_CANCELABLE", "a2a-protocol.org", &e.msg);
            }
            return sig_err(&e);
        }
        match self.gw.view(id) {
            Ok(v) => (200, self.task(&v).to_string().into_bytes()),
            Err(e) => sig_err(&e),
        }
    }
    fn send(&self, body: &[u8]) -> (u16, Vec<u8>) {
        let req: J = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(_) => return a2a_err(400, "INVALID_REQUEST", "a2a-protocol.org", "request body is not JSON"),
        };
        let parts = match req.pointer("/message/parts").and_then(|p| p.as_array()) {
            Some(p) if !p.is_empty() => p,
            _ => return a2a_err(400, "INVALID_PARAMS", "a2a-protocol.org", "message.parts is required"),
        };
        let part = parts.iter().find(|p| p.get("raw").is_some() && p.get("mediaType").and_then(|m| m.as_str()) == Some(SIGPACT_MEDIA_TYPE));
        let raw = match part.and_then(|p| p["raw"].as_str()) {
            Some(r) => r,
            None => return a2a_err(400, "CONTENT_TYPE_NOT_SUPPORTED", "a2a-protocol.org", "send one raw part with mediaType application/sigpact+cbor holding a signed SIGPACT envelope; free text cannot start or change a transaction"),
        };
        let env = match b64_decode(raw) {
            Some(e) if !e.is_empty() => e,
            _ => return a2a_err(400, "INVALID_PARAMS", "a2a-protocol.org", "raw part is not valid base64"),
        };
        let tx = tx_of_envelope(&env);
        if let Err(e) = self.gw.submit(&env) {
            return sig_err(&e);
        }
        match tx.map(|t| self.gw.view(&t)) {
            Some(Ok(v)) => (200, json!({"task": self.task(&v)}).to_string().into_bytes()),
            _ => (200, json!({"message": {"messageId": "ack", "role": "ROLE_AGENT", "parts": [{"text": "accepted", "mediaType": "text/plain"}]}}).to_string().into_bytes()),
        }
    }
}
fn is_final(state: &str) -> bool {
    matches!(state, "TASK_STATE_COMPLETED" | "TASK_STATE_FAILED" | "TASK_STATE_CANCELED" | "TASK_STATE_REJECTED")
}
pub struct A2aStream {
    pub tx: String,
    first: J,
    /// Set for the JSON-RPC binding: each event is wrapped as a JSON-RPC response with this id.
    rpc_id: Option<J>,
}
pub enum A2aOut {
    Plain(u16, Vec<u8>),
    Sse(A2aStream),
}
/// Read side of a channel, so a producer thread can feed an HTTP response body.
struct ChanReader {
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    cur: Vec<u8>,
    pos: usize,
}
impl std::io::Read for ChanReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.cur.len() {
            match self.rx.recv() {
                Ok(b) => {
                    self.cur = b;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let n = out.len().min(self.cur.len() - self.pos);
        out[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
pub struct AdapterHandle {
    pub addr: String,
    stop: Arc<AtomicBool>,
    server: Option<Arc<tiny_http::Server>>,
    join: Option<std::thread::JoinHandle<()>>,
}
impl AdapterHandle {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(sv) = &self.server {
            sv.unblock();
        } else {
            let _ = std::net::TcpStream::connect(&self.addr); // wake the TLS accept loop
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}
/// Plain HTTP A2A server. Put it behind TLS (reverse proxy) or bind loopback: it does not terminate TLS itself.
pub fn serve_a2a(addr: &str, a2a: A2a) -> anyhow::Result<AdapterHandle> {
    let server = Arc::new(tiny_http::Server::http(addr).map_err(|e| anyhow::anyhow!("{e}"))?);
    let bound = server.server_addr().to_ip().map(|a| a.to_string()).unwrap_or_default();
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, st2, a2a) = (server.clone(), stop.clone(), Arc::new(a2a));
    let join = std::thread::spawn(move || {
        for mut req in s2.incoming_requests() {
            if st2.load(Ordering::SeqCst) {
                break;
            }
            let a = a2a.clone();
            std::thread::spawn(move || {
                use std::io::Read;
                let hv = |n: &str| req.headers().iter().find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(n)).map(|h| h.value.as_str().to_string());
                let (ver, authz, env_hdr) = (hv("A2A-Version"), hv("Authorization"), hv("X-Sigpact-Envelope"));
                let (method, url) = (req.method().as_str().to_string(), req.url().to_string());
                let mut body = Vec::new();
                let _ = req.as_reader().take(sigpact_core::canon::MAX_MESSAGE_BYTES as u64 * 2).read_to_end(&mut body);
                // Stock clients send CancelTask without a body, so the signed cancel envelope may also come in a header.
                if body.is_empty() && url.split('?').next().unwrap_or("").ends_with(":cancel") {
                    if let Some(e) = env_hdr {
                        body = json!({"metadata": {"sigpact.envelope": e}}).to_string().into_bytes();
                    }
                }
                match a.route_ex(&method, &url, ver.as_deref(), authz.as_deref(), &body) {
                    A2aOut::Plain(code, out) => {
                        let hd = tiny_http::Header::from_bytes("Content-Type", A2A_CONTENT_TYPE).unwrap();
                        let _ = req.respond(tiny_http::Response::from_data(out).with_status_code(code).with_header(hd));
                    }
                    A2aOut::Sse(st) => {
                        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
                        let a2 = a.clone();
                        std::thread::spawn(move || a2.run_stream(&st, &mut |b: &[u8]| tx.send(b.to_vec()).is_ok()));
                        let hs = vec![tiny_http::Header::from_bytes("Content-Type", "text/event-stream").unwrap(), tiny_http::Header::from_bytes("Cache-Control", "no-cache").unwrap(), tiny_http::Header::from_bytes("X-Accel-Buffering", "no").unwrap()];
                        let _ = req.respond(tiny_http::Response::new(tiny_http::StatusCode(200), hs, ChanReader { rx, cur: Vec::new(), pos: 0 }, None, None));
                    }
                }
            });
        }
    });
    Ok(AdapterHandle { addr: bound, stop, server: Some(server), join: Some(join) })
}

// ======================= MCP =======================
pub const MCP_MODERN: &str = "2026-07-28";
pub const MCP_LEGACY: &str = "2025-11-25";
pub struct Mcp {
    pub gw: Arc<dyn Gateway>,
    legacy_initialized: AtomicBool,
}
fn rpc_err(id: &J, code: i64, msg: &str, data: Option<J>) -> J {
    let mut e = json!({"code": code, "message": msg});
    if let Some(d) = data {
        e["data"] = d;
    }
    json!({"jsonrpc": "2.0", "id": id, "error": e})
}
impl Mcp {
    pub fn new(gw: Arc<dyn Gateway>) -> Mcp {
        Mcp { gw, legacy_initialized: AtomicBool::new(false) }
    }
    fn server_info() -> J {
        json!({"name": "sigpact-mcp-gateway", "version": "0.4.0"})
    }
    fn tools() -> J {
        json!([
            {"name": "sigpact_submit_signed_message", "title": "Relay a signed SIGPACT message",
             "description": "Relay ONE already-signed SIGPACT envelope (hex of the canonical CBOR bytes) to the coordinator. This gateway holds no keys: it cannot sign, approve or cancel. The coordinator verifies the signature and role and may start real effects if the message is a valid create or approval from a trusted party, so ask the human before calling it.",
             "inputSchema": {"type": "object", "properties": {"envelope_hex": {"type": "string", "description": "hex of the signed envelope bytes"}}, "required": ["envelope_hex"], "additionalProperties": false},
             "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false}},
            {"name": "sigpact_transaction_status", "title": "SIGPACT transaction status",
             "description": "Read the state of a transaction and its steps, including whether an approval is pending. Read only.",
             "inputSchema": {"type": "object", "properties": {"transaction_id": {"type": "string"}}, "required": ["transaction_id"], "additionalProperties": false},
             "annotations": {"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}}
        ])
    }
    /// Handle one JSON-RPC message (one line on stdio). Returns the response line, or None for notifications.
    pub fn handle_line(&self, line: &str) -> Option<String> {
        let v: J = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return Some(rpc_err(&J::Null, -32700, "parse error", None).to_string()),
        };
        if !v.is_object() {
            return Some(rpc_err(&J::Null, -32600, "batches and non-objects are not supported", None).to_string());
        }
        let id = v.get("id").cloned();
        let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = v.get("params").cloned().unwrap_or(json!({}));
        let idv = id.clone().unwrap_or(J::Null);
        if id.is_none() {
            return None; // notifications (initialized, cancelled, ...) get no reply
        }
        let ver = params.pointer("/_meta/io.modelcontextprotocol~1protocolVersion").and_then(|x| x.as_str()).map(String::from);
        if method == "initialize" {
            // legacy (2025-11-25 and earlier) handshake
            self.legacy_initialized.store(true, Ordering::SeqCst);
            return Some(json!({"jsonrpc": "2.0", "id": idv, "result": {"protocolVersion": MCP_LEGACY, "capabilities": {"tools": {"listChanged": false}}, "serverInfo": Self::server_info()}}).to_string());
        }
        let modern = match ver.as_deref() {
            Some(MCP_MODERN) => true,
            Some(MCP_LEGACY) => false,
            Some(other) => return Some(rpc_err(&idv, -32022, "Unsupported protocol version", Some(json!({"supported": [MCP_MODERN, MCP_LEGACY], "requested": other}))).to_string()),
            None if method == "server/discover" => true,
            None if self.legacy_initialized.load(Ordering::SeqCst) => false,
            None => return Some(rpc_err(&idv, -32602, "missing io.modelcontextprotocol/protocolVersion in params._meta", None).to_string()),
        };
        let finish = |mut r: J, cache: bool| -> String {
            if modern {
                r["resultType"] = json!("complete");
                r["_meta"] = json!({"io.modelcontextprotocol/serverInfo": Self::server_info()});
                if cache {
                    r["ttlMs"] = json!(60_000);
                    r["cacheScope"] = json!("public");
                }
            }
            json!({"jsonrpc": "2.0", "id": idv, "result": r}).to_string()
        };
        Some(match method {
            "server/discover" => finish(json!({"supportedVersions": [MCP_MODERN, MCP_LEGACY], "capabilities": {"tools": {}}, "instructions": "Relays signed SIGPACT messages and reads transaction status. No keys here: it cannot sign, approve or cancel."}), true),
            "tools/list" => finish(json!({"tools": Self::tools()}), true),
            "tools/call" => {
                let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                let text_result = |ok: bool, payload: J| finish(json!({"content": [{"type": "text", "text": payload.to_string()}], "structuredContent": payload, "isError": !ok}), false);
                match name {
                    "sigpact_transaction_status" => match args.get("transaction_id").and_then(|t| t.as_str()) {
                        None => rpc_err(&idv, -32602, "transaction_id (string) is required", None).to_string(),
                        Some(t) => match self.gw.view(t) {
                            Ok(v) => text_result(true, view_json(&v)),
                            Err(e) => text_result(false, json!({"error": e.code, "message": e.msg})),
                        },
                    },
                    "sigpact_submit_signed_message" => match args.get("envelope_hex").and_then(|t| t.as_str()).and_then(|h| hex::decode(h).ok()) {
                        None => rpc_err(&idv, -32602, "envelope_hex (hex string) is required", None).to_string(),
                        Some(env) => {
                            let tx = tx_of_envelope(&env);
                            match self.gw.submit(&env) {
                                Ok(reply) => {
                                    let st = tx.and_then(|t| self.gw.view(&t).ok()).map(|v| view_json(&v));
                                    text_result(true, json!({"accepted": true, "reply_hex": hex::encode(reply), "transaction": st}))
                                }
                                Err(e) => text_result(false, json!({"accepted": false, "error": e.code, "message": e.msg})),
                            }
                        }
                    },
                    _ => rpc_err(&idv, -32602, &format!("unknown tool {name}"), None).to_string(),
                }
            }
            _ => rpc_err(&idv, -32601, "method not found", None).to_string(),
        })
    }
}
/// stdio transport: newline-delimited JSON-RPC.
pub fn serve_mcp_stdio<R: BufRead, W: Write>(mcp: &Mcp, input: R, mut out: W) -> std::io::Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(r) = mcp.handle_line(&line) {
            writeln!(out, "{r}")?;
            out.flush()?;
        }
    }
    Ok(())
}

// ======================= MCP Streamable HTTP (2026-07-28, JSON replies only) =======================
pub struct McpHttp {
    pub mcp: Mcp,
    /// Extra Origin values accepted besides loopback ones (exact match, e.g. "https://app.example").
    pub allowed_origins: Vec<String>,
    pub auth: Option<Authorizer>,
}
/// True when the client accepts SSE but not plain JSON replies, so the one reply goes out as a one-event SSE stream.
pub fn wants_sse(accept: Option<&str>) -> bool {
    let a = accept.unwrap_or("").to_ascii_lowercase();
    a.contains("text/event-stream") && !a.contains("application/json") && !a.contains("*/*")
}
fn sse_event(json: &str) -> Vec<u8> {
    format!("event: message\ndata: {json}\n\n").into_bytes()
}
fn origin_ok(origin: &str, allowed: &[String]) -> bool {
    if allowed.iter().any(|a| a == origin) {
        return true;
    }
    let rest = match origin.strip_prefix("http://").or_else(|| origin.strip_prefix("https://")) {
        Some(r) => r,
        None => return false,
    };
    let host = if let Some(h) = rest.strip_prefix('[') { h.split(']').next().unwrap_or("") } else { rest.split(':').next().unwrap_or("") };
    host == "localhost" || host == "127.0.0.1" || host == "::1"
}
impl McpHttp {
    /// Pure handler for one POST to the MCP endpoint. Returns (HTTP status, JSON body or None for 202/405).
    /// Headers are passed as lookups so tests need no socket.
    pub fn handle_post(&self, origin: Option<&str>, authz: Option<&str>, proto_hdr: Option<&str>, method_hdr: Option<&str>, name_hdr: Option<&str>, body: &[u8]) -> (u16, Option<String>) {
        let e = |code: u16, rc: i64, msg: &str, data: Option<J>| (code, Some(rpc_err(&J::Null, rc, msg, data).to_string()));
        if let Some(o) = origin {
            if !origin_ok(o, &self.allowed_origins) {
                return e(403, -32600, "Origin not allowed", None);
            }
        }
        if let Some(a) = &self.auth {
            if a(authz).is_err() {
                return e(401, -32600, "unauthenticated", None);
            }
        }
        let v: J = match serde_json::from_slice::<J>(body) {
            Ok(v) if v.is_object() => v,
            Ok(_) => return e(400, -32600, "single JSON-RPC object required", None),
            Err(_) => return e(400, -32700, "parse error", None),
        };
        let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let id = v.get("id").cloned().unwrap_or(J::Null);
        let mism = |msg: String| (400u16, Some(rpc_err(&id, -32020, &msg, None).to_string()));
        let body_ver = v.pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion").and_then(|x| x.as_str());
        if v.get("id").is_none() {
            return (202, None); // notifications: none are defined for this transport; accept and ignore
        }
        if proto_hdr == Some(MCP_LEGACY) || method == "initialize" {
            // Older clients (2025-11-25 and earlier): stateless handling, one POST per message, no session id issued.
            if method_hdr.is_some() && method_hdr != Some(method) {
                return mism("Mcp-Method header does not match body method".into());
            }
            let mut v2 = v.clone();
            if method != "initialize" {
                if !v2["params"].is_object() {
                    v2["params"] = json!({});
                }
                v2["params"]["_meta"] = json!({"io.modelcontextprotocol/protocolVersion": MCP_LEGACY});
            }
            return match self.mcp.handle_line(&v2.to_string()) {
                Some(r) => (200, Some(r)),
                None => (202, None),
            };
        }
        let unsupported = |r: &str| (400u16, Some(rpc_err(&id, -32022, "Unsupported protocol version", Some(json!({"supported": [MCP_MODERN], "requested": r}))).to_string()));
        let hdr = match proto_hdr {
            None => return mism("missing MCP-Protocol-Version header".into()),
            Some(h) => h,
        };
        match body_ver {
            Some(b) if b != hdr => return mism(format!("MCP-Protocol-Version header {hdr:?} does not match body {b:?}")),
            Some(_) => {}
            None if method == "server/discover" => {}
            None => return mism("params._meta protocolVersion is required".into()),
        }
        if hdr != MCP_MODERN {
            return unsupported(hdr);
        }
        if method_hdr != Some(method) {
            return mism(format!("Mcp-Method header does not match body method {method:?}"));
        }
        if method == "tools/call" {
            let n = v.pointer("/params/name").and_then(|x| x.as_str());
            if name_hdr.is_none() || name_hdr != n {
                return mism("Mcp-Name header missing or does not match params.name".into());
            }
        }
        if method == "initialize" {
            return (404, Some(rpc_err(&id, -32601, "method not found (legacy handshake is stdio-only here)", None).to_string()));
        }
        match self.mcp.handle_line(&v.to_string()) {
            Some(r) => {
                let code = if serde_json::from_str::<J>(&r).ok().and_then(|x| x.pointer("/error/code").and_then(|c| c.as_i64())) == Some(-32601) { 404 } else { 200 };
                (code, Some(r))
            }
            None => (202, None),
        }
    }
}
/// Plain HTTP MCP endpoint at POST /mcp. Bind loopback or put behind TLS. GET and other methods get 405.
pub fn serve_mcp_http(addr: &str, h: McpHttp) -> anyhow::Result<AdapterHandle> {
    let server = Arc::new(tiny_http::Server::http(addr).map_err(|e| anyhow::anyhow!("{e}"))?);
    let bound = server.server_addr().to_ip().map(|a| a.to_string()).unwrap_or_default();
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, st2, h) = (server.clone(), stop.clone(), Arc::new(h));
    let join = std::thread::spawn(move || {
        for mut req in s2.incoming_requests() {
            if st2.load(Ordering::SeqCst) {
                break;
            }
            let h = h.clone();
            std::thread::spawn(move || {
                use std::io::Read;
                let hv = |n: &str| req.headers().iter().find(|x| x.field.as_str().as_str().eq_ignore_ascii_case(n)).map(|x| x.value.as_str().to_string());
                let (origin, authz, pv, mh, nh) = (hv("Origin"), hv("Authorization"), hv("MCP-Protocol-Version"), hv("Mcp-Method"), hv("Mcp-Name"));
                let sse = wants_sse(hv("Accept").as_deref());
                let path = req.url().split('?').next().unwrap_or("").to_string();
                let post = req.method().as_str() == "POST";
                let mut body = Vec::new();
                let _ = req.as_reader().take(sigpact_core::canon::MAX_MESSAGE_BYTES as u64 * 2).read_to_end(&mut body);
                let (code, out) = if path != "/mcp" {
                    (404, None)
                } else if !post {
                    (405, None)
                } else {
                    h.handle_post(origin.as_deref(), authz.as_deref(), pv.as_deref(), mh.as_deref(), nh.as_deref(), &body)
                };
                let (data, ct) = match out {
                    Some(j) if sse => (sse_event(&j), "text/event-stream"),
                    o => (o.unwrap_or_default().into_bytes(), "application/json"),
                };
                let mut resp = tiny_http::Response::from_data(data).with_status_code(code);
                resp.add_header(tiny_http::Header::from_bytes("Content-Type", ct).unwrap());
                if sse {
                    resp.add_header(tiny_http::Header::from_bytes("X-Accel-Buffering", "no").unwrap());
                }
                if code == 405 {
                    resp.add_header(tiny_http::Header::from_bytes("Allow", "POST").unwrap());
                }
                let _ = req.respond(resp);
            });
        }
    });
    Ok(AdapterHandle { addr: bound, stop, server: Some(server), join: Some(join) })
}

// ======================= TLS termination for both adapters =======================
enum HttpOut {
    Plain(u16, &'static str, Vec<u8>),
    /// Server-sent events: the closure writes chunks and returns false when the peer is gone. The connection closes at the end.
    Stream(Box<dyn FnOnce(&mut dyn FnMut(&[u8]) -> bool) + Send>),
}
type HttpFn = Arc<dyn Fn(&str, &str, &[(String, String)], Vec<u8>) -> HttpOut + Send + Sync>;
fn hdr<'a>(h: &'a [(String, String)], n: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str())
}
/// Minimal HTTP/1.1 over rustls with keep-alive (up to 100 requests per connection, 10 s idle), Content-Length bodies only.
/// No HTTP/2. Streaming responses are close-delimited.
fn serve_http_tls(addr: &str, o: crate::net::TlsServerOptions, f: HttpFn) -> anyhow::Result<AdapterHandle> {
    use std::io::Read;
    type Tls = rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream>;
    let cfg = crate::net::server_config(&o)?;
    let l = std::net::TcpListener::bind(addr)?;
    let bound = l.local_addr()?.to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let (st2, live) = (stop.clone(), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
    let join = std::thread::spawn(move || {
        for tcp in l.incoming() {
            if st2.load(Ordering::SeqCst) {
                break;
            }
            let Ok(tcp) = tcp else { continue };
            if live.fetch_add(1, Ordering::SeqCst) >= 256 {
                live.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let (cfg, f, live) = (cfg.clone(), f.clone(), live.clone());
            std::thread::spawn(move || {
                let _ = (|| -> anyhow::Result<()> {
                    let d = std::time::Duration::from_secs(10);
                    tcp.set_read_timeout(Some(d))?;
                    tcp.set_write_timeout(Some(d))?;
                    let mut tls: Tls = rustls::StreamOwned::new(rustls::ServerConnection::new(cfg)?, tcp);
                    let mut buf: Vec<u8> = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let write = |tls: &mut Tls, code: u16, ct: &str, body: &[u8], keep: bool| -> std::io::Result<()> {
                        let h = format!("HTTP/1.1 {code} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n", body.len(), if keep { "keep-alive" } else { "close" });
                        tls.write_all(h.as_bytes())?;
                        tls.write_all(body)?;
                        tls.flush()
                    };
                    for _ in 0..100 {
                        let end = loop {
                            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break i;
                            }
                            if buf.len() > 16 * 1024 {
                                return Ok(());
                            }
                            let n = tls.read(&mut chunk)?;
                            if n == 0 {
                                return Ok(());
                            }
                            buf.extend_from_slice(&chunk[..n]);
                        };
                        let head = String::from_utf8_lossy(&buf[..end]).to_string();
                        let mut lines = head.split("\r\n");
                        let mut rl = lines.next().unwrap_or("").split(' ');
                        let (method, url, ver) = (rl.next().unwrap_or("").to_string(), rl.next().unwrap_or("").to_string(), rl.next().unwrap_or("").to_string());
                        let hs: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))).collect();
                        let keep = ver == "HTTP/1.1" && !hdr(&hs, "Connection").map(|c| c.eq_ignore_ascii_case("close")).unwrap_or(false);
                        if hdr(&hs, "Transfer-Encoding").is_some() {
                            write(&mut tls, 411, "text/plain", b"Content-Length required", false)?;
                            return Ok(());
                        }
                        let cl: usize = hdr(&hs, "Content-Length").and_then(|v| v.parse().ok()).unwrap_or(0);
                        if cl > sigpact_core::canon::MAX_MESSAGE_BYTES * 2 {
                            write(&mut tls, 413, "text/plain", b"too large", false)?;
                            return Ok(());
                        }
                        let mut body = buf[end + 4..].to_vec();
                        while body.len() < cl {
                            let n = tls.read(&mut chunk)?;
                            if n == 0 {
                                return Ok(());
                            }
                            body.extend_from_slice(&chunk[..n]);
                        }
                        buf = body.split_off(cl);
                        match f(&method, &url, &hs, body) {
                            HttpOut::Plain(code, ct, out) => {
                                write(&mut tls, code, ct, &out, keep)?;
                                if !keep {
                                    tls.conn.send_close_notify();
                                    let _ = tls.flush();
                                    return Ok(());
                                }
                            }
                            HttpOut::Stream(run) => {
                                tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nX-Accel-Buffering: no\r\nConnection: close\r\n\r\n")?;
                                tls.flush()?;
                                tls.get_ref().set_write_timeout(Some(std::time::Duration::from_secs(30)))?;
                                run(&mut |b: &[u8]| tls.write_all(b).and_then(|_| tls.flush()).is_ok());
                                tls.conn.send_close_notify();
                                let _ = tls.flush();
                                return Ok(());
                            }
                        }
                    }
                    Ok(())
                })();
                live.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Ok(AdapterHandle { addr: bound, stop, server: None, join: Some(join) })
}
/// A2A over HTTPS (rustls). With `client_ca_pem` set it also demands client certificates (mutual TLS).
pub fn serve_a2a_tls(addr: &str, a2a: A2a, o: crate::net::TlsServerOptions) -> anyhow::Result<AdapterHandle> {
    let a2a = Arc::new(a2a);
    serve_http_tls(addr, o, Arc::new(move |m, u, h, mut body| {
        if body.is_empty() && u.split('?').next().unwrap_or("").ends_with(":cancel") {
            if let Some(e) = hdr(h, "X-Sigpact-Envelope") {
                body = json!({"metadata": {"sigpact.envelope": e}}).to_string().into_bytes();
            }
        }
        match a2a.route_ex(m, u, hdr(h, "A2A-Version"), hdr(h, "Authorization"), &body) {
            A2aOut::Plain(c, b) => HttpOut::Plain(c, A2A_CONTENT_TYPE, b),
            A2aOut::Sse(st) => {
                let a = a2a.clone();
                HttpOut::Stream(Box::new(move |emit| a.run_stream(&st, emit)))
            }
        }
    }))
}
/// MCP Streamable HTTP over HTTPS.
pub fn serve_mcp_http_tls(addr: &str, m: McpHttp, o: crate::net::TlsServerOptions) -> anyhow::Result<AdapterHandle> {
    let m = Arc::new(m);
    serve_http_tls(addr, o, Arc::new(move |method, u, h, body| {
        if u.split('?').next() != Some("/mcp") {
            return HttpOut::Plain(404, "application/json", vec![]);
        }
        if method != "POST" {
            return HttpOut::Plain(405, "application/json", vec![]);
        }
        let (c, b) = m.handle_post(hdr(h, "Origin"), hdr(h, "Authorization"), hdr(h, "MCP-Protocol-Version"), hdr(h, "Mcp-Method"), hdr(h, "Mcp-Name"), &body);
        match b {
            Some(j) if wants_sse(hdr(h, "Accept")) => HttpOut::Plain(c, "text/event-stream", sse_event(&j)),
            b => HttpOut::Plain(c, "application/json", b.unwrap_or_default().into_bytes()),
        }
    }))
}
