//! A2A v1.0 (HTTP+JSON) and MCP (2026-07-28 + legacy handshake) gateways over a real coordinator.
mod support;
use serde_json::{json, Value as J};
use sigpact_core::canon::*;
use sigpact_core::model::*;
use sigpact_core::wire::*;
use sigpact_node::adapters::*;
use sigpact_node::net::Authorizer;
use std::sync::Arc;
use support::*;

fn rule() -> Vec<ApprovalRule> {
    vec![ApprovalRule { operation: "ledger.reserve".into(), min_amount: Some(100) }]
}
/// A signed CREATE envelope for a one-step plan that needs human approval (150 > 100). Not yet sent anywhere.
fn create_envelope(w: &World, tx: &str) -> Vec<u8> {
    let plan = mkplan(vec![step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(150))]);
    let c = w.contract(tx, &plan, OPS, rule(), 60_000);
    let seq = w.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    seal(Draft { kp: &w.init, tx, mtype: MsgType::TransactionCreate, sequence: seq, correlation_id: None, idempotency_key: None, payload: to_value(&CreatePayload { contract: c, plan }).unwrap(), ttl_ms: 60_000, now: w.clock.now() }).unwrap().1
}
fn a2a(w: &World) -> A2a {
    A2a { gw: Arc::new(CoordGateway(w.coord.clone())), base_url: "http://gw.example".into(), auth: None, card_key: None }
}
fn msg(env: &[u8]) -> Vec<u8> {
    json!({"message": {"messageId": "m1", "role": "ROLE_USER", "parts": [{"raw": b64_encode(env), "mediaType": "application/sigpact+cbor"}]}}).to_string().into_bytes()
}
fn j(b: &[u8]) -> J {
    serde_json::from_slice(b).unwrap()
}
fn wait_state(a: &A2a, tx: &str, want: &str) -> J {
    for _ in 0..200 {
        let (c, b) = a.route("GET", &format!("/tasks/{tx}"), Some("1.0"), None, b"");
        if c == 200 && j(&b)["status"]["state"] == want {
            return j(&b);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("never reached {want}");
}

#[test]
fn a2a_card_and_full_flow_with_human_approval() {
    let w = World::new(&[("agentA", true, true)]);
    let a = a2a(&w);
    let (c, b) = a.route("GET", "/.well-known/agent-card.json", None, None, b"");
    let card = j(&b);
    assert_eq!(c, 200);
    assert_eq!(card["supportedInterfaces"][0]["protocolBinding"], "HTTP+JSON");
    assert_eq!(card["supportedInterfaces"][0]["protocolVersion"], "1.0");
    assert_eq!(card["capabilities"]["streaming"], true);
    assert!(card["skills"].as_array().unwrap().len() >= 1 && card.get("securitySchemes").is_none());

    let env = create_envelope(&w, "a2a-1");
    let (c, b) = a.route("POST", "/message:send", Some("1.0"), None, &msg(&env));
    assert_eq!(c, 200, "{}", String::from_utf8_lossy(&b));
    assert_eq!(j(&b)["task"]["id"], "a2a-1");
    let t = wait_state(&a, "a2a-1", "TASK_STATE_INPUT_REQUIRED"); // WAITING_APPROVAL
    assert_eq!(t["metadata"]["sigpact"]["state"], "WAITING_APPROVAL");
    assert_eq!(t["metadata"]["sigpact"]["steps"][0]["approval"], "Pending");
    // the gateway cannot approve: only the approver's signed message moves it on
    w.approve("a2a-1", "s1", true);
    w.coord.drive("a2a-1").unwrap();
    let t = wait_state(&a, "a2a-1", "TASK_STATE_COMPLETED");
    assert_eq!(t["metadata"]["sigpact"]["state"], "COMPLETED");
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (1, 1));
}

#[test]
fn a2a_refuses_bad_input() {
    let w = World::new(&[("agentA", true, true)]);
    let a = a2a(&w);
    let env = create_envelope(&w, "a2a-2");
    // flipped byte: signature (or canonical form) fails, nothing is created
    let mut bad = env.clone();
    let i = bad.len() / 2;
    bad[i] ^= 1;
    let (c, _) = a.route("POST", "/message:send", Some("1.0"), None, &msg(&bad));
    assert!(c == 403 || c == 422, "got {c}");
    assert!(w.coord.load("a2a-2").is_err());
    // free text cannot start anything
    let txt = json!({"message": {"messageId": "m", "role": "ROLE_USER", "parts": [{"text": "buy 3 docks", "mediaType": "text/plain"}]}}).to_string();
    let (c, b) = a.route("POST", "/message:send", Some("1.0"), None, txt.as_bytes());
    assert_eq!(c, 400);
    assert_eq!(j(&b)["error"]["details"][0]["reason"], "CONTENT_TYPE_NOT_SUPPORTED");
    assert_eq!(j(&b)["error"]["status"], "INVALID_ARGUMENT");
    assert_eq!(j(&b)["error"]["details"][0]["@type"], "type.googleapis.com/google.rpc.ErrorInfo");
    // a data part with the right words but no raw envelope is not accepted either
    let (c, _) = a.route("POST", "/message:send", Some("1.0"), None, json!({"message": {"parts": [{"data": {"envelope_hex": "00"}, "mediaType": "application/json"}]}}).to_string().as_bytes());
    assert_eq!(c, 400);
    let (c, _) = a.route("POST", "/message:send", Some("1.0"), None, b"not json");
    assert_eq!(c, 400);
    let (c, b) = a.route("POST", "/message:send", Some("1.0"), None, &msg(b"garbage"));
    assert!(c >= 400, "garbage envelope accepted: {}", String::from_utf8_lossy(&b));
    // unknown task, missing/old version, cancel and list unsupported, unknown route
    let (c, b) = a.route("GET", "/tasks/nope", Some("1.0"), None, b"");
    assert_eq!(c, 404);
    assert_eq!(j(&b)["error"]["details"][0]["reason"], "TASK_NOT_FOUND");
    assert_eq!(a.route("GET", "/tasks/nope", None, None, b"").0, 400);
    assert_eq!(a.route("GET", "/tasks/nope", Some("0.3"), None, b"").0, 400);
    assert_eq!(a.route("GET", "/tasks/nope?A2A-Version=1.0", None, None, b"").0, 404); // version via query is honoured
    assert_eq!(a.route("POST", "/tasks/x:cancel", Some("1.0"), None, b"").0, 400);
    assert_eq!(a.route("GET", "/tasks", Some("1.0"), None, b"").0, 200); // empty list
    assert_eq!(a.route("GET", "/other", Some("1.0"), None, b"").0, 404);
}

#[test]
fn a2a_auth_hook_and_real_socket() {
    let w = World::new(&[("agentA", true, true)]);
    let auth: Authorizer = Arc::new(|h: Option<&str>| if h == Some("Bearer ok") { Ok(()) } else { Err(sigpact_core::SigpactError::new("E_UNAUTHENTICATED", "no")) });
    let mut g = a2a(&w);
    g.auth = Some(auth);
    assert!(g.agent_card()["securitySchemes"]["bearerAuth"]["httpAuthSecurityScheme"]["scheme"] == "Bearer");
    let srv = serve_a2a("127.0.0.1:0", g).unwrap();
    let base = format!("http://{}", srv.addr);
    assert_eq!(ureq::get(&format!("{base}/.well-known/agent-card.json")).call().unwrap().status(), 200); // card is public
    match ureq::get(&format!("{base}/tasks/x")).set("A2A-Version", "1.0").call() {
        Err(ureq::Error::Status(401, r)) => assert!(r.into_string().unwrap().contains("UNAUTHENTICATED")),
        o => panic!("{:?}", o.map(|r| r.status())),
    }
    let env = create_envelope(&w, "a2a-3");
    let r = ureq::post(&format!("{base}/message:send")).set("A2A-Version", "1.0").set("Authorization", "Bearer ok").set("Content-Type", "application/a2a+json").send_bytes(&msg(&env)).unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.header("Content-Type"), Some("application/a2a+json"));
    srv.stop();
}

fn mcp(w: &World) -> Mcp {
    Mcp::new(Arc::new(CoordGateway(w.coord.clone())))
}
fn call(m: &Mcp, v: J) -> J {
    serde_json::from_str(&m.handle_line(&v.to_string()).expect("reply")).unwrap()
}
fn meta() -> J {
    json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"}, "io.modelcontextprotocol/clientCapabilities": {}})
}

#[test]
fn mcp_modern_discover_list_call_and_errors() {
    let w = World::new(&[("agentA", true, true)]);
    let m = mcp(&w);
    let d = call(&m, json!({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": meta()}}));
    assert_eq!(d["result"]["resultType"], "complete");
    assert_eq!(d["result"]["supportedVersions"][0], "2026-07-28");
    assert!(d["result"]["capabilities"]["tools"].is_object());
    assert!(d["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"].is_string());
    assert!(d["result"]["ttlMs"].is_u64() && d["result"]["cacheScope"] == "public");
    let l = call(&m, json!({"jsonrpc": "2.0", "id": "x", "method": "tools/list", "params": {"_meta": meta()}}));
    let names: Vec<&str> = l["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["sigpact_submit_signed_message", "sigpact_transaction_status"]); // deterministic
    assert_eq!(l["id"], "x");
    for t in l["result"]["tools"].as_array().unwrap() {
        assert_eq!(t["inputSchema"]["type"], "object");
    }
    assert_eq!(l["result"]["tools"][1]["annotations"]["readOnlyHint"], true);
    assert_eq!(l["result"]["tools"][0]["annotations"]["destructiveHint"], true);
    // status of an unknown transaction is a tool error, not a protocol error
    let s = call(&m, json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "sigpact_transaction_status", "arguments": {"transaction_id": "nope"}, "_meta": meta()}}));
    assert_eq!(s["result"]["isError"], true);
    // relay a create, then read status through MCP
    let env = create_envelope(&w, "mcp-1");
    let r = call(&m, json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "sigpact_submit_signed_message", "arguments": {"envelope_hex": hex::encode(&env)}, "_meta": meta()}}));
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert_eq!(r["result"]["structuredContent"]["accepted"], true);
    let mut state = String::new();
    for _ in 0..200 {
        let s = call(&m, json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "sigpact_transaction_status", "arguments": {"transaction_id": "mcp-1"}, "_meta": meta()}}));
        state = s["result"]["structuredContent"]["state"].as_str().unwrap_or("").into();
        if state == "WAITING_APPROVAL" { break; }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(state, "WAITING_APPROVAL");
    // bad relay: garbage and flipped byte are tool errors and create nothing
    let g = call(&m, json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "sigpact_submit_signed_message", "arguments": {"envelope_hex": "deadbeef"}, "_meta": meta()}}));
    assert_eq!(g["result"]["isError"], true);
    // protocol errors
    let u = call(&m, json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "nope", "arguments": {}, "_meta": meta()}}));
    assert_eq!(u["error"]["code"], -32602);
    let bad_args = call(&m, json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "sigpact_transaction_status", "arguments": {}, "_meta": meta()}}));
    assert_eq!(bad_args["error"]["code"], -32602);
    let v = call(&m, json!({"jsonrpc": "2.0", "id": 8, "method": "tools/list", "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "1900-01-01"}}}));
    assert_eq!(v["error"]["code"], -32022);
    assert_eq!(v["error"]["data"]["requested"], "1900-01-01");
    assert!(v["error"]["data"]["supported"].as_array().unwrap().iter().any(|x| x == "2026-07-28"));
    let nm = call(&m, json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {}}));
    assert_eq!(nm["error"]["code"], -32602); // no _meta, no handshake
    assert_eq!(call(&m, json!({"jsonrpc": "2.0", "id": 10, "method": "bogus/x", "params": {"_meta": meta()}}))["error"]["code"], -32601);
    assert!(m.handle_line(&json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}}).to_string()).is_none());
    assert_eq!(serde_json::from_str::<J>(&m.handle_line("{not json").unwrap()).unwrap()["error"]["code"], -32700);
    assert_eq!(serde_json::from_str::<J>(&m.handle_line("[1]").unwrap()).unwrap()["error"]["code"], -32600);
}

#[test]
fn mcp_legacy_handshake_and_stdio_loop() {
    let w = World::new(&[("agentA", true, true)]);
    let m = mcp(&w);
    let i = call(&m, json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "old", "version": "1"}}}));
    assert_eq!(i["result"]["protocolVersion"], "2025-11-25");
    assert!(i["result"]["serverInfo"]["name"].is_string());
    let l = call(&m, json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    assert_eq!(l["result"]["tools"].as_array().unwrap().len(), 2);
    assert!(l["result"].get("resultType").is_none()); // legacy results stay legacy-shaped
    // stdio framing: one JSON object per line, notifications produce no line, blank lines ignored
    let input = format!("{}\n\n{}\n{}\n", json!({"jsonrpc": "2.0", "method": "notifications/initialized"}), json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}), "oops");
    let mut out = Vec::new();
    serve_mcp_stdio(&m, std::io::Cursor::new(input), &mut out).unwrap();
    let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(serde_json::from_str::<J>(lines[0]).unwrap()["id"], 7);
    assert_eq!(serde_json::from_str::<J>(lines[1]).unwrap()["error"]["code"], -32700);
}

#[test]
fn helpers_roundtrip() {
    for n in 0..40usize {
        let b: Vec<u8> = (0..n as u8).map(|x| x.wrapping_mul(37)).collect();
        assert_eq!(b64_decode(&b64_encode(&b)).unwrap(), b);
    }
    assert_eq!(b64_encode(b"foobar"), "Zm9vYmFy");
    assert!(b64_decode("a").is_none() && b64_decode("!!!!").is_none());
    assert_eq!(a2a_state("WAITING_APPROVAL"), "TASK_STATE_INPUT_REQUIRED");
    assert_eq!(a2a_state("CANCELLED"), "TASK_STATE_CANCELED");
    for s in sigpact_core::state::TxState::ALL {
        assert_ne!(a2a_state(s.as_str()), "TASK_STATE_UNSPECIFIED", "unmapped {}", s.as_str());
    }
}

#[test]
fn mcp_streamable_http_rules() {
    let w = World::new(&[("agentA", true, true)]);
    let h = McpHttp { mcp: mcp(&w), allowed_origins: vec!["https://ok.example".into()], auth: None };
    let body = |m: &str, extra: J| json!({"jsonrpc": "2.0", "id": 1, "method": m, "params": {"_meta": meta(), "name": "sigpact_transaction_status", "arguments": extra}}).to_string().into_bytes();
    let v = Some("2026-07-28");
    let (c, b) = h.handle_post(None, None, v, Some("tools/list"), None, &body("tools/list", json!({})));
    assert_eq!(c, 200);
    assert!(b.unwrap().contains("sigpact_submit_signed_message"));
    // header rules: missing or mismatching headers, bad version, bad origin
    let code = |o: Option<&str>, pv: Option<&str>, m: Option<&str>, n: Option<&str>, bd: &[u8]| {
        let (c, b) = h.handle_post(o, None, pv, m, n, bd);
        (c, b.map(|s| serde_json::from_str::<J>(&s).unwrap()["error"]["code"].as_i64().unwrap_or(0)))
    };
    assert_eq!(code(None, None, Some("tools/list"), None, &body("tools/list", json!({}))), (400, Some(-32020)));
    assert_eq!(code(None, v, None, None, &body("tools/list", json!({}))), (400, Some(-32020)));
    assert_eq!(code(None, v, Some("tools/call"), None, &body("tools/list", json!({}))), (400, Some(-32020)));
    assert_eq!(code(None, v, Some("tools/call"), None, &body("tools/call", json!({"transaction_id": "x"}))), (400, Some(-32020))); // Mcp-Name missing
    assert_eq!(code(None, v, Some("tools/call"), Some("other"), &body("tools/call", json!({"transaction_id": "x"}))), (400, Some(-32020)));
    assert_eq!(code(None, v, Some("tools/call"), Some("sigpact_transaction_status"), &body("tools/call", json!({"transaction_id": "x"}))).0, 200);
    assert_eq!(code(None, Some("1999-01-01"), Some("tools/list"), None, br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1999-01-01"}}}"#), (400, Some(-32022)));
    assert_eq!(code(Some("https://evil.example"), v, Some("tools/list"), None, &body("tools/list", json!({}))).0, 403);
    assert_eq!(code(Some("http://localhost:3000"), v, Some("tools/list"), None, &body("tools/list", json!({}))).0, 200);
    assert_eq!(code(Some("https://ok.example"), v, Some("tools/list"), None, &body("tools/list", json!({}))).0, 200);
    assert_eq!(code(Some("http://localhost.evil.example"), v, Some("tools/list"), None, &body("tools/list", json!({}))).0, 403);
    assert_eq!(code(None, v, Some("bogus/x"), None, &body("bogus/x", json!({}))), (404, Some(-32601)));
    // legacy clients: initialize without any header, then stateless calls with the legacy version header and no _meta
    let (c, b) = h.handle_post(None, None, None, None, None, br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}"#);
    assert_eq!(c, 200);
    assert!(b.unwrap().contains("2025-11-25"));
    let (c, b) = h.handle_post(None, None, Some("2025-11-25"), None, None, br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    assert_eq!(c, 200);
    assert!(b.unwrap().contains("sigpact_transaction_status"));
    assert_eq!(h.handle_post(None, None, Some("2025-11-25"), None, None, br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).0, 202);
    assert_eq!(code(None, v, None, None, b"{nope").0, 400);
    assert_eq!(code(None, v, None, None, b"[1]").0, 400);
    let (c, b) = h.handle_post(None, None, None, None, None, br#"{"jsonrpc":"2.0","method":"notifications/x"}"#);
    assert_eq!((c, b), (202, None));
    // auth hook and a real socket: POST works, GET is 405
    let auth: sigpact_node::net::Authorizer = Arc::new(|a: Option<&str>| if a == Some("Bearer t") { Ok(()) } else { Err(sigpact_core::SigpactError::new("E_UNAUTHENTICATED", "no")) });
    let srv = serve_mcp_http("127.0.0.1:0", McpHttp { mcp: mcp(&w), allowed_origins: vec![], auth: Some(auth) }).unwrap();
    let url = format!("http://{}/mcp", srv.addr);
    match ureq::post(&url).set("MCP-Protocol-Version", "2026-07-28").set("Mcp-Method", "tools/list").send_bytes(&body("tools/list", json!({}))) {
        Err(ureq::Error::Status(401, _)) => {}
        o => panic!("{:?}", o.map(|r| r.status())),
    }
    let r = ureq::post(&url).set("Authorization", "Bearer t").set("MCP-Protocol-Version", "2026-07-28").set("Mcp-Method", "tools/list").send_bytes(&body("tools/list", json!({}))).unwrap();
    assert_eq!(r.status(), 200);
    assert!(matches!(ureq::get(&url).call(), Err(ureq::Error::Status(405, _))));
    srv.stop();
}

#[test]
fn sse_choice() {
    assert!(wants_sse(Some("text/event-stream")));
    assert!(!wants_sse(Some("application/json, text/event-stream")));
    assert!(!wants_sse(Some("*/*")));
    assert!(!wants_sse(None));
    let w = World::new(&[("agentA", true, true)]);
    let srv = serve_mcp_http("127.0.0.1:0", McpHttp { mcp: mcp(&w), allowed_origins: vec![], auth: None }).unwrap();
    let b = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": meta()}}).to_string();
    let r = ureq::post(&format!("http://{}/mcp", srv.addr)).set("Accept", "text/event-stream").set("MCP-Protocol-Version", "2026-07-28").set("Mcp-Method", "tools/list").send_string(&b).unwrap();
    assert_eq!(r.header("Content-Type"), Some("text/event-stream"));
    let t = r.into_string().unwrap();
    assert!(t.starts_with("event: message\ndata: {") && t.ends_with("\n\n") && t.contains("sigpact_transaction_status"));
    srv.stop();
}

#[test]
fn a2a_card_signature_and_signed_cancel() {
    use sigpact_core::identity::{verify_sig, Keypair};
    let w = World::new(&[("agentA", true, true)]);
    let mut g = a2a(&w);
    g.card_key = Some(Arc::new(Keypair::from_seed("ck", [9u8; 32])));
    let card = g.agent_card();
    let sig = &card["signatures"][0];
    let hdr_json: J = serde_json::from_slice(&b64_decode(&sig["protected"].as_str().unwrap().replace('-', "+").replace('_', "/")).unwrap()).unwrap();
    assert_eq!((hdr_json["alg"].as_str(), hdr_json["kid"].as_str(), hdr_json["typ"].as_str()), (Some("EdDSA"), Some("ck"), Some("JOSE")));
    let jwk = g.card_jwk().unwrap();
    assert_eq!(jwk["crv"], "Ed25519");
    let unb = |s: &str| {
        let mut t = s.replace('-', "+").replace('_', "/");
        while t.len() % 4 != 0 { t.push('='); }
        b64_decode(&t).unwrap()
    };
    // rebuild the payload independently: card without signatures and without the empty capabilities object, keys sorted (serde_json maps are sorted)
    let mut p = card.clone();
    p.as_object_mut().unwrap().remove("signatures");
    
    let url = |b: &[u8]| b64_encode(b).replace('+', "-").replace('/', "_").trim_end_matches('=').to_string();
    let input = format!("{}.{}", sig["protected"].as_str().unwrap(), url(p.to_string().as_bytes()));
    verify_sig(&unb(jwk["x"].as_str().unwrap()), input.as_bytes(), &unb(sig["signature"].as_str().unwrap())).unwrap();
    // unsigned gateway: no signatures, key endpoint 404
    assert!(a2a(&w).agent_card().get("signatures").is_none());
    assert_eq!(a2a(&w).route("GET", "/.well-known/sigpact-card-key.json", None, None, b"").0, 404);
    assert_eq!(g.route("GET", "/.well-known/sigpact-card-key.json", None, None, b"").0, 200);

    // cancel: needs the initiator's signed cancel envelope for THIS task
    let a = a2a(&w);
    let env = create_envelope(&w, "c-1");
    assert_eq!(a.route("POST", "/message:send", Some("1.0"), None, &msg(&env)).0, 200);
    let cancel = |tx: &str, mt: MsgType, kp: &sigpact_core::identity::Keypair| {
        let seq = w.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        seal(Draft { kp, tx, mtype: mt, sequence: seq, correlation_id: None, idempotency_key: None, payload: sigpact_core::Value::Null, ttl_ms: 60_000, now: w.clock.now() }).unwrap().1
    };
    let body = |e: &[u8]| json!({"metadata": {"sigpact.envelope": b64_encode(e)}}).to_string().into_bytes();
    assert_eq!(a.route("POST", "/tasks/c-1:cancel", Some("1.0"), None, b"").0, 400);
    // right type but another task id, and wrong message type: both refused before reaching the coordinator
    assert_eq!(a.route("POST", "/tasks/c-1:cancel", Some("1.0"), None, &body(&cancel("other", MsgType::TransactionCancel, &w.init))).0, 400);
    assert_eq!(a.route("POST", "/tasks/c-1:cancel", Some("1.0"), None, &body(&cancel("c-1", MsgType::TransactionStatus, &w.init))).0, 400);
    // signed by someone who is not the initiator: coordinator refuses, task stays alive
    let (c, _) = a.route("POST", "/tasks/c-1:cancel", Some("1.0"), None, &body(&cancel("c-1", MsgType::TransactionCancel, &w.appr)));
    assert!(c == 403 || c == 409, "got {c}");
    assert_ne!(j(&a.route("GET", "/tasks/c-1", Some("1.0"), None, b"").1)["metadata"]["sigpact"]["state"], "CANCELLED");
    // the real initiator cancels
    let (c, b) = a.route("POST", "/tasks/c-1:cancel", Some("1.0"), None, &body(&cancel("c-1", MsgType::TransactionCancel, &w.init)));
    assert_eq!(c, 200, "{}", String::from_utf8_lossy(&b));
    let t = wait_state(&a, "c-1", "TASK_STATE_CANCELED");
    assert_eq!(t["metadata"]["sigpact"]["state"], "CANCELLED");
    // cancelling again: not cancelable
    let (c, b) = a.route("POST", "/tasks/c-1:cancel", Some("1.0"), None, &body(&cancel("c-1", MsgType::TransactionCancel, &w.init)));
    assert!(c == 400 || c == 409 || c == 410, "{c} {}", String::from_utf8_lossy(&b));
}

#[test]
fn a2a_list_and_stream() {
    let w = World::new(&[("agentA", true, true)]);
    let a = Arc::new(a2a(&w));
    for i in 0..5 {
        let env = create_envelope(&w, &format!("l-{i}"));
        assert_eq!(a.route("POST", "/message:send", Some("1.0"), None, &msg(&env)).0, 200);
    }
    let (c, b) = a.route("GET", "/tasks?pageSize=2", Some("1.0"), None, b"");
    let l = j(&b);
    assert_eq!(c, 200);
    assert_eq!((l["tasks"].as_array().unwrap().len(), l["totalSize"].as_u64(), l["nextPageToken"].as_str()), (2, Some(5), Some("l-1")));
    let l2 = j(&a.route("GET", "/tasks?pageSize=2&pageToken=l-1", Some("1.0"), None, b"").1);
    assert_eq!(l2["tasks"][0]["id"], "l-2");
    let l3 = j(&a.route("GET", "/tasks?pageSize=2&pageToken=l-3", Some("1.0"), None, b"").1);
    assert_eq!((l3["tasks"].as_array().unwrap().len(), l3["nextPageToken"].as_str()), (1, Some("")));
    assert_eq!(j(&a.route("GET", "/tasks?contextId=l-2", Some("1.0"), None, b"").1)["totalSize"], 1);
    assert_eq!(j(&a.route("GET", "/tasks?status=TASK_STATE_COMPLETED", Some("1.0"), None, b"").1)["totalSize"], 0);
    assert_eq!(a.route("GET", "/tasks", None, None, b"").0, 400);
    // streaming: message:stream gives SSE, closes at INPUT_REQUIRED; subscribe on an unknown or finished task is refused
    let env = create_envelope(&w, "s-1");
    let out = a.route_ex("POST", "/message:stream", Some("1.0"), None, &msg(&env));
    let st = match out { A2aOut::Sse(s) => s, A2aOut::Plain(c, b) => panic!("{c} {}", String::from_utf8_lossy(&b)) };
    let mut chunks: Vec<String> = vec![];
    a.run_stream(&st, &mut |b: &[u8]| { chunks.push(String::from_utf8_lossy(b).to_string()); true });
    assert!(chunks[0].starts_with("data: {\"task\":"), "{chunks:?}");
    assert!(chunks.last().unwrap().contains("TASK_STATE_INPUT_REQUIRED"), "{chunks:?}");
    assert!(chunks.iter().skip(1).all(|c| c.contains("statusUpdate")));
    // a client that leaves stops the stream
    let st2 = match a.route_ex("GET", "/tasks/s-1:subscribe", Some("1.0"), None, b"") { A2aOut::Sse(s) => s, _ => panic!() };
    let mut n = 0;
    a.run_stream(&st2, &mut |_b: &[u8]| { n += 1; false });
    assert_eq!(n, 1);
    assert!(matches!(a.route_ex("GET", "/tasks/zzz:subscribe", Some("1.0"), None, b""), A2aOut::Plain(404, _)));
    assert!(matches!(a.route_ex("POST", "/tasks/s-1:subscribe", None, None, b""), A2aOut::Plain(400, _))); // version required
    w.approve("s-1", "s1", true);
    w.coord.drive("s-1").unwrap();
    wait_state(&a, "s-1", "TASK_STATE_COMPLETED");
    assert!(matches!(a.route_ex("GET", "/tasks/s-1:subscribe", Some("1.0"), None, b""), A2aOut::Plain(400, _)));
    // free text on the stream endpoint is refused like on message:send
    let txt = json!({"message": {"parts": [{"text": "hi", "mediaType": "text/plain"}]}}).to_string();
    assert!(matches!(a.route_ex("POST", "/message:stream", Some("1.0"), None, txt.as_bytes()), A2aOut::Plain(400, _)));
}

#[test]
fn a2a_jsonrpc_binding() {
    let w = World::new(&[("agentA", true, true)]);
    let a = a2a(&w);
    let rpc = |m: &str, p: J, ver: Option<&str>| -> J {
        match a.jsonrpc(ver, None, json!({"jsonrpc": "2.0", "id": 7, "method": m, "params": p}).to_string().as_bytes()) {
            A2aOut::Plain(200, b) => j(&b),
            _ => panic!("not a plain 200"),
        }
    };
    let env = create_envelope(&w, "r-1");
    let r = rpc("SendMessage", json!({"message": {"messageId": "m", "role": "ROLE_USER", "parts": [{"raw": b64_encode(&env), "mediaType": "application/sigpact+cbor"}]}}), Some("1.0"));
    assert_eq!((r["id"].as_i64(), r["result"]["task"]["id"].as_str()), (Some(7), Some("r-1")));
    assert_eq!(rpc("GetTask", json!({"id": "r-1"}), Some("1.0"))["result"]["id"], "r-1");
    assert_eq!(rpc("GetTask", json!({"id": "nope"}), Some("1.0"))["error"]["code"], -32001);
    assert_eq!(rpc("ListTasks", json!({}), Some("1.0"))["result"]["totalSize"], 1);
    assert_eq!(rpc("CancelTask", json!({"id": "r-1"}), Some("1.0"))["error"]["code"], -32004);
    assert_eq!(rpc("Bogus", json!({}), Some("1.0"))["error"]["code"], -32601);
    assert_eq!(rpc("GetTask", json!({"id": "r-1"}), None)["error"]["code"], -32009);
    assert_eq!(rpc("SendMessage", json!({"message": {"parts": [{"text": "x"}]}}), Some("1.0"))["error"]["code"], -32005);
    assert!(matches!(a.jsonrpc(Some("1.0"), None, b"{nope"), A2aOut::Plain(200, ref b) if j(b)["error"]["code"] == -32700));
    // streaming via JSON-RPC wraps each event
    let s = match a.jsonrpc(Some("1.0"), None, json!({"jsonrpc": "2.0", "id": "x", "method": "SubscribeToTask", "params": {"id": "r-1"}}).to_string().as_bytes()) {
        A2aOut::Sse(s) => s,
        _ => panic!(),
    };
    let mut ev = vec![];
    a.run_stream(&s, &mut |b: &[u8]| { ev.push(String::from_utf8_lossy(b).to_string()); true });
    assert!(ev[0].starts_with("data: {\"id\":\"x\",\"jsonrpc\":\"2.0\",\"result\":{\"task\""), "{ev:?}");
    // route_ex dispatches POST /jsonrpc; the plain router does not know it
    assert!(matches!(a.route_ex("POST", "/jsonrpc", Some("1.0"), None, b"{}"), A2aOut::Plain(200, _)));
    assert_eq!(a.route("POST", "/jsonrpc", Some("1.0"), None, b"{}").0, 404);
}
