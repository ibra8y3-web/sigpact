//! Interop server for testing the adapters with third-party clients. Not part of the library.
//! usage: interop a2a PORT OUTDIR | interop mcp OUTDIR
//! Writes OUTDIR/create_{1,2}.hex (signed create envelopes needing approval) and serves until OUTDIR/stop exists (a2a).
#[path = "../tests/support.rs"]
mod support;
use sigpact_core::canon::*;
use sigpact_core::model::*;
use sigpact_core::wire::*;
use sigpact_node::adapters::*;
use std::sync::Arc;
use support::*;

fn env(w: &World, tx: &str) -> Vec<u8> {
    let plan = mkplan(vec![step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(150))]);
    let rule = vec![ApprovalRule { operation: "ledger.reserve".into(), min_amount: Some(100) }];
    let c = w.contract(tx, &plan, OPS, rule, 600_000);
    let seq = w.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    seal(Draft { kp: &w.init, tx, mtype: MsgType::TransactionCreate, sequence: seq, correlation_id: None, idempotency_key: None, payload: to_value(&CreatePayload { contract: c, plan }).unwrap(), ttl_ms: 600_000, now: w.clock.now() }).unwrap().1
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let w = World::new(&[("agentA", true, true)]);
    let gw = Arc::new(CoordGateway(w.coord.clone()));
    if a[1] == "mcphttp" {
        let (port, out) = (&a[2], &a[3]);
        for i in 1..=2 {
            std::fs::write(format!("{out}/create_{i}.hex"), hex::encode(env(&w, &format!("interop-{i}")))).unwrap();
        }
        let h = serve_mcp_http(&format!("127.0.0.1:{port}"), McpHttp { mcp: Mcp::new(gw), allowed_origins: vec![], auth: None }).unwrap();
        std::fs::write(format!("{out}/ready"), "1").unwrap();
        while !std::path::Path::new(&format!("{out}/stop")).exists() {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        h.stop();
    } else if a[1] == "mcp" {
        let out = &a[2];
        for i in 1..=2 {
            std::fs::write(format!("{out}/create_{i}.hex"), hex::encode(env(&w, &format!("interop-{i}")))).unwrap();
        }
        let m = Mcp::new(gw);
        serve_mcp_stdio(&m, std::io::stdin().lock(), std::io::stdout()).unwrap();
    } else {
        let tls = a[1] == "a2atls";
        let (port, out) = (&a[2], &a[3]);
        {
            let tx = "interop-3";
            std::fs::write(format!("{out}/create_3.b64"), b64_encode(&env(&w, tx))).unwrap();
            let seq = w.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let c = seal(Draft { kp: &w.init, tx, mtype: MsgType::TransactionCancel, sequence: seq, correlation_id: None, idempotency_key: None, payload: sigpact_core::Value::Null, ttl_ms: 600_000, now: w.clock.now() }).unwrap().1;
            std::fs::write(format!("{out}/cancel_3.b64"), b64_encode(&c)).unwrap();
            let tx = "interop-4";
            let seq = w.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let c = seal(Draft { kp: &w.init, tx, mtype: MsgType::TransactionCancel, sequence: seq, correlation_id: None, idempotency_key: None, payload: sigpact_core::Value::Null, ttl_ms: 600_000, now: w.clock.now() }).unwrap().1;
            std::fs::write(format!("{out}/cancel_4.b64"), b64_encode(&c)).unwrap();
        }
        for i in 1..=2 {
            std::fs::write(format!("{out}/create_{i}.b64"), b64_encode(&env(&w, &format!("interop-{i}")))).unwrap();
        }
        let scheme = if tls { "https" } else { "http" };
        let a2a = A2a { gw, base_url: format!("{scheme}://localhost:{port}"), auth: None, card_key: Some(Arc::new(sigpact_core::identity::Keypair::from_seed("card-key-1", [7u8; 32]))) };
        let h = if tls {
            let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
            std::fs::write(format!("{out}/cert.pem"), ck.cert.pem()).unwrap();
            serve_a2a_tls(&format!("127.0.0.1:{port}"), a2a, sigpact_node::net::TlsServerOptions { cert_pem: ck.cert.pem().into_bytes(), key_pem: ck.key_pair.serialize_pem().into_bytes(), client_ca_pem: None, auth: None }).unwrap()
        } else {
            serve_a2a(&format!("127.0.0.1:{port}"), a2a).unwrap()
        };
        std::fs::write(format!("{out}/ready"), "1").unwrap();
        while !std::path::Path::new(&format!("{out}/stop")).exists() {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if let Ok(s) = std::fs::read_to_string(format!("{out}/approve")) {
                let _ = std::fs::remove_file(format!("{out}/approve"));
                // the client may ask before the transaction has reached WAITING_APPROVAL: retry for a few seconds
                for _ in 0..80 {
                    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.approve(s.trim(), "s1", true))).is_ok();
                    if ok {
                        break;
                    }
                    let _ = w.coord.drive(s.trim());
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                let _ = w.coord.drive(s.trim());
            }
        }
        h.stop();
    }
}
