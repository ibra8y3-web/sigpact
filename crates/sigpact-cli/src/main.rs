//! `sigpact demo-ai [out.cbor]`  : run a three-organisation transaction with two real LLM agents.
//! `sigpact verify bundle.cbor`  : independent evidence verification.
use sigpact_core::canon::*;
use sigpact_core::evidence::*;
use sigpact_core::identity::*;
use sigpact_core::model::*;
use sigpact_core::wire::*;
use sigpact_core::Value;
use sigpact_node::coordinator::*;
use sigpact_node::executor::*;
use sigpact_node::llm::LlmExecutor;
use sigpact_node::net::*;
use sigpact_node::participant::*;
use sigpact_node::store::Store;
use std::collections::HashMap;
use std::sync::Arc;

fn t(s: &str) -> Value {
    Value::Text(s.into())
}
fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("verify") => {
            let bytes = std::fs::read(&args[2])?;
            let v: Value = ciborium::from_reader(&bytes[..])?;
            let b: Bundle = from_value(&v)?;
            let r = verify_bundle(&b, None);
            for (n, ok, d) in &r.checks {
                println!("[{}] {} {}", if *ok { "PASS" } else { "FAIL" }, n, d);
            }
            println!("RESULT: {} (keys taken from the signed contract; pin keys with a trust file for stronger guarantees)", if r.ok { "VERIFIED" } else { "NOT VERIFIED" });
            std::process::exit(if r.ok { 0 } else { 1 });
        }
        // Cross-language interop helpers (used by sdk/ tests): all values hex on the command line.
        Some("interop-seal") => {
            let seed: [u8; 32] = hex::decode(&args[2])?.try_into().map_err(|_| anyhow::anyhow!("seed must be 32 bytes"))?;
            let kp = Keypair::from_seed(&args[3], seed);
            let now: u64 = args[4].parse()?;
            let mt = MsgType::parse(&args[5]).ok_or_else(|| anyhow::anyhow!("bad type"))?;
            let ints = [0i64, 23, 24, 255, 256, 65535, 65536, 4294967295, 4294967296, -1, -24, -25, -256, -257, -65537];
            let payload = Value::Map(vec![
                (t("text"), t("h\u{e9}llo \u{4e16}\u{754c}")),
                (t("bytes"), Value::Bytes(vec![0, 1, 2, 255])),
                (t("list"), Value::Array(vec![Value::Bool(true), Value::Null, Value::Integer(7.into())])),
                (t("ints"), Value::Array(ints.iter().map(|i| Value::Integer((*i).into())).collect())),
                (t("nested"), Value::Map(vec![(t("zz"), t("last")), (t("a"), t("first")), (t("bb"), Value::Array(vec![]))])),
            ]);
            let (_, bytes) = seal(Draft { kp: &kp, tx: "tx-interop", mtype: mt, sequence: 5, correlation_id: None, idempotency_key: Some("idem-1".into()), payload, ttl_ms: 600_000, now })?;
            println!("{}", hex::encode(bytes));
            Ok(())
        }
        Some("interop-open") => {
            let key = hex::decode(&args[2])?;
            let bytes = hex::decode(&args[3])?;
            let now: u64 = args[4].parse()?;
            match open(&bytes, &|_id| Some(key.clone()), now) {
                Ok(e) => println!("OK {} {} {}", e.message_type, e.participant_id, hex::encode(canonical_value_bytes(&e.payload)?)),
                Err(e) => println!("ERR {}", e.code),
            }
            Ok(())
        }
        // `interop-serve SECONDS`: plain-HTTP echo node for SDK client tests. Empty body -> protocol error E_BAD_STATE (409).
        Some("interop-serve") => {
            let secs: u64 = args[2].parse()?;
            let h: Handler = Arc::new(|b: &[u8]| if b.is_empty() { Reply::Error(sigpact_core::SigpactError::new("E_BAD_STATE", "empty")) } else { Reply::Bytes(b.to_vec()) });
            let sv = serve("127.0.0.1:0", h)?;
            println!("{}", sv.addr);
            use std::io::Write;
            std::io::stdout().flush()?;
            std::thread::sleep(std::time::Duration::from_secs(secs));
            sv.stop();
            Ok(())
        }
        Some("interop-cose-wrap") => {
            let seed: [u8; 32] = hex::decode(&args[2])?.try_into().map_err(|_| anyhow::anyhow!("seed must be 32 bytes"))?;
            let kp = Keypair::from_seed(&args[3], seed);
            println!("{}", hex::encode(sigpact_core::cose::wrap(&kp, &hex::decode(&args[4])?, b"")));
            Ok(())
        }
        Some("interop-cose-unwrap") => {
            let key = hex::decode(&args[2])?;
            match sigpact_core::cose::unwrap(&hex::decode(&args[3])?, b"", &|_k| Some(key.clone())) {
                Ok((kid, p)) => println!("OK {} {}", String::from_utf8_lossy(&kid), hex::encode(p)),
                Err(e) => println!("ERR {}", e.code),
            }
            Ok(())
        }
        Some("interop-canon") => {
            let bytes = hex::decode(&args[2])?;
            match decode_limited(&bytes) {
                Ok(_) => println!("OK"),
                Err(e) => println!("ERR {}", e.code),
            }
            Ok(())
        }
        Some("demo-ai") => demo(args.get(2).cloned().unwrap_or("/tmp/sigpact-demo-bundle.cbor".into())),
        _ => {
            println!("usage: sigpact demo-ai [bundle.cbor] | sigpact verify bundle.cbor");
            Ok(())
        }
    }
}
fn demo(out: String) -> anyhow::Result<()> {
    let dir = std::path::PathBuf::from(std::env::var("SIGPACT_DEMO_DIR").unwrap_or_else(|_| "/tmp/sigpact-demo-persist".into()));
    std::fs::create_dir_all(&dir)?;
    let clock = Clock::default();
    // keys derived from fixed demo seeds so the demo can be resumed after being killed (demo only, never do this for real keys)
    let seed = |n: &str| -> [u8; 32] { sha256(n.as_bytes()).try_into().unwrap() };
    let init = Keypair::from_seed("initiator", seed("demo-initiator"));
    let appr = Keypair::from_seed("human-approver", seed("demo-approver"));
    let ckp = Keypair::from_seed("coord", seed("demo-coord"));
    let kps: HashMap<&str, Keypair> = ["planner-agent", "reviewer-agent", "merchant"].iter().map(|n| (*n, Keypair::from_seed(n, seed(&format!("demo-{}", n))))).collect();
    let mut ti = Keyring::default();
    ti.add("initiator", init.public());
    let mut tc = Keyring::default();
    tc.add("coord", ckp.public());
    let ledger = Arc::new(LedgerProvider::open(&dir.join("merchant-ledger.sqlite").to_string_lossy(), "merchant-provider", true, true));
    let llm_planner = Arc::new(LlmExecutor::pollinations("openai"));
    // Optional second vendor for the reviewer: SIGPACT_LLM2_URL (full /chat/completions URL), SIGPACT_LLM2_KEY, SIGPACT_LLM2_MODEL.
    let llm_reviewer = Arc::new(match (std::env::var("SIGPACT_LLM2_URL"), std::env::var("SIGPACT_LLM2_KEY"), std::env::var("SIGPACT_LLM2_MODEL")) {
        (Ok(u), Ok(k), Ok(m)) => LlmExecutor::openai_compatible(&u, &k, &m),
        _ => LlmExecutor::pollinations("openai"),
    });
    let mut nodes: Vec<(String, Arc<Participant>, ServerHandle)> = vec![];
    let execs: Vec<(&str, Arc<dyn Executor>)> = vec![("planner-agent", llm_planner.clone()), ("reviewer-agent", llm_reviewer.clone()), ("merchant", ledger.clone())];
    let mut endpoints = HashMap::new();
    for (id, ex) in execs {
        let cfg = ParticipantConfig { id: id.into(), org: format!("org-{}", id), trusted_initiators: ti.clone(), trusted_coordinators: tc.clone(), max_amount: Some(1000), reject_ops: vec![] };
        let p = Arc::new(Participant::new(cfg, kps[id].clone(), Store::open(&dir.join(format!("{}.sqlite", id)).to_string_lossy())?, ex, clock.clone()));
        let p2 = p.clone();
        let sv = serve("127.0.0.1:0", Arc::new(move |b: &[u8]| p2.handle(b)))?;
        endpoints.insert(id.to_string(), format!("http://{}", sv.addr));
        nodes.push((id.into(), p, sv));
    }
    let mut ta = Keyring::default();
    ta.add("human-approver", appr.public());
    let coord = Coordinator::new(CoordConfig { id: "coord".into(), endpoints, trusted_initiators: ti, trusted_approvers: ta, lease_ms: 3_600_000, call_timeout_ms: 5000 }, ckp.clone(), Store::open(&dir.join("coord.sqlite").to_string_lossy())?, clock.clone());
    let party = |id: &str, kp: &Keypair| PartyRef { id: id.into(), org: format!("org-{}", id), pubkey: kp.public() };
    let mk = |id: &str, who: &str, op: &str, input: Value, deps: &[&str], effect: Effect, comp: bool, amount: Option<u64>, deadline: u64, gate: Option<Gate>| StepSpec {
        step_id: id.into(), participant_id: who.into(), operation_type: op.into(), input, deps: deps.iter().map(|d| d.to_string()).collect(), effect,
        compensation: if comp { Some(CompSpec { operation_type: "ledger.cancel".into(), input: Value::Null }) } else { None }, amount, deadline_ms: deadline, optional: false, gate,
    };
    let plan = Plan { steps: vec![
        mk("plan", "planner-agent", "agent.plan", json_to_value(&serde_json::json!({"request": &std::env::var("SIGPACT_DEMO_REQUEST").unwrap_or("Buy 3 USB-C docking stations for the design team, budget about 150 USD".into())})), &[], Effect::ReadOnly, false, None, 200_000, None),
        mk("review", "reviewer-agent", "agent.review", Value::Map(vec![]), &["plan"], Effect::ReadOnly, false, None, 200_000, None),
        mk("order", "merchant", "ledger.reserve", json_to_value(&serde_json::json!({"item": "usb-c docks", "quantity": 3})), &["plan", "review"], Effect::Reversible, true, Some(150), 10_000, Some(Gate { step_id: "review".into(), pointer: "/approve".into(), equals: Value::Bool(true) })),
    ]};
    let txid_s = std::env::var("SIGPACT_DEMO_TX").unwrap_or("tx-ai-demo-1".into());
    let txid = txid_s.as_str();
    let contract = Contract {
        transaction_id: txid.into(), version: 1, objective: "AI purchase: planner proposes, reviewer gates, human approves, merchant executes".into(),
        initiator: party("initiator", &init), coordinator: party("coord", &ckp), approvers: vec![party("human-approver", &appr)],
        participants: kps.iter().map(|(k, v)| party(k, v)).collect(),
        permitted_operations: vec!["agent.plan".into(), "agent.review".into(), "ledger.reserve".into(), "ledger.cancel".into()],
        responsibilities: Default::default(), approval_requirements: vec![ApprovalRule { operation: "ledger.reserve".into(), min_amount: Some(100) }],
        max_amount: Some(200), approval_ttl_ms: 600_000, expires_at: clock.now() + 3_600_000, retry: RetryPolicy { max_attempts: 4 },
        compensation_policy: "saga-reverse".into(), data_constraints: vec![], completion: "all_required_steps_succeeded".into(), transferable: false, plan_hash: plan.hash()?,
    };
    let (_, create) = seal(Draft { kp: &init, tx: txid, mtype: MsgType::TransactionCreate, sequence: 1, correlation_id: None, idempotency_key: None, payload: to_value(&CreatePayload { contract, plan })?, ttl_ms: 600_000, now: clock.now() })?;
    if coord.load(txid).is_ok() {
        println!("resuming existing transaction from SQLite state");
    } else {
        match coord.handle(&create) {
            Reply::Bytes(_) => {}
            Reply::Error(e) => anyhow::bail!("create failed: {e}"),
            _ => unreachable!(),
        }
    }
    println!("transaction created; driving (LLM calls are slow on the free tier)...");
    let mut seq = sigpact_core::canon::now_ms() % 1_000_000_000;
    loop {
        let st = coord.drive(txid)?;
        println!("state: {}", st.as_str());
        if st == sigpact_core::state::TxState::WaitingApproval {
            let c = coord.load(txid)?;
            let req = c.steps.iter().find_map(|s| s.approval.as_ref().filter(|a| a.status == "Pending")).unwrap().request.clone();
            println!("approval request: op={} amount={:?} input={}", req.operation, req.amount, value_to_json(&req.input_summary));
            println!("SIMULATED HUMAN: approver key auto-grants (no real human in this demo)");
            seq += 1;
            let g = ApprovalGrant { approval_id: req.approval_id.clone(), step_id: req.step_id.clone(), op_hash: req.op_hash.clone(), contract_hash: req.contract_hash.clone(), valid_until: clock.now() + 300_000 };
            let (_, b) = seal(Draft { kp: &appr, tx: txid, mtype: MsgType::ApprovalGrant, sequence: seq, correlation_id: None, idempotency_key: None, payload: to_value(&g)?, ttl_ms: 300_000, now: clock.now() })?;
            if let Reply::Error(e) = coord.handle(&b) {
                anyhow::bail!("grant refused: {e}");
            }
            continue;
        }
        if st.is_terminal() || st == sigpact_core::state::TxState::ManualIntervention {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let c = coord.load(txid)?;
    for s in &c.steps {
        println!("step {:<7} state={:<10} output={}", s.spec.step_id, s.state, s.output.as_ref().map(|o| value_to_json(o).to_string()).unwrap_or_default());
    }
    println!("provider effects (live,total): {:?}", ledger.effect_count());
    for (name, e) in [("planner", &llm_planner), ("reviewer", &llm_reviewer)] {
        for l in e.log.lock().unwrap().iter() {
            println!("raw {} LLM reply: {}", name, l.replace('\n', " "));
        }
    }
    let mut others = std::collections::BTreeMap::new();
    for (id, p, _) in &nodes {
        others.insert(id.clone(), p.events(txid)?);
    }
    let b = coord.bundle(txid, others)?;
    std::fs::write(&out, canonical_bytes(&b)?)?;
    let mut trust = Keyring::default();
    trust.add("initiator", init.public());
    trust.add("coord", ckp.public());
    trust.add("human-approver", appr.public());
    for (k, v) in &kps {
        trust.add(k, v.public());
    }
    let r = verify_bundle(&b, Some(&trust));
    for (n, ok, d) in &r.checks {
        println!("[{}] {} {}", if *ok { "PASS" } else { "FAIL" }, n, d);
    }
    println!("final state: {}  evidence verified: {}  bundle: {}", c.state.as_str(), r.ok, out);
    Ok(())
}
