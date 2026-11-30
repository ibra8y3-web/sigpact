#![allow(dead_code)]
use sigpact_core::canon::*;
use sigpact_core::identity::*;
use sigpact_core::model::*;
use sigpact_core::wire::*;
use sigpact_core::Value;
use sigpact_node::coordinator::*;
use sigpact_node::executor::*;
use sigpact_node::net::*;
use sigpact_node::participant::*;
use sigpact_node::store::Store;
use std::collections::HashMap;
use std::sync::Arc;

pub struct TestExec(pub Arc<LedgerProvider>);
impl Executor for TestExec {
    fn supports(&self, op: &str) -> bool {
        op.starts_with("ledger.")
    }
    fn execute(&self, r: &ExecRequest) -> Result<ExecOutput, ExecError> {
        if r.op == "ledger.fail" {
            return Err(err("provider refused", false, false));
        }
        self.0.execute(r)
    }
    fn reconcile(&self, k: &str, op: &str) -> Reconcile {
        self.0.reconcile(k, op)
    }
    fn compensate(&self, r: &CompRequest) -> Result<(), ExecError> {
        self.0.compensate(r)
    }
}
pub struct Node {
    pub p: Arc<Participant>,
    pub ledger: Arc<LedgerProvider>,
    pub server: Option<ServerHandle>,
    pub addr: String,
    pub kp: Keypair,
    pub db: String,
}
pub struct World {
    pub dir: std::path::PathBuf,
    pub init: Keypair,
    pub appr: Keypair,
    pub coord: Arc<Coordinator>,
    pub coord_server: Option<ServerHandle>,
    pub nodes: HashMap<String, Node>,
    pub clock: Clock,
    pub seq: std::sync::atomic::AtomicU64,
    pub coord_kp: Keypair,
    pub tls: bool,
}
/// Self-signed certificate for 127.0.0.1 / localhost, generated once per test process and trusted by the client.
pub fn tls_pair() -> (Vec<u8>, Vec<u8>) {
    static P: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string(), "localhost".to_string()]).unwrap();
        let cert = ck.cert.pem().into_bytes();
        trust_root_pem(&cert);
        (cert, ck.key_pair.serialize_pem().into_bytes())
    })
    .clone()
}
pub fn serve_world(tls: bool, addr: &str, h: Handler) -> ServerHandle {
    if tls {
        let (c, k) = tls_pair();
        serve_tls(addr, h, c, k).unwrap()
    } else {
        serve(addr, h).unwrap()
    }
}
pub fn s(x: &str) -> Value {
    Value::Text(x.into())
}
pub fn map(p: Vec<(&str, Value)>) -> Value {
    Value::Map(p.into_iter().map(|(k, v)| (Value::Text(k.into()), v)).collect())
}
fn start_node(w: &mut World, id: &str, idempotent: bool, status: bool, addr: &str, reuse: Option<&Node>) -> Node {
    let dir = w.dir.clone();
    let db = dir.join(format!("{}.sqlite", id)).to_string_lossy().to_string();
    let ledger = match reuse {
        Some(n) => n.ledger.clone(),
        None => Arc::new(LedgerProvider::open(&dir.join(format!("{}-ledger.sqlite", id)).to_string_lossy(), &format!("{}-provider", id), idempotent, status)),
    };
    let kp = match reuse {
        Some(n) => n.kp.clone(),
        None => Keypair::generate(id),
    };
    let mut ti = Keyring::default();
    ti.add("initiator", w.init.public());
    let mut tc = Keyring::default();
    tc.add("coord", w.coord_kp.public());
    let cfg = ParticipantConfig { id: id.into(), org: format!("org-{}", id), trusted_initiators: ti, trusted_coordinators: tc, max_amount: Some(1000), reject_ops: vec![] };
    let p = Arc::new(Participant::new(cfg, kp.clone(), Store::open(&db).unwrap(), Arc::new(TestExec(ledger.clone())), w.clock.clone()));
    let p2 = p.clone();
    let server = serve_world(w.tls, addr, Arc::new(move |b: &[u8]| p2.handle(b)));
    let addr = format!("{}://{}", if w.tls { "https" } else { "http" }, server.addr);
    Node { p, ledger, server: Some(server), addr, kp, db }
}
impl World {
    pub fn new(ids: &[(&str, bool, bool)]) -> World {
        World::new_with(ids, false)
    }
    pub fn new_with(ids: &[(&str, bool, bool)], tls: bool) -> World {
        let dir = std::env::temp_dir().join(random_id("sigpact-test"));
        std::fs::create_dir_all(&dir).unwrap();
        let init = Keypair::generate("initiator");
        let appr = Keypair::generate("approver");
        let coord_kp = Keypair::generate("coord");
        let clock = Clock::default();
        let dummy = Arc::new(Coordinator::new(CoordConfig { id: "x".into(), endpoints: HashMap::new(), trusted_initiators: Keyring::default(), trusted_approvers: Keyring::default(), lease_ms: 1, call_timeout_ms: 1 }, Keypair::generate("x"), Store::open(":memory:").unwrap(), clock.clone()));
        let mut w = World { dir, init, appr, coord: Arc::try_unwrap(dummy).ok().unwrap_or_else(|| panic!()).into(), coord_server: None, nodes: HashMap::new(), clock, seq: 1.into(), coord_kp, tls };
        for (id, idem, st) in ids {
            let n = start_node(&mut w, id, *idem, *st, "127.0.0.1:0", None);
            w.nodes.insert(id.to_string(), n);
        }
        w.boot_coordinator();
        w
    }
    pub fn boot_coordinator(&mut self) {
        if let Some(sv) = self.coord_server.take() {
            sv.stop();
        }
        let mut ti = Keyring::default();
        ti.add("initiator", self.init.public());
        let mut ta = Keyring::default();
        ta.add("approver", self.appr.public());
        let endpoints = self.nodes.iter().map(|(k, n)| (k.clone(), n.addr.clone())).collect();
        let c = Coordinator::new(CoordConfig { id: "coord".into(), endpoints, trusted_initiators: ti, trusted_approvers: ta, lease_ms: 60_000, call_timeout_ms: 1500 }, self.coord_kp.clone(), Store::open(&self.dir.join("coord.sqlite").to_string_lossy()).unwrap(), self.clock.clone());
        self.coord_server = Some(serve_world(self.tls, "127.0.0.1:0", c.http_handler()));
        self.coord = c;
    }
    pub fn restart_node(&mut self, id: &str) {
        let old = self.nodes.remove(id).unwrap();
        let addr = old.addr.trim_start_matches("http://").trim_start_matches("https://").to_string();
        if let Some(sv) = &old.server {
            let _ = sv;
        }
        let mut old = old;
        if let Some(sv) = old.server.take() {
            sv.stop();
        }
        let n = start_node(self, id, true, true, &addr, Some(&old));
        self.nodes.insert(id.into(), n);
    }
    pub fn stop_node(&mut self, id: &str) {
        if let Some(sv) = self.nodes.get_mut(id).unwrap().server.take() {
            sv.stop();
        }
    }
    pub fn party(&self, id: &str, kp: &Keypair) -> PartyRef {
        PartyRef { id: id.into(), org: format!("org-{}", id), pubkey: kp.public() }
    }
    pub fn contract(&self, txid: &str, plan: &Plan, ops: &[&str], req: Vec<ApprovalRule>, ttl_ms: u64) -> Contract {
        Contract {
            transaction_id: txid.into(),
            version: 1,
            objective: "test".into(),
            initiator: self.party("initiator", &self.init),
            coordinator: self.party("coord", &self.coord_kp),
            approvers: vec![self.party("approver", &self.appr)],
            participants: self.nodes.iter().map(|(k, n)| self.party(k, &n.kp)).collect(),
            permitted_operations: ops.iter().map(|x| x.to_string()).collect(),
            responsibilities: Default::default(),
            approval_requirements: req,
            max_amount: Some(500),
            approval_ttl_ms: 60_000,
            expires_at: self.clock.now() + ttl_ms,
            retry: RetryPolicy { max_attempts: 3 },
            compensation_policy: "saga-reverse".into(),
            data_constraints: vec![],
            completion: "all_required_steps_succeeded".into(),
            transferable: false,
            plan_hash: plan.hash().unwrap(),
        }
    }
    pub fn send(&self, kp: &Keypair, to: &str, tx: &str, mt: MsgType, payload: Value) -> Result<Envelope, NetError> {
        let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (_, bytes) = seal(Draft { kp, tx, mtype: mt, sequence: seq, correlation_id: None, idempotency_key: None, payload, ttl_ms: 60_000, now: self.clock.now() }).unwrap();
        let body = post(to, &bytes, 3000)?;
        let mut ring = Keyring::default();
        ring.add("coord", self.coord_kp.public());
        for (k, n) in &self.nodes {
            ring.add(k, n.kp.public());
        }
        Ok(open(&body, &|id| ring.get(id).cloned(), 0).unwrap())
    }
    pub fn coord_url(&self) -> String {
        format!("{}://{}", if self.tls { "https" } else { "http" }, self.coord_server.as_ref().unwrap().addr)
    }
    pub fn create(&self, tx: &str, c: Contract, plan: Plan) -> Vec<u8> {
        let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (_, bytes) = seal(Draft { kp: &self.init, tx, mtype: MsgType::TransactionCreate, sequence: seq, correlation_id: None, idempotency_key: None, payload: to_value(&CreatePayload { contract: c, plan }).unwrap(), ttl_ms: 60_000, now: self.clock.now() }).unwrap();
        let direct = self.coord.handle(&bytes);
        match direct {
            Reply::Bytes(_) => {}
            Reply::Error(e) => panic!("create failed: {}", e),
            _ => panic!(),
        }
        bytes
    }
    pub fn approve(&self, tx: &str, step: &str, grant: bool) {
        let c = self.coord.load(tx).unwrap();
        let st = c.steps.iter().find(|x| x.spec.step_id == step).unwrap();
        let req = st.approval.as_ref().expect("pending approval").request.clone();
        let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (mt, payload) = if grant {
            (MsgType::ApprovalGrant, to_value(&ApprovalGrant { approval_id: req.approval_id.clone(), step_id: step.into(), op_hash: req.op_hash.clone(), contract_hash: req.contract_hash.clone(), valid_until: self.clock.now() + 30_000 }).unwrap())
        } else {
            (MsgType::ApprovalDeny, map(vec![("approval_id", s(&req.approval_id))]))
        };
        let (_, b) = seal(Draft { kp: &self.appr, tx, mtype: mt, sequence: seq, correlation_id: None, idempotency_key: None, payload, ttl_ms: 60_000, now: self.clock.now() }).unwrap();
        match self.coord.handle(&b) {
            Reply::Bytes(_) => {}
            Reply::Error(e) => panic!("approval failed: {}", e),
            _ => panic!(),
        }
    }
    pub fn bundle(&self, tx: &str) -> sigpact_core::evidence::Bundle {
        let mut others = std::collections::BTreeMap::new();
        for (k, n) in &self.nodes {
            others.insert(k.clone(), n.p.events(tx).unwrap());
        }
        self.coord.bundle(tx, others).unwrap()
    }
    pub fn verify(&self, tx: &str) -> sigpact_core::evidence::Report {
        let mut trust = Keyring::default();
        trust.add("initiator", self.init.public());
        trust.add("coord", self.coord_kp.public());
        trust.add("approver", self.appr.public());
        for (k, n) in &self.nodes {
            trust.add(k, n.kp.public());
        }
        sigpact_core::evidence::verify_bundle(&self.bundle(tx), Some(&trust))
    }
}
pub fn step(id: &str, who: &str, op: &str, deps: &[&str], effect: Effect, comp: bool, amount: Option<u64>) -> StepSpec {
    StepSpec {
        step_id: id.into(),
        participant_id: who.into(),
        operation_type: op.into(),
        input: map(vec![("item", s(id))]),
        deps: deps.iter().map(|d| d.to_string()).collect(),
        effect,
        compensation: if comp { Some(CompSpec { operation_type: "ledger.cancel".into(), input: Value::Null }) } else { None },
        amount,
        deadline_ms: 700,
        optional: false,
        gate: None,
    }
}
pub fn mkplan(steps: Vec<StepSpec>) -> Plan {
    Plan { steps }
}
pub const OPS: &[&str] = &["ledger.reserve", "ledger.read", "ledger.fail", "ledger.charge", "ledger.cancel"];
