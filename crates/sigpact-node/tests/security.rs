mod support;
use sigpact_core::canon::*;
use sigpact_core::error::*;
use sigpact_core::identity::*;
use sigpact_core::model::*;
use sigpact_core::wire::*;
use sigpact_core::Value;
use sigpact_node::net::Reply;
use support::*;

fn setup(tx: &str) -> (World, Vec<u8>, Plan) {
    let w = World::new(&[("agentA", true, true)]);
    let plan = mkplan(vec![step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(50))]);
    let c = w.contract(tx, &plan, OPS, vec![], 60_000);
    let create = w.create(tx, c, plan.clone());
    (w, create, plan)
}
fn seal_as(kp: &Keypair, tx: &str, mt: MsgType, seq: u64, payload: Value, now: u64, ttl: u64) -> Vec<u8> {
    seal(Draft { kp, tx, mtype: mt, sequence: seq, correlation_id: None, idempotency_key: None, payload, ttl_ms: ttl, now }).unwrap().1
}
fn code(r: Reply) -> String {
    match r {
        Reply::Error(e) => e.code.to_string(),
        Reply::Bytes(_) => "OK".into(),
        Reply::Hang(_) => "HANG".into(),
    }
}
#[test]
fn forged_unknown_replayed_expired_and_wrong_role() {
    let (w, create, _) = setup("sec1");
    let a = &w.nodes["agentA"];
    let now = w.clock.now();
    let pr = |seq| seal_as(&w.coord_kp, "sec1", MsgType::TransactionPropose, seq, map(vec![("create_envelope", Value::Bytes(create.clone())), ("lease_expiration", Value::Integer((now + 60_000).into()))]), now, 60_000);
    // forged: attacker key claiming to be the coordinator
    let attacker = Keypair::from_seed("coord", [9u8; 32]);
    let forged = seal_as(&attacker, "sec1", MsgType::TransactionPropose, 1, Value::Null, now, 60_000);
    assert_eq!(code(a.p.handle(&forged).into_reply()), E_BAD_SIGNATURE);
    // unknown sender
    let stranger = Keypair::generate("stranger");
    assert_eq!(code(a.p.handle(&seal_as(&stranger, "sec1", MsgType::TransactionPropose, 1, Value::Null, now, 60_000))), E_UNKNOWN_SENDER);
    // bit flip in payload invalidates signature/hash
    let mut m = pr(1);
    let n = m.len();
    m[n / 2] ^= 1;
    assert_ne!(code(a.p.handle(&m)), "OK");
    // wrong role: initiator-only message sent by the coordinator key to a participant
    assert_eq!(code(a.p.handle(&seal_as(&w.coord_kp, "sec1", MsgType::TransactionCreate, 1, Value::Null, now, 60_000))), E_UNAUTHORIZED_ROLE);
    // good proposal, then exact replay returns the same cached answer (no double processing)
    let good = pr(1);
    let r1 = a.p.handle(&good);
    let r2 = a.p.handle(&good);
    match (r1, r2) {
        (Reply::Bytes(x), Reply::Bytes(y)) => assert_eq!(x, y),
        _ => panic!("replay should return cached response"),
    }
    // replay with fresh message id but stale sequence: rejected
    assert_eq!(code(a.p.handle(&pr(1))), E_REPLAY);
    // expired message
    let old = seal_as(&w.coord_kp, "sec1", MsgType::TransactionStatus, 99, Value::Null, now - 10_000, 1_000);
    assert_eq!(code(a.p.handle(&old)), E_EXPIRED);
}
trait IntoReply {
    fn into_reply(self) -> Reply;
}
impl IntoReply for Reply {
    fn into_reply(self) -> Reply {
        self
    }
}
#[test]
fn contract_substitution_and_wrong_coordinator_rejected() {
    let (w, create, plan) = setup("sec2");
    let a = &w.nodes["agentA"];
    let now = w.clock.now();
    // coordinator tries to propose a *different* initiator-signed create under another tx id
    let other = w.contract("sec2b", &plan, OPS, vec![], 60_000);
    let (_, create_b) = seal(Draft { kp: &w.init, tx: "sec2b", mtype: MsgType::TransactionCreate, sequence: 50, correlation_id: None, idempotency_key: None, payload: to_value(&CreatePayload { contract: other, plan: plan.clone() }).unwrap(), ttl_ms: 60_000, now }).unwrap();
    let m = seal_as(&w.coord_kp, "sec2", MsgType::TransactionPropose, 1, map(vec![("create_envelope", Value::Bytes(create_b)), ("lease_expiration", Value::Integer((now + 60_000).into()))]), now, 60_000);
    match a.p.handle(&m) {
        Reply::Bytes(b) => {
            let mut ring = Keyring::default();
            ring.add("agentA", a.kp.public());
            let e = open(&b, &|id| ring.get(id).cloned(), 0).unwrap();
            assert_eq!(e.message_type, "SIGPACT_TRANSACTION_REJECT");
        }
        _ => panic!("expected a signed REJECT"),
    }
    // a create envelope not signed by a trusted initiator
    let rogue = Keypair::generate("initiator");
    let c2 = w.contract("sec2c", &plan, OPS, vec![], 60_000);
    let (_, bad) = seal(Draft { kp: &rogue, tx: "sec2c", mtype: MsgType::TransactionCreate, sequence: 1, correlation_id: None, idempotency_key: None, payload: to_value(&CreatePayload { contract: c2, plan }).unwrap(), ttl_ms: 60_000, now }).unwrap();
    let m = seal_as(&w.coord_kp, "sec2c", MsgType::TransactionPropose, 1, map(vec![("create_envelope", Value::Bytes(bad)), ("lease_expiration", Value::Integer((now + 60_000).into()))]), now, 60_000);
    match a.p.handle(&m) {
        Reply::Bytes(b) => {
            let mut ring = Keyring::default();
            ring.add("agentA", a.kp.public());
            assert_eq!(open(&b, &|id| ring.get(id).cloned(), 0).unwrap().message_type, "SIGPACT_TRANSACTION_REJECT");
        }
        _ => panic!(),
    }
    let _ = create;
}
#[test]
fn malicious_compensation_and_unauthorized_takeover() {
    let (w, create, plan) = setup("sec3");
    let a = &w.nodes["agentA"];
    let now = w.clock.now();
    let st = &plan.steps[0];
    let mut seq = 1;
    let mut send = |mt, payload: Value, idem: Option<String>| {
        let (_, b) = seal(Draft { kp: &w.coord_kp, tx: "sec3", mtype: mt, sequence: seq, correlation_id: None, idempotency_key: idem, payload, ttl_ms: 60_000, now }).unwrap();
        seq += 1;
        a.p.handle(&b)
    };
    assert_eq!(code(send(MsgType::TransactionPropose, map(vec![("create_envelope", Value::Bytes(create)), ("lease_expiration", Value::Integer((now + 60_000).into()))]), None)), "OK");
    // assignment whose idempotency key is not derived from (tx, step, op, input hash)
    match send(MsgType::StepAssign, map(vec![("step_id", s("s1")), ("operation_type", s("ledger.reserve")), ("input_hash", Value::Bytes(st.input_hash().unwrap())), ("idempotency_key", s("forged-key"))]), Some("forged-key".into())) {
        Reply::Bytes(b) => {
            let mut ring = Keyring::default();
            ring.add("agentA", a.kp.public());
            assert_eq!(open(&b, &|id| ring.get(id).cloned(), 0).unwrap().message_type, "SIGPACT_STEP_FAILURE");
        }
        _ => panic!(),
    }
    // compensation with a different operation than the signed plan declares
    match send(MsgType::CompensationRequest, map(vec![("step_id", s("s1")), ("reason", s("FAILURE")), ("operation_type", s("ledger.drain_account"))]), None) {
        Reply::Bytes(b) => {
            let mut ring = Keyring::default();
            ring.add("agentA", a.kp.public());
            let e = open(&b, &|id| ring.get(id).cloned(), 0).unwrap();
            assert_eq!(e.message_type, "SIGPACT_COMPENSATION_FAILURE");
        }
        _ => panic!(),
    }
    // cancel-reason compensation without the initiator's signed cancel
    assert_ne!(code(send(MsgType::CompensationRequest, map(vec![("step_id", s("s1")), ("reason", s("CANCEL"))]), None)), "OK");
    // step the participant does not own
    assert_eq!(code(send(MsgType::StepStart, map(vec![("step_id", s("nope")), ("dependencies", map(vec![]))]), None)), E_NOT_ASSIGNED);
    // cross-transaction access: unknown tx has no admission
    let (_, b) = seal(Draft { kp: &w.coord_kp, tx: "other-tx", mtype: MsgType::StepStart, sequence: 1, correlation_id: None, idempotency_key: None, payload: map(vec![("step_id", s("s1"))]), ttl_ms: 60_000, now }).unwrap();
    assert_eq!(code(a.p.handle(&b)), E_UNKNOWN_TX);
    assert_eq!(a.ledger.effect_count(), (0, 0));
}
#[test]
fn canonical_encoding_limits() {
    // oversize, depth, floats, duplicate keys, trailing bytes, unknown critical extension
    assert_eq!(decode_limited(&vec![0u8; MAX_MESSAGE_BYTES + 1]).unwrap_err().code, E_TOO_LARGE);
    let mut deep = Value::Null;
    for _ in 0..40 {
        deep = Value::Array(vec![deep]);
    }
    assert_eq!(canonicalize(&deep, 0).unwrap_err().code, E_TOO_DEEP);
    assert!(canonicalize(&Value::Float(1.5), 0).is_err());
    let dup = Value::Map(vec![(s("a"), Value::Null), (s("a"), Value::Null)]);
    assert!(canonicalize(&dup, 0).is_err());
    let mut b = encode_raw(&Value::Null);
    b.push(0);
    assert!(decode_limited(&b).is_err());
    // key order does not change the hash
    let m1 = Value::Map(vec![(s("a"), Value::Integer(1.into())), (s("b"), Value::Integer(2.into()))]);
    let m2 = Value::Map(vec![(s("b"), Value::Integer(2.into())), (s("a"), Value::Integer(1.into()))]);
    assert_eq!(hash_value(&m1).unwrap(), hash_value(&m2).unwrap());
    // unknown critical extension rejected, unknown plain extension ignored but signed
    let kp = Keypair::generate("x");
    let (_, bytes) = seal(Draft { kp: &kp, tx: "t", mtype: MsgType::TransactionStatus, sequence: 1, correlation_id: None, idempotency_key: None, payload: Value::Null, ttl_ms: 1000, now: now_ms() }).unwrap();
    let mut v = decode_limited(&bytes).unwrap();
    if let Value::Map(m) = &mut v {
        m.push((s("x-note"), s("hi")));
    }
    let tampered = canonical_value_bytes(&v).unwrap();
    assert_eq!(open(&tampered, &|_| Some(kp.public()), now_ms()).unwrap_err().code, E_BAD_SIGNATURE, "extensions are covered by the signature");
    let mut v = decode_limited(&bytes).unwrap();
    if let Value::Map(m) = &mut v {
        m.push((s("crit-foo"), s("hi")));
    }
    assert_eq!(open(&canonical_value_bytes(&v).unwrap(), &|_| Some(kp.public()), now_ms()).unwrap_err().code, E_UNSUPPORTED_CRITICAL);
    // all 37 message types round trip
    for t in MsgType::ALL {
        assert_eq!(MsgType::parse(t.as_str()), Some(*t));
    }
    assert_eq!(MsgType::ALL.len(), 37);
}

#[test]
fn expired_lease_blocks_new_side_effects_but_not_reads() {
    let w = World::new(&[("agentA", true, true)]);
    let plan = mkplan(vec![
        step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(50)),
        step("s2", "agentA", "ledger.read", &[], Effect::ReadOnly, false, None),
    ]);
    let c = w.contract("sec4", &plan, OPS, vec![], 600_000);
    let create = w.create("sec4", c, plan.clone());
    let a = &w.nodes["agentA"];
    let now = w.clock.now();
    let mut seq = 1;
    let mut send = |mt, payload: Value, idem: Option<String>| {
        let (_, b) = seal(Draft { kp: &w.coord_kp, tx: "sec4", mtype: mt, sequence: seq, correlation_id: None, idempotency_key: idem, payload, ttl_ms: 600_000, now: w.clock.now() }).unwrap();
        seq += 1;
        a.p.handle(&b)
    };
    assert_eq!(code(send(MsgType::TransactionPropose, map(vec![("create_envelope", Value::Bytes(create)), ("lease_expiration", Value::Integer((now + 5_000).into()))]), None)), "OK");
    for st in &plan.steps {
        let k = st.idempotency_key("sec4").unwrap();
        assert_eq!(code(send(MsgType::StepAssign, map(vec![("step_id", s(&st.step_id)), ("operation_type", s(&st.operation_type)), ("input_hash", Value::Bytes(st.input_hash().unwrap())), ("idempotency_key", s(&k))]), Some(k))), "OK");
    }
    w.clock.skew(10_000); // lease (5s) is now over
    assert_eq!(code(send(MsgType::StepStart, map(vec![("step_id", s("s1")), ("dependencies", map(vec![]))]), None)), E_LEASE_EXPIRED);
    assert_eq!(a.ledger.effect_count(), (0, 0));
    assert_eq!(code(send(MsgType::StepStart, map(vec![("step_id", s("s2")), ("dependencies", map(vec![]))]), None)), "OK");
}
