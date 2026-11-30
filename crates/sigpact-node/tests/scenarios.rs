mod support;
use sigpact_core::model::*;
use sigpact_core::state::TxState;
use sigpact_node::participant::fault;
use support::*;

fn rule() -> Vec<ApprovalRule> {
    vec![ApprovalRule { operation: "ledger.reserve".into(), min_amount: Some(100) }]
}
fn assert_verified(w: &World, tx: &str) {
    let r = w.verify(tx);
    assert!(r.ok, "evidence failed: {:?}", r.checks.iter().filter(|c| !c.1).collect::<Vec<_>>());
}

#[test]
fn happy_path_with_human_approval() {
    let w = World::new(&[("agentA", true, true), ("agentB", true, true)]);
    let plan = mkplan(vec![
        step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(150)),
        step("s2", "agentB", "ledger.read", &["s1"], Effect::ReadOnly, false, None),
    ]);
    let c = w.contract("tx1", &plan, OPS, rule(), 60_000);
    w.create("tx1", c, plan);
    assert_eq!(w.coord.drive("tx1").unwrap(), TxState::WaitingApproval);
    // before approval the provider saw nothing
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (0, 0));
    w.approve("tx1", "s1", true);
    assert_eq!(w.coord.drive("tx1").unwrap(), TxState::Completed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (1, 1));
    assert_verified(&w, "tx1");
}

#[test]
fn approval_denied_never_executes() {
    let w = World::new(&[("agentA", true, true)]);
    let plan = mkplan(vec![step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(150))]);
    let c = w.contract("tx2", &plan, OPS, rule(), 60_000);
    w.create("tx2", c, plan);
    w.coord.drive("tx2").unwrap();
    w.approve("tx2", "s1", false);
    assert_eq!(w.coord.drive("tx2").unwrap(), TxState::Failed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (0, 0));
    assert_verified(&w, "tx2");
}

#[test]
fn participant_enforces_approval_even_if_coordinator_skips_it() {
    let w = World::new(&[("agentA", true, true)]);
    let plan = mkplan(vec![step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(150))]);
    let c = w.contract("tx3", &plan, OPS, rule(), 60_000);
    let create = w.create("tx3", c.clone(), plan.clone());
    let a = &w.nodes["agentA"];
    let dr = |mt, payload| w.send(&w.coord_kp, &a.addr, "tx3", mt, payload);
    // malicious/buggy coordinator: propose, assign, then start without approval
    let r = dr(sigpact_core::wire::MsgType::TransactionPropose, map(vec![("create_envelope", sigpact_core::Value::Bytes(create)), ("lease_expiration", sigpact_core::Value::Integer((w.clock.now() + 60_000).into()))])).unwrap();
    assert_eq!(r.message_type, "SIGPACT_TRANSACTION_ACCEPT");
    let st = &plan.steps[0];
    let r = dr(sigpact_core::wire::MsgType::StepAssign, map(vec![("step_id", s("s1")), ("operation_type", s("ledger.reserve")), ("input_hash", sigpact_core::Value::Bytes(st.input_hash().unwrap())), ("idempotency_key", s(&st.idempotency_key("tx3").unwrap()))]));
    // assign needs idempotency_key in the envelope header too: expect plan-mismatch failure, then do it right
    assert!(r.is_ok());
    let res = dr(sigpact_core::wire::MsgType::StepStart, map(vec![("step_id", s("s1")), ("dependencies", map(vec![]))]));
    match res {
        Err(sigpact_node::net::NetError::Remote(e)) => assert!(e.code == "E_APPROVAL_REQUIRED" || e.code == "E_BAD_STATE", "{}", e),
        other => panic!("expected refusal, got {:?}", other.map(|e| e.message_type)),
    }
    assert_eq!(a.ledger.effect_count(), (0, 0));
}

#[test]
fn timeout_after_effect_is_reconciled_not_repeated() {
    let w = World::new(&[("agentA", true, true)]);
    let plan = mkplan(vec![step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(50))]);
    let c = w.contract("tx4", &plan, OPS, vec![], 60_000);
    w.create("tx4", c, plan);
    // effect happens at the provider, then the participant "crashes" before recording anything
    w.nodes["agentA"].p.faults.arm(fault::AFTER_EXTERNAL_OP, 3000, 1);
    assert_eq!(w.coord.drive("tx4").unwrap(), TxState::Completed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (1, 1), "exactly one effect");
    let evs = w.coord.store.events("tx4").unwrap();
    assert!(evs.iter().any(|e| e.event_type == "STEP_UNKNOWN"));
    assert!(evs.iter().any(|e| e.event_type == "RECONCILE_RESULT"));
    assert_verified(&w, "tx4");
}

#[test]
fn timeout_before_effect_is_retried_safely() {
    let w = World::new(&[("agentA", true, true)]);
    let plan = mkplan(vec![step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(50))]);
    let c = w.contract("tx5", &plan, OPS, vec![], 60_000);
    w.create("tx5", c, plan);
    w.nodes["agentA"].p.faults.arm(fault::BEFORE_EXTERNAL_OP, 3000, 1);
    assert_eq!(w.coord.drive("tx5").unwrap(), TxState::Completed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (1, 1));
}

#[test]
fn non_idempotent_unknown_goes_to_manual_never_blind_retry() {
    // provider has no idempotency and no status API; step is NON_IDEMPOTENT_WRITE without compensation
    let w = World::new(&[("agentA", false, false)]);
    let plan = mkplan(vec![step("s1", "agentA", "ledger.charge", &[], Effect::NonIdempotentWrite, false, Some(50))]);
    let c = w.contract("tx6", &plan, OPS, vec![], 60_000);
    w.create("tx6", c, plan);
    w.nodes["agentA"].p.faults.arm(fault::AFTER_EXTERNAL_OP, 3000, 1);
    assert_eq!(w.coord.drive("tx6").unwrap(), TxState::ManualIntervention);
    assert_eq!(w.nodes["agentA"].ledger.effect_count().1, 1, "no duplicate charge");
    // drive again: still waiting for a human, still no repeat
    assert_eq!(w.coord.drive("tx6").unwrap(), TxState::ManualIntervention);
    assert_eq!(w.nodes["agentA"].ledger.effect_count().1, 1);
}

#[test]
fn unprovable_outcome_with_declared_compensation_compensates() {
    let w = World::new(&[("agentA", true, false)]); // idempotent but no status API
    let plan = mkplan(vec![step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(50))]);
    let c = w.contract("tx7", &plan, OPS, vec![], 60_000);
    w.create("tx7", c, plan);
    w.nodes["agentA"].p.faults.arm(fault::AFTER_EXTERNAL_OP, 3000, 1);
    assert_eq!(w.coord.drive("tx7").unwrap(), TxState::Failed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (0, 1), "effect created then compensated");
    assert_verified(&w, "tx7");
}

#[test]
fn failure_compensates_in_reverse_order() {
    let w = World::new(&[("agentA", true, true), ("agentB", true, true)]);
    let plan = mkplan(vec![
        step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(50)),
        step("s2", "agentB", "ledger.reserve", &["s1"], Effect::Reversible, true, Some(50)),
        step("s3", "agentA", "ledger.fail", &["s2"], Effect::IdempotentWrite, false, None),
    ]);
    let c = w.contract("tx8", &plan, OPS, vec![], 60_000);
    w.create("tx8", c, plan);
    assert_eq!(w.coord.drive("tx8").unwrap(), TxState::Failed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count().0, 0);
    assert_eq!(w.nodes["agentB"].ledger.effect_count().0, 0);
    let order: Vec<String> = w.coord.store.events("tx8").unwrap().iter().filter(|e| e.event_type == "COMP_COMPLETED").filter_map(|e| e.step_id.clone()).collect();
    assert_eq!(order, vec!["s2", "s1"]);
    assert_verified(&w, "tx8");
}

#[test]
fn cancel_while_waiting_for_approval_compensates_then_cancels() {
    let w = World::new(&[("agentA", true, true)]);
    let plan = mkplan(vec![
        step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(50)),
        step("s2", "agentA", "ledger.reserve", &["s1"], Effect::Reversible, true, Some(200)),
    ]);
    let c = w.contract("tx9", &plan, OPS, rule(), 60_000);
    w.create("tx9", c, plan);
    assert_eq!(w.coord.drive("tx9").unwrap(), TxState::WaitingApproval);
    assert_eq!(w.nodes["agentA"].ledger.effect_count().0, 1);
    let r = w.send(&w.init, &w.coord_url(), "tx9", sigpact_core::wire::MsgType::TransactionCancel, sigpact_core::Value::Null).unwrap();
    assert_eq!(r.message_type, "SIGPACT_TRANSACTION_STATUS");
    assert_eq!(w.coord.drive("tx9").unwrap(), TxState::Cancelled);
    assert_eq!(w.nodes["agentA"].ledger.effect_count().0, 0);
    assert_verified(&w, "tx9");
}

#[test]
fn participant_restart_and_coordinator_restart_survive() {
    let mut w = World::new(&[("agentA", true, true)]);
    let plan = mkplan(vec![
        step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(50)),
        step("s2", "agentA", "ledger.reserve", &["s1"], Effect::Reversible, true, Some(200)),
    ]);
    let c = w.contract("tx10", &plan, OPS, rule(), 60_000);
    w.create("tx10", c, plan);
    assert_eq!(w.coord.drive("tx10").unwrap(), TxState::WaitingApproval);
    w.boot_coordinator(); // coordinator restart: state comes from SQLite
    assert_eq!(w.coord.state("tx10").unwrap(), TxState::WaitingApproval);
    w.approve("tx10", "s2", true);
    w.stop_node("agentA"); // participant down
    assert_eq!(w.coord.drive("tx10").unwrap(), TxState::WaitingParticipant);
    w.restart_node("agentA"); // same database, same address
    w.boot_coordinator();
    assert_eq!(w.coord.drive("tx10").unwrap(), TxState::Completed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (2, 2));
    assert_verified(&w, "tx10");
}

#[test]
fn compensation_interrupted_is_retried_without_duplicate() {
    let w = World::new(&[("agentA", true, true)]);
    let plan = mkplan(vec![
        step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(50)),
        step("s2", "agentA", "ledger.fail", &["s1"], Effect::IdempotentWrite, false, None),
    ]);
    let c = w.contract("tx11", &plan, OPS, vec![], 60_000);
    w.create("tx11", c, plan);
    w.nodes["agentA"].p.faults.arm(fault::DURING_COMPENSATION, 3000, 1);
    assert_eq!(w.coord.drive("tx11").unwrap(), TxState::Compensating);
    assert_eq!(w.coord.drive("tx11").unwrap(), TxState::Failed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (0, 1));
}

#[test]
fn participant_rejects_unsupported_operation_transaction_rejected() {
    let w = World::new(&[("agentA", true, true)]);
    let plan = mkplan(vec![step("s1", "agentA", "other.op", &[], Effect::ReadOnly, false, None)]);
    let c = w.contract("tx13", &plan, &["other.op"], vec![], 60_000);
    w.create("tx13", c, plan);
    assert_eq!(w.coord.drive("tx13").unwrap(), TxState::Rejected);
}

#[test]
fn tampered_evidence_is_detected() {
    let w = World::new(&[("agentA", true, true)]);
    let plan = mkplan(vec![step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(50))]);
    let c = w.contract("tx14", &plan, OPS, vec![], 60_000);
    w.create("tx14", c, plan);
    w.coord.drive("tx14").unwrap();
    assert_verified(&w, "tx14");
    let mut b = w.bundle("tx14");
    let coord_log = b.logs.get_mut("coord").unwrap();
    let k = coord_log.iter().position(|e| e.event_type == "STEP_RESULT").unwrap();
    coord_log.remove(k); // delete the receipt event
    let mut trust = sigpact_core::identity::Keyring::default();
    trust.add("initiator", w.init.public());
    assert!(!sigpact_core::evidence::verify_bundle(&b, Some(&trust)).ok);
    // claiming a different final state is detected too
    let mut b2 = w.bundle("tx14");
    b2.final_state = "CANCELLED".into();
    assert!(!sigpact_core::evidence::verify_bundle(&b2, Some(&trust)).ok);
}
