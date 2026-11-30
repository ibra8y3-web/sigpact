mod support;
use sigpact_core::canon::*;
use sigpact_core::model::*;
use sigpact_core::state::TxState;
use sigpact_core::wire::*;
use sigpact_core::Value;
use support::*;

fn rule() -> Vec<ApprovalRule> {
    vec![ApprovalRule { operation: "ledger.reserve".into(), min_amount: Some(100) }]
}
fn setup(tx: &str, transferable: bool) -> World {
    let w = World::new(&[("agentA", true, true), ("agentB", true, true), ("agentC", true, true)]);
    let plan = mkplan(vec![
        step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(150)),
        step("s2", "agentC", "ledger.read", &["s1"], Effect::ReadOnly, false, None),
    ]);
    let mut c = w.contract(tx, &plan, OPS, rule(), 60_000);
    c.transferable = transferable;
    w.create(tx, c, plan);
    assert_eq!(w.coord.drive(tx).unwrap(), TxState::WaitingApproval);
    w
}
fn verified(w: &World, tx: &str) {
    let r = w.verify(tx);
    assert!(r.ok, "evidence failed: {:?}", r.checks.iter().filter(|c| !c.1).collect::<Vec<_>>());
}

#[test]
fn transfer_moves_effect_to_successor_and_evidence_verifies() {
    let w = setup("t1", true);
    let id = w.coord.request_transfer("t1", "s1", "agentB").unwrap();
    assert!(id.starts_with("xfer-"));
    assert_eq!(w.coord.step_owner("t1", "s1").unwrap(), ("agentB".to_string(), false));
    w.approve("t1", "s1", true);
    assert_eq!(w.coord.drive("t1").unwrap(), TxState::Completed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (0, 0), "released participant must not act");
    assert_eq!(w.nodes["agentB"].ledger.effect_count(), (1, 1), "successor performed the effect exactly once");
    verified(&w, "t1");
}

#[test]
fn transfer_refused_when_contract_is_not_transferable() {
    let w = setup("t2", false);
    assert!(w.coord.request_transfer("t2", "s1", "agentB").is_err());
    w.approve("t2", "s1", true);
    assert_eq!(w.coord.drive("t2").unwrap(), TxState::Completed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (1, 1));
    assert_eq!(w.nodes["agentB"].ledger.effect_count(), (0, 0));
    verified(&w, "t2");
}

#[test]
fn transfer_to_unknown_or_same_participant_refused() {
    let w = setup("t3", true);
    assert!(w.coord.request_transfer("t3", "s1", "agentA").is_err());
    assert!(w.coord.request_transfer("t3", "s1", "nobody").is_err());
    assert!(w.coord.request_transfer("t3", "nope", "agentB").is_err());
}

#[test]
fn successor_down_mid_transfer_nobody_acts_then_resumes() {
    let mut w = setup("t4", true);
    w.stop_node("agentB");
    w.coord.request_transfer("t4", "s1", "agentB").unwrap();
    // transfer is pending: owner unchanged, previous participant frozen
    assert_eq!(w.coord.step_owner("t4", "s1").unwrap(), ("agentA".to_string(), true));
    w.approve("t4", "s1", true);
    w.coord.drive("t4").unwrap();
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (0, 0), "frozen step must not run on the old owner");
    assert_ne!(w.coord.state("t4").unwrap(), TxState::Completed);
    w.restart_node("agentB");
    assert_eq!(w.coord.drive("t4").unwrap(), TxState::Completed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (0, 0));
    assert_eq!(w.nodes["agentB"].ledger.effect_count(), (1, 1));
    verified(&w, "t4");
}

#[test]
fn coordinator_restart_mid_transfer_resumes() {
    let mut w = setup("t5", true);
    w.stop_node("agentB");
    w.coord.request_transfer("t5", "s1", "agentB").unwrap();
    w.boot_coordinator(); // new process, state from SQLite
    w.restart_node("agentB");
    w.boot_coordinator(); // endpoints refreshed
    w.approve("t5", "s1", true);
    assert_eq!(w.coord.drive("t5").unwrap(), TxState::Completed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (0, 0));
    assert_eq!(w.nodes["agentB"].ledger.effect_count(), (1, 1));
    verified(&w, "t5");
}

#[test]
fn released_participant_refuses_start_and_forged_commands() {
    let w = setup("t6", true);
    w.coord.request_transfer("t6", "s1", "agentB").unwrap();
    w.seq.store(1_000_000, std::sync::atomic::Ordering::SeqCst);
    let a = &w.nodes["agentA"];
    // old owner refuses to start the step
    let r = w.send(&w.coord_kp, &a.addr, "t6", MsgType::StepStart, map(vec![("step_id", s("s1"))]));
    assert!(r.is_err() || r.as_ref().unwrap().message_type == "SIGPACT_STEP_FAILURE", "old owner must not run: {:?}", r.map(|e| e.message_type));
    assert_eq!(a.ledger.effect_count(), (0, 0));
    // a commit naming someone other than the agreed successor is refused
    let r = w.send(&w.coord_kp, &a.addr, "t6", MsgType::TransferCommit, map(vec![("transfer_id", s("xfer-bogus")), ("step_id", s("s1")), ("new_owner", s("agentC"))]));
    assert!(r.is_err());
}

#[test]
fn successor_rejects_forged_checkpoint() {
    let w = setup("t7", true);
    w.seq.store(1_000_000, std::sync::atomic::Ordering::SeqCst);
    let b = &w.nodes["agentB"];
    // checkpoint signed by agentC (not the current responsible participant agentA)
    let (_, forged) = seal(Draft { kp: &w.nodes["agentC"].kp, tx: "t7", mtype: MsgType::TransferCheckpoint, sequence: 1, correlation_id: None, idempotency_key: None, payload: map(vec![("transfer_id", s("x1")), ("step_id", s("s1")), ("checkpoint", map(vec![]))]), ttl_ms: 60_000, now: w.clock.now() }).unwrap();
    let r = w.send(&w.coord_kp, &b.addr, "t7", MsgType::TransferPropose, map(vec![("transfer_id", s("x1")), ("step_id", s("s1")), ("successor", s("agentB")), ("from", s("agentA")), ("checkpoint_envelope", Value::Bytes(forged))])).unwrap();
    assert_eq!(r.message_type, "SIGPACT_TRANSFER_REJECT");
    // and after approval the real owner still completes it; B did nothing
    w.approve("t7", "s1", true);
    assert_eq!(w.coord.drive("t7").unwrap(), TxState::Completed);
    assert_eq!(w.nodes["agentB"].ledger.effect_count(), (0, 0));
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (1, 1));
}

#[test]
fn started_step_cannot_be_transferred() {
    let w = setup("t8", true);
    w.approve("t8", "s1", true);
    assert_eq!(w.coord.drive("t8").unwrap(), TxState::Completed);
    assert!(w.coord.request_transfer("t8", "s1", "agentB").is_err());
}
