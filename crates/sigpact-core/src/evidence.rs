//! Portable evidence bundle and independent verifier (Profile D).
use crate::canon::*;
use crate::error::*;
use crate::eventlog::*;
use crate::identity::*;
use crate::model::*;
use crate::state::*;
use crate::wire;
use ciborium::Value;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const BUNDLE_FORMAT: &str = "SIGPACT-EVIDENCE-1";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Bundle {
    pub format: String,
    pub transaction_id: String,
    pub final_state: String,
    #[serde(with = "serde_bytes")]
    pub create_envelope: Vec<u8>,
    /// node id -> that node's event chain
    pub logs: BTreeMap<String, Vec<Event>>,
    pub coordinator_id: String,
}
#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub ok: bool,
    pub checks: Vec<(String, bool, String)>,
}
impl Report {
    fn check(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        self.checks.push((name.into(), ok, detail.into()));
    }
}
fn pl<T: serde::de::DeserializeOwned>(e: &Event) -> Option<T> {
    from_value(&e.payload).ok()
}
#[derive(Deserialize)]
struct StateChanged {
    from: TxState,
    to: TxState,
}
#[derive(Deserialize)]
struct StepResultP {
    receipt: SignedReceipt,
}
#[derive(Deserialize)]
struct StepRef {}

/// Verify a bundle. `trust` optionally pins public keys (id -> key); without it the verifier can
/// only prove internal consistency against keys embedded in the signed contract.
pub fn verify_bundle(b: &Bundle, trust: Option<&Keyring>) -> Report {
    let mut r = Report::default();
    // 1. create envelope + contract binding
    let create_env = {
        // bootstrap: peek sender, take key from pinned trust if present, else from embedded contract
        let peek = decode_limited(&b.create_envelope).ok();
        let sender = peek.as_ref().and_then(|v| map_get(v, "participant_id")).and_then(|v| if let Value::Text(t) = v { Some(t.clone()) } else { None });
        let embedded_key = peek
            .as_ref()
            .and_then(|v| map_get(v, "payload"))
            .and_then(|p| map_get(p, "contract"))
            .and_then(|c| map_get(c, "initiator"))
            .and_then(|i| map_get(i, "pubkey"))
            .and_then(|k| if let Value::Bytes(b) = k { Some(b.clone()) } else { None });
        let key = sender.as_ref().and_then(|s| trust.and_then(|t| t.get(s).cloned())).or(embedded_key);
        wire::open(&b.create_envelope, &|_| key.clone(), 0)
    };
    let env = match create_env {
        Ok(e) => {
            r.check("create envelope signature", true, if trust.is_some() { "verified against pinned initiator key" } else { "verified against key embedded in contract (not pinned)" });
            e
        }
        Err(e) => {
            r.check("create envelope signature", false, e.to_string());
            return r;
        }
    };
    let cp: CreatePayload = match env.payload_as() {
        Ok(c) => c,
        Err(e) => {
            r.check("create payload", false, e.to_string());
            return r;
        }
    };
    let contract = cp.contract;
    let plan = cp.plan;
    let chash = contract.hash().unwrap_or_default();
    r.check("initiator matches contract", env.participant_id == contract.initiator.id, "");
    r.check("transaction id binding", contract.transaction_id == b.transaction_id && env.transaction_id == b.transaction_id, "");
    r.check("plan validates against contract", plan.validate(&contract).is_ok(), plan.validate(&contract).err().map(|e| e.to_string()).unwrap_or_default());
    // key resolver: pinned trust wins; must equal contract key
    let mut ring: HashMap<String, Vec<u8>> = HashMap::new();
    let mut pin_ok = true;
    for p in contract.participants.iter().chain(contract.approvers.iter()).chain([&contract.initiator, &contract.coordinator]) {
        if let Some(t) = trust {
            if let Some(k) = t.get(&p.id) {
                if *k != p.pubkey {
                    pin_ok = false;
                }
            }
        }
        ring.insert(p.id.clone(), p.pubkey.clone());
    }
    r.check("contract keys match pinned keys", pin_ok, "");
    let key_of = |id: &str| ring.get(id).cloned();
    // 2. chains
    for (node, evs) in &b.logs {
        let res = verify_chain(evs, &key_of);
        r.check(&format!("event chain {}", node), res.is_ok(), res.err().map(|e| e.to_string()).unwrap_or_else(|| format!("{} events", evs.len())));
    }
    let empty = vec![];
    let clog = b.logs.get(&b.coordinator_id).unwrap_or(&empty);
    r.check("coordinator log present", !clog.is_empty(), "");
    // 3. state replay
    let mut cur = TxState::Created;
    let mut ok = true;
    let mut detail = String::new();
    for e in clog.iter().filter(|e| e.event_type == "STATE_CHANGED") {
        if let Some(sc) = pl::<StateChanged>(e) {
            if sc.from != cur || check_transition(sc.from, sc.to).is_err() {
                ok = false;
                detail = format!("bad transition {}->{} at seq {}", sc.from.as_str(), sc.to.as_str(), e.event_sequence);
                break;
            }
            cur = sc.to;
        } else {
            ok = false;
        }
    }
    r.check("state machine replay", ok, detail);
    r.check("final state matches", cur.as_str() == b.final_state, format!("replayed {} claimed {}", cur.as_str(), b.final_state));
    // 4. receipts
    let mut results: HashMap<String, SignedReceipt> = HashMap::new();
    let mut rec_ok = true;
    let mut rec_detail = String::new();
    for e in clog.iter().filter(|e| e.event_type == "STEP_RESULT") {
        if let (Some(p), Some(sid)) = (pl::<StepResultP>(e), e.step_id.clone()) {
            let rc = &p.receipt.receipt;
            let spec = plan.step(&sid);
            let good = spec.map_or(false, |s| {
                rc.transaction_id == b.transaction_id
                    && rc.step_id == sid
                    && rc.idempotency_key == s.idempotency_key(&b.transaction_id).unwrap_or_default()
                    && rc.input_hash == s.input_hash().unwrap_or_default()
                    && contract.participants.iter().any(|x| x.id == rc.participant_id)
                    && ring.get(&rc.participant_id).map_or(false, |k| p.receipt.verify(k).is_ok())
            });
            if !good {
                rec_ok = false;
                rec_detail = format!("receipt for {} fails binding/signature", sid);
            }
            results.insert(sid, p.receipt);
        }
    }
    r.check("receipts signed and bound to step/idempotency key/input", rec_ok, rec_detail);
    // cross-check participant logs hold the receipt
    let mut cross_ok = true;
    let mut issued: HashSet<String> = HashSet::new();
    for (node, evs) in &b.logs {
        if *node != b.coordinator_id {
            for e in evs.iter().filter(|e| e.event_type == "RECEIPT_ISSUED") {
                if let Some(Value::Text(id)) = map_get(&e.payload, "receipt_id") {
                    issued.insert(id.clone());
                }
            }
        }
    }
    if b.logs.len() > 1 {
        for (sid, sr) in &results {
            if !issued.contains(&sr.receipt.receipt_id) {
                cross_ok = false;
                r.check("participant log confirms receipt", false, format!("{} not in any participant log", sid));
            }
        }
        if cross_ok {
            r.check("participant logs confirm every receipt", true, "");
        }
    }
    // 5. approvals precede approval-gated starts
    let mut appr_ok = true;
    let mut appr_detail = String::new();
    for s in plan.steps.iter().filter(|s| contract.requires_approval(s)) {
        let started = clog.iter().find(|e| e.event_type == "STEP_STARTED" && e.step_id.as_deref() == Some(&s.step_id));
        if let Some(st) = started {
            let grant = clog.iter().filter(|e| e.event_type == "APPROVAL_GRANTED" && e.step_id.as_deref() == Some(&s.step_id) && e.event_sequence < st.event_sequence).find_map(|e| {
                let bytes = match map_get(&e.payload, "envelope") { Some(Value::Bytes(b)) => b.clone(), _ => return None };
                let approvers: Vec<&PartyRef> = contract.approvers.iter().collect();
                wire::open(&bytes, &|id| approvers.iter().find(|a| a.id == id).map(|a| a.pubkey.clone()), 0).ok()
            });
            let valid = grant.and_then(|g| g.payload_as::<ApprovalGrant>().ok()).map_or(false, |g| g.op_hash == s.op_hash(&b.transaction_id).unwrap_or_default() && g.contract_hash == chash);
            if !valid {
                appr_ok = false;
                appr_detail = format!("step {} started without a valid bound approval", s.step_id);
            }
        }
    }
    r.check("approval gates honoured", appr_ok, appr_detail);
    // 6. terminal-state consistency
    let comp_done: HashSet<String> = clog.iter().filter(|e| e.event_type == "COMP_COMPLETED").filter_map(|e| e.step_id.clone()).collect();
    let (cons_ok, cons_detail) = match b.final_state.as_str() {
        "COMPLETED" | "PARTIALLY_COMPLETED" => {
            let missing: Vec<_> = plan.steps.iter().filter(|s| !s.optional && !results.contains_key(&s.step_id)).map(|s| s.step_id.clone()).collect();
            (missing.is_empty(), format!("required steps without receipt: {:?}", missing))
        }
        "CANCELLED" | "FAILED" => {
            let bad: Vec<_> = plan
                .steps
                .iter()
                .filter(|s| s.effect.has_effect() && results.contains_key(&s.step_id) && !(s.compensation.is_some() && comp_done.contains(&s.step_id)))
                .map(|s| s.step_id.clone())
                .collect();
            (bad.is_empty(), format!("effective steps not compensated: {:?}", bad))
        }
        _ => (true, "non-final or manual state: no completeness claim".into()),
    };
    r.check("terminal state consistent with evidence", cons_ok, if cons_ok { String::new() } else { cons_detail });
    r.ok = r.checks.iter().all(|c| c.1);
    r
}
