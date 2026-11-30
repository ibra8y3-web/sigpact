//! Coordinator (Profile B): drives the transaction state machine, durable and restartable.
use crate::net::*;
use crate::participant::Clock;
use crate::store::Store;
use sigpact_core::canon::*;
use sigpact_core::error::*;
use sigpact_core::evidence::*;
use sigpact_core::identity::*;
use sigpact_core::model::*;
use sigpact_core::state::*;
use sigpact_core::wire::*;
use sigpact_core::{SigpactError, Result, Value};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

#[derive(Serialize, Deserialize, Clone)]
pub struct CStep {
    pub spec: StepSpec,
    pub idem_key: String,
    pub state: String, // Pending Accepted Started Succeeded Failed Skipped Unknown
    pub attempts: u32,
    pub owner: String,
    pub output: Option<Value>,
    pub receipt: Option<SignedReceipt>,
    pub comp_state: Option<String>,
    pub comp_attempts: u32,
    pub maybe_effect: bool,
    pub order: u32,
    pub declared: bool,
    pub approval: Option<ApprovalState>,
    pub note: String,
    #[serde(default)]
    pub transfer: Option<TransferRec>,
}
#[derive(Serialize, Deserialize, Clone)]
pub struct TransferRec {
    pub id: String,
    pub from: String,
    pub successor: String,
    pub phase: String, // Init Frozen Accepted Released
    #[serde(default)]
    pub checkpoint: Option<serde_bytes::ByteBuf>,
}
#[derive(Serialize, Deserialize, Clone)]
pub struct ApprovalState {
    pub request: ApprovalRequestBody,
    pub status: String, // Pending Granted Denied Expired Revoked
    pub envelope: Option<Vec<u8>>,
}
#[derive(Serialize, Deserialize, Clone)]
pub struct CTx {
    pub txid: String,
    #[serde(with = "serde_bytes")]
    pub create_bytes: Vec<u8>,
    pub contract: Contract,
    pub plan: Plan,
    #[serde(with = "serde_bytes")]
    pub contract_hash: Vec<u8>,
    pub state: TxState,
    pub reason: Option<String>,
    pub steps: Vec<CStep>,
    pub admitted: BTreeSet<String>,
    pub cancel_envelope: Option<Vec<u8>>,
    pub counter: u32,
    pub resume: TxState,
    pub waiting_on: Option<String>,
    pub close_pending: BTreeSet<String>,
    pub note: String,
}
pub struct CoordConfig {
    pub id: String,
    pub endpoints: HashMap<String, String>,
    pub trusted_initiators: Keyring,
    pub trusted_approvers: Keyring,
    pub lease_ms: u64,
    pub call_timeout_ms: u64,
}
pub enum Next {
    Continue,
    Wait,
}
enum CallErr {
    NotDelivered(String),
    Unknown(String),
    Remote(SigpactError),
}
fn t(s: &str) -> Value {
    Value::Text(s.into())
}
fn mp(p: Vec<(&str, Value)>) -> Value {
    Value::Map(p.into_iter().map(|(k, v)| (Value::Text(k.into()), v)).collect())
}
fn txt(v: &Value, k: &str) -> String {
    match map_get(v, k) {
        Some(Value::Text(s)) => s.clone(),
        _ => String::new(),
    }
}
fn flag(v: &Value, k: &str) -> bool {
    matches!(map_get(v, k), Some(Value::Bool(true)))
}

pub struct Coordinator {
    pub cfg: CoordConfig,
    pub kp: Keypair,
    pub store: Store,
    pub clock: Clock,
    lock: Mutex<()>,
}
impl Coordinator {
    pub fn new(cfg: CoordConfig, kp: Keypair, store: Store, clock: Clock) -> Arc<Coordinator> {
        Arc::new(Coordinator { cfg, kp, store, clock, lock: Mutex::new(()) })
    }
    pub fn public(&self) -> Vec<u8> {
        self.kp.public()
    }
    pub fn load(&self, tx: &str) -> Result<CTx> {
        self.store.get::<CTx>("ctx", tx)?.ok_or_else(|| SigpactError::new(E_UNKNOWN_TX, tx))
    }
    pub fn state(&self, tx: &str) -> Result<TxState> {
        Ok(self.load(tx)?.state)
    }
    fn commit(&self, c: &CTx, evs: Vec<(Option<String>, &str, Value)>) -> Result<()> {
        self.store.atomic(|tx| {
            tx.put("ctx", &c.txid, c)?;
            for (s, e, p) in evs {
                tx.append_event(&self.kp, &c.txid, s.as_deref(), e, p, self.clock.now())?;
            }
            Ok(())
        })
    }
    fn transition(&self, c: &mut CTx, to: TxState, why: &str, mut evs: Vec<(Option<String>, &'static str, Value)>) -> Result<()> {
        check_transition(c.state, to)?;
        let from = c.state;
        c.state = to;
        evs.insert(0, (None, "STATE_CHANGED", mp(vec![("from", to_value(&from)?), ("to", to_value(&to)?), ("reason", t(why))])));
        self.commit(c, evs)
    }
    fn idx(c: &CTx, sid: &str) -> usize {
        c.steps.iter().position(|s| s.spec.step_id == sid).expect("step")
    }

    // ---------------- inbound ----------------
    pub fn handle(&self, bytes: &[u8]) -> Reply {
        let _g = self.lock.lock().unwrap();
        let now = self.clock.now();
        let lookup = |id: &str| self.cfg.trusted_initiators.get(id).or_else(|| self.cfg.trusted_approvers.get(id)).cloned();
        let env = match open(bytes, &lookup, now) {
            Ok(e) => e,
            Err(e) => return Reply::Error(e),
        };
        if let Ok(Some(r)) = self.store.atomic(|tx| tx.cached_response(&env.message_id)) {
            return Reply::Bytes(r);
        }
        match self.store.atomic(|tx| tx.last_in(&env.participant_id, &env.transaction_id)) {
            Ok(l) if env.sequence <= l => return Reply::Error(SigpactError::new(E_REPLAY, "stale sequence")),
            Err(e) => return Reply::Error(e),
            _ => {}
        }
        let role = if self.cfg.trusted_initiators.get(&env.participant_id).is_some() { Role::Initiator } else { Role::Approver };
        if !role_may_send(role, env.mtype()) {
            return Reply::Error(SigpactError::new(E_UNAUTHORIZED_ROLE, format!("{} may not send {}", env.participant_id, env.message_type)));
        }
        let res = match env.mtype() {
            MsgType::TransactionCreate => self.on_create(&env, bytes),
            MsgType::TransactionCancel => self.on_cancel(&env, bytes),
            MsgType::TransactionStatus | MsgType::RecoverRequest => self.on_status(&env),
            MsgType::ApprovalGrant | MsgType::ApprovalDeny | MsgType::ApprovalRevoke => self.on_approval(&env, bytes),
            other => Err(SigpactError::new(E_UNAUTHORIZED_ROLE, other.as_str())),
        };
        match res {
            Err(e) => Reply::Error(e),
            Ok(payload) => {
                let r = self.store.atomic(|tx| {
                    let seq = tx.next_seq(&env.transaction_id)?;
                    let (_, b) = seal(Draft { kp: &self.kp, tx: &env.transaction_id, mtype: MsgType::TransactionStatus, sequence: seq, correlation_id: Some(env.message_id.clone()), idempotency_key: None, payload, ttl_ms: 600_000, now })?;
                    tx.cache_response(&env.message_id, &b)?;
                    tx.set_last_in(&env.participant_id, &env.transaction_id, env.sequence)?;
                    Ok(b)
                });
                match r {
                    Ok(b) => Reply::Bytes(b),
                    Err(e) => Reply::Error(e),
                }
            }
        }
    }
    fn on_create(&self, env: &Envelope, raw: &[u8]) -> Result<Value> {
        if let Some(c) = self.store.get::<CTx>("ctx", &env.transaction_id)? {
            return self.status_payload(&c); // duplicate create: idempotent
        }
        let cp: CreatePayload = env.payload_as()?;
        let (contract, plan) = (cp.contract, cp.plan);
        if contract.transaction_id != env.transaction_id || contract.initiator.id != env.participant_id || contract.initiator.pubkey != *self.cfg.trusted_initiators.get(&env.participant_id).ok_or_else(|| SigpactError::new(E_UNKNOWN_SENDER, "initiator"))? {
            return Err(SigpactError::new(E_CONTRACT_MISMATCH, "initiator/transaction binding"));
        }
        if contract.coordinator.id != self.cfg.id || contract.coordinator.pubkey != self.kp.public() {
            return Err(SigpactError::new(E_CONTRACT_MISMATCH, "not the named coordinator"));
        }
        plan.validate(&contract)?;
        for p in &contract.participants {
            if !self.cfg.endpoints.contains_key(&p.id) {
                return Err(SigpactError::new(E_INVALID_CONTRACT, format!("no endpoint for {}", p.id)));
            }
        }
        for a in &contract.approvers {
            if self.cfg.trusted_approvers.get(&a.id) != Some(&a.pubkey) {
                return Err(SigpactError::new(E_INVALID_CONTRACT, "approver key not trusted by coordinator"));
            }
        }
        let steps = plan
            .steps
            .iter()
            .map(|s| Ok(CStep { spec: s.clone(), idem_key: s.idempotency_key(&env.transaction_id)?, state: "Pending".into(), attempts: 0, owner: s.participant_id.clone(), output: None, receipt: None, comp_state: None, comp_attempts: 0, maybe_effect: false, order: 0, declared: false, approval: None, note: String::new(), transfer: None }))
            .collect::<Result<Vec<_>>>()?;
        let c = CTx { txid: env.transaction_id.clone(), create_bytes: raw.to_vec(), contract_hash: contract.hash()?, contract, plan, state: TxState::Created, reason: None, steps, admitted: Default::default(), cancel_envelope: None, counter: 0, resume: TxState::Executing, waiting_on: None, close_pending: Default::default(), note: String::new() };
        self.commit(&c, vec![(None, "TX_CREATED", mp(vec![("create_envelope", Value::Bytes(raw.to_vec()))]))])?;
        self.status_payload(&c)
    }
    fn on_cancel(&self, env: &Envelope, raw: &[u8]) -> Result<Value> {
        let mut c = self.load(&env.transaction_id)?;
        if c.contract.initiator.id != env.participant_id {
            return Err(SigpactError::new(E_UNAUTHORIZED_ROLE, "only the initiator may cancel"));
        }
        if c.state.is_terminal() || matches!(c.state, TxState::Committing) {
            return Err(SigpactError::new(E_BAD_STATE, format!("cannot cancel in {}", c.state.as_str())));
        }
        if c.cancel_envelope.is_none() {
            c.cancel_envelope = Some(raw.to_vec());
            self.commit(&c, vec![(None, "CANCEL_REQUESTED", mp(vec![("envelope", Value::Bytes(raw.to_vec()))]))])?;
        }
        self.status_payload(&c)
    }
    fn on_status(&self, env: &Envelope) -> Result<Value> {
        let c = self.load(&env.transaction_id)?;
        let ok = c.contract.initiator.id == env.participant_id || c.contract.approvers.iter().any(|a| a.id == env.participant_id);
        if !ok {
            return Err(SigpactError::new(E_UNAUTHORIZED_ROLE, "not a party of this transaction"));
        }
        self.status_payload(&c)
    }
    fn status_payload(&self, c: &CTx) -> Result<Value> {
        let steps: Vec<Value> = c.steps.iter().map(|s| mp(vec![("step_id", t(&s.spec.step_id)), ("state", t(&s.state)), ("owner", t(&s.owner)), ("comp", t(s.comp_state.as_deref().unwrap_or("")))])).collect();
        let pend: Vec<Value> = c.steps.iter().filter_map(|s| s.approval.as_ref()).filter(|a| a.status == "Pending").map(|a| to_value(&a.request).unwrap()).collect();
        Ok(mp(vec![("state", t(c.state.as_str())), ("reason", t(c.reason.as_deref().unwrap_or(""))), ("steps", Value::Array(steps)), ("pending_approvals", Value::Array(pend)), ("contract_hash", Value::Bytes(c.contract_hash.clone()))]))
    }
    fn on_approval(&self, env: &Envelope, raw: &[u8]) -> Result<Value> {
        let mut c = self.load(&env.transaction_id)?;
        let approver = c.contract.approvers.iter().find(|a| a.id == env.participant_id).ok_or_else(|| SigpactError::new(E_UNAUTHORIZED_ROLE, "not an approver of this contract"))?;
        if approver.pubkey != *self.cfg.trusted_approvers.get(&env.participant_id).unwrap() {
            return Err(SigpactError::new(E_BAD_SIGNATURE, "approver key mismatch"));
        }
        let aid = txt(&env.payload, "approval_id");
        let sid = c.steps.iter().find(|s| s.approval.as_ref().map_or(false, |a| a.request.approval_id == aid)).map(|s| s.spec.step_id.clone()).ok_or_else(|| SigpactError::new(E_APPROVAL_INVALID, "unknown approval id"))?;
        let i = Self::idx(&c, &sid);
        let now = self.clock.now();
        let ap = c.steps[i].approval.clone().unwrap();
        match env.mtype() {
            MsgType::ApprovalGrant => {
                let g: ApprovalGrant = env.payload_as()?;
                if ap.status != "Pending" {
                    return Err(SigpactError::new(E_BAD_STATE, format!("approval is {}", ap.status)));
                }
                if now > ap.request.expires_at || g.valid_until < now {
                    return Err(SigpactError::new(E_APPROVAL_INVALID, "approval request expired"));
                }
                if g.op_hash != ap.request.op_hash || g.contract_hash != c.contract_hash || g.step_id != sid {
                    return Err(SigpactError::new(E_APPROVAL_INVALID, "grant not bound to the requested operation/contract"));
                }
                c.steps[i].approval.as_mut().unwrap().status = "Granted".into();
                c.steps[i].approval.as_mut().unwrap().envelope = Some(raw.to_vec());
                self.commit(&c, vec![(Some(sid), "APPROVAL_GRANTED", mp(vec![("envelope", Value::Bytes(raw.to_vec()))]))])?;
            }
            MsgType::ApprovalDeny => {
                c.steps[i].approval.as_mut().unwrap().status = "Denied".into();
                self.commit(&c, vec![(Some(sid), "APPROVAL_DENIED", Value::Null)])?;
            }
            _ => {
                c.steps[i].approval.as_mut().unwrap().status = "Revoked".into();
                c.steps[i].approval.as_mut().unwrap().envelope = None;
                self.commit(&c, vec![(Some(sid.clone()), "APPROVAL_REVOKED", mp(vec![("envelope", Value::Bytes(raw.to_vec()))]))])?;
                for p in c.admitted.clone() {
                    let _ = self.call(&c, &p, MsgType::ApprovalRevoke, mp(vec![("inner", Value::Bytes(raw.to_vec()))]), None);
                }
            }
        }
        self.status_payload(&c)
    }

    // ---------------- outbound ----------------
    fn call(&self, c: &CTx, pid: &str, mt: MsgType, payload: Value, idem: Option<String>) -> std::result::Result<Envelope, CallErr> {
        let url = self.cfg.endpoints.get(pid).ok_or_else(|| CallErr::Remote(SigpactError::new(E_UNKNOWN_SENDER, pid)))?.clone();
        let seq = self.store.atomic(|tx| tx.next_seq(&c.txid)).map_err(CallErr::Remote)?;
        let now = self.clock.now();
        let (env, bytes) = seal(Draft { kp: &self.kp, tx: &c.txid, mtype: mt, sequence: seq, correlation_id: None, idempotency_key: idem, payload, ttl_ms: 600_000, now }).map_err(CallErr::Remote)?;
        let timeout = if mt == MsgType::StepStart { c.plan.step(&txt(&env.payload, "step_id")).map_or(self.cfg.call_timeout_ms, |s| s.deadline_ms) } else { self.cfg.call_timeout_ms };
        let body = match post(&url, &bytes, timeout) {
            Ok(b) => b,
            Err(NetError::Connect(e)) => return Err(CallErr::NotDelivered(e)),
            Err(NetError::Ambiguous(e)) => return Err(CallErr::Unknown(e)),
            Err(NetError::Remote(e)) => return Err(CallErr::Remote(e)),
        };
        let key = c.contract.participants.iter().find(|p| p.id == pid).map(|p| p.pubkey.clone());
        // The request WAS delivered. A response that is corrupt, badly signed or does not correlate tells us nothing
        // about what the participant did, so the outcome is unknown, never a definite refusal (found by netchaos seed 5:
        // a flipped byte in a StepStart response was read as "failed" while the effect had happened).
        let resp = open(&body, &|id| if id == pid { key.clone() } else { None }, self.clock.now()).map_err(|e| CallErr::Unknown(format!("unverifiable response: {}", e)))?;
        if resp.correlation_id.as_deref() != Some(&env.message_id) || resp.transaction_id != c.txid || !role_may_send(Role::Participant, resp.mtype()) {
            return Err(CallErr::Unknown("response does not correlate / wrong role".into()));
        }
        Ok(resp)
    }
    fn verify_receipt(&self, c: &CTx, s: &CStep, payload: &Value) -> Option<(Value, SignedReceipt)> {
        let output = map_get(payload, "output")?.clone();
        let sr: SignedReceipt = from_value(map_get(payload, "receipt")?).ok()?;
        let r = &sr.receipt;
        let key = c.contract.participants.iter().find(|p| p.id == r.participant_id)?.pubkey.clone();
        let ok = sr.verify(&key).is_ok() && r.participant_id == s.owner && r.step_id == s.spec.step_id && r.transaction_id == c.txid && r.idempotency_key == s.idem_key && r.output_hash == hash_value(&output).ok()? && r.input_hash == s.spec.input_hash().ok()?;
        if ok { Some((output, sr)) } else { None }
    }

    // ---------------- driver ----------------
    /// Run until the transaction waits (approval, participant, retry) or ends.
    pub fn drive(&self, txid: &str) -> Result<TxState> {
        for _ in 0..500 {
            let _g = self.lock.lock().unwrap();
            let mut c = self.load(txid)?;
            match self.step_once(&mut c)? {
                Next::Continue => continue,
                Next::Wait => return Ok(c.state),
            }
        }
        Ok(self.load(txid)?.state)
    }
    pub fn drive_all(&self) {
        if let Ok(list) = self.store.list::<CTx>("ctx") {
            for c in list {
                if !c.state.is_terminal() || !c.close_pending.is_empty() {
                    let _ = self.drive(&c.txid);
                }
            }
        }
    }
    /// Background loop: resumes unfinished transactions after a restart and retries waiting ones.
    pub fn spawn_driver(self: &Arc<Self>, tick_ms: u64) -> Arc<std::sync::atomic::AtomicBool> {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (me, s2) = (self.clone(), stop.clone());
        std::thread::spawn(move || {
            while !s2.load(std::sync::atomic::Ordering::SeqCst) {
                me.drive_all();
                std::thread::sleep(std::time::Duration::from_millis(tick_ms));
            }
        });
        stop
    }
    fn effective(c: &CTx) -> bool {
        c.steps.iter().any(|s| s.spec.effect.has_effect() && (s.state == "Succeeded" || s.maybe_effect || s.state == "Started" || s.state == "Unknown"))
    }
    fn fail_required(&self, c: &mut CTx, why: &str) -> Result<Next> {
        c.reason.get_or_insert_with(|| "FAILURE".into());
        c.note = why.into();
        let need = c.steps.iter().any(|s| s.spec.effect.has_effect() && (s.state == "Succeeded" || s.maybe_effect) );
        let to = if need { TxState::Compensating } else { TxState::Failed };
        self.transition(c, to, why, vec![])?;
        if to == TxState::Failed {
            self.close_all(c)?;
        }
        Ok(Next::Continue)
    }
    fn close_all(&self, c: &mut CTx) -> Result<()> {
        if c.close_pending.is_empty() {
            c.close_pending = c.admitted.clone();
        }
        for p in c.close_pending.clone() {
            let r = self.call(c, &p, MsgType::TransactionClose, mp(vec![("final_state", t(c.state.as_str()))]), None);
            if r.is_ok() || matches!(r, Err(CallErr::Remote(_))) {
                c.close_pending.remove(&p);
            }
        }
        self.commit(c, vec![])
    }
    fn step_once(&self, c: &mut CTx) -> Result<Next> {
        let now = self.clock.now();
        if c.state.is_terminal() {
            if !c.close_pending.is_empty() {
                self.close_all(c)?;
            }
            return Ok(Next::Wait);
        }
        // cancellation
        if c.cancel_envelope.is_some() {
            match c.state {
                TxState::Created | TxState::Proposed | TxState::Negotiating => {
                    c.reason = Some("CANCEL".into());
                    self.transition(c, TxState::Cancelled, "cancel before any work", vec![])?;
                    self.close_all(c)?;
                    return Ok(Next::Wait);
                }
                TxState::Accepted | TxState::Preparing | TxState::Executing | TxState::WaitingApproval | TxState::WaitingParticipant => {
                    c.reason = Some("CANCEL".into());
                    self.transition(c, TxState::CancelRequested, "initiator cancel", vec![])?;
                    return Ok(Next::Continue);
                }
                _ => {}
            }
        }
        // expiry
        if now >= c.contract.expires_at {
            match c.state {
                TxState::Created | TxState::Proposed | TxState::Negotiating | TxState::Accepted | TxState::Preparing => {
                    self.transition(c, TxState::Expired, "contract expired", vec![])?;
                    self.close_all(c)?;
                    return Ok(Next::Wait);
                }
                TxState::Executing | TxState::WaitingApproval | TxState::WaitingParticipant => {
                    c.reason = Some("EXPIRY".into());
                    if Self::effective(c) {
                        self.transition(c, TxState::Compensating, "contract expired with effects", vec![])?;
                    } else {
                        self.transition(c, TxState::Expired, "contract expired", vec![])?;
                        self.close_all(c)?;
                    }
                    return Ok(Next::Continue);
                }
                _ => {}
            }
        }
        match c.state {
            TxState::Created => {
                self.transition(c, TxState::Proposed, "", vec![])?;
                self.transition(c, TxState::Negotiating, "", vec![])?;
                Ok(Next::Continue)
            }
            TxState::Negotiating => {
                let parts: Vec<String> = c.contract.participants.iter().map(|p| p.id.clone()).collect();
                for p in parts {
                    if c.admitted.contains(&p) {
                        continue;
                    }
                    let lease = now + self.cfg.lease_ms;
                    match self.call(c, &p, MsgType::TransactionPropose, mp(vec![("create_envelope", Value::Bytes(c.create_bytes.clone())), ("lease_expiration", Value::Integer(lease.into()))]), None) {
                        Ok(r) if r.mtype() == MsgType::TransactionAccept => {
                            c.admitted.insert(p.clone());
                            self.commit(c, vec![(None, "PARTICIPANT_ACCEPTED", mp(vec![("participant", t(&p)), ("record", map_get(&r.payload, "record").cloned().unwrap_or(Value::Null))]))])?;
                        }
                        Ok(r) => {
                            c.note = format!("{} rejected: {}", p, txt(&r.payload, "reason"));
                            let note = c.note.clone();
                            self.transition(c, TxState::Rejected, &note, vec![])?;
                            self.close_all(c)?;
                            return Ok(Next::Wait);
                        }
                        Err(CallErr::Remote(e)) => {
                            c.note = format!("{} refused: {}", p, e);
                            let note = c.note.clone();
                            self.transition(c, TxState::Rejected, &note, vec![])?;
                            self.close_all(c)?;
                            return Ok(Next::Wait);
                        }
                        Err(_) => return Ok(Next::Wait),
                    }
                }
                self.transition(c, TxState::Accepted, "all participants accepted", vec![])?;
                Ok(Next::Continue)
            }
            TxState::Accepted => {
                self.transition(c, TxState::Preparing, "", vec![])?;
                Ok(Next::Continue)
            }
            TxState::Preparing => self.prepare(c),
            TxState::WaitingParticipant => {
                let p = c.waiting_on.clone().unwrap_or_default();
                match self.call(c, &p, MsgType::ParticipantHeartbeat, mp(vec![("lease_expiration", Value::Integer((now + self.cfg.lease_ms).into()))]), None) {
                    Ok(_) => {
                        let to = c.resume;
                        c.waiting_on = None;
                        self.transition(c, to, "participant reachable again", vec![])?;
                        Ok(Next::Continue)
                    }
                    Err(CallErr::Remote(e)) => {
                        c.note = format!("participant {} refuses: {}", p, e);
                        self.fail_required(c, "participant refuses to continue")
                    }
                    Err(_) => Ok(Next::Wait),
                }
            }
            TxState::WaitingApproval => {
                for s in c.steps.iter_mut() {
                    if let Some(a) = s.approval.as_mut() {
                        if a.status == "Pending" && now > a.request.expires_at {
                            a.status = "Expired".into();
                        }
                    }
                }
                let st: Vec<(String, String)> = c.steps.iter().filter_map(|s| s.approval.as_ref().map(|a| (s.spec.step_id.clone(), a.status.clone()))).collect();
                if st.iter().any(|(_, s)| s == "Granted") {
                    self.transition(c, TxState::Executing, "approval granted", vec![])?;
                    return Ok(Next::Continue);
                }
                if let Some((sid, status)) = st.iter().find(|(_, s)| s == "Denied" || s == "Expired") {
                    let i = Self::idx(c, sid);
                    c.steps[i].state = "Failed".into();
                    c.steps[i].note = format!("approval {}", status);
                    let ev = if status == "Expired" { "APPROVAL_EXPIRED" } else { "APPROVAL_DENIED_ACK" };
                    self.commit(c, vec![(Some(sid.clone()), ev, Value::Null)])?;
                    if c.steps[i].spec.optional {
                        self.transition(c, TxState::Executing, "optional step approval failed", vec![])?;
                        return Ok(Next::Continue);
                    }
                    return self.fail_required(c, &format!("approval {} for {}", status.to_lowercase(), sid));
                }
                Ok(Next::Wait)
            }
            TxState::Executing => self.execute(c),
            TxState::Reconciling => self.reconcile(c),
            TxState::CancelRequested => {
                let ib = c.cancel_envelope.clone().unwrap_or_default();
                for p in c.admitted.clone() {
                    let _ = self.call(c, &p, MsgType::TransactionCancel, mp(vec![("initiator_envelope", Value::Bytes(ib.clone()))]), None);
                }
                self.transition(c, TxState::Compensating, "compensating for cancel", vec![])?;
                Ok(Next::Continue)
            }
            TxState::Compensating => self.compensate(c),
            TxState::Committing => {
                let partial = c.steps.iter().any(|s| s.spec.optional && s.state != "Succeeded");
                let to = if partial { TxState::PartiallyCompleted } else { TxState::Completed };
                self.transition(c, to, "completion conditions met", vec![])?;
                self.close_all(c)?;
                Ok(Next::Wait)
            }
            _ => Ok(Next::Wait), // MANUAL_INTERVENTION_REQUIRED
        }
    }
    fn prepare(&self, c: &mut CTx) -> Result<Next> {
        for i in 0..c.steps.len() {
            if c.steps[i].state != "Pending" {
                continue;
            }
            let s = c.steps[i].clone();
            if let Some(comp) = &s.spec.compensation {
                if !s.declared {
                    match self.call(c, &s.owner, MsgType::CompensationDeclare, mp(vec![("step_id", t(&s.spec.step_id)), ("compensation", to_value(comp)?)]), None) {
                        Ok(r) if r.mtype() == MsgType::CompensationAccept => {
                            c.steps[i].declared = true;
                            self.commit(c, vec![(Some(s.spec.step_id.clone()), "COMP_DECLARED", Value::Null)])?;
                        }
                        Ok(_) | Err(CallErr::Remote(_)) => return self.fail_required(c, "compensation declaration refused"),
                        Err(_) => {
                            c.waiting_on = Some(s.owner.clone());
                            c.resume = TxState::Preparing;
                            self.transition(c, TxState::WaitingParticipant, "unreachable during prepare", vec![])?;
                            return Ok(Next::Wait);
                        }
                    }
                }
            }
            let payload = mp(vec![("step_id", t(&s.spec.step_id)), ("operation_type", t(&s.spec.operation_type)), ("input_hash", Value::Bytes(s.spec.input_hash()?)), ("idempotency_key", t(&s.idem_key)), ("effect", to_value(&s.spec.effect)?), ("deps", to_value(&s.spec.deps)?)]);
            match self.call(c, &s.owner, MsgType::StepAssign, payload, Some(s.idem_key.clone())) {
                Ok(r) if r.mtype() == MsgType::StepAccept => {
                    c.steps[i].state = "Accepted".into();
                    self.commit(c, vec![(Some(s.spec.step_id.clone()), "STEP_ASSIGNED", Value::Null)])?;
                }
                Ok(r) => return self.fail_required(c, &format!("assignment refused: {}", txt(&r.payload, "reason"))),
                Err(CallErr::Remote(e)) => return self.fail_required(c, &format!("assignment refused: {}", e)),
                Err(_) => {
                    c.waiting_on = Some(s.owner.clone());
                    c.resume = TxState::Preparing;
                    self.transition(c, TxState::WaitingParticipant, "unreachable during prepare", vec![])?;
                    return Ok(Next::Wait);
                }
            }
        }
        self.transition(c, TxState::Executing, "all steps assigned", vec![])?;
        Ok(Next::Continue)
    }
    fn execute(&self, c: &mut CTx) -> Result<Next> {
        let now = self.clock.now();
        // propagate skips
        for i in 0..c.steps.len() {
            if c.steps[i].state == "Accepted" && c.steps[i].spec.deps.iter().any(|d| matches!(c.steps[Self::idx(c, d)].state.as_str(), "Failed" | "Skipped")) {
                if c.steps[i].spec.optional {
                    c.steps[i].state = "Skipped".into();
                    self.commit(c, vec![(Some(c.steps[i].spec.step_id.clone()), "STEP_SKIPPED", Value::Null)])?;
                    return Ok(Next::Continue);
                }
                return self.fail_required(c, &format!("dependency of {} failed", c.steps[i].spec.step_id));
            }
        }
        for i in 0..c.steps.len() {
            if c.steps[i].transfer.is_some() {
                self.transfer_advance(c, i)?;
            }
        }
        let next = (0..c.steps.len()).find(|&i| c.steps[i].state == "Accepted" && c.steps[i].transfer.is_none() && c.steps[i].spec.deps.iter().all(|d| c.steps[Self::idx(c, d)].state == "Succeeded"));
        let i = match next {
            Some(i) => i,
            None => {
                if c.steps.iter().all(|s| matches!(s.state.as_str(), "Succeeded" | "Skipped" | "Failed")) {
                    self.transition(c, TxState::Committing, "all steps resolved", vec![])?;
                    return Ok(Next::Continue);
                }
                return Ok(Next::Wait);
            }
        };
        let s = c.steps[i].clone();
        let sid = s.spec.step_id.clone();
        // gate
        if let Some(g) = &s.spec.gate {
            let dep = c.steps[Self::idx(c, &g.step_id)].output.clone().unwrap_or(Value::Null);
            if !gate_passes(g, &dep) {
                c.steps[i].state = if s.spec.optional { "Skipped".into() } else { "Failed".into() };
                c.steps[i].note = "gate not satisfied".into();
                self.commit(c, vec![(Some(sid.clone()), "GATE_BLOCKED", mp(vec![("pointer", t(&g.pointer))]))])?;
                if s.spec.optional {
                    return Ok(Next::Continue);
                }
                return self.fail_required(c, &format!("gate on {} blocked {}", g.step_id, sid));
            }
        }
        // approval
        let mut approval_bytes = None;
        if c.contract.requires_approval(&s.spec) {
            match s.approval.as_ref().map(|a| (a.status.clone(), a.envelope.clone(), a.request.expires_at)) {
                Some((st, Some(env), _)) if st == "Granted" => {
                    // is the grant still valid now?
                    let g = open(&env, &|id| c.contract.approvers.iter().find(|a| a.id == id).map(|a| a.pubkey.clone()), 0).ok().and_then(|e| e.payload_as::<ApprovalGrant>().ok());
                    if g.map_or(false, |g| g.valid_until >= now) {
                        approval_bytes = Some(env);
                    } else {
                        c.steps[i].approval = None; // lapsed: ask again
                        return Ok(Next::Continue);
                    }
                }
                Some((st, _, _)) if st == "Pending" => {
                    self.transition(c, TxState::WaitingApproval, "approval pending", vec![])?;
                    return Ok(Next::Wait);
                }
                Some((st, _, _)) if st == "Denied" || st == "Expired" || st == "Revoked" => {
                    c.steps[i].state = "Failed".into();
                    c.steps[i].note = format!("approval {}", st);
                    self.commit(c, vec![])?;
                    return self.fail_required(c, "approval not available");
                }
                _ => {
                    let req = ApprovalRequestBody {
                        approval_id: random_id("appr"),
                        transaction_id: c.txid.clone(),
                        step_id: sid.clone(),
                        operation: s.spec.operation_type.clone(),
                        resource: s.owner.clone(),
                        effect: s.spec.effect,
                        amount: s.spec.amount,
                        expires_at: now + c.contract.approval_ttl_ms,
                        approver_ids: c.contract.approvers.iter().map(|a| a.id.clone()).collect(),
                        contract_hash: c.contract_hash.clone(),
                        op_hash: s.spec.op_hash(&c.txid)?,
                        input_summary: s.spec.input.clone(),
                    };
                    c.steps[i].approval = Some(ApprovalState { request: req.clone(), status: "Pending".into(), envelope: None });
                    self.transition(c, TxState::WaitingApproval, "approval required", vec![(Some(sid.clone()), "APPROVAL_REQUESTED", to_value(&req)?)])?;
                    return Ok(Next::Wait);
                }
            }
        }
        // dispatch (state persisted BEFORE sending: a crash after this point means "may have been sent")
        c.counter += 1;
        c.steps[i].order = c.counter;
        c.steps[i].state = "Started".into();
        c.steps[i].attempts += 1;
        self.commit(c, vec![(Some(sid.clone()), "STEP_STARTED", mp(vec![("attempt", Value::Integer(c.steps[i].attempts.into()))]))])?;
        let mut deps = Vec::new();
        for d in &s.spec.deps {
            let ds = &c.steps[Self::idx(c, d)];
            deps.push((Value::Text(d.clone()), mp(vec![("output", ds.output.clone().unwrap_or(Value::Null)), ("receipt", to_value(&ds.receipt)?)])));
        }
        let mut pl = vec![("step_id", t(&sid)), ("dependencies", Value::Map(deps))];
        if let Some(a) = approval_bytes {
            pl.push(("approval", Value::Bytes(a)));
        }
        let max = c.contract.retry.max_attempts;
        let res = self.call(c, &s.owner, MsgType::StepStart, mp(pl), Some(s.idem_key.clone()));
        let retry_or_fail = |me: &Self, c: &mut CTx, why: String, retryable: bool| -> Result<Next> {
            if retryable && c.steps[i].attempts < max {
                c.steps[i].state = "Accepted".into();
                me.commit(c, vec![(Some(sid.clone()), "STEP_RETRY", mp(vec![("reason", Value::Text(why))]))])?;
                return Ok(Next::Continue);
            }
            c.steps[i].state = "Failed".into();
            c.steps[i].note = why.clone();
            me.commit(c, vec![(Some(sid.clone()), "STEP_FAILED", mp(vec![("reason", Value::Text(why.clone()))]))])?;
            if c.steps[i].spec.optional {
                return Ok(Next::Continue);
            }
            me.fail_required(c, &format!("step {} failed: {}", sid, why))
        };
        match res {
            Ok(r) if r.mtype() == MsgType::StepResult => match self.verify_receipt(c, &s, &r.payload) {
                Some((output, sr)) => {
                    c.steps[i].state = "Succeeded".into();
                    c.steps[i].output = Some(output);
                    c.steps[i].receipt = Some(sr.clone());
                    self.commit(c, vec![(Some(sid.clone()), "STEP_RESULT", mp(vec![("receipt", to_value(&sr)?)]))])?;
                    Ok(Next::Continue)
                }
                None => {
                    c.steps[i].state = "Failed".into();
                    c.steps[i].maybe_effect = true;
                    c.steps[i].note = "invalid receipt".into();
                    self.commit(c, vec![(Some(sid.clone()), "RECEIPT_REJECTED", Value::Null)])?;
                    self.fail_required(c, "participant returned an invalid receipt")
                }
            },
            Ok(r) => {
                let code = txt(&r.payload, "code");
                if code == E_OUTCOME_UNKNOWN || flag(&r.payload, "effect_occurred") {
                    c.steps[i].state = "Unknown".into();
                    self.transition(c, TxState::Reconciling, "participant reports uncertain outcome", vec![(Some(sid.clone()), "STEP_UNKNOWN", Value::Null)])?;
                    return Ok(Next::Continue);
                }
                retry_or_fail(self, c, format!("{}: {}", code, txt(&r.payload, "reason")), flag(&r.payload, "retryable"))
            }
            Err(CallErr::NotDelivered(_)) => {
                c.steps[i].state = "Accepted".into();
                c.steps[i].attempts -= 1;
                c.waiting_on = Some(s.owner.clone());
                c.resume = TxState::Executing;
                self.transition(c, TxState::WaitingParticipant, "participant unreachable (nothing sent)", vec![(Some(sid.clone()), "STEP_NOT_SENT", Value::Null)])?;
                Ok(Next::Wait)
            }
            Err(CallErr::Unknown(why)) => {
                // timeout or reset after dispatch: NOT proof that nothing happened
                c.steps[i].state = "Unknown".into();
                self.transition(c, TxState::Reconciling, "no response after dispatch", vec![(Some(sid.clone()), "STEP_UNKNOWN", mp(vec![("reason", Value::Text(why))]))])?;
                Ok(Next::Continue)
            }
            Err(CallErr::Remote(e)) => {
                if e.code == E_LEASE_EXPIRED {
                    c.steps[i].state = "Accepted".into();
                    c.waiting_on = Some(s.owner.clone());
                    c.resume = TxState::Executing;
                    self.transition(c, TxState::WaitingParticipant, "lease expired; renewing", vec![])?;
                    return Ok(Next::Continue);
                }
                retry_or_fail(self, c, e.to_string(), false)
            }
        }
    }

    // ---------------- responsibility transfer (spec 6.2) ----------------
    /// Ask to move an assigned, not-yet-started step to another participant. Returns the transfer id.
    /// The coordinator does not assume responsibility moved until both sides confirmed (phases Init,
    /// Frozen, Accepted, Released). An unfinished transfer is resumed by `drive`.
    pub fn request_transfer(&self, txid: &str, sid: &str, successor: &str) -> Result<String> {
        let _g = self.lock.lock().unwrap();
        let mut c = self.load(txid)?;
        let bad = |m: &str| Err(SigpactError::new(E_BAD_STATE, m.to_string()));
        if !matches!(c.state, TxState::Executing | TxState::WaitingApproval) {
            return bad("transfer only while EXECUTING or WAITING_APPROVAL");
        }
        if !c.contract.transferable {
            return bad("contract does not permit transfer");
        }
        let i = match c.steps.iter().position(|s| s.spec.step_id == sid) {
            Some(i) => i,
            None => return bad("unknown step"),
        };
        if c.steps[i].state != "Accepted" || c.steps[i].transfer.is_some() {
            return bad("step is not in a transferable state");
        }
        if c.steps[i].owner == successor || !c.admitted.contains(successor) {
            return bad("successor must be another admitted participant");
        }
        let id = random_id("xfer");
        c.steps[i].transfer = Some(TransferRec { id: id.clone(), from: c.steps[i].owner.clone(), successor: successor.into(), phase: "Init".into(), checkpoint: None });
        self.commit(&c, vec![(Some(sid.into()), "TRANSFER_PROPOSED", mp(vec![("transfer_id", t(&id)), ("from", t(&c.steps[i].owner)), ("successor", t(successor))]))])?;
        self.transfer_advance(&mut c, i)?;
        Ok(id)
    }
    pub fn step_owner(&self, txid: &str, sid: &str) -> Result<(String, bool)> {
        let c = self.load(txid)?;
        let s = c.steps.iter().find(|s| s.spec.step_id == sid).ok_or_else(|| SigpactError::new(E_BAD_STATE, "unknown step"))?;
        Ok((s.owner.clone(), s.transfer.is_some()))
    }
    fn transfer_abort(&self, c: &mut CTx, i: usize, why: &str) -> Result<()> {
        let tr = c.steps[i].transfer.clone().expect("transfer");
        let sid = c.steps[i].spec.step_id.clone();
        let pl = mp(vec![("transfer_id", t(&tr.id)), ("step_id", t(&sid)), ("reason", t(why))]);
        let _ = self.call(c, &tr.from, MsgType::TransferReject, pl.clone(), None);
        if tr.phase != "Init" {
            let _ = self.call(c, &tr.successor, MsgType::TransferReject, pl, None);
        }
        c.steps[i].transfer = None;
        self.commit(c, vec![(Some(sid), "TRANSFER_ABORTED", mp(vec![("transfer_id", t(&tr.id)), ("reason", t(why))]))])
    }
    /// Advance one transfer as far as the network allows. Ok(true) = finished (done or aborted).
    fn transfer_advance(&self, c: &mut CTx, i: usize) -> Result<bool> {
        loop {
            let tr = match c.steps[i].transfer.clone() {
                Some(tr) => tr,
                None => return Ok(true),
            };
            let sid = c.steps[i].spec.step_id.clone();
            let base = |extra: Vec<(&str, Value)>| {
                let mut v = vec![("transfer_id", t(&tr.id)), ("step_id", t(&sid)), ("successor", t(&tr.successor)), ("from", t(&tr.from))];
                v.extend(extra);
                mp(v)
            };
            match tr.phase.as_str() {
                "Init" => match self.call(c, &tr.from, MsgType::TransferPropose, base(vec![]), None) {
                    Ok(r) if r.mtype() == MsgType::TransferCheckpoint && txt(&r.payload, "transfer_id") == tr.id => {
                        let cp = canonical_bytes(&r)?;
                        let x = c.steps[i].transfer.as_mut().unwrap();
                        x.checkpoint = Some(serde_bytes::ByteBuf::from(cp));
                        x.phase = "Frozen".into();
                        self.commit(c, vec![(Some(sid), "TRANSFER_CHECKPOINTED", mp(vec![("transfer_id", t(&tr.id))]))])?;
                    }
                    Ok(_) | Err(CallErr::Remote(_)) => {
                        self.transfer_abort(c, i, "current participant refused")?;
                        return Ok(true);
                    }
                    Err(_) => return Ok(false),
                },
                "Frozen" => {
                    let cp = tr.checkpoint.clone().map(|b| b.into_vec()).unwrap_or_default();
                    match self.call(c, &tr.successor, MsgType::TransferPropose, base(vec![("checkpoint_envelope", Value::Bytes(cp))]), None) {
                        Ok(r) if r.mtype() == MsgType::TransferAccept && txt(&r.payload, "transfer_id") == tr.id => {
                            c.steps[i].transfer.as_mut().unwrap().phase = "Accepted".into();
                            self.commit(c, vec![(Some(sid), "TRANSFER_SUCCESSOR_ACCEPTED", mp(vec![("transfer_id", t(&tr.id))]))])?;
                        }
                        Ok(_) | Err(CallErr::Remote(_)) => {
                            self.transfer_abort(c, i, "successor refused")?;
                            return Ok(true);
                        }
                        Err(_) => return Ok(false),
                    }
                }
                "Accepted" => match self.call(c, &tr.from, MsgType::TransferCommit, base(vec![("new_owner", t(&tr.successor))]), None) {
                    Ok(_) => {
                        c.steps[i].transfer.as_mut().unwrap().phase = "Released".into();
                        self.commit(c, vec![(Some(sid), "TRANSFER_PREVIOUS_RELEASED", mp(vec![("transfer_id", t(&tr.id))]))])?;
                    }
                    Err(CallErr::Remote(_)) => {
                        self.transfer_abort(c, i, "previous participant refused release")?;
                        return Ok(true);
                    }
                    Err(_) => return Ok(false),
                },
                _ => match self.call(c, &tr.successor, MsgType::TransferCommit, base(vec![("new_owner", t(&tr.successor))]), None) {
                    Ok(_) => {
                        c.steps[i].owner = tr.successor.clone();
                        c.steps[i].transfer = None;
                        self.commit(c, vec![(Some(sid), "TRANSFER_COMMITTED", mp(vec![("transfer_id", t(&tr.id)), ("new_owner", t(&tr.successor))]))])?;
                        return Ok(true);
                    }
                    Err(_) => return Ok(false),
                },
            }
        }
    }
    fn reconcile(&self, c: &mut CTx) -> Result<Next> {
        // a crash while Started means the START may have been sent
        for s in c.steps.iter_mut() {
            if s.state == "Started" {
                s.state = "Unknown".into();
            }
        }
        let i = match c.steps.iter().position(|s| s.state == "Unknown") {
            Some(i) => i,
            None => {
                self.transition(c, TxState::Executing, "nothing left to reconcile", vec![])?;
                return Ok(Next::Continue);
            }
        };
        let s = c.steps[i].clone();
        let sid = s.spec.step_id.clone();
        let r = match self.call(c, &s.owner, MsgType::ReconcileRequest, mp(vec![("step_id", t(&sid)), ("idempotency_key", t(&s.idem_key))]), Some(s.idem_key.clone())) {
            Ok(r) if r.mtype() == MsgType::ReconcileResult => r,
            Ok(_) | Err(CallErr::Remote(_)) => {
                c.note = "reconcile refused".into();
                self.transition(c, TxState::ManualIntervention, "reconcile refused", vec![(Some(sid), "MANUAL_REQUIRED", Value::Null)])?;
                return Ok(Next::Wait);
            }
            Err(_) => return Ok(Next::Wait),
        };
        let status = txt(&r.payload, "status");
        match status.as_str() {
            "executed" => match self.verify_receipt(c, &s, &r.payload) {
                Some((output, sr)) => {
                    c.steps[i].state = "Succeeded".into();
                    c.steps[i].output = Some(output);
                    c.steps[i].receipt = Some(sr.clone());
                    self.commit(c, vec![(Some(sid.clone()), "RECONCILE_RESULT", mp(vec![("status", t("executed"))])), (Some(sid), "STEP_RESULT", mp(vec![("receipt", to_value(&sr)?)]))])?;
                    Ok(Next::Continue)
                }
                None => {
                    self.transition(c, TxState::ManualIntervention, "reconcile receipt invalid", vec![])?;
                    Ok(Next::Wait)
                }
            },
            "not_executed" if flag(&r.payload, "authoritative") || s.spec.effect.retry_safe() => {
                match self.call(c, &s.owner, MsgType::RetryRequest, mp(vec![("step_id", t(&sid))]), None) {
                    Ok(a) if a.mtype() == MsgType::StepAccept => {
                        c.steps[i].state = "Accepted".into();
                        self.commit(c, vec![(Some(sid.clone()), "RECONCILE_RESULT", mp(vec![("status", t("not_executed"))])), (Some(sid), "RETRY_AUTHORIZED", Value::Null)])?;
                        Ok(Next::Continue)
                    }
                    Err(CallErr::NotDelivered(_)) | Err(CallErr::Unknown(_)) => Ok(Next::Wait),
                    _ => {
                        self.transition(c, TxState::ManualIntervention, "retry refused", vec![])?;
                        Ok(Next::Wait)
                    }
                }
            }
            _ => {
                // unknown / unsupported / non-authoritative: cannot prove either way
                self.commit(c, vec![(Some(sid.clone()), "RECONCILE_RESULT", mp(vec![("status", Value::Text(status))]))])?;
                if s.spec.compensation.is_some() {
                    c.steps[i].maybe_effect = true;
                    c.steps[i].state = "Failed".into();
                    c.reason = Some("RECONCILE".into());
                    self.transition(c, TxState::Compensating, "outcome unprovable; compensating (declared, idempotent)", vec![])?;
                } else {
                    self.transition(c, TxState::ManualIntervention, "outcome unprovable and no compensation declared", vec![(Some(sid), "MANUAL_REQUIRED", Value::Null)])?;
                }
                Ok(Next::Continue)
            }
        }
    }
    fn compensate(&self, c: &mut CTx) -> Result<Next> {
        let mut todo: Vec<usize> = (0..c.steps.len()).filter(|&i| (c.steps[i].state == "Succeeded" || c.steps[i].maybe_effect) && c.steps[i].spec.compensation.is_some() && c.steps[i].comp_state.as_deref() != Some("Completed")).collect();
        todo.sort_by_key(|&i| std::cmp::Reverse(c.steps[i].order));
        if let Some(&i) = todo.first() {
            let s = c.steps[i].clone();
            let sid = s.spec.step_id.clone();
            c.steps[i].comp_state = Some("Requested".into());
            self.commit(c, vec![(Some(sid.clone()), "COMP_REQUESTED", Value::Null)])?;
            let reason = if c.cancel_envelope.is_some() && c.reason.as_deref() == Some("CANCEL") { "CANCEL" } else if c.reason.as_deref() == Some("EXPIRY") { "EXPIRY" } else if c.reason.as_deref() == Some("RECONCILE") { "RECONCILE" } else { "FAILURE" };
            let mut pl = vec![("step_id", t(&sid)), ("reason", t(reason)), ("operation_type", t(&s.spec.compensation.as_ref().unwrap().operation_type))];
            if reason == "CANCEL" {
                pl.push(("initiator_envelope", Value::Bytes(c.cancel_envelope.clone().unwrap())));
            }
            return match self.call(c, &s.owner, MsgType::CompensationRequest, mp(pl), None) {
                Ok(r) if r.mtype() == MsgType::CompensationResult => {
                    c.steps[i].comp_state = Some("Completed".into());
                    self.commit(c, vec![(Some(sid), "COMP_COMPLETED", Value::Null)])?;
                    Ok(Next::Continue)
                }
                Ok(r) => {
                    c.steps[i].comp_attempts += 1;
                    if flag(&r.payload, "retryable") && c.steps[i].comp_attempts < c.contract.retry.max_attempts {
                        return Ok(Next::Continue);
                    }
                    c.steps[i].comp_state = Some("Failed".into());
                    self.transition(c, TxState::ManualIntervention, "compensation failed", vec![(Some(sid), "COMP_FAILED", mp(vec![("reason", t(&txt(&r.payload, "reason")))]))])?;
                    Ok(Next::Wait)
                }
                Err(CallErr::Remote(e)) => {
                    c.steps[i].comp_state = Some("Failed".into());
                    self.transition(c, TxState::ManualIntervention, "compensation refused", vec![(Some(sid), "COMP_FAILED", mp(vec![("reason", Value::Text(e.to_string()))]))])?;
                    Ok(Next::Wait)
                }
                Err(_) => Ok(Next::Wait), // idempotent at the participant; retried on next tick
            };
        }
        // nothing left to compensate: anything effective but not compensable keeps us out of CANCELLED
        let stuck: Vec<String> = c.steps.iter().filter(|s| s.spec.effect.has_effect() && (s.state == "Succeeded" || s.maybe_effect) && s.comp_state.as_deref() != Some("Completed")).map(|s| s.spec.step_id.clone()).collect();
        if !stuck.is_empty() {
            self.transition(c, TxState::ManualIntervention, &format!("effects without compensation remain: {:?}", stuck), vec![(None, "MANUAL_REQUIRED", Value::Null)])?;
            return Ok(Next::Wait);
        }
        let to = if c.reason.as_deref() == Some("CANCEL") { TxState::Cancelled } else { TxState::Failed };
        self.transition(c, to, "all compensations completed", vec![])?;
        self.close_all(c)?;
        Ok(Next::Wait)
    }

    // ---------------- operator / evidence ----------------
    /// Operator resolution of MANUAL_INTERVENTION_REQUIRED (no wire message exists for this in the draft).
    pub fn manual_resolve(&self, txid: &str, action: &str) -> Result<TxState> {
        let _g = self.lock.lock().unwrap();
        let mut c = self.load(txid)?;
        if c.state != TxState::ManualIntervention {
            return Err(SigpactError::new(E_BAD_STATE, "not in MANUAL_INTERVENTION_REQUIRED"));
        }
        let ev = vec![(None, "MANUAL_RESOLVED", mp(vec![("action", t(action))]))];
        match action {
            "retry_compensation" => {
                for s in c.steps.iter_mut() {
                    if s.comp_state.as_deref() == Some("Failed") {
                        s.comp_state = None;
                        s.comp_attempts = 0;
                    }
                }
                self.transition(&mut c, TxState::Compensating, "operator: retry compensation", ev)?;
            }
            "abandon" => {
                self.transition(&mut c, TxState::Failed, "operator: abandoned with unresolved conditions", ev)?;
                self.close_all(&mut c)?;
            }
            _ => return Err(SigpactError::new(E_BAD_STATE, "unknown action")),
        }
        Ok(c.state)
    }
    pub fn bundle(&self, txid: &str, others: BTreeMap<String, Vec<sigpact_core::eventlog::Event>>) -> Result<Bundle> {
        let c = self.load(txid)?;
        let mut logs = others;
        logs.insert(self.cfg.id.clone(), self.store.events(txid)?);
        Ok(Bundle { format: BUNDLE_FORMAT.into(), transaction_id: txid.into(), final_state: c.state.as_str().into(), create_envelope: c.create_bytes, logs, coordinator_id: self.cfg.id.clone() })
    }
    pub fn http_handler(self: &Arc<Self>) -> Handler {
        let me = self.clone();
        Arc::new(move |b: &[u8]| {
            let r = me.handle(b);
            if matches!(r, Reply::Bytes(_)) {
                // kick the driver in the background so the initiator's call returns quickly
                let m2 = me.clone();
                if let Ok(env) = sigpact_core::canon::decode_limited(b) {
                    if let Some(Value::Text(tx)) = map_get(&env, "transaction_id") {
                        let tx = tx.clone();
                        std::thread::spawn(move || {
                            let _ = m2.drive(&tx);
                        });
                    }
                }
            }
            r
        })
    }
}
