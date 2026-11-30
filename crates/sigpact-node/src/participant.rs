//! Participant (Profile C): admission, leases, step execution with idempotency, reconciliation,
//! compensation, responsibility transfer. It validates everything independently of the coordinator.
use crate::executor::*;
use crate::net::Reply;
use crate::store::{Store, Tx};
use sigpact_core::canon::*;
use sigpact_core::error::*;
use sigpact_core::identity::*;
use sigpact_core::model::*;
use sigpact_core::state::*;
use sigpact_core::wire::*;
use sigpact_core::{SigpactError, Result, Value};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub struct Clock(pub Arc<AtomicI64>);
impl Clock {
    pub fn now(&self) -> u64 {
        (now_ms() as i64 + self.0.load(Ordering::SeqCst)) as u64
    }
    pub fn skew(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

pub mod fault {
    pub const BEFORE_DELIVERY: &str = "before_delivery";
    pub const AFTER_DELIVERY: &str = "after_delivery"; // processed and persisted, reply withheld
    pub const BEFORE_EXTERNAL_OP: &str = "before_external_op";
    pub const AFTER_EXTERNAL_OP: &str = "after_external_op";
    pub const BEFORE_RECEIPT: &str = "before_receipt";
    pub const AFTER_RECEIPT: &str = "after_receipt";
    pub const BEFORE_EVENT_PERSIST: &str = "before_event_persist";
    pub const AFTER_EVENT_PERSIST: &str = "after_event_persist";
    pub const DURING_TRANSFER: &str = "during_transfer";
    pub const DURING_COMPENSATION: &str = "during_compensation";
}
#[derive(Default)]
pub struct Faults(Mutex<HashMap<String, (u64, u32)>>);
impl Faults {
    /// Arm a one-shot (or `times`-shot) hang of `ms` milliseconds at `point`; optionally restricted to a message type.
    pub fn arm(&self, point: &str, ms: u64, times: u32) {
        self.0.lock().unwrap().insert(point.into(), (ms, times));
    }
    fn take(&self, point: &str) -> Option<u64> {
        let mut g = self.0.lock().unwrap();
        if let Some((ms, n)) = g.get_mut(point) {
            if *n > 0 {
                *n -= 1;
                return Some(*ms);
            }
        }
        None
    }
}

pub struct ParticipantConfig {
    pub id: String,
    pub org: String,
    pub trusted_initiators: Keyring,
    pub trusted_coordinators: Keyring,
    pub max_amount: Option<u64>,
    pub reject_ops: Vec<String>,
}
#[derive(Serialize, Deserialize, Clone)]
struct Admission {
    #[serde(with = "serde_bytes")]
    create_bytes: Vec<u8>,
    #[serde(with = "serde_bytes")]
    contract_hash: Vec<u8>,
    coordinator_id: String,
    lease_expiration: u64,
    state: String,
    final_state: Option<String>,
    revoked_approvals: Vec<String>,
}
#[derive(Serialize, Deserialize, Clone)]
struct PStep {
    spec: StepSpec,
    idem_key: String,
    status: String, // Proposed Accepted Started Succeeded Unknown
    owner: bool,
    frozen: bool,
    attempts: u32,
    comp_declared: bool,
    comp_done: bool,
    receipt: Option<SignedReceipt>,
    output: Option<Value>,
    transfer_id: Option<String>,
    #[serde(default)]
    successor: Option<String>,
}
#[derive(Serialize, Deserialize, Clone)]
struct IdemRec {
    #[serde(with = "serde_bytes")]
    fingerprint: Vec<u8>,
    done: bool,
}
enum Flow {
    Err(SigpactError),
    Hang(u64),
}
impl From<SigpactError> for Flow {
    fn from(e: SigpactError) -> Self {
        Flow::Err(e)
    }
}
type Out = std::result::Result<(MsgType, Value), Flow>;
fn m(pairs: Vec<(&str, Value)>) -> Value {
    Value::Map(pairs.into_iter().map(|(k, v)| (Value::Text(k.into()), v)).collect())
}
fn t(s: &str) -> Value {
    Value::Text(s.into())
}
fn failure(code: &str, reason: &str, retryable: bool, effect: bool) -> (MsgType, Value) {
    (MsgType::StepFailure, m(vec![("code", t(code)), ("reason", t(reason)), ("retryable", Value::Bool(retryable)), ("effect_occurred", Value::Bool(effect))]))
}
fn tx_err(code: &'static str, msg: &str) -> Flow {
    Flow::Err(SigpactError::new(code, msg))
}
fn get_text(v: &Value, k: &str) -> Result<String> {
    match map_get(v, k) {
        Some(Value::Text(s)) => Ok(s.clone()),
        _ => Err(SigpactError::new(E_MALFORMED, format!("missing {}", k))),
    }
}
fn get_bytes(v: &Value, k: &str) -> Option<Vec<u8>> {
    match map_get(v, k) {
        Some(Value::Bytes(b)) => Some(b.clone()),
        _ => None,
    }
}

pub struct Participant {
    pub cfg: ParticipantConfig,
    pub kp: Keypair,
    pub store: Store,
    pub exec: Arc<dyn Executor>,
    pub faults: Faults,
    pub clock: Clock,
    lock: Mutex<()>,
}
impl Participant {
    pub fn new(cfg: ParticipantConfig, kp: Keypair, store: Store, exec: Arc<dyn Executor>, clock: Clock) -> Participant {
        Participant { cfg, kp, store, exec, faults: Faults::default(), clock, lock: Mutex::new(()) }
    }
    pub fn public(&self) -> Vec<u8> {
        self.kp.public()
    }
    fn lookup(&self, id: &str) -> Option<Vec<u8>> {
        self.cfg.trusted_coordinators.get(id).cloned()
    }
    fn fault(&self, p: &str) -> std::result::Result<(), Flow> {
        match self.faults.take(p) {
            Some(ms) => Err(Flow::Hang(ms)),
            None => Ok(()),
        }
    }
    /// Entry point for one inbound HTTP body.
    pub fn handle(&self, bytes: &[u8]) -> Reply {
        let _g = self.lock.lock().unwrap();
        let now = self.clock.now();
        let env = match open(bytes, &|id| self.lookup(id), now) {
            Ok(e) => e,
            Err(e) => return Reply::Error(e),
        };
        // only the coordinator speaks to a participant, and only coordinator-role messages
        if !role_may_send(Role::Coordinator, env.mtype()) {
            return Reply::Error(SigpactError::new(E_UNAUTHORIZED_ROLE, format!("{} not allowed for coordinator role", env.message_type)));
        }
        if let Some(ms) = self.faults.take(fault::BEFORE_DELIVERY) {
            return Reply::Hang(ms);
        }
        // duplicate delivery: replay the stored response
        match self.store.atomic(|tx| tx.cached_response(&env.message_id)) {
            Ok(Some(r)) => return Reply::Bytes(r),
            Ok(None) => {}
            Err(e) => return Reply::Error(e),
        }
        match self.store.atomic(|tx| tx.last_in(&env.participant_id, &env.transaction_id)) {
            Ok(last) if env.sequence <= last => return Reply::Error(SigpactError::new(E_REPLAY, format!("sequence {} <= {}", env.sequence, last))),
            Err(e) => return Reply::Error(e),
            _ => {}
        }
        let out = self.dispatch(&env);
        match out {
            Err(Flow::Hang(ms)) => Reply::Hang(ms),
            Err(Flow::Err(e)) => Reply::Error(e),
            Ok((mt, payload)) => {
                let sealed = self.store.atomic(|tx| {
                    let seq = tx.next_seq(&env.transaction_id)?;
                    let (_, bytes) = seal(Draft { kp: &self.kp, tx: &env.transaction_id, mtype: mt, sequence: seq, correlation_id: Some(env.message_id.clone()), idempotency_key: env.idempotency_key.clone(), payload, ttl_ms: 600_000, now: self.clock.now() })?;
                    tx.cache_response(&env.message_id, &bytes)?;
                    tx.set_last_in(&env.participant_id, &env.transaction_id, env.sequence)?;
                    Ok(bytes)
                });
                match sealed {
                    Ok(b) => {
                        if let Some(ms) = self.faults.take(fault::AFTER_DELIVERY) {
                            return Reply::Hang(ms);
                        }
                        Reply::Bytes(b)
                    }
                    Err(e) => Reply::Error(e),
                }
            }
        }
    }
    fn dispatch(&self, env: &Envelope) -> Out {
        let txid = env.transaction_id.clone();
        match env.mtype() {
            MsgType::TransactionPropose => self.propose(env),
            MsgType::TransactionStatus => self.status(&txid),
            _ => {
                let adm: Admission = self.store.get("adm", &txid)?.ok_or_else(|| tx_err(E_UNKNOWN_TX, "no admission"))?;
                if env.participant_id != adm.coordinator_id {
                    return Err(tx_err(E_UNAUTHORIZED_ROLE, "not the transaction's coordinator"));
                }
                match env.mtype() {
                    MsgType::CompensationDeclare => self.declare(env, &adm),
                    MsgType::StepAssign => self.assign(env, &adm),
                    MsgType::StepStart => self.start(env, &adm),
                    MsgType::ReconcileRequest => self.reconcile(env, &adm),
                    MsgType::RetryRequest => self.retry(env, &adm),
                    MsgType::CompensationRequest => self.compensate(env, &adm),
                    MsgType::TransferPropose => self.transfer_propose(env, &adm),
                    MsgType::TransferCommit => self.transfer_commit(env, &adm),
                    MsgType::TransferReject => self.transfer_reject(env, &adm),
                    MsgType::ParticipantHeartbeat => self.heartbeat(env, adm),
                    MsgType::ParticipantRevoke => self.set_state(&txid, adm, "REVOKED", None),
                    MsgType::TransactionCancel => self.cancel(env, adm),
                    MsgType::TransactionClose => {
                        let fs = get_text(&env.payload, "final_state").ok();
                        self.set_state(&txid, adm, "CLOSED", fs)
                    }
                    MsgType::ApprovalRevoke => self.approval_revoke(env, adm),
                    other => Err(tx_err(E_UNAUTHORIZED_ROLE, &format!("unsupported at participant: {}", other.as_str()))),
                }
            }
        }
    }
    fn event(&self, tx: &Tx, txid: &str, step: Option<&str>, etype: &str, payload: Value) -> Result<()> {
        tx.append_event(&self.kp, txid, step, etype, payload, self.clock.now())?;
        Ok(())
    }
    fn load(&self, adm: &Admission) -> Result<(Contract, Plan)> {
        let ce = open(&adm.create_bytes, &|id| self.cfg.trusted_initiators.get(id).cloned(), 0)?;
        let cp: CreatePayload = ce.payload_as()?;
        Ok((cp.contract, cp.plan))
    }
    fn step(&self, txid: &str, sid: &str) -> std::result::Result<PStep, Flow> {
        self.store.get::<PStep>("step", &format!("{}/{}", txid, sid))?.ok_or_else(|| tx_err(E_NOT_ASSIGNED, &format!("step {} not assigned to this participant", sid)))
    }
    fn put_step(&self, tx: &Tx, txid: &str, s: &PStep) -> Result<()> {
        tx.put("step", &format!("{}/{}", txid, s.spec.step_id), s)
    }
    fn active(&self, adm: &Admission) -> std::result::Result<(), Flow> {
        if adm.state != "ACTIVE" {
            return Err(tx_err(E_BAD_STATE, &format!("participation is {}", adm.state)));
        }
        Ok(())
    }

    // ---- admission (6.1)
    fn propose(&self, env: &Envelope) -> Out {
        let txid = &env.transaction_id;
        let reject = |code: &str, why: String| Ok((MsgType::TransactionReject, m(vec![("code", t(code)), ("reason", Value::Text(why))])));
        let create_bytes = get_bytes(&env.payload, "create_envelope").ok_or_else(|| tx_err(E_MALFORMED, "missing create_envelope"))?;
        let lease = match map_get(&env.payload, "lease_expiration") {
            Some(Value::Integer(i)) => i128::from(*i) as u64,
            _ => return Err(tx_err(E_MALFORMED, "lease_expiration")),
        };
        // 1. authenticate: initiator-signed create, coordinator-signed proposal
        let ce = match open(&create_bytes, &|id| self.cfg.trusted_initiators.get(id).cloned(), self.clock.now()) {
            Ok(c) => c,
            Err(e) => return reject(e.code, format!("create envelope: {}", e.msg)),
        };
        let cp: CreatePayload = ce.payload_as()?;
        let (c, plan) = (cp.contract, cp.plan);
        // 2. validate contract
        let chash = c.hash()?;
        if let Some(existing) = self.store.get::<Admission>("adm", txid)? {
            if existing.contract_hash == chash {
                return Ok((MsgType::TransactionAccept, m(vec![("record", to_value(&self.record(&c, &chash, existing.lease_expiration))?)])));
            }
            return reject(E_CONTRACT_MISMATCH, "transaction already admitted with a different contract".into());
        }
        if c.transaction_id != *txid || ce.transaction_id != *txid {
            return reject(E_CONTRACT_MISMATCH, "transaction id mismatch".into());
        }
        if c.initiator.id != ce.participant_id || c.coordinator.id != env.participant_id {
            return reject(E_CONTRACT_MISMATCH, "contract parties do not match signers".into());
        }
        if self.cfg.trusted_coordinators.get(&c.coordinator.id) != Some(&c.coordinator.pubkey) || self.cfg.trusted_initiators.get(&c.initiator.id) != Some(&c.initiator.pubkey) {
            return reject(E_UNKNOWN_SENDER, "contract party keys differ from locally trusted keys".into());
        }
        if c.version != 1 {
            return reject(E_UNSUPPORTED_VERSION, "contract version".into());
        }
        match c.party(&self.cfg.id) {
            Some(p) if p.pubkey == self.kp.public() => {}
            _ => return reject(E_CONTRACT_MISMATCH, "I am not a (correctly keyed) participant of this contract".into()),
        }
        if let Err(e) = plan.validate(&c) {
            return reject(e.code, e.msg);
        }
        let now = self.clock.now();
        if now >= c.expires_at {
            return reject(E_EXPIRED, "contract already expired".into());
        }
        // 3-6 capability, authorization policy, resources, deadlines
        if let (Some(a), Some(max)) = (c.max_amount, self.cfg.max_amount) {
            if a > max {
                return reject("E_POLICY", format!("contract limit {} exceeds my policy limit {}", a, max));
            }
        }
        let mine: Vec<&StepSpec> = plan.steps.iter().filter(|s| s.participant_id == self.cfg.id).collect();
        for s in &mine {
            if !self.exec.supports(&s.operation_type) || self.cfg.reject_ops.contains(&s.operation_type) {
                return reject("E_CAPABILITY", format!("operation {} not supported/allowed", s.operation_type));
            }
            if s.deadline_ms == 0 {
                return reject("E_POLICY", "step without deadline".into());
            }
        }
        if lease <= now {
            return reject(E_LEASE_EXPIRED, "lease already expired".into());
        }
        self.store.atomic(|tx| {
            tx.put("adm", txid, &Admission { create_bytes: create_bytes.clone(), contract_hash: chash.clone(), coordinator_id: env.participant_id.clone(), lease_expiration: lease, state: "ACTIVE".into(), final_state: None, revoked_approvals: vec![] })?;
            for s in &mine {
                let ps = PStep { spec: (*s).clone(), idem_key: s.idempotency_key(txid)?, status: "Proposed".into(), owner: true, frozen: false, attempts: 0, comp_declared: false, comp_done: false, receipt: None, output: None, transfer_id: None, successor: None };
                self.put_step(tx, txid, &ps)?;
            }
            self.event(tx, txid, None, "ADMITTED", m(vec![("contract_hash", Value::Bytes(chash.clone())), ("lease_expiration", Value::Integer(lease.into()))]))
        })?;
        Ok((MsgType::TransactionAccept, m(vec![("record", to_value(&self.record(&c, &chash, lease))?)])))
    }
    fn record(&self, c: &Contract, chash: &[u8], lease: u64) -> ParticipantRecord {
        ParticipantRecord {
            participant_id: self.cfg.id.clone(),
            organization_id: self.cfg.org.clone(),
            agent_identity_reference: hex(&self.kp.public()),
            accepted_contract_hash: chash.to_vec(),
            assigned_roles: c.responsibilities.get(&self.cfg.id).cloned().unwrap_or_default(),
            authorization_reference: format!("contract:{}", hex(chash)),
            participation_state: "ACTIVE".into(),
            lease_expiration: lease,
        }
    }
    fn declare(&self, env: &Envelope, adm: &Admission) -> Out {
        self.active(adm)?;
        let sid = get_text(&env.payload, "step_id")?;
        let mut ps = self.step(&env.transaction_id, &sid)?;
        let declared = map_get(&env.payload, "compensation").cloned().unwrap_or(Value::Null);
        let planned = to_value(&ps.spec.compensation)?;
        if hash_value(&declared)? != hash_value(&planned)? {
            return Ok((MsgType::CompensationFailure, m(vec![("step_id", t(&sid)), ("code", t(E_COMPENSATION_MISMATCH)), ("reason", t("declared compensation differs from signed plan"))])));
        }
        ps.comp_declared = true;
        self.store.atomic(|tx| {
            self.put_step(tx, &env.transaction_id, &ps)?;
            self.event(tx, &env.transaction_id, Some(&sid), "COMP_DECLARED", Value::Null)
        })?;
        Ok((MsgType::CompensationAccept, m(vec![("step_id", t(&sid))])))
    }
    fn assign(&self, env: &Envelope, adm: &Admission) -> Out {
        self.active(adm)?;
        let sid = get_text(&env.payload, "step_id")?;
        let mut ps = self.step(&env.transaction_id, &sid)?;
        if !ps.owner || ps.frozen {
            return Ok(failure(E_NOT_ASSIGNED, "not the owner of this step", false, false));
        }
        if env.idempotency_key.as_deref() != Some(&ps.idem_key) || get_text(&env.payload, "idempotency_key").ok().as_deref() != Some(&ps.idem_key) {
            return Ok(failure(E_PLAN_MISMATCH, "idempotency key not derived from (tx, step, op, input hash)", false, false));
        }
        if get_bytes(&env.payload, "input_hash") != Some(ps.spec.input_hash()?) || get_text(&env.payload, "operation_type")? != ps.spec.operation_type {
            return Ok(failure(E_PLAN_MISMATCH, "assignment differs from signed plan", false, false));
        }
        if ps.status == "Proposed" {
            ps.status = "Accepted".into();
        }
        self.store.atomic(|tx| {
            self.put_step(tx, &env.transaction_id, &ps)?;
            self.event(tx, &env.transaction_id, Some(&sid), "STEP_ACCEPTED", Value::Null)
        })?;
        Ok((MsgType::StepAccept, m(vec![("step_id", t(&sid))])))
    }
    fn heartbeat(&self, env: &Envelope, mut adm: Admission) -> Out {
        if let Some(Value::Integer(i)) = map_get(&env.payload, "lease_expiration") {
            let l = i128::from(*i) as u64;
            if l > adm.lease_expiration {
                adm.lease_expiration = l;
            }
        }
        let l = adm.lease_expiration;
        self.store.atomic(|tx| {
            tx.put("adm", &env.transaction_id, &adm)?;
            self.event(tx, &env.transaction_id, None, "LEASE_RENEWED", m(vec![("lease_expiration", Value::Integer(l.into()))]))
        })?;
        Ok((MsgType::ParticipantHeartbeat, m(vec![("lease_expiration", Value::Integer(l.into())), ("state", t(&adm.state))])))
    }
    fn set_state(&self, txid: &str, mut adm: Admission, st: &str, fs: Option<String>) -> Out {
        adm.state = st.into();
        if fs.is_some() {
            adm.final_state = fs;
        }
        self.store.atomic(|tx| {
            tx.put("adm", txid, &adm)?;
            self.event(tx, txid, None, &format!("PARTICIPATION_{}", st), Value::Null)
        })?;
        Ok((MsgType::TransactionStatus, m(vec![("state", t(st))])))
    }
    fn cancel(&self, env: &Envelope, adm: Admission) -> Out {
        let ie = get_bytes(&env.payload, "initiator_envelope").ok_or_else(|| tx_err(E_MALFORMED, "cancel must carry the initiator's signed cancel"))?;
        let ce = open(&ie, &|id| self.cfg.trusted_initiators.get(id).cloned(), self.clock.now())?;
        if ce.mtype() != MsgType::TransactionCancel || ce.transaction_id != env.transaction_id {
            return Err(tx_err(E_BAD_STATE, "not a cancel for this transaction"));
        }
        self.set_state(&env.transaction_id, adm, "CANCEL_REQUESTED", None)
    }
    fn approval_revoke(&self, env: &Envelope, mut adm: Admission) -> Out {
        let (c, _) = self.load(&adm)?;
        let inner = get_bytes(&env.payload, "inner").ok_or_else(|| tx_err(E_MALFORMED, "inner"))?;
        let ie = open(&inner, &|id| c.approvers.iter().find(|a| a.id == id).map(|a| a.pubkey.clone()), 0)?;
        if ie.mtype() != MsgType::ApprovalRevoke {
            return Err(tx_err(E_APPROVAL_INVALID, "not a revoke"));
        }
        let aid = get_text(&ie.payload, "approval_id")?;
        adm.revoked_approvals.push(aid);
        self.store.put("adm", &env.transaction_id, &adm)?;
        Ok((MsgType::TransactionStatus, m(vec![("state", t("ACK"))])))
    }
    fn status(&self, txid: &str) -> Out {
        let adm: Option<Admission> = self.store.get("adm", txid)?;
        Ok((MsgType::TransactionStatus, m(vec![("state", t(&adm.map(|a| a.state).unwrap_or_else(|| "UNKNOWN".into())))])))
    }

    // ---- execution
    fn verify_deps(&self, c: &Contract, ps: &PStep, p: &Value) -> std::result::Result<BTreeMap<String, Value>, Flow> {
        let mut out = BTreeMap::new();
        let deps = map_get(p, "dependencies").cloned().unwrap_or(Value::Null);
        for d in &ps.spec.deps {
            let entry = map_get(&deps, d).ok_or_else(|| tx_err(E_MALFORMED, &format!("missing dependency output {}", d)))?;
            let sr: SignedReceipt = from_value(map_get(entry, "receipt").ok_or_else(|| tx_err(E_MALFORMED, "dep receipt"))?)?;
            let output = map_get(entry, "output").cloned().ok_or_else(|| tx_err(E_MALFORMED, "dep output"))?;
            let key = c.participants.iter().find(|x| x.id == sr.receipt.participant_id).map(|x| x.pubkey.clone()).ok_or_else(|| tx_err(E_BAD_SIGNATURE, "dep receipt from unknown participant"))?;
            sr.verify(&key)?;
            if sr.receipt.output_hash != hash_value(&output)? || sr.receipt.step_id != *d || sr.receipt.outcome != "succeeded" {
                return Err(tx_err(E_BAD_SIGNATURE, &format!("dependency {} output does not match its receipt", d)));
            }
            out.insert(d.clone(), output);
        }
        Ok(out)
    }
    fn start(&self, env: &Envelope, adm: &Admission) -> Out {
        self.active(adm)?;
        let txid = &env.transaction_id;
        let sid = get_text(&env.payload, "step_id")?;
        let mut ps = self.step(txid, &sid)?;
        let (c, _plan) = self.load(adm)?;
        if !ps.owner || ps.frozen {
            return Err(tx_err(E_NOT_ASSIGNED, "I am not responsible for this step"));
        }
        if ps.status == "Succeeded" {
            // duplicate START after success: return the stored result, never re-execute
            let r = ps.receipt.clone().unwrap();
            return Ok((MsgType::StepResult, m(vec![("step_id", t(&sid)), ("output", ps.output.clone().unwrap_or(Value::Null)), ("receipt", to_value(&r)?)])));
        }
        if ps.status == "Proposed" {
            return Err(tx_err(E_BAD_STATE, "step not yet accepted"));
        }
        let now = self.clock.now();
        if now >= c.expires_at {
            return Err(tx_err(E_EXPIRED, "contract expired"));
        }
        if ps.spec.effect.has_effect() && now >= adm.lease_expiration {
            return Err(tx_err(E_LEASE_EXPIRED, "lease expired: new side effects are not authorized"));
        }
        let deps = self.verify_deps(&c, &ps, &env.payload)?;
        if let Some(g) = &ps.spec.gate {
            if !gate_passes(g, deps.get(&g.step_id).unwrap_or(&Value::Null)) {
                return Ok(failure(E_GATE_FAILED, "gate condition on dependency output not satisfied", false, false));
            }
        }
        if c.requires_approval(&ps.spec) {
            let bytes = get_bytes(&env.payload, "approval").ok_or_else(|| tx_err(E_APPROVAL_REQUIRED, "operation requires human approval"))?;
            let ge = open(&bytes, &|id| c.approvers.iter().find(|a| a.id == id).map(|a| a.pubkey.clone()), now).map_err(|e| tx_err(E_APPROVAL_INVALID, &e.to_string()))?;
            let g: ApprovalGrant = ge.payload_as()?;
            let bad = ge.mtype() != MsgType::ApprovalGrant
                || ge.transaction_id != *txid
                || g.step_id != sid
                || g.op_hash != ps.spec.op_hash(txid)?
                || g.contract_hash != adm.contract_hash
                || g.valid_until < now
                || adm.revoked_approvals.contains(&g.approval_id);
            if bad {
                return Err(tx_err(E_APPROVAL_INVALID, "approval is not bound to this exact operation/contract, expired, or revoked"));
            }
        }
        // idempotency
        let ctx_hash = hash(&deps)?;
        let fp = hash(&(ps.spec.input_hash()?, serde_bytes::Bytes::new(&ctx_hash)))?;
        let rec: Option<IdemRec> = self.store.get("idem", &ps.idem_key)?;
        if let Some(r) = &rec {
            if r.fingerprint != fp {
                return Err(tx_err(E_IDEMPOTENCY_CONFLICT, "idempotency key reused with different parameters"));
            }
        }
        self.fault(fault::BEFORE_EXTERNAL_OP)?;
        let was_in_progress = rec.is_some() && ps.status == "Started";
        let req = ExecRequest { tx: txid.clone(), step_id: sid.clone(), op: ps.spec.operation_type.clone(), input: ps.spec.input.clone(), ctx: to_value(&deps)?, idem_key: ps.idem_key.clone() };
        if was_in_progress && !ps.spec.effect.retry_safe() {
            // A previous attempt may have reached the provider. Never repeat a non-idempotent op blindly.
            return match self.exec.reconcile(&ps.idem_key, &ps.spec.operation_type) {
                Reconcile::Executed(out) => self.finish(txid, &mut ps, out, &fp),
                Reconcile::NotExecuted { authoritative: true } => self.run(txid, &mut ps, &req, &fp),
                _ => Ok(failure(E_OUTCOME_UNKNOWN, "a previous attempt may have executed; reconcile first", false, true)),
            };
        }
        self.run(txid, &mut ps, &req, &fp)
    }
    fn run(&self, txid: &str, ps: &mut PStep, req: &ExecRequest, fp: &[u8]) -> Out {
        ps.status = "Started".into();
        ps.attempts += 1;
        let sid = ps.spec.step_id.clone();
        self.store.atomic(|tx| {
            tx.put("idem", &ps.idem_key, &IdemRec { fingerprint: fp.to_vec(), done: false })?;
            self.put_step(tx, txid, ps)?;
            self.event(tx, txid, Some(&sid), "STEP_STARTED", m(vec![("attempt", Value::Integer(ps.attempts.into()))]))
        })?;
        let res = self.exec.execute(req);
        self.fault(fault::AFTER_EXTERNAL_OP)?; // effect happened, nothing recorded yet
        match res {
            Ok(out) => self.finish(txid, ps, out, fp),
            Err(e) if !e.effect_maybe => {
                ps.status = "Accepted".into();
                self.store.atomic(|tx| {
                    tx.put("idem", &ps.idem_key, &IdemRec { fingerprint: fp.to_vec(), done: false })?; // keeps fingerprint binding
                    self.put_step(tx, txid, ps)?;
                    self.event(tx, txid, Some(&sid), "STEP_FAILED_NO_EFFECT", m(vec![("reason", Value::Text(e.msg.clone()))]))
                })?;
                Ok(failure("E_EXEC", &e.msg, e.retryable, false))
            }
            Err(e) => {
                ps.status = "Unknown".into();
                self.put_step_atomic(txid, ps, "STEP_OUTCOME_UNKNOWN", &e.msg)?;
                Ok(failure(E_OUTCOME_UNKNOWN, &e.msg, false, true))
            }
        }
    }
    fn put_step_atomic(&self, txid: &str, ps: &PStep, etype: &str, why: &str) -> Result<()> {
        self.store.atomic(|tx| {
            self.put_step(tx, txid, ps)?;
            self.event(tx, txid, Some(&ps.spec.step_id), etype, m(vec![("reason", t(why))]))
        })
    }
    fn finish(&self, txid: &str, ps: &mut PStep, out: ExecOutput, fp: &[u8]) -> Out {
        self.fault(fault::BEFORE_RECEIPT)?;
        let sid = ps.spec.step_id.clone();
        let r = Receipt {
            receipt_id: random_id("rcpt"),
            transaction_id: txid.into(),
            step_id: sid.clone(),
            participant_id: self.cfg.id.clone(),
            idempotency_key: ps.idem_key.clone(),
            input_hash: ps.spec.input_hash()?,
            output_hash: hash_value(&out.output)?,
            outcome: "succeeded".into(),
            external_ref: out.external_ref.clone(),
            provider_receipt: out.provider_receipt.clone(),
            issued_at: self.clock.now(),
        };
        let sr = SignedReceipt::sign(&self.kp, r.clone())?;
        self.fault(fault::BEFORE_EVENT_PERSIST)?;
        ps.status = "Succeeded".into();
        ps.receipt = Some(sr.clone());
        ps.output = Some(out.output.clone());
        self.store.atomic(|tx| {
            tx.put("idem", &ps.idem_key, &IdemRec { fingerprint: fp.to_vec(), done: true })?;
            self.put_step(tx, txid, ps)?;
            self.event(tx, txid, Some(&sid), "RECEIPT_ISSUED", m(vec![("receipt_id", t(&r.receipt_id)), ("output_hash", Value::Bytes(r.output_hash.clone()))]))
        })?;
        self.fault(fault::AFTER_EVENT_PERSIST)?;
        self.fault(fault::AFTER_RECEIPT)?;
        Ok((MsgType::StepResult, m(vec![("step_id", t(&sid)), ("output", out.output), ("receipt", to_value(&sr)?)])))
    }

    // ---- recovery
    fn reconcile(&self, env: &Envelope, adm: &Admission) -> Out {
        let _ = adm;
        let txid = &env.transaction_id;
        let sid = get_text(&env.payload, "step_id")?;
        let mut ps = self.step(txid, &sid)?;
        let res = |status: &str, extra: Vec<(&str, Value)>| {
            let mut v = vec![("step_id", t(&sid)), ("status", t(status))];
            v.extend(extra);
            Ok((MsgType::ReconcileResult, m(v)))
        };
        if ps.status == "Succeeded" {
            return res("executed", vec![("output", ps.output.clone().unwrap_or(Value::Null)), ("receipt", to_value(&ps.receipt)?)]);
        }
        if ps.status == "Accepted" || ps.status == "Proposed" {
            // I never dispatched it (or a failure with no effect was recorded): authoritative local fact
            return res("not_executed", vec![("authoritative", Value::Bool(true))]);
        }
        match self.exec.reconcile(&ps.idem_key, &ps.spec.operation_type) {
            Reconcile::Executed(out) => {
                let fp = self.store.get::<IdemRec>("idem", &ps.idem_key)?.map(|r| r.fingerprint).unwrap_or_default();
                match self.finish(txid, &mut ps, out, &fp)? {
                    (MsgType::StepResult, p) => res("executed", vec![("output", map_get(&p, "output").cloned().unwrap_or(Value::Null)), ("receipt", map_get(&p, "receipt").cloned().unwrap_or(Value::Null))]),
                    _ => res("unknown", vec![]),
                }
            }
            Reconcile::NotExecuted { authoritative } => {
                if authoritative {
                    ps.status = "Accepted".into();
                    self.put_step_atomic(txid, &ps, "RECONCILED_NOT_EXECUTED", "provider reports no such operation")?;
                }
                res("not_executed", vec![("authoritative", Value::Bool(authoritative))])
            }
            Reconcile::Unknown => res("unknown", vec![]),
            Reconcile::Unsupported => res("unsupported", vec![]),
        }
    }
    fn retry(&self, env: &Envelope, _adm: &Admission) -> Out {
        let sid = get_text(&env.payload, "step_id")?;
        let ps = self.step(&env.transaction_id, &sid)?;
        if ps.status == "Succeeded" {
            return Err(tx_err(E_BAD_STATE, "already succeeded"));
        }
        if ps.status != "Accepted" && !ps.spec.effect.retry_safe() {
            return Err(tx_err(E_BAD_STATE, "non-idempotent step may have executed; reconcile first"));
        }
        Ok((MsgType::StepAccept, m(vec![("step_id", t(&sid))])))
    }
    fn compensate(&self, env: &Envelope, adm: &Admission) -> Out {
        let txid = &env.transaction_id;
        let sid = get_text(&env.payload, "step_id")?;
        let mut ps = self.step(txid, &sid)?;
        let fail = |code: &str, why: &str, retry: bool| Ok((MsgType::CompensationFailure, m(vec![("step_id", t(&sid)), ("code", t(code)), ("reason", t(why)), ("retryable", Value::Bool(retry))])));
        let comp = match &ps.spec.compensation {
            Some(c) => c.clone(),
            None => return fail(E_COMPENSATION_MISMATCH, "no compensation declared for this step", false),
        };
        // the coordinator may not choose a different compensation than the signed plan declares
        if let Some(Value::Text(op)) = map_get(&env.payload, "operation_type") {
            if *op != comp.operation_type {
                return fail(E_COMPENSATION_MISMATCH, "requested compensation differs from declared", false);
            }
        }
        let reason = get_text(&env.payload, "reason")?;
        match reason.as_str() {
            "CANCEL" => {
                let ie = get_bytes(&env.payload, "initiator_envelope").ok_or_else(|| tx_err(E_MALFORMED, "cancel compensation needs the initiator's signed cancel"))?;
                let ce = open(&ie, &|id| self.cfg.trusted_initiators.get(id).cloned(), now_ms())?;
                if ce.mtype() != MsgType::TransactionCancel || ce.transaction_id != *txid {
                    return fail(E_UNAUTHORIZED_ROLE, "initiator envelope is not a cancel for this transaction", false);
                }
            }
            "FAILURE" | "EXPIRY" | "RECONCILE" => {}
            _ => return fail(E_MALFORMED, "unknown compensation reason", false),
        }
        let _ = adm;
        self.fault(fault::DURING_COMPENSATION)?;
        if ps.comp_done {
            return Ok((MsgType::CompensationResult, m(vec![("step_id", t(&sid)), ("noop", Value::Bool(true))])));
        }
        let touched = matches!(ps.status.as_str(), "Succeeded" | "Started" | "Unknown");
        if touched {
            // record acceptance before acting
            self.store.atomic(|tx| self.event(tx, txid, Some(&sid), "COMP_ACCEPTED", m(vec![("reason", t(&reason))])))?;
            let cr = CompRequest { tx: txid.clone(), step_id: sid.clone(), op: comp.operation_type, input: comp.input, original_idem_key: ps.idem_key.clone(), comp_idem_key: hex(&hash(&(&ps.idem_key, "compensation"))?) };
            if let Err(e) = self.exec.compensate(&cr) {
                self.store.atomic(|tx| self.event(tx, txid, Some(&sid), "COMP_FAILED", m(vec![("reason", Value::Text(e.msg.clone()))])))?;
                return fail("E_EXEC", &e.msg, e.retryable);
            }
        }
        ps.comp_done = true;
        self.store.atomic(|tx| {
            self.put_step(tx, txid, &ps)?;
            self.event(tx, txid, Some(&sid), "COMP_DONE", m(vec![("noop", Value::Bool(!touched))]))
        })?;
        Ok((MsgType::CompensationResult, m(vec![("step_id", t(&sid)), ("noop", Value::Bool(!touched))])))
    }

    // ---- responsibility transfer (6.2)
    fn transfer_propose(&self, env: &Envelope, adm: &Admission) -> Out {
        self.active(adm)?;
        self.fault(fault::DURING_TRANSFER)?;
        let txid = &env.transaction_id;
        let sid = get_text(&env.payload, "step_id")?;
        let tid = get_text(&env.payload, "transfer_id")?;
        let successor = get_text(&env.payload, "successor")?;
        let from = get_text(&env.payload, "from")?;
        let (c, plan) = self.load(adm)?;
        let rej = |why: &str| Ok((MsgType::TransferReject, m(vec![("transfer_id", t(&tid)), ("step_id", t(&sid)), ("reason", t(why))])));
        if !c.transferable {
            return rej("contract does not permit transfer");
        }
        if from == successor || !c.participants.iter().any(|p| p.id == successor) || !c.participants.iter().any(|p| p.id == from) {
            return rej("transfer parties must be two distinct contract participants");
        }
        let spec = match plan.step(&sid) {
            Some(s) => s.clone(),
            None => return rej("step not in plan"),
        };
        if successor == self.cfg.id {
            // I am the successor: validate checkpoint evidence and my own authority
            if let Some(old) = self.store.get::<PStep>("step", &format!("{}/{}", txid, sid))? {
                if old.transfer_id.as_deref() == Some(&tid) {
                    return Ok((MsgType::TransferAccept, m(vec![("transfer_id", t(&tid)), ("step_id", t(&sid))]))); // duplicate
                }
                if old.owner {
                    return rej("already responsible for this step");
                }
            }
            let cb = get_bytes(&env.payload, "checkpoint_envelope").ok_or_else(|| tx_err(E_MALFORMED, "checkpoint"))?;
            let ce = open(&cb, &|id| c.participants.iter().find(|p| p.id == id).map(|p| p.pubkey.clone()), 0)?;
            if ce.mtype() != MsgType::TransferCheckpoint || ce.participant_id != from || &ce.transaction_id != txid {
                return rej("checkpoint is not from the current responsible participant");
            }
            if get_text(&ce.payload, "transfer_id").ok().as_deref() != Some(&tid) || get_text(&ce.payload, "step_id").ok().as_deref() != Some(&sid) {
                return rej("checkpoint is for a different transfer or step");
            }
            let cp = map_get(&ce.payload, "checkpoint").cloned().unwrap_or(Value::Null);
            let idem = spec.idempotency_key(txid)?;
            if get_text(&cp, "idempotency_key").ok().as_deref() != Some(&idem) || !matches!(get_text(&cp, "status").ok().as_deref(), Some("Proposed") | Some("Accepted")) {
                return rej("checkpoint does not match the plan or the step already started");
            }
            if !self.exec.supports(&spec.operation_type) || self.cfg.reject_ops.contains(&spec.operation_type) {
                return rej("capability: operation not supported");
            }
            if let (Some(max), Some(a)) = (self.cfg.max_amount, spec.amount) {
                if a > max {
                    return rej("amount above my limit");
                }
            }
            let ps = PStep { spec: spec.clone(), idem_key: idem, status: "Proposed".into(), owner: false, frozen: false, attempts: 0, comp_declared: true, comp_done: false, receipt: None, output: None, transfer_id: Some(tid.clone()), successor: Some(self.cfg.id.clone()) };
            self.store.atomic(|tx| {
                self.put_step(tx, txid, &ps)?;
                self.event(tx, txid, Some(&sid), "TRANSFER_ACCEPTED", m(vec![("transfer_id", t(&tid)), ("from", t(&from))]))
            })?;
            return Ok((MsgType::TransferAccept, m(vec![("transfer_id", t(&tid)), ("step_id", t(&sid))])));
        }
        // I am the current participant: declare, freeze, submit checkpoint
        if from != self.cfg.id {
            return rej("I am neither the current participant nor the successor");
        }
        let mut ps = self.step(txid, &sid)?;
        if !ps.owner || ps.status == "Started" || ps.status == "Succeeded" || ps.status == "Unknown" || (ps.transfer_id.is_some() && ps.transfer_id.as_deref() != Some(&tid) && ps.frozen) {
            return rej("step already started or another transfer in progress; transfer not possible");
        }
        ps.frozen = true;
        ps.transfer_id = Some(tid.clone());
        ps.successor = Some(successor.clone());
        self.store.atomic(|tx| {
            self.put_step(tx, txid, &ps)?;
            self.event(tx, txid, Some(&sid), "TRANSFER_FROZEN", m(vec![("transfer_id", t(&tid)), ("successor", t(&successor))]))
        })?;
        Ok((MsgType::TransferCheckpoint, m(vec![("transfer_id", t(&tid)), ("step_id", t(&sid)), ("checkpoint", m(vec![("status", t(&ps.status)), ("idempotency_key", t(&ps.idem_key)), ("attempts", Value::Integer(ps.attempts.into()))]))])))
    }
    fn transfer_commit(&self, env: &Envelope, adm: &Admission) -> Out {
        self.active(adm)?;
        let txid = &env.transaction_id;
        let sid = get_text(&env.payload, "step_id")?;
        let tid = get_text(&env.payload, "transfer_id")?;
        let new_owner = get_text(&env.payload, "new_owner")?;
        let mut ps = self.step(txid, &sid)?;
        if ps.transfer_id.as_deref() != Some(&tid) || ps.successor.as_deref() != Some(&new_owner) {
            return Err(tx_err(E_BAD_STATE, "unknown transfer id or successor"));
        }
        let already = if new_owner == self.cfg.id {
            let a = ps.owner;
            ps.owner = true;
            ps.frozen = false;
            if !a {
                ps.status = "Accepted".into();
            }
            a
        } else {
            if ps.owner && !ps.frozen {
                return Err(tx_err(E_BAD_STATE, "step not frozen for this transfer"));
            }
            let a = !ps.owner;
            ps.owner = false;
            ps.frozen = false;
            a
        };
        if !already {
            self.store.atomic(|tx| {
                self.put_step(tx, txid, &ps)?;
                self.event(tx, txid, Some(&sid), "TRANSFER_COMMITTED", m(vec![("transfer_id", t(&tid)), ("new_owner", t(&new_owner))]))
            })?;
        }
        Ok((MsgType::TransactionStatus, m(vec![("state", t("TRANSFER_COMMITTED"))])))
    }
    fn transfer_reject(&self, env: &Envelope, _adm: &Admission) -> Out {
        let sid = get_text(&env.payload, "step_id")?;
        let tid = get_text(&env.payload, "transfer_id")?;
        let mut ps = self.step(&env.transaction_id, &sid)?;
        if ps.transfer_id.as_deref() == Some(&tid) && ps.owner && ps.frozen {
            ps.frozen = false;
            ps.transfer_id = None;
            ps.successor = None;
            self.store.atomic(|tx| {
                self.put_step(tx, &env.transaction_id, &ps)?;
                self.event(tx, &env.transaction_id, Some(&sid), "TRANSFER_ABORTED", m(vec![("transfer_id", t(&tid))]))
            })?;
        }
        Ok((MsgType::TransactionStatus, m(vec![("state", t("TRANSFER_ABORTED"))])))
    }
    /// Evidence export for this node.
    pub fn events(&self, tx: &str) -> Result<Vec<sigpact_core::eventlog::Event>> {
        self.store.events(tx)
    }
}
