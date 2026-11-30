use crate::canon::*;
use crate::error::*;
use ciborium::Value;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Effect {
    #[serde(rename = "READ_ONLY")]
    ReadOnly,
    #[serde(rename = "IDEMPOTENT_WRITE")]
    IdempotentWrite,
    #[serde(rename = "NON_IDEMPOTENT_WRITE")]
    NonIdempotentWrite,
    #[serde(rename = "REVERSIBLE")]
    Reversible,
    #[serde(rename = "IRREVERSIBLE")]
    Irreversible,
    #[serde(rename = "UNKNOWN_EFFECT")]
    UnknownEffect,
}
impl Effect {
    /// Safe to repeat blindly with the same idempotency key.
    pub fn retry_safe(&self) -> bool {
        matches!(self, Effect::ReadOnly | Effect::IdempotentWrite)
    }
    pub fn has_effect(&self) -> bool {
        !matches!(self, Effect::ReadOnly)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PartyRef {
    pub id: String,
    pub org: String,
    #[serde(with = "serde_bytes")]
    pub pubkey: Vec<u8>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalRule {
    pub operation: String,
    /// approval needed when step.amount >= min_amount (None = always)
    pub min_amount: Option<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetryPolicy {
    pub max_attempts: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Contract {
    pub transaction_id: String,
    pub version: u32,
    pub objective: String,
    pub initiator: PartyRef,
    pub coordinator: PartyRef,
    pub approvers: Vec<PartyRef>,
    pub participants: Vec<PartyRef>,
    pub permitted_operations: Vec<String>,
    pub responsibilities: BTreeMap<String, Vec<String>>,
    pub approval_requirements: Vec<ApprovalRule>,
    pub max_amount: Option<u64>,
    pub approval_ttl_ms: u64,
    pub expires_at: u64,
    pub retry: RetryPolicy,
    pub compensation_policy: String,
    pub data_constraints: Vec<String>,
    pub completion: String,
    pub transferable: bool,
    #[serde(with = "serde_bytes")]
    pub plan_hash: Vec<u8>,
}
impl Contract {
    pub fn hash(&self) -> Result<Vec<u8>> {
        hash(self)
    }
    pub fn party(&self, id: &str) -> Option<&PartyRef> {
        if self.initiator.id == id {
            return Some(&self.initiator);
        }
        if self.coordinator.id == id {
            return Some(&self.coordinator);
        }
        self.participants.iter().chain(self.approvers.iter()).find(|p| p.id == id)
    }
    pub fn requires_approval(&self, s: &StepSpec) -> bool {
        self.approval_requirements
            .iter()
            .any(|r| r.operation == s.operation_type && r.min_amount.map_or(true, |m| s.amount.unwrap_or(0) >= m))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompSpec {
    pub operation_type: String,
    pub input: Value,
}
/// Deterministic control-flow gate on a dependency output (e.g. an AI reviewer's verdict).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Gate {
    pub step_id: String,
    /// JSON pointer into the dependency output
    pub pointer: String,
    pub equals: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StepSpec {
    pub step_id: String,
    pub participant_id: String,
    pub operation_type: String,
    pub input: Value,
    pub deps: Vec<String>,
    pub effect: Effect,
    pub compensation: Option<CompSpec>,
    pub amount: Option<u64>,
    pub deadline_ms: u64,
    pub optional: bool,
    pub gate: Option<Gate>,
}
impl StepSpec {
    pub fn input_hash(&self) -> Result<Vec<u8>> {
        hash_value(&self.input)
    }
    pub fn idempotency_key(&self, tx: &str) -> Result<String> {
        derive_idempotency_key(tx, &self.step_id, &self.operation_type, &self.input_hash()?)
    }
    /// Hash of the exact operation an approval is bound to (spec section 9).
    pub fn op_hash(&self, tx: &str) -> Result<Vec<u8>> {
        hash(&(tx, &self.step_id, &self.operation_type, self.input_hash()?, self.amount))
    }
}
/// Spec 7.2: key bound to transaction id, step id, operation identity and input hash.
pub fn derive_idempotency_key(tx: &str, step: &str, op: &str, input_hash: &[u8]) -> Result<String> {
    Ok(hex(&hash(&(tx, step, op, serde_bytes::Bytes::new(input_hash)))?))
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Plan {
    pub steps: Vec<StepSpec>,
}
impl Plan {
    pub fn hash(&self) -> Result<Vec<u8>> {
        hash(self)
    }
    pub fn step(&self, id: &str) -> Option<&StepSpec> {
        self.steps.iter().find(|s| s.step_id == id)
    }
    /// Static validation of plan against contract.
    pub fn validate(&self, c: &Contract) -> Result<()> {
        let bad = |m: String| Err(SigpactError::new(E_INVALID_CONTRACT, m));
        if c.plan_hash != self.hash()? {
            return Err(SigpactError::new(E_PLAN_MISMATCH, "plan hash does not match contract"));
        }
        let mut seen = std::collections::HashSet::new();
        for s in &self.steps {
            if !seen.insert(s.step_id.clone()) {
                return bad(format!("duplicate step {}", s.step_id));
            }
            if !c.permitted_operations.contains(&s.operation_type) {
                return bad(format!("operation {} not permitted", s.operation_type));
            }
            if !c.participants.iter().any(|p| p.id == s.participant_id) {
                return bad(format!("unknown participant {}", s.participant_id));
            }
            if s.effect == Effect::Reversible && s.compensation.is_none() {
                return bad(format!("REVERSIBLE step {} needs a compensation", s.step_id));
            }
            if let (Some(a), Some(m)) = (s.amount, c.max_amount) {
                if a > m {
                    return bad(format!("step {} amount {} exceeds contract limit {}", s.step_id, a, m));
                }
            }
            if let Some(g) = &s.gate {
                if !s.deps.contains(&g.step_id) {
                    return bad("gate step must be a dependency".into());
                }
            }
        }
        for s in &self.steps {
            for d in &s.deps {
                if !seen.contains(d) {
                    return bad(format!("step {} depends on unknown {}", s.step_id, d));
                }
            }
        }
        // acyclic: Kahn
        let mut done: std::collections::HashSet<&str> = Default::default();
        loop {
            let before = done.len();
            for s in &self.steps {
                if !done.contains(s.step_id.as_str()) && s.deps.iter().all(|d| done.contains(d.as_str())) {
                    done.insert(&s.step_id);
                }
            }
            if done.len() == self.steps.len() {
                return Ok(());
            }
            if done.len() == before {
                return bad("dependency cycle".into());
            }
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreatePayload {
    pub contract: Contract,
    pub plan: Plan,
}

/// Evaluate a gate against a dependency output.
pub fn gate_passes(g: &Gate, dep_output: &Value) -> bool {
    let j = value_to_json(dep_output);
    match j.pointer(&g.pointer) {
        Some(found) => *found == value_to_json(&g.equals),
        None => false,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParticipantRecord {
    pub participant_id: String,
    pub organization_id: String,
    pub agent_identity_reference: String,
    #[serde(with = "serde_bytes")]
    pub accepted_contract_hash: Vec<u8>,
    pub assigned_roles: Vec<String>,
    pub authorization_reference: String,
    pub participation_state: String,
    pub lease_expiration: u64,
}

/// Signed execution receipt (spec 4.6).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub receipt_id: String,
    pub transaction_id: String,
    pub step_id: String,
    pub participant_id: String,
    pub idempotency_key: String,
    #[serde(with = "serde_bytes")]
    pub input_hash: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub output_hash: Vec<u8>,
    pub outcome: String,
    pub external_ref: Option<String>,
    /// resource-provider receipt, signed by the provider (opaque to the protocol)
    pub provider_receipt: Option<Value>,
    pub issued_at: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedReceipt {
    pub receipt: Receipt,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}
impl SignedReceipt {
    pub fn sign(kp: &crate::identity::Keypair, r: Receipt) -> Result<Self> {
        let sig = kp.sign(&canonical_bytes(&r)?);
        Ok(SignedReceipt { receipt: r, signature: sig })
    }
    pub fn verify(&self, public: &[u8]) -> Result<()> {
        crate::identity::verify_sig(public, &canonical_bytes(&self.receipt)?, &self.signature)
    }
}

/// Approval grant payload (inside a signed SIGPACT_APPROVAL_GRANT envelope).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalGrant {
    pub approval_id: String,
    pub step_id: String,
    #[serde(with = "serde_bytes")]
    pub op_hash: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub contract_hash: Vec<u8>,
    pub valid_until: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalRequestBody {
    pub approval_id: String,
    pub transaction_id: String,
    pub step_id: String,
    pub operation: String,
    pub resource: String,
    pub effect: Effect,
    pub amount: Option<u64>,
    pub expires_at: u64,
    pub approver_ids: Vec<String>,
    #[serde(with = "serde_bytes")]
    pub contract_hash: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub op_hash: Vec<u8>,
    pub input_summary: Value,
}
