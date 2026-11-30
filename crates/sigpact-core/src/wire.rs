use crate::canon::*;
use crate::error::*;
use crate::identity::*;
use ciborium::Value;
use serde::{Deserialize, Serialize};

pub const PROTOCOL: &str = "SIGPACT";
pub const VERSION: &str = "0.1";
pub const SUPPORTED_VERSIONS: &[&str] = &["0.1"];
pub const CONTENT_TYPE: &str = "application/sigpact+cbor";

macro_rules! msg_types {
    ($($v:ident = $s:literal),* $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum MsgType { $($v),* }
        impl MsgType {
            pub fn as_str(&self) -> &'static str { match self { $(MsgType::$v => $s),* } }
            pub fn parse(s: &str) -> Option<MsgType> { match s { $($s => Some(MsgType::$v),)* _ => None } }
            pub const ALL: &'static [MsgType] = &[$(MsgType::$v),*];
        }
    };
}
msg_types! {
    TransactionCreate = "SIGPACT_TRANSACTION_CREATE", TransactionPropose = "SIGPACT_TRANSACTION_PROPOSE",
    TransactionAccept = "SIGPACT_TRANSACTION_ACCEPT", TransactionReject = "SIGPACT_TRANSACTION_REJECT",
    TransactionStatus = "SIGPACT_TRANSACTION_STATUS", TransactionCancel = "SIGPACT_TRANSACTION_CANCEL",
    TransactionClose = "SIGPACT_TRANSACTION_CLOSE",
    ParticipantRegister = "SIGPACT_PARTICIPANT_REGISTER", ParticipantAccept = "SIGPACT_PARTICIPANT_ACCEPT",
    ParticipantReject = "SIGPACT_PARTICIPANT_REJECT", ParticipantHeartbeat = "SIGPACT_PARTICIPANT_HEARTBEAT",
    ParticipantRevoke = "SIGPACT_PARTICIPANT_REVOKE",
    StepAssign = "SIGPACT_STEP_ASSIGN", StepAccept = "SIGPACT_STEP_ACCEPT", StepStart = "SIGPACT_STEP_START",
    StepResult = "SIGPACT_STEP_RESULT", StepFailure = "SIGPACT_STEP_FAILURE", StepReceipt = "SIGPACT_STEP_RECEIPT",
    TransferPropose = "SIGPACT_TRANSFER_PROPOSE", TransferCheckpoint = "SIGPACT_TRANSFER_CHECKPOINT",
    TransferAccept = "SIGPACT_TRANSFER_ACCEPT", TransferCommit = "SIGPACT_TRANSFER_COMMIT",
    TransferReject = "SIGPACT_TRANSFER_REJECT",
    RecoverRequest = "SIGPACT_RECOVER_REQUEST", ReconcileRequest = "SIGPACT_RECONCILE_REQUEST",
    ReconcileResult = "SIGPACT_RECONCILE_RESULT", RetryRequest = "SIGPACT_RETRY_REQUEST",
    CompensationDeclare = "SIGPACT_COMPENSATION_DECLARE", CompensationRequest = "SIGPACT_COMPENSATION_REQUEST",
    CompensationAccept = "SIGPACT_COMPENSATION_ACCEPT", CompensationResult = "SIGPACT_COMPENSATION_RESULT",
    CompensationFailure = "SIGPACT_COMPENSATION_FAILURE",
    ApprovalRequest = "SIGPACT_APPROVAL_REQUEST", ApprovalGrant = "SIGPACT_APPROVAL_GRANT",
    ApprovalDeny = "SIGPACT_APPROVAL_DENY", ApprovalExpire = "SIGPACT_APPROVAL_EXPIRE",
    ApprovalRevoke = "SIGPACT_APPROVAL_REVOKE",
}

/// Logical envelope (spec section 11).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    pub protocol: String,
    pub version: String,
    pub message_id: String,
    pub transaction_id: String,
    pub participant_id: String,
    pub message_type: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub sequence: u64,
    pub correlation_id: Option<String>,
    pub idempotency_key: Option<String>,
    pub payload: Value,
    #[serde(with = "serde_bytes")]
    pub payload_hash: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}
impl Envelope {
    pub fn mtype(&self) -> MsgType {
        MsgType::parse(&self.message_type).expect("validated on open")
    }
    pub fn payload_as<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        from_value(&self.payload)
    }
}

pub struct Draft<'a> {
    pub kp: &'a Keypair,
    pub tx: &'a str,
    pub mtype: MsgType,
    pub sequence: u64,
    pub correlation_id: Option<String>,
    pub idempotency_key: Option<String>,
    pub payload: Value,
    pub ttl_ms: u64,
    pub now: u64,
}
/// Build, sign and canonically encode an envelope. Returns (envelope, bytes).
pub fn seal(d: Draft) -> Result<(Envelope, Vec<u8>)> {
    let mut env = Envelope {
        protocol: PROTOCOL.into(),
        version: VERSION.into(),
        message_id: random_id("msg"),
        transaction_id: d.tx.into(),
        participant_id: d.kp.id.clone(),
        message_type: d.mtype.as_str().into(),
        created_at: d.now,
        expires_at: d.now + d.ttl_ms,
        sequence: d.sequence,
        correlation_id: d.correlation_id,
        idempotency_key: d.idempotency_key,
        payload_hash: hash_value(&d.payload)?,
        payload: d.payload,
        signature: vec![],
    };
    let sig = d.kp.sign(&signing_input(&to_value(&env)?)?);
    env.signature = sig;
    let bytes = canonical_bytes(&env)?;
    Ok((env, bytes))
}
fn signing_input(v: &Value) -> Result<Vec<u8>> {
    let mut v = v.clone();
    if let Value::Map(m) = &mut v {
        m.retain(|(k, _)| !matches!(k, Value::Text(t) if t == "signature"));
    }
    canonical_value_bytes(&v)
}
/// Validate and authenticate an untrusted message.
/// Order: size/depth/canonical form, protocol+version, critical extensions, sender key, signature,
/// payload hash, expiry. All security-sensitive fields are checked independently of payload content.
pub fn open(bytes: &[u8], lookup: &dyn Fn(&str) -> Option<Vec<u8>>, now: u64) -> Result<Envelope> {
    let v = decode_limited(bytes)?;
    if !matches!(v, Value::Map(_)) {
        return Err(SigpactError::new(E_MALFORMED, "envelope must be a map"));
    }
    match map_get(&v, "protocol") {
        Some(Value::Text(p)) if p == PROTOCOL => {}
        _ => return Err(SigpactError::new(E_MALFORMED, "bad protocol")),
    }
    match map_get(&v, "version") {
        Some(Value::Text(ver)) if SUPPORTED_VERSIONS.contains(&ver.as_str()) => {}
        _ => return Err(SigpactError::new(E_UNSUPPORTED_VERSION, "version not supported")),
    }
    // Extension handling: unknown top-level keys are ignored (but signed), except keys
    // starting with "crit-" which must be understood.
    if let Value::Map(m) = &v {
        for (k, _) in m {
            if let Value::Text(t) = k {
                if t.starts_with("crit-") {
                    return Err(SigpactError::new(E_UNSUPPORTED_CRITICAL, t.clone()));
                }
            }
        }
    }
    let sender = match map_get(&v, "participant_id") {
        Some(Value::Text(s)) => s.clone(),
        _ => return Err(SigpactError::new(E_MALFORMED, "missing participant_id")),
    };
    let key = lookup(&sender).ok_or_else(|| SigpactError::new(E_UNKNOWN_SENDER, sender.clone()))?;
    let sig = match map_get(&v, "signature") {
        Some(Value::Bytes(b)) => b.clone(),
        _ => return Err(SigpactError::new(E_BAD_SIGNATURE, "missing signature")),
    };
    verify_sig(&key, &signing_input(&v)?, &sig)?;
    let env: Envelope = from_value(&v)?;
    if MsgType::parse(&env.message_type).is_none() {
        return Err(SigpactError::new(E_MALFORMED, "unknown message_type"));
    }
    if env.payload_hash != hash_value(&env.payload)? {
        return Err(SigpactError::new(E_BAD_SIGNATURE, "payload hash mismatch"));
    }
    if now > env.expires_at {
        return Err(SigpactError::new(E_EXPIRED, "message expired"));
    }
    Ok(env)
}
