//! Provisional error registry (the spec says it is frozen only after interop testing).
use std::fmt;
#[derive(Debug, Clone)]
pub struct SigpactError {
    pub code: &'static str,
    pub msg: String,
}
pub type Result<T> = std::result::Result<T, SigpactError>;
impl SigpactError {
    pub fn new(code: &'static str, msg: impl Into<String>) -> Self {
        SigpactError { code, msg: msg.into() }
    }
}
impl fmt::Display for SigpactError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.msg)
    }
}
impl std::error::Error for SigpactError {}
pub const E_MALFORMED: &str = "E_MALFORMED";
pub const E_TOO_LARGE: &str = "E_TOO_LARGE";
pub const E_TOO_DEEP: &str = "E_TOO_DEEP";
pub const E_UNSUPPORTED_VERSION: &str = "E_UNSUPPORTED_VERSION";
pub const E_UNSUPPORTED_CRITICAL: &str = "E_UNSUPPORTED_CRITICAL";
pub const E_BAD_SIGNATURE: &str = "E_BAD_SIGNATURE";
pub const E_UNKNOWN_SENDER: &str = "E_UNKNOWN_SENDER";
pub const E_EXPIRED: &str = "E_EXPIRED";
pub const E_REPLAY: &str = "E_REPLAY";
pub const E_UNAUTHORIZED_ROLE: &str = "E_UNAUTHORIZED_ROLE";
pub const E_BAD_STATE: &str = "E_BAD_STATE";
pub const E_BAD_TRANSITION: &str = "E_BAD_TRANSITION";
pub const E_CONTRACT_MISMATCH: &str = "E_CONTRACT_MISMATCH";
pub const E_PLAN_MISMATCH: &str = "E_PLAN_MISMATCH";
pub const E_IDEMPOTENCY_CONFLICT: &str = "E_IDEMPOTENCY_CONFLICT";
pub const E_APPROVAL_REQUIRED: &str = "E_APPROVAL_REQUIRED";
pub const E_APPROVAL_INVALID: &str = "E_APPROVAL_INVALID";
pub const E_LEASE_EXPIRED: &str = "E_LEASE_EXPIRED";
pub const E_NOT_ASSIGNED: &str = "E_NOT_ASSIGNED";
pub const E_COMPENSATION_MISMATCH: &str = "E_COMPENSATION_MISMATCH";
pub const E_UNKNOWN_TX: &str = "E_UNKNOWN_TX";
pub const E_OUTCOME_UNKNOWN: &str = "E_OUTCOME_UNKNOWN";
pub const E_INVALID_CONTRACT: &str = "E_INVALID_CONTRACT";
pub const E_GATE_FAILED: &str = "E_GATE_FAILED";
