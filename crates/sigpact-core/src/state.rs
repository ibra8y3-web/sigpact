use crate::error::*;
use crate::wire::MsgType;
use serde::{Deserialize, Serialize};

macro_rules! states {
    ($($v:ident = $s:literal),* $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum TxState { $(#[serde(rename = $s)] $v),* }
        impl TxState {
            pub fn as_str(&self) -> &'static str { match self { $(TxState::$v => $s),* } }
            pub const ALL: &'static [TxState] = &[$(TxState::$v),*];
        }
    };
}
states! {
    Created = "CREATED", Proposed = "PROPOSED", Negotiating = "NEGOTIATING", Accepted = "ACCEPTED",
    Preparing = "PREPARING", Executing = "EXECUTING", WaitingApproval = "WAITING_APPROVAL",
    WaitingParticipant = "WAITING_PARTICIPANT", Reconciling = "RECONCILING", Compensating = "COMPENSATING",
    Committing = "COMMITTING", Completed = "COMPLETED", PartiallyCompleted = "PARTIALLY_COMPLETED",
    Failed = "FAILED", CancelRequested = "CANCEL_REQUESTED", Cancelled = "CANCELLED", Expired = "EXPIRED",
    ManualIntervention = "MANUAL_INTERVENTION_REQUIRED",
    // Not in the section 5.1 list but used by the section 5.2 table (NEGOTIATING -> REJECTED).
    Rejected = "REJECTED",
}
use TxState::*;

impl TxState {
    /// Section 5.3 terminal states (+ REJECTED, see spec-findings).
    pub fn is_terminal(&self) -> bool {
        matches!(self, Completed | PartiallyCompleted | Failed | Cancelled | Expired | Rejected)
    }
}
/// Transitions copied verbatim from spec section 5.2.
pub const SPEC_TRANSITIONS: &[(TxState, TxState)] = &[
    (Created, Proposed), (Proposed, Negotiating), (Negotiating, Accepted), (Negotiating, Rejected),
    (Accepted, Preparing), (Preparing, Executing), (Executing, WaitingApproval),
    (Executing, WaitingParticipant), (Executing, Reconciling), (Executing, Committing),
    (Reconciling, Executing), (Reconciling, Compensating), (Reconciling, ManualIntervention),
    (Compensating, Cancelled), (Compensating, Failed), (Committing, Completed),
    (Committing, PartiallyCompleted),
];
/// Section 5.2 allows "additional transitions ... explicitly defined in the applicable protocol profile".
/// This is profile `sigpact-0.1-core`; each line fills a gap the base table leaves open.
pub const PROFILE_TRANSITIONS: &[(TxState, TxState)] = &[
    (WaitingApproval, Executing), (WaitingParticipant, Executing), (WaitingParticipant, Reconciling),
    (Executing, Compensating),     // definitive failure of a required step
    (Executing, Failed),           // definitive failure, nothing to undo
    (Executing, CancelRequested), (Accepted, CancelRequested), (Preparing, CancelRequested),
    (WaitingApproval, CancelRequested), (WaitingParticipant, CancelRequested),
    (CancelRequested, Compensating), (CancelRequested, Cancelled),
    (Created, Cancelled), (Proposed, Cancelled), (Negotiating, Cancelled),
    (Negotiating, WaitingParticipant), (WaitingParticipant, Negotiating),
    (Preparing, WaitingParticipant), (WaitingParticipant, Preparing),
    (Executing, ManualIntervention), (Compensating, ManualIntervention),
    (WaitingApproval, Compensating), (WaitingApproval, Failed),
    (Reconciling, Failed),
    (ManualIntervention, Executing), (ManualIntervention, Compensating),
    (ManualIntervention, Failed), (ManualIntervention, Cancelled),
    (Created, Expired), (Proposed, Expired), (Negotiating, Expired), (Accepted, Expired),
    (Preparing, Expired), (Executing, Expired), (WaitingApproval, Expired),
    (WaitingParticipant, Expired),
    (Created, Rejected),
    (Preparing, Failed), (Accepted, Failed), (WaitingParticipant, Compensating), (WaitingParticipant, Failed),
    (Reconciling, Executing),
];
pub fn can_transition(from: TxState, to: TxState) -> bool {
    SPEC_TRANSITIONS.contains(&(from, to)) || PROFILE_TRANSITIONS.contains(&(from, to))
}
pub fn check_transition(from: TxState, to: TxState) -> Result<()> {
    if from.is_terminal() {
        return Err(SigpactError::new(E_BAD_TRANSITION, format!("{} is terminal", from.as_str())));
    }
    if can_transition(from, to) {
        Ok(())
    } else {
        Err(SigpactError::new(E_BAD_TRANSITION, format!("{} -> {}", from.as_str(), to.as_str())))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Initiator,
    Coordinator,
    Participant,
    Approver,
}
/// Which role may issue which message type ("a participant must not be able to change
/// a transaction state outside its authorized role").
pub fn role_may_send(role: Role, t: MsgType) -> bool {
    use MsgType::*;
    match role {
        Role::Initiator => matches!(t, TransactionCreate | TransactionCancel | TransactionStatus | RecoverRequest),
        Role::Coordinator => matches!(
            t,
            TransactionPropose | TransactionStatus | TransactionClose | TransactionCancel | ParticipantRevoke
                | ParticipantHeartbeat | StepAssign | StepStart | TransferPropose | TransferCommit
                | TransferReject | ReconcileRequest | RetryRequest | CompensationDeclare
                | CompensationRequest | ApprovalRequest | ApprovalExpire | ApprovalRevoke
        ),
        Role::Participant => matches!(
            t,
            TransactionAccept | TransactionReject | TransactionStatus | ParticipantRegister | ParticipantAccept
                | ParticipantReject | ParticipantHeartbeat | StepAccept | StepResult | StepFailure
                | StepReceipt | TransferCheckpoint | TransferAccept | TransferReject | ReconcileResult
                | RecoverRequest | CompensationAccept | CompensationResult | CompensationFailure
        ),
        Role::Approver => matches!(t, ApprovalGrant | ApprovalDeny | ApprovalRevoke | TransactionStatus),
    }
}
