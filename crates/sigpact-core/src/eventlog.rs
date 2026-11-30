use crate::canon::*;
use crate::error::*;
use crate::identity::*;
use ciborium::Value;
use serde::{Deserialize, Serialize};

pub const GENESIS: [u8; 32] = [0u8; 32];

/// Immutable execution event (spec 4.5). Each node keeps its own chain per transaction.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub event_id: String,
    pub transaction_id: String,
    pub step_id: Option<String>,
    pub participant_id: String, // issuer
    pub event_sequence: u64,
    pub event_type: String,
    #[serde(with = "serde_bytes")]
    pub previous_event_hash: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub payload_hash: Vec<u8>,
    pub timestamp: u64,
    pub payload: Value,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}
#[derive(Serialize)]
struct Header<'a> {
    event_id: &'a str,
    transaction_id: &'a str,
    step_id: &'a Option<String>,
    participant_id: &'a str,
    event_sequence: u64,
    event_type: &'a str,
    #[serde(with = "serde_bytes")]
    previous_event_hash: &'a [u8],
    #[serde(with = "serde_bytes")]
    payload_hash: &'a [u8],
    timestamp: u64,
}
impl Event {
    /// Hash covers the header and payload_hash, so payloads can be redacted without breaking the chain.
    pub fn hash(&self) -> Result<Vec<u8>> {
        hash(&Header {
            event_id: &self.event_id,
            transaction_id: &self.transaction_id,
            step_id: &self.step_id,
            participant_id: &self.participant_id,
            event_sequence: self.event_sequence,
            event_type: &self.event_type,
            previous_event_hash: &self.previous_event_hash,
            payload_hash: &self.payload_hash,
            timestamp: self.timestamp,
        })
    }
    pub fn new_signed(
        kp: &Keypair, tx: &str, step: Option<&str>, seq: u64, etype: &str, prev: Vec<u8>, payload: Value, ts: u64,
    ) -> Result<Event> {
        let mut e = Event {
            event_id: random_id("evt"),
            transaction_id: tx.into(),
            step_id: step.map(|s| s.into()),
            participant_id: kp.id.clone(),
            event_sequence: seq,
            event_type: etype.into(),
            previous_event_hash: prev,
            payload_hash: hash_value(&payload)?,
            timestamp: ts,
            payload,
            signature: vec![],
        };
        e.signature = kp.sign(&e.hash()?);
        Ok(e)
    }
}
/// Verify contiguity, hash links, payload hashes and signatures of one node's chain.
pub fn verify_chain(events: &[Event], key_of: &dyn Fn(&str) -> Option<Vec<u8>>) -> Result<()> {
    let mut prev = GENESIS.to_vec();
    for (i, e) in events.iter().enumerate() {
        if e.event_sequence != i as u64 + 1 {
            return Err(SigpactError::new(E_MALFORMED, format!("sequence gap at {}", i + 1)));
        }
        if e.previous_event_hash != prev {
            return Err(SigpactError::new(E_MALFORMED, format!("hash link broken at {}", e.event_sequence)));
        }
        if e.payload_hash != hash_value(&e.payload)? {
            return Err(SigpactError::new(E_MALFORMED, format!("payload hash mismatch at {}", e.event_sequence)));
        }
        let key = key_of(&e.participant_id).ok_or_else(|| SigpactError::new(E_UNKNOWN_SENDER, e.participant_id.clone()))?;
        verify_sig(&key, &e.hash()?, &e.signature)?;
        prev = e.hash()?;
    }
    Ok(())
}
