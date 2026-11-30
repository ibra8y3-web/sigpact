//! SIGPACT core: canonical encoding, wire envelope, identity, data model,
//! state machine, hash-chained events, evidence verification.
pub mod canon;
pub mod cose;
pub mod error;
pub mod evidence;
pub mod eventlog;
pub mod identity;
pub mod model;
pub mod state;
pub mod wire;

pub use ciborium::Value;
pub use error::{SigpactError, Result};
