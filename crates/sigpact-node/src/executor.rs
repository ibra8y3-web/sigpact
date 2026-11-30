//! The boundary between SIGPACT and whatever actually does the work (an LLM agent, a service client...).
use sigpact_core::canon::*;
use sigpact_core::identity::Keypair;
use sigpact_core::{SigpactError, Value};
use rusqlite::{params, Connection, OptionalExtension};
use std::sync::Mutex;

pub struct ExecRequest {
    pub tx: String,
    pub step_id: String,
    pub op: String,
    pub input: Value,
    /// outputs of dependency steps: map step_id -> output
    pub ctx: Value,
    pub idem_key: String,
}
pub struct ExecOutput {
    pub output: Value,
    pub external_ref: Option<String>,
    pub provider_receipt: Option<Value>,
}
#[derive(Debug)]
pub struct ExecError {
    pub msg: String,
    pub retryable: bool,
    /// true when the effect may have happened (e.g. timeout after dispatch)
    pub effect_maybe: bool,
}
pub enum Reconcile {
    Executed(ExecOutput),
    NotExecuted { authoritative: bool },
    Unknown,
    Unsupported,
}
pub struct CompRequest {
    pub tx: String,
    pub step_id: String,
    pub op: String,
    pub input: Value,
    pub original_idem_key: String,
    pub comp_idem_key: String,
}
pub trait Executor: Send + Sync {
    fn supports(&self, op: &str) -> bool;
    fn execute(&self, req: &ExecRequest) -> Result<ExecOutput, ExecError>;
    fn reconcile(&self, idem_key: &str, op: &str) -> Reconcile;
    fn compensate(&self, req: &CompRequest) -> Result<(), ExecError>;
}

/// A simulated external resource provider (reservation ledger) with its own database and its own
/// signing key. `idempotent=false` makes it behave like a naive service: repeats duplicate the
/// effect and it cannot answer status queries. `effect_count` lets tests prove "no duplicate effects".
pub struct LedgerProvider {
    kp: Keypair,
    conn: Mutex<Connection>,
    pub idempotent: bool,
    pub supports_status: bool,
}
impl LedgerProvider {
    pub fn open(path: &str, id: &str, idempotent: bool, supports_status: bool) -> LedgerProvider {
        let conn = if path == ":memory:" { Connection::open_in_memory() } else { Connection::open(path) }.unwrap();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS effects(n INTEGER PRIMARY KEY AUTOINCREMENT, idem_key TEXT, params_hash BLOB, external_id TEXT, op TEXT, status TEXT);
             CREATE INDEX IF NOT EXISTS ix ON effects(idem_key);",
        )
        .unwrap();
        LedgerProvider { kp: Keypair::from_seed(id, *b"ledger-provider-seed-0123456789!"), conn: Mutex::new(conn), idempotent, supports_status }
    }
    pub fn public(&self) -> Vec<u8> {
        self.kp.public()
    }
    /// Number of live (non-cancelled) effects, and total created.
    pub fn effect_count(&self) -> (i64, i64) {
        let c = self.conn.lock().unwrap();
        let live = c.query_row("SELECT COUNT(*) FROM effects WHERE status='ACTIVE'", [], |r| r.get(0)).unwrap();
        let tot = c.query_row("SELECT COUNT(*) FROM effects", [], |r| r.get(0)).unwrap();
        (live, tot)
    }
    fn receipt(&self, ext: &str, key: &str, op: &str, status: &str) -> Value {
        let body = Value::Map(vec![
            (Value::Text("provider".into()), Value::Text(self.kp.id.clone())),
            (Value::Text("external_id".into()), Value::Text(ext.into())),
            (Value::Text("idem_key".into()), Value::Text(key.into())),
            (Value::Text("op".into()), Value::Text(op.into())),
            (Value::Text("status".into()), Value::Text(status.into())),
        ]);
        let sig = self.kp.sign(&canonical_value_bytes(&body).unwrap());
        Value::Map(vec![(Value::Text("body".into()), body), (Value::Text("signature".into()), Value::Bytes(sig)), (Value::Text("provider_key".into()), Value::Bytes(self.kp.public()))])
    }
}
impl Executor for LedgerProvider {
    fn supports(&self, op: &str) -> bool {
        op.starts_with("ledger.")
    }
    fn execute(&self, req: &ExecRequest) -> Result<ExecOutput, ExecError> {
        let c = self.conn.lock().unwrap();
        let ph = hash_value(&req.input).unwrap();
        if req.op == "ledger.read" {
            let n: i64 = c.query_row("SELECT COUNT(*) FROM effects WHERE status='ACTIVE'", [], |r| r.get(0)).unwrap();
            return Ok(ExecOutput { output: Value::Map(vec![(Value::Text("active".into()), Value::Integer(n.into()))]), external_ref: None, provider_receipt: None });
        }
        if self.idempotent {
            let prev: Option<(Vec<u8>, String, String)> = c.query_row("SELECT params_hash, external_id, status FROM effects WHERE idem_key=?1", params![req.idem_key], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional().unwrap();
            if let Some((p, ext, st)) = prev {
                if p != ph {
                    return Err(ExecError { msg: "idempotency key reused with different parameters".into(), retryable: false, effect_maybe: false });
                }
                return Ok(ExecOutput { output: Value::Map(vec![(Value::Text("external_id".into()), Value::Text(ext.clone())), (Value::Text("replayed".into()), Value::Bool(true))]), external_ref: Some(ext.clone()), provider_receipt: Some(self.receipt(&ext, &req.idem_key, &req.op, &st)) });
            }
        }
        let ext = random_id("res");
        c.execute("INSERT INTO effects(idem_key,params_hash,external_id,op,status) VALUES(?1,?2,?3,?4,'ACTIVE')", params![req.idem_key, ph, ext, req.op]).unwrap();
        Ok(ExecOutput { output: Value::Map(vec![(Value::Text("external_id".into()), Value::Text(ext.clone())), (Value::Text("replayed".into()), Value::Bool(false))]), external_ref: Some(ext.clone()), provider_receipt: Some(self.receipt(&ext, &req.idem_key, &req.op, "ACTIVE")) })
    }
    fn reconcile(&self, idem_key: &str, op: &str) -> Reconcile {
        if !self.supports_status || !self.idempotent {
            return Reconcile::Unsupported;
        }
        let c = self.conn.lock().unwrap();
        let prev: Option<(String, String)> = c.query_row("SELECT external_id, status FROM effects WHERE idem_key=?1", params![idem_key], |r| Ok((r.get(0)?, r.get(1)?))).optional().unwrap();
        match prev {
            Some((ext, st)) => Reconcile::Executed(ExecOutput { output: Value::Map(vec![(Value::Text("external_id".into()), Value::Text(ext.clone())), (Value::Text("replayed".into()), Value::Bool(true))]), external_ref: Some(ext.clone()), provider_receipt: Some(self.receipt(&ext, idem_key, op, &st)) }),
            None => Reconcile::NotExecuted { authoritative: true },
        }
    }
    fn compensate(&self, req: &CompRequest) -> Result<(), ExecError> {
        let c = self.conn.lock().unwrap();
        c.execute("UPDATE effects SET status='CANCELLED' WHERE idem_key=?1", params![req.original_idem_key]).unwrap();
        Ok(())
    }
}
pub fn err(msg: &str, retryable: bool, maybe: bool) -> ExecError {
    ExecError { msg: msg.into(), retryable, effect_maybe: maybe }
}
pub fn _unused(_: SigpactError) {}
