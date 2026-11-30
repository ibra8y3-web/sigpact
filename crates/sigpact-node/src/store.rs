//! Durable node store on SQLite: hash-chained event log, dedup cache, sequence counters, objects.
use sigpact_core::canon::*;
use sigpact_core::eventlog::*;
use sigpact_core::identity::Keypair;
use sigpact_core::{SigpactError, Result, Value};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Serialize};
use std::sync::Mutex;

fn db(e: rusqlite::Error) -> SigpactError {
    SigpactError::new("E_STORE", e.to_string())
}
pub struct Store {
    conn: Mutex<Connection>,
}
pub struct Tx<'a>(&'a Connection);

impl Store {
    pub fn open(path: &str) -> Result<Store> {
        let conn = if path == ":memory:" { Connection::open_in_memory() } else { Connection::open(path) }.map_err(db)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS events(tx TEXT, seq INTEGER, data BLOB, hash BLOB, PRIMARY KEY(tx,seq));
             CREATE TABLE IF NOT EXISTS msgs(message_id TEXT PRIMARY KEY, response BLOB);
             CREATE TABLE IF NOT EXISTS seq_in(sender TEXT, tx TEXT, last INTEGER, PRIMARY KEY(sender,tx));
             CREATE TABLE IF NOT EXISTS seq_out(tx TEXT PRIMARY KEY, next INTEGER);
             CREATE TABLE IF NOT EXISTS obj(kind TEXT, id TEXT, data BLOB, PRIMARY KEY(kind,id));",
        )
        .map_err(db)?;
        Ok(Store { conn: Mutex::new(conn) })
    }
    /// Run `f` in one SQL transaction (all-or-nothing, crash safe).
    pub fn atomic<T>(&self, f: impl FnOnce(&Tx) -> Result<T>) -> Result<T> {
        let mut g = self.conn.lock().unwrap();
        let t = g.transaction().map_err(db)?;
        let out = f(&Tx(&t))?;
        t.commit().map_err(db)?;
        Ok(out)
    }
    pub fn get<T: DeserializeOwned>(&self, kind: &str, id: &str) -> Result<Option<T>> {
        self.atomic(|t| t.get(kind, id))
    }
    pub fn put<T: Serialize>(&self, kind: &str, id: &str, v: &T) -> Result<()> {
        self.atomic(|t| t.put(kind, id, v))
    }
    pub fn list<T: DeserializeOwned>(&self, kind: &str) -> Result<Vec<T>> {
        self.atomic(|t| t.list(kind))
    }
    pub fn events(&self, tx: &str) -> Result<Vec<Event>> {
        self.atomic(|t| t.events(tx))
    }
    pub fn next_seq(&self, tx: &str) -> Result<u64> {
        self.atomic(|t| t.next_seq(tx))
    }
}
impl<'a> Tx<'a> {
    pub fn get<T: DeserializeOwned>(&self, kind: &str, id: &str) -> Result<Option<T>> {
        let b: Option<Vec<u8>> = self.0.query_row("SELECT data FROM obj WHERE kind=?1 AND id=?2", params![kind, id], |r| r.get(0)).optional().map_err(db)?;
        match b {
            None => Ok(None),
            Some(b) => {
                let v: Value = ciborium::from_reader(&b[..]).map_err(|e| SigpactError::new("E_STORE", e.to_string()))?;
                Ok(Some(from_value(&v)?))
            }
        }
    }
    pub fn put<T: Serialize>(&self, kind: &str, id: &str, v: &T) -> Result<()> {
        let b = canonical_bytes(v)?;
        self.0.execute("INSERT OR REPLACE INTO obj(kind,id,data) VALUES(?1,?2,?3)", params![kind, id, b]).map_err(db)?;
        Ok(())
    }
    pub fn list<T: DeserializeOwned>(&self, kind: &str) -> Result<Vec<T>> {
        let mut st = self.0.prepare("SELECT data FROM obj WHERE kind=?1 ORDER BY id").map_err(db)?;
        let rows = st.query_map(params![kind], |r| r.get::<_, Vec<u8>>(0)).map_err(db)?;
        let mut out = vec![];
        for r in rows {
            let b = r.map_err(db)?;
            let v: Value = ciborium::from_reader(&b[..]).map_err(|e| SigpactError::new("E_STORE", e.to_string()))?;
            out.push(from_value(&v)?);
        }
        Ok(out)
    }
    pub fn events(&self, tx: &str) -> Result<Vec<Event>> {
        let mut st = self.0.prepare("SELECT data FROM events WHERE tx=?1 ORDER BY seq").map_err(db)?;
        let rows = st.query_map(params![tx], |r| r.get::<_, Vec<u8>>(0)).map_err(db)?;
        let mut out = vec![];
        for r in rows {
            let b = r.map_err(db)?;
            let v: Value = ciborium::from_reader(&b[..]).map_err(|e| SigpactError::new("E_STORE", e.to_string()))?;
            out.push(from_value(&v)?);
        }
        Ok(out)
    }
    /// Append a signed, hash-chained event. Sequence and previous hash are computed inside the SQL transaction.
    pub fn append_event(&self, kp: &Keypair, tx: &str, step: Option<&str>, etype: &str, payload: Value, ts: u64) -> Result<Event> {
        let last: Option<(i64, Vec<u8>)> = self
            .0
            .query_row("SELECT seq, hash FROM events WHERE tx=?1 ORDER BY seq DESC LIMIT 1", params![tx], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(db)?;
        let (seq, prev) = match last {
            Some((s, h)) => (s as u64 + 1, h),
            None => (1, GENESIS.to_vec()),
        };
        let e = Event::new_signed(kp, tx, step, seq, etype, prev, payload, ts)?;
        self.0.execute("INSERT INTO events(tx,seq,data,hash) VALUES(?1,?2,?3,?4)", params![tx, seq as i64, canonical_bytes(&e)?, e.hash()?]).map_err(db)?;
        Ok(e)
    }
    pub fn next_seq(&self, tx: &str) -> Result<u64> {
        let cur: Option<i64> = self.0.query_row("SELECT next FROM seq_out WHERE tx=?1", params![tx], |r| r.get(0)).optional().map_err(db)?;
        let n = cur.unwrap_or(1);
        self.0.execute("INSERT OR REPLACE INTO seq_out(tx,next) VALUES(?1,?2)", params![tx, n + 1]).map_err(db)?;
        Ok(n as u64)
    }
    pub fn cached_response(&self, message_id: &str) -> Result<Option<Vec<u8>>> {
        self.0.query_row("SELECT response FROM msgs WHERE message_id=?1", params![message_id], |r| r.get(0)).optional().map_err(db)
    }
    pub fn cache_response(&self, message_id: &str, resp: &[u8]) -> Result<()> {
        self.0.execute("INSERT OR REPLACE INTO msgs(message_id,response) VALUES(?1,?2)", params![message_id, resp]).map_err(db)?;
        Ok(())
    }
    pub fn last_in(&self, sender: &str, tx: &str) -> Result<u64> {
        let v: Option<i64> = self.0.query_row("SELECT last FROM seq_in WHERE sender=?1 AND tx=?2", params![sender, tx], |r| r.get(0)).optional().map_err(db)?;
        Ok(v.unwrap_or(0) as u64)
    }
    pub fn set_last_in(&self, sender: &str, tx: &str, seq: u64) -> Result<()> {
        self.0.execute("INSERT OR REPLACE INTO seq_in(sender,tx,last) VALUES(?1,?2,?3)", params![sender, tx, seq as i64]).map_err(db)?;
        Ok(())
    }
}
