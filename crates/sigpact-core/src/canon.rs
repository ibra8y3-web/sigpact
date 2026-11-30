//! Canonical CBOR (RFC 8949 section 4.2 deterministic encoding, restricted profile:
//! no floats, no tags, definite lengths, map keys sorted by encoded bytes, no duplicate keys).
use crate::error::*;
use ciborium::Value;
use serde::Serialize;
use sha2::{Digest, Sha256};

pub const MAX_MESSAGE_BYTES: usize = 1 << 20;
pub const MAX_DEPTH: usize = 32;

pub fn to_value<T: Serialize>(t: &T) -> Result<Value> {
    Value::serialized(t).map_err(|e| SigpactError::new(E_MALFORMED, e.to_string()))
}
pub fn from_value<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T> {
    v.deserialized().map_err(|e| SigpactError::new(E_MALFORMED, e.to_string()))
}
pub fn encode_raw(v: &Value) -> Vec<u8> {
    let mut b = Vec::new();
    ciborium::into_writer(v, &mut b).expect("vec write");
    b
}
pub fn canonicalize(v: &Value, depth: usize) -> Result<Value> {
    if depth > MAX_DEPTH {
        return Err(SigpactError::new(E_TOO_DEEP, "nesting too deep"));
    }
    Ok(match v {
        Value::Float(_) => return Err(SigpactError::new(E_MALFORMED, "floats not allowed in SIGPACT 0.1")),
        Value::Tag(..) => return Err(SigpactError::new(E_MALFORMED, "tags not allowed in SIGPACT 0.1")),
        Value::Array(a) => Value::Array(a.iter().map(|x| canonicalize(x, depth + 1)).collect::<Result<_>>()?),
        Value::Map(m) => {
            let mut es: Vec<(Vec<u8>, Value, Value)> = Vec::new();
            for (k, val) in m {
                let k = canonicalize(k, depth + 1)?;
                let kb = encode_raw(&k);
                es.push((kb, k, canonicalize(val, depth + 1)?));
            }
            es.sort_by(|a, b| a.0.cmp(&b.0));
            for w in es.windows(2) {
                if w[0].0 == w[1].0 {
                    return Err(SigpactError::new(E_MALFORMED, "duplicate map key"));
                }
            }
            Value::Map(es.into_iter().map(|(_, k, v)| (k, v)).collect())
        }
        other => other.clone(),
    })
}
pub fn canonical_value_bytes(v: &Value) -> Result<Vec<u8>> {
    Ok(encode_raw(&canonicalize(v, 0)?))
}
pub fn canonical_bytes<T: Serialize>(t: &T) -> Result<Vec<u8>> {
    canonical_value_bytes(&to_value(t)?)
}
pub fn sha256(b: &[u8]) -> Vec<u8> {
    Sha256::digest(b).to_vec()
}
/// Canonical hash of any serializable value.
pub fn hash<T: Serialize>(t: &T) -> Result<Vec<u8>> {
    Ok(sha256(&canonical_bytes(t)?))
}
pub fn hash_value(v: &Value) -> Result<Vec<u8>> {
    Ok(sha256(&canonical_value_bytes(v)?))
}
pub fn hex(b: &[u8]) -> String {
    hex::encode(b)
}
/// Decode untrusted bytes with size limit, rejecting trailing data.
pub fn decode_limited(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(SigpactError::new(E_TOO_LARGE, format!("{} bytes", bytes.len())));
    }
    let mut rd = bytes;
    let v: Value = ciborium::from_reader(&mut rd).map_err(|e| SigpactError::new(E_MALFORMED, e.to_string()))?;
    if !rd.is_empty() {
        return Err(SigpactError::new(E_MALFORMED, "trailing bytes"));
    }
    let canon = canonicalize(&v, 0)?; // enforces depth, no floats/tags, no duplicate keys
    // Reject non-canonical encodings (key order, non-shortest ints/lengths): one logical message must have
    // exactly one byte form, otherwise a relay could re-encode a signed message (malleability).
    if encode_raw(&canon) != bytes {
        return Err(SigpactError::new(E_MALFORMED, "non-canonical encoding"));
    }
    Ok(v)
}
pub fn map_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    if let Value::Map(m) = v {
        m.iter().find(|(k, _)| matches!(k, Value::Text(t) if t == key)).map(|(_, v)| v)
    } else {
        None
    }
}
pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}
pub fn random_id(prefix: &str) -> String {
    let mut b = [0u8; 12];
    getrandom::getrandom(&mut b).expect("rng");
    format!("{}-{}", prefix, hex::encode(b))
}
/// JSON bridge for diagnostics and for gate pointers.
pub fn value_to_json(v: &Value) -> serde_json::Value {
    use serde_json::Value as J;
    match v {
        Value::Null => J::Null,
        Value::Bool(b) => J::Bool(*b),
        Value::Integer(i) => {
            let n: i128 = (*i).into();
            J::Number((n as i64).into())
        }
        Value::Text(t) => J::String(t.clone()),
        Value::Bytes(b) => J::String(format!("hex:{}", hex::encode(b))),
        Value::Array(a) => J::Array(a.iter().map(value_to_json).collect()),
        Value::Map(m) => J::Object(
            m.iter()
                .map(|(k, v)| {
                    let ks = match k {
                        Value::Text(t) => t.clone(),
                        o => format!("{:?}", o),
                    };
                    (ks, value_to_json(v))
                })
                .collect(),
        ),
        _ => J::Null,
    }
}
pub fn json_to_value(j: &serde_json::Value) -> Value {
    use serde_json::Value as J;
    match j {
        J::Null => Value::Null,
        J::Bool(b) => Value::Bool(*b),
        J::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Integer(i.into())
            } else {
                // floats are not allowed on the wire: carry as text
                Value::Text(n.to_string())
            }
        }
        J::String(s) => Value::Text(s.clone()),
        J::Array(a) => Value::Array(a.iter().map(json_to_value).collect()),
        J::Object(o) => Value::Map(o.iter().map(|(k, v)| (Value::Text(k.clone()), json_to_value(v))).collect()),
    }
}
