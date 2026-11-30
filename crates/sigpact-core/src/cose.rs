//! COSE_Sign1 (RFC 9052, tag 18) with EdDSA (alg -8, RFC 9053) as an alternative signed wrapper.
//! The payload is the SIGPACT envelope bytes (content type "application/sigpact+cbor"), so a COSE-only
//! gateway or library can authenticate who sent the bytes while the envelope keeps its own signature.
//! This is a wrapper, not a replacement: the native envelope signature is still checked by `wire::open`.
//! Profile: Ed25519 only, protected header must carry alg, `crit` and detached payloads are refused,
//! the key is chosen by `kid` through a caller-supplied lookup (discovery is not authorization).
use crate::canon::*;
use crate::error::*;
use crate::identity::*;
use ciborium::Value;

pub const COSE_SIGN1_TAG: u64 = 18;
pub const ALG_EDDSA: i64 = -8;
pub const CT_SIGPACT: &str = "application/sigpact+cbor";

fn int(i: i64) -> Value {
    Value::Integer(i.into())
}
fn sig_structure(protected: &[u8], external_aad: &[u8], payload: &[u8]) -> Vec<u8> {
    encode_raw(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(external_aad.to_vec()),
        Value::Bytes(payload.to_vec()),
    ]))
}
/// Wrap `payload` (normally envelope bytes) in a COSE_Sign1 signed by `kp`; `kp.id` is carried as `kid`.
pub fn wrap(kp: &Keypair, payload: &[u8], external_aad: &[u8]) -> Vec<u8> {
    let protected = encode_raw(&Value::Map(vec![
        (int(1), int(ALG_EDDSA)),
        (int(3), Value::Text(CT_SIGPACT.into())),
        (int(4), Value::Bytes(kp.id.as_bytes().to_vec())),
    ]));
    let sig = kp.sign(&sig_structure(&protected, external_aad, payload));
    encode_raw(&Value::Tag(
        COSE_SIGN1_TAG,
        Box::new(Value::Array(vec![Value::Bytes(protected), Value::Map(vec![]), Value::Bytes(payload.to_vec()), Value::Bytes(sig)])),
    ))
}
/// Verify a COSE_Sign1 and return (kid, payload). `lookup(kid)` returns the Ed25519 public key for that key id.
pub fn unwrap(bytes: &[u8], external_aad: &[u8], lookup: &dyn Fn(&[u8]) -> Option<Vec<u8>>) -> Result<(Vec<u8>, Vec<u8>)> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(SigpactError::new(E_TOO_LARGE, format!("{} bytes", bytes.len())));
    }
    let mut rd = bytes;
    let v: Value = ciborium::from_reader(&mut rd).map_err(|e| SigpactError::new(E_MALFORMED, e.to_string()))?;
    if !rd.is_empty() {
        return Err(SigpactError::new(E_MALFORMED, "trailing bytes"));
    }
    let arr = match v {
        Value::Tag(COSE_SIGN1_TAG, inner) => match *inner {
            Value::Array(a) if a.len() == 4 => a,
            _ => return Err(SigpactError::new(E_MALFORMED, "COSE_Sign1 must be a 4-element array")),
        },
        _ => return Err(SigpactError::new(E_MALFORMED, "not a COSE_Sign1 (tag 18)")),
    };
    let (protected, payload, sig) = match (&arr[0], &arr[1], &arr[2], &arr[3]) {
        (Value::Bytes(p), Value::Map(_), Value::Bytes(pl), Value::Bytes(s)) => (p.clone(), pl.clone(), s.clone()),
        (_, _, Value::Null, _) => return Err(SigpactError::new(E_MALFORMED, "detached payload not supported")),
        _ => return Err(SigpactError::new(E_MALFORMED, "bad COSE_Sign1 element types")),
    };
    // protected header: must be a map with alg = EdDSA; crit refused; kid required
    let ph: Value = ciborium::from_reader(&protected[..]).map_err(|e| SigpactError::new(E_MALFORMED, format!("protected header: {e}")))?;
    let m = match &ph {
        Value::Map(m) => m,
        _ => return Err(SigpactError::new(E_MALFORMED, "protected header must be a map")),
    };
    let get = |label: i64| m.iter().find(|(k, _)| matches!(k, Value::Integer(i) if i128::from(*i) == label as i128)).map(|(_, v)| v);
    if get(2).is_some() {
        return Err(SigpactError::new(E_UNSUPPORTED_CRITICAL, "COSE crit header not supported"));
    }
    match get(1) {
        Some(Value::Integer(i)) if i128::from(*i) == ALG_EDDSA as i128 => {}
        _ => return Err(SigpactError::new(E_BAD_SIGNATURE, "alg must be EdDSA (-8) in the protected header")),
    }
    let kid = match get(4) {
        Some(Value::Bytes(k)) => k.clone(),
        _ => return Err(SigpactError::new(E_UNKNOWN_SENDER, "missing kid")),
    };
    let key = lookup(&kid).ok_or_else(|| SigpactError::new(E_UNKNOWN_SENDER, String::from_utf8_lossy(&kid).to_string()))?;
    verify_sig(&key, &sig_structure(&protected, external_aad, &payload), &sig)?;
    Ok((kid, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_and_tamper() {
        let kp = Keypair::from_seed("agent-a", [7u8; 32]);
        let pubk = kp.public();
        let lookup = |k: &[u8]| if k == b"agent-a" { Some(pubk.clone()) } else { None };
        let w = wrap(&kp, b"payload", b"");
        assert_eq!(unwrap(&w, b"", &lookup).unwrap(), (b"agent-a".to_vec(), b"payload".to_vec()));
        assert!(unwrap(&w, b"other-aad", &lookup).is_err());
        assert!(unwrap(&w, b"", &|_| None).is_err());
        for i in 0..w.len() {
            let mut t = w.clone();
            t[i] ^= 1;
            assert!(unwrap(&t, b"", &lookup).is_err() || t == w, "flip at {i} accepted");
        }
        // untagged and wrong alg are refused
        let mut inner = w.clone();
        inner.remove(0); // drop the tag byte 0xd2
        assert!(unwrap(&inner, b"", &lookup).is_err());
    }
}
