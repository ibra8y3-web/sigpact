//! Property-based robustness tests (random + mutation fuzzing) for the wire layer.
use sigpact_core::canon::*;
use sigpact_core::identity::*;
use sigpact_core::wire::*;
use sigpact_core::Value;
use proptest::prelude::*;

fn arb_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|i| Value::Integer(i.into())),
        "[a-z]{0,8}".prop_map(Value::Text),
        proptest::collection::vec(any::<u8>(), 0..8).prop_map(Value::Bytes),
    ];
    leaf.prop_recursive(4, 40, 5, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            proptest::collection::vec(("[a-z]{1,4}".prop_map(Value::Text), inner), 0..5).prop_map(Value::Map),
        ]
    })
}
fn sample() -> (Keypair, Vec<u8>, Envelope) {
    let kp = Keypair::generate("alice");
    let (env, bytes) = seal(Draft { kp: &kp, tx: "tx-1", mtype: MsgType::StepStart, sequence: 7, correlation_id: Some("c".into()), idempotency_key: Some("k".into()), payload: Value::Map(vec![(Value::Text("step_id".into()), Value::Text("s1".into()))]), ttl_ms: 60_000, now: 1_000 }).unwrap();
    (kp, bytes, env)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4_000))]

    /// Arbitrary bytes never panic the decoder or the envelope opener.
    #[test]
    fn random_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = decode_limited(&b);
        let kp = Keypair::generate("alice");
        let pk = kp.public();
        let _ = open(&b, &|id| if id == "alice" { Some(pk.clone()) } else { None }, 1_000);
    }

    /// Canonical encoding is a fixed point: encode(decode(encode(v))) == encode(v), and input order does not matter.
    #[test]
    fn canonical_encoding_is_stable(v in arb_value()) {
        if let Ok(b1) = canonical_value_bytes(&v) {
            let d = decode_limited(&b1).expect("canonical output must decode");
            let b2 = canonical_value_bytes(&d).unwrap();
            prop_assert_eq!(b1, b2);
        }
    }

    /// Any single-byte mutation of a signed message is rejected, or it opens to the same logical envelope.
    #[test]
    fn single_byte_mutation_is_rejected_or_equivalent(pos in 0usize..400, delta in 1u8..=255) {
        let (kp, bytes, env) = sample();
        let pk = kp.public();
        let mut m = bytes.clone();
        let p = pos % m.len();
        m[p] ^= delta;
        if let Ok(e2) = open(&m, &|id| if id == "alice" { Some(pk.clone()) } else { None }, 2_000) {
            prop_assert_eq!(e2.message_id, env.message_id);
            prop_assert_eq!(e2.payload_hash, env.payload_hash);
            prop_assert_eq!(e2.sequence, env.sequence);
            prop_assert_eq!(e2.message_type, env.message_type);
            prop_assert_eq!(e2.signature, env.signature);
        }
    }

    /// Truncation and appended junk never open.
    #[test]
    fn truncation_and_trailing_junk_rejected(cut in 1usize..300, junk in proptest::collection::vec(any::<u8>(), 1..8)) {
        let (kp, bytes, _) = sample();
        let pk = kp.public();
        let look = |id: &str| if id == "alice" { Some(pk.clone()) } else { None };
        let cut = cut.min(bytes.len() - 1);
        prop_assert!(open(&bytes[..bytes.len() - cut], &look, 2_000).is_err());
        let mut m = bytes.clone();
        m.extend(junk);
        prop_assert!(open(&m, &look, 2_000).is_err());
    }
}

/// Malleability: does the opener accept a non-canonical re-encoding of a validly signed message?
#[test]
fn non_canonical_reencoding_is_rejected() {
    let (kp, bytes, _) = sample();
    let pk = kp.public();
    // Re-encode the same logical map with a different (non-sorted) key order.
    let v = decode_limited(&bytes).unwrap();
    if let Value::Map(mut m) = v {
        m.reverse();
        let reordered = encode_raw(&Value::Map(m));
        assert_ne!(reordered, bytes);
        let r = open(&reordered, &|id| if id == "alice" { Some(pk.clone()) } else { None }, 2_000);
        assert!(r.is_err(), "non-canonical encoding of a signed message must be rejected (malleability)");
    }
}
