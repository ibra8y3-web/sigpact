//! OAuth bearer JWT tests. Tokens and the JWKS in tests/fixtures/oauth.json were produced by Python `cryptography`
//! (an independent implementation), so RS256/ES256/EdDSA verification is checked against a third-party signer.
use serde_json::Value as J;
use sigpact_node::net::*;
use sigpact_node::oauth::*;
use std::sync::Arc;

fn fx() -> (Jwks, J) {
    let v: J = serde_json::from_str(include_str!("fixtures/oauth.json")).unwrap();
    (Jwks::from_json(&v["jwks"].to_string()).unwrap(), v["tokens"].clone())
}
fn policy() -> TokenPolicy {
    TokenPolicy { issuer: "https://auth.example".into(), audience: "sigpact-node-1".into(), required_scope: "sigpact:message".into(), allowed_algs: vec![Alg::EdDSA, Alg::ES256, Alg::RS256], leeway_s: 30 }
}
const NOW: u64 = 1_700_000_050;

#[test]
fn good_tokens_from_all_three_algorithms() {
    let (k, t) = fx();
    assert_eq!(k.len(), 3);
    for name in ["rs256", "es256", "eddsa", "scp_array"] {
        let c = validate(t[name].as_str().unwrap(), &k, &policy(), NOW).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(c.scopes.iter().any(|s| s == "sigpact:message"));
    }
    let c = validate(t["rs256"].as_str().unwrap(), &k, &policy(), NOW).unwrap();
    assert_eq!((c.sub.as_str(), c.client_id.as_deref()), ("user-1", Some("cli-9")));
}
#[test]
fn bad_tokens_are_refused_with_the_right_reason() {
    let (k, t) = fx();
    let code = |n: &str| validate(t[n].as_str().unwrap(), &k, &policy(), NOW).unwrap_err();
    assert_eq!(code("wrong_aud").msg, "wrong audience");
    assert_eq!(code("wrong_iss").msg, "wrong issuer");
    assert_eq!(code("no_scope").code, "E_FORBIDDEN");
    assert!(validate(t["expired"].as_str().unwrap(), &k, &policy(), NOW).is_ok()); // exp 1700000100 is still in the future at NOW
    assert_eq!(validate(t["expired"].as_str().unwrap(), &k, &policy(), 1_700_000_131).unwrap_err().msg, "token expired");
    assert_eq!(code("no_exp").msg, "missing exp");
    assert!(code("alg_none").msg.contains("not supported"));
    assert!(code("hs256_confusion").msg.contains("not supported"));
    assert_eq!(code("rs256_header_signed_by_ec").msg, "no matching key"); // kid ec1 is not an RSA key
}
#[test]
fn tampering_policy_and_garbage() {
    let (k, t) = fx();
    let tok = t["eddsa"].as_str().unwrap();
    // flip one character in each segment
    for seg in 0..3 {
        let mut parts: Vec<String> = tok.split('.').map(String::from).collect();
        let mut b = parts[seg].clone().into_bytes();
        let i = b.len() / 2;
        b[i] = if b[i] == b'A' { b'B' } else { b'A' };
        parts[seg] = String::from_utf8(b).unwrap();
        assert!(validate(&parts.join("."), &k, &policy(), NOW).is_err(), "segment {seg}");
    }
    // not yet expired boundary and leeway
    assert!(validate(tok, &k, &policy(), 4_102_444_800 + 30).is_ok());
    assert!(validate(tok, &k, &policy(), 4_102_444_800 + 31).is_err());
    // alg removed from policy
    let mut p = policy();
    p.allowed_algs = vec![Alg::RS256];
    assert!(validate(tok, &k, &p, NOW).is_err());
    for g in ["", "a.b", "a.b.c.d", "....", "!!!.@@@.###"] {
        assert!(validate(g, &k, &policy(), NOW).is_err(), "{g}");
    }
    assert!(validate(tok, &Jwks::default(), &policy(), NOW).is_err());
}
#[test]
fn http_binding_requires_a_valid_token() {
    let (k, t) = fx();
    let k = Arc::new(k);
    let auth: Authorizer = Arc::new(move |h: Option<&str>| {
        let tok = h.and_then(|v| v.strip_prefix("Bearer ")).ok_or_else(|| sigpact_core::SigpactError::new("E_UNAUTHENTICATED", "missing bearer token"))?;
        validate(tok, &k, &policy(), NOW).map(|_| ())
    });
    let srv = serve_auth("127.0.0.1:0", Arc::new(|b: &[u8]| Reply::Bytes(b.to_vec())), Some(auth)).unwrap();
    let url = format!("http://{}", srv.addr);
    let with = |tok: Option<&str>| post_with(&url, b"hi", 3000, &TlsClientOptions { bearer: tok.map(String::from), ..Default::default() });
    assert_eq!(with(Some(t["es256"].as_str().unwrap())).unwrap(), b"hi");
    match with(None) { Err(NetError::Remote(e)) => assert_eq!(e.code, "E_UNAUTHENTICATED"), o => panic!("{:?}", o) }
    match with(Some(t["wrong_aud"].as_str().unwrap())) { Err(NetError::Remote(e)) => assert_eq!(e.code, "E_UNAUTHENTICATED"), o => panic!("{:?}", o) }
    match with(Some(t["no_scope"].as_str().unwrap())) { Err(NetError::Remote(e)) => assert_eq!(e.code, "E_FORBIDDEN"), o => panic!("{:?}", o) }
    srv.stop();
}
