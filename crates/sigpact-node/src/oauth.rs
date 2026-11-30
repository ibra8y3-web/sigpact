//! OAuth 2.0 bearer access tokens as JWTs (RFC 9068 profile) for the HTTP binding.
//! This authenticates and authorizes the HTTP caller (who may POST to this node at all). It does NOT replace the
//! per-message Ed25519 signature: every envelope is still verified by `wire::open`, and roles come from the contract.
//! Supported: EdDSA (Ed25519), ES256 (P-256), RS256 (RSA 2048-8192) against a JWKS you configure (static, no network fetch).
//! Refused: alg none, HS* (shared secrets), any alg not in the policy, alg that does not match the key type, missing exp.
use ring::signature as rs;
use serde_json::Value as J;
use sigpact_core::{Result, SigpactError};

#[derive(Clone, Debug, PartialEq)]
pub enum Alg {
    EdDSA,
    ES256,
    RS256,
}
impl Alg {
    fn parse(s: &str) -> Option<Alg> {
        match s {
            "EdDSA" => Some(Alg::EdDSA),
            "ES256" => Some(Alg::ES256),
            "RS256" => Some(Alg::RS256),
            _ => None,
        }
    }
}
#[derive(Clone, Debug)]
struct Key {
    kid: Option<String>,
    alg: Alg,
    /// EdDSA: raw 32 bytes. ES256: 0x04||x||y. RS256: DER RSAPublicKey.
    public: Vec<u8>,
}
#[derive(Clone, Debug, Default)]
pub struct Jwks(Vec<Key>);
#[derive(Clone, Debug)]
pub struct TokenPolicy {
    pub issuer: String,
    pub audience: String,
    /// Scope the token must carry (space-separated `scope` claim, or `scp` array).
    pub required_scope: String,
    pub allowed_algs: Vec<Alg>,
    pub leeway_s: u64,
}
#[derive(Clone, Debug)]
pub struct Claims {
    pub sub: String,
    pub client_id: Option<String>,
    pub scopes: Vec<String>,
    pub exp: u64,
}
fn bad(m: impl Into<String>) -> SigpactError {
    SigpactError::new("E_UNAUTHENTICATED", m)
}
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None, // no padding, no standard-alphabet characters
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if bits >= 6 {
        return None; // impossible length
    }
    Some(out)
}
fn der_len(n: usize) -> Vec<u8> {
    if n < 128 {
        vec![n as u8]
    } else if n < 256 {
        vec![0x81, n as u8]
    } else {
        vec![0x82, (n >> 8) as u8, n as u8]
    }
}
fn der_uint(b: &[u8]) -> Vec<u8> {
    let b: &[u8] = match b.iter().position(|x| *x != 0) {
        Some(i) => &b[i..],
        None => &[0],
    };
    let mut v = Vec::new();
    if b[0] & 0x80 != 0 {
        v.push(0);
    }
    v.extend_from_slice(b);
    let mut out = vec![0x02];
    out.extend(der_len(v.len()));
    out.extend(v);
    out
}
fn rsa_public_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut body = der_uint(n);
    body.extend(der_uint(e));
    let mut out = vec![0x30];
    out.extend(der_len(body.len()));
    out.extend(body);
    out
}
impl Jwks {
    /// Parse a JWKS document: {"keys":[{kty,kid,crv,x,y,n,e,alg}]}. Unsupported keys are skipped, not trusted.
    pub fn from_json(s: &str) -> Result<Jwks> {
        let v: J = serde_json::from_str(s).map_err(|e| SigpactError::new("E_MALFORMED", e.to_string()))?;
        let mut keys = Vec::new();
        for k in v.get("keys").and_then(|k| k.as_array()).ok_or_else(|| SigpactError::new("E_MALFORMED", "no keys array"))? {
            let s = |f: &str| k.get(f).and_then(|x| x.as_str());
            let kid = s("kid").map(|x| x.to_string());
            let dec = |f: &str| s(f).and_then(b64url_decode);
            match (s("kty"), s("crv")) {
                (Some("OKP"), Some("Ed25519")) => {
                    if let Some(x) = dec("x").filter(|x| x.len() == 32) {
                        keys.push(Key { kid, alg: Alg::EdDSA, public: x });
                    }
                }
                (Some("EC"), Some("P-256")) => {
                    if let (Some(x), Some(y)) = (dec("x"), dec("y")) {
                        if x.len() == 32 && y.len() == 32 {
                            let mut p = vec![4u8];
                            p.extend(x);
                            p.extend(y);
                            keys.push(Key { kid, alg: Alg::ES256, public: p });
                        }
                    }
                }
                (Some("RSA"), _) => {
                    if let (Some(n), Some(e)) = (dec("n"), dec("e")) {
                        if (256..=1024).contains(&n.len()) {
                            keys.push(Key { kid, alg: Alg::RS256, public: rsa_public_der(&n, &e) });
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(Jwks(keys))
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
/// Validate a compact JWT access token. `now_s` is unix seconds.
pub fn validate(token: &str, jwks: &Jwks, p: &TokenPolicy, now_s: u64) -> Result<Claims> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || token.len() > 16 * 1024 {
        return Err(bad("not a compact JWT"));
    }
    let hdr: J = serde_json::from_slice(&b64url_decode(parts[0]).ok_or_else(|| bad("bad header encoding"))?).map_err(|_| bad("bad header"))?;
    let alg_s = hdr.get("alg").and_then(|a| a.as_str()).ok_or_else(|| bad("missing alg"))?;
    let alg = Alg::parse(alg_s).ok_or_else(|| bad(format!("alg {alg_s} not supported")))?;
    if !p.allowed_algs.contains(&alg) {
        return Err(bad("alg not allowed by policy"));
    }
    if hdr.get("crit").is_some() {
        return Err(bad("crit header not supported"));
    }
    if let Some(t) = hdr.get("typ").and_then(|t| t.as_str()) {
        let t = t.to_ascii_lowercase();
        if t != "at+jwt" && t != "application/at+jwt" && t != "jwt" {
            return Err(bad("unexpected typ"));
        }
    }
    let kid = hdr.get("kid").and_then(|k| k.as_str());
    let sig = b64url_decode(parts[2]).ok_or_else(|| bad("bad signature encoding"))?;
    let signing = format!("{}.{}", parts[0], parts[1]);
    // candidate keys: same alg, and same kid if the token names one (a token without kid tries every key of that alg)
    let cands: Vec<&Key> = jwks.0.iter().filter(|k| k.alg == alg && (kid.is_none() || k.kid.as_deref() == kid)).collect();
    if cands.is_empty() {
        return Err(bad("no matching key"));
    }
    let ok = cands.iter().any(|k| {
        let algo: &dyn rs::VerificationAlgorithm = match alg {
            Alg::EdDSA => &rs::ED25519,
            Alg::ES256 => &rs::ECDSA_P256_SHA256_FIXED,
            Alg::RS256 => &rs::RSA_PKCS1_2048_8192_SHA256,
        };
        rs::UnparsedPublicKey::new(algo, &k.public).verify(signing.as_bytes(), &sig).is_ok()
    });
    if !ok {
        return Err(bad("signature invalid"));
    }
    let c: J = serde_json::from_slice(&b64url_decode(parts[1]).ok_or_else(|| bad("bad payload encoding"))?).map_err(|_| bad("bad payload"))?;
    if c.get("iss").and_then(|v| v.as_str()) != Some(p.issuer.as_str()) {
        return Err(bad("wrong issuer"));
    }
    let aud_ok = match c.get("aud") {
        Some(J::String(a)) => a == &p.audience,
        Some(J::Array(a)) => a.iter().any(|x| x.as_str() == Some(p.audience.as_str())),
        _ => false,
    };
    if !aud_ok {
        return Err(bad("wrong audience"));
    }
    let exp = c.get("exp").and_then(|v| v.as_u64()).ok_or_else(|| bad("missing exp"))?;
    if now_s > exp + p.leeway_s {
        return Err(bad("token expired"));
    }
    if let Some(nbf) = c.get("nbf").and_then(|v| v.as_u64()) {
        if now_s + p.leeway_s < nbf {
            return Err(bad("token not yet valid"));
        }
    }
    let mut scopes: Vec<String> = c.get("scope").and_then(|s| s.as_str()).map(|s| s.split_whitespace().map(String::from).collect()).unwrap_or_default();
    if let Some(a) = c.get("scp").and_then(|s| s.as_array()) {
        scopes.extend(a.iter().filter_map(|x| x.as_str().map(String::from)));
    }
    if !scopes.iter().any(|s| s == &p.required_scope) {
        return Err(SigpactError::new("E_FORBIDDEN", "missing required scope"));
    }
    Ok(Claims { sub: c.get("sub").and_then(|v| v.as_str()).unwrap_or("").into(), client_id: c.get("client_id").and_then(|v| v.as_str()).map(String::from), scopes, exp })
}
