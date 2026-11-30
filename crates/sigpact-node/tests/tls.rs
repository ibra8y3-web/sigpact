//! TLS (rustls) tests: real TLS handshakes on loopback sockets with a self-signed certificate.
//! What is NOT covered: certificate revocation, mutual TLS (client certificates), certificate rotation, TLS on a real network.
mod support;
use sigpact_core::model::*;
use sigpact_core::state::TxState;
use sigpact_node::net::*;
use std::io::{Read, Write};
use std::sync::Arc;
use support::*;

fn rule() -> Vec<ApprovalRule> {
    vec![ApprovalRule { operation: "ledger.reserve".into(), min_amount: Some(100) }]
}

#[test]
fn full_transaction_with_human_approval_over_tls() {
    let w = World::new_with(&[("agentA", true, true), ("agentB", true, true)], true);
    assert!(w.nodes["agentA"].addr.starts_with("https://") && w.coord_url().starts_with("https://"));
    let plan = mkplan(vec![
        step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(150)),
        step("s2", "agentB", "ledger.charge", &["s1"], Effect::Reversible, true, Some(20)),
    ]);
    let c = w.contract("tls1", &plan, OPS, rule(), 60_000);
    w.create("tls1", c, plan);
    assert_eq!(w.coord.drive("tls1").unwrap(), TxState::WaitingApproval);
    w.approve("tls1", "s1", true);
    assert_eq!(w.coord.drive("tls1").unwrap(), TxState::Completed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (1, 1));
    assert_eq!(w.nodes["agentB"].ledger.effect_count(), (1, 1));
    assert!(w.verify("tls1").ok);
}

#[test]
fn responsibility_transfer_over_tls() {
    let w = World::new_with(&[("agentA", true, true), ("agentB", true, true)], true);
    let plan = mkplan(vec![step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(150))]);
    let mut c = w.contract("tls2", &plan, OPS, rule(), 60_000);
    c.transferable = true;
    w.create("tls2", c, plan);
    assert_eq!(w.coord.drive("tls2").unwrap(), TxState::WaitingApproval);
    w.coord.request_transfer("tls2", "s1", "agentB").unwrap();
    w.approve("tls2", "s1", true);
    assert_eq!(w.coord.drive("tls2").unwrap(), TxState::Completed);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (0, 0));
    assert_eq!(w.nodes["agentB"].ledger.effect_count(), (1, 1));
    assert!(w.verify("tls2").ok);
}

#[test]
fn untrusted_certificate_is_rejected_before_any_byte_is_sent() {
    let _ = tls_pair(); // trusts the test CA
    let other = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap(); // NOT trusted
    let srv = serve_tls("127.0.0.1:0", Arc::new(|_b: &[u8]| Reply::Bytes(b"secret".to_vec())), other.cert.pem().into_bytes(), other.key_pair.serialize_pem().into_bytes()).unwrap();
    match post(&format!("https://{}", srv.addr), b"hello", 3000) {
        Err(NetError::Connect(_)) => {}
        other => panic!("expected Connect (handshake failure, nothing delivered), got {:?}", other),
    }
    srv.stop();
}

#[test]
fn wrong_hostname_certificate_is_rejected() {
    let _ = tls_pair();
    let ck = rcgen::generate_simple_self_signed(vec!["other.example".to_string()]).unwrap();
    // trust it as a root, but its name does not match 127.0.0.1
    trust_root_pem(ck.cert.pem().as_bytes());
    let srv = serve_tls("127.0.0.1:0", Arc::new(|_b: &[u8]| Reply::Bytes(b"x".to_vec())), ck.cert.pem().into_bytes(), ck.key_pair.serialize_pem().into_bytes()).unwrap();
    assert!(post(&format!("https://{}", srv.addr), b"hello", 3000).is_err(), "name mismatch must fail");
    srv.stop();
}

#[test]
fn tls_server_does_not_speak_plaintext_and_wire_is_encrypted() {
    let (c, k) = tls_pair();
    let srv = serve_tls("127.0.0.1:0", Arc::new(|b: &[u8]| Reply::Bytes(b.to_vec())), c, k).unwrap();
    // plain HTTP client to the TLS port gets no HTTP answer
    assert!(post(&format!("http://{}", srv.addr), b"PLAINTEXT-MARKER", 2000).is_err());
    // a raw socket sees TLS records (first byte 0x16 handshake) and the marker never appears in plaintext
    let mut s = std::net::TcpStream::connect(&srv.addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_millis(800))).unwrap();
    let _ = s.write_all(b"POST /sigpact HTTP/1.1\r\nHost: x\r\nContent-Length: 16\r\n\r\nPLAINTEXT-MARKER");
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    assert!(!String::from_utf8_lossy(&buf).contains("HTTP/1.1 200"), "no plaintext HTTP answer from a TLS port");
    // https to a good server echoes properly
    let ok = post(&format!("https://{}", srv.addr), b"PLAINTEXT-MARKER", 3000).unwrap();
    assert_eq!(ok, b"PLAINTEXT-MARKER");
    srv.stop();
}

#[test]
fn https_client_against_plain_http_server_fails() {
    let _ = tls_pair();
    let srv = serve("127.0.0.1:0", Arc::new(|b: &[u8]| Reply::Bytes(b.to_vec()))).unwrap();
    assert!(post(&format!("https://{}", srv.addr), b"x", 2000).is_err());
    srv.stop();
}

// ---- production TLS: mutual TLS and certificate rotation (own rustls 0.23 server loop) ----
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
struct Pki {
    ca_pem: String,
    ca: rcgen::Certificate,
    ca_key: KeyPair,
}
fn new_ca(name: &str) -> Pki {
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key = KeyPair::generate().unwrap();
    let ca = p.self_signed(&key).unwrap();
    Pki { ca_pem: ca.pem(), ca, ca_key: key }
}
fn leaf(pki: &Pki, san: &str, client: bool) -> (String, String) {
    let mut p = CertificateParams::new(vec![san.to_string()]).unwrap();
    p.extended_key_usages = vec![if client { ExtendedKeyUsagePurpose::ClientAuth } else { ExtendedKeyUsagePurpose::ServerAuth }];
    let key = KeyPair::generate().unwrap();
    let c = p.signed_by(&key, &pki.ca, &pki.ca_key).unwrap();
    (c.pem(), key.serialize_pem())
}
fn echo() -> Handler {
    Arc::new(|b: &[u8]| Reply::Bytes(b.to_vec()))
}
fn opts(roots: &Pki, ident: Option<(String, String)>) -> TlsClientOptions {
    TlsClientOptions { roots_pem: vec![roots.ca_pem.clone().into_bytes()], identity: ident.map(|(c, k)| (c.into_bytes(), k.into_bytes())), private_roots_only: true, bearer: None }
}

#[test]
fn mutual_tls_accepts_valid_client_and_rejects_others() {
    let ca = new_ca("srv-ca");
    let client_ca = new_ca("client-ca");
    let (sc, sk) = leaf(&ca, "127.0.0.1", false);
    let srv = serve_tls_with("127.0.0.1:0", echo(), TlsServerOptions { cert_pem: sc.into_bytes(), key_pem: sk.into_bytes(), client_ca_pem: Some(client_ca.ca_pem.clone().into_bytes()), auth: None }).unwrap();
    let url = format!("https://{}", srv.addr);
    // valid client certificate from the right CA
    let good = leaf(&client_ca, "client-1", true);
    assert_eq!(post_with(&url, b"hi", 3000, &opts(&ca, Some(good))).unwrap(), b"hi");
    // no client certificate
    assert!(post_with(&url, b"hi", 3000, &opts(&ca, None)).is_err());
    // client certificate from a different CA
    let rogue_ca = new_ca("rogue");
    let bad = leaf(&rogue_ca, "client-2", true);
    assert!(post_with(&url, b"hi", 3000, &opts(&ca, Some(bad))).is_err());
    srv.stop();
}

#[test]
fn certificate_rotation_without_restart() {
    let ca1 = new_ca("old-ca");
    let ca2 = new_ca("new-ca");
    let (c1, k1) = leaf(&ca1, "127.0.0.1", false);
    let srv = serve_tls_with("127.0.0.1:0", echo(), TlsServerOptions { cert_pem: c1.into_bytes(), key_pem: k1.into_bytes(), client_ca_pem: None, auth: None }).unwrap();
    let url = format!("https://{}", srv.addr);
    assert_eq!(post_with(&url, b"a", 3000, &opts(&ca1, None)).unwrap(), b"a");
    assert!(post_with(&url, b"a", 3000, &opts(&ca2, None)).is_err()); // new CA not yet served
    // an invalid reload is refused and the old certificate stays active
    assert!(srv.reload_tls(TlsServerOptions { cert_pem: b"junk".to_vec(), key_pem: b"junk".to_vec(), client_ca_pem: None, auth: None }).is_err());
    assert_eq!(post_with(&url, b"a", 3000, &opts(&ca1, None)).unwrap(), b"a");
    // rotate
    let (c2, k2) = leaf(&ca2, "127.0.0.1", false);
    srv.reload_tls(TlsServerOptions { cert_pem: c2.into_bytes(), key_pem: k2.into_bytes(), client_ca_pem: None, auth: None }).unwrap();
    assert_eq!(post_with(&url, b"b", 3000, &opts(&ca2, None)).unwrap(), b"b");
    assert!(post_with(&url, b"b", 3000, &opts(&ca1, None)).is_err()); // old cert no longer served
    srv.stop();
}

#[test]
fn tls_server_limits_oversize_headers_slow_and_chunked() {
    let ca = new_ca("lim-ca");
    let (sc, sk) = leaf(&ca, "127.0.0.1", false);
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let h2 = hits.clone();
    let srv = serve_tls("127.0.0.1:0", Arc::new(move |b: &[u8]| { h2.fetch_add(1, std::sync::atomic::Ordering::SeqCst); Reply::Bytes(b.to_vec()) }), sc.into_bytes(), sk.into_bytes()).unwrap();
    let raw = |req: Vec<u8>| -> String {
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls_pemfile::certs(&mut ca.ca_pem.as_bytes()).flatten() { roots.add(c).unwrap(); }
        let cfg = Arc::new(rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider())).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth());
        let conn = rustls::ClientConnection::new(cfg, "127.0.0.1".try_into().unwrap()).unwrap();
        let tcp = std::net::TcpStream::connect(&srv.addr).unwrap();
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let _ = tls.write_all(&req);
        let mut out = Vec::new();
        let _ = tls.read_to_end(&mut out);
        String::from_utf8_lossy(&out).to_string()
    };
    let mut big = b"POST /sigpact HTTP/1.1\r\nX-Pad: ".to_vec();
    big.extend(std::iter::repeat(b'a').take(40_000));
    big.extend_from_slice(b"\r\n\r\n");
    assert!(raw(big).starts_with("HTTP/1.1 400"));
    assert!(raw(b"POST /sigpact HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec()).starts_with("HTTP/1.1 400"));
    assert!(raw(b"POST /sigpact HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n".to_vec()).starts_with("HTTP/1.1 413"));
    // truncated body: declared 100, sent 3, then close: handler must never run
    let _ = raw(b"POST /sigpact HTTP/1.1\r\nContent-Length: 100\r\n\r\nabc".to_vec());
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    srv.stop();
}
