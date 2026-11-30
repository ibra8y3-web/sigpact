//! HTTP binding: POST /sigpact with application/sigpact+cbor bodies. Plain HTTP via `serve`, HTTPS via `serve_tls`
//! (rustls). Clients use https:// URLs; `trust_root_pem` adds a private CA / self-signed root to the public web roots.
use sigpact_core::canon::*;
use sigpact_core::wire::CONTENT_TYPE;
use sigpact_core::{SigpactError, Value};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

pub enum Reply {
    Bytes(Vec<u8>),
    Error(SigpactError),
    /// Fault injection: accept the request, then never answer (connection left open for `ms`).
    Hang(u64),
}
/// Checks the HTTP `Authorization` header value (None if absent) before the body is read. Err -> 401 (E_UNAUTHENTICATED) / 403 (E_FORBIDDEN).
/// `/health` is never authenticated. See `oauth::validate` for a JWT bearer implementation.
pub type Authorizer = Arc<dyn Fn(Option<&str>) -> std::result::Result<(), SigpactError> + Send + Sync>;
pub type Handler = Arc<dyn Fn(&[u8]) -> Reply + Send + Sync>;
pub struct ServerHandle {
    pub addr: String,
    stop: Arc<AtomicBool>,
    server: Option<Arc<tiny_http::Server>>,
    join: Option<std::thread::JoinHandle<()>>,
    tls: Option<Arc<RwLock<Arc<rustls::ServerConfig>>>>,
}
impl ServerHandle {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(sv) = &self.server {
            sv.unblock();
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}
fn status_for(code: &str) -> u16 {
    match code {
        "E_UNAUTHENTICATED" => 401,
        "E_BAD_SIGNATURE" | "E_UNKNOWN_SENDER" | "E_UNAUTHORIZED_ROLE" | "E_FORBIDDEN" => 403,
        "E_REPLAY" | "E_BAD_STATE" | "E_IDEMPOTENCY_CONFLICT" => 409,
        "E_EXPIRED" | "E_LEASE_EXPIRED" => 410,
        _ => 422,
    }
}
/// Bind and serve. `addr` like "127.0.0.1:0"; the bound address is returned.
pub fn serve(addr: &str, handler: Handler) -> anyhow::Result<ServerHandle> {
    serve_auth(addr, handler, None)
}
/// Plain-HTTP server with an optional `Authorizer` (use only behind TLS or on loopback: bearer tokens are otherwise readable on the wire).
pub fn serve_auth(addr: &str, handler: Handler, auth: Option<Authorizer>) -> anyhow::Result<ServerHandle> {
    let server = tiny_http::Server::http(addr).map_err(|e| anyhow::anyhow!("{e}"))?;
    serve_on(server, handler, auth)
}
/// Same as `serve` but terminates TLS (rustls 0.23, TLS 1.2/1.3). `cert_pem` is the certificate chain, `key_pem` the private key.
pub fn serve_tls(addr: &str, handler: Handler, cert_pem: Vec<u8>, key_pem: Vec<u8>) -> anyhow::Result<ServerHandle> {
    serve_tls_with(addr, handler, TlsServerOptions { cert_pem, key_pem, client_ca_pem: None, auth: None })
}
fn serve_on(server: tiny_http::Server, handler: Handler, auth: Option<Authorizer>) -> anyhow::Result<ServerHandle> {
    let server = Arc::new(server);
    let bound = server.server_addr().to_ip().map(|a| a.to_string()).unwrap_or_default();
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, st2) = (server.clone(), stop.clone());
    let join = std::thread::spawn(move || {
        for mut req in s2.incoming_requests() {
            if st2.load(Ordering::SeqCst) {
                break;
            }
            let h = handler.clone();
            let au = auth.clone();
            std::thread::spawn(move || {
                let path = req.url().to_string();
                let authz = req.headers().iter().find(|x| x.field.equiv("Authorization")).map(|x| x.value.as_str().to_string());
                if path == "/health" {
                    let _ = req.respond(tiny_http::Response::from_string("ok"));
                    return;
                }
                if req.method() != &tiny_http::Method::Post || path != "/sigpact" {
                    let _ = req.respond(tiny_http::Response::from_string("not found").with_status_code(404));
                    return;
                }
                if let Some(a) = &au {
                    if let Err(e) = a(authz.as_deref()) {
                        let v = Value::Map(vec![(Value::Text("code".into()), Value::Text(e.code.into())), (Value::Text("message".into()), Value::Text(e.msg.clone()))]);
                        let hd = tiny_http::Header::from_bytes("Content-Type", CONTENT_TYPE).unwrap();
                        let _ = req.respond(tiny_http::Response::from_data(encode_raw(&v)).with_status_code(status_for(e.code)).with_header(hd));
                        return;
                    }
                }
                let mut body = Vec::new();
                let _ = req.as_reader().take(MAX_MESSAGE_BYTES as u64 + 1).read_to_end(&mut body);
                match h(&body) {
                    Reply::Bytes(b) => {
                        let hd = tiny_http::Header::from_bytes("Content-Type", CONTENT_TYPE).unwrap();
                        let _ = req.respond(tiny_http::Response::from_data(b).with_header(hd));
                    }
                    Reply::Error(e) => {
                        let v = Value::Map(vec![(Value::Text("code".into()), Value::Text(e.code.into())), (Value::Text("message".into()), Value::Text(e.msg.clone()))]);
                        let hd = tiny_http::Header::from_bytes("Content-Type", CONTENT_TYPE).unwrap();
                        let _ = req.respond(tiny_http::Response::from_data(encode_raw(&v)).with_status_code(status_for(e.code)).with_header(hd));
                    }
                    Reply::Hang(ms) => {
                        std::thread::sleep(Duration::from_millis(ms));
                        std::mem::forget(req); // leak the socket: client sees a hang then reset at process end
                    }
                }
            });
        }
    });
    Ok(ServerHandle { addr: bound, stop, server: Some(server), join: Some(join), tls: None })
}

#[derive(Debug)]
pub enum NetError {
    /// Nothing was sent: safe to treat as "not delivered".
    Connect(String),
    /// Request may have been delivered: outcome unknown.
    Ambiguous(String),
    /// The peer answered with a protocol error.
    Remote(SigpactError),
}
/// Server-side TLS settings. `client_ca_pem = Some(..)` turns on mutual TLS: only clients with a certificate signed by that CA connect.
pub struct TlsServerOptions {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub client_ca_pem: Option<Vec<u8>>,
    pub auth: Option<Authorizer>,
}
/// Client-side TLS settings: extra trusted roots (PEM, added to the public web roots) and an optional client identity for mutual TLS.
#[derive(Clone, Default)]
pub struct TlsClientOptions {
    pub roots_pem: Vec<Vec<u8>>,
    pub identity: Option<(Vec<u8>, Vec<u8>)>,
    /// If true the public web roots are NOT trusted (private PKI only).
    pub private_roots_only: bool,
    /// OAuth bearer token sent as `Authorization: Bearer ...`.
    pub bearer: Option<String>,
}
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_CONNECTIONS: usize = 256;
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
fn parse_key(pem: &[u8]) -> anyhow::Result<rustls::pki_types::PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut &pem[..])?.ok_or_else(|| anyhow::anyhow!("no private key in PEM"))
}
pub(crate) fn server_config(o: &TlsServerOptions) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let certs: Vec<_> = rustls_pemfile::certs(&mut &o.cert_pem[..]).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        anyhow::bail!("no certificate in PEM");
    }
    let key = parse_key(&o.key_pem)?;
    let b = rustls::ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions()?;
    let cfg = match &o.client_ca_pem {
        None => b.with_no_client_auth().with_single_cert(certs, key)?,
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            for c in rustls_pemfile::certs(&mut &ca[..]).flatten() {
                roots.add(c)?;
            }
            let v = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider()).build().map_err(|e| anyhow::anyhow!("{e}"))?;
            b.with_client_cert_verifier(v).with_single_cert(certs, key)?
        }
    };
    Ok(Arc::new(cfg))
}
impl ServerHandle {
    /// Replace the server certificate/key without restarting. New connections use it, running ones finish with the old one.
    /// If the new material is invalid the old one stays in place and an error is returned.
    pub fn reload_tls(&self, o: TlsServerOptions) -> anyhow::Result<()> {
        let cfg = server_config(&o)?;
        match &self.tls {
            Some(t) => {
                *t.write().unwrap() = cfg;
                Ok(())
            }
            None => anyhow::bail!("not a TLS server"),
        }
    }
}
/// TLS server with our own small HTTP/1.1 loop (request line, headers, Content-Length body; one request per connection),
/// optional mutual TLS, certificate hot-reload, header and body size limits, read/write timeouts and a connection cap.
pub fn serve_tls_with(addr: &str, handler: Handler, o: TlsServerOptions) -> anyhow::Result<ServerHandle> {
    let cfg = Arc::new(RwLock::new(server_config(&o)?));
    let listener = std::net::TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let bound = listener.local_addr()?.to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (st2, cfg2, auth) = (stop.clone(), cfg.clone(), o.auth.clone());
    let join = std::thread::spawn(move || {
        while !st2.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((tcp, _)) => {
                    if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                        drop(tcp);
                        continue;
                    }
                    active.fetch_add(1, Ordering::SeqCst);
                    let (h, c, a, au) = (handler.clone(), cfg2.read().unwrap().clone(), active.clone(), auth.clone());
                    std::thread::spawn(move || {
                        let _ = tls_conn(tcp, c, h, au);
                        a.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(20)),
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    });
    Ok(ServerHandle { addr: bound, stop, server: None, join: Some(join), tls: Some(cfg) })
}
fn write_resp<W: std::io::Write>(w: &mut W, code: u16, ctype: &str, body: &[u8]) -> std::io::Result<()> {
    let reason = match code { 200 => "OK", 403 => "Forbidden", 404 => "Not Found", 409 => "Conflict", 410 => "Gone", 413 => "Payload Too Large", 400 => "Bad Request", _ => "Unprocessable Entity" };
    write!(w, "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())?;
    w.write_all(body)?;
    w.flush()
}
/// Send an early error, close cleanly and drain unread input so the peer sees the response instead of a reset.
fn reject(tls: &mut rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream>, code: u16, msg: &[u8]) {
    let _ = write_resp(tls, code, "text/plain", msg);
    tls.conn.send_close_notify();
    let _ = tls.flush();
    let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(300)));
    let mut sink = [0u8; 4096];
    let mut total = 0usize;
    while total < 256 * 1024 {
        match tls.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }
}
fn tls_conn(tcp: std::net::TcpStream, cfg: Arc<rustls::ServerConfig>, h: Handler, auth: Option<Authorizer>) -> anyhow::Result<()> {
    tcp.set_nonblocking(false)?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
    let conn = rustls::ServerConnection::new(cfg)?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    // read headers
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEADER_BYTES {
            reject(&mut tls, 400, b"headers too large");
            return Ok(());
        }
        let n = tls.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut rl = lines.next().unwrap_or("").split(' ');
    let (method, path) = (rl.next().unwrap_or(""), rl.next().unwrap_or(""));
    let mut clen: Option<usize> = None;
    let mut authz: Option<String> = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                clen = v.trim().parse().ok();
            }
            if k.trim().eq_ignore_ascii_case("authorization") {
                authz = Some(v.trim().to_string());
            }
            if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                reject(&mut tls, 400, b"chunked not supported");
                return Ok(());
            }
        }
    }
    if path == "/health" {
        return Ok(write_resp(&mut tls, 200, "text/plain", b"ok")?);
    }
    if method != "POST" || path != "/sigpact" {
        { reject(&mut tls, 404, b"not found"); return Ok(()); };
    }
    if let Some(a) = &auth {
        if let Err(e) = a(authz.as_deref()) {
            let v = Value::Map(vec![(Value::Text("code".into()), Value::Text(e.code.into())), (Value::Text("message".into()), Value::Text(e.msg.clone()))]);
            let _ = write_resp(&mut tls, status_for(e.code), CONTENT_TYPE, &encode_raw(&v));
            tls.conn.send_close_notify();
            let _ = tls.flush();
            return Ok(());
        }
    }
    let clen = match clen {
        Some(n) if n <= MAX_MESSAGE_BYTES => n,
        _ => { reject(&mut tls, 413, b"bad or too large content-length"); return Ok(()); },
    };
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < clen {
        let n = tls.read(&mut chunk)?;
        if n == 0 {
            return Ok(()); // truncated request: no handler call, no effect
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(clen);
    match h(&body) {
        Reply::Bytes(b) => write_resp(&mut tls, 200, CONTENT_TYPE, &b)?,
        Reply::Error(e) => {
            let v = Value::Map(vec![(Value::Text("code".into()), Value::Text(e.code.into())), (Value::Text("message".into()), Value::Text(e.msg.clone()))]);
            write_resp(&mut tls, status_for(e.code), CONTENT_TYPE, &encode_raw(&v))?
        }
        Reply::Hang(ms) => std::thread::sleep(Duration::from_millis(ms)),
    }
    tls.conn.send_close_notify();
    let _ = tls.flush();
    Ok(())
}
static EXTRA_ROOTS: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());
/// Trust an additional root certificate (PEM) for https:// peers, on top of the public web roots.
pub fn trust_root_pem(pem: &[u8]) {
    let mut g = EXTRA_ROOTS.lock().unwrap();
    for c in rustls_pemfile::certs(&mut &pem[..]).flatten() {
        g.push(c.to_vec());
    }
}
fn client_config(o: &TlsClientOptions) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    if !o.private_roots_only {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    for c in EXTRA_ROOTS.lock().unwrap().iter() {
        let _ = roots.add(rustls::pki_types::CertificateDer::from(c.clone()));
    }
    for pem in &o.roots_pem {
        for c in rustls_pemfile::certs(&mut &pem[..]).flatten() {
            let _ = roots.add(c);
        }
    }
    let b = rustls::ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots);
    let id = o.identity.as_ref().and_then(|(c, k)| {
        let certs: Vec<_> = rustls_pemfile::certs(&mut &c[..]).flatten().collect();
        parse_key(k).ok().map(|key| (certs, key))
    });
    Arc::new(match id {
        Some((certs, key)) => b.with_client_auth_cert(certs, key).expect("client identity"),
        None => b.with_no_client_auth(),
    })
}
pub fn post(base: &str, body: &[u8], timeout_ms: u64) -> std::result::Result<Vec<u8>, NetError> {
    post_with(base, body, timeout_ms, &TlsClientOptions::default())
}
pub fn post_with(base: &str, body: &[u8], timeout_ms: u64, tlso: &TlsClientOptions) -> std::result::Result<Vec<u8>, NetError> {
    post_inner(base, body, timeout_ms, tlso)
}
fn post_inner(base: &str, body: &[u8], timeout_ms: u64, tlso: &TlsClientOptions) -> std::result::Result<Vec<u8>, NetError> {
    let mut ab = ureq::AgentBuilder::new().timeout_connect(Duration::from_millis(1500)).timeout(Duration::from_millis(timeout_ms));
    if base.starts_with("https://") {
        ab = ab.tls_config(client_config(tlso));
    }
    let agent = ab.build();
    let url = format!("{}/sigpact", base.trim_end_matches('/'));
    let mut rq = agent.post(&url).set("Content-Type", CONTENT_TYPE);
    if let Some(t) = &tlso.bearer {
        rq = rq.set("Authorization", &format!("Bearer {t}"));
    }
    match rq.send_bytes(body) {
        Ok(resp) => {
            let mut b = Vec::new();
            resp.into_reader().take(MAX_MESSAGE_BYTES as u64 + 1).read_to_end(&mut b).map_err(|e| NetError::Ambiguous(e.to_string()))?;
            Ok(b)
        }
        Err(ureq::Error::Status(_, resp)) => {
            let mut b = Vec::new();
            let _ = resp.into_reader().take(4096).read_to_end(&mut b);
            let v = decode_limited(&b).ok();
            let code = v.as_ref().and_then(|v| map_get(v, "code")).and_then(|c| if let Value::Text(t) = c { Some(t.clone()) } else { None }).unwrap_or_else(|| "E_REMOTE".into());
            let msg = v.as_ref().and_then(|v| map_get(v, "message")).and_then(|c| if let Value::Text(t) = c { Some(t.clone()) } else { None }).unwrap_or_default();
            Err(NetError::Remote(SigpactError { code: leak(code), msg }))
        }
        Err(ureq::Error::Transport(t)) => {
            let msg = format!("{:?}", t).to_lowercase();
            // A failed TLS handshake (bad/unknown certificate, protocol mismatch) happens before any request byte is sent.
            let handshake = msg.contains("invalidcertificate") || msg.contains("peer sent no certificates") || msg.contains("handshake") || msg.contains("received corrupt message") || msg.contains("alert");
            if handshake || matches!(t.kind(), ureq::ErrorKind::ConnectionFailed | ureq::ErrorKind::Dns) {
                Err(NetError::Connect(t.to_string()))
            } else {
                Err(NetError::Ambiguous(t.to_string()))
            }
        }
    }
}
fn leak(s: String) -> &'static str {
    // error codes come from a small registry; leaking a few bytes per distinct code is fine here
    use std::collections::HashMap;
    use std::sync::Mutex;
    static CACHE: Mutex<Option<HashMap<String, &'static str>>> = Mutex::new(None);
    let mut g = CACHE.lock().unwrap();
    let m = g.get_or_insert_with(HashMap::new);
    if let Some(v) = m.get(&s) {
        return v;
    }
    let l: &'static str = Box::leak(s.clone().into_boxed_str());
    m.insert(s, l);
    l
}
