//! Real-socket fault injection. A TCP proxy sits in front of every participant (and, in the TLS variant, passes
//! encrypted bytes it cannot read). Per connection, from a seeded RNG, it: passes traffic, resets at connect,
//! cuts the request after N bytes, cuts the response after N bytes (participant already acted), flips one byte
//! in the response, delays, or stalls. This is real TCP on loopback: it is NOT a WAN (no real latency, MTU,
//! congestion or reordering inside one connection; TCP itself guarantees in-order bytes).
//! Invariants per seed: terminates; no effect more than once; completed => effects exactly once at the right
//! owner; not completed => no live effect left; evidence bundle verifies; a corrupted response never gets accepted.
mod support;
use sigpact_core::model::*;
use sigpact_core::state::TxState;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::*;

#[derive(Default)]
struct Stats {
    conns: AtomicUsize,
    reset: AtomicUsize,
    cut_req: AtomicUsize,
    cut_resp: AtomicUsize,
    flip: AtomicUsize,
    delay: AtomicUsize,
    stall: AtomicUsize,
}
fn rnd(s: &Mutex<u64>) -> u64 {
    let mut x = s.lock().unwrap();
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    *x
}
struct Proxy {
    addr: String,
    stop: Arc<AtomicBool>,
}
impl Proxy {
    fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.addr);
    }
}
/// Copy up to `limit` bytes (or all), optionally flipping the byte at `flip_at`.
fn pump(mut from: TcpStream, mut to: TcpStream, limit: Option<usize>, flip_at: Option<usize>) {
    let mut buf = [0u8; 4096];
    let mut n = 0usize;
    loop {
        let r = match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(r) => r,
        };
        let mut chunk = buf[..r].to_vec();
        if let Some(f) = flip_at {
            if f >= n && f < n + r {
                chunk[f - n] ^= 0x40;
            }
        }
        let mut take = r;
        if let Some(l) = limit {
            take = take.min(l.saturating_sub(n));
        }
        if take > 0 && to.write_all(&chunk[..take]).is_err() {
            break;
        }
        n += r;
        if let Some(l) = limit {
            if n >= l {
                break;
            }
        }
    }
    let _ = to.shutdown(Shutdown::Both);
    let _ = from.shutdown(Shutdown::Both);
}
fn proxy(upstream: String, seed: Arc<Mutex<u64>>, st: Arc<Stats>, corrupt: bool) -> Proxy {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            if s2.load(Ordering::SeqCst) {
                break;
            }
            let c = match c {
                Ok(c) => c,
                Err(_) => continue,
            };
            let up = upstream.trim_start_matches("http://").trim_start_matches("https://").to_string();
            let (r, r2, r3) = (rnd(&seed), rnd(&seed), rnd(&seed));
            let st = st.clone();
            st.conns.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let roll = r % 100;
                if roll < 8 {
                    st.reset.fetch_add(1, Ordering::SeqCst);
                    let _ = c.shutdown(Shutdown::Both);
                    return;
                }
                let u = match TcpStream::connect(&up) {
                    Ok(u) => u,
                    Err(_) => return,
                };
                let (mut req_limit, mut resp_limit, mut flip) = (None, None, None);
                if (8..16).contains(&roll) {
                    st.cut_req.fetch_add(1, Ordering::SeqCst);
                    req_limit = Some((r2 % 300) as usize);
                } else if (16..26).contains(&roll) {
                    st.cut_resp.fetch_add(1, Ordering::SeqCst);
                    resp_limit = Some((r2 % 400) as usize);
                } else if corrupt && (26..34).contains(&roll) {
                    st.flip.fetch_add(1, Ordering::SeqCst);
                    flip = Some((r2 % 300) as usize);
                } else if (34..44).contains(&roll) {
                    st.delay.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(50 + r3 % 250));
                } else if roll >= 98 {
                    st.stall.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(2000)); // longer than the 1.5 s call timeout
                }
                let (c2, u2) = (c.try_clone().unwrap(), u.try_clone().unwrap());
                let t = std::thread::spawn(move || pump(c2, u2, req_limit, None));
                pump(u, c, resp_limit, flip);
                let _ = t.join();
            });
        }
    });
    Proxy { addr, stop }
}

fn rule() -> Vec<ApprovalRule> {
    vec![ApprovalRule { operation: "ledger.reserve".into(), min_amount: Some(100) }]
}
fn wire(w: &mut World, seed: Arc<Mutex<u64>>, st: Arc<Stats>, corrupt: bool) -> Vec<Proxy> {
    let scheme = if w.tls { "https" } else { "http" };
    let ids: Vec<String> = w.nodes.keys().cloned().collect();
    let mut v = vec![];
    for id in ids {
        let real = w.nodes[&id].addr.clone();
        let p = proxy(real, seed.clone(), st.clone(), corrupt);
        w.nodes.get_mut(&id).unwrap().addr = format!("{}://{}", scheme, p.addr);
        v.push(p);
    }
    w.boot_coordinator();
    v
}
fn report(name: &str, seed: u64, state: TxState, st: &Stats) {
    eprintln!(
        "{} seed {:#x} -> {:?}; connections={} reset={} cut_request={} cut_response={} flipped_byte={} delayed={} stalled={}",
        name, seed, state, st.conns.load(Ordering::SeqCst), st.reset.load(Ordering::SeqCst), st.cut_req.load(Ordering::SeqCst), st.cut_resp.load(Ordering::SeqCst), st.flip.load(Ordering::SeqCst), st.delay.load(Ordering::SeqCst), st.stall.load(Ordering::SeqCst)
    );
}

fn run_chain(seed_value: u64, tls: bool) {
    let mut w = World::new_with(&[("agentA", true, true), ("agentB", true, true), ("agentC", true, true)], tls);
    let seed = Arc::new(Mutex::new(seed_value));
    let st = Arc::new(Stats::default());
    let proxies = wire(&mut w, seed, st.clone(), !tls /* byte flips in TLS just break the record MAC: also fine, but keep TLS runs about drops */);
    let plan = mkplan(vec![
        step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(50)),
        step("s2", "agentB", "ledger.charge", &["s1"], Effect::Reversible, true, Some(60)),
        step("s3", "agentC", "ledger.read", &["s2"], Effect::ReadOnly, false, None),
    ]);
    let c = w.contract("nc", &plan, OPS, vec![], 600_000);
    w.create("nc", c, plan);
    let mut s = TxState::Created;
    for _ in 0..120 {
        s = w.coord.drive("nc").unwrap();
        if s.is_terminal() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    for _ in 0..10 {
        w.coord.drive_all();
    }
    let (a, b, cc) = (w.nodes["agentA"].ledger.effect_count(), w.nodes["agentB"].ledger.effect_count(), w.nodes["agentC"].ledger.effect_count());
    // ManualIntervention is the protocol's safe stop when an outcome cannot be proven: an operator must resolve it.
    assert!(s.is_terminal() || s == TxState::ManualIntervention, "seed {:#x} did not terminate: {:?}", seed_value, s);
    assert!(a.1 <= 1 && b.1 <= 1 && cc.1 == 0, "seed {:#x}: duplicate effect A={:?} B={:?} C={:?}", seed_value, a, b, cc);
    if s == TxState::Completed {
        assert_eq!((a, b), ((1, 1), (1, 1)), "seed {:#x}: completed but effects missing", seed_value);
    } else if s == TxState::ManualIntervention {
        eprintln!("  (stopped in MANUAL_INTERVENTION with A={:?} B={:?}: safe stop, needs an operator)", a, b);
    } else {
        assert_eq!((a.0, b.0), (0, 0), "seed {:#x}: ended {:?} with live effects not compensated A={:?} B={:?}", seed_value, s, a, b);
    }
    let r = w.verify("nc");
    assert!(r.ok, "seed {:#x}: evidence failed: {:?}", seed_value, r.checks.iter().filter(|c| !c.1).collect::<Vec<_>>());
    report(if tls { "chain+TLS" } else { "chain" }, seed_value, s, &st);
    for p in proxies {
        p.stop();
    }
}

fn run_transfer(seed_value: u64, tls: bool) {
    let mut w = World::new_with(&[("agentA", true, true), ("agentB", true, true), ("agentC", true, true)], tls);
    let seed = Arc::new(Mutex::new(seed_value));
    let st = Arc::new(Stats::default());
    let proxies = wire(&mut w, seed, st.clone(), !tls);
    let plan = mkplan(vec![
        step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(150)),
        step("s2", "agentC", "ledger.read", &["s1"], Effect::ReadOnly, false, None),
    ]);
    let mut c = w.contract("nx", &plan, OPS, rule(), 600_000);
    c.transferable = true;
    w.create("nx", c, plan);
    // reach WaitingApproval (the step is Accepted by the owner)
    let mut s = TxState::Created;
    for _ in 0..60 {
        s = w.coord.drive("nx").unwrap();
        if s == TxState::WaitingApproval || s.is_terminal() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut transfer_started = false;
    if s == TxState::WaitingApproval {
        for _ in 0..40 {
            match w.coord.request_transfer("nx", "s1", "agentB") {
                Ok(_) => { transfer_started = true; break; }
                Err(_) => {
                    if w.coord.step_owner("nx", "s1").map(|o| o.1).unwrap_or(false) { transfer_started = true; break; }
                    let _ = w.coord.drive("nx");
                }
            }
        }
        w.approve("nx", "s1", true);
    }
    for _ in 0..150 {
        s = w.coord.drive("nx").unwrap();
        if s.is_terminal() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    for _ in 0..10 {
        w.coord.drive_all();
    }
    let (a, b) = (w.nodes["agentA"].ledger.effect_count(), w.nodes["agentB"].ledger.effect_count());
    assert!(s.is_terminal() || s == TxState::ManualIntervention, "seed {:#x} did not terminate: {:?} (transfer_started={})", seed_value, s, transfer_started);
    assert!(a.1 + b.1 <= 1, "seed {:#x}: effect performed twice across owners A={:?} B={:?}", seed_value, a, b);
    if s == TxState::Completed {
        assert_eq!(a.1 + b.1, 1, "seed {:#x}: completed without the effect", seed_value);
        let owner = w.coord.step_owner("nx", "s1").unwrap().0;
        let who = if a.1 == 1 { "agentA" } else { "agentB" };
        assert_eq!(owner, who, "seed {:#x}: effect done by {} but recorded owner is {}", seed_value, who, owner);
    } else if s == TxState::ManualIntervention {
        eprintln!("  (stopped in MANUAL_INTERVENTION with A={:?} B={:?}: safe stop, needs an operator)", a, b);
    } else {
        assert_eq!((a.0, b.0), (0, 0), "seed {:#x}: ended {:?} with live effect left A={:?} B={:?}", seed_value, s, a, b);
    }
    let r = w.verify("nx");
    assert!(r.ok, "seed {:#x}: evidence failed: {:?}", seed_value, r.checks.iter().filter(|c| !c.1).collect::<Vec<_>>());
    report(&format!("transfer{}(started={})", if tls { "+TLS" } else { "" }, transfer_started), seed_value, s, &st);
    for p in proxies {
        p.stop();
    }
}

macro_rules! seeds {
    ($f:ident, $tls:expr, $($name:ident = $s:expr),*) => {$(
        #[test]
        fn $name() { $f($s as u64, $tls); }
    )*};
}
seeds!(run_chain, false, chain_1 = 0x9E3779B97F4A7C15u64, chain_2 = 0xD1B54A32D192ED03u64, chain_3 = 0x8CB92BA72F3D8DD7u64, chain_4 = 0xA0761D6478BD642Fu64, chain_5 = 0xE7037ED1A0B428DBu64, chain_6 = 0x1234567890ABCDEFu64, chain_7 = 0xCAFEBABEDEADBEEFu64, chain_8 = 0x0F1E2D3C4B5A6978u64);
seeds!(run_transfer, false, xfer_1 = 0x9E3779B97F4A7C15u64, xfer_2 = 0xD1B54A32D192ED03u64, xfer_3 = 0x8CB92BA72F3D8DD7u64, xfer_4 = 0xA0761D6478BD642Fu64, xfer_5 = 0xE7037ED1A0B428DBu64, xfer_6 = 0x1234567890ABCDEFu64, xfer_7 = 0xCAFEBABEDEADBEEFu64, xfer_8 = 0x0F1E2D3C4B5A6978u64);
seeds!(run_chain, true, tls_chain_1 = 0x9E3779B97F4A7C15u64, tls_chain_2 = 0xD1B54A32D192ED03u64, tls_chain_3 = 0x8CB92BA72F3D8DD7u64);
seeds!(run_transfer, true, tls_xfer_1 = 0x9E3779B97F4A7C15u64, tls_xfer_2 = 0xD1B54A32D192ED03u64, tls_xfer_3 = 0x8CB92BA72F3D8DD7u64);

/// Soak: `SIGPACT_SOAK_N=100 cargo test -p sigpact-node --test netchaos soak -- --ignored --nocapture`
#[test]
#[ignore]
fn soak() {
    let n: u64 = std::env::var("SIGPACT_SOAK_N").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
    let failures = Arc::new(Mutex::new(Vec::<String>::new()));
    let next = Arc::new(AtomicUsize::new(0));
    let hs: Vec<_> = (0..6)
        .map(|_| {
            let (f, nx) = (failures.clone(), next.clone());
            std::thread::spawn(move || loop {
                let i = nx.fetch_add(1, Ordering::SeqCst) as u64;
                if i >= n * 2 {
                    break;
                }
                let seed = 0x9E3779B97F4A7C15u64.wrapping_mul(i / 2 + 11) | 1;
                let r = std::panic::catch_unwind(|| if i % 2 == 0 { run_chain(seed, false) } else { run_transfer(seed, false) });
                if let Err(e) = r {
                    let m = e.downcast_ref::<String>().cloned().unwrap_or_default();
                    f.lock().unwrap().push(format!("{} seed {:#x}: {}", if i % 2 == 0 { "chain" } else { "transfer" }, seed, m));
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let f = failures.lock().unwrap();
    eprintln!("SOAK: {} runs ({} chain + {} transfer), {} invariant failures", n * 2, n, n, f.len());
    for x in f.iter() {
        eprintln!("FAIL {}", x);
    }
    assert!(f.is_empty());
}
