//! Network fault simulation: every coordinator->participant call goes through a lossy proxy that, from a
//! seeded RNG, drops requests, drops responses after the participant already acted, duplicates requests,
//! delays them, and replays stale earlier messages out of order. Invariants must hold for every seed.
mod support;
use sigpact_core::model::*;
use sigpact_core::state::TxState;
use sigpact_node::net::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use support::*;

#[derive(Default)]
struct Stats {
    drop_req: AtomicUsize,
    drop_resp: AtomicUsize,
    dup: AtomicUsize,
    delay: AtomicUsize,
    stale: AtomicUsize,
}
fn rng(state: &Mutex<u64>) -> u64 {
    let mut s = state.lock().unwrap();
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s % 100
}
fn proxy(real: String, seed: Arc<Mutex<u64>>, stats: Arc<Stats>, log: Arc<Mutex<Vec<Vec<u8>>>>) -> ServerHandle {
    serve(
        "127.0.0.1:0",
        Arc::new(move |b: &[u8]| {
            let r = rng(&seed);
            if r < 8 {
                stats.drop_req.fetch_add(1, Ordering::SeqCst);
                return Reply::Hang(0); // request lost: client times out, participant saw nothing
            }
            if r < 16 {
                stats.delay.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(50 + rng(&seed) * 3));
            }
            // out-of-order: replay a stale earlier message first
            if rng(&seed) < 15 {
                let old = { let l = log.lock().unwrap(); if l.is_empty() { None } else { Some(l[(rng(&seed) as usize) % l.len()].clone()) } };
                if let Some(o) = old {
                    stats.stale.fetch_add(1, Ordering::SeqCst);
                    let _ = post(&real, &o, 1500);
                }
            }
            log.lock().unwrap().push(b.to_vec());
            if rng(&seed) < 10 {
                stats.dup.fetch_add(1, Ordering::SeqCst);
                let _ = post(&real, b, 1500); // duplicate delivery
            }
            let resp = post(&real, b, 1500);
            if rng(&seed) < 8 {
                stats.drop_resp.fetch_add(1, Ordering::SeqCst);
                return Reply::Hang(0); // participant acted, answer lost
            }
            match resp {
                Ok(bytes) => Reply::Bytes(bytes),
                Err(NetError::Remote(e)) => Reply::Error(e),
                Err(_) => Reply::Hang(0),
            }
        }),
    )
    .unwrap()
}

fn run(seed_value: u64) -> (TxState, Arc<Stats>) {
    let mut w = World::new(&[("agentA", true, true), ("agentB", true, true), ("agentC", true, true)]);
    let seed = Arc::new(Mutex::new(seed_value));
    let stats = Arc::new(Stats::default());
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut proxies = vec![];
    let ids: Vec<String> = w.nodes.keys().cloned().collect();
    for id in &ids {
        let real = w.nodes[id].addr.clone();
        let p = proxy(real, seed.clone(), stats.clone(), log.clone());
        w.nodes.get_mut(id).unwrap().addr = format!("http://{}", p.addr);
        proxies.push(p);
    }
    w.boot_coordinator();
    let plan = mkplan(vec![
        step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(50)),
        step("s2", "agentB", "ledger.charge", &["s1"], Effect::Reversible, true, Some(60)),
        step("s3", "agentC", "ledger.read", &["s2"], Effect::ReadOnly, false, None),
    ]);
    let c = w.contract("nf", &plan, OPS, vec![], 600_000);
    w.create("nf", c, plan);
    let mut st = TxState::Created;
    for _ in 0..80 {
        st = w.coord.drive("nf").unwrap();
        if st.is_terminal() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // let pending closes finish
    for _ in 0..10 {
        w.coord.drive_all();
    }
    // ---- invariants
    let (a, b, cc) = (w.nodes["agentA"].ledger.effect_count(), w.nodes["agentB"].ledger.effect_count(), w.nodes["agentC"].ledger.effect_count());
    assert!(st.is_terminal(), "seed {} did not terminate: {:?}", seed_value, st);
    assert!(a.1 <= 1 && b.1 <= 1 && cc.1 == 0, "seed {}: duplicate effect! A={:?} B={:?} C={:?}", seed_value, a, b, cc);
    if st == TxState::Completed {
        assert_eq!((a, b), ((1, 1), (1, 1)), "seed {}: completed but effects missing", seed_value);
    } else {
        assert_eq!((a.0, b.0), (0, 0), "seed {}: ended {:?} with live effects left (not compensated): A={:?} B={:?}", seed_value, st, a, b);
    }
    let r = w.verify("nf");
    assert!(r.ok, "seed {}: evidence failed: {:?}", seed_value, r.checks.iter().filter(|c| !c.1).collect::<Vec<_>>());
    for p in proxies {
        p.stop();
    }
    (st, stats)
}

macro_rules! seeds {
    ($($name:ident = $s:expr),*) => {$(
        #[test]
        fn $name() {
            let (st, s) = run($s as u64);
            eprintln!("seed {} -> {:?}; faults: drop_req={} drop_resp={} dup={} delay={} stale_replay={}", $s, st, s.drop_req.load(Ordering::SeqCst), s.drop_resp.load(Ordering::SeqCst), s.dup.load(Ordering::SeqCst), s.delay.load(Ordering::SeqCst), s.stale.load(Ordering::SeqCst));
        }
    )*};
}
seeds!(seed_1 = 0x9E3779B97F4A7C15u64, seed_2 = 0xD1B54A32D192ED03u64, seed_3 = 0x8CB92BA72F3D8DD7u64, seed_4 = 0xA0761D6478BD642Fu64, seed_5 = 0xE7037ED1A0B428DBu64, seed_6 = 0x1234567890ABCDEFu64);
