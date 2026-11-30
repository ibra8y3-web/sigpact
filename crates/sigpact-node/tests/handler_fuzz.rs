//! Mutation fuzzing against the live handlers: valid signed messages are corrupted and fed to the
//! participant and coordinator. Nothing may panic and no effect may occur.
mod support;
use sigpact_core::model::*;
use sigpact_node::net::Reply;
use support::*;

fn xs(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}
#[test]
fn corrupted_messages_never_panic_or_cause_effects() {
    let w = World::new(&[("agentA", true, true)]);
    let plan = mkplan(vec![step("s1", "agentA", "ledger.reserve", &[], Effect::Reversible, true, Some(50))]);
    let c = w.contract("fz", &plan, OPS, vec![], 60_000);
    let good = w.create("fz", c, plan);
    let mut seed = 0xC0FFEE1234567u64;
    let (mut rejected, mut total) = (0, 0);
    for _ in 0..3000 {
        let mut m = good.clone();
        match xs(&mut seed) % 4 {
            0 => { let p = (xs(&mut seed) as usize) % m.len(); m[p] ^= 1 << (xs(&mut seed) % 8); }
            1 => { let k = 1 + (xs(&mut seed) as usize) % (m.len() - 1); m.truncate(k); }
            2 => { let p = (xs(&mut seed) as usize) % m.len(); m.insert(p, xs(&mut seed) as u8); }
            _ => { m = (0..(xs(&mut seed) % 200)).map(|_| xs(&mut seed) as u8).collect(); }
        }
        if m == good { continue; }
        total += 1;
        let r1 = w.coord.handle(&m);
        let r2 = w.nodes["agentA"].p.handle(&m);
        for r in [r1, r2] {
            if matches!(r, Reply::Error(_)) { rejected += 1; }
        }
    }
    eprintln!("handler fuzz: {} corrupted inputs x 2 handlers, {} rejections with protocol errors", total, rejected);
    assert_eq!(w.nodes["agentA"].ledger.effect_count(), (0, 0));
    assert_eq!(w.coord.drive("fz").is_ok(), true);
}
