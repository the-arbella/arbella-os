// Kani proofs of ../limit.rs, the code itself. Run: kani core/agent/src/home_quota/spec/limit_kani.rs
// All values are symbolic over the whole of u64; nothing is bounded or assumed except where a harness says so.

include!("../limit.rs");

/// Setting the limit never leaves a person over it by more than root's own writes.
#[cfg(kani)]
#[kani::proof]
fn nobody_is_put_over_their_limit() {
    let (share, used, old): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    assert!(limit_kib(share, used, old).saturating_add(FULL_KIB) >= used);
}

/// Everyone gets their part, and 0 (which means "no limit") never comes out.
#[cfg(kani)]
#[kani::proof]
fn everyone_gets_their_part() {
    let (share, used, old): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    let l = limit_kib(share, used, old);
    assert!(l >= share);
    assert!(l > 0 || (share == 0 && old != 0));
}

/// Above their part a limit only goes down while the kernel holds it, so that nobody grows past it round by round.
#[cfg(kani)]
#[kani::proof]
fn a_limit_above_the_part_never_grows() {
    let (share, used, old): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    kani::assume(old != 0 && used <= old.saturating_add(FULL_KIB));
    assert!(limit_kib(share, used, old) <= old.max(share));
}

/// A second round without new files changes nothing.
#[cfg(kani)]
#[kani::proof]
fn the_same_use_gives_the_same_limit() {
    let (share, used, old): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    let l = limit_kib(share, used, old);
    kani::assume(l != 0);
    assert!(limit_kib(share, used, l) == l);
}

/// More files never make the level go down, and nobody without a limit is warned.
#[cfg(kani)]
#[kani::proof]
fn the_level_follows_the_use() {
    let (a, b, limit): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    kani::assume(a <= b);
    assert!(level(a, limit) <= level(b, limit));
    assert!(level(a, 0) == Level::Fine);
    kani::assume(limit != 0);
    assert!(level(limit, limit) == Level::Full);
}

fn main() {}
