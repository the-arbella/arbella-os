// How much disk a person may use, in KiB (what `setquota` counts in). Plain functions with no dependencies:
// `spec/limit_kani.rs` includes this file as it is and proves them.

/// Everyone's part of the data partition.
pub const SHARE_PERCENT: u64 = 40;
/// What a person who already has more than their part can still write.
pub const HEADROOM_KIB: u64 = 1 << 20;
/// Less than this left, and the disk is full for the person: the next file will not fit.
pub const FULL_KIB: u64 = 100 << 10;

/// Everyone's part of a data partition of `total`.
pub fn share(total: u64) -> u64 {
    total / 100 * SHARE_PERCENT
}

/// The limit of a person who uses `used` and has the limit `old` now (0: none was ever set), where everyone's part is
/// `share`. Whoever is over `old` by more than [`FULL_KIB`] grew while the quota was off: they start again,
/// or they could write nothing at all. A little over comes from root's writes into their home and changes nothing.
pub fn limit_kib(share: u64, used: u64, old: u64) -> u64 {
    let room = used.saturating_add(HEADROOM_KIB);
    share.max(if old == 0 || used > old.saturating_add(FULL_KIB) {
        room
    } else {
        old.min(room)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Fine,
    /// 80% of the limit.
    Nearly,
    Full,
}

pub fn level(used: u64, limit: u64) -> Level {
    if limit == 0 {
        Level::Fine
    } else if limit.saturating_sub(used) < FULL_KIB {
        Level::Full
    } else if used as u128 * 100 >= limit as u128 * 80 {
        Level::Nearly
    } else {
        Level::Fine
    }
}
