use super::*;
use crate::runner::{FakeRunner, Output};

const DEV: &str = "/dev/block/252:1";

/// `tune2fs -l` of e2fsprogs 1.47.2 on the lab computer (shortened).
fn listing(reserved: u64, block_size: u64) -> Output {
    Output::ok(&format!(
        "tune2fs 1.47.2 (1-Jan-2025)\n\
         Filesystem volume name:   ArbellaOS-root\n\
         Block count:              9780975\n\
         Reserved block count:     {reserved}\n\
         Free blocks:              9399999\n\
         Block size:               {block_size}\n\
         Fragment size:            {block_size}\n\
         Reserved GDT blocks:      1024\n\
         Reserved blocks uid:      0 (user root)\n"
    ))
}

fn sets(r: &FakeRunner) -> Vec<String> {
    r.calls()
        .into_iter()
        .filter(|c| c.starts_with("tune2fs -r"))
        .collect()
}

#[test]
fn the_device_is_named_by_its_number() {
    assert_eq!(device_of(rustix::fs::makedev(252, 1)), DEV);
}

#[test]
fn a_file_system_without_the_reserve_gets_it() {
    let r = FakeRunner::new();
    r.respond("tune2fs -l", listing(0, 4096));
    assert!(ensure_on(DEV, &r).unwrap());
    assert_eq!(sets(&r), [format!("tune2fs -r 262144 {DEV}")]);
}

#[test]
fn the_reserve_is_counted_in_blocks_of_the_file_system() {
    let r = FakeRunner::new();
    r.respond("tune2fs -l", listing(0, 1024));
    assert!(ensure_on(DEV, &r).unwrap());
    assert_eq!(sets(&r), [format!("tune2fs -r 1048576 {DEV}")]);
}

#[test]
fn a_file_system_that_has_it_is_not_written() {
    let r = FakeRunner::new();
    r.respond("tune2fs -l", listing(262144, 4096));
    assert!(!ensure_on(DEV, &r).unwrap());
    assert_eq!(sets(&r), Vec::<String>::new());
}

#[test]
fn another_value_is_replaced() {
    let r = FakeRunner::new();
    r.respond("tune2fs -l", listing(489048, 4096));
    assert!(ensure_on(DEV, &r).unwrap());
    assert_eq!(sets(&r), [format!("tune2fs -r 262144 {DEV}")]);
}

#[test]
fn an_unreadable_listing_or_a_failed_write_is_an_error() {
    let r = FakeRunner::new();
    r.respond(
        "tune2fs -l",
        Output::fail(1, "Couldn't find valid filesystem superblock."),
    );
    assert!(ensure_on(DEV, &r).is_err());
    let r = FakeRunner::new();
    r.respond("tune2fs -l", Output::ok("Reserved block count:     0\n"));
    assert!(ensure_on(DEV, &r).is_err(), "no block size");
    assert_eq!(sets(&r), Vec::<String>::new());
    let r = FakeRunner::new();
    r.respond("tune2fs -l", listing(0, 4096));
    r.respond("tune2fs -r", Output::fail(1, "no"));
    assert!(ensure_on(DEV, &r).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn only_ext4_is_touched() {
    // /proc is never ext4
    let r = FakeRunner::new();
    assert!(!ensure(Path::new("/proc"), &r).unwrap());
    assert_eq!(r.calls(), Vec::<String>::new());
}
