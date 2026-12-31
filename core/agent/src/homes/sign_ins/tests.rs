use super::*;
use crate::runner::{FakeRunner, Output};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};

fn d(s: &str) -> NaiveDate {
    s.parse().unwrap()
}

fn t(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn dir() -> (tempfile::TempDir, SysPaths, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let paths = SysPaths {
        root: d.path().into(),
        var_dir: d.path().join("var"),
        public_dir: d.path().join("pub"),
        state_dir: d.path().join("state"),
    };
    let p = path_in(&paths);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    (d, paths, p)
}

fn write(p: &Path, r: &Record) {
    std::fs::write(p, serde_json::to_vec(r).unwrap()).unwrap();
}

fn read(p: &Path) -> Record {
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn queue(paths: &SysPaths) -> PathBuf {
    paths
        .root
        .join(login_queue::QUEUE_DIR.trim_start_matches('/'))
}

fn kicks(r: &FakeRunner) -> usize {
    r.calls().iter().filter(|c| c.contains("USR1")).count()
}

#[test]
fn a_date_is_counted_once() {
    let mut r = Record::default();
    r.count(d("2026-12-01"));
    r.count(d("2026-12-01"));
    assert_eq!(r.days, 1);
    r.count(d("2026-12-05"));
    assert_eq!(r.days, 2, "days switched off are not counted");
}

#[test]
fn the_day_of_the_sign_in_and_thirty_more_are_kept() {
    let mut r = Record {
        days: 100,
        ..Default::default()
    };
    r.sign_in(1);
    r.days += 31;
    assert!(!r.away(1), "31 counted days can be 30 real ones");
    r.days += 1;
    assert!(r.away(1));
    r.sign_in(1);
    assert!(!r.away(1), "back again");
    assert!(!r.away(2), "nobody goes without an entry");
}

#[test]
fn people_without_an_entry_count_from_now() {
    let mut r = Record {
        days: 50,
        date: None,
        people: BTreeMap::from([(1, 3), (2, 42), (3, 43)]),
    };
    r.fill_unseen(&BTreeSet::from([1, 4]));
    assert_eq!(
        r.people,
        BTreeMap::from([(1, 3), (3, 43), (4, 50)]),
        "2 has no home for more than a week; 3 signed in within it and can still get one"
    );
}

#[test]
fn only_a_synchronized_clock_gives_a_date() {
    for (out, want) in [
        (Output::ok("yes\n"), Some(d("2026-12-30"))),
        (Output::ok("no\n"), None),
        (Output::ok(""), None),
        (Output::fail(1, "yes"), None),
    ] {
        let r = FakeRunner::new();
        r.respond("timedatectl show -p NTPSynchronized --value", out);
        assert_eq!(today(&r, &|| t("2026-12-30T10:00:00Z")), want);
    }
}

/// The clock can be set right between the two readings: the flag's yes is about the clock as it is then.
#[test]
fn the_date_is_read_after_the_flag() {
    let set = AtomicBool::new(false);
    struct R<'a>(&'a AtomicBool);
    impl Runner for R<'_> {
        fn run(&self, _: &Cmd) -> Result<Output> {
            self.0.store(true, Ordering::SeqCst);
            Ok(Output::ok("yes\n"))
        }
    }
    let clock = || {
        if set.load(Ordering::SeqCst) {
            t("2026-12-30T10:00:00Z")
        } else {
            t("2020-01-01T00:00:00Z")
        }
    };
    assert_eq!(today(&R(&set), &clock), Some(d("2026-12-30")));
}

#[test]
fn the_record_is_kept_private_and_survives() {
    let (tmp, paths, p) = dir();
    std::fs::remove_dir_all(&paths.var_dir).unwrap();
    record(&p, &[7, 8], LOCK_WAIT).unwrap();
    assert_eq!(read(&p).people, BTreeMap::from([(7, 0), (8, 0)]));
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&p), 0o600);
    assert_eq!(mode(&tmp.path().join("var")), 0o700);
    assert_eq!(mode(&tmp.path().join("var/homes")), 0o700);
}

#[test]
fn an_unchanged_record_is_not_written() {
    let (_d, _paths, p) = dir();
    // Not the bytes this code would write
    std::fs::write(&p, br#"{"days":3,"date":null,"people":{"7":3}}"#).unwrap();
    let before = std::fs::read(&p).unwrap();
    with_record(&p, LOCK_WAIT, |_| ()).unwrap();
    assert_eq!(std::fs::read(&p).unwrap(), before);
}

#[test]
fn a_corrupt_or_huge_record_starts_again() {
    for bad in [b"{garbage".to_vec(), vec![b' '; MAX_BYTES as usize + 1]] {
        let (_d, _paths, p) = dir();
        std::fs::write(&p, &bad).unwrap();
        record(&p, &[7], LOCK_WAIT).unwrap();
        assert_eq!(read(&p).people, BTreeMap::from([(7, 0)]));
        assert_eq!(std::fs::read(p.with_file_name(SIGN_INS_BAD)).unwrap(), bad);
    }
}

#[test]
fn whoever_holds_the_lock_is_waited_for_only_so_long() {
    let (_d, _paths, p) = dir();
    let _held = crate::sysext::lock_file(&p.with_extension("lock"), LOCK_WAIT).unwrap();
    let e = record(&p, &[7], Duration::from_millis(100)).unwrap_err();
    assert!(format!("{e:#}").contains("timed out"), "{e:#}");
    assert!(!p.exists());
}

fn old() -> Record {
    Record {
        days: 90,
        date: Some(d("2026-12-01")),
        people: BTreeMap::from([(7, 1), (8, 2)]),
    }
}

/// The older image kept no count: whoever signed in under it would look long away.
#[test]
fn a_record_of_the_older_image_puts_everyone_at_now() {
    let (_d, _paths, p) = dir();
    write(&p, &old());
    let earlier = p.with_file_name(EARLIER);
    std::fs::write(&earlier, b"{}").unwrap();
    let away = with_record(&p, LOCK_WAIT, |r| r.away(7)).unwrap();
    assert!(!away, "reset before the caller looks");
    assert_eq!(read(&p).people, BTreeMap::from([(7, 90), (8, 90)]));
    assert!(!earlier.exists());
    // Nothing to change in the record: it goes all the same
    std::fs::write(&earlier, b"{}").unwrap();
    with_record(&p, LOCK_WAIT, |_| ()).unwrap();
    assert!(!earlier.exists());
}

#[test]
fn a_reset_that_was_not_saved_is_done_again() {
    let (_d, _paths, p) = dir();
    write(&p, &old());
    let earlier = p.with_file_name(EARLIER);
    std::fs::write(&earlier, b"{}").unwrap();
    // The record's place taken by a directory while the caller has it: it cannot be written
    let r = with_record(&p, LOCK_WAIT, |_| {
        std::fs::remove_file(&p).unwrap();
        std::fs::create_dir(&p).unwrap();
    });
    assert!(r.is_err());
    assert!(earlier.exists());
}

#[test]
fn a_sign_in_on_record_gets_its_marker_last() {
    let (_d, paths, p) = dir();
    let r = FakeRunner::new();
    let b = begin(&paths, 7);
    assert_eq!(b, Begun::Recorded);
    assert_eq!(read(&p).people, BTreeMap::from([(7, 0)]));
    assert!(!queue(&paths).join("7").exists());
    finish(&paths, 7, b, &r);
    assert!(queue(&paths).join("7").exists());
    assert_eq!(kicks(&r), 1);
}

#[test]
fn a_sign_in_that_cannot_be_recorded_is_marked_at_once_and_only_once() {
    let (_d, paths, p) = dir();
    std::fs::remove_dir(p.parent().unwrap()).unwrap();
    std::fs::write(p.parent().unwrap(), b"").unwrap();
    let r = FakeRunner::new();
    let b = begin(&paths, 7);
    assert_eq!(b, Begun::Marked);
    // The agent takes it before the session is open
    std::fs::remove_file(queue(&paths).join("7")).unwrap();
    finish(&paths, 7, b, &r);
    assert!(!queue(&paths).join("7").exists());
    assert_eq!(kicks(&r), 1);
}

#[test]
fn a_sign_in_that_can_write_neither_tries_the_marker_again() {
    let (_d, paths, p) = dir();
    std::fs::remove_dir(p.parent().unwrap()).unwrap();
    std::fs::write(p.parent().unwrap(), b"").unwrap();
    let run = queue(&paths).parent().unwrap().to_path_buf();
    std::fs::create_dir_all(run.parent().unwrap()).unwrap();
    std::fs::write(&run, b"").unwrap();
    let r = FakeRunner::new();
    let b = begin(&paths, 7);
    assert_eq!(b, Begun::Unwritten);
    std::fs::remove_file(&run).unwrap();
    finish(&paths, 7, b, &r);
    assert!(queue(&paths).join("7").exists());
    assert_eq!(kicks(&r), 1);
}

#[test]
fn whoever_signed_in_today_is_known_without_the_lock() {
    let (_d, _paths, p) = dir();
    assert!(signed_in_today(&p).is_empty());
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    write(&p, &old());
    let all = old();
    record(&p, &[4242], LOCK_WAIT).unwrap();
    let mut want: BTreeSet<u32> = all
        .people
        .iter()
        .filter(|(_, day)| **day == all.days)
        .map(|(u, _)| *u)
        .collect();
    want.insert(4242);
    let _held = crate::sysext::lock_file(&p.with_extension("lock"), LOCK_WAIT).unwrap();
    assert_eq!(signed_in_today(&p), want);
    std::fs::write(&p, b"{").unwrap();
    assert!(signed_in_today(&p).is_empty());
}
