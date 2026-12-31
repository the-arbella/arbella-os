use super::*;
use crate::runner::{FakeRunner, Output};

const GIB: u64 = 1 << 20; // in KiB

fn listed(users: &str) -> FakeRunner {
    let r = FakeRunner::new();
    r.respond("loginctl list-users", Output::ok(users));
    quota_is(&r, "on");
    r
}

/// `quotaon -p` exits with 1 when the quota is on.
fn quota_is(r: &FakeRunner, state: &str) {
    let mut o = Output::fail((state == "on").into(), "");
    o.stdout = format!("user quota on / (/dev/mapper/root) is {state}\n");
    r.respond("quotaon -p", o);
}

/// As quota 4.09 prints it on the lab computer (2026-12-30).
fn report(lines: &[(u32, u64, u64)]) -> Output {
    let mut s = "User,BlockStatus,FileStatus,BlockUsed,BlockSoftLimit,BlockHardLimit,BlockGrace,FileUsed,FileSoftLimit,FileHardLimit,FileGrace\n#0,ok,ok,906164,0,0,,6177,0,0,\n".to_string();
    for (uid, used, hard) in lines {
        s.push_str(&format!("#{uid},ok,ok,{used},0,{hard},,200368,0,0,\n"));
    }
    Output::ok(&s)
}

const A: &str = r#"[{"uid":0,"user":"root"},{"uid":1001,"user":"alice"},{"uid":10000,"user":"a@school.ac.th"}]"#;

fn set(r: &FakeRunner) -> Vec<String> {
    r.calls()
        .into_iter()
        .filter(|c| c.starts_with("setquota"))
        .collect()
}

#[test]
fn everyones_part_is_forty_percent() {
    assert_eq!(limit::share(100 * GIB), 40 * GIB);
}

#[test]
fn a_person_within_their_part_gets_the_part() {
    assert_eq!(limit::limit_kib(40 * GIB, 5 * GIB, 0), 40 * GIB);
    assert_eq!(limit::limit_kib(40 * GIB, 5 * GIB, 60 * GIB), 40 * GIB);
}

#[test]
fn a_person_already_above_it_can_go_on_for_a_gibibyte() {
    assert_eq!(limit::limit_kib(40 * GIB, 60 * GIB, 0), 61 * GIB);
    // It follows them down, not up
    assert_eq!(limit::limit_kib(40 * GIB, 50 * GIB, 61 * GIB), 51 * GIB);
    assert_eq!(limit::limit_kib(40 * GIB, 61 * GIB, 61 * GIB), 61 * GIB);
}

/// Over a limit they already have: the quota was off for a while (the older image, a count that took too long).
#[test]
fn a_person_who_grew_while_the_quota_was_off_can_write_again() {
    assert_eq!(limit::limit_kib(40 * GIB, 60 * GIB, 40 * GIB), 61 * GIB);
}

/// What root makes for a person (new directories at every sign-in) can put them a little over: that is not another
/// gibibyte each time.
#[test]
fn a_little_over_a_limit_does_not_raise_it() {
    for over in [4, limit::FULL_KIB] {
        assert_eq!(
            limit::limit_kib(40 * GIB, 40 * GIB + over, 40 * GIB),
            40 * GIB
        );
        assert_eq!(
            limit::limit_kib(40 * GIB, 60 * GIB + over, 60 * GIB),
            60 * GIB
        );
    }
}

#[test]
fn levels() {
    use Level::*;
    let l = |used| limit::level(used, 40 * GIB);
    assert_eq!(l(32 * GIB - 1), Fine);
    assert_eq!(l(32 * GIB), Nearly);
    assert_eq!(l(40 * GIB - limit::FULL_KIB), Nearly);
    assert_eq!(l(40 * GIB - limit::FULL_KIB + 1), Full);
}

#[test]
fn the_report_is_read() {
    let r = report(&[(10000, 816520, 9000000)]);
    assert_eq!(
        parse_report(&r.stdout),
        BTreeMap::from([(0, (906164, 0)), (10000, (816520, 9000000))])
    );
}

#[test]
fn only_signed_in_school_accounts_get_a_limit() {
    let r = listed(A);
    r.respond(
        "repquota",
        report(&[(1001, 5, 0), (10000, 60 * GIB, 0), (10001, 9, 0)]),
    );
    let (item, tell) = round(100 * GIB, &r, &Default::default(), &BTreeSet::new());
    assert!(item.ok, "{item:?}");
    assert_eq!(item.item, ITEM);
    assert_eq!(set(&r), [format!("setquota -u 10000 0 {} 0 0 /", 61 * GIB)]);
    assert_eq!(tell, [(10000, MSG_NEARLY)]);
}

/// They have no files yet, so the report does not list them.
#[test]
fn a_person_at_their_first_sign_in_gets_the_part() {
    let r = listed(A);
    r.respond("repquota", report(&[]));
    round(100 * GIB, &r, &Default::default(), &BTreeSet::new());
    assert_eq!(set(&r), [format!("setquota -u 10000 0 {} 0 0 /", 40 * GIB)]);
}

/// The sign-in wakes the agent before logind has the session (measured 2026-12-30: no limit 40 seconds after a sign-in, and
/// 3 GiB written). The record has them by then.
#[test]
fn a_person_whose_session_is_not_listed_yet_gets_their_limit() {
    let r = listed(r#"[{"uid":0,"user":"root"}]"#);
    r.respond("repquota", report(&[(10001, 39 * GIB, 0)]));
    r.respond(
        "getent passwd -- 10001",
        Output::ok("b@school.ac.th:x:10001:10001::/home/b@school.ac.th:/bin/bash\n"),
    );
    r.respond(
        "getent passwd -- 1001",
        Output::ok("alice:x:1001:1001::/home/alice:/bin/bash\n"),
    );
    let today = BTreeSet::from([0, 1001, 10001]);
    let (item, tell) = round(100 * GIB, &r, &Default::default(), &today);
    assert!(item.ok, "{item:?}");
    assert_eq!(set(&r), [format!("setquota -u 10001 0 {} 0 0 /", 40 * GIB)]);
    assert!(
        tell.is_empty(),
        "they may have signed out: only a session is told"
    );
}

#[test]
fn a_limit_that_is_right_is_not_written_again() {
    let r = listed(A);
    r.respond("repquota", report(&[(10000, 5, 40 * GIB)]));
    let (item, tell) = round(100 * GIB, &r, &Default::default(), &BTreeSet::new());
    assert!(item.ok);
    assert!(set(&r).is_empty());
    assert!(tell.is_empty());
}

#[test]
fn a_person_is_told_once_for_each_level() {
    let told = Mutex::default();
    let at = |used| {
        let r = listed(A);
        r.respond("repquota", report(&[(10000, used, 40 * GIB)]));
        round(100 * GIB, &r, &told, &BTreeSet::new()).1
    };
    assert_eq!(at(33 * GIB), [(10000, MSG_NEARLY)]);
    assert!(at(34 * GIB).is_empty());
    assert_eq!(at(40 * GIB), [(10000, MSG_FULL)]);
    assert!(at(40 * GIB).is_empty());
    // Coming down says nothing; coming back up does
    assert!(at(33 * GIB).is_empty());
    assert_eq!(at(40 * GIB), [(10000, MSG_FULL)]);
    assert!(at(5).is_empty());
    assert_eq!(at(33 * GIB), [(10000, MSG_NEARLY)]);
}

/// Nobody is told of a limit they do not have.
#[test]
fn a_limit_that_could_not_be_set_is_reported() {
    let r = listed(A);
    r.respond("repquota", report(&[(10000, 60 * GIB, 0)]));
    r.respond("setquota", Output::fail(1, "no such device"));
    let (item, tell) = round(100 * GIB, &r, &Default::default(), &BTreeSet::new());
    assert!(!item.ok);
    assert!(!item.detail.unwrap().contains("10000"), "no uids");
    assert!(tell.is_empty());
}

#[test]
fn a_quota_that_is_off_is_reported() {
    let r = FakeRunner::new();
    r.respond("loginctl list-users", Output::ok(A));
    r.respond("repquota", report(&[(10000, 5, 0)]));
    // repquota and setquota then work on the file and succeed (measured), but nothing holds
    quota_is(&r, "off");
    let (item, _) = round(100 * GIB, &r, &Default::default(), &BTreeSet::new());
    assert!(!item.ok);
    assert!(set(&r).is_empty());
    let r = FakeRunner::new();
    r.respond("loginctl list-users", Output::fail(1, "timeout"));
    assert!(
        !round(100 * GIB, &r, &Default::default(), &BTreeSet::new())
            .0
            .ok
    );
}

/// The next person's session is another one: they are told again.
#[test]
fn a_person_who_signed_out_is_told_again() {
    let told = Mutex::default();
    let at = |users| {
        let r = listed(users);
        r.respond("repquota", report(&[(10000, 33 * GIB, 40 * GIB)]));
        round(100 * GIB, &r, &told, &BTreeSet::new()).1
    };
    assert_eq!(at(A).len(), 1);
    assert!(at("[]").is_empty());
    assert_eq!(at(A).len(), 1);
}

const MOUNTINFO: &str = "\
22 1 0:20 / /proc rw,relatime shared:5 - proc proc rw
28 1 252:1 / / rw,nodev,relatime shared:1 - ext4 /dev/mapper/root rw
40 28 252:0 / /usr ro,nodev,relatime shared:2 - erofs /dev/mapper/usr ro
";

#[test]
fn the_root_is_found_in_mountinfo() {
    assert_eq!(
        root_mount(MOUNTINFO),
        Some(RootMount {
            fs: "ext4".into(),
            source: "/dev/mapper/root".into(),
            dev: "252:1".into(),
        })
    );
    assert_eq!(root_mount("garbage\n"), None);
}

fn computer(mountinfo: &str) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    for sub in ["proc/self", "dev/mapper", "sys/dev/block"] {
        std::fs::create_dir_all(d.path().join(sub)).unwrap();
    }
    std::fs::write(d.path().join("proc/self/mountinfo"), mountinfo).unwrap();
    std::os::unix::fs::symlink(
        "../../devices/virtual/block/dm-1",
        d.path().join("sys/dev/block/252:1"),
    )
    .unwrap();
    d
}

const REMOUNT: &str = "mount -o remount,usrjquota=aquota.user,jqfmt=vfsv1 /";
const CHECK: &str = "quotacheck -u -m -F vfsv1 /";

/// quotacheck and quotaon look for the device by the name in the mount table; that one was the initrd's.
#[test]
fn turning_on_gives_the_device_its_name_back_and_counts_first() {
    let d = computer(MOUNTINFO);
    let r = FakeRunner::new();
    assert!(turn_on(d.path(), &r).unwrap());
    assert_eq!(
        std::fs::read_link(d.path().join("dev/mapper/root")).unwrap(),
        Path::new("../dm-1")
    );
    assert_eq!(r.calls(), [REMOUNT, "quotaoff -u /", CHECK, "quotaon -u /"]);
    // The name is there already
    assert!(turn_on(d.path(), &FakeRunner::new()).unwrap());
}

#[test]
fn a_quota_file_that_cannot_be_read_is_made_again() {
    let d = computer(MOUNTINFO);
    let r = FakeRunner::new();
    r.respond("quotacheck", Output::fail(1, "corrupted headers"));
    assert!(turn_on(d.path(), &r).unwrap());
    assert_eq!(
        r.calls()[2..],
        [CHECK, "quotacheck -u -m -c -F vfsv1 /", "quotaon -u /"]
    );
}

/// `-c` forgets every limit, and exit 6 is about a quota that is on, not about the file.
#[test]
fn a_file_is_never_made_again_for_another_reason() {
    let d = computer(MOUNTINFO);
    let r = FakeRunner::new();
    r.respond("quotacheck", Output::fail(6, "Quota for users is enabled"));
    assert!(turn_on(d.path(), &r).is_err());
    assert_eq!(r.calls().len(), 3, "{:?}", r.calls());

    struct Slow;
    impl Runner for Slow {
        fn run(&self, cmd: &Cmd) -> Result<Output> {
            assert!(!cmd.line().contains(" -c "), "{}", cmd.line());
            if cmd.line().starts_with("quotacheck") {
                bail!("timed out");
            }
            Ok(Output::ok(""))
        }
    }
    assert!(turn_on(d.path(), &Slow).is_err());
}

/// A count that a full disk, the timeout or a power cut ended leaves its new file, and quotacheck 4.09 never goes on over
/// one: the quota stayed off at every later start (measured 2026-12-31).
#[test]
fn what_an_unfinished_count_left_does_not_stop_the_next() {
    struct Check(std::path::PathBuf);
    impl Runner for Check {
        fn run(&self, cmd: &Cmd) -> Result<Output> {
            if cmd.line().starts_with("quotacheck") && self.0.exists() {
                return Ok(Output::fail(
                    1,
                    "Cannot create new quotafile //aquota.user.new: File exists",
                ));
            }
            Ok(Output::ok(""))
        }
    }
    let d = computer(MOUNTINFO);
    let left = d.path().join("aquota.user.new");
    std::fs::write(&left, "").unwrap();
    assert!(turn_on(d.path(), &Check(left)).unwrap());
}

#[test]
fn another_file_system_is_left_alone() {
    let d = computer("28 1 0:30 / / rw - btrfs /dev/vda2 rw\n");
    let r = FakeRunner::new();
    assert!(!turn_on(d.path(), &r).unwrap());
    assert!(r.calls().is_empty());
}
