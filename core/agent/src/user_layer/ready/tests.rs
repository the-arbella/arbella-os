use super::super::render::{INDEX_FILE, STATE_SUB};
use super::super::switch::{tests as switch_tests, write_active, LOCK_WAIT};
use super::super::{config_dir_name, Active, ActiveState, Caps};
use super::*;
use crate::runner::FakeRunner;
use crate::system::login::{self, free_policy};
use std::cell::{Cell, RefCell};
use std::fs;
use std::path::PathBuf;

const STUDENT: &str = "s1@school.ac.th";
const OTHER_SCHOOL: &str = "00000000-0000-4000-8000-00000000000b";
const WAKE: &str = "systemctl --no-ask-password kill -s USR1 --kill-whom=main os-agent.service";

fn index(p: &SysPaths) -> PathBuf {
    p.var_dir.join(STATE_SUB).join(INDEX_FILE)
}

/// One sign-in on a computer whose clock moves only while it sleeps.
struct Try {
    out: Outcome,
    said: String,
    slept: Duration,
    calls: Vec<String>,
}

/// `each` runs at every look at the policy, with the time slept so far: what the agent does meanwhile. It gives the
/// policy on disk. The sign-in is cancelled after `cancelled`.
fn sign_in(
    p: &SysPaths,
    user: &str,
    uid: Option<u32>,
    cancelled: Duration,
    each: &dyn Fn(Duration) -> Option<LoginPolicy>,
) -> Try {
    let slept = Cell::new(Duration::ZERO);
    let (start, runner) = (Instant::now(), FakeRunner::new());
    let mut said = Vec::new();
    let out = before_open(
        &World {
            paths: p,
            runner: &runner,
            policy: &|| each(slept.get()),
            wanted: &|| slept.get() < cancelled,
            clock: &|| start + slept.get(),
            sleep: &|d| slept.set(slept.get() + d),
        },
        user,
        uid,
        &mut said,
    );
    Try {
        out,
        said: String::from_utf8(said).unwrap(),
        slept: slept.get(),
        calls: runner.calls(),
    }
}

fn with(p: &SysPaths, user: &str, uid: u32, each: &dyn Fn(Duration) -> Option<LoginPolicy>) -> Try {
    sign_in(p, user, Some(uid), Duration::MAX, each)
}

fn progress() -> String {
    format!("{}{}\n", login::PROGRESS_MARK, login::SESSION_PROGRESS)
}

fn joined() -> Option<LoginPolicy> {
    Some(switch_tests::policy())
}

fn opened(t: &Try) -> &Ready {
    match &t.out {
        Outcome::Open(r) => r,
        o => panic!("not opened: {o:?}"),
    }
}

fn refused(t: &Try) -> Refusal {
    match &t.out {
        Outcome::Refused(r) => *r,
        o => panic!("not refused: {o:?}"),
    }
}

/// The usual sign-in: nothing to wait for, nothing said.
#[test]
fn settings_in_force_open_at_once() {
    let (_root, p, _) = switch_tests::rendered();
    let t = with(&p, STUDENT, 20000, &|_| joined());
    assert!(opened(&t).layer_on);
    assert_eq!((t.slept, t.said.as_str()), (Duration::ZERO, ""));
    assert!(t.calls.is_empty());
}

/// A computer that never had a school: a local account and the guest open at once.
#[test]
fn a_free_computer_opens_at_once() {
    let root = crate::system::tests::tmp_root();
    let p = crate::system::tests::paths(root.path());
    for (user, uid) in [("itadmin", 1500), ("guest", 1999)] {
        let t = with(&p, user, uid, &|_| Some(free_policy()));
        assert!(!opened(&t).layer_on);
        assert_eq!((t.slept, t.said.as_str()), (Duration::ZERO, ""));
    }
}

/// The bug of #52: a new person's join returns before the agent applied the school. The sign-in wakes the agent, says
/// once that it waits, and opens with the policy as it is then, not with the one from before the join.
#[test]
fn a_fresh_join_waits_for_the_policy_and_the_index() {
    let (_root, p, _) = switch_tests::rendered();
    let kept = fs::read(index(&p)).unwrap();
    fs::remove_file(index(&p)).unwrap();
    let t = with(&p, STUDENT, 20000, &|slept| {
        if slept >= Duration::from_secs(5) {
            fs::write(index(&p), &kept).unwrap();
        }
        // the policy comes first; alone it is not enough
        Some(if slept >= Duration::from_secs(3) {
            switch_tests::policy()
        } else {
            free_policy()
        })
    });
    let r = opened(&t);
    assert!(r.layer_on);
    assert!(r.policy.as_ref().is_some_and(|p| p.user_layer));
    assert_eq!(t.slept, Duration::from_secs(5));
    assert_eq!(t.said, progress());
    assert_eq!(t.calls, [WAKE]);
    assert_eq!(r.lock_wait, WAIT - Duration::from_secs(5));
}

/// The index the last school left is not the new school's: the sign-in waits, and never opens on it.
#[test]
fn the_index_of_the_last_school_does_not_open_the_new_ones_session() {
    let (root, p, _) = switch_tests::rendered();
    crate::school::test_join(&p.state_dir, root.path(), OTHER_SCHOOL, "a@b.example");
    let t = with(&p, STUDENT, 20000, &|_| joined());
    assert_eq!(refused(&t), Refusal::NotReady);
    assert_eq!(t.slept, WAIT);
}

/// The school was removed and its files are still there: whoever signs in waits until they are gone.
#[test]
fn a_removed_schools_files_are_waited_out() {
    let (_root, p, _) = switch_tests::rendered();
    fs::remove_dir_all(&p.state_dir).unwrap();
    let t = with(&p, "itadmin", 1500, &|slept| {
        if slept >= Duration::from_secs(2) {
            let _ = fs::remove_file(index(&p));
        }
        Some(free_policy())
    });
    assert!(!opened(&t).layer_on);
    assert_eq!(t.slept, Duration::from_secs(2));
}

/// The apply never succeeds: a school account is refused with its own sentence, also when nothing of a user layer is on
/// disk (it would get a session without the school's rules).
#[test]
fn a_school_account_never_opens_without_its_schools_settings() {
    let (_root, p, _) = switch_tests::rendered();
    fs::remove_file(index(&p)).unwrap();
    for policy in [joined(), Some(free_policy()), None] {
        let t = with(&p, STUDENT, 20000, &|_| policy.clone());
        assert_eq!(refused(&t), Refusal::NotReady, "{policy:?}");
        assert_eq!(t.slept, WAIT);
        assert_eq!(t.said, progress());
    }
}

/// ... and neither does the guest: the neutral config blocks the programs but holds none of the school's web filter.
#[test]
fn a_guest_never_opens_without_the_schools_settings() {
    let (_root, p, _) = switch_tests::rendered();
    fs::remove_file(index(&p)).unwrap();
    for policy in [joined(), None] {
        let t = with(&p, "guest", 1999, &|_| policy.clone());
        assert_eq!(refused(&t), Refusal::NotReady, "{policy:?}");
        assert_eq!(t.slept, WAIT);
        assert_eq!(t.said, progress());
    }
}

/// The computer's first school was just joined and its settings never came into force: nothing of a user layer is on
/// disk, as on a free computer, but a school is selected.
#[test]
fn a_guest_does_not_open_after_a_first_join_that_never_applied() {
    let root = crate::system::tests::tmp_root();
    let p = crate::system::tests::paths(root.path());
    crate::school::test_join(&p.state_dir, root.path(), OTHER_SCHOOL, "a@b.example");
    let t = with(&p, "guest", 1999, &|_| Some(free_policy()));
    assert_eq!(refused(&t), Refusal::NotReady);
    assert_eq!(t.slept, WAIT);
}

/// Whether the computer has a school cannot be told: the guest is refused as if it had one.
#[test]
fn a_guest_does_not_open_when_the_schools_cannot_be_read() {
    let root = crate::system::tests::tmp_root();
    let p = crate::system::tests::paths(root.path());
    crate::school::test_join(&p.state_dir, root.path(), OTHER_SCHOOL, "a@b.example");
    fs::write(p.state_dir.join("schools.json"), b"{oops").unwrap();
    assert!(school::load(&p.state_dir).is_err());
    let t = with(&p, "guest", 1999, &|_| Some(free_policy()));
    assert_eq!(refused(&t), Refusal::NotReady);
}

/// The last school was removed and the round that takes its login policy away does not get through: the computer still
/// has a school's rules, and not all of them can be had. Refused until that round succeeds.
#[test]
fn a_guest_does_not_open_under_a_removed_schools_policy() {
    let root = crate::system::tests::tmp_root();
    let p = crate::system::tests::paths(root.path());
    let t = with(&p, "guest", 1999, &|_| joined());
    assert_eq!(refused(&t), Refusal::NotReady);
    assert_eq!(t.slept, WAIT);
}

/// A computer without a school whose login policy cannot be read: there are no rules to miss, the guest gets in.
#[test]
fn a_guest_opens_where_there_is_no_school() {
    let root = crate::system::tests::tmp_root();
    let p = crate::system::tests::paths(root.path());
    let t = with(&p, "guest", 1999, &|_| None);
    assert!(!opened(&t).layer_on);
    assert_eq!(t.slept, WAIT);
}

/// A local account has no school of its own: refused while a school's rules should hold and do not, let in when none do.
#[test]
fn a_local_account_after_the_limit() {
    let (_root, p, _) = switch_tests::rendered();
    fs::remove_file(index(&p)).unwrap();
    let t = with(&p, "itadmin", 1500, &|_| joined());
    assert_eq!(refused(&t), Refusal::NotReady);
    let t = with(&p, "itadmin", 1500, &|_| Some(free_policy()));
    assert!(!opened(&t).layer_on);
    // the time is used up: the marker's lock still gets its usual wait
    assert_eq!(opened(&t).lock_wait, LOCK_WAIT);
}

/// Another person is still signed in: waiting would not help, and the sentence says who is in the way.
#[test]
fn another_persons_session_is_not_waited_for() {
    let (_root, p, _) = switch_tests::rendered();
    fs::remove_file(index(&p)).unwrap();
    write_active(
        &p.root,
        &Active {
            uid: 2000,
            user: "bob".into(),
            user_config: "g:teacher".into(),
            dir: config_dir_name("g:teacher"),
            caps: Caps::new(),
            state: ActiveState::Open,
            opened_at: 1,
            seen: true,
            held: false,
        },
    )
    .unwrap();
    for (user, uid) in [(STUDENT, 20000), ("guest", 1999), ("itadmin", 1500)] {
        let t = with(&p, user, uid, &|_| joined());
        assert_eq!(refused(&t), Refusal::Busy, "{user}");
        assert_eq!((t.slept, t.said.as_str()), (Duration::ZERO, ""));
    }
}

/// A sign-in whose PAM worker ended leaves `pam-session` running: it stops at its next look, also when the settings came
/// in that moment.
#[test]
fn a_cancelled_sign_in_opens_nothing() {
    let (_root, p, _) = switch_tests::rendered();
    let kept = fs::read(index(&p)).unwrap();
    fs::remove_file(index(&p)).unwrap();
    let looks = RefCell::new(0);
    let t = sign_in(&p, STUDENT, Some(20000), Duration::from_secs(1), &|slept| {
        *looks.borrow_mut() += 1;
        if slept >= Duration::from_secs(1) {
            fs::write(index(&p), &kept).unwrap();
        }
        joined()
    });
    assert!(matches!(t.out, Outcome::Cancelled), "{:?}", t.out);
    assert_eq!(t.slept, Duration::from_secs(1));
    assert!(*looks.borrow() <= 6);
}

/// The school was removed while a member's sign-in waited for its settings: a computer without a school has no rules for
/// a school account, so the session does not open (ApplyGate.tla, MemberHasRules).
#[test]
fn a_school_account_does_not_open_when_its_school_goes_meanwhile() {
    let (_root, p, _) = switch_tests::rendered();
    fs::remove_file(index(&p)).unwrap();
    let t = with(&p, STUDENT, 20000, &|slept| {
        if slept >= Duration::from_secs(1) {
            let _ = fs::remove_dir_all(&p.state_dir);
            return Some(free_policy());
        }
        joined()
    });
    assert_eq!(refused(&t), Refusal::NotReady);
    assert_eq!(t.slept, Duration::from_secs(1));
}

/// Two schools on the computer: the member's own is removed (or another one selected) while their sign-in waits. The
/// computer falls back to the other school, whose settings may be in force: they are not this person's.
#[test]
fn a_school_account_does_not_open_under_another_school() {
    let own_goes = |p: &SysPaths| {
        let lock = crate::school::lock(&p.state_dir, Duration::from_secs(1)).unwrap();
        crate::school::remove(&lock, &p.root, OTHER_SCHOOL).unwrap();
    };
    let other_chosen = |p: &SysPaths| switch_tests::select(p, crate::testutil::SCHOOL_ID, None);
    let cases: [&dyn Fn(&SysPaths); 2] = [&own_goes, &other_chosen];
    for change in cases {
        let (root, p, _) = switch_tests::rendered();
        crate::school::test_join(&p.state_dir, root.path(), OTHER_SCHOOL, STUDENT);
        let t = with(&p, STUDENT, 20000, &|slept| {
            if slept >= Duration::from_secs(1) {
                change(&p);
            }
            joined()
        });
        assert_eq!(refused(&t), Refusal::NotReady);
        assert_eq!(t.slept, Duration::from_secs(1));
        // nobody else is kept out by it
        for (user, uid) in [("guest", 1999), ("itadmin", 1500)] {
            opened(&with(&p, user, uid, &|_| joined()));
        }
    }
}
