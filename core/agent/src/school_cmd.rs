//! `agent school select <key>` and `agent school remove <key>`: the sign-in screen's school menu (design §6.7, §6.10;
//! plan Task 10 interface item 2), run as root by `os-school-select@<key>.service` and `os-school-remove@<key>.service`,
//! which `agent support host` starts and waits for (the host is sandboxed: it cannot write the index or the broker's
//! file). `<key>` is the school's [`school::school_key`]; a key of no joined school exits [`EXIT_NOT_JOINED`].
//!
//! - select (Join.tla Select): under the school lock, the school is selected and the broker's expected-org file names
//!   it; then the resident agent is woken and this waits, at most [`SELECT_WAIT`], until the agent has applied that
//!   school's stored package ([`APPLIED_FILE`] names it; no network needed, its downloads may follow). Refused while
//!   somebody is signed in ([`crate::removal::nobody_signed_in`]); fails as soon as another school is selected again.
//! - remove (RemoveFirst, RemoveSecond): [`crate::removal::remove_locally`] under the school lock, refused likewise; the
//!   home folders stay, and without a school left their cleanup stops ([`login::stop_cleanup`]); then the resident agent
//!   is woken, also when the removal failed with the school already off the list (it drops the school's push and
//!   applies the school selected next).

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use crate::login_queue::wake_agent;
use crate::removal::{remove_locally, Homes};
use crate::runner::{RealRunner, Runner};
use crate::school;
use crate::system::{login, SysPaths};

/// Written by the resident agent (relative to the system root, 0644) when it has applied the selected school's
/// package and has nothing more to apply: that school's id.
pub const APPLIED_FILE: &str = "run/arbella-os/applied-school";
/// How long `select` waits for the agent's apply.
pub const SELECT_WAIT: Duration = Duration::from_secs(90);
/// The exit code for a key of no joined school (the host answers `invalid`); any other failure exits 1.
pub const EXIT_NOT_JOINED: u8 = 2;
/// The units `agent support host` starts, `<prefix><key>.service`.
pub const SELECT_UNIT: &str = "os-school-select@";
pub const REMOVE_UNIT: &str = "os-school-remove@";

/// The joined school whose key is `key`.
fn school_of_key(state_dir: &Path, key: &str) -> Result<Option<String>> {
    Ok(school::load(state_dir)?
        .joined()
        .iter()
        .find(|s| school::school_key(&s.school_id) == key)
        .map(|s| s.school_id.clone()))
}

/// Selects the school `key` and waits for its apply (module docs). `false`: no joined school has this key.
pub fn select(paths: &SysPaths, key: &str, runner: &dyn Runner, wait: Duration) -> Result<bool> {
    let applied = paths.root.join(APPLIED_FILE);
    let selected = |dir: &Path| -> Result<Option<String>> {
        Ok(school::load(dir)?.selected().map(|s| s.school_id.clone()))
    };
    let read_applied = || {
        std::fs::read_to_string(&applied)
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let id = {
        let lock = school::lock(&paths.state_dir, school::LOCK_TIMEOUT)?;
        let Some(id) = school_of_key(lock.state_dir(), key)? else {
            return Ok(false);
        };
        let before = selected(lock.state_dir())?;
        // Held until the selection is stored: no session opens in between
        let _sessions = if before.as_deref() != Some(id.as_str()) {
            Some(crate::removal::nobody_signed_in(&paths.root, runner)?)
        } else {
            None
        };
        school::select(&lock, &paths.root, &id, None)?;
        login::write_expected_org(&paths.root, &id)?;
        if before.as_deref() != Some(id.as_str()) && read_applied() == id {
            // An apply of this school from before another was selected: wait for the new one.
            std::fs::remove_file(&applied)?;
        }
        id
    };
    wake_agent(runner);
    let until = Instant::now() + wait;
    while read_applied() != id {
        // The agent selects the school before again when a file of it cannot be removed (`crate::placed`).
        if selected(&paths.state_dir)?.as_deref() != Some(id.as_str()) {
            bail!("another school was selected meanwhile");
        }
        if Instant::now() >= until {
            bail!(
                "the agent did not apply the selected school's settings within {} s",
                wait.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    log::info!("school: selected and applied");
    Ok(true)
}

/// Removes the school `key` from this computer (module docs). `false`: no joined school has this key.
pub fn remove(paths: &SysPaths, key: &str, runner: &dyn Runner) -> Result<bool> {
    let (removed, listed) = {
        let lock = school::lock(&paths.state_dir, school::LOCK_TIMEOUT)?;
        let Some(id) = school_of_key(lock.state_dir(), key)? else {
            return Ok(false);
        };
        let removed = remove_locally(&lock, &paths.root, &id, Homes::Keep, runner);
        // Before the agent's next round, and also after a removal that failed once the school was off the list: another
        // Remove finds no school then. The school is gone all the same: a failure here does not fail the removal
        let left = school::load(lock.state_dir());
        if !matches!(&left, Ok(s) if !s.is_free()) {
            if let Err(e) = login::stop_cleanup(paths) {
                log::error!("school: stopping the cleanup of homes: {e:#}");
            }
        }
        let listed = matches!(&left, Ok(s) if s.get(&id).is_some());
        (removed, listed)
    };
    // Also after a removal that failed once the school was off the list: nothing else tells the agent
    if !listed {
        wake_agent(runner);
    }
    removed?;
    log::info!("school: removed from this computer");
    Ok(true)
}

/// `agent school select|remove <key>`.
pub fn main(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let (op, key) = (args.next(), args.next());
    let (Some(op), Some(key), None) = (op, key, args.next()) else {
        eprintln!("usage: agent school select|remove <key>");
        return ExitCode::FAILURE;
    };
    let key = key.to_string_lossy().into_owned();
    let paths = SysPaths::default();
    let r = match op.to_str() {
        Some("select") => select(&paths, &key, &RealRunner, SELECT_WAIT),
        Some("remove") => remove(&paths, &key, &RealRunner),
        _ => {
            eprintln!("usage: agent school select|remove <key>");
            return ExitCode::FAILURE;
        }
    };
    match r {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!("school: no joined school has this key");
            ExitCode::from(EXIT_NOT_JOINED)
        }
        Err(e) => {
            eprintln!("school: {e:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::FakeRunner;
    use std::fs;

    const A: &str = "00000000-0000-4000-8000-00000000000a";
    const B: &str = "00000000-0000-4000-8000-00000000000b";
    const ALICE: &str = "alice@a.example";
    const BOB: &str = "bob@b.example";
    const WAKE: &str = "systemctl --no-ask-password kill -s USR1 --kill-whom=main";

    struct Pc {
        _tmp: tempfile::TempDir,
        paths: SysPaths,
    }

    /// A computer that joined A, then B (selected), with a home folder for each school's person.
    fn two() -> Pc {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SysPaths {
            root: tmp.path().join("root"),
            var_dir: tmp.path().join("var"),
            public_dir: tmp.path().join("public"),
            state_dir: tmp.path().join("state"),
        };
        fs::create_dir_all(&paths.root).unwrap();
        fs::create_dir_all(&paths.state_dir).unwrap();
        school::test_join(&paths.state_dir, &paths.root, A, ALICE);
        school::test_join(&paths.state_dir, &paths.root, B, BOB);
        for p in [ALICE, BOB] {
            let h = paths.root.join("home").join(p);
            fs::create_dir_all(&h).unwrap();
            fs::write(h.join("work.txt"), "mine").unwrap();
        }
        Pc { _tmp: tmp, paths }
    }

    fn expected_org(pc: &Pc) -> String {
        fs::read_to_string(
            pc.paths
                .root
                .join(login::ORG_DIR)
                .join(login::EXPECTED_ORG_FILE),
        )
        .unwrap_or_default()
    }

    fn selected(pc: &Pc) -> Option<String> {
        school::load(&pc.paths.state_dir)
            .unwrap()
            .selected()
            .map(|s| s.school_id.clone())
    }

    fn woken(r: &FakeRunner) -> usize {
        r.calls().iter().filter(|c| c.starts_with(WAKE)).count()
    }

    /// Select: the school is selected, the broker's file names it, and the reply waits for the agent's apply of
    /// that school (an older apply of the school selected before does not count).
    #[test]
    fn select_names_the_school_and_waits_for_its_apply() {
        let pc = two();
        let marker = pc.paths.root.join(APPLIED_FILE);
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(&marker, B).unwrap();
        let m = marker.clone();
        let applier = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            fs::write(m, A).unwrap();
        });
        let r = FakeRunner::new();
        let t0 = Instant::now();
        assert!(select(
            &pc.paths,
            &school::school_key(A),
            &r,
            Duration::from_secs(10)
        )
        .unwrap());
        assert!(
            t0.elapsed() >= Duration::from_millis(350),
            "waited for the apply"
        );
        applier.join().unwrap();
        assert_eq!(selected(&pc).as_deref(), Some(A));
        assert!(expected_org(&pc).contains(A));
        assert_eq!(woken(&r), 1);
    }

    /// The agent went back to the school before: `select` fails at once, not after the whole wait.
    #[test]
    fn select_fails_when_the_school_before_is_selected_again() {
        let pc = two();
        let p = pc.paths.clone();
        let agent = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            let lock = school::lock(&p.state_dir, school::LOCK_TIMEOUT).unwrap();
            school::select(&lock, &p.root, B, None).unwrap();
        });
        let (r, t0) = (FakeRunner::new(), Instant::now());
        let key = school::school_key(A);
        assert!(select(&pc.paths, &key, &r, Duration::from_secs(20)).is_err());
        assert!(t0.elapsed() < Duration::from_secs(10));
        agent.join().unwrap();
        assert_eq!(selected(&pc).as_deref(), Some(B));
    }

    /// Somebody is signed in: another school is not selected under them; their own may be.
    #[test]
    fn select_is_refused_while_a_session_is_open() {
        let pc = two();
        let run = pc.paths.root.join(crate::user_layer::RUN_DIR);
        fs::create_dir_all(&run).unwrap();
        fs::write(run.join(crate::user_layer::ACTIVE_FILE), "{}").unwrap();
        fs::write(pc.paths.root.join(APPLIED_FILE), B).unwrap();
        let r = FakeRunner::new();
        let try_school = |id| {
            select(
                &pc.paths,
                &school::school_key(id),
                &r,
                Duration::from_millis(300),
            )
        };
        assert!(try_school(A).is_err());
        assert_eq!(selected(&pc).as_deref(), Some(B));
        assert!(try_school(B).unwrap());
    }

    /// The agent never applies: `select` fails once the wait is over (the screen says it failed).
    #[test]
    fn select_fails_without_the_agents_apply() {
        let pc = two();
        let r = FakeRunner::new();
        assert!(select(
            &pc.paths,
            &school::school_key(A),
            &r,
            Duration::from_millis(300)
        )
        .is_err());
        assert_eq!(selected(&pc).as_deref(), Some(A), "selected all the same");
    }

    /// Selecting the school already selected and applied answers at once.
    #[test]
    fn select_of_the_applied_school_answers_at_once() {
        let pc = two();
        let marker = pc.paths.root.join(APPLIED_FILE);
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(&marker, B).unwrap();
        let r = FakeRunner::new();
        assert!(select(
            &pc.paths,
            &school::school_key(B),
            &r,
            Duration::from_secs(10)
        )
        .unwrap());
        assert!(expected_org(&pc).contains(B));
    }

    /// A key of no joined school changes nothing.
    #[test]
    fn a_key_of_no_joined_school_is_refused() {
        let pc = two();
        let r = FakeRunner::new();
        let key = school::school_key("00000000-0000-4000-8000-00000000000c");
        assert!(!select(&pc.paths, &key, &r, Duration::from_millis(100)).unwrap());
        assert!(!remove(&pc.paths, &key, &r).unwrap());
        assert_eq!(selected(&pc).as_deref(), Some(B));
        assert_eq!(school::load(&pc.paths.state_dir).unwrap().joined().len(), 2);
        assert_eq!(woken(&r), 0);
    }

    /// What a home folder and the file in it are: inode, mode, owner, time of the last change, content.
    fn home_as_it_is(pc: &Pc, who: &str) -> Vec<(u64, u32, u32, i64, i64, Vec<u8>)> {
        use std::os::unix::fs::MetadataExt;
        let home = pc.paths.root.join("home").join(who);
        [home.clone(), home.join("work.txt")]
            .iter()
            .map(|p| {
                let m = fs::symlink_metadata(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
                let content = if m.is_file() {
                    fs::read(p).unwrap()
                } else {
                    Vec::new()
                };
                (
                    m.ino(),
                    m.mode(),
                    m.uid(),
                    m.ctime(),
                    m.ctime_nsec(),
                    content,
                )
            })
            .collect()
    }

    /// Remove (RemoveFirst, RemoveSecond): the selected school B goes; A is selected and the broker's file names it; the
    /// agent is woken. Every home folder stays exactly as it is, B's person's too, also when B is joined again.
    #[test]
    fn remove_takes_the_school_and_leaves_every_home() {
        let pc = two();
        let r = FakeRunner::new();
        use std::os::unix::fs::PermissionsExt;
        let bobs = pc.paths.root.join("home").join(BOB);
        fs::set_permissions(&bobs, fs::Permissions::from_mode(0o700)).unwrap();
        let before = [ALICE, BOB].map(|p| home_as_it_is(&pc, p));
        assert!(remove(&pc.paths, &school::school_key(B), &r).unwrap());
        let left = school::load(&pc.paths.state_dir).unwrap();
        let ids: Vec<&str> = left.joined().iter().map(|s| s.school_id.as_str()).collect();
        assert_eq!(ids, [A]);
        assert_eq!(selected(&pc).as_deref(), Some(A));
        assert!(expected_org(&pc).contains(A));
        assert_eq!(woken(&r), 1);
        assert_eq!([ALICE, BOB].map(|p| home_as_it_is(&pc, p)), before);
        school::test_join(&pc.paths.state_dir, &pc.paths.root, B, BOB);
        assert_eq!([ALICE, BOB].map(|p| home_as_it_is(&pc, p)), before);
    }

    /// The last school goes: from then on nobody knows whose the homes are, and none is cleaned up, also before the
    /// agent's next round (one may be running, with the removed school's settings). While a school is left, the cleanup
    /// goes on.
    #[test]
    fn removing_the_last_school_stops_the_cleanup_of_homes() {
        use crate::system::login::{free_policy, policy_at, write_policy, LoginPolicy};
        let pc = two();
        let r = FakeRunner::new();
        let cleans = LoginPolicy {
            from_bundle: true,
            user_layer: true,
            ..free_policy()
        };
        write_policy(&pc.paths, &cleans).unwrap();
        assert!(remove(&pc.paths, &school::school_key(B), &r).unwrap());
        assert_eq!(policy_at(&pc.paths).as_ref(), Some(&cleans));
        let left = school::load(&pc.paths.state_dir).unwrap();
        let device = left.joined()[0].credential.device_id.clone();
        assert!(remove(&pc.paths, &school::school_key(A), &r).unwrap());
        let stopped = LoginPolicy {
            from_bundle: false,
            ..cleans
        };
        assert_eq!(policy_at(&pc.paths).as_ref(), Some(&stopped));
        // The answer to a report sent before the removal comes after it
        let ok = bundle::wire::Licence::Ok;
        crate::licence::take_answer(&pc.paths, &device, ok, school::LOCK_TIMEOUT).unwrap();
        assert_eq!(policy_at(&pc.paths), Some(stopped));
    }

    /// The last school is off the list, then the broker's file cannot be removed: the removal fails, and the cleanup
    /// stops all the same. Pressing Remove again would find no school and could not make up for it.
    #[test]
    fn a_removal_that_fails_halfway_stops_the_cleanup_of_homes() {
        use crate::system::login::{free_policy, policy_at, write_policy, LoginPolicy};
        let pc = two();
        let r = FakeRunner::new();
        assert!(remove(&pc.paths, &school::school_key(B), &r).unwrap());
        let cleans = LoginPolicy {
            from_bundle: true,
            user_layer: true,
            ..free_policy()
        };
        write_policy(&pc.paths, &cleans).unwrap();
        let org = pc.paths.root.join(login::ORG_DIR);
        let org = org.join(login::EXPECTED_ORG_FILE);
        fs::remove_file(&org).unwrap();
        fs::create_dir_all(org.join("x")).unwrap();
        assert!(remove(&pc.paths, &school::school_key(A), &r).is_err());
        assert!(school::load(&pc.paths.state_dir).unwrap().is_free());
        assert!(!policy_at(&pc.paths).unwrap().from_bundle);
        assert_eq!(woken(&r), 2, "once per removal, the failed one too");
    }

    /// The selected school is off the list, then the broker's file cannot name the school selected next: the removal
    /// fails, and the agent is woken all the same. Nothing else tells it that the list changed.
    #[test]
    fn a_removal_that_fails_halfway_wakes_the_agent() {
        let pc = two();
        let r = FakeRunner::new();
        let org = pc.paths.root.join(login::ORG_DIR);
        let org = org.join(login::EXPECTED_ORG_FILE);
        let _ = fs::remove_file(&org);
        fs::create_dir_all(org.join("x")).unwrap();
        assert!(remove(&pc.paths, &school::school_key(B), &r).is_err());
        assert_eq!(selected(&pc).as_deref(), Some(A));
        assert_eq!(school::load(&pc.paths.state_dir).unwrap().joined().len(), 1);
        assert_eq!(woken(&r), 1);
    }

    /// What `loginctl list-users` prints while Bob has a session.
    const BOB_IN: &str = r#"[{"uid":60001,"user":"bob@b.example"}]"#;

    fn mark_session(pc: &Pc, marker: &str) {
        let run = pc.paths.root.join(crate::user_layer::RUN_DIR);
        fs::create_dir_all(&run).unwrap();
        fs::write(run.join(crate::user_layer::ACTIVE_FILE), marker).unwrap();
    }

    fn nothing_removed(pc: &Pc) {
        assert_eq!(school::load(&pc.paths.state_dir).unwrap().joined().len(), 2);
        assert_eq!(selected(pc).as_deref(), Some(B));
        for p in [ALICE, BOB] {
            let f = pc.paths.root.join("home").join(p).join("work.txt");
            assert!(f.exists(), "{p}");
        }
    }

    /// A session is open (a locked one shows the sign-in screen too): no school is removed, its own nor another. A
    /// marker that cannot be read counts as a session.
    #[test]
    fn remove_is_refused_while_a_session_is_marked() {
        for marker in ["{}", "not json"] {
            let pc = two();
            mark_session(&pc, marker);
            let r = FakeRunner::new();
            for id in [A, B] {
                let done = remove(&pc.paths, &school::school_key(id), &r);
                nothing_removed(&pc);
                assert!(done.is_err(), "{marker}");
            }
            assert_eq!(woken(&r), 0);
        }
    }

    /// A session only logind knows of (its marker is gone), and a logind that does not answer: refused.
    #[test]
    fn remove_is_refused_while_logind_has_a_person_or_does_not_answer() {
        use crate::runner::Output;
        for answer in [Output::ok(BOB_IN), Output::fail(1, ""), Output::ok("?")] {
            let pc = two();
            let r = FakeRunner::new();
            r.respond("loginctl list-users", answer);
            let done = remove(&pc.paths, &school::school_key(B), &r);
            nothing_removed(&pc);
            assert!(done.is_err());
        }
    }

    /// For some 10 s after a sign-out is complete (the marker is gone) logind still lists the person, `closing`, without
    /// a session (measured 2026-12-31, systemd 259): nobody is signed in.
    #[test]
    fn a_person_logind_is_closing_is_not_signed_in() {
        use crate::runner::Output;
        let closing = r#"[{"uid":60001,"user":"bob@b.example","linger":false,"state":"closing"}]"#;
        let pc = two();
        let r = FakeRunner::new();
        r.respond("loginctl list-users", Output::ok(closing));
        assert!(remove(&pc.paths, &school::school_key(B), &r).unwrap());
        assert_eq!(selected(&pc).as_deref(), Some(A));
    }

    /// A session that is being opened (`pam-session` holds the marker's lock and writes it last): neither a removal
    /// nor a selection slips in before the marker.
    #[test]
    fn remove_and_select_wait_for_a_session_being_opened() {
        for op in ["remove", "select"] {
            let pc = two();
            let opening =
                crate::user_layer::switch::lock_active(&pc.paths.root, Duration::ZERO).unwrap();
            let p = pc.paths.clone();
            let t = std::thread::spawn(move || {
                let (r, key) = (FakeRunner::new(), school::school_key(A));
                match op {
                    "remove" => remove(&p, &key, &r),
                    _ => select(&p, &key, &r, Duration::from_millis(300)),
                }
            });
            std::thread::sleep(Duration::from_millis(400));
            mark_session(&pc, "{}");
            drop(opening);
            let done = t.join().unwrap();
            nothing_removed(&pc);
            assert!(done.is_err(), "{op}");
        }
    }

    /// Removing the last school leaves a free computer: no expected-org file.
    #[test]
    fn removing_the_last_school_leaves_the_computer_free() {
        let pc = two();
        let r = FakeRunner::new();
        assert!(remove(&pc.paths, &school::school_key(B), &r).unwrap());
        assert!(remove(&pc.paths, &school::school_key(A), &r).unwrap());
        assert_eq!(selected(&pc), None);
        assert!(!pc
            .paths
            .root
            .join(login::ORG_DIR)
            .join(login::EXPECTED_ORG_FILE)
            .exists());
    }
}
