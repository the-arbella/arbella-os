//! `agent school select <key>` and `agent school remove <key>`: the sign-in screen's school menu (design §6.7, §6.10;
//! plan Task 10 interface item 2), run as root by `os-school-select@<key>.service` and `os-school-remove@<key>.service`,
//! which `agent support host` starts and waits for (the host is sandboxed: it cannot write the index, the broker's file
//! or the homes). `<key>` is the school's [`school::school_key`]; a key of no joined school exits [`EXIT_NOT_JOINED`].
//!
//! - select (Join.tla Select): under the school lock, the school is selected and the broker's expected-org file names
//!   it; then the resident agent is woken and this waits, at most [`SELECT_WAIT`], until the agent has applied that
//!   school's stored package ([`APPLIED_FILE`] names it; no network needed, its downloads may follow). Refused while a
//!   session is open; fails as soon as another school is selected again.
//! - remove (RemoveFirst, RemoveSecond): [`crate::removal::remove_locally`] under the school lock, then the resident
//!   agent is woken (it drops the school's push and applies the school selected next).

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use crate::login_queue::wake_agent;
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
        if before.as_deref() != Some(id.as_str())
            && !matches!(crate::user_layer::active_marker(&paths.root), Ok(None))
        {
            bail!("somebody's session is open; its school stays selected");
        }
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
    {
        let lock = school::lock(&paths.state_dir, school::LOCK_TIMEOUT)?;
        let Some(id) = school_of_key(lock.state_dir(), key)? else {
            return Ok(false);
        };
        crate::removal::remove_locally(&lock, &paths.root, &id)?;
    }
    wake_agent(runner);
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

    /// Remove (RemoveFirst, RemoveSecond): the selected school B goes with its person's home; A is selected and the
    /// broker's file names it; A's home stays; the agent is woken.
    #[test]
    fn remove_takes_the_school_and_its_homes_only() {
        let pc = two();
        let r = FakeRunner::new();
        assert!(remove(&pc.paths, &school::school_key(B), &r).unwrap());
        let left = school::load(&pc.paths.state_dir).unwrap();
        let ids: Vec<&str> = left.joined().iter().map(|s| s.school_id.as_str()).collect();
        assert_eq!(ids, [A]);
        assert_eq!(selected(&pc).as_deref(), Some(A));
        assert!(expected_org(&pc).contains(A));
        assert!(!pc.paths.root.join("home").join(BOB).exists());
        assert!(pc
            .paths
            .root
            .join("home")
            .join(ALICE)
            .join("work.txt")
            .exists());
        assert_eq!(woken(&r), 1);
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
