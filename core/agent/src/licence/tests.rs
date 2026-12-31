//! Named after the model's actions and properties (`licence/spec/Licence.tla`) where one fits.

use super::*;
use crate::school::{self, LOCK_TIMEOUT};
use crate::system::login::{free_policy, policy_at, write_policy, LoginPolicy};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const A: &str = "00000000-0000-4000-8000-00000000000a";
const B: &str = "00000000-0000-4000-8000-00000000000b";

struct Pc {
    _t: tempfile::TempDir,
    paths: SysPaths,
}

impl Pc {
    /// Joined to `schools`, with the policy their login step wrote.
    fn joined(schools: &[&str]) -> Pc {
        let t = tempfile::tempdir().unwrap();
        let paths = SysPaths {
            root: t.path().into(),
            var_dir: t.path().join("var"),
            public_dir: t.path().join("pub"),
            state_dir: t.path().join("state"),
        };
        let pc = Pc { _t: t, paths };
        for id in schools {
            pc.join(id);
        }
        pc.policy(&LoginPolicy {
            from_bundle: true,
            user_layer: true,
            ..free_policy()
        });
        pc
    }
    fn join(&self, id: &str) {
        school::test_join(&self.paths.state_dir, &self.paths.root, id, "alice");
    }
    fn remove(&self, id: &str) {
        let lock = school::lock(&self.paths.state_dir, LOCK_TIMEOUT).unwrap();
        school::remove(&lock, &self.paths.root, id).unwrap();
    }
    fn policy(&self, p: &LoginPolicy) {
        write_policy(&self.paths, p).unwrap();
    }
    fn device(&self, id: &str) -> String {
        let s = school::load(&self.paths.state_dir).unwrap();
        s.get(id).unwrap().credential.device_id.clone()
    }
    fn answer(&self, id: &str, l: Licence) {
        take_answer(&self.paths, &self.device(id), l, LOCK_TIMEOUT).unwrap();
    }
    fn file(&self) -> PathBuf {
        self.paths.state_dir.join(LICENCE_FILE)
    }
    fn cleans(&self) -> bool {
        policy_at(&self.paths).unwrap().from_bundle
    }
    fn stops(&self) -> bool {
        let lock = school::lock(&self.paths.state_dir, LOCK_TIMEOUT).unwrap();
        stops_cleanup(&lock, &school::load(lock.state_dir()).unwrap())
    }
}

#[test]
fn an_ended_answer_stops_the_cleanup_and_an_ok_starts_it_again() {
    let pc = Pc::joined(&[A]);
    assert!(!pc.stops(), "no answer yet");
    pc.answer(A, Licence::Ended);
    assert!(!pc.cleans() && pc.stops());
    let mode = std::fs::metadata(pc.file()).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o600);
    pc.answer(A, Licence::Ok);
    assert!(pc.cleans() && !pc.stops());
}

/// EndedStops with two schools: an `ok` of one does not speak for the other.
#[test]
fn one_ended_school_of_two_is_enough() {
    let pc = Pc::joined(&[A, B]);
    pc.answer(A, Licence::Ended);
    pc.answer(B, Licence::Ok);
    assert!(!pc.cleans() && pc.stops());
    // The ended one goes: whoever asks next hears so
    pc.remove(A);
    assert!(!pc.stops());
    pc.answer(B, Licence::Ok);
    assert!(pc.cleans());
}

/// Rejoined: the answer belongs to the credential, not to the school.
#[test]
fn a_school_joined_again_starts_clean() {
    let pc = Pc::joined(&[A]);
    let old = pc.device(A);
    pc.answer(A, Licence::Ended);
    pc.remove(A);
    pc.join(A);
    assert!(!pc.stops());
    // The late answer to the old credential says nothing about the new one
    take_answer(&pc.paths, &old, Licence::Ended, LOCK_TIMEOUT).unwrap();
    assert!(!pc.stops());
}

/// Every answer writes the policy, also one that changes nothing: the write before it may have failed.
#[test]
fn an_unchanged_answer_writes_the_policy_again() {
    let pc = Pc::joined(&[A]);
    pc.answer(A, Licence::Ended);
    let on = LoginPolicy {
        from_bundle: true,
        user_layer: true,
        ..free_policy()
    };
    pc.policy(&on);
    pc.answer(A, Licence::Ended);
    assert!(!pc.cleans());
}

#[test]
fn a_damaged_file_counts_every_school_as_ended_until_it_answers() {
    for damaged in ["{not json", "{}", r#"{"ended":null}"#] {
        let pc = Pc::joined(&[A, B]);
        std::fs::write(pc.file(), damaged).unwrap();
        assert!(pc.stops(), "{damaged}");
        // The first answer after it must not open the cleanup for the other school
        pc.answer(A, Licence::Ok);
        assert!(!pc.cleans() && pc.stops(), "{damaged}");
        pc.answer(B, Licence::Ok);
        assert!(pc.cleans() && !pc.stops(), "{damaged}");
    }
}

#[test]
fn a_file_of_a_newer_agent_is_read() {
    let pc = Pc::joined(&[A]);
    let text = format!(r#"{{"ended":["{}"],"later":{{"x":1}}}}"#, pc.device(A));
    std::fs::write(pc.file(), text).unwrap();
    assert!(pc.stops());
    std::fs::write(pc.file(), r#"{"ended":[],"later":{"x":1}}"#).unwrap();
    assert!(!pc.stops());
}

/// FullDisk: the file cannot be written; the policy still goes by the answer.
#[test]
fn an_answer_that_cannot_be_stored_still_stops_the_cleanup() {
    let pc = Pc::joined(&[A]);
    // The file's place is taken by a directory that is not empty: the write fails
    std::fs::create_dir_all(pc.file().join("x")).unwrap();
    pc.answer(A, Licence::Ended);
    assert!(!pc.cleans());
}

/// SettingsStay: an answer changes `from_bundle` and nothing else, and a free computer's policy stays a free one's.
#[test]
fn an_answer_changes_only_from_bundle() {
    let pc = Pc::joined(&[A]);
    let kiosk: LoginPolicy = serde_json::from_str(
        r#"{"from_bundle":true,"user_layer":true,"kiosk_users":[{"user":"kiosk-x","name":"X"}]}"#,
    )
    .unwrap();
    assert_eq!(kiosk.kiosk_users.len(), 1);
    pc.policy(&kiosk);
    pc.answer(A, Licence::Ended);
    let want = LoginPolicy {
        from_bundle: false,
        ..kiosk
    };
    assert_eq!(policy_at(&pc.paths), Some(want));

    let pc = Pc::joined(&[A]);
    pc.policy(&free_policy());
    pc.answer(A, Licence::Ok);
    assert_eq!(policy_at(&pc.paths), Some(free_policy()));
}

/// No policy yet, or a damaged one: that is the login step's to write.
#[test]
fn a_missing_policy_is_left_to_the_login_step() {
    let pc = Pc::joined(&[A]);
    let p = pc.paths.var_dir.join("login/policy.json");
    std::fs::remove_file(&p).unwrap();
    pc.answer(A, Licence::Ended);
    assert!(!p.exists());
    assert!(pc.stops());
}

/// The list of schools is damaged while the agent runs: nobody can say whose answer this is, so the cleanup stops,
/// whatever the answer says.
#[test]
fn an_answer_stops_the_cleanup_when_the_list_of_schools_cannot_be_read() {
    for l in [Licence::Ended, Licence::Ok] {
        let pc = Pc::joined(&[A]);
        let dev = pc.device(A);
        let index = pc.paths.state_dir.join(school::SCHOOLS_FILE);
        assert!(index.exists());
        std::fs::write(index, "{not json").unwrap();
        assert!(take_answer(&pc.paths, &dev, l, LOCK_TIMEOUT).is_err());
        assert!(!pc.cleans(), "{l:?}");
    }
}

#[test]
fn an_answer_waits_for_the_school_lock_only_so_long() {
    let pc = Pc::joined(&[A]);
    let dev = pc.device(A);
    let _held = school::lock(&pc.paths.state_dir, LOCK_TIMEOUT).unwrap();
    let wait = Duration::from_millis(50);
    assert!(take_answer(&pc.paths, &dev, Licence::Ended, wait).is_err());
    assert!(!pc.file().exists());
}

/// OnOnlyWithASchool, also when the removal could not stop the cleanup itself (`school_cmd::remove`).
#[test]
fn a_computer_without_a_school_does_not_clean() {
    let pc = Pc::joined(&[A]);
    pc.remove(A);
    assert!(pc.stops());
}
