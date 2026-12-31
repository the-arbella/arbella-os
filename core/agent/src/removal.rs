//! Removing one school from this computer (design §6.7; Join.tla RemoveFirst, RemoveSecond): the sign-in screen's
//! Remove and a remote reset from a school that is not the computer's only one (orchestrator's call, 2026-12-19).
//!
//! Refused while somebody is signed in ([`nobody_signed_in`]): a locked session shows the sign-in screen too, and its
//! person would go on without their school; a remote reset would take the home folder from under them.
//!
//! Under the school lock: the index without the school ([`school::remove`]: its record with the credential and keys,
//! its packages and logo; the earliest joined school left is selected), then the broker's expected-org file for that
//! selection (none when the computer is free). What happens to the home folders of the school's people is the caller's
//! choice ([`Homes`], owner, 2026-12-31): the sign-in screen's Remove leaves them, a remote reset moves them into the
//! trash directory and empties it ([`crate::homes::trash`]). The other schools are untouched. The platform is not told.

use std::os::fd::OwnedFd;
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::homes::trash;
use crate::runner::Runner;
use crate::school::{self, Lock};
use crate::system::{login, sessions};
use crate::user_layer::switch;

/// Nobody's session is open, being opened or being closed, a locked one and the guest's included; what cannot be read
/// is a session. A person logind lists as `closing` has none left; while the sign-out is still under way the marker is
/// there. It stays so while the returned lock is held: a sign-in reads the schools and writes the marker under it
/// ([`switch::on_open`]). It is taken after the school lock, never before it, and not for long: a sign-in waits 2 s.
///
/// logind is asked first: a session that opens after its answer has the marker. An exam app's account never has one, so
/// its session is seen once logind has it, and not in the moment before; its home is in memory and no school's.
pub fn nobody_signed_in(root: &Path, runner: &dyn Runner) -> Result<OwnedFd> {
    let users = sessions::parse_users(&sessions::list_users(runner)?)?;
    if users
        .iter()
        .any(|u| sessions::is_person(u) && u.state != "closing")
    {
        bail!("somebody is signed in");
    }
    let lock = switch::lock_active(root, switch::LOCK_WAIT)?;
    if switch::marker_present(root) {
        bail!("somebody's session is open");
    }
    Ok(lock)
}

/// What a removal does with the home folders of the school's people.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Homes {
    /// The sign-in screen's Remove: they stay, each its person's, for when the school is joined again.
    Keep,
    /// A remote reset: they go. Only those of the people on the school's list now: whom an earlier removal with
    /// [`Homes::Keep`] left, and who has not signed in to the school since, keeps their home folder.
    Delete,
}

/// Removes `school_id` (see the module docs). `false`: the school is not joined, nothing changed.
pub fn remove_locally(
    lock: &Lock,
    root: &Path,
    school_id: &str,
    homes: Homes,
    runner: &dyn Runner,
) -> Result<bool> {
    // Until the index is without the school: from then on its people's sign-ins are refused, or wait for the school lock
    let sessions = nobody_signed_in(root, runner)?;
    let Some(removed) = school::remove(lock, root, school_id)? else {
        return Ok(false);
    };
    drop(sessions);
    match school::load(lock.state_dir())?.selected() {
        Some(s) => {
            login::write_expected_org(root, &s.school_id)?;
        }
        None => {
            login::remove_expected_org(root)?;
        }
    }
    if homes == Homes::Delete {
        remove_homes(root, &removed.people)?;
    }
    Ok(true)
}

/// Moves the home folders of `people` (under `<root>/home`, named by the login) into the trash and empties it. A
/// person without a home folder is skipped. Logs carry counts only, never names.
fn remove_homes(root: &Path, people: &[String]) -> Result<()> {
    let present: Vec<&String> = people
        .iter()
        .filter(|p| root.join("home").join(p).symlink_metadata().is_ok())
        .collect();
    if present.is_empty() {
        return Ok(());
    }
    let home = crate::safefs::open_dir(root, Path::new("home"), false)?;
    let bin =
        trash::open_trash(&home, true)?.context("the trash directory could not be created")?;
    let mut moved = 0;
    for p in present {
        match trash::to_trash_entry(&home, &bin, p) {
            Ok(_) => moved += 1,
            Err(e) => log::warn!("removing a school: a home folder was not moved: {e:#}"),
        }
    }
    let r = trash::empty_trash(&bin, &trash::Boundary::of(&home)?);
    log::info!(
        "removing a school: {moved} home folders moved to the trash; {} entries removed, {} left",
        r.removed,
        r.left()
    );
    Ok(())
}
