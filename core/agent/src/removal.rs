//! Removing one school from this computer (design §6.7; Join.tla RemoveFirst, RemoveSecond): the sign-in screen's
//! Remove and a remote reset from a school that is not the computer's only one (orchestrator's call, 2026-12-19).
//!
//! Under the school lock: the index without the school ([`school::remove`]: its record with the credential and keys,
//! its packages and logo; the earliest joined school left is selected), then the broker's expected-org file for that
//! selection (none when the computer is free), then the home folders of the school's people: moved into the trash
//! directory and emptied there ([`crate::homes::trash`]). The other schools are untouched. The platform is not told.

use std::path::Path;

use anyhow::{Context, Result};

use crate::homes::trash;
use crate::school::{self, Lock};
use crate::system::login;

/// Removes `school_id` (see the module docs). `false`: the school is not joined, nothing changed.
pub fn remove_locally(lock: &Lock, root: &Path, school_id: &str) -> Result<bool> {
    let Some(removed) = school::remove(lock, root, school_id)? else {
        return Ok(false);
    };
    match school::load(lock.state_dir())?.selected() {
        Some(s) => {
            login::write_expected_org(root, &s.school_id)?;
        }
        None => {
            login::remove_expected_org(root)?;
        }
    }
    remove_homes(root, &removed.people)?;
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
