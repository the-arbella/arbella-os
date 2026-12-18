//! Merging a new extension while the computer runs (spec §4.3 last paragraph, §4.5): the first install of Chrome, of a .deb
//! app or of the shared dependencies. Replacing and removing an installed extension is never done while running; it waits
//! for the next start ([`super::apply_waiting`]). Every function here holds [`super::MERGE_LOCK`] from the first change in
//! the extension directory until the merge (and its rollback) is done.
//!
//! A tree moved back after a failed merge may still be the merged layer until a refresh succeeds, so it is deleted only
//! after one did; failing that it stays in the staging directory and is installed at the next start.

use std::os::fd::OwnedFd;

use anyhow::Result;

use super::boot::move_tree;
use super::{lock_merge, refresh_cmd, MERGE_LOCK_TIMEOUT};
use crate::runner::{run_ok, Runner};
use crate::safefs;

fn refresh(runner: &dyn Runner) -> Result<()> {
    run_ok(runner, refresh_cmd()).map(drop)
}

/// Moves the complete `<staged>/<name>` to the missing `<ext_dir>/<name>` (a rename) and re-merges. When the merge fails,
/// moves it back and merges again (the failed one may already have unmounted something); only if that succeeds is it
/// removed. Returns the merge error as is (callers add their own context).
pub fn swap_in(runner: &dyn Runner, ext_dir: &OwnedFd, staged: &OwnedFd, name: &str) -> Result<()> {
    swap_in_all(runner, ext_dir, staged, &[name])
}

/// [`swap_in`] for several extensions as one change: every one is put in place, then **one** refresh; when it fails all of
/// them are moved back and merged again. So the .deb apps' shared dependencies and the apps resolved with them are merged
/// together or not at all. A `<name>` that exists is an error and nothing is moved.
pub fn swap_in_all(
    runner: &dyn Runner,
    ext_dir: &OwnedFd,
    staged: &OwnedFd,
    names: &[&str],
) -> Result<()> {
    let _lock = lock_merge(MERGE_LOCK_TIMEOUT)?;
    // Look at every name before moving anything, so one that cannot be used leaves all of them as they were.
    for name in names {
        if safefs::open_child_dir(staged, name)?.is_none() {
            anyhow::bail!("{name} is not waiting in the staging directory");
        }
        if safefs::open_child_dir(ext_dir, name)?.is_some() {
            anyhow::bail!("{name} is installed; a new version waits for the next start");
        }
    }
    // Best effort over all of them; the first error is returned, every one is logged.
    let back = |done: &[&str]| -> Result<()> {
        let mut first_err = None;
        for name in done.iter().rev() {
            if let Err(e) = move_tree(ext_dir, name, staged, name) {
                log::warn!("sysext: moving {name} back failed: {e:#}");
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    };
    let mut done: Vec<&str> = vec![];
    for name in names {
        if let Err(e) = move_tree(staged, name, ext_dir, name) {
            // nothing refreshed yet: putting back what was moved is enough
            if let Err(b) = back(&done) {
                log::warn!(
                    "sysext: putting the extensions back after a failed move also failed: {b:#}"
                );
            }
            return Err(e);
        }
        done.push(name);
    }
    let all = names.join(", ");
    if let Err(e) = refresh(runner) {
        match back(&done) {
            Err(b) => log::warn!(
                "sysext: merging the new {all} failed and moving back also failed: {b:#}"
            ),
            Ok(()) => match refresh(runner) {
                Ok(()) => {
                    for name in names {
                        let _ = safefs::remove_tree_at(staged, name);
                    }
                }
                Err(r) => log::warn!(
                    "sysext: re-merging after moving {all} back also failed (they are installed at the next start): {r:#}"
                ),
            },
        }
        return Err(e);
    }
    Ok(())
}
