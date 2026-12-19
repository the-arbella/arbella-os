//! The switch at start (design §6.9): every extension tree that waits in the staging directory takes the place of the
//! installed one, and every extension marked for removal is deleted, before `systemd-sysext.service` merges anything.
//!
//! A waiting tree is kept in [`STAGED_DIR`], outside every systemd-sysext search path (so whatever sysext does with a stray
//! directory cannot matter) but on the same file system as `/var/lib/extensions`, so moving it in is a rename. Nothing is
//! merged yet when this runs, so there is no refresh, no merge lock and no tree in use; a plain function over the two
//! directories (`agent sysext-swap`, `os-sysext-swap.service`).
//!
//! The same function also serves the services that run while the computer is up (`agent sysext-swap --first-installs`,
//! `os-sysext-first-install.service`): they are sandboxed and cannot rename into `/var/lib/extensions`, so a first install
//! is moved in by that unit. In that mode it moves in only the complete waiting trees whose name is absent (a present one
//! waits for the next start; one built for another image, which is not merged, is replaced), ignores the removal list and
//! leaves incomplete trees alone (a builder may be writing one), then refreshes once ([`super::swap_in_all`]).
//!
//! **Why this order.** One swap is three renames: `<ext>/<name>` -> `<ext>/<name>.old`, `<staged>/<name>` ->
//! `<ext>/<name>`, delete `<name>.old`. A power cut after any of them leaves a state that says what to do, and `.old`
//! never survives a start (it would sit in the search path):
//!
//! - `<name>.old` and `<name>`: the swap was done; delete `<name>.old`.
//! - `<name>.old`, a staged `<name>` and no `<name>`: cut between the two renames; finish it.
//! - `<name>.old` alone: cut with nothing to take its place; the old tree is put back.
//! - a staged `<name>` alone: a waiting tree; swapped in when it is complete (it holds [`READY_MARKER`], written last by
//!   the builder) and deleted otherwise, leaving the installed one as it is.
//!
//! An exchange (`RENAME_EXCHANGE`) followed by deleting the staged copy would not do: cut in between, the staged copy is
//! the *old* version and the next start would swap it back in.

use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::path::Path;

use anyhow::{Context, Result};

use crate::runner::Runner;

use crate::safefs;

/// The file a builder writes into a tree as its last step; a `<name>.new` without it is not complete.
pub const READY_MARKER: &str = ".os-version";
/// The names (one per line) of the extensions to delete at the next start; a file in the staging directory.
pub const REMOVE_LIST: &str = ".remove";
/// Where waiting trees are kept (`<STAGED_DIR>/<name>`); created by tmpfiles, 0700 root.
pub const STAGED_DIR: &str = "/var/lib/arbella-os/sysext-staged";

/// What a call does (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// While the computer starts, before systemd-sysext merges: everything.
    Boot,
    /// While the computer runs: only first installs.
    FirstInstalls,
}

/// What one start did, by extension name.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    pub swapped: Vec<String>,
    pub removed: Vec<String>,
    /// Waiting trees that were not complete and were deleted.
    pub discarded: Vec<String>,
}

/// The `SYSEXT_LEVEL` of `<dir>/<name>` (its extension-release file), if it has one.
fn level_of(dir: &OwnedFd, name: &str) -> Result<Option<String>> {
    let Some(tree) = safefs::open_child_dir(dir, name)? else {
        return Ok(None);
    };
    let Some(rel) =
        safefs::open_dir_at(&tree, Path::new("usr/lib/extension-release.d"), false).ok()
    else {
        return Ok(None);
    };
    Ok(
        safefs::read_at(&rel, &format!("extension-release.{name}"))?.and_then(|b| {
            String::from_utf8_lossy(&b).lines().find_map(|l| {
                l.strip_prefix("SYSEXT_LEVEL=")
                    .map(|v| v.trim().to_string())
            })
        }),
    )
}

/// Is the installed `<name>` built for another image than the waiting one (both name a level and they differ)? Such a tree
/// is not merged at all.
fn other_image(ext: &OwnedFd, staged: &OwnedFd, name: &str) -> Result<bool> {
    Ok(match (level_of(ext, name)?, level_of(staged, name)?) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    })
}

/// A name the removal list may hold: one plain directory name, nothing hidden, no path.
fn valid_name(n: &str) -> bool {
    !n.is_empty() && !n.starts_with('.') && !n.contains('/') && !n.contains('\0')
}

/// The extension names marked for removal (invalid lines are ignored); `staged` is the staging directory.
pub fn removals(staged: &OwnedFd) -> Result<BTreeSet<String>> {
    Ok(safefs::read_at(staged, REMOVE_LIST)?
        .map(|b| {
            String::from_utf8_lossy(&b)
                .lines()
                .map(str::trim)
                .filter(|n| valid_name(n))
                .map(String::from)
                .collect()
        })
        .unwrap_or_default())
}

/// Marks `name` for removal at the next start.
pub fn queue_removal(staged: &OwnedFd, name: &str) -> Result<()> {
    let mut all = removals(staged)?;
    if all.insert(name.to_string()) {
        write_removals(staged, &all)?;
    }
    Ok(())
}

/// Takes `name` off the removal list (the app is wanted again before the restart).
pub fn cancel_removal(staged: &OwnedFd, name: &str) -> Result<()> {
    let mut all = removals(staged)?;
    if all.remove(name) {
        write_removals(staged, &all)?;
    }
    Ok(())
}

fn write_removals(staged: &OwnedFd, all: &BTreeSet<String>) -> Result<()> {
    if all.is_empty() {
        return safefs::remove_at(staged, REMOVE_LIST);
    }
    let text: String = all.iter().map(|n| format!("{n}\n")).collect();
    safefs::write_at(staged, REMOVE_LIST, text.as_bytes(), 0o600).map(drop)
}

fn is_ready(dir: &OwnedFd, name: &str) -> Result<bool> {
    Ok(match safefs::open_child_dir(dir, name)? {
        Some(d) => safefs::read_at(&d, READY_MARKER)?.is_some(),
        None => false,
    })
}

fn exists(dir: &OwnedFd, name: &str) -> Result<bool> {
    Ok(safefs::open_child_dir(dir, name)?.is_some())
}

/// Renames `<from_dir>/<from>` to `<to_dir>/<to>` (one file system) and makes both directories durable.
pub(crate) fn move_tree(from_dir: &OwnedFd, from: &str, to_dir: &OwnedFd, to: &str) -> Result<()> {
    rustix::fs::renameat(from_dir, from, to_dir, to)
        .map_err(std::io::Error::from)
        .with_context(|| format!("moving {from} to {to}"))?;
    for d in [from_dir, to_dir] {
        rustix::fs::fsync(d)
            .map_err(std::io::Error::from)
            .context("fsync of the directory")?;
    }
    Ok(())
}

/// Does what the module docs say, on `ext_dir` (`/var/lib/extensions`) and `staged_dir` ([`STAGED_DIR`]). A missing
/// extension directory is nothing waiting. A step that fails stops the start and is returned; the next start picks up from the leftovers.
pub fn apply_waiting(
    ext_dir: &Path,
    staged_dir: &Path,
    mode: Mode,
    runner: &dyn Runner,
) -> Result<Applied> {
    let mut done = Applied::default();
    if !ext_dir.is_dir() {
        return Ok(done);
    }
    let ext = safefs::open_abs_dir(ext_dir, false)?;
    // tmpfiles makes it at every boot; made here too when this runs before it
    let staged = safefs::open_abs_dir(staged_dir, true)?;
    safefs::set_mode(&staged, 0o700)?;
    if mode == Mode::FirstInstalls {
        let mut names = vec![];
        for name in safefs::list_at(&staged)? {
            if name.starts_with('.') || !is_ready(&staged, &name)? {
                continue;
            }
            if exists(&ext, &name)? {
                if !other_image(&ext, &staged, &name)? {
                    continue;
                }
                // built for another image: not merged, nothing runs from it; the new one takes its place
                safefs::remove_tree_at(&ext, &name)?;
            }
            names.push(name);
        }
        if !names.is_empty() {
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            super::swap_in_all(runner, &ext, &staged, &refs)?;
            done.swapped = names;
        }
        return Ok(done);
    }

    // 1. removals, with whatever a swap left of them
    let marked = removals(&staged)?;
    for name in &marked {
        for n in [name.clone(), format!("{name}.old")] {
            safefs::remove_tree_at(&ext, &n)?;
        }
        safefs::remove_tree_at(&staged, name)?;
        done.removed.push(name.clone());
    }
    safefs::remove_at(&staged, REMOVE_LIST)?;

    // 2. every waiting tree and every `.old`
    let mut names = BTreeSet::new();
    for n in safefs::list_at(&ext)? {
        if let Some(b) = n.strip_suffix(".old") {
            if !b.starts_with('.') {
                names.insert(b.to_string());
            }
        }
    }
    for n in safefs::list_at(&staged)? {
        if !n.starts_with('.') {
            names.insert(n);
        }
    }
    for name in names {
        let old = format!("{name}.old");
        let mut waiting = exists(&staged, &name)?;
        if waiting && !is_ready(&staged, &name)? {
            log::warn!("sysext: the waiting {name} is not complete; deleting it and keeping the installed one");
            safefs::remove_tree_at(&staged, &name)?;
            done.discarded.push(name.clone());
            waiting = false;
        }
        if exists(&ext, &old)? {
            if exists(&ext, &name)? {
                // the swap was done; only the old tree is left
                safefs::remove_tree_at(&ext, &old)?;
            } else if !waiting {
                // cut with nothing to take its place
                safefs::rename_at(&ext, &old, &name)?;
            }
            // else: cut between the two renames; the swap below finishes it
        }
        if waiting {
            if exists(&ext, &name)? {
                safefs::rename_at(&ext, &name, &old)?;
            }
            move_tree(&staged, &name, &ext, &name)?;
            safefs::remove_tree_at(&ext, &old)?;
            log::info!("sysext: {name} is now the version that was waiting");
            done.swapped.push(name);
        }
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::runner::FakeRunner;

    /// `/var/lib/extensions` and the staging directory, side by side on one file system.
    struct Lay {
        _t: tempfile::TempDir,
        ext: PathBuf,
        staged: PathBuf,
    }

    fn lay() -> Lay {
        let t = tempfile::tempdir().unwrap();
        let (ext, staged) = (t.path().join("ext"), t.path().join("staged"));
        fs::create_dir(&ext).unwrap();
        fs::create_dir(&staged).unwrap();
        Lay { _t: t, ext, staged }
    }

    impl Lay {
        fn run(&self) -> Applied {
            apply_waiting(&self.ext, &self.staged, Mode::Boot, &FakeRunner::new()).unwrap()
        }
    }

    fn tree(root: &Path, name: &str, what: &str, ready: bool) {
        fs::create_dir_all(root.join(name).join("opt")).unwrap();
        fs::write(root.join(name).join("opt/what"), what).unwrap();
        if ready {
            fs::write(root.join(name).join(READY_MARKER), what).unwrap();
        }
    }

    fn what(root: &Path, name: &str) -> String {
        fs::read_to_string(root.join(name).join("opt/what")).unwrap()
    }

    fn names(root: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn nothing_waiting_changes_nothing() {
        let l = lay();
        tree(&l.ext, "google-chrome", "old", true);
        assert_eq!(l.run(), Applied::default());
        assert_eq!(names(&l.ext), vec!["google-chrome"]);
        assert_eq!(what(&l.ext, "google-chrome"), "old");
    }

    #[test]
    fn missing_directories_are_nothing_waiting() {
        let t = tempfile::tempdir().unwrap();
        let none = t.path().join("absent");
        assert_eq!(
            apply_waiting(
                &none,
                &t.path().join("staged"),
                Mode::Boot,
                &FakeRunner::new()
            )
            .unwrap(),
            Applied::default()
        );
        assert!(!none.exists());
    }

    #[test]
    fn the_staging_directory_is_made_private_when_missing() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let (ext, staged) = (t.path().join("ext"), t.path().join("staged"));
        fs::create_dir(&ext).unwrap();
        apply_waiting(&ext, &staged, Mode::Boot, &FakeRunner::new()).unwrap();
        assert_eq!(
            fs::metadata(&staged).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn a_waiting_tree_replaces_the_installed_one() {
        let l = lay();
        tree(&l.ext, "google-chrome", "old", true);
        tree(&l.staged, "google-chrome", "new", true);
        tree(&l.ext, "app-x", "keep", true);
        let a = l.run();
        assert_eq!(a.swapped, vec!["google-chrome"]);
        assert_eq!(names(&l.ext), vec!["app-x", "google-chrome"]);
        assert!(names(&l.staged).is_empty());
        assert_eq!(what(&l.ext, "google-chrome"), "new");
        assert_eq!(what(&l.ext, "app-x"), "keep");
    }

    #[test]
    fn a_waiting_tree_without_an_installed_one_is_a_first_install() {
        let l = lay();
        tree(&l.staged, "app-x", "new", true);
        assert_eq!(l.run().swapped, vec!["app-x"]);
        assert_eq!(names(&l.ext), vec!["app-x"]);
    }

    #[test]
    fn every_waiting_tree_is_swapped() {
        let l = lay();
        for n in ["app-a", "app-deps", "google-chrome"] {
            tree(&l.ext, n, "old", true);
            tree(&l.staged, n, "new", true);
        }
        let a = l.run();
        assert_eq!(a.swapped, vec!["app-a", "app-deps", "google-chrome"]);
        assert_eq!(names(&l.ext), vec!["app-a", "app-deps", "google-chrome"]);
        assert_eq!(what(&l.ext, "app-deps"), "new");
    }

    #[test]
    fn an_incomplete_waiting_tree_leaves_the_installed_one() {
        let l = lay();
        tree(&l.ext, "google-chrome", "old", true);
        tree(&l.staged, "google-chrome", "half", false);
        let a = l.run();
        assert_eq!(a.swapped, Vec::<String>::new());
        assert_eq!(a.discarded, vec!["google-chrome"]);
        assert_eq!(names(&l.ext), vec!["google-chrome"]);
        assert!(names(&l.staged).is_empty());
        assert_eq!(what(&l.ext, "google-chrome"), "old");
    }

    #[test]
    fn cut_after_both_renames_deletes_the_old_tree() {
        let l = lay();
        tree(&l.ext, "google-chrome", "new", true);
        tree(&l.ext, "google-chrome.old", "old", true);
        l.run();
        assert_eq!(names(&l.ext), vec!["google-chrome"]);
        assert_eq!(what(&l.ext, "google-chrome"), "new");
    }

    #[test]
    fn cut_between_the_renames_finishes_the_swap() {
        let l = lay();
        tree(&l.ext, "google-chrome.old", "old", true);
        tree(&l.staged, "google-chrome", "new", true);
        assert_eq!(l.run().swapped, vec!["google-chrome"]);
        assert_eq!(names(&l.ext), vec!["google-chrome"]);
        assert!(names(&l.staged).is_empty());
        assert_eq!(what(&l.ext, "google-chrome"), "new");
    }

    #[test]
    fn cut_before_the_first_rename_swaps_normally() {
        let l = lay();
        tree(&l.ext, "google-chrome", "old", true);
        tree(&l.staged, "google-chrome", "new", true);
        // nothing moved yet: this is the plain case, and a second start after it changes nothing
        l.run();
        assert_eq!(l.run(), Applied::default());
        assert_eq!(what(&l.ext, "google-chrome"), "new");
    }

    #[test]
    fn cut_between_the_renames_with_an_incomplete_waiting_tree_puts_the_old_one_back() {
        let l = lay();
        tree(&l.ext, "google-chrome.old", "old", true);
        tree(&l.staged, "google-chrome", "half", false);
        l.run();
        assert_eq!(names(&l.ext), vec!["google-chrome"]);
        assert_eq!(what(&l.ext, "google-chrome"), "old");
        assert!(names(&l.staged).is_empty());
    }

    #[test]
    fn an_old_tree_alone_is_put_back() {
        let l = lay();
        tree(&l.ext, "google-chrome.old", "old", true);
        l.run();
        assert_eq!(names(&l.ext), vec!["google-chrome"]);
        assert_eq!(what(&l.ext, "google-chrome"), "old");
    }

    #[test]
    fn marked_extensions_are_removed_with_their_leftovers_and_the_list_goes() {
        let l = lay();
        tree(&l.ext, "app-x", "old", true);
        tree(&l.ext, "app-x.old", "older", true);
        tree(&l.ext, "app-deps", "deps", true);
        tree(&l.ext, "app-y", "y", true);
        tree(&l.staged, "app-x", "waiting", true);
        fs::write(l.staged.join(REMOVE_LIST), "app-x\napp-deps\n").unwrap();
        let a = l.run();
        assert_eq!(a.removed, vec!["app-deps", "app-x"]);
        assert_eq!(names(&l.ext), vec!["app-y"]);
        assert!(names(&l.staged).is_empty());
    }

    #[test]
    fn the_removal_list_never_reaches_outside_the_directory() {
        let l = lay();
        let victim = l.ext.parent().unwrap().join("victim");
        tree(l.ext.parent().unwrap(), "victim", "v", true);
        tree(&l.ext, "app-y", "y", true);
        fs::write(
            l.staged.join(REMOVE_LIST),
            "../ext/../victim\n../victim\n/etc\n.\n\n.hidden\napp-y\n",
        )
        .unwrap();
        let a = l.run();
        assert_eq!(a.removed, vec!["app-y"]);
        assert!(victim.exists());
        assert!(names(&l.ext).is_empty());
    }

    #[test]
    fn removals_are_listed_and_cancelled_in_the_staging_directory() {
        let l = lay();
        let st = safefs::open_abs_dir(&l.staged, false).unwrap();
        queue_removal(&st, "app-x").unwrap();
        queue_removal(&st, "app-x").unwrap();
        queue_removal(&st, "app-deps").unwrap();
        assert_eq!(
            fs::read_to_string(l.staged.join(REMOVE_LIST)).unwrap(),
            "app-deps\napp-x\n"
        );
        cancel_removal(&st, "app-x").unwrap();
        cancel_removal(&st, "app-deps").unwrap();
        assert!(!l.staged.join(REMOVE_LIST).exists());
    }

    const REFRESH: &str = "systemctl reload-or-restart systemd-sysext.service";

    impl Lay {
        fn first(&self, r: &FakeRunner) -> Applied {
            apply_waiting(&self.ext, &self.staged, Mode::FirstInstalls, r).unwrap()
        }
    }

    fn release(root: &Path, name: &str, level: &str) {
        let d = root.join(name).join("usr/lib/extension-release.d");
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join(format!("extension-release.{name}")),
            format!("ID=ubuntu\nSYSEXT_LEVEL={level}\nSYSEXT_SCOPE=system\n"),
        )
        .unwrap();
    }

    #[test]
    fn first_installs_move_an_absent_name_in_and_refresh_once() {
        let l = lay();
        tree(&l.staged, "app-x", "new", true);
        tree(&l.staged, "app-y", "newer", true);
        let r = FakeRunner::new();
        let a = l.first(&r);
        assert_eq!(a.swapped, vec!["app-x", "app-y"]);
        assert_eq!(names(&l.ext), vec!["app-x", "app-y"]);
        assert!(names(&l.staged).is_empty());
        assert_eq!(r.calls(), vec![REFRESH]);
    }

    #[test]
    fn first_installs_leave_a_present_name_for_the_next_start() {
        let l = lay();
        tree(&l.ext, "google-chrome", "old", true);
        tree(&l.staged, "google-chrome", "new", true);
        let r = FakeRunner::new();
        assert_eq!(l.first(&r), Applied::default());
        assert_eq!(what(&l.ext, "google-chrome"), "old");
        assert_eq!(what(&l.staged, "google-chrome"), "new");
        assert!(r.calls().is_empty(), "nothing moved: no refresh");
        // and the next start swaps it
        assert_eq!(l.run().swapped, vec!["google-chrome"]);
    }

    #[test]
    fn first_installs_ignore_the_removal_list_and_incomplete_trees() {
        let l = lay();
        tree(&l.ext, "app-x", "installed", true);
        fs::write(l.staged.join(REMOVE_LIST), "app-x\n").unwrap();
        tree(&l.staged, "app-half", "half", false);
        tree(&l.staged, "app-z", "z", true);
        let r = FakeRunner::new();
        assert_eq!(l.first(&r).swapped, vec!["app-z"]);
        assert_eq!(names(&l.ext), vec!["app-x", "app-z"]);
        assert_eq!(
            what(&l.staged, "app-half"),
            "half",
            "a builder may be writing it"
        );
        assert!(l.staged.join(REMOVE_LIST).exists());
    }

    #[test]
    fn first_installs_replace_a_tree_built_for_another_image() {
        let l = lay();
        tree(&l.ext, "app-x", "stale", true);
        release(&l.ext, "app-x", "1.0");
        tree(&l.staged, "app-x", "fresh", true);
        release(&l.staged, "app-x", "1.1");
        tree(&l.ext, "app-y", "same level", true);
        release(&l.ext, "app-y", "1.1");
        tree(&l.staged, "app-y", "waits", true);
        release(&l.staged, "app-y", "1.1");
        let r = FakeRunner::new();
        assert_eq!(l.first(&r).swapped, vec!["app-x"]);
        assert_eq!(what(&l.ext, "app-x"), "fresh");
        assert_eq!(what(&l.ext, "app-y"), "same level");
        assert_eq!(what(&l.staged, "app-y"), "waits");
    }

    #[test]
    fn first_installs_that_fail_to_merge_are_moved_back() {
        let l = lay();
        tree(&l.staged, "app-x", "new", true);
        let r = FakeRunner::new();
        r.respond(REFRESH, crate::runner::Output::fail(1, "boom"));
        assert!(apply_waiting(&l.ext, &l.staged, Mode::FirstInstalls, &r).is_err());
        assert!(names(&l.ext).is_empty());
        assert_eq!(r.calls(), vec![REFRESH, REFRESH]);
    }
}
