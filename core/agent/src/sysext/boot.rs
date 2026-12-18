//! The switch at start (design §6.9): every extension tree that waits as `<name>.new` in `/var/lib/extensions` takes the
//! place of `<name>`, and every extension marked for removal is deleted, before `systemd-sysext.service` merges anything.
//!
//! Nothing is merged yet when this runs, so there is no refresh, no merge lock and no tree in use; a plain function over
//! the extension directory (`agent sysext-swap`, `os-sysext-swap.service`).
//!
//! The order of one swap is: `<name>` -> `<name>.old`, `<name>.new` -> `<name>`, delete `<name>.old`. Cut at any point,
//! the leftovers mean one thing each:
//!
//! - `<name>.old` and `<name>`: the swap is done; delete `<name>.old`.
//! - `<name>.old`, `<name>.new` and no `<name>`: cut between the two renames; finish it.
//! - `<name>.old` alone: cut with nothing waiting; the old tree is put back.
//! - `<name>.new` alone: a waiting tree; it is swapped in when it is complete (it holds [`READY_MARKER`], written last by
//!   the builder) and deleted otherwise, leaving `<name>` as it is.

use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::path::Path;

use anyhow::Result;

use crate::safefs;

/// The file a builder writes into a tree as its last step; a `<name>.new` without it is not complete.
pub const READY_MARKER: &str = ".os-version";
/// The names (one per line) of the extensions to delete at the next start; a hidden file, which systemd-sysext ignores.
pub const REMOVE_LIST: &str = ".os-remove";

/// What one start did, by extension name.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    pub swapped: Vec<String>,
    pub removed: Vec<String>,
    /// Waiting trees that were not complete and were deleted.
    pub discarded: Vec<String>,
}

/// A name the removal list may hold: one plain directory name, nothing hidden, no path.
fn valid_name(n: &str) -> bool {
    !n.is_empty() && !n.starts_with('.') && !n.contains('/') && !n.contains('\0')
}

/// The extension names marked for removal (invalid lines are ignored).
pub fn removals(ext: &OwnedFd) -> Result<BTreeSet<String>> {
    Ok(safefs::read_at(ext, REMOVE_LIST)?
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
pub fn queue_removal(ext: &OwnedFd, name: &str) -> Result<()> {
    let mut all = removals(ext)?;
    if all.insert(name.to_string()) {
        write_removals(ext, &all)?;
    }
    Ok(())
}

/// Takes `name` off the removal list (the app is wanted again before the restart).
pub fn cancel_removal(ext: &OwnedFd, name: &str) -> Result<()> {
    let mut all = removals(ext)?;
    if all.remove(name) {
        write_removals(ext, &all)?;
    }
    Ok(())
}

fn write_removals(ext: &OwnedFd, all: &BTreeSet<String>) -> Result<()> {
    if all.is_empty() {
        return safefs::remove_at(ext, REMOVE_LIST);
    }
    let text: String = all.iter().map(|n| format!("{n}\n")).collect();
    safefs::write_at(ext, REMOVE_LIST, text.as_bytes(), 0o644).map(drop)
}

fn is_ready(ext: &OwnedFd, name: &str) -> Result<bool> {
    Ok(match safefs::open_child_dir(ext, name)? {
        Some(d) => safefs::read_at(&d, READY_MARKER)?.is_some(),
        None => false,
    })
}

fn exists(ext: &OwnedFd, name: &str) -> Result<bool> {
    Ok(safefs::open_child_dir(ext, name)?.is_some())
}

/// Does what the module docs say, on `ext_dir` (`/var/lib/extensions`). A missing directory is nothing waiting. A step that
/// fails stops the start and is returned; the next start picks up from the leftovers.
pub fn apply_waiting(ext_dir: &Path) -> Result<Applied> {
    let mut done = Applied::default();
    if !ext_dir.is_dir() {
        return Ok(done);
    }
    let ext = safefs::open_abs_dir(ext_dir, false)?;

    // 1. removals, with whatever a swap or removal left of them
    let marked = removals(&ext)?;
    for name in &marked {
        for n in [name.clone(), format!("{name}.new"), format!("{name}.old")] {
            safefs::remove_tree_at(&ext, &n)?;
        }
        done.removed.push(name.clone());
    }
    safefs::remove_at(&ext, REMOVE_LIST)?;

    // 2. every `<name>.new` and `<name>.old`
    let mut bases = BTreeSet::new();
    for n in safefs::list_at(&ext)? {
        if n.starts_with('.') {
            continue;
        }
        if let Some(b) = n.strip_suffix(".new").or_else(|| n.strip_suffix(".old")) {
            bases.insert(b.to_string());
        }
    }
    for base in bases {
        let (old, new) = (format!("{base}.old"), format!("{base}.new"));
        let mut have_new = exists(&ext, &new)?;
        if have_new && !is_ready(&ext, &new)? {
            log::warn!("sysext: {new} is not complete; deleting it and keeping {base}");
            safefs::remove_tree_at(&ext, &new)?;
            done.discarded.push(base.clone());
            have_new = false;
        }
        let have_cur = exists(&ext, &base)?;
        if exists(&ext, &old)? {
            if have_cur {
                // the swap was done; only the old tree is left
                safefs::remove_tree_at(&ext, &old)?;
            } else if !have_new {
                // cut with nothing to take its place
                safefs::rename_at(&ext, &old, &base)?;
            }
            // else: cut between the two renames; the swap below finishes it
        }
        if have_new {
            if exists(&ext, &base)? {
                safefs::rename_at(&ext, &base, &old)?;
            }
            safefs::rename_at(&ext, &new, &base)?;
            safefs::remove_tree_at(&ext, &old)?;
            log::info!("sysext: {base} is now the version that was waiting");
            done.swapped.push(base);
        }
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;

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
        let t = tempfile::tempdir().unwrap();
        tree(t.path(), "google-chrome", "old", true);
        assert_eq!(apply_waiting(t.path()).unwrap(), Applied::default());
        assert_eq!(names(t.path()), vec!["google-chrome"]);
        assert_eq!(what(t.path(), "google-chrome"), "old");
    }

    #[test]
    fn a_missing_directory_is_nothing_waiting() {
        let t = tempfile::tempdir().unwrap();
        let none = t.path().join("absent");
        assert_eq!(apply_waiting(&none).unwrap(), Applied::default());
        assert!(!none.exists());
    }

    #[test]
    fn a_waiting_tree_replaces_the_current_one() {
        let t = tempfile::tempdir().unwrap();
        tree(t.path(), "google-chrome", "old", true);
        tree(t.path(), "google-chrome.new", "new", true);
        tree(t.path(), "app-x", "keep", true);
        let a = apply_waiting(t.path()).unwrap();
        assert_eq!(a.swapped, vec!["google-chrome"]);
        assert_eq!(names(t.path()), vec!["app-x", "google-chrome"]);
        assert_eq!(what(t.path(), "google-chrome"), "new");
        assert_eq!(what(t.path(), "app-x"), "keep");
    }

    #[test]
    fn a_waiting_tree_without_a_current_one_is_a_first_install() {
        let t = tempfile::tempdir().unwrap();
        tree(t.path(), "app-x.new", "new", true);
        let a = apply_waiting(t.path()).unwrap();
        assert_eq!(a.swapped, vec!["app-x"]);
        assert_eq!(names(t.path()), vec!["app-x"]);
    }

    #[test]
    fn every_waiting_tree_is_swapped() {
        let t = tempfile::tempdir().unwrap();
        for n in ["app-a", "app-deps", "google-chrome"] {
            tree(t.path(), n, "old", true);
            tree(t.path(), &format!("{n}.new"), "new", true);
        }
        let a = apply_waiting(t.path()).unwrap();
        assert_eq!(a.swapped, vec!["app-a", "app-deps", "google-chrome"]);
        assert_eq!(names(t.path()), vec!["app-a", "app-deps", "google-chrome"]);
        assert_eq!(what(t.path(), "app-deps"), "new");
    }

    #[test]
    fn a_broken_waiting_tree_leaves_the_current_one() {
        let t = tempfile::tempdir().unwrap();
        tree(t.path(), "google-chrome", "old", true);
        tree(t.path(), "google-chrome.new", "half", false);
        let a = apply_waiting(t.path()).unwrap();
        assert_eq!(a.swapped, Vec::<String>::new());
        assert_eq!(a.discarded, vec!["google-chrome"]);
        assert_eq!(names(t.path()), vec!["google-chrome"]);
        assert_eq!(what(t.path(), "google-chrome"), "old");
    }

    #[test]
    fn cut_after_both_renames_deletes_the_old_tree() {
        let t = tempfile::tempdir().unwrap();
        tree(t.path(), "google-chrome", "new", true);
        tree(t.path(), "google-chrome.old", "old", true);
        apply_waiting(t.path()).unwrap();
        assert_eq!(names(t.path()), vec!["google-chrome"]);
        assert_eq!(what(t.path(), "google-chrome"), "new");
    }

    #[test]
    fn cut_between_the_renames_finishes_the_swap() {
        let t = tempfile::tempdir().unwrap();
        tree(t.path(), "google-chrome.old", "old", true);
        tree(t.path(), "google-chrome.new", "new", true);
        let a = apply_waiting(t.path()).unwrap();
        assert_eq!(a.swapped, vec!["google-chrome"]);
        assert_eq!(names(t.path()), vec!["google-chrome"]);
        assert_eq!(what(t.path(), "google-chrome"), "new");
    }

    #[test]
    fn cut_between_the_renames_with_a_broken_new_tree_puts_the_old_one_back() {
        let t = tempfile::tempdir().unwrap();
        tree(t.path(), "google-chrome.old", "old", true);
        tree(t.path(), "google-chrome.new", "half", false);
        apply_waiting(t.path()).unwrap();
        assert_eq!(names(t.path()), vec!["google-chrome"]);
        assert_eq!(what(t.path(), "google-chrome"), "old");
    }

    #[test]
    fn an_old_tree_alone_is_put_back() {
        let t = tempfile::tempdir().unwrap();
        tree(t.path(), "google-chrome.old", "old", true);
        apply_waiting(t.path()).unwrap();
        assert_eq!(names(t.path()), vec!["google-chrome"]);
        assert_eq!(what(t.path(), "google-chrome"), "old");
    }

    #[test]
    fn a_second_start_changes_nothing() {
        let t = tempfile::tempdir().unwrap();
        tree(t.path(), "google-chrome", "old", true);
        tree(t.path(), "google-chrome.new", "new", true);
        apply_waiting(t.path()).unwrap();
        assert_eq!(apply_waiting(t.path()).unwrap(), Applied::default());
        assert_eq!(what(t.path(), "google-chrome"), "new");
    }

    #[test]
    fn marked_extensions_are_removed_with_their_leftovers_and_the_list_goes() {
        let t = tempfile::tempdir().unwrap();
        tree(t.path(), "app-x", "old", true);
        tree(t.path(), "app-x.old", "older", true);
        tree(t.path(), "app-deps", "deps", true);
        tree(t.path(), "app-y", "y", true);
        fs::write(t.path().join(REMOVE_LIST), "app-x\napp-deps\n").unwrap();
        let a = apply_waiting(t.path()).unwrap();
        assert_eq!(a.removed, vec!["app-deps", "app-x"]);
        assert_eq!(names(t.path()), vec!["app-y"]);
    }

    #[test]
    fn the_removal_list_never_reaches_outside_the_directory() {
        let t = tempfile::tempdir().unwrap();
        let ext = t.path().join("ext");
        fs::create_dir(&ext).unwrap();
        tree(t.path(), "victim", "v", true);
        tree(&ext, "app-y", "y", true);
        fs::write(
            ext.join(REMOVE_LIST),
            "../victim\n/etc\n.\n\n.hidden\napp-y\n",
        )
        .unwrap();
        let a = apply_waiting(&ext).unwrap();
        assert_eq!(a.removed, vec!["app-y"]);
        assert!(t.path().join("victim").exists());
        assert_eq!(names(&ext), Vec::<String>::new());
    }
}
