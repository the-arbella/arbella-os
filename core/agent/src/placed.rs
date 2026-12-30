//! The files a school's settings put on the computer (`files` of the settings): the record of them ([`Placed`],
//! `files.json` in the state directory) and their removal when the settings no longer have them ([`clear`]).
//!
//! The record is written before the first file is (RecordNamesFiles in `user_layer/spec/ApplyGate.tla`): whatever a power
//! cut interrupts, the next round knows what to remove. An entry says what was put there, or what was going to be.
//!
//! At a switch of schools the files of the other school go first, before anything lets the next school's people in. One
//! that cannot be removed keeps them out ([`Cleared::stuck`]) only where nobody but the administrator could have caused
//! it. A folder a student can write to is theirs to block: there it is reported and tried again, and nobody waits for it.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use bundle::ItemResult;
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::system::{failed, login, Leftovers, SysPaths};
use crate::user_layer::{self, render, switch};
use crate::{safefs, school, state};

pub const FILE: &str = "files.json";

/// One path the settings have or had.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// The school whose content is there, or will be; unknown for files placed before this was recorded.
    #[serde(default)]
    pub school: Option<String>,
    /// What the agent put there.
    #[serde(default)]
    pub sha256: Option<String>,
    /// What it was about to put there since then, the latest last: any of them may be there after a power cut.
    #[serde(default)]
    pub next: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placed {
    pub files: BTreeMap<String, Entry>,
}

impl Placed {
    pub fn load(state_dir: &Path) -> Result<Placed> {
        let path = state_dir.join(FILE);
        match std::fs::read(&path) {
            Ok(b) => Ok(serde_json::from_slice(&b).unwrap_or_else(|e| {
                log::error!("{FILE} does not parse ({e}); renamed as evidence, starting afresh");
                let _ = std::fs::rename(&path, state_dir.join(format!("{FILE}.corrupt")));
                Placed::default()
            })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Placed::default()),
            Err(e) => Err(e).with_context(|| format!("reading {FILE}")),
        }
    }

    /// Once, before `state.json` is written again: the paths an older agent kept there, of a school it did not note.
    pub fn take_over(state_dir: &Path, old: &BTreeMap<String, String>) -> Result<()> {
        if old.is_empty() || state_dir.join(FILE).exists() {
            return Ok(());
        }
        let entry = |sha: &String| Entry {
            sha256: Some(sha.clone()),
            ..Entry::default()
        };
        let files = old.iter().map(|(d, s)| (d.clone(), entry(s))).collect();
        Placed { files }.save(state_dir)
    }

    pub fn save(&self, state_dir: &Path) -> Result<()> {
        let dir = state::ensure_state_dir(state_dir)?;
        safefs::write_at(&dir, FILE, &serde_json::to_vec_pretty(self)?, 0o600)?;
        Ok(())
    }

    /// Records what is about to be placed for `school`.
    pub fn expect(&mut self, school: &str, wanted: &BTreeMap<String, String>) {
        for (dest, sha) in wanted {
            let e = self.files.entry(dest.clone()).or_default();
            // What could not be removed stays the other school's until this one's is in its place.
            if e.sha256.is_none() || (e.next.is_empty() && e.sha256.as_ref() == Some(sha)) {
                e.school = Some(school.into());
            }
            if !e.next.is_empty() || e.sha256.as_ref() != Some(sha) {
                e.next.retain(|n| n != sha);
                e.next.push(sha.clone());
            }
        }
    }

    /// `dest` now holds what was expected for `school`.
    pub fn done(&mut self, dest: &str, school: &str) {
        if let Some(e) = self.files.get_mut(dest) {
            e.school = Some(school.into());
            if let Some(now) = e.next.pop() {
                e.sha256 = Some(now);
                e.next.clear();
            }
        }
    }
}

/// A file that is still there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    pub dest: String,
    pub school: Option<String>,
    pub why: String,
}

/// What [`clear`] left.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Cleared {
    /// Files of another school that only the administrator can have made impossible to remove: the switch waits.
    pub stuck: Vec<Kept>,
    /// Every other file that could not be removed.
    pub kept: Vec<Kept>,
}

/// How a round begins ([`begin`]).
#[derive(Debug)]
pub enum Begun {
    /// The other schools' files are gone; what is about to be placed is recorded.
    Go(Vec<ItemResult>),
    /// Nothing of the round may run now. `gave_back`: the school before is selected again.
    Held {
        results: Vec<ItemResult>,
        gave_back: bool,
    },
}

/// The beginning of a round for `school` (`None`: a computer without one), before any of its settings: removes the files
/// that are not in `wanted` and records what will be placed. Under the lock of the session marker: files are not taken
/// from an open session of the school before, that round is put off.
///
/// While a file of another school keeps this one out, the school whose settings are still in place is selected again, so
/// that its people and the guest can go on.
pub fn begin(paths: &SysPaths, school: Option<&str>, wanted: &BTreeMap<String, String>) -> Begun {
    let held = |results, gave_back| Begun::Held { results, gave_back };
    let error = |e: anyhow::Error| held(vec![failed("files", format!("{e:#}"))], false);
    let lock = match switch::lock_active(&paths.root, switch::LOCK_WAIT) {
        Ok(l) => l,
        Err(e) => return error(e),
    };
    let index = render::read_index(&paths.var_dir).map(|i| i.settings.school.id);
    let open = !matches!(user_layer::active_marker(&paths.root), Ok(None));
    if open && index.is_some() && index.as_deref() != school {
        let why = "waiting for the open session of the school before to end";
        return held(vec![failed("files", why.into())], false);
    }
    let mut placed = match Placed::load(&paths.state_dir) {
        Ok(p) => p,
        Err(e) => return error(e),
    };
    let before = placed.clone();
    let c = clear(&paths.root, &mut placed, school, wanted);
    let stuck = !c.stuck.is_empty();
    if let (Some(s), false) = (school, stuck) {
        placed.expect(s, wanted);
    }
    if placed != before {
        if let Err(e) = placed.save(&paths.state_dir) {
            return error(e);
        }
    }
    drop(lock);
    // A school is told the names of its own files only.
    let mut results = Vec::new();
    let mut left = Leftovers::default();
    for k in c.stuck.into_iter().chain(c.kept) {
        if school.is_some() && k.school.as_deref() == school {
            results.push(failed(&format!("remove:{}", k.dest), k.why));
        } else {
            left.add(&format!("file {}: {}", k.dest, k.why));
        }
    }
    results.extend(left.report("file:removed"));
    let (Some(school), true) = (school, stuck) else {
        return Begun::Go(results);
    };
    let gave_back = match index {
        Some(i) if i != school => give_back(paths, school, &i).unwrap_or_else(|e| {
            log::error!("selecting the school before again: {e:#}");
            false
        }),
        _ => false,
    };
    held(results, gave_back)
}

/// Selects `before` instead of `school`, unless somebody selected another one meanwhile or `before` was removed.
fn give_back(paths: &SysPaths, school: &str, before: &str) -> Result<bool> {
    let lock = school::lock(&paths.state_dir, school::LOCK_TIMEOUT)?;
    let s = school::load(lock.state_dir())?;
    if s.selected().is_none_or(|x| x.school_id != school) || s.get(before).is_none() {
        return Ok(false);
    }
    school::select(&lock, &paths.root, before, None)?;
    login::write_expected_org(&paths.root, before)?;
    log::warn!("files of the school before cannot be removed: it is selected again");
    Ok(true)
}

/// Removes the recorded files that `wanted` (path → sha256) does not have, and those of another school than `school` whose
/// content is another one. What is gone leaves the record; the caller saves it.
pub fn clear(
    root: &Path,
    placed: &mut Placed,
    school: Option<&str>,
    wanted: &BTreeMap<String, String>,
) -> Cleared {
    let mut out = Cleared::default();
    let mut dirs: BTreeSet<PathBuf> = BTreeSet::new();
    placed.files.retain(|dest, e| {
        let own = school.is_some() && e.school.as_deref() == school;
        let keep = match wanted.get(dest) {
            // With another content announced since, either may be there.
            Some(want) => own || (e.sha256.as_ref() == Some(want) && e.next.is_empty()),
            None => false,
        };
        if keep {
            return true;
        }
        match remove(root, dest, e) {
            Removal::Gone(dir) => {
                dirs.extend(dir);
                return false;
            }
            Removal::Kept { student, why } => {
                let k = Kept {
                    dest: dest.clone(),
                    school: e.school.clone(),
                    why: format!("{why:#}"),
                };
                // An entry of an unknown school may be this one's: it keeps nobody out.
                let blocks = !student && !own && school.is_some() && e.school.is_some();
                // One that never got to its place is nothing of a school's.
                let blocks = blocks && e.sha256.is_some();
                if blocks {
                    out.stuck.push(k);
                } else {
                    out.kept.push(k);
                }
            }
        }
        true
    });
    // The record forgets them only once they are gone for good.
    for d in dirs {
        if let Ok(fd) = safefs::open_dir(root, &d, false) {
            let _ = rustix::fs::fsync(&fd);
        }
    }
    out
}

enum Removal {
    /// It is not there (any more); the folder something was removed from.
    Gone(Option<PathBuf>),
    /// It is; `student`: somebody who is not the administrator can have caused that.
    Kept { student: bool, why: anyhow::Error },
}

/// Removes `dest`, following no link. A folder on the way that is an ordinary file, or gone, means there is nothing.
fn remove(root: &Path, dest: &str, e: &Entry) -> Removal {
    let (parent, name) = match safefs::split_abs(dest) {
        Ok(p) => p,
        // Never placed: the same check comes before a file is written.
        Err(_) => return Removal::Gone(None),
    };
    // Announced only: a link on the way or a folder in its place is why it never got there.
    let unplaced = e.sha256.is_none();
    let mut student = false;
    let mut at = PathBuf::new();
    let kept = |student: bool, at: &Path, why: anyhow::Error| Removal::Kept {
        student: student || mounted_by_user(&Path::new("/").join(at)),
        why,
    };
    let mut dir = match safefs::open_dir(root, Path::new(""), false) {
        Ok(d) => d,
        Err(e) => return kept(false, &at, e),
    };
    for part in parent.iter() {
        at.push(part);
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let next = match rustix::fs::openat(&dir, part, flags, Mode::empty()) {
            Ok(d) => d,
            Err(Errno::NOENT) => return Removal::Gone(None),
            Err(err) => {
                let kind = kind_at(&dir, Path::new(part));
                if matches!(kind, Ok(Some(k)) if k != FileType::Directory && k != FileType::Symlink)
                {
                    return Removal::Gone(None);
                }
                if matches!(kind, Ok(Some(k @ FileType::Symlink)) if unplaced || from_image(root, &at, k))
                {
                    return Removal::Gone(None);
                }
                let why = match kind {
                    Ok(Some(FileType::Symlink)) => anyhow!("{} is a symlink", at.display()),
                    _ => anyhow::Error::from(std::io::Error::from(err))
                        .context(format!("opening {}", at.display())),
                };
                return kept(student, &at, why);
            }
        };
        dir = next;
        match others_write(&dir) {
            Ok(w) => student |= w,
            Err(e) => return kept(student, &at, e),
        }
    }
    let target = parent.join(&name);
    // The name a finished download has for the moment before it takes its place.
    let _ = safefs::remove_tmp(&dir, &name);
    let kind = match kind_at(&dir, Path::new(&name)) {
        Ok(None) => return Removal::Gone(None),
        Ok(Some(k)) => k,
        Err(e) => return kept(student, &target, e),
    };
    if kind == FileType::Directory && from_image(root, &target, kind) {
        return Removal::Gone(None);
    }
    if kind == FileType::Directory && !unplaced {
        return kept(student, &target, anyhow!("{dest} is a directory"));
    }
    if unplaced && !holds(&dir, &name, &e.next) {
        // Announced, never placed: what is there is not ours.
        return Removal::Gone(None);
    }
    match rustix::fs::unlinkat(&dir, name.as_str(), AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Removal::Gone(Some(parent)),
        Err(e) => {
            let why = std::io::Error::from(e);
            kept(
                student,
                &target,
                anyhow::Error::from(why).context(format!("removing {dest}")),
            )
        }
    }
}

/// Whether `name` is one of `announced`. Only a file of the agent's own account is read: one that a student put there is
/// not the agent's, and could be of any size.
fn holds(dir: &OwnedFd, name: &str, announced: &[String]) -> bool {
    let me = rustix::process::geteuid().as_raw();
    rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|st| st.st_uid == me)
        && crate::apply::sha256_at(dir, name)
            .is_ok_and(|s| s.is_some_and(|s| announced.contains(&s)))
}

/// Whether the image has `path` as a `kind` too: os-etc-migrate renews the image's part of `/etc/skel`, and what it puts
/// there takes the place of a school's file.
fn from_image(root: &Path, path: &Path, kind: FileType) -> bool {
    std::fs::symlink_metadata(root.join("usr/share/factory").join(path))
        .is_ok_and(|m| FileType::from_raw_mode(m.mode()) == kind)
}

/// What `name` in `dir` is, not following a link; `None`: nothing.
fn kind_at(dir: &OwnedFd, name: &Path) -> Result<Option<FileType>> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(FileType::from_raw_mode(st.st_mode))),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(std::io::Error::from(e)).with_context(|| format!("looking at {name:?}")),
    }
}

/// Whether anybody but the administrator (the agent's own account) may change the entries of `dir`. An access list that
/// lets a person or a group write shows in the group bits, which are its mask then. A sticky bit changes nothing here.
fn others_write(dir: impl AsFd) -> Result<bool> {
    let st = rustix::fs::fstat(dir).map_err(std::io::Error::from)?;
    Ok(st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o022 != 0)
}

/// Whether an ordinary user mounted something at `path` or above it: root cannot look into such a mount.
fn mounted_by_user(path: &Path) -> bool {
    std::fs::read_to_string("/proc/self/mountinfo").is_ok_and(|t| user_mount_above(&t, path))
}

/// [`mounted_by_user`] over the text of `mountinfo`: a FUSE mount names its user (`user_id=`).
fn user_mount_above(mountinfo: &str, path: &Path) -> bool {
    mountinfo.lines().any(|l| {
        let Some((mount, fs)) = l.split_once(" - ") else {
            return false;
        };
        let Some(point) = mount.split(' ').nth(4) else {
            return false;
        };
        // type, source, options: the user chooses the source
        let mut fields = fs.split(' ');
        let (kind, options) = (fields.next(), fields.nth(1));
        let fuse = kind.is_some_and(|k| k.starts_with("fuse"));
        let mut options = options.into_iter().flat_map(|o| o.split(','));
        let user = options.find_map(|o| o.strip_prefix("user_id="));
        fuse && user.is_some_and(|u| u != "0") && path.starts_with(unescape(point))
    })
}

/// `mountinfo` writes space, tab, newline and backslash as `\` and three octal digits.
fn unescape(s: &str) -> String {
    [
        ("\\040", " "),
        ("\\011", "\t"),
        ("\\012", "\n"),
        ("\\134", "\\"),
    ]
    .iter()
    .fold(s.to_string(), |s, (from, to)| s.replace(from, to))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const A: &str = "school-a";
    const B: &str = "school-b";

    fn sha(b: &[u8]) -> String {
        crate::apply::sha256_hex(b)
    }

    /// A root with `/etc/a.txt` of school A, recorded.
    fn with_a(dest: &str) -> (tempfile::TempDir, Placed) {
        let root = tempfile::tempdir().unwrap();
        let p = root.path().join(dest.trim_start_matches('/'));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, b"of a").unwrap();
        let mut placed = Placed::default();
        placed.expect(A, &BTreeMap::from([(dest.to_string(), sha(b"of a"))]));
        placed.done(dest, A);
        (root, placed)
    }

    fn mode(p: &Path, m: u32) {
        fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    }

    #[test]
    fn another_schools_files_go() {
        let (root, mut placed) = with_a("/etc/a.txt");
        let c = clear(root.path(), &mut placed, Some(B), &BTreeMap::new());
        assert_eq!(c, Cleared::default());
        assert!(!root.path().join("etc/a.txt").exists());
        assert!(placed.files.is_empty());
    }

    /// The same file in both schools' settings is neither removed nor fetched again; another content under the same path is
    /// not left for the next school.
    #[test]
    fn a_file_both_schools_have_stays() {
        let (root, mut placed) = with_a("/etc/a.txt");
        let same = BTreeMap::from([("/etc/a.txt".to_string(), sha(b"of a"))]);
        clear(root.path(), &mut placed, Some(B), &same);
        assert!(root.path().join("etc/a.txt").exists());
        placed.expect(B, &same);
        assert!(
            placed.files["/etc/a.txt"].next.is_empty(),
            "nothing to fetch"
        );
        clear(root.path(), &mut placed, Some(A), &same);
        assert!(root.path().join("etc/a.txt").exists());
        let other = BTreeMap::from([("/etc/a.txt".to_string(), sha(b"of b"))]);
        placed.files.get_mut("/etc/a.txt").unwrap().school = Some(A.into());
        clear(root.path(), &mut placed, Some(B), &other);
        assert!(!root.path().join("etc/a.txt").exists());
    }

    /// A newer version of the school's own file replaces the old one when it is there, not before.
    #[test]
    fn the_schools_own_file_stays_until_it_is_replaced() {
        let (root, mut placed) = with_a("/etc/a.txt");
        let newer = BTreeMap::from([("/etc/a.txt".to_string(), sha(b"newer"))]);
        clear(root.path(), &mut placed, Some(A), &newer);
        assert!(root.path().join("etc/a.txt").exists());
    }

    /// In the administrator's folders: a link in the file's place is removed itself, nothing behind it.
    #[test]
    fn a_link_in_its_place_is_removed_and_not_followed() {
        let (root, mut placed) = with_a("/etc/a.txt");
        let outside = root.path().join("victim");
        fs::write(&outside, b"keep").unwrap();
        fs::remove_file(root.path().join("etc/a.txt")).unwrap();
        symlink(&outside, root.path().join("etc/a.txt")).unwrap();
        let c = clear(root.path(), &mut placed, Some(B), &BTreeMap::new());
        assert_eq!(c, Cleared::default());
        assert!(fs::symlink_metadata(root.path().join("etc/a.txt")).is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
    }

    /// Nothing there, or no way to it: removed.
    #[test]
    fn what_is_not_there_counts_as_removed() {
        for broken in ["file", "folder", "folder is a file"] {
            let (root, mut placed) = with_a("/etc/school/a.txt");
            let dir = root.path().join("etc/school");
            fs::remove_file(dir.join("a.txt")).unwrap();
            if broken != "file" {
                fs::remove_dir(&dir).unwrap();
            }
            if broken == "folder is a file" {
                fs::write(&dir, b"x").unwrap();
            }
            let c = clear(root.path(), &mut placed, Some(B), &BTreeMap::new());
            assert_eq!(c, Cleared::default(), "{broken}");
            assert!(placed.files.is_empty(), "{broken}");
        }
    }

    /// What makes a removal impossible: `what`, for a file at `etc/school/a.txt`.
    fn block(root: &Path, what: &str) {
        let dir = root.join("etc/school");
        fs::remove_file(dir.join("a.txt")).unwrap();
        match what {
            "a directory in its place" => fs::create_dir(dir.join("a.txt")).unwrap(),
            "a link in the folder's place" => {
                fs::remove_dir(&dir).unwrap();
                fs::create_dir(root.join("elsewhere")).unwrap();
                fs::write(root.join("elsewhere/a.txt"), b"keep").unwrap();
                symlink(root.join("elsewhere"), &dir).unwrap();
            }
            _ => unreachable!(),
        }
    }

    /// Only the administrator's folders keep the next school out, and only for another school's file; the record keeps
    /// the entry for the next round.
    #[test]
    fn who_is_kept_out_by_a_file_that_stays() {
        for what in ["a directory in its place", "a link in the folder's place"] {
            // writable by others: the folder itself, or one above it
            for open in [None, Some("etc/school"), Some("etc")] {
                let (root, mut placed) = with_a("/etc/school/a.txt");
                block(root.path(), what);
                if let Some(d) = open {
                    mode(&root.path().join(d), 0o777);
                }
                let c = clear(root.path(), &mut placed, Some(B), &BTreeMap::new());
                // a link has no permissions of its own: what counts is the folder that holds it
                let student = match (what, open) {
                    ("a link in the folder's place", Some("etc/school")) => false,
                    (_, o) => o.is_some(),
                };
                let (stuck, kept) = if student { (0, 1) } else { (1, 0) };
                assert_eq!(
                    (c.stuck.len(), c.kept.len()),
                    (stuck, kept),
                    "{what}, {open:?}: {c:?}"
                );
                assert_eq!(placed.files.len(), 1);
                assert!(
                    !root.path().join("elsewhere").exists()
                        || root.path().join("elsewhere/a.txt").exists()
                );
                // its own school, and a computer without one, are not kept out by it
                for school in [Some(A), None] {
                    let c = clear(root.path(), &mut placed, school, &BTreeMap::new());
                    assert_eq!((c.stuck.len(), c.kept.len()), (0, 1), "{school:?}");
                }
            }
        }
    }

    /// Group-writable folders count too: an access list shows there.
    #[test]
    fn group_writable_is_a_students_folder() {
        let (root, mut placed) = with_a("/etc/school/a.txt");
        block(root.path(), "a directory in its place");
        mode(&root.path().join("etc/school"), 0o775);
        let c = clear(root.path(), &mut placed, Some(B), &BTreeMap::new());
        assert_eq!((c.stuck.len(), c.kept.len()), (0, 1));
    }

    /// Announced and then interrupted: what is there is removed only when it is what was announced, and so is the name a
    /// finished download has just before it takes its place.
    #[test]
    fn an_interrupted_placement_leaves_nothing_and_takes_nothing() {
        let want = BTreeMap::from([("/etc/a.txt".to_string(), sha(b"of a"))]);
        for (there, stays) in [(&b"of a"[..], false), (&b"the system's own"[..], true)] {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir(root.path().join("etc")).unwrap();
            fs::write(root.path().join("etc/a.txt"), there).unwrap();
            let tmp = root.path().join("etc").join(safefs::tmp_name("a.txt"));
            fs::write(&tmp, b"of a").unwrap();
            let mut placed = Placed::default();
            placed.expect(A, &want);
            clear(root.path(), &mut placed, Some(B), &BTreeMap::new());
            assert_eq!(root.path().join("etc/a.txt").exists(), stays);
            assert!(!tmp.exists());
            assert!(placed.files.is_empty());
        }
    }

    /// A newer image brought a folder, or a link, of the same name into `/etc/skel` (os-etc-migrate puts it there): the
    /// file is gone, and nobody is kept out. What the image does not have was put there by an administrator.
    #[test]
    fn a_file_the_image_replaced_is_gone() {
        for (dest, link) in [("/etc/skel/.app", false), ("/etc/skel/.app/conf", true)] {
            let bring = |p: PathBuf| {
                fs::create_dir_all(p.parent().unwrap()).unwrap();
                if link {
                    symlink("elsewhere", p).unwrap();
                } else {
                    fs::create_dir(p).unwrap();
                }
            };
            let (root, mut placed) = with_a(dest);
            let here = root.path().join("etc/skel/.app");
            let _ = fs::remove_file(&here).or_else(|_| fs::remove_dir_all(&here));
            bring(here.clone());
            let c = clear(root.path(), &mut placed, Some(B), &BTreeMap::new());
            assert_eq!(c.stuck.len(), 1, "{dest}: an administrator's");
            bring(root.path().join("usr/share/factory/etc/skel/.app"));
            let c = clear(root.path(), &mut placed, Some(B), &BTreeMap::new());
            assert_eq!(c, Cleared::default(), "{dest}: the image's");
            assert!(placed.files.is_empty());
            assert!(here.symlink_metadata().is_ok());
        }
    }

    /// A path that can never be written (a folder is there, or a link of the system leads to it) keeps nobody out.
    #[test]
    fn a_file_that_never_got_to_its_place_keeps_nobody_out() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("etc/skel/Desktop")).unwrap();
        fs::create_dir_all(root.path().join("usr/lib")).unwrap();
        symlink("usr/lib", root.path().join("lib")).unwrap();
        let mut placed = Placed::default();
        let want = ["/etc/skel/Desktop", "/lib/x"].map(|d| (d.to_string(), sha(b"x")));
        placed.expect(A, &want.into());
        let c = clear(root.path(), &mut placed, Some(B), &BTreeMap::new());
        assert_eq!(c, Cleared::default());
        assert!(placed.files.is_empty());
        assert!(root.path().join("etc/skel/Desktop").is_dir());
    }

    /// The other school had two versions of it, and the power went between placing the second and noting it: the first is
    /// what this school wants, but not what is there.
    #[test]
    fn a_wanted_file_that_may_be_another_version_goes() {
        let (root, mut placed) = with_a("/a.txt");
        placed.expect(A, &BTreeMap::from([("/a.txt".to_string(), sha(b"newer"))]));
        fs::write(root.path().join("a.txt"), b"newer").unwrap();
        let want = BTreeMap::from([("/a.txt".to_string(), sha(b"of a"))]);
        clear(root.path(), &mut placed, Some(B), &want);
        assert!(!root.path().join("a.txt").exists());
    }

    /// A student kept the other school's file, and this school wants another one there: the removal is tried again until
    /// this one's is in its place.
    #[test]
    fn a_kept_file_stays_the_other_schools_until_it_is_replaced() {
        let (root, mut placed) = with_a("/s/a.txt");
        mode(&root.path().join("s"), 0o777);
        let f = root.path().join("s/a.txt");
        fs::rename(&f, root.path().join("s/aside")).unwrap();
        fs::create_dir(&f).unwrap();
        let want = BTreeMap::from([("/s/a.txt".to_string(), sha(b"of b"))]);
        assert_eq!(
            clear(root.path(), &mut placed, Some(B), &want).kept.len(),
            1
        );
        placed.expect(B, &want);
        fs::remove_dir(&f).unwrap();
        fs::rename(root.path().join("s/aside"), &f).unwrap();
        clear(root.path(), &mut placed, Some(B), &want);
        assert!(!f.exists());
        placed.expect(B, &want);
        placed.done("/s/a.txt", B);
        assert_eq!(placed.files["/s/a.txt"].school.as_deref(), Some(B));
    }

    /// Two versions announced one after the other, the first placed just before a power cut: it goes too.
    #[test]
    fn an_earlier_announced_version_goes_too() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("a.txt"), b"first").unwrap();
        let mut placed = Placed::default();
        for v in [&b"first"[..], b"second"] {
            placed.expect(A, &BTreeMap::from([("/a.txt".to_string(), sha(v))]));
        }
        let mut other = placed.clone();
        clear(root.path(), &mut placed, Some(B), &BTreeMap::new());
        assert!(!root.path().join("a.txt").exists());
        other.done("/a.txt", A);
        assert_eq!(other.files["/a.txt"].sha256, Some(sha(b"second")));
        assert!(other.files["/a.txt"].next.is_empty());
    }

    #[test]
    fn the_record_survives_and_takes_over_the_old_one() {
        let d = tempfile::tempdir().unwrap();
        let old = BTreeMap::from([("/etc/a.txt".into(), sha(b"of a"))]);
        Placed::take_over(d.path(), &old).unwrap();
        let mut p = Placed::load(d.path()).unwrap();
        assert_eq!(p.files["/etc/a.txt"].sha256, Some(sha(b"of a")));
        assert_eq!(p.files["/etc/a.txt"].school, None);
        p.expect(A, &BTreeMap::from([("/etc/b.txt".into(), sha(b"b"))]));
        p.save(d.path()).unwrap();
        // only once: later the old one is out of date
        Placed::take_over(d.path(), &old).unwrap();
        assert_eq!(Placed::load(d.path()).unwrap(), p);
    }

    #[test]
    fn a_users_own_mount_is_recognised() {
        let info = "34 60 0:29 / /run rw - tmpfs tmpfs rw,mode=755\n\
                    90 60 0:70 / /home/a\\040b rw,nosuid - fuse.x x rw,user_id=1001,group_id=1001\n\
                    92 60 0:72 / /home/c rw - fuse.x user_id=0 rw,user_id=1001,group_id=1001\n\
                    91 60 0:71 / /srv rw - fuse.y user_id=1001 rw,user_id=0,group_id=0\n";
        let is = |p: &str| user_mount_above(info, Path::new(p));
        assert!(is("/home/a b") && is("/home/a b/x/y") && is("/home/c"));
        assert!(!is("/home/a") && !is("/run/x") && !is("/srv/x") && !is("/home"));
    }
}
