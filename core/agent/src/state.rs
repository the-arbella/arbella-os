//! The agent's state directory (`/var/lib/arbella-os` on the encrypted root, 0700). Every write goes through
//! [`safefs`] (temporary file in the same directory → fsync → `renameat`): a power cut never leaves half a file.
//!
//! A factory reset wipes the encrypted root and this directory with it: the credential, the school record, the script
//! records and the managed paths are gone together (EraseWins). The school record and the stored envelope are
//! [`crate::school`]'s; this module keeps `state.json` and the unpacked files of the current settings.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use bundle::{check_member_path, content_digest, Contents};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::safefs;

const STATE_FILE: &str = "state.json";
const STATE_CORRUPT: &str = "state.json.corrupt";
const CURRENT: &str = "current";
/// Each accepted version is unpacked into its own `versions/<v>-<digest>/` and never changed after; `current` is a
/// symlink to one of them, switched atomically. An apply round uses the directory it started with from beginning to
/// end, so a new version landing never makes a running round read the new version's files.
const VERSIONS: &str = "versions";
/// The private directory (0700) apply scripts run from: a script is read from the package, hashed, and the same bytes
/// are written here and run.
const RUN_DIR: &str = "run";

/// The settings the computer applies: an opened envelope's contents and version ([`bundle::package::open`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub version: u64,
    pub contents: Contents,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// The SHA-256 of the last envelope refused (§5.4), with [`State::rejected_by`].
    #[serde(default)]
    pub rejected_sha256: Option<String>,
    /// The agent build ([`agent_build`]) that refused `rejected_sha256`. A refusal recorded by another build is not
    /// honoured: an updated OS must look at the same envelope again.
    #[serde(default)]
    pub rejected_by: Option<String>,
    /// The §5.4 code of that refusal (reported as the `settings` item until a version is accepted).
    #[serde(default)]
    pub rejected_code: Option<String>,
    /// The last successful settings fetch (`204` or `200`); `stale` after 7 days without one.
    #[serde(default)]
    pub last_fetch_ok: Option<DateTime<Utc>>,
    /// When the current version was accepted.
    #[serde(default)]
    pub accepted_at: Option<DateTime<Utc>>,
    /// Script path → its content hash at its last successful run (exit code 0).
    #[serde(default)]
    pub script_hashes: BTreeMap<String, String>,
    /// Read only: where the record of placed files was before [`crate::placed`] kept it.
    #[serde(default, skip_serializing)]
    pub managed_paths: BTreeMap<String, String>,
    /// `"<uid>:<script path>"` → the content hash of the `login` script at this user's last successful run.
    #[serde(default)]
    pub login_script_hashes: BTreeMap<String, String>,
    /// The highest inbox `seq` handled (MQTT push spec §6.3) of each joined school, by the device id of its
    /// credential; the main loop is its only writer.
    #[serde(default)]
    pub inbox_seen: BTreeMap<String, u64>,
}

/// This agent build, as recorded beside a refusal: the crate version and the settings `format` it reads.
pub fn agent_build() -> String {
    format!(
        "{}/settings-{}",
        env!("CARGO_PKG_VERSION"),
        bundle::package::SETTINGS_FORMAT
    )
}

impl State {
    /// `sha` is the envelope this agent build refused before (see [`State::rejected_by`]).
    pub fn refused_before(&self, sha: &str) -> bool {
        self.rejected_sha256.as_deref() == Some(sha)
            && self.rejected_by.as_deref() == Some(agent_build().as_str())
    }

    /// Records that this agent build refused `sha` with the §5.4 `code`.
    pub fn record_refusal(&mut self, sha: String, code: &str) {
        self.rejected_sha256 = Some(sha);
        self.rejected_by = Some(agent_build());
        self.rejected_code = Some(code.to_string());
    }

    /// The code of the refusal this agent build recorded, if any.
    pub fn refusal_code(&self) -> Option<&str> {
        (self.rejected_by.as_deref() == Some(agent_build().as_str()))
            .then_some(self.rejected_code.as_deref())
            .flatten()
    }

    /// Forgets the recorded refusal.
    pub fn clear_refusal(&mut self) {
        self.rejected_sha256 = None;
        self.rejected_by = None;
        self.rejected_code = None;
    }
}

fn fsync_dir(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("fsync of directory {}", dir.display()))
}

/// Writes through [`safefs`]: temporary file → fchmod(mode) → fsync → `renameat` to `name` → fsync of the directory.
fn write_in(dir: &OwnedFd, name: &str, bytes: &[u8], mode: u32) -> Result<()> {
    let mut t = safefs::TmpFile::create(dir, name, mode)?;
    t.write_all(bytes)
        .with_context(|| format!("writing the temporary file for {name}"))?;
    t.commit()
}

/// Opens (creating it if needed) the state directory and tightens it to 0700.
pub fn ensure_state_dir(dir: &Path) -> Result<OwnedFd> {
    let fd = safefs::open_abs_dir(dir, true)?;
    safefs::set_mode(&fd, 0o700)?;
    Ok(fd)
}

/// Reads `state.json`: none yet is the default state; one that does not parse is renamed `state.json.corrupt` as
/// evidence and the default state is used.
pub fn load(dir: &Path) -> Result<State> {
    let path = dir.join(STATE_FILE);
    match fs::read(&path) {
        Ok(bytes) => {
            match serde_json::from_slice::<State>(&bytes) {
                Ok(s) => Ok(s),
                Err(e) => {
                    log::error!("parsing state.json failed ({e}); renaming it as evidence and starting afresh");
                    let _ = fs::rename(&path, dir.join(STATE_CORRUPT));
                    Ok(State::default())
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(e).context("reading state.json"),
    }
}

pub fn save(dir: &Path, state: &State) -> Result<()> {
    let fd = ensure_state_dir(dir)?;
    let json = serde_json::to_vec_pretty(state)?;
    write_in(&fd, STATE_FILE, &json, 0o600)
}

/// The symlink to the current settings' files (`<dir>/current` → `versions/<name>`). The apply worker does not use
/// it: it uses [`version_dir`].
pub fn current_dir(dir: &Path) -> PathBuf {
    dir.join(CURRENT)
}

/// A package's directory name: `v<version>-<first 16 hex digits of the content digest>`.
pub fn version_name(p: &Package) -> String {
    let d = crate::apply::hex(&content_digest(&p.contents));
    format!("v{}-{}", p.version, &d[..16])
}

/// The directory this package is unpacked into (`<dir>/versions/<name>`), never changed after.
pub fn version_dir(dir: &Path, p: &Package) -> PathBuf {
    dir.join(VERSIONS).join(version_name(p))
}

/// The directory name `current` points to now.
pub fn current_version_name(dir: &Path) -> Option<String> {
    let fd = safefs::open_dir(dir, Path::new(""), false).ok()?;
    let t = safefs::read_link_at(&fd, CURRENT)?;
    t.strip_prefix(&format!("{VERSIONS}/")).map(str::to_owned)
}

/// The private directory apply scripts run from: created (0700) and emptied of what the last run left.
pub fn run_dir(dir: &Path) -> Result<PathBuf> {
    ensure_state_dir(dir)?;
    let p = dir.join(RUN_DIR);
    let fd = safefs::open_abs_dir(&p, true)?;
    safefs::set_mode(&fd, 0o700)?;
    for name in safefs::list_at(&fd)? {
        let _ = safefs::remove_at(&fd, &name);
    }
    Ok(p)
}

/// Removes every directory in `versions/` except the one `current` points to and `extra`.
pub fn gc_keep_current(dir: &Path, extra: Option<String>) {
    let Some(cur) = current_version_name(dir) else {
        if dir.join(VERSIONS).exists() {
            log::warn!(
                "cannot tell which settings directory current points to; not cleaning up this time"
            );
        }
        return;
    };
    let keep: Vec<String> = std::iter::once(cur).chain(extra).collect();
    gc_versions(dir, &keep);
}

/// Removes the directories in `versions/` that are not in `keep` (half-unpacked temporary ones included).
pub fn gc_versions(dir: &Path, keep: &[String]) {
    let vers = dir.join(VERSIONS);
    let Ok(rd) = fs::read_dir(&vers) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if keep.contains(&name) {
            continue;
        }
        if let Err(e) = fs::remove_dir_all(e.path()) {
            log::warn!("removing the old settings directory {name} failed: {e}");
        }
    }
}

/// Unpacks the package's `files/` and `scripts/` into its own directory (left alone when it is there) and points
/// `current` at it atomically. Scripts 0755, everything else 0644.
pub fn unpack(dir: &Path, p: &Package) -> Result<()> {
    ensure_state_dir(dir)?;
    let name = version_name(p);
    let vers = dir.join(VERSIONS);
    let vfd = safefs::open_abs_dir(&vers, true)?;
    safefs::set_mode(&vfd, 0o700)?;
    let fin = vers.join(&name);
    if !fin.is_dir() {
        let new = vers.join(format!(".new-{name}"));
        if new.exists() {
            fs::remove_dir_all(&new)?;
        }
        fs::create_dir(&new)?;
        for (rel, bytes) in &p.contents.files {
            check_member_path(rel).map_err(|e| anyhow::anyhow!("{e}"))?;
            let (parent, file) = match rel.rsplit_once('/') {
                Some((p, n)) => (p, n),
                None => ("", rel.as_str()),
            };
            let d = safefs::open_dir(&new, Path::new(parent), true)?;
            let mode = if rel.starts_with("scripts/") {
                0o755
            } else {
                0o644
            };
            write_in(&d, file, bytes, mode)?;
        }
        fsync_dir(&new)?;
        fs::rename(&new, &fin)?;
        fsync_dir(&vers)?;
    }
    let state = safefs::open_dir(dir, Path::new(""), false)?;
    safefs::replace_symlink_at(&state, CURRENT, &format!("{VERSIONS}/{name}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn package(version: u64, files: &[(&str, &[u8])]) -> Package {
        Package {
            version,
            contents: Contents {
                manifest_text: format!("format = 1\nversion = {version}\n"),
                files: files
                    .iter()
                    .map(|(p, b)| (p.to_string(), b.to_vec()))
                    .collect(),
            },
        }
    }

    #[test]
    fn refusal_by_another_agent_build_is_not_honoured() {
        let sha = "ab".repeat(32);
        let mut other = State {
            rejected_sha256: Some(sha.clone()),
            rejected_by: Some("0.1.0/format-1".into()),
            ..State::default()
        };
        assert!(!other.refused_before(&sha));
        assert_eq!(other.refusal_code(), None);
        other.record_refusal(sha.clone(), "signature_invalid");
        assert_eq!(other.refusal_code(), Some("signature_invalid"));
        assert_eq!(other.rejected_by, Some(agent_build()));
        assert!(
            other.refused_before(&sha),
            "the same build keeps refusing the same bytes"
        );
        assert!(!other.refused_before(&"cd".repeat(32)));
        other.clear_refusal();
        assert!(!other.refused_before(&sha));
        assert_eq!(other.refusal_code(), None);
    }

    #[test]
    fn corrupt_state_starts_afresh_and_is_kept_as_evidence() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(load(d.path()).unwrap(), State::default());
        fs::write(
            d.path().join("state.json"),
            b"{\"inbox_after\": 12, garbage",
        )
        .unwrap();
        assert_eq!(load(d.path()).unwrap(), State::default());
        assert!(d.path().join("state.json.corrupt").exists());
        assert!(!d.path().join("state.json").exists());
    }

    #[test]
    fn a_v1_state_loads_without_its_old_fields() {
        let d = tempfile::tempdir().unwrap();
        fs::write(
            d.path().join("state.json"),
            br#"{"version":3,"trust":[],"inbox_after":7,"school_id":"x"}"#,
        )
        .unwrap();
        // v1's single `inbox_after` is not carried over: each joined school's inbox starts afresh.
        assert!(load(d.path()).unwrap().inbox_seen.is_empty());
    }

    #[test]
    fn state_save_is_atomic() {
        let d = tempfile::tempdir().unwrap();
        let good = State {
            inbox_seen: BTreeMap::from([("dev-1".to_string(), 3)]),
            ..State::default()
        };
        save(d.path(), &good).unwrap();
        // A power cut: the next write left half a temporary file.
        fs::write(
            d.path().join("state.json.tmp"),
            b"{\"inbox_after\": 9, \"tr",
        )
        .unwrap();
        assert_eq!(load(d.path()).unwrap(), good);
        let next = State {
            inbox_seen: BTreeMap::from([("dev-1".to_string(), 4)]),
            ..State::default()
        };
        save(d.path(), &next).unwrap();
        assert_eq!(load(d.path()).unwrap(), next);
    }

    #[test]
    fn unpack_points_current_at_the_package() {
        let d = tempfile::tempdir().unwrap();
        let p1 = package(
            1,
            &[
                ("files/a.jpg", b"jpg"),
                ("files/b.txt", b"b"),
                ("scripts/x.sh", b"#!/bin/sh\n"),
            ],
        );
        unpack(d.path(), &p1).unwrap();
        let cur = d.path().join("current");
        assert_eq!(fs::read(cur.join("files/a.jpg")).unwrap(), b"jpg");
        let mode = |p: &str| fs::metadata(cur.join(p)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("scripts/x.sh"), 0o755);
        assert_eq!(mode("files/b.txt"), 0o644);
        let p2 = package(2, &[("files/b.txt", b"b2")]);
        unpack(d.path(), &p2).unwrap();
        assert!(!cur.join("files/a.jpg").exists());
        assert_eq!(fs::read(cur.join("files/b.txt")).unwrap(), b"b2");
    }

    #[test]
    fn each_package_has_its_own_immutable_dir() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let p1 = package(1, &[("files/a.txt", b"v1")]);
        unpack(d.path(), &p1).unwrap();
        let v1 = version_dir(d.path(), &p1);
        let ino = fs::metadata(v1.join("files/a.txt")).unwrap().ino();
        let p2 = package(2, &[("files/a.txt", b"v2")]);
        unpack(d.path(), &p2).unwrap();
        // v1's directory is still there unchanged (a running round can still read it); current points to v2.
        assert_eq!(fs::read(v1.join("files/a.txt")).unwrap(), b"v1");
        assert_eq!(fs::metadata(v1.join("files/a.txt")).unwrap().ino(), ino);
        assert_eq!(
            fs::read(d.path().join("current/files/a.txt")).unwrap(),
            b"v2"
        );
        assert_eq!(current_version_name(d.path()), Some(version_name(&p2)));
        // Unpacking the same package again does not rewrite its directory.
        let ino2 = fs::metadata(version_dir(d.path(), &p2).join("files/a.txt"))
            .unwrap()
            .ino();
        unpack(d.path(), &p2).unwrap();
        assert_eq!(
            fs::metadata(version_dir(d.path(), &p2).join("files/a.txt"))
                .unwrap()
                .ino(),
            ino2
        );
        // current cannot be read: nothing is removed.
        let link = d.path().join("current");
        let target = fs::read_link(&link).unwrap();
        fs::remove_file(&link).unwrap();
        gc_keep_current(d.path(), None);
        assert!(v1.exists() && version_dir(d.path(), &p2).exists());
        std::os::unix::fs::symlink(target, &link).unwrap();
        gc_keep_current(d.path(), None);
        assert!(!v1.exists());
        assert!(version_dir(d.path(), &p2).exists());
    }
}
