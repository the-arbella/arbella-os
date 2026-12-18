//! The school this computer joined, on the encrypted root (design §6, protocol §4.1, §5.3 step 8).
//!
//! `<state_dir>/school.json` is the commit point: the school id and name, the content key that opened the accepted
//! envelope, the accepted version and the name of the stored envelope (`<state_dir>/packages/<name>`). The envelope is
//! written (fsync, rename, fsync of the directory) before the record, so a power cut leaves either the old record or
//! the new one, each with its envelope on disk. No record: the computer is free.
//!
//! The version in the record is the floor for every later envelope (VersionNeverDecreases): it survives restarts
//! because it is read from here, never kept only in memory.
//!
//! [`lock`] serializes the writers across processes: pam-session's join, the credential's creation and renewal, and
//! the free computer's login step (which must not remove `os-expected-org` that a join just wrote).

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use bundle::package::ContentKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::credential::not_found;
use crate::safefs;

/// The record of the joined school.
pub const SCHOOL_FILE: &str = "school.json";
/// The stored envelopes.
pub const PACKAGES: &str = "packages";
/// The lock file of [`lock`].
pub const LOCK_FILE: &str = "school.lock";
/// How long a writer waits for [`lock`]: the other holder only writes a few small files.
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// What the computer holds of its school.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct School {
    pub school_id: String,
    pub school_name: String,
    /// The content key that opened the accepted envelope (later envelopes of the same key open with it).
    pub key: ContentKey,
    /// The accepted version: the floor for every later envelope.
    pub version: u64,
    /// The file name of the accepted envelope under [`PACKAGES`].
    pub package: String,
}

/// The cross-process lock of the school record and the credential (an exclusive `flock` on
/// `<state_dir>/school.lock`), released when dropped.
pub struct Lock {
    _fd: OwnedFd,
    state_dir: PathBuf,
}

impl Lock {
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }
}

/// Takes the lock, creating the state directory (0700) when missing; waits up to `timeout`.
pub fn lock(state_dir: &Path, timeout: Duration) -> Result<Lock> {
    crate::state::ensure_state_dir(state_dir)?;
    let fd = crate::sysext::lock_file(&state_dir.join(LOCK_FILE), timeout)?;
    Ok(Lock {
        _fd: fd,
        state_dir: state_dir.to_path_buf(),
    })
}

/// The joined school; `None` on a free computer.
pub fn load(state_dir: &Path) -> Result<Option<School>> {
    let dir = match safefs::open_dir(state_dir, Path::new(""), false) {
        Ok(d) => d,
        Err(e) if not_found(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let Some(bytes) = safefs::read_at(&dir, SCHOOL_FILE)? else {
        return Ok(None);
    };
    let s: School = serde_json::from_slice(&bytes)
        .with_context(|| format!("{SCHOOL_FILE} is not a school record"))?;
    if !package_name_ok(&s.package) {
        bail!("{SCHOOL_FILE} names a package file of an unexpected shape");
    }
    Ok(Some(s))
}

/// The stored envelope the record names.
pub fn envelope(state_dir: &Path, s: &School) -> Result<Vec<u8>> {
    let dir = safefs::open_dir(state_dir, Path::new(PACKAGES), false)?;
    safefs::read_at(&dir, &s.package)?
        .with_context(|| format!("the stored envelope {} is missing", s.package))
}

/// Stores an opened envelope and its record (see the module docs), then removes the other stored envelopes. The
/// caller has opened `envelope` with `key` for `school_id` at `version` (package::open), not lower than the record's.
pub fn store(
    lock: &Lock,
    school_id: &str,
    school_name: &str,
    key: &ContentKey,
    version: u64,
    envelope: &[u8],
) -> Result<School> {
    let state_dir = lock.state_dir();
    let root = crate::state::ensure_state_dir(state_dir)?;
    let pkgs = safefs::open_dir_at(&root, Path::new(PACKAGES), true)?;
    safefs::set_mode(&pkgs, 0o700)?;
    let digest = crate::apply::hex(&Sha256::digest(envelope));
    let name = format!("v{version}-{}.envelope", &digest[..16]);
    safefs::write_at(&pkgs, &name, envelope, 0o600)
        .with_context(|| format!("writing the envelope {name}"))?;
    let s = School {
        school_id: school_id.to_string(),
        school_name: school_name.to_string(),
        key: key.clone(),
        version,
        package: name.clone(),
    };
    let bytes = serde_json::to_vec(&s).context("encoding the school record")?;
    safefs::write_at(&root, SCHOOL_FILE, &bytes, 0o600)
        .with_context(|| format!("writing {SCHOOL_FILE}"))?;
    for other in safefs::list_at(&pkgs)?
        .into_iter()
        .filter(|n| *n != name)
    {
        if let Err(e) = safefs::remove_at(&pkgs, &other) {
            log::warn!("removing the old envelope {other} failed: {e:#}");
        }
    }
    Ok(s)
}

fn package_name_ok(n: &str) -> bool {
    n.ends_with(".envelope")
        && n.starts_with('v')
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}
