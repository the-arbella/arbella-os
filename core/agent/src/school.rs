//! The schools this computer joined, on the encrypted root (design §6.2-§6.7, protocol §3.1, §4.1, §5.3 step 8).
//!
//! `<state_dir>/schools.json` ([`Schools`]) is the one commit point: the joined schools in join order, each with its
//! device credential, the content keys it holds, the accepted version and the name of its stored envelope
//! (`<state_dir>/packages/<name>`); the selected school; the school of each local account (the school of its last
//! sign-in, design §6.7); and the credentials made for schools not joined yet (protocol §3.1: made before that school's
//! first join call, reused by a retried join, renewed only on `secret_mismatch`). An envelope is written (fsync,
//! rename, fsync of the directory) before the index that names it, so a power cut leaves the old index or the new one,
//! each with its envelopes on disk. No index, or one without schools: the computer is free.
//!
//! Each school is its own space (SchoolKeepsItsOwn): every change rewrites the index from what it read under [`lock`],
//! touching only the school it is about. The version of a school is the floor for its later envelopes
//! (VersionNeverDecreases): it survives restarts because it is read from here, never kept only in memory.
//!
//! [`lock`] serializes the writers across processes: pam-session's join and selection, the selection and removal from
//! the sign-in screen, the resident agent's acceptance of a fetched version, and the login step's write of
//! `os-expected-org` (which must name the selected school: ExpectedOrgNeverFree).
//!
//! Every change of the schools, the selection or an account's school also writes the sign-in screen's public view
//! ([`PUBLIC_FILE`], [`publish`]); each school's logo sits beside it ([`publish_logo`]).
//!
//! Model: `join/spec/Join.tla` (StoreRecord, DropRecord, Select, SelAfter).

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use bundle::package::ContentKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::credential::{not_found, DeviceCred};
use crate::safefs;

/// The index of the joined schools, in the state directory.
pub const SCHOOLS_FILE: &str = "schools.json";
/// The stored envelopes.
pub const PACKAGES: &str = "packages";
/// The lock file of [`lock`].
pub const LOCK_FILE: &str = "school.lock";
/// How long a writer waits for [`lock`]: the other holder only writes a few small files.
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(30);
/// The sign-in screen's view of the schools (world-readable), relative to the system root.
pub const PUBLIC_FILE: &str = "var/lib/os-public/schools.json";
/// The schools' logos (world-readable), relative to the system root: `<school key>.png` ([`school_key`]).
pub const PUBLIC_LOGOS: &str = "var/lib/os-public/schools";
/// Which device id each joined school knows this computer by, for the broker (root 0600, in [`ORG_DIR`] beside
/// `os-expected-org`); none on a free computer.
///
/// [`ORG_DIR`]: crate::system::login::ORG_DIR
pub const DEVICE_IDS_FILE: &str = "os-device-ids";
/// The largest logo shown (as `branding`).
pub const MAX_LOGO_BYTES: usize = crate::system::branding::MAX_LOGO_BYTES;

/// What the computer holds of one joined school.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct School {
    pub school_id: String,
    pub school_name: String,
    /// The device credential registered for this school by its join (protocol §3.1).
    pub credential: DeviceCred,
    /// The content keys of this school the computer holds (their numbers distinct).
    pub keys: Vec<ContentKey>,
    /// The accepted version: the floor for every later envelope of this school.
    pub version: u64,
    /// The file name of the accepted envelope under [`PACKAGES`].
    pub package: String,
}

/// The joined schools, the selection, the accounts' schools and the credentials of schools not joined yet.
///
/// Read with [`load`]; changed only by this module's functions under the [`lock`], which keep its rules: the school
/// ids are distinct, a school is selected exactly when one is joined and the selected one is joined (SelectedIsJoined),
/// an account's school is joined, and no pending credential is for a joined school.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schools {
    joined: Vec<School>,
    selected: Option<String>,
    people: BTreeMap<String, String>,
    pending: BTreeMap<String, DeviceCred>,
}

impl Schools {
    /// The joined schools, in join order (the first is the earliest joined school still on the computer).
    pub fn joined(&self) -> &[School] {
        &self.joined
    }

    /// No school: the computer is free.
    pub fn is_free(&self) -> bool {
        self.joined.is_empty()
    }

    pub fn get(&self, school_id: &str) -> Option<&School> {
        self.joined.iter().find(|s| s.school_id == school_id)
    }

    /// The selected school (`None` only on a free computer).
    pub fn selected(&self) -> Option<&School> {
        self.selected.as_deref().and_then(|id| self.get(id))
    }

    /// The earliest joined school still on the computer.
    pub fn first(&self) -> Option<&School> {
        self.joined.first()
    }

    /// The school of the local account `login` (the school of its last sign-in).
    pub fn school_of(&self, login: &str) -> Option<&School> {
        self.people
            .get(&login.to_ascii_lowercase())
            .and_then(|id| self.get(id))
    }

    /// The local accounts and their schools.
    pub fn people(&self) -> &BTreeMap<String, String> {
        &self.people
    }

    fn check(&self) -> Result<()> {
        let mut ids = BTreeSet::new();
        for s in &self.joined {
            if !ids.insert(s.school_id.as_str()) {
                bail!("{SCHOOLS_FILE} names a school twice");
            }
            if !package_name_ok(&s.package) {
                bail!("{SCHOOLS_FILE} names a package file of an unexpected shape");
            }
            s.credential.check()?;
        }
        match &self.selected {
            None if self.joined.is_empty() => {}
            Some(id) if ids.contains(id.as_str()) => {}
            _ => bail!("{SCHOOLS_FILE}: the selected school is not a joined school"),
        }
        if self.people.values().any(|id| !ids.contains(id.as_str())) {
            bail!("{SCHOOLS_FILE}: an account's school is not a joined school");
        }
        for (id, c) in &self.pending {
            if ids.contains(id.as_str()) {
                bail!("{SCHOOLS_FILE}: a pending credential is for a joined school");
            }
            c.check()?;
        }
        Ok(())
    }
}

/// The cross-process lock of the schools (an exclusive `flock` on `<state_dir>/school.lock`), released when dropped.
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

/// The schools as stored; none on a free computer.
pub fn load(state_dir: &Path) -> Result<Schools> {
    let dir = match safefs::open_dir(state_dir, Path::new(""), false) {
        Ok(d) => d,
        Err(e) if not_found(&e) => return Ok(Schools::default()),
        Err(e) => return Err(e),
    };
    let Some(bytes) = safefs::read_at(&dir, SCHOOLS_FILE)? else {
        return Ok(Schools::default());
    };
    let s: Schools = serde_json::from_slice(&bytes)
        .with_context(|| format!("{SCHOOLS_FILE} is not an index of schools"))?;
    s.check()?;
    Ok(s)
}

/// The stored envelope of `s`.
pub fn envelope(state_dir: &Path, s: &School) -> Result<Vec<u8>> {
    let dir = safefs::open_dir(state_dir, Path::new(PACKAGES), false)?;
    safefs::read_at(&dir, &s.package)?
        .with_context(|| format!("the stored envelope {} is missing", s.package))
}

/// The credential a feedback ticket carries (protocol §4.7, plan Task 10 interface item 4): the school of the session's
/// person (`login`, the local account signed in), else the selected school's; `None` on a free computer.
pub fn ticket_credential(state_dir: &Path, login: Option<&str>) -> Result<Option<DeviceCred>> {
    let s = load(state_dir)?;
    let school = login.and_then(|l| s.school_of(l)).or_else(|| s.selected());
    Ok(school.map(|s| s.credential.clone()))
}

/// The credential for joining `school_id` (protocol §3.1): the one made before, else a new one, stored before the
/// first join call. Refused for a joined school: it never joins again.
pub fn credential_for_join(lock: &Lock, school_id: &str) -> Result<DeviceCred> {
    let mut s = load(lock.state_dir())?;
    if s.get(school_id).is_some() {
        bail!("the computer has joined this school already");
    }
    if let Some(c) = s.pending.get(school_id) {
        return Ok(c.clone());
    }
    let c = DeviceCred::fresh()?;
    s.pending.insert(school_id.to_string(), c.clone());
    save(lock, &s)?;
    log::info!("made a device credential {} to join a school", c.device_id);
    Ok(c)
}

/// Protocol §4.1 rule 5: a join answered `secret_mismatch` makes a new credential for its school. Refused for a joined
/// school: its credential is its membership.
pub fn renew_for_join(lock: &Lock, school_id: &str) -> Result<DeviceCred> {
    let mut s = load(lock.state_dir())?;
    if s.get(school_id).is_some() {
        bail!("a joined school keeps its device credential");
    }
    let c = DeviceCred::fresh()?;
    s.pending.insert(school_id.to_string(), c.clone());
    save(lock, &s)?;
    log::info!(
        "renewed the device credential to join a school: now {}",
        c.device_id
    );
    Ok(c)
}

/// What a join stores: the school, the credential that joined it, the key and the opened envelope.
pub struct NewSchool<'a> {
    pub school_id: &'a str,
    pub school_name: &'a str,
    pub credential: &'a DeviceCred,
    pub key: &'a ContentKey,
    pub version: u64,
    pub envelope: &'a [u8],
    /// The account signing in: its school becomes this one.
    pub login: &'a str,
}

/// The join's record (Join.tla CommitSecond, StoreRecord): the envelope, then the index with the school added last in
/// join order, selected, and the school of `login`. The credential must be the one stored for this school by
/// [`credential_for_join`] or [`renew_for_join`]. Refused for a joined school. The caller has written
/// `os-expected-org` for this school first (CommitFirst) and opened the envelope for it.
pub fn commit_join(lock: &Lock, root: &Path, n: &NewSchool<'_>) -> Result<School> {
    let mut s = load(lock.state_dir())?;
    if s.get(n.school_id).is_some() {
        bail!("the computer has joined this school already");
    }
    if s.pending.get(n.school_id) != Some(n.credential) {
        bail!("the credential that joined is not the one stored for this school");
    }
    let package = write_envelope(lock, n.school_id, n.version, n.envelope)?;
    let school = School {
        school_id: n.school_id.to_string(),
        school_name: n.school_name.to_string(),
        credential: n.credential.clone(),
        keys: vec![n.key.clone()],
        version: n.version,
        package,
    };
    s.pending.remove(n.school_id);
    s.joined.push(school.clone());
    s.selected = Some(n.school_id.to_string());
    s.people
        .insert(n.login.to_ascii_lowercase(), n.school_id.to_string());
    save(lock, &s)?;
    publish(root, &s);
    Ok(school)
}

/// Stores a newer version of a joined school (fetch, protocol §5.3 step 8): the envelope, then the index with the
/// school's version and, when new, `key`; then the school's other envelopes go. `None` when the school is no longer
/// joined (removed meanwhile): nothing is stored. The caller has opened `envelope` with `key` for this school at
/// `version`, not lower than the stored one.
pub fn store_version(
    lock: &Lock,
    school_id: &str,
    key: &ContentKey,
    version: u64,
    envelope: &[u8],
) -> Result<Option<School>> {
    let mut s = load(lock.state_dir())?;
    let Some(at) = s.joined.iter().position(|x| x.school_id == school_id) else {
        return Ok(None);
    };
    if version < s.joined[at].version {
        bail!("refusing to store a lower version than the accepted one");
    }
    let package = write_envelope(lock, school_id, version, envelope)?;
    let rec = &mut s.joined[at];
    rec.version = version;
    rec.package = package.clone();
    if !rec.keys.iter().any(|k| k.number == key.number) {
        rec.keys.push(key.clone());
    }
    let stored = rec.clone();
    save(lock, &s)?;
    remove_envelopes(lock, school_id, Some(&package));
    Ok(Some(stored))
}

/// Selects the joined school `school_id` (Join.tla Select, SignInHeld) and, with `login`, makes it that account's
/// school. False when the school is not joined: nothing changes.
pub fn select(lock: &Lock, root: &Path, school_id: &str, login: Option<&str>) -> Result<bool> {
    let mut s = load(lock.state_dir())?;
    if s.get(school_id).is_none() {
        return Ok(false);
    }
    let before = s.clone();
    s.selected = Some(school_id.to_string());
    if let Some(l) = login {
        s.people
            .insert(l.to_ascii_lowercase(), school_id.to_string());
    }
    if s != before {
        save(lock, &s)?;
        publish(root, &s);
    }
    Ok(true)
}

/// What a removal took away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    /// The accounts whose school it was.
    pub people: Vec<String>,
}

/// Removes the joined school `school_id` from the computer (design §6.7; Join.tla RemoveFirst, DropRecord): the index
/// without its record (its credential and keys), without its accounts, with the selection on the earliest joined school
/// left when it was the selected one (none when it was the last); then its envelopes and its logo. Other schools are
/// untouched. `None` when the school is not joined. The caller then writes `os-expected-org` for the selection
/// (RemoveSecond); the accounts' home folders are the caller's too ([`crate::removal::Homes`]).
pub fn remove(lock: &Lock, root: &Path, school_id: &str) -> Result<Option<Removed>> {
    let mut s = load(lock.state_dir())?;
    let Some(at) = s.joined.iter().position(|x| x.school_id == school_id) else {
        return Ok(None);
    };
    s.joined.remove(at);
    if s.selected.as_deref() == Some(school_id) {
        s.selected = s.joined.first().map(|x| x.school_id.clone());
    }
    let people: Vec<String> = s
        .people
        .iter()
        .filter(|(_, id)| id.as_str() == school_id)
        .map(|(l, _)| l.clone())
        .collect();
    s.people.retain(|_, id| id != school_id);
    save(lock, &s)?;
    remove_envelopes(lock, school_id, None);
    if let Err(e) = publish_logo(root, school_id, None) {
        log::warn!("removing the logo of a removed school: {e:#}");
    }
    publish(root, &s);
    Ok(Some(Removed { people }))
}

/// A school's name in file names: the first 16 hex digits of the SHA-256 of its id (an id is any protocol identifier,
/// not a safe file name).
pub fn school_key(school_id: &str) -> String {
    crate::apply::hex(&Sha256::digest(school_id.as_bytes()))[..16].to_string()
}

/// The public view of the schools (plan Task 10 interface item 1).
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicSchools {
    pub selected: String,
    pub schools: Vec<PublicSchool>,
    pub people: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicSchool {
    pub id: String,
    pub name: String,
    pub logo: Option<String>,
}

/// Writes what others read of the schools: [`DEVICE_IDS_FILE`], then [`PUBLIC_FILE`], each whatever becomes of the other.
///
/// Writes [`PUBLIC_FILE`] from `s` (0644, by rename), or removes it on a free computer. A school's logo is named when
/// its file is there ([`publish_logo`]). A failure is logged: the file is written again at the next change and at
/// every start of the agent.
pub fn publish(root: &Path, s: &Schools) {
    if let Err(e) = write_device_ids(root, s) {
        log::error!("writing {DEVICE_IDS_FILE}: {e:#}");
    }
    if let Err(e) = try_publish(root, s) {
        log::warn!("writing /{PUBLIC_FILE}: {e:#}");
    }
}

fn write_device_ids(root: &Path, s: &Schools) -> Result<()> {
    let rel = Path::new(crate::system::login::ORG_DIR);
    if s.is_free() {
        let dir = match safefs::open_dir(root, rel, false) {
            Ok(d) => d,
            Err(e) if not_found(&e) => return Ok(()),
            Err(e) => return Err(e),
        };
        if safefs::open_file_at(&dir, DEVICE_IDS_FILE)?.is_some() {
            safefs::remove_at(&dir, DEVICE_IDS_FILE)?;
        }
        return Ok(());
    }
    let mut text = String::from("# written by agent: <school id> <device id>\n");
    for x in &s.joined {
        text += &format!("{} {}\n", x.school_id, x.credential.device_id);
    }
    let dir = safefs::open_dir(root, rel, true)?;
    safefs::write_at(&dir, DEVICE_IDS_FILE, text.as_bytes(), 0o600)?;
    Ok(())
}

fn try_publish(root: &Path, s: &Schools) -> Result<()> {
    let (dir_rel, name) = PUBLIC_FILE.rsplit_once('/').context("public file path")?;
    let dir = safefs::open_dir(root, Path::new(dir_rel), true)?;
    let Some(selected) = s.selected() else {
        if safefs::open_file_at(&dir, name)?.is_some() {
            safefs::remove_at(&dir, name)?;
        }
        return Ok(());
    };
    let logos = match safefs::open_dir(root, Path::new(PUBLIC_LOGOS), false) {
        Ok(d) => Some(d),
        Err(e) if not_found(&e) => None,
        Err(e) => return Err(e),
    };
    let mut schools = Vec::new();
    for x in &s.joined {
        let file = format!("{}.png", school_key(&x.school_id));
        let logo = match &logos {
            Some(d) if safefs::open_file_at(d, &file)?.is_some() => {
                Some(format!("/{PUBLIC_LOGOS}/{file}"))
            }
            _ => None,
        };
        schools.push(PublicSchool {
            id: x.school_id.clone(),
            name: x.school_name.clone(),
            logo,
        });
    }
    let view = PublicSchools {
        selected: selected.school_id.clone(),
        schools,
        people: s.people.clone(),
    };
    let bytes = serde_json::to_vec(&view).context("encoding the public view of the schools")?;
    safefs::write_at(&dir, name, &bytes, 0o644)?;
    Ok(())
}

/// Writes (`Some`, at most [`MAX_LOGO_BYTES`]) or removes (`None`) the logo of `school_id` under [`PUBLIC_LOGOS`]
/// (0644). The caller then [`publish`]es, so the view names it.
pub fn publish_logo(root: &Path, school_id: &str, logo: Option<&[u8]>) -> Result<()> {
    let file = format!("{}.png", school_key(school_id));
    match logo {
        Some(bytes) => {
            if bytes.len() > MAX_LOGO_BYTES {
                bail!("the logo is larger than {MAX_LOGO_BYTES} bytes");
            }
            let dir = safefs::open_dir(root, Path::new(PUBLIC_LOGOS), true)?;
            safefs::set_mode(&dir, 0o755)?;
            safefs::write_at(&dir, &file, bytes, 0o644)?;
        }
        None => {
            let dir = match safefs::open_dir(root, Path::new(PUBLIC_LOGOS), false) {
                Ok(d) => d,
                Err(e) if not_found(&e) => return Ok(()),
                Err(e) => return Err(e),
            };
            if safefs::open_file_at(&dir, &file)?.is_some() {
                safefs::remove_at(&dir, &file)?;
            }
        }
    }
    Ok(())
}

/// The logo a school's settings name (`[school] logo`, a file of the package), when there is one of at most
/// [`MAX_LOGO_BYTES`].
pub fn logo_of(
    contents: &bundle::Contents,
    settings: &bundle::settings::Settings,
) -> Option<Vec<u8>> {
    let member = settings.school.logo.as_deref()?;
    contents
        .files
        .get(member)
        .filter(|b| b.len() <= MAX_LOGO_BYTES)
        .cloned()
}

fn save(lock: &Lock, s: &Schools) -> Result<()> {
    s.check()?;
    let dir = crate::state::ensure_state_dir(lock.state_dir())?;
    let bytes = serde_json::to_vec(s).context("encoding the index of schools")?;
    safefs::write_at(&dir, SCHOOLS_FILE, &bytes, 0o600)
        .with_context(|| format!("writing {SCHOOLS_FILE}"))?;
    Ok(())
}

/// Writes the envelope of `school_id` at `version` under [`PACKAGES`]; returns its file name.
fn write_envelope(lock: &Lock, school_id: &str, version: u64, envelope: &[u8]) -> Result<String> {
    let root = crate::state::ensure_state_dir(lock.state_dir())?;
    let pkgs = safefs::open_dir_at(&root, Path::new(PACKAGES), true)?;
    safefs::set_mode(&pkgs, 0o700)?;
    let digest = crate::apply::hex(&Sha256::digest(envelope));
    let name = format!(
        "{}-v{version}-{}.envelope",
        school_key(school_id),
        &digest[..16]
    );
    safefs::write_at(&pkgs, &name, envelope, 0o600)
        .with_context(|| format!("writing the envelope {name}"))?;
    Ok(name)
}

/// Removes the envelopes of `school_id`, but `keep`. Failures are logged: a left envelope is unreadable without the
/// school's keys, which went with the index.
fn remove_envelopes(lock: &Lock, school_id: &str, keep: Option<&str>) {
    let prefix = format!("{}-", school_key(school_id));
    let pkgs = match safefs::open_dir(lock.state_dir(), Path::new(PACKAGES), false) {
        Ok(d) => d,
        Err(e) => {
            if !not_found(&e) {
                log::warn!("listing the stored envelopes failed: {e:#}");
            }
            return;
        }
    };
    let names = match safefs::list_at(&pkgs) {
        Ok(n) => n,
        Err(e) => {
            log::warn!("listing the stored envelopes failed: {e:#}");
            return;
        }
    };
    for other in names
        .into_iter()
        .filter(|n| n.starts_with(&prefix) && Some(n.as_str()) != keep)
    {
        if let Err(e) = safefs::remove_at(&pkgs, &other) {
            log::warn!("removing the envelope {other} failed: {e:#}");
        }
    }
}

fn package_name_ok(n: &str) -> bool {
    n.ends_with(".envelope")
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

/// Tests elsewhere: joins `school_id` on the computer at `state_dir` (no platform), with version 1 and a test envelope.
#[cfg(test)]
pub(crate) fn test_join(state_dir: &Path, root: &Path, school_id: &str, login: &str) -> School {
    let lock = lock(state_dir, LOCK_TIMEOUT).unwrap();
    let cred = credential_for_join(&lock, school_id).unwrap();
    commit_join(
        &lock,
        root,
        &NewSchool {
            school_id,
            school_name: "School",
            credential: &cred,
            key: &bundle::vectors::v2_content_key(1),
            version: 1,
            envelope: b"envelope",
            login,
        },
    )
    .unwrap()
}

#[cfg(test)]
mod tests;
