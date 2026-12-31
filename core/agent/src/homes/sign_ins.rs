//! Who signed in when, and how many days this computer has been in use since: the record behind the rule that the files of
//! a person who signed in in the last [`KEEP_DAYS`] days are never removed automatically.
//!
//! The clock of a computer cannot be trusted for this (a flat battery, a start without network), so two readings of it are
//! never compared. The record counts days instead: [`Record::count`] adds one on each new UTC date on which a round of
//! the cleanup finds the clock synchronized. A person's entry is the count at their last sign-in. A computer that is
//! switched off over the holidays counts nothing, and one that never gets the time removes nobody.
//!
//! One file, replaced whole, read and written under one `flock`: by the agent, and by `pam-session` before anything of the
//! session is opened ([`begin`]). The model is `spec/HomeCleanup.tla`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

use crate::login_queue;
use crate::runner::{Cmd, Runner};
use crate::safefs;
use crate::system::sessions::LOGIN_CMD_TIMEOUT;
use crate::system::SysPaths;

/// The record (0600, never leaves the computer).
pub const SIGN_INS: &str = "/var/lib/os-system/homes/sign-ins.json";
/// The same below `SysPaths::var_dir`.
const SIGN_INS_SUB: &str = "homes/sign-ins.json";
/// A record that cannot be read as one is renamed to this, in the same directory.
pub const SIGN_INS_BAD: &str = "sign-ins.json.bad";
/// The record of an image that did not count days. Found beside the record (after the update, or after a start of the older
/// image), it says that people signed in without being counted: everyone counts from now.
const EARLIER: &str = "last-login.json";
/// A bigger file is not a record.
const MAX_BYTES: u64 = 1024 * 1024;
/// Files are kept for this many days after the last sign-in.
pub const KEEP_DAYS: u32 = 30;
/// How long the agent waits for the lock. Its holders read and replace one small file, or rename one directory.
pub const LOCK_WAIT: Duration = Duration::from_secs(10);
/// How long a sign-in waits for it. Without the lock the sign-in goes on; its marker in the login queue protects the person
/// until the agent has written the record.
const PAM_LOCK_WAIT: Duration = Duration::from_secs(3);
/// An entry of somebody without a home stays this many days: a round can run before `pam_mkhomedir` has made it.
const KEEP_HOMELESS: u32 = 7;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The days counted so far.
    pub days: u32,
    /// The date counted last.
    pub date: Option<NaiveDate>,
    /// The count at each person's last sign-in, or at the last round that saw a session of theirs.
    pub people: BTreeMap<u32, u32>,
}

impl Record {
    /// Counts `today` unless it is the date counted last. Only for a synchronized clock ([`today`]).
    pub fn count(&mut self, today: NaiveDate) {
        if self.date != Some(today) {
            self.date = Some(today);
            self.days = self.days.saturating_add(1);
        }
    }

    /// `uid` has a session now.
    pub fn sign_in(&mut self, uid: u32) {
        self.people.insert(uid, self.days);
    }

    /// Everyone in `owners` without an entry counts from now; entries of people whose home is gone are dropped after
    /// [`KEEP_HOMELESS`].
    pub fn fill_unseen(&mut self, owners: &BTreeSet<u32>) {
        let days = self.days;
        self.people
            .retain(|u, day| owners.contains(u) || days.saturating_sub(*day) <= KEEP_HOMELESS);
        for uid in owners {
            self.people.entry(*uid).or_insert(days);
        }
    }

    /// Whether `uid` has been away for longer than [`KEEP_DAYS`]. The day of the sign-in itself can be counted after it,
    /// hence one more. Without an entry: no.
    pub fn away(&self, uid: u32) -> bool {
        self.people
            .get(&uid)
            .is_some_and(|day| self.days.saturating_sub(*day) > KEEP_DAYS + 1)
    }
}

/// The UTC date, if the kernel says the clock is synchronized. It says no after a start without network and as soon as the
/// clock is set by hand (measured 2026-12-30, systemd 259); systemd-timesyncd's own `synchronized` file stays after that.
pub fn today(runner: &dyn Runner, clock: &dyn Fn() -> DateTime<Utc>) -> Option<NaiveDate> {
    let cmd = Cmd::new("timedatectl", &["show", "-p", "NTPSynchronized", "--value"])
        .timeout(LOGIN_CMD_TIMEOUT);
    match runner.run(&cmd) {
        // The clock after the flag: it can be set right in between, never wrong again without the flag going
        Ok(o) if o.code == 0 && o.stdout.trim() == "yes" => Some(clock().date_naive()),
        Ok(_) => None,
        Err(e) => {
            log::warn!("homes: cannot ask whether the clock is synchronized: {e:#}");
            None
        }
    }
}

pub fn path_in(paths: &SysPaths) -> PathBuf {
    paths.var_dir.join(SIGN_INS_SUB)
}

/// Runs `f` on the record at `path` under its lock and writes the record back when it changed. `Err`: the lock or the file
/// could not be had, or the change is not on the disk.
pub fn with_record<T>(path: &Path, wait: Duration, f: impl FnOnce(&mut Record) -> T) -> Result<T> {
    make_dir(path)?;
    let _lock = crate::sysext::lock_file(&path.with_extension("lock"), wait)?;
    let on_disk = load(path)?;
    let mut record = on_disk.clone();
    let (parent, _) = super::split(path)?;
    let dir = safefs::open_abs_dir(parent, false)?;
    let earlier = safefs::mtime_at(&dir, EARLIER)?.is_some();
    if earlier {
        let days = record.days;
        record.people.values_mut().for_each(|day| *day = days);
    }
    let out = f(&mut record);
    if record != on_disk {
        save(path, &record)?;
    }
    if earlier {
        // Only now: until the reset is on the disk, the file is what remembers it
        if let Err(e) = safefs::remove_at(&dir, EARLIER) {
            log::warn!("homes: removing the older image's sign-in record failed: {e:#}");
        }
    }
    Ok(out)
}

/// Who signed in since the last day was counted. Without the lock: the file is only ever replaced whole.
/// Nobody when it cannot be read: only the disk quota asks, and it also asks logind.
pub fn signed_in_today(path: &Path) -> BTreeSet<u32> {
    let read = || -> Option<Record> {
        let (parent, name) = super::split(path).ok()?;
        let dir = safefs::open_abs_dir(parent, false).ok()?;
        let f = safefs::open_file_at(&dir, name).ok()??;
        serde_json::from_reader(f.take(MAX_BYTES)).ok()
    };
    read().map_or_else(BTreeSet::new, |r| {
        let today = r.people.iter().filter(|(_, day)| **day == r.days);
        today.map(|(uid, _)| *uid).collect()
    })
}

/// Writes down that `uids` signed in.
pub fn record(path: &Path, uids: &[u32], wait: Duration) -> Result<()> {
    with_record(path, wait, |r| {
        for uid in uids {
            r.sign_in(*uid);
        }
    })
}

/// What protects the person from the cleanup while `pam-session` runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Begun {
    /// The record has them.
    Recorded,
    /// The record could not be written; their marker is in the login queue already.
    Marked,
    /// Neither could be written.
    Unwritten,
}

/// `pam-session`, before the person's home is used. Never fails the sign-in.
pub fn begin(paths: &SysPaths, uid: u32) -> Begun {
    let Err(e) = record(&path_in(paths), &[uid], PAM_LOCK_WAIT) else {
        return Begun::Recorded;
    };
    login_queue::warn(&format!(
        "recording the sign-in failed; leaving a marker for the agent now: {e:#}"
    ));
    match login_queue::put(&paths.root, uid) {
        Ok(()) => Begun::Marked,
        Err(e) => {
            login_queue::warn(&format!("cannot write to the login queue: {e:#}"));
            Begun::Unwritten
        }
    }
}

/// `pam-session`, last: the login queue gets its marker and the agent is woken. One marker for one sign-in: the agent may
/// have taken an early one already, and a second one would run the person's login scripts twice.
pub fn finish(paths: &SysPaths, uid: u32, begun: Begun, runner: &dyn Runner) {
    match begun {
        Begun::Marked => login_queue::wake_agent(runner),
        Begun::Recorded | Begun::Unwritten => {
            // Always Ok: a failure is written to stderr there
            let _ = login_queue::enqueue_at(&paths.root, uid, runner);
        }
    }
}

/// The record; a missing file is an empty one, and so is one that cannot be read as a record (kept as [`SIGN_INS_BAD`]).
/// `Err`: the disk does not give the file.
fn load(path: &Path) -> Result<Record> {
    let (parent, name) = super::split(path)?;
    let dir = safefs::open_abs_dir(parent, false)?;
    let Some(f) = safefs::open_file_at(&dir, name)? else {
        return Ok(Record::default());
    };
    let mut buf = Vec::new();
    f.take(MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .context("reading the sign-in record")?;
    let parsed = (buf.len() as u64 <= MAX_BYTES)
        .then(|| serde_json::from_slice(&buf).ok())
        .flatten();
    match parsed {
        Some(r) => Ok(r),
        None => {
            log::warn!(
                "homes: the sign-in record is corrupt; renamed to {SIGN_INS_BAD}, everyone counts from now"
            );
            safefs::rename_at(&dir, name, SIGN_INS_BAD)
                .context("renaming the corrupt sign-in record")?;
            Ok(Record::default())
        }
    }
}

/// The directory of the record and the one above it, both root's 0700 (in PAM the group can be the person's); what is
/// above them must exist.
fn make_dir(path: &Path) -> Result<()> {
    let (parent, _) = super::split(path)?;
    let (var, sub) = super::split(parent)?;
    let var = safefs::open_abs_dir(var, true)?;
    login_queue::own_root_0700(&var)?;
    let dir = safefs::open_dir_at(&var, Path::new(sub), true)?;
    login_queue::own_root_0700(&dir)
}

fn save(path: &Path, record: &Record) -> Result<()> {
    let (parent, name) = super::split(path)?;
    let dir = safefs::open_abs_dir(parent, false)?;
    safefs::write_at(&dir, name, &serde_json::to_vec_pretty(record)?, 0o600)?;
    Ok(())
}

#[cfg(test)]
mod tests;
