//! What the schools' platform last said of their licences for this computer (protocol §4.4), and the one thing the
//! computer makes of it: while a joined school's last answer is `ended`, nobody's files are removed automatically.
//!
//! `<state_dir>/licence.json` holds the device ids whose last answer is `ended`. A device id is made for one join: a
//! school that is removed and joined again starts clean. No file: no school is ended. A file that cannot be read: every
//! joined school counts as ended, until it answers again.
//!
//! The login policy carries it to the cleanup: `from_bundle` ([`crate::system::login::LoginPolicy`]) is true only when
//! no joined school is ended. Written after every answer ([`take_answer`]), by the login step, and at every start of the
//! agent before the jobs run, always under the school lock ([`school::lock`]).
//!
//! In doubt the cleanup stops. Nobody signed in is interrupted by any of this, and no sign-in is decided here: the
//! platform does that. The model is `licence/spec/Licence.tla`.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use bundle::wire::Licence;
use serde::{Deserialize, Serialize};

use crate::safefs;
use crate::school::{self, Lock, Schools};
use crate::system::{login, SysPaths};

/// In the state directory, 0600.
pub const LICENCE_FILE: &str = "licence.json";

/// [`LICENCE_FILE`]. Fields a newer agent wrote are ignored; without `ended` the file is damaged.
#[derive(Serialize, Deserialize)]
struct Answers {
    ended: BTreeSet<String>,
}

fn read(lock: &Lock) -> Result<BTreeSet<String>> {
    let dir = safefs::open_dir(lock.state_dir(), Path::new(""), false)?;
    let Some(bytes) = safefs::read_at(&dir, LICENCE_FILE)? else {
        return Ok(BTreeSet::new());
    };
    let a: Answers = serde_json::from_slice(&bytes).context("not a list of answers")?;
    Ok(a.ended)
}

fn write(lock: &Lock, ended: BTreeSet<String>) -> Result<()> {
    let dir = safefs::open_dir(lock.state_dir(), Path::new(""), false)?;
    let bytes = serde_json::to_vec(&Answers { ended })?;
    safefs::write_at(&dir, LICENCE_FILE, &bytes, 0o600)?;
    Ok(())
}

/// The device ids of the joined schools that are ended.
fn ended(lock: &Lock, schools: &Schools) -> BTreeSet<String> {
    let joined = schools.joined().iter().map(|s| &s.credential.device_id);
    match read(lock) {
        Ok(ended) => joined.filter(|d| ended.contains(*d)).cloned().collect(),
        Err(e) => {
            log::warn!("{LICENCE_FILE}: {e:#}; every school counts as ended until it answers");
            joined.cloned().collect()
        }
    }
}

/// Whether the automatic cleanup must stand still: the computer has no school, or one of its schools is ended.
pub fn stops_cleanup(lock: &Lock, schools: &Schools) -> bool {
    schools.is_free() || !ended(lock, schools).is_empty()
}

/// Takes up the answer `l` to a report sent as `device_id`: the file, then the policy. An answer to a credential that is
/// no longer joined is dropped. A file that cannot be written is only logged, and the policy still goes by the answer.
/// While the list of schools cannot be read, nobody can say whose answer it is: the cleanup stops.
pub fn take_answer(paths: &SysPaths, device_id: &str, l: Licence, wait: Duration) -> Result<()> {
    let lock = school::lock(&paths.state_dir, wait)?;
    let schools = match school::load(lock.state_dir()) {
        Ok(s) => s,
        Err(e) => {
            login::stop_cleanup(paths)?;
            return Err(e);
        }
    };
    let mut joined = schools.joined().iter().map(|s| &s.credential.device_id);
    if !joined.any(|d| d == device_id) {
        return Ok(());
    }
    let mut ended = ended(&lock, &schools);
    match l {
        Licence::Ok => ended.remove(device_id),
        Licence::Ended => ended.insert(device_id.to_string()),
    };
    let stopped = !ended.is_empty();
    if let Err(e) = write(&lock, ended) {
        log::error!("storing the answer about the licence: {e:#}");
    }
    login::refresh_policy(&lock, paths, stopped)
}

#[cfg(test)]
mod tests;
