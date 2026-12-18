//! Fetching one joined school's settings (protocol §4.2, §4.3, §5.3), with that school's credential.
//!
//! `GET settings?after=<the school's stored version>`: `204` nothing new; `200` an envelope. When the envelope names a key
//! number the computer does not hold, it asks `GET key` once; if the answer is still not that number the envelope is
//! dropped and reported `key_unavailable`, and the same envelope (by its SHA-256) is never asked about again
//! (RemovedLearnsNoNewKey: a removed computer learns no new key and keeps what it has). The envelope opens with the
//! stored version as the floor (a lower one is `rollback`, an equal one changes nothing), the settings are checked,
//! and the envelope with its key and version is stored for that school on the encrypted root
//! ([`crate::school::store_version`]) before anything applies it (VersionNeverDecreases: the floor survives restarts
//! because it is read from there). An envelope opens only for the school whose credential fetched it
//! (PackageOfItsSchool: the school id is checked inside the signed package), and only with that school's keys.
//!
//! Errors of the call (no answer, `401` on a removed computer, `503`) come back as errors: the computer keeps its
//! settings and stays joined.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::path::Path;

use anyhow::Result;
use bundle::package::{self, ContentKey, Opened, PackageError};
use bundle::settings::DeviceIdent;
use bundle::Descriptor;
use sha2::{Digest, Sha256};

use crate::client::Client;
use crate::school::{self, School};

/// What one fetch did.
#[derive(Debug)]
pub enum Fetched {
    /// `204`, or an envelope of the version the computer has.
    Nothing,
    /// A newer version, stored.
    Accepted { school: School, opened: Opened },
    /// The envelope was refused (§5.4 `code`) and dropped; `sha256` identifies it.
    Refused { code: &'static str, sha256: String },
    /// The same envelope was refused before by this agent build: not looked at again.
    RefusedBefore,
}

/// One fetch for `school` with `client`, built from `school`'s credential (see the module docs). `refused_before` tells
/// an envelope this agent build refused before. A school removed from the computer meanwhile stores nothing. An
/// accepted version's logo goes to the public view under `root` ([`school::publish_logo`]) while the lock is held.
pub async fn fetch(
    client: &Client,
    root: &Path,
    state_dir: &Path,
    descriptor: &Descriptor,
    school: &School,
    ident: &DeviceIdent,
    refused_before: impl Fn(&str) -> bool,
) -> Result<Fetched> {
    let Some(env) = client.settings(school.version).await? else {
        return Ok(Fetched::Nothing);
    };
    let sha256 = crate::apply::hex(&Sha256::digest(&env.bytes));
    if refused_before(&sha256) {
        return Ok(Fetched::RefusedBefore);
    }
    let refused = |e: PackageError| Fetched::Refused {
        code: e.code(),
        sha256: sha256.clone(),
    };
    let number = match package::key_number(&env.bytes) {
        Ok(n) => n,
        Err(e) => return Ok(refused(e)),
    };
    let key: ContentKey = if let Some(k) = school.keys.iter().find(|k| k.number == number) {
        k.clone()
    } else {
        let k = client.key().await?;
        if k.number != number {
            log::warn!(
                "settings: the envelope needs key {number}, the platform gives key {}",
                k.number
            );
            return Ok(refused(PackageError::KeyUnavailable(number)));
        }
        k
    };
    let opened = match package::open(
        &env.bytes,
        std::slice::from_ref(&key),
        &descriptor.trust(),
        &school.school_id,
        Some(school.version),
    ) {
        Ok(o) => o,
        Err(e) => return Ok(refused(e)),
    };
    if opened.version == school.version {
        return Ok(Fetched::Nothing);
    }
    let settings = match crate::apply::load_settings(&opened.contents, ident) {
        Ok(s) => s,
        Err(e) => {
            log::warn!("settings v{} are refused: {e}", opened.version);
            return Ok(refused(PackageError::SettingsInvalid(e.to_string())));
        }
    };
    let lock = school::lock(state_dir, school::LOCK_TIMEOUT)?;
    let Some(stored) =
        school::store_version(&lock, &school.school_id, &key, opened.version, &env.bytes)?
    else {
        log::info!(
            "settings v{}: the school was removed meanwhile",
            opened.version
        );
        return Ok(Fetched::Nothing);
    };
    let logo = school::logo_of(&opened.contents, &settings.settings);
    if let Err(e) = school::publish_logo(root, &stored.school_id, logo.as_deref()) {
        log::warn!("settings v{}: the school's logo: {e:#}", opened.version);
    }
    school::publish(root, &school::load(state_dir)?);
    drop(lock);
    Ok(Fetched::Accepted {
        school: stored,
        opened,
    })
}

/// Opens the stored envelope of `school` (at boot: no network). Its own version is the floor.
pub fn open_stored(state_dir: &Path, descriptor: &Descriptor, school: &School) -> Result<Opened> {
    let env = school::envelope(state_dir, school)?;
    package::open(
        &env,
        &school.keys,
        &descriptor.trust(),
        &school.school_id,
        Some(school.version),
    )
    .map_err(|e| anyhow::anyhow!("the stored settings do not open: {e}"))
}

#[cfg(test)]
mod tests;
