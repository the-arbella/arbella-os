//! The device credential (protocol §3.1): a `device_id` (UUID v4 text) and a secret of 32 random bytes (b64url),
//! created once on the encrypted root (`<state_dir>/credential.json`, 0600 in the 0700 state directory) and sent on
//! every device call. An erase wipes it with the root; the next join registers a new one.
//!
//! Creation and renewal happen under the school lock ([`crate::school::Lock`]): pam-session (joining at sign-in)
//! and the resident agent are separate processes, and two device ids for one computer would break its joins.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::path::Path;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bundle::wire;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::safefs;
use crate::school::Lock;

/// The credential's file in the state directory.
pub const CREDENTIAL_FILE: &str = "credential.json";

/// The computer's credential. `Debug` never prints the secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceCred {
    pub device_id: String,
    pub secret: String,
}

impl std::fmt::Debug for DeviceCred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceCred")
            .field("device_id", &self.device_id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl DeviceCred {
    /// A new credential: a UUID v4 and 32 bytes from the system's randomness.
    pub fn fresh() -> Result<DeviceCred> {
        let mut b = [0u8; 32];
        SystemRandom::new()
            .fill(&mut b)
            .map_err(|_| anyhow::anyhow!("the system's randomness failed"))?;
        Ok(DeviceCred {
            device_id: uuid::Uuid::new_v4().to_string(),
            secret: URL_SAFE_NO_PAD.encode(b),
        })
    }

    fn check(&self) -> Result<()> {
        if !wire::is_ident(&self.device_id) || !wire::is_device_secret(&self.secret) {
            bail!("{CREDENTIAL_FILE} does not hold a valid device credential");
        }
        Ok(())
    }
}

/// The stored credential; `None` when there is none yet.
pub fn load(state_dir: &Path) -> Result<Option<DeviceCred>> {
    let dir = match safefs::open_dir(state_dir, Path::new(""), false) {
        Ok(d) => d,
        Err(e) if not_found(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let Some(bytes) = safefs::read_at(&dir, CREDENTIAL_FILE)? else {
        return Ok(None);
    };
    let c: DeviceCred = serde_json::from_slice(&bytes)
        .with_context(|| format!("{CREDENTIAL_FILE} is not a device credential"))?;
    c.check()?;
    Ok(Some(c))
}

/// The stored credential, created first when there is none. Under the school lock, so two processes never create two.
pub fn load_or_create(lock: &Lock) -> Result<DeviceCred> {
    if let Some(c) = load(lock.state_dir())? {
        return Ok(c);
    }
    let c = DeviceCred::fresh()?;
    store(lock, &c)?;
    log::info!("created the device credential {}", c.device_id);
    Ok(c)
}

/// Protocol §4.1 rule 6: a free computer whose join was answered `secret_mismatch` makes a new credential. Refused on
/// a joined computer (its credential is its membership).
pub fn renew(lock: &Lock) -> Result<DeviceCred> {
    if crate::school::load(lock.state_dir())?.is_some() {
        bail!("a joined computer keeps its device credential");
    }
    let c = DeviceCred::fresh()?;
    store(lock, &c)?;
    log::info!("renewed the device credential: now {}", c.device_id);
    Ok(c)
}

fn store(lock: &Lock, c: &DeviceCred) -> Result<()> {
    let dir = crate::state::ensure_state_dir(lock.state_dir())?;
    let bytes = serde_json::to_vec(c).context("encoding the device credential")?;
    safefs::write_at(&dir, CREDENTIAL_FILE, &bytes, 0o600)
        .with_context(|| format!("writing {CREDENTIAL_FILE}"))?;
    Ok(())
}

pub(crate) fn not_found(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}
