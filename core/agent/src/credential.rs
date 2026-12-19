//! The device credential (protocol §3.1): a `device_id` (UUID v4 text) and a secret of 32 random bytes (b64url), one
//! per joined school, sent on every device call about that school. They are kept in the index of schools on the
//! encrypted root ([`crate::school`]), which makes, renews and removes them under its lock; an erase wipes them with
//! the root.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use anyhow::{bail, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bundle::wire;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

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

    pub(crate) fn check(&self) -> Result<()> {
        if !wire::is_ident(&self.device_id) || !wire::is_device_secret(&self.secret) {
            bail!("not a valid device credential");
        }
        Ok(())
    }
}

pub(crate) fn not_found(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}
