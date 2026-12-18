//! The stand-in's data: schools, computers, access tokens, escrows. Serialized as one JSON
//! file when `--state` is given. Device secrets are never stored, only their HMAC.

use std::collections::BTreeMap;

use bundle::package::ContentKey;
use bundle::wire::Status;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct State {
    /// b64url of the 32-byte key the device secrets are HMACed with.
    pub server_key: String,
    pub schools: BTreeMap<String, School>,
    pub devices: BTreeMap<String, Device>,
    pub tokens: BTreeMap<String, Person>,
    pub escrows: Vec<Escrow>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct School {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// Every key the school ever had, oldest first; the last one is current. Old keys are kept
    /// and never handed out again.
    pub keys: Vec<ContentKey>,
    pub latest: Option<Latest>,
}

impl School {
    pub fn current_key(&self) -> &ContentKey {
        self.keys.last().expect("a school always has a content key")
    }
}

/// The latest published version: the signed archive, and its envelope under the current key.
#[derive(Debug, Serialize, Deserialize)]
pub struct Latest {
    pub version: u64,
    /// b64 of the signed archive.
    pub archive: String,
    /// b64 of the envelope sealed with the school's current key.
    pub envelope: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Device {
    pub device_id: String,
    /// b64url of HMAC-SHA256(server key, secret).
    pub secret_hmac: String,
    pub school_id: String,
    pub serial: Option<String>,
    pub model: Option<String>,
    pub login_name: String,
    pub joined_at: i64,
    pub removed: bool,
    pub status: Option<Status>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Person {
    pub login_name: String,
    pub org: Option<String>,
    pub expires_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Escrow {
    pub device_id: String,
    pub luks_uuid: String,
    pub recipient: String,
    pub sha256: String,
    pub recovery_key_age: String,
    pub created_at: i64,
}
