//! Ed25519 keys and the signature file inside a package (design
//! `docs/specs/2026-12-18-settings-and-binding-design.md` §5.3).
//!
//! A signature is checked only against the keys the caller passes in (the platform's settings
//! keys of the descriptor); what a signature signs is decided by the caller, and [`crate::package`]
//! owns the message of a settings package.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

use crate::BundleError;

/// The signature algorithm of a key. Ed25519 is the only one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum KeyAlg {
    #[serde(rename = "ed25519")]
    Ed25519,
}

impl KeyAlg {
    /// The spelling in the signature file.
    pub fn as_str(self) -> &'static str {
        match self {
            KeyAlg::Ed25519 => "ed25519",
        }
    }
}

/// One trusted signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct TrustKey {
    /// The key's name; signatures name the key by it.
    pub id: String,
    /// The key type.
    pub alg: KeyAlg,
    /// Standard base64 of the 32 public key bytes.
    pub public_key: String,
}

pub trait Signer {
    fn key_id(&self) -> &str;
    fn sign(&self, msg: &[u8]) -> Vec<u8>;
}

pub struct Ed25519Signer {
    id: String,
    pair: Ed25519KeyPair,
}

impl Ed25519Signer {
    pub fn generate_pkcs8() -> Vec<u8> {
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .expect("the system random source is unavailable")
            .as_ref()
            .to_vec()
    }

    pub fn from_pkcs8(id: &str, pkcs8: &[u8]) -> Result<Self, BundleError> {
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|e| {
            BundleError::Invalid(format!("The private key is not valid PKCS#8 Ed25519: {e}"))
        })?;
        Ok(Ed25519Signer {
            id: id.to_string(),
            pair,
        })
    }

    /// The key with this 32-byte Ed25519 seed (RFC 8032 private key).
    pub fn from_seed(id: &str, seed: &[u8; 32]) -> Self {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed)
            .expect("a 32-byte seed is always a valid Ed25519 private key");
        Ed25519Signer {
            id: id.to_string(),
            pair,
        }
    }

    pub fn trust_key(&self) -> TrustKey {
        TrustKey {
            id: self.id.clone(),
            alg: KeyAlg::Ed25519,
            public_key: STANDARD.encode(self.pair.public_key().as_ref()),
        }
    }
}

impl Signer for Ed25519Signer {
    fn key_id(&self) -> &str {
        &self.id
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.pair.sign(msg).as_ref().to_vec()
    }
}

/// The content of a package's `signature` file (TOML).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SignatureFile {
    pub key_id: String,
    pub alg: KeyAlg,
    /// Standard base64 of the 64-byte signature.
    pub sig: String,
}

impl SignatureFile {
    pub fn to_toml(&self) -> String {
        toml::to_string(self).expect("a SignatureFile holds only strings and always serializes")
    }
}

/// Whether `sig` is a signature of `msg` by the key of `trust` that it names; returns that key.
///
/// - A `key_id` that is not in `trust` is `UnknownKey`.
/// - The signature file's `alg` must equal the key's, else `BadSignature`.
pub fn verify_signature<'a>(
    msg: &[u8],
    sig: &SignatureFile,
    trust: &'a [TrustKey],
) -> Result<&'a TrustKey, BundleError> {
    let key = trust
        .iter()
        .find(|k| k.id == sig.key_id)
        .ok_or_else(|| BundleError::UnknownKey(sig.key_id.clone()))?;
    if sig.alg != key.alg {
        return Err(BundleError::BadSignature);
    }
    let b64 = |s: &str| STANDARD.decode(s).map_err(|_| BundleError::BadSignature);
    let public = b64(&key.public_key)?;
    let raw_sig = b64(&sig.sig)?;
    UnparsedPublicKey::new(&ED25519, public)
        .verify(msg, &raw_sig)
        .map_err(|_| BundleError::BadSignature)?;
    Ok(key)
}
