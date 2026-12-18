//! Settings packages of protocol v2 (`docs/protocol.md` §5): the platform's signature over the
//! archive and the envelope that encrypts it with a school's content key.
//!
//! The archive layout and [`content_digest`] are those of [`crate::archive`]. The platform signs
//! `b"arbella-settings-v1\n" || content_digest` with a key the image's descriptor names
//! ([`crate::descriptor`]), then seals the archive with ChaCha20-Poly1305 (RFC 8439) under the
//! school's current content key. [`open`] undoes both and checks the header fields; running the
//! checker on the whole text is the caller's last step (§5.3 step 7).

use std::fmt;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::{
    content_digest, read_archive, verify_signature, write_archive, Contents, Ed25519Signer, KeyAlg,
    SignatureFile, Signer as _, TrustKey, MAX_BUNDLE_BYTES,
};

/// The prefix of the message the platform signs (§5.1).
pub const SETTINGS_MESSAGE_PREFIX: &[u8] = b"arbella-settings-v1\n";
/// The prefix of the envelope's associated data (§5.2), followed by the key number.
pub const ENVELOPE_AAD_PREFIX: &[u8] = b"arbella-settings-enc-v1\n";
/// Key number (4) and nonce (12) before the ciphertext.
pub const ENVELOPE_HEADER: usize = 16;
/// The Poly1305 tag after the ciphertext.
pub const ENVELOPE_TAG: usize = 16;
/// The largest envelope a computer reads: the largest archive plus header and tag.
pub const MAX_ENVELOPE_BYTES: usize = MAX_BUNDLE_BYTES + ENVELOPE_HEADER + ENVELOPE_TAG;
/// The only settings format (design §5).
pub const SETTINGS_FORMAT: i64 = 1;

/// Why a computer refused an envelope (§5.4). [`PackageError::code`] is the wire code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PackageError {
    #[error("content key {0} is not available")]
    KeyUnavailable(u32),
    #[error("the settings package cannot be decrypted")]
    DecryptFailed,
    #[error("the settings archive is invalid: {0}")]
    ArchiveInvalid(String),
    #[error("the settings signature is not the platform's")]
    SignatureInvalid,
    #[error("the settings header is invalid: {0}")]
    HeaderInvalid(String),
    #[error("the settings are for another school")]
    SchoolMismatch,
    #[error("the settings version {offered} is lower than the current {current}")]
    Rollback { current: u64, offered: u64 },
    #[error("the settings are invalid: {0}")]
    SettingsInvalid(String),
}

impl PackageError {
    pub fn code(&self) -> &'static str {
        match self {
            PackageError::KeyUnavailable(_) => "key_unavailable",
            PackageError::DecryptFailed => "decrypt_failed",
            PackageError::ArchiveInvalid(_) => "archive_invalid",
            PackageError::SignatureInvalid => "signature_invalid",
            PackageError::HeaderInvalid(_) => "header_invalid",
            PackageError::SchoolMismatch => "school_mismatch",
            PackageError::Rollback { .. } => "rollback",
            PackageError::SettingsInvalid(_) => "settings_invalid",
        }
    }
}

/// Whether `s` is a school id: a UUID in its canonical text form, lowercase hex in 8-4-4-4-12
/// groups (36 characters). One spelling only, so comparing ids is plain string equality.
pub fn valid_school_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}

/// The id of a platform settings key: `pk-` and the first 4 bytes of sha256(raw key) in hex.
pub fn platform_key_id(public_key: &[u8]) -> String {
    let d = Sha256::digest(public_key);
    format!("pk-{}", hex(&d[..4]))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The message the platform signs: [`SETTINGS_MESSAGE_PREFIX`] and the content digest.
pub fn settings_message(c: &Contents) -> Vec<u8> {
    let mut m = SETTINGS_MESSAGE_PREFIX.to_vec();
    m.extend_from_slice(&content_digest(c));
    m
}

/// The platform's side (and the stand-in's): sign `c` and write the archive. The signer's id
/// must be [`platform_key_id`] of its public key; a computer looks the key up by that id.
pub fn sign_package(c: &Contents, signer: &Ed25519Signer) -> Result<Vec<u8>, crate::BundleError> {
    let sig = SignatureFile {
        key_id: signer.key_id().to_string(),
        alg: KeyAlg::Ed25519,
        sig: STANDARD.encode(signer.sign(&settings_message(c))),
    };
    write_archive(c, &sig.to_toml())
}

/// A school's content key: its number and 32 secret bytes. On the wire
/// `{"number": n, "key": "<b64url>"}`.
#[derive(Clone, PartialEq, Eq)]
pub struct ContentKey {
    pub number: u32,
    pub key: [u8; 32],
}

impl fmt::Debug for ContentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentKey")
            .field("number", &self.number)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Only ever in answers, so unknown fields are ignored (protocol §3).
#[derive(Serialize, Deserialize)]
struct ContentKeyWire {
    number: u32,
    key: String,
}

impl Serialize for ContentKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        ContentKeyWire {
            number: self.number,
            key: URL_SAFE_NO_PAD.encode(self.key),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for ContentKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let w = ContentKeyWire::deserialize(d)?;
        if w.number == 0 {
            return Err(D::Error::custom("content key number must be at least 1"));
        }
        let key = decode_key32(&w.key).ok_or_else(|| {
            D::Error::custom("content key must be 32 bytes, URL-safe base64 without padding")
        })?;
        Ok(ContentKey {
            number: w.number,
            key,
        })
    }
}

/// Strict b64url of exactly 32 bytes (43 characters, canonical trailing bits).
pub fn decode_key32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 43 {
        return None;
    }
    let v = URL_SAFE_NO_PAD.decode(s).ok()?;
    let k: [u8; 32] = v.try_into().ok()?;
    // The engine accepts non-canonical trailing bits by default only when configured to; check
    // by re-encoding so one key has one text.
    (URL_SAFE_NO_PAD.encode(k) == s).then_some(k)
}

fn aad(number: u32) -> Vec<u8> {
    let mut a = ENVELOPE_AAD_PREFIX.to_vec();
    a.extend_from_slice(&number.to_be_bytes());
    a
}

fn aead_key(k: &ContentKey) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &k.key).expect("32-byte key"))
}

/// Seal a signed archive under `key` with `nonce` (§5.2). The caller supplies a fresh random
/// nonce for every envelope; tests and vectors use fixed ones.
pub fn seal(archive: &[u8], key: &ContentKey, nonce: [u8; 12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENVELOPE_HEADER + archive.len() + ENVELOPE_TAG);
    out.extend_from_slice(&key.number.to_be_bytes());
    out.extend_from_slice(&nonce);
    let mut body = archive.to_vec();
    aead_key(key)
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(key.number)),
            &mut body,
        )
        .expect("ChaCha20-Poly1305 seals any length below its limit");
    out.extend_from_slice(&body);
    out
}

/// The content key number an envelope names.
pub fn key_number(envelope: &[u8]) -> Result<u32, PackageError> {
    if envelope.len() < ENVELOPE_HEADER + ENVELOPE_TAG {
        return Err(PackageError::DecryptFailed);
    }
    Ok(u32::from_be_bytes(
        envelope[..4].try_into().expect("4 bytes"),
    ))
}

/// Decrypt an envelope with the matching key of `keys` (§5.3 steps 1-2).
pub fn decrypt(envelope: &[u8], keys: &[ContentKey]) -> Result<Vec<u8>, PackageError> {
    if envelope.len() > MAX_ENVELOPE_BYTES {
        return Err(PackageError::ArchiveInvalid(
            "the package exceeds the size limit".into(),
        ));
    }
    let number = key_number(envelope)?;
    let key = keys
        .iter()
        .find(|k| k.number == number)
        .ok_or(PackageError::KeyUnavailable(number))?;
    let nonce: [u8; 12] = envelope[4..ENVELOPE_HEADER].try_into().expect("12 bytes");
    let mut body = envelope[ENVELOPE_HEADER..].to_vec();
    let plain = aead_key(key)
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(number)),
            &mut body,
        )
        .map_err(|_| PackageError::DecryptFailed)?;
    Ok(plain.to_vec())
}

/// An opened, verified package (§5.3 steps 1-6): the checker has not run yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub contents: Contents,
    pub version: u64,
}

/// §5.3 steps 1-6. `platform` is the descriptor's settings keys ([`crate::Descriptor::trust`]),
/// `school_id` the joined school, `current` the computer's accepted version (none at join).
pub fn open(
    envelope: &[u8],
    keys: &[ContentKey],
    platform: &[TrustKey],
    school_id: &str,
    current: Option<u64>,
) -> Result<Opened, PackageError> {
    let archive = decrypt(envelope, keys)?;
    let unpacked =
        read_archive(&archive).map_err(|e| PackageError::ArchiveInvalid(e.to_string()))?;
    let sig: SignatureFile =
        toml::from_str(&unpacked.signature_toml).map_err(|_| PackageError::SignatureInvalid)?;
    verify_signature(&settings_message(&unpacked.contents), &sig, platform)
        .map_err(|_| PackageError::SignatureInvalid)?;
    let (version, school) = header(&unpacked.contents.manifest_text)?;
    if school != school_id {
        return Err(PackageError::SchoolMismatch);
    }
    if let Some(cur) = current {
        if version < cur {
            return Err(PackageError::Rollback {
                current: cur,
                offered: version,
            });
        }
    }
    Ok(Opened {
        contents: unpacked.contents,
        version,
    })
}

/// `format`, `version` and `[school] id` of a settings text; the checker reads the rest.
fn header(text: &str) -> Result<(u64, String), PackageError> {
    let bad = |m: &str| PackageError::HeaderInvalid(m.to_string());
    let t: toml::Table = text
        .parse()
        .map_err(|_| bad("the settings text is not TOML"))?;
    if t.get("format").and_then(|v| v.as_integer()) != Some(SETTINGS_FORMAT) {
        return Err(bad("format must be 1"));
    }
    let version = t
        .get("version")
        .and_then(|v| v.as_integer())
        .filter(|v| *v >= 1)
        .ok_or_else(|| bad("version must be a positive integer"))? as u64;
    let school = t
        .get("school")
        .and_then(|s| s.get("id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| bad("[school] id is missing"))?;
    Ok((version, school.to_string()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    pub(crate) const SCHOOL_A: &str = "00000000-0000-4000-8000-00000000000a";
    const SCHOOL_B: &str = "00000000-0000-4000-8000-00000000000b";

    fn platform(seed: u8) -> Ed25519Signer {
        let s = Ed25519Signer::from_seed("tmp", &[seed; 32]);
        let id = platform_key_id(&STANDARD.decode(s.trust_key().public_key).unwrap());
        Ed25519Signer::from_seed(&id, &[seed; 32])
    }

    fn key(number: u32, b: u8) -> ContentKey {
        ContentKey {
            number,
            key: [b; 32],
        }
    }

    fn contents(school: &str, version: u64) -> Contents {
        Contents {
            manifest_text: format!(
                "format = 1\nversion = {version}\nissued_at = \"2027-01-05T08:00:00Z\"\n\n\
                 [school]\nid = \"{school}\"\nname = \"Test School A\"\n"
            ),
            files: BTreeMap::from([("files/logo.png".to_string(), b"png".to_vec())]),
        }
    }

    fn envelope(c: &Contents, k: &ContentKey) -> Vec<u8> {
        seal(&sign_package(c, &platform(1)).unwrap(), k, [7; 12])
    }

    fn open_a(env: &[u8], current: Option<u64>) -> Result<Opened, PackageError> {
        open(
            env,
            &[key(1, 1), key(2, 2)],
            &[platform(1).trust_key()],
            SCHOOL_A,
            current,
        )
    }

    #[test]
    fn round_trip() {
        let c = contents(SCHOOL_A, 3);
        let o = open_a(&envelope(&c, &key(2, 2)), None).unwrap();
        assert_eq!(o.version, 3);
        assert_eq!(o.contents, c);
    }

    #[test]
    fn key_id_is_computed_from_the_key() {
        let id = platform(1).key_id().to_string();
        assert!(id.starts_with("pk-") && id.len() == 11, "{id}");
    }

    #[test]
    fn header_layout() {
        let env = envelope(&contents(SCHOOL_A, 1), &key(2, 2));
        assert_eq!(&env[..4], &[0, 0, 0, 2]);
        assert_eq!(&env[4..16], &[7; 12]);
        assert_eq!(key_number(&env), Ok(2));
    }

    #[test]
    fn unknown_key_number() {
        let env = envelope(&contents(SCHOOL_A, 1), &key(9, 9));
        assert_eq!(open_a(&env, None), Err(PackageError::KeyUnavailable(9)));
    }

    #[test]
    fn tampered_ciphertext() {
        let mut env = envelope(&contents(SCHOOL_A, 1), &key(1, 1));
        let last = env.len() - 1;
        env[last] ^= 1;
        assert_eq!(open_a(&env, None), Err(PackageError::DecryptFailed));
    }

    #[test]
    fn swapped_key_number_fails_authentication() {
        // Sealed under key 1's bytes but labelled 2: the number is bound by the associated data.
        let mut env = envelope(&contents(SCHOOL_A, 1), &key(1, 2));
        env[3] = 2;
        assert_eq!(open_a(&env, None), Err(PackageError::DecryptFailed));
    }

    #[test]
    fn short_envelope() {
        assert_eq!(open_a(&[0; 31], None), Err(PackageError::DecryptFailed));
    }

    #[test]
    fn oversized_envelope() {
        let env = vec![0; MAX_ENVELOPE_BYTES + 1];
        assert_eq!(open_a(&env, None).unwrap_err().code(), "archive_invalid");
    }

    #[test]
    fn not_an_archive() {
        let env = seal(b"not a tar.gz", &key(1, 1), [0; 12]);
        assert_eq!(open_a(&env, None).unwrap_err().code(), "archive_invalid");
    }

    #[test]
    fn other_platform_key() {
        let c = contents(SCHOOL_A, 1);
        let env = seal(
            &sign_package(&c, &platform(3)).unwrap(),
            &key(1, 1),
            [0; 12],
        );
        assert_eq!(open_a(&env, None), Err(PackageError::SignatureInvalid));
    }

    #[test]
    fn signature_over_other_contents() {
        let c = contents(SCHOOL_A, 1);
        let signed = sign_package(&c, &platform(1)).unwrap();
        let sig = read_archive(&signed).unwrap().signature_toml;
        let other = contents(SCHOOL_A, 2);
        let forged = write_archive(&other, &sig).unwrap();
        let env = seal(&forged, &key(1, 1), [0; 12]);
        assert_eq!(open_a(&env, None), Err(PackageError::SignatureInvalid));
    }

    #[test]
    fn other_school() {
        let env = envelope(&contents(SCHOOL_B, 1), &key(1, 1));
        assert_eq!(open_a(&env, None), Err(PackageError::SchoolMismatch));
    }

    #[test]
    fn lower_version_refused_equal_accepted() {
        let env = envelope(&contents(SCHOOL_A, 4), &key(1, 1));
        assert_eq!(
            open_a(&env, Some(5)),
            Err(PackageError::Rollback {
                current: 5,
                offered: 4
            })
        );
        assert_eq!(open_a(&env, Some(4)).unwrap().version, 4);
        assert_eq!(open_a(&env, Some(3)).unwrap().version, 4);
    }

    #[test]
    fn header_fields_required() {
        for text in [
            "version = 1\n[school]\nid = \"x\"\n",
            "format = 2\nversion = 1\n[school]\nid = \"x\"\n",
            "format = 1\n[school]\nid = \"x\"\n",
            "format = 1\nversion = 0\n[school]\nid = \"x\"\n",
            "format = 1\nversion = 1\n",
            "format = 1\nversion = 1\n[school\n",
        ] {
            let c = Contents {
                manifest_text: text.into(),
                files: BTreeMap::new(),
            };
            let env = envelope(&c, &key(1, 1));
            assert_eq!(
                open_a(&env, None).unwrap_err().code(),
                "header_invalid",
                "{text}"
            );
        }
    }

    #[test]
    fn content_key_wire() {
        let k = key(3, 0xff);
        let j = serde_json::to_string(&k).unwrap();
        assert_eq!(
            j,
            r#"{"number":3,"key":"__________________________________________8"}"#
        );
        assert_eq!(serde_json::from_str::<ContentKey>(&j).unwrap(), k);
        for bad in [
            r#"{"number":0,"key":"__________________________________________8"}"#,
            r#"{"number":1,"key":"__________________________________________9"}"#,
            r#"{"number":1,"key":"__________________________________________8="}"#,
            r#"{"number":1,"key":"/////////////////////////////////////////w"}"#,
            r#"{"number":1,"key":"AAAA"}"#,
        ] {
            assert!(serde_json::from_str::<ContentKey>(bad).is_err(), "{bad}");
        }
        assert!(!format!("{k:?}").contains("___"));
    }
}
