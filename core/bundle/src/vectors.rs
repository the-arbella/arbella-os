//! The shared protocol v2 vector files (`testdata/{digest,protocol-v2,escrow-v2}-vectors.json`, protocol
//! §8): how each file is built and checked. The platform copies these files byte for byte into
//! its tests. This crate's tests and the integration test that loads the files by their protocol
//! names share these checks.
//!
//! Every value here is a fixed, public test value. Never use one for a school.

use std::collections::BTreeMap;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::{content_digest, Contents};

/// `ARBELLA_OS_REGEN_VECTORS=1` makes the vector tests rewrite their deterministic file
/// (`protocol-v2-vectors.json`) instead of comparing. It never touches `escrow-v2-vectors.json`:
/// that file holds a random age ciphertext the platform pins byte for byte, so only its own
/// variable rewrites it ([`regen_escrow`]).
pub fn regen() -> bool {
    std::env::var_os("ARBELLA_OS_REGEN_VECTORS").is_some_and(|v| v == "1")
}

/// `ARBELLA_OS_REGEN_ESCROW=1` (and only it) makes the escrow vector test write a fresh
/// `escrow-v2-vectors.json`. Every rewrite changes the ciphertext: the platform must copy the new
/// file again.
pub fn regen_escrow() -> bool {
    std::env::var_os("ARBELLA_OS_REGEN_ESCROW").is_some_and(|v| v == "1")
}

/// The pretty JSON text of a vector file: 2-space indent, fields in declaration order, trailing
/// newline.
pub fn file_text<T: Serialize>(v: &T) -> String {
    serde_json::to_string_pretty(v).expect("vector files serialize") + "\n"
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Deserialize)]
struct DigestVector {
    name: String,
    manifest_text: String,
    files: BTreeMap<String, String>,
    digest_hex: String,
}

/// Recomputes every vector of `digest-vectors.json`; returns how many there are.
pub fn check_digest_vectors(text: &str) -> usize {
    let vs: Vec<DigestVector> = serde_json::from_str(text).expect("digest-vectors.json parses");
    for v in &vs {
        let files = v
            .files
            .iter()
            .map(|(p, b)| (p.clone(), STANDARD.decode(b).expect("std-pad file bytes")))
            .collect();
        let c = Contents {
            manifest_text: v.manifest_text.clone(),
            files,
        };
        assert_eq!(hex(&content_digest(&c)), v.digest_hex, "{}", v.name);
    }
    vs.len()
}

// ---------------------------------------------------------------------------------------------
// Protocol v2: protocol-v2-vectors.json and escrow-v2-vectors.json (docs/protocol.md §8)

use crate::package::{self, ContentKey};
use crate::wire::{self, ErrorBody, JoinAnswer, JoinRequest};
use crate::Ed25519Signer;

/// Test-only school ids of the v2 vectors.
pub const V2_SCHOOL_A: &str = "00000000-0000-4000-8000-00000000000a";
pub const V2_SCHOOL_B: &str = "00000000-0000-4000-8000-00000000000b";
const V2_RECIPIENT: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";

/// A test-only platform settings key from a fixed seed, with its computed id.
pub fn v2_platform_signer(seed: u8) -> Ed25519Signer {
    let tmp = Ed25519Signer::from_seed("tmp", &[seed; 32]);
    let public = STANDARD.decode(tmp.trust_key().public_key).expect("b64");
    Ed25519Signer::from_seed(&package::platform_key_id(&public), &[seed; 32])
}

/// Test-only content key `number`, every byte `number * 0x11`.
pub fn v2_content_key(number: u32) -> ContentKey {
    ContentKey {
        number,
        key: [(number as u8).wrapping_mul(0x11); 32],
    }
}

/// A minimal settings text of format 1 for `school` at `version`.
pub fn v2_settings_text(school: &str, version: u64, logo: bool) -> String {
    let logo = if logo {
        "logo = \"files/logo.png\"\n"
    } else {
        ""
    };
    format!(
        "format = 1\nversion = {version}\nissued_at = \"2027-01-05T08:00:00Z\"\n\n[school]\n\
         id = \"{school}\"\nname = \"Test School A\"\n{logo}"
    )
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct V2PlatformKey {
    pub name: String,
    pub seed_hex: String,
    pub public_key: String,
    pub key_id: String,
    pub in_descriptor: bool,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct V2ContentKey {
    pub number: u32,
    pub key: String,
    pub key_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct V2Package {
    pub name: String,
    pub signer: String,
    pub manifest_text: String,
    /// Archive member path → standard base64 of its bytes.
    pub files: BTreeMap<String, String>,
    pub digest_hex: String,
    pub signed_message_hex: String,
    pub signature_toml: String,
    /// Informative: this crate's archive. Any archive the reader accepts is valid.
    pub archive_b64: String,
    pub key_number: u32,
    pub nonce_hex: String,
    pub envelope_b64: String,
    pub version: u64,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct V2Refusal {
    pub name: String,
    pub envelope_b64: String,
    /// The content key numbers the computer holds.
    pub held_keys: Vec<u32>,
    pub school_id: String,
    pub current_version: Option<u64>,
    pub code: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct V2Error {
    pub call: String,
    pub status: u16,
    pub body: ErrorBody,
}

/// A `POST support` body (§4.7) and how it is sent.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct V2SupportRequest {
    pub name: String,
    /// Whether the call carries the credential headers of a school.
    pub credential: bool,
    /// Whether the body passes `SupportRequest::validate`.
    pub valid: bool,
    pub request: wire::SupportRequest,
}

/// A `POST support` answer (§4.7) with its status.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct V2SupportAnswer {
    pub name: String,
    pub status: u16,
    pub answer: wire::SupportAnswer,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct ProtocolV2Vectors {
    pub about: String,
    pub note: String,
    pub descriptor: String,
    pub platform_keys: Vec<V2PlatformKey>,
    pub content_keys: Vec<V2ContentKey>,
    pub school_id: String,
    pub packages: Vec<V2Package>,
    pub refusals: Vec<V2Refusal>,
    pub join_request: JoinRequest,
    pub join_answer: JoinAnswer,
    pub key_answer: ContentKey,
    pub status: wire::Status,
    pub support_requests: Vec<V2SupportRequest>,
    pub support_answers: Vec<V2SupportAnswer>,
    pub errors: Vec<V2Error>,
}

fn v2_contents(text: String, logo: bool) -> Contents {
    let mut files = BTreeMap::new();
    if logo {
        files.insert(
            "files/logo.png".to_string(),
            b"\x89PNG\r\n\x1a\ntest-only".to_vec(),
        );
    }
    Contents {
        manifest_text: text,
        files,
    }
}

fn v2_package(
    name: &str,
    signer_seed: u8,
    contents: &Contents,
    version: u64,
    key: u32,
    nonce: [u8; 12],
) -> V2Package {
    let signer = v2_platform_signer(signer_seed);
    let archive = package::sign_package(contents, &signer).expect("archive");
    let envelope = package::seal(&archive, &v2_content_key(key), nonce);
    V2Package {
        name: name.into(),
        signer: format!("platform-{signer_seed}"),
        manifest_text: contents.manifest_text.clone(),
        files: contents
            .files
            .iter()
            .map(|(p, b)| (p.clone(), STANDARD.encode(b)))
            .collect(),
        digest_hex: hex(&content_digest(contents)),
        signed_message_hex: hex(&package::settings_message(contents)),
        signature_toml: read_archive_sig(&archive),
        archive_b64: STANDARD.encode(&archive),
        key_number: key,
        nonce_hex: hex(&nonce),
        envelope_b64: STANDARD.encode(&envelope),
        version,
    }
}

fn read_archive_sig(archive: &[u8]) -> String {
    crate::read_archive(archive)
        .expect("own archive")
        .signature_toml
}

fn v2_refusal(name: &str, envelope: Vec<u8>, current: Option<u64>, code: &str) -> V2Refusal {
    V2Refusal {
        name: name.into(),
        envelope_b64: STANDARD.encode(envelope),
        held_keys: vec![1, 2],
        school_id: V2_SCHOOL_A.into(),
        current_version: current,
        code: code.into(),
    }
}

fn v2_descriptor() -> String {
    let keys: Vec<String> = [1u8, 2]
        .iter()
        .map(|s| format!("\"{}\"", v2_platform_signer(*s).trust_key().public_key))
        .collect();
    format!(
        "origin = \"https://platform.example\"\nissuer = \"https://platform.example\"\n\
         client_id = \"arbella-os\"\nsettings_keys = [{}]\nescrow_recipient = \"{V2_RECIPIENT}\"\n",
        keys.join(", ")
    )
}

/// Everything in `protocol-v2-vectors.json`, computed.
pub fn protocol_v2_vectors() -> ProtocolV2Vectors {
    let first = v2_contents(v2_settings_text(V2_SCHOOL_A, 1, false), false);
    let second = v2_contents(v2_settings_text(V2_SCHOOL_A, 2, true), true);
    let packages = vec![
        v2_package("version-1-key-1", 1, &first, 1, 1, [0; 12]),
        v2_package(
            "version-2-logo-key-2-second-platform-key",
            2,
            &second,
            2,
            2,
            [0xa5; 12],
        ),
    ];
    let signed = |c: &Contents, seed: u8| {
        package::sign_package(c, &v2_platform_signer(seed)).expect("archive")
    };
    let sealed = |c: &Contents, seed: u8, key: u32| {
        package::seal(&signed(c, seed), &v2_content_key(key), [1; 12])
    };
    let mut tampered = sealed(&first, 1, 1);
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let mut relabelled = sealed(&first, 1, 1);
    relabelled[3] = 2;
    let other_school = v2_contents(v2_settings_text(V2_SCHOOL_B, 1, false), false);
    let no_format = v2_contents(
        v2_settings_text(V2_SCHOOL_A, 1, false).replace("format = 1\n", ""),
        false,
    );
    let refusals = vec![
        v2_refusal(
            "key-not-held",
            sealed(&first, 1, 3),
            None,
            "key_unavailable",
        ),
        v2_refusal("tampered-tag", tampered, None, "decrypt_failed"),
        v2_refusal("key-number-relabelled", relabelled, None, "decrypt_failed"),
        v2_refusal(
            "shorter-than-32-bytes",
            vec![0, 0, 0, 1, 0, 0, 0],
            None,
            "decrypt_failed",
        ),
        v2_refusal(
            "not-an-archive",
            package::seal(b"not a tar.gz", &v2_content_key(1), [1; 12]),
            None,
            "archive_invalid",
        ),
        v2_refusal(
            "key-not-in-descriptor",
            sealed(&first, 3, 1),
            None,
            "signature_invalid",
        ),
        v2_refusal(
            "other-school",
            sealed(&other_school, 1, 1),
            None,
            "school_mismatch",
        ),
        v2_refusal(
            "format-missing",
            sealed(&no_format, 1, 1),
            None,
            "header_invalid",
        ),
        v2_refusal("lower-version", sealed(&first, 1, 1), Some(2), "rollback"),
    ];
    let platform_keys = [1u8, 2, 3]
        .iter()
        .map(|s| {
            let k = v2_platform_signer(*s).trust_key();
            V2PlatformKey {
                name: format!("platform-{s}"),
                seed_hex: hex(&[*s; 32]),
                public_key: k.public_key,
                key_id: k.id,
                in_descriptor: *s != 3,
            }
        })
        .collect();
    let content_keys = [1u32, 2, 3]
        .iter()
        .map(|n| {
            let k = v2_content_key(*n);
            V2ContentKey {
                number: *n,
                key: URL_SAFE_NO_PAD.encode(k.key),
                key_hex: hex(&k.key),
            }
        })
        .collect();
    let err = |call: &str, status: u16, code: &str, message: &str| V2Error {
        call: call.into(),
        status,
        body: ErrorBody::new(code, message),
    };
    use wire::code::*;
    let errors = vec![
        err(
            "POST join",
            401,
            UNAUTHORIZED,
            "The access token is not valid.",
        ),
        err(
            "POST join",
            403,
            NO_SCHOOL,
            "This account does not belong to a school.",
        ),
        err(
            "POST join",
            403,
            SCHOOL_NOT_ENABLED,
            "This school does not use Arbella OS.",
        ),
        err(
            "POST join",
            409,
            NO_SETTINGS,
            "This school has not published settings.",
        ),
        err(
            "POST join",
            403,
            SECRET_MISMATCH,
            "This device id is registered with another secret.",
        ),
        err(
            "POST join",
            403,
            LICENCE_NEEDED,
            "This computer has no valid licence.",
        ),
        err("POST join", 400, INVALID, "serial must be 1-128 bytes."),
        err(
            "GET settings",
            401,
            UNAUTHORIZED,
            "Unknown device credential.",
        ),
        err("GET key", 401, UNAUTHORIZED, "Unknown device credential."),
        err("POST status", 413, TOO_LARGE, "The body exceeds 64 KiB."),
        err(
            "POST escrow",
            400,
            INVALID,
            "recovery_key_age must be an armored age file.",
        ),
        err(
            "POST escrow",
            429,
            TOO_MANY,
            "Too many recovery keys for this device.",
        ),
        err(
            "POST support",
            400,
            INVALID,
            "login_name and reply_email must not both be present.",
        ),
        err(
            "POST support",
            401,
            UNAUTHORIZED,
            "Unknown device credential.",
        ),
        err(
            "POST support",
            429,
            TOO_MANY,
            "Too many help requests from this address.",
        ),
        err(
            "POST support",
            404,
            NOT_AVAILABLE,
            "Help requests are not offered.",
        ),
        err("GET inbox", 503, UNAVAILABLE, "Try again later."),
    ];
    let support_body =
        |login: Option<&str>, email: Option<&str>, serial: Option<&str>| wire::SupportRequest {
            client_id: "0193a0c2-0000-7000-8000-000000000002".into(),
            created_at: "2027-01-05T08:05:00+07:00".into(),
            place: "desktop".into(),
            text: "The screen flickers when I open the browser.".into(),
            login_name: login.map(Into::into),
            reply_email: email.map(Into::into),
            serial: serial.map(Into::into),
            model: Some("Latitude 3140".into()),
            os_version: Some("2027.1.0".into()),
            logs: wire::SupportLogs {
                bytes: 123456,
                sha256: hex(&[0x5a; 32]),
            },
        };
    let support_requests = vec![
        V2SupportRequest {
            name: "signed-in-person".into(),
            credential: true,
            valid: true,
            request: support_body(Some("lek.s"), None, Some("PF2ABC12")),
        },
        V2SupportRequest {
            name: "sign-in-screen-with-reply-email".into(),
            credential: true,
            valid: true,
            request: wire::SupportRequest {
                place: "login".into(),
                ..support_body(None, Some("parent@example.com"), Some("PF2ABC12"))
            },
        },
        V2SupportRequest {
            name: "free-computer".into(),
            credential: false,
            valid: true,
            request: support_body(None, None, None),
        },
        V2SupportRequest {
            name: "login-name-and-reply-email-both".into(),
            credential: true,
            valid: false,
            request: support_body(Some("lek.s"), Some("parent@example.com"), Some("PF2ABC12")),
        },
    ];
    let upload = crate::diag::PresignedUpload {
        method: "PUT".into(),
        url: "https://uploads.example/support/0193a0c2/logs.tar.gz?X-Amz-Signature=0000".into(),
        headers: BTreeMap::from([
            ("Content-Length".to_string(), "123456".to_string()),
            (
                "x-amz-checksum-sha256".to_string(),
                STANDARD.encode([0x5a; 32]),
            ),
            (
                "x-amz-sdk-checksum-algorithm".to_string(),
                "SHA256".to_string(),
            ),
        ]),
        expires_at: chrono::DateTime::parse_from_rfc3339("2027-01-05T01:20:00Z")
            .expect("time")
            .into(),
        expires_in: 900,
    };
    let support_answers = vec![
        V2SupportAnswer {
            name: "created-with-upload".into(),
            status: 201,
            answer: wire::SupportAnswer {
                ticket: "T-1001".into(),
                upload: Some(upload),
            },
        },
        V2SupportAnswer {
            name: "known-logs-held".into(),
            status: 200,
            answer: wire::SupportAnswer {
                ticket: "T-1001".into(),
                upload: None,
            },
        },
    ];
    ProtocolV2Vectors {
        about: "Protocol v2 vectors (docs/protocol.md §8), generated by bundle::vectors::protocol_v2_vectors. \
                b64: standard base64 with padding; b64url: URL-safe without padding; hex lowercase. \
                packages: digest_hex = content_digest(manifest_text, files); signed_message_hex = \
                \"arbella-settings-v1\\n\" || digest; signature_toml verifies with the signer's key and is what \
                signing with seed_hex gives (Ed25519 is deterministic); envelope_b64 = key_number (u32 BE) || \
                nonce || ChaCha20-Poly1305(content key, nonce, aad = \"arbella-settings-enc-v1\\n\" || key_number, \
                archive_b64). refusals: opening envelope_b64 holding held_keys, for school_id, with \
                current_version, against the descriptor's keys, fails with code."
            .into(),
        note: "TEST-ONLY: every key here is a fixed public test value. Never use one for a school.".into(),
        descriptor: v2_descriptor(),
        platform_keys,
        content_keys,
        school_id: V2_SCHOOL_A.into(),
        packages: packages.clone(),
        refusals,
        join_request: JoinRequest {
            serial: Some("PF2ABC12".into()),
            model: Some("Latitude 3140".into()),
        },
        join_answer: JoinAnswer {
            school_id: V2_SCHOOL_A.into(),
            school_name: "Test School A".into(),
            content_key: v2_content_key(2),
            version: 2,
            package: packages[1].envelope_b64.clone(),
        },
        key_answer: v2_content_key(2),
        status: wire::Status {
            device_id: "4f1c2a9e-1111-4222-8333-444455556666".into(),
            serial: Some("PF2ABC12".into()),
            model: Some("Latitude 3140".into()),
            os_version: Some("2027.1.0".into()),
            chrome_version: Some("143.0.7499.40".into()),
            agent_version: "0.2.0".into(),
            settings_version: Some(2),
            device_group: Some("grade-3".into()),
            last_fetch_ok: Some("2027-01-05T08:05:00+07:00".into()),
            stale: false,
            os_pending_version: None,
            quiet_since: None,
            user_group: Some("teachers".into()),
            results: vec![
                crate::ItemResult {
                    item: "wifi".into(),
                    ok: true,
                    detail: None,
                },
                crate::ItemResult {
                    item: "settings".into(),
                    ok: false,
                    detail: Some("rollback".into()),
                },
            ],
        },
        support_requests,
        support_answers,
        errors,
    }
}

/// `text` equals what [`protocol_v2_vectors`] computes, and every entry checks out.
pub fn check_protocol_v2_vectors(text: &str) {
    let expected = file_text(&protocol_v2_vectors());
    if text != expected {
        for (i, line) in expected.lines().enumerate() {
            println!("V2VEC|{:04}|{line}", i + 1);
        }
        panic!(
            "testdata/protocol-v2-vectors.json is not what this crate computes (see V2VEC lines)"
        );
    }
    let v: ProtocolV2Vectors = serde_json::from_str(text).expect("protocol-v2-vectors.json parses");
    let d = crate::Descriptor::parse(&v.descriptor, false).expect("descriptor");
    let trust = d.trust();
    let keys: Vec<ContentKey> = v
        .content_keys
        .iter()
        .map(|k| {
            serde_json::from_value(serde_json::json!({"number": k.number, "key": k.key})).unwrap()
        })
        .collect();
    for p in &v.packages {
        let files = p
            .files
            .iter()
            .map(|(k, b)| (k.clone(), STANDARD.decode(b).unwrap()))
            .collect();
        let c = Contents {
            manifest_text: p.manifest_text.clone(),
            files,
        };
        assert_eq!(hex(&content_digest(&c)), p.digest_hex, "{}", p.name);
        let env = STANDARD.decode(&p.envelope_b64).unwrap();
        let opened = package::open(&env, &keys[..2], &trust, &v.school_id, None)
            .unwrap_or_else(|e| panic!("{}: {e}", p.name));
        assert_eq!(opened.contents, c, "{}", p.name);
        assert_eq!(opened.version, p.version, "{}", p.name);
        let archive = STANDARD.decode(&p.archive_b64).unwrap();
        assert_eq!(
            package::decrypt(&env, &keys).unwrap(),
            archive,
            "{}",
            p.name
        );
    }
    for r in &v.refusals {
        let held: Vec<ContentKey> = keys
            .iter()
            .filter(|k| r.held_keys.contains(&k.number))
            .cloned()
            .collect();
        let env = STANDARD.decode(&r.envelope_b64).unwrap();
        let got = package::open(&env, &held, &trust, &r.school_id, r.current_version)
            .map(|_| ())
            .unwrap_err();
        assert_eq!(got.code(), r.code, "{}", r.name);
    }
    assert!(v.join_request.validate().is_ok());
    for r in &v.support_requests {
        assert_eq!(r.request.validate().is_ok(), r.valid, "{}", r.name);
        let json = serde_json::to_string(&r.request).unwrap();
        assert_eq!(
            serde_json::from_str::<wire::SupportRequest>(&json).unwrap(),
            r.request,
            "{}",
            r.name
        );
        assert!(json.len() <= 16 * 1024, "{}", r.name);
    }
    assert_eq!(
        v.support_requests
            .iter()
            .filter(|r| r.valid)
            .map(|r| (
                r.request.login_name.is_some(),
                r.request.reply_email.is_some()
            ))
            .collect::<Vec<_>>(),
        [(true, false), (false, true), (false, false)]
    );
    assert_eq!(v.support_requests[2].request.serial, None);
    assert!(!v.support_requests[2].credential);
    for a in &v.support_answers {
        let json = serde_json::to_string(&a.answer).unwrap();
        assert_eq!(
            serde_json::from_str::<wire::SupportAnswer>(&json).unwrap(),
            a.answer,
            "{}",
            a.name
        );
        assert_eq!(a.answer.upload.is_some(), a.status == 201, "{}", a.name);
    }
    assert_eq!(
        v.join_answer.package_bytes().unwrap(),
        STANDARD.decode(&v.packages[1].envelope_b64).unwrap()
    );
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct EscrowV2Vector {
    pub note: String,
    /// The test-only age identity (`AGE-SECRET-KEY-1…`) the platform decrypts with.
    pub identity: String,
    pub recovery_key: String,
    pub request: wire::EscrowRequest,
}

const V2_RECOVERY_KEY: &str =
    "cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv";

/// A fresh escrow vector: a new test-only identity and a new ciphertext (random).
pub fn fresh_escrow_v2_vector() -> EscrowV2Vector {
    use age::secrecy::ExposeSecret as _;
    let id = age::x25519::Identity::generate();
    let recipient = id.to_public().to_string();
    EscrowV2Vector {
        note: "TEST-ONLY identity. Regenerated only by ARBELLA_OS_REGEN_ESCROW=1; the platform pins the file."
            .into(),
        identity: id.to_string().expose_secret().to_string(),
        recovery_key: V2_RECOVERY_KEY.into(),
        request: wire::EscrowRequest {
            luks_uuid: "0193a0c2-0000-7000-8000-000000000001".into(),
            recipient: recipient.clone(),
            recovery_key_age: crate::seal(V2_RECOVERY_KEY, &[recipient]).expect("seal"),
        },
    }
}

/// Validates the request and decrypts it with the identity; returns 1.
pub fn check_escrow_v2_vectors(text: &str) -> usize {
    use std::io::Read as _;
    let v: EscrowV2Vector = serde_json::from_str(text).expect("escrow-v2-vectors.json parses");
    assert_eq!(v.request.validate(), Ok(()));
    assert!(crate::is_recovery_key(&v.recovery_key));
    let id: age::x25519::Identity = v.identity.parse().expect("identity");
    assert_eq!(id.to_public().to_string(), v.request.recipient);
    let armored = age::armor::ArmoredReader::new(v.request.recovery_key_age.as_bytes());
    let d = age::Decryptor::new(armored).expect("age file");
    let mut r = d
        .decrypt(std::iter::once(&id as &dyn age::Identity))
        .expect("decrypts");
    let mut plain = String::new();
    r.read_to_string(&mut plain).unwrap();
    assert_eq!(plain, v.recovery_key);
    1
}
