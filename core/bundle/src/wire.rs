//! Request and answer bodies of the protocol v2 device API (`docs/protocol.md` §3-§4). Requests
//! refuse unknown fields; answers ignore them. The add-ons of §4.6 keep their types in
//! [`crate::push`] and [`crate::diag`].

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::package::ContentKey;
use crate::{is_escrow_secret, is_luks_uuid, is_sealed, x25519_stanza_count, ItemResult};

/// The device API's path prefix on the platform origin.
pub const DEVICE_PREFIX: &str = "/api/device/v2/";
/// Credential headers (§3.1).
pub const HEADER_DEVICE: &str = "X-Arbella-Device";
pub const HEADER_DEVICE_SECRET: &str = "X-Arbella-Device-Secret";
/// The version of the envelope a `GET settings` answer carries (§4.2).
pub const HEADER_VERSION: &str = "X-Arbella-Version";

/// Identifier and text limits (§3).
pub const ID_MAX: usize = 128;
pub const DETAIL_MAX: usize = 2048;
pub const RESULTS_MAX: usize = 200;
pub const STATUS_MAX_BYTES: usize = 64 * 1024;
pub const ESCROW_MAX_BYTES: usize = 4 * 1024;
/// `POST support` limits (§4.7).
pub const SUPPORT_LOGS_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const SUPPORT_TEXT_MAX_BYTES: usize = 4000;
const REPLY_EMAIL_MAX_BYTES: usize = 254;

/// Error codes (§3, §4.1, §4.6).
pub mod code {
    pub const INVALID: &str = "invalid";
    pub const UNAUTHORIZED: &str = "unauthorized";
    pub const TOO_LARGE: &str = "too_large";
    pub const TOO_MANY: &str = "too_many";
    pub const UNAVAILABLE: &str = "unavailable";
    pub const NO_SCHOOL: &str = "no_school";
    pub const SCHOOL_NOT_ENABLED: &str = "school_not_enabled";
    pub const NO_SETTINGS: &str = "no_settings";
    pub const SECRET_MISMATCH: &str = "secret_mismatch";
    pub const LICENCE_NEEDED: &str = "licence_needed";
    pub const NOT_AVAILABLE: &str = "not_available";
}

/// Whether `s` is a valid identifier of §3: 1-128 bytes, no control characters.
pub fn is_ident(s: &str) -> bool {
    !s.is_empty() && s.len() <= ID_MAX && !s.chars().any(char::is_control)
}

/// Whether `s` is a device secret: 32 bytes, b64url (§3.1).
pub fn is_device_secret(s: &str) -> bool {
    is_escrow_secret(s)
}

fn invalid(m: &str) -> Result<(), String> {
    Err(m.to_string())
}

/// `{"error":{"code","message"}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: ErrorDetail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
}

impl ErrorBody {
    pub fn new(code: &str, message: &str) -> ErrorBody {
        ErrorBody {
            error: ErrorDetail {
                code: code.into(),
                message: message.into(),
            },
        }
    }
}

/// `POST join` body (§4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinRequest {
    pub serial: Option<String>,
    pub model: Option<String>,
}

impl JoinRequest {
    pub fn validate(&self) -> Result<(), String> {
        for v in [&self.serial, &self.model].into_iter().flatten() {
            if !is_ident(v) {
                return invalid("serial and model must be 1-128 bytes without control characters");
            }
        }
        Ok(())
    }
}

/// `POST join` answer (§4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinAnswer {
    pub school_id: String,
    pub school_name: String,
    pub content_key: ContentKey,
    pub version: u64,
    /// b64 of the envelope.
    pub package: String,
}

impl JoinAnswer {
    /// The envelope bytes.
    pub fn package_bytes(&self) -> Result<Vec<u8>, String> {
        STANDARD
            .decode(&self.package)
            .map_err(|_| "package is not standard base64".to_string())
    }
}

/// `POST status` body (§4.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub device_id: String,
    pub serial: Option<String>,
    pub model: Option<String>,
    pub os_version: Option<String>,
    /// The installed Chrome version; null when Chrome is not installed.
    pub chrome_version: Option<String>,
    pub agent_version: String,
    pub settings_version: Option<u64>,
    pub device_group: Option<String>,
    pub last_fetch_ok: Option<String>,
    pub stale: bool,
    pub os_pending_version: Option<String>,
    pub quiet_since: Option<String>,
    pub user_group: Option<String>,
    pub results: Vec<ItemResult>,
}

/// What the platform says of the school's licence for this computer (§4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Licence {
    Ok,
    Ended,
}

/// `POST status` answer `200` (§4.4). `204` says nothing about the licence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusAnswer {
    pub licence: Licence,
}

/// `POST escrow` body (§4.5).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscrowRequest {
    pub luks_uuid: String,
    pub recipient: String,
    pub recovery_key_age: String,
}

impl std::fmt::Debug for EscrowRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EscrowRequest")
            .field("luks_uuid", &self.luks_uuid)
            .field("recipient", &self.recipient)
            .field("recovery_key_age", &"<redacted>")
            .finish()
    }
}

impl EscrowRequest {
    /// The platform's checks of §4.5 that need no state: a lowercase UUID, an age recipient, an
    /// armored age file with exactly one X25519 stanza (never plaintext).
    pub fn validate(&self) -> Result<(), String> {
        if !is_luks_uuid(&self.luks_uuid) {
            return invalid("luks_uuid must be a lowercase UUID");
        }
        if self.recipient.parse::<age::x25519::Recipient>().is_err() {
            return invalid("recipient must be an age X25519 recipient");
        }
        if !is_sealed(&self.recovery_key_age)
            || x25519_stanza_count(&self.recovery_key_age) != Some(1)
        {
            return invalid("recovery_key_age must be an armored age file for one recipient");
        }
        Ok(())
    }
}

/// The logs archive a support ticket announces (§4.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportLogs {
    pub bytes: u64,
    /// 64 lowercase hex digits.
    pub sha256: String,
}

/// `POST support` body (§4.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportRequest {
    pub client_id: String,
    /// RFC 3339.
    pub created_at: String,
    /// `login`, `desktop` or `kiosk:<app id>`.
    pub place: String,
    pub text: String,
    pub login_name: Option<String>,
    pub reply_email: Option<String>,
    pub serial: Option<String>,
    pub model: Option<String>,
    pub os_version: Option<String>,
    pub logs: SupportLogs,
}

impl SupportRequest {
    /// Every limit of §4.7 rule 2 that the body alone shows. (`login_name` without credential
    /// headers needs the request, not the body.)
    pub fn validate(&self) -> Result<(), String> {
        if !is_luks_uuid(&self.client_id) {
            return invalid("client_id must be a lowercase UUID");
        }
        if chrono::DateTime::parse_from_rfc3339(&self.created_at).is_err() {
            return invalid("created_at must be an RFC 3339 time");
        }
        let place_ok = match self.place.strip_prefix("kiosk:") {
            Some(id) => crate::kiosk::id_ok(id),
            None => matches!(self.place.as_str(), "login" | "desktop"),
        };
        if !place_ok {
            return invalid("place must be login, desktop or kiosk:<app id>");
        }
        if self.text.len() > SUPPORT_TEXT_MAX_BYTES {
            return invalid("text must be at most 4000 bytes");
        }
        if self.login_name.is_some() && self.reply_email.is_some() {
            return invalid("login_name and reply_email must not both be present.");
        }
        if let Some(n) = &self.login_name {
            if !is_ident(n) {
                return invalid("login_name must be 1-128 bytes without control characters");
            }
        }
        if let Some(e) = &self.reply_email {
            if e.len() > REPLY_EMAIL_MAX_BYTES
                || e.matches('@').count() != 1
                || e.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return invalid(
                    "reply_email must be at most 254 bytes with one @ and no spaces or control characters",
                );
            }
        }
        for v in [&self.serial, &self.model, &self.os_version]
            .into_iter()
            .flatten()
        {
            if !is_ident(v) {
                return invalid(
                    "serial, model and os_version must be 1-128 bytes without control characters",
                );
            }
        }
        if !(1..=SUPPORT_LOGS_MAX_BYTES).contains(&self.logs.bytes) {
            return invalid("logs.bytes must be 1 to 5 MiB");
        }
        let h = &self.logs.sha256;
        if h.len() != 64 || !h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return invalid("logs.sha256 must be 64 lowercase hex digits");
        }
        Ok(())
    }
}

/// `POST support` answer (§4.7): `upload` is null when the platform already holds the logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportAnswer {
    pub ticket: String,
    pub upload: Option<crate::diag::PresignedUpload>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_request_refuses_unknown_fields_and_bad_idents() {
        let r: JoinRequest = serde_json::from_str(r#"{"serial":"PF2ABC12","model":null}"#).unwrap();
        assert!(r.validate().is_ok());
        assert!(
            serde_json::from_str::<JoinRequest>(r#"{"serial":null,"model":null,"x":1}"#).is_err()
        );
        let long = "a".repeat(129);
        for bad in ["", "a\u{7}b", long.as_str()] {
            let r = JoinRequest {
                serial: Some(bad.into()),
                model: None,
            };
            assert!(r.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn join_request_writes_nulls() {
        let r = JoinRequest {
            serial: None,
            model: None,
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"serial":null,"model":null}"#
        );
    }

    #[test]
    fn join_answer_ignores_unknown_fields() {
        let a: JoinAnswer = serde_json::from_str(
            r#"{"school_id":"s","school_name":"n","content_key":{"number":1,"key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},"version":1,"package":"AAEC","later":true}"#,
        )
        .unwrap();
        assert_eq!(a.package_bytes().unwrap(), vec![0, 1, 2]);
    }

    #[test]
    fn status_answer_knows_two_values_and_ignores_unknown_fields() {
        let of = |s: &str| serde_json::from_str::<StatusAnswer>(s).map(|a| a.licence);
        assert_eq!(of(r#"{"licence":"ok"}"#).unwrap(), Licence::Ok);
        assert_eq!(
            of(r#"{"licence":"ended","later":1}"#).unwrap(),
            Licence::Ended
        );
        for bad in [r#"{"licence":"Ended"}"#, r#"{"licence":null}"#, "{}"] {
            assert!(of(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn escrow_plaintext_refused() {
        let r = EscrowRequest {
            luks_uuid: "0193a0c2-0000-7000-8000-000000000001".into(),
            recipient: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p".into(),
            recovery_key_age: "plaintext".into(),
        };
        assert!(r.validate().is_err());
        assert!(!format!("{r:?}").contains("plaintext"));
    }

    #[test]
    fn escrow_sealed_to_one_recipient_accepted() {
        let recipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
        let sealed = crate::seal(
            "abcdef-ghijkl-mnopqr-stuvwx-yzabcd-efghij-klmnop-qrstuv",
            &[recipient.to_string()],
        )
        .unwrap();
        let r = EscrowRequest {
            luks_uuid: "0193a0c2-0000-7000-8000-000000000001".into(),
            recipient: recipient.into(),
            recovery_key_age: sealed,
        };
        assert_eq!(r.validate(), Ok(()));
    }

    fn support() -> SupportRequest {
        SupportRequest {
            client_id: "0193a0c2-0000-7000-8000-000000000002".into(),
            created_at: "2027-01-05T08:05:00+07:00".into(),
            place: "desktop".into(),
            text: "The screen flickers.".into(),
            login_name: Some("lek".into()),
            reply_email: None,
            serial: Some("PF2ABC12".into()),
            model: None,
            os_version: None,
            logs: SupportLogs {
                bytes: 1234,
                sha256: "a".repeat(64),
            },
        }
    }

    #[test]
    fn support_valid_and_writes_nulls() {
        let r = support();
        assert_eq!(r.validate(), Ok(()));
        let j = serde_json::to_string(&r).unwrap();
        assert!(
            j.contains(r#""reply_email":null"#) && j.contains(r#""model":null"#),
            "{j}"
        );
        assert_eq!(serde_json::from_str::<SupportRequest>(&j).unwrap(), r);
        assert!(serde_json::from_str::<SupportRequest>(&j.replace("{", r#"{"x":1,"#)).is_err());
    }

    #[test]
    fn support_places() {
        for ok in ["login", "desktop", "kiosk:testnav"] {
            let mut r = support();
            r.place = ok.into();
            assert_eq!(r.validate(), Ok(()), "{ok}");
        }
        for bad in ["", "Desktop", "kiosk:", "kiosk:Bad Id", "other"] {
            let mut r = support();
            r.place = bad.into();
            assert!(r.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn support_client_id_and_time() {
        for bad in ["", "0193A0C2-0000-7000-8000-000000000002", "nope"] {
            let mut r = support();
            r.client_id = bad.into();
            assert!(r.validate().is_err(), "{bad:?}");
        }
        let mut r = support();
        r.created_at = "yesterday".into();
        assert!(r.validate().is_err());
    }

    #[test]
    fn support_text_limit() {
        let mut r = support();
        r.text = String::new();
        assert_eq!(r.validate(), Ok(()));
        r.text = "a".repeat(SUPPORT_TEXT_MAX_BYTES);
        assert_eq!(r.validate(), Ok(()));
        r.text.push('a');
        assert!(r.validate().is_err());
        r.text = "é".repeat(2001);
        assert!(r.validate().is_err());
    }

    #[test]
    fn support_login_name_and_reply_email_exclude_each_other() {
        let mut r = support();
        r.reply_email = Some("a@b.example".into());
        assert!(r.validate().unwrap_err().contains("must not both"));
        r.login_name = None;
        assert_eq!(r.validate(), Ok(()));
    }

    #[test]
    fn support_reply_email_shape() {
        let mut r = support();
        r.login_name = None;
        let long = format!("{}@b.example", "a".repeat(250));
        for bad in [
            "",
            "a",
            "a@@b",
            "a@b@c",
            "a b@c",
            "a@b\u{7}",
            "a@b\t",
            long.as_str(),
        ] {
            r.reply_email = Some(bad.into());
            assert!(r.validate().is_err(), "{bad:?}");
        }
        let edge = format!("{}@b", "a".repeat(252));
        assert_eq!(edge.len(), 254);
        r.reply_email = Some(edge);
        assert_eq!(r.validate(), Ok(()));
    }

    #[test]
    fn support_computer_fields_and_login_name() {
        let long = "a".repeat(129);
        for bad in ["", "a\u{7}b", long.as_str()] {
            for which in 0..3 {
                let mut r = support();
                let v = Some(bad.to_string());
                match which {
                    0 => r.serial = v,
                    1 => r.model = v,
                    _ => r.os_version = v,
                }
                assert!(r.validate().is_err(), "{bad:?} {which}");
            }
        }
        let mut r = support();
        r.login_name = Some("a\u{7}".into());
        assert!(r.validate().is_err());
    }

    #[test]
    fn support_logs_limits() {
        let mut r = support();
        for ok in [1, SUPPORT_LOGS_MAX_BYTES] {
            r.logs.bytes = ok;
            assert_eq!(r.validate(), Ok(()), "{ok}");
        }
        for bad in [0, SUPPORT_LOGS_MAX_BYTES + 1] {
            r.logs.bytes = bad;
            assert!(r.validate().is_err(), "{bad}");
        }
        r.logs.bytes = 1;
        for bad in [
            "",
            "A".repeat(64).as_str(),
            "a".repeat(63).as_str(),
            "g".repeat(64).as_str(),
        ] {
            r.logs.sha256 = bad.into();
            assert!(r.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn support_answer_writes_null_upload() {
        let a = SupportAnswer {
            ticket: "t-1".into(),
            upload: None,
        };
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            r#"{"ticket":"t-1","upload":null}"#
        );
    }
}
