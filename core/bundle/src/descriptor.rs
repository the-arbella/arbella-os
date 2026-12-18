//! The platform descriptor the image carries (`docs/protocol.md` §2):
//! `/usr/lib/arbella-os/platform.toml`, written at release build. It is the only source of the
//! platform's origin, issuer, client id, settings public keys and escrow recipient.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::Deserialize;

use crate::package::platform_key_id;
use crate::{BundleError, KeyAlg, TrustKey};

/// Where the image carries the descriptor.
pub const DESCRIPTOR_PATH: &str = "/usr/lib/arbella-os/platform.toml";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    /// Device API origin: scheme, host, optional port, no path.
    pub origin: String,
    /// OIDC issuer, exactly as in its discovery document.
    pub issuer: String,
    /// The OIDC client the broker signs in with.
    pub client_id: String,
    /// Standard base64 of 32-byte Ed25519 public keys: one, or two while rotating.
    pub settings_keys: Vec<String>,
    /// The age X25519 recipient recovery keys are sealed to.
    pub escrow_recipient: String,
}

fn bad<T>(m: impl Into<String>) -> Result<T, BundleError> {
    Err(BundleError::Invalid(format!(
        "platform descriptor: {}",
        m.into()
    )))
}

/// A host that only names this machine: `127.0.0.1`, `[::1]`, `localhost` or a name under `.localhost` (RFC 6761;
/// systemd-resolved answers these with the loopback addresses). Plain `http://` is allowed only to these, in the lab.
pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "[::1]" | "localhost")
        || host
            .strip_suffix(".localhost")
            .is_some_and(|label| !label.is_empty())
}

/// `https://`, or on lab images `http://` to a loopback host. Returns the part after the scheme.
fn check_url<'a>(name: &str, url: &'a str, lab: bool) -> Result<&'a str, BundleError> {
    if let Some(rest) = url.strip_prefix("https://") {
        return Ok(rest);
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = if authority.starts_with('[') {
            authority.split_inclusive(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if lab && is_loopback_host(host) {
            return Ok(rest);
        }
    }
    bad(format!(
        "{name} must be https:// (http:// only to loopback on lab images)"
    ))
}

impl Descriptor {
    /// Parse and check the descriptor. `lab`: the image is a lab image (loopback http allowed).
    pub fn parse(text: &str, lab: bool) -> Result<Descriptor, BundleError> {
        let d: Descriptor = toml::from_str(text)
            .map_err(|e| BundleError::Parse(format!("platform descriptor: {}", e.message())))?;
        let host = check_url("origin", &d.origin, lab)?;
        if host.is_empty() || host.contains(['/', '?', '#', '@']) {
            return bad("origin must be scheme, host and optional port, without a path");
        }
        let ihost = check_url("issuer", &d.issuer, lab)?;
        if ihost.is_empty() || ihost.starts_with('/') {
            return bad("issuer has no host");
        }
        if d.client_id.is_empty()
            || d.client_id.len() > 128
            || !d.client_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return bad("client_id must be 1-128 printable ASCII characters");
        }
        if !(1..=2).contains(&d.settings_keys.len()) {
            return bad("settings_keys must hold one or two keys");
        }
        if d.settings_keys.len() == 2 && d.settings_keys[0] == d.settings_keys[1] {
            return bad("settings_keys must be distinct");
        }
        for k in &d.settings_keys {
            let ok = STANDARD
                .decode(k)
                .is_ok_and(|b| b.len() == 32 && STANDARD.encode(&b) == *k);
            if !ok {
                return bad("each settings key must be standard base64 of 32 bytes");
            }
        }
        if d.escrow_recipient
            .parse::<age::x25519::Recipient>()
            .is_err()
        {
            return bad("escrow_recipient must be an age X25519 recipient (age1...)");
        }
        Ok(d)
    }

    /// The settings keys as the trust list signatures are verified with; ids are computed.
    pub fn trust(&self) -> Vec<TrustKey> {
        self.settings_keys
            .iter()
            .map(|k| TrustKey {
                id: platform_key_id(&STANDARD.decode(k).expect("checked by parse")),
                alg: KeyAlg::Ed25519,
                public_key: k.clone(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY1: &str = "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=";
    const KEY2: &str = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=";
    // A public X25519 recipient (no matching identity is used anywhere).
    const AGE: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";

    fn text(origin: &str, keys: &[&str]) -> String {
        let keys: Vec<String> = keys.iter().map(|k| format!("\"{k}\"")).collect();
        format!(
            "origin = \"{origin}\"\nissuer = \"{origin}\"\nclient_id = \"arbella-os\"\n\
             settings_keys = [{}]\nescrow_recipient = \"{AGE}\"\n",
            keys.join(", ")
        )
    }

    #[test]
    fn one_or_two_keys() {
        let d = Descriptor::parse(&text("https://platform.example", &[KEY1]), false).unwrap();
        assert_eq!(d.trust().len(), 1);
        assert!(d.trust()[0].id.starts_with("pk-"));
        let d = Descriptor::parse(&text("https://p.example:8443", &[KEY1, KEY2]), false).unwrap();
        assert_eq!(d.trust().len(), 2);
        assert_ne!(d.trust()[0].id, d.trust()[1].id);
    }

    #[test]
    fn refused() {
        for (t, lab) in [
            (text("https://p.example", &[]), false),
            (text("https://p.example", &[KEY1, KEY1]), false),
            (text("https://p.example", &[KEY1, KEY2, KEY1]), false),
            (text("https://p.example", &["AAAA"]), false),
            (text("https://p.example/path", &[KEY1]), false),
            (text("https://", &[KEY1]), false),
            (text("http://p.example", &[KEY1]), true),
            (text("http://127.0.0.1:8080", &[KEY1]), false),
            (text("http://console.os.localhost:8301", &[KEY1]), false),
            (text("http://localhost.example:8301", &[KEY1]), true),
            (text("ftp://p.example", &[KEY1]), false),
            (text("https://p.example", &[KEY1]) + "extra = 1\n", false),
            (
                text("https://p.example", &[KEY1]).replace(AGE, "age1nope"),
                false,
            ),
            (
                text("https://p.example", &[KEY1]).replace("arbella-os", ""),
                false,
            ),
        ] {
            assert!(Descriptor::parse(&t, lab).is_err(), "{t}");
        }
    }

    #[test]
    fn loopback_http_on_lab_images() {
        for o in [
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://[::1]:8080",
            "http://console.os.localhost:8301",
        ] {
            assert!(Descriptor::parse(&text(o, &[KEY1]), true).is_ok(), "{o}");
        }
    }

    #[test]
    fn loopback_hosts_are_the_loopback_addresses_and_localhost_names() {
        for h in [
            "127.0.0.1",
            "[::1]",
            "localhost",
            "console.os.localhost",
            "a.localhost",
        ] {
            assert!(is_loopback_host(h), "{h}");
        }
        for h in [
            "localhost.example",
            "evil-localhost",
            "xlocalhost",
            ".localhost",
            "127.0.0.2",
            "p.example",
            "",
        ] {
            assert!(!is_loopback_host(h), "{h}");
        }
    }
}
