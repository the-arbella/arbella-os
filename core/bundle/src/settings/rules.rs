//! The format rules of single values: pure functions, each returning a sentence that names the
//! value at fault. Copied and adapted from the rules of the older manifest code (`checks.rs`,
//! `kiosk.rs`, `deb.rs`), which this module must outlive. **Secrets** (Wi-Fi passwords) are never
//! echoed.

use serde::Deserialize;
use serde_json::{json, Value};

/// A longest accepted `update_mirror`, `admins` entry and the like, in bytes.
pub(super) const MAX_ENTRY_LEN: usize = 254;
/// At most this many administrators.
pub(super) const MAX_ADMINS: usize = 200;
/// A URL is at most this many bytes.
const MAX_URL_LEN: usize = 2048;
/// A kiosk app name is at most this many characters.
const MAX_NAME_CHARS: usize = 64;
/// A user agent is at most this many bytes.
const MAX_USER_AGENT_LEN: usize = 512;
/// The `platform` value that makes pages see ChromeOS.
pub(super) const PLATFORM_CHROMEOS: &str = "chromeos";
/// A `.deb` app may name at most this many extra packages.
pub(super) const MAX_PACKAGES: usize = 32;
/// The app id no `.deb` app may have: the computer keeps the apps' shared dependencies under it.
pub(super) const RESERVED_DEB_ID: &str = "deps";
/// Chrome may be paused until at most this many days after publish.
pub(super) const MAX_CHROME_PAUSE_DAYS: i64 = 14;
/// The update channels.
pub(super) const UPDATE_CHANNELS: &[&str] = &["stable", "beta"];

/// Chrome policies a locked exam app's own `chrome_policy` must not set: the session's locks.
pub(super) const LOCKED_KEYS: &[&str] = &[
    "URLBlocklist",
    "URLAllowlist",
    "DeveloperToolsAvailability",
    "IncognitoModeAvailability",
    "BrowserGuestModeEnabled",
    "BrowserAddPersonEnabled",
    "BrowserSignin",
    "SyncDisabled",
    "DownloadRestrictions",
    "AllowFileSelectionDialogs",
    "PasswordManagerEnabled",
    "AutofillAddressEnabled",
    "AutofillCreditCardEnabled",
    "TaskManagerEndProcessEnabled",
    "ScreenCaptureAllowed",
    "ExtensionInstallBlocklist",
    "DefaultBrowserSettingEnabled",
    "PromotionalTabsEnabled",
    "BackgroundModeEnabled",
    "ExtensionSettings",
    "ExtensionInstallForcelist",
    "WebAppInstallForceList",
    "3rdparty",
    "ExtensionInstallAllowlist",
    "ExtensionInstallSources",
    "ExtensionAllowedTypes",
    "ExtensionInstallWhitelist",
    "ExtensionInstallBlacklist",
    "URLWhitelist",
    "URLBlacklist",
    "NativeMessagingBlocklist",
    "NativeMessagingAllowlist",
    "NativeMessagingUserLevelHosts",
];

type R = Result<(), String>;

pub(super) fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn all_of(s: &str, f: impl Fn(u8) -> bool) -> bool {
    !s.is_empty() && s.bytes().all(f)
}

/// A string is taken as is; a TOML date (`chrome_pause_until = 2027-01-12`) becomes its text.
pub(super) fn date_or_string<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum V {
        S(String),
        D(toml::value::Datetime),
    }
    let v = Option::<V>::deserialize(d).map_err(|_| {
        serde::de::Error::custom("chrome_pause_until must be a date, for example 2027-01-12")
    })?;
    Ok(v.map(|v| match v {
        V::S(s) => s,
        V::D(t) => t.to_string(),
    }))
}

/// A group or person id: 1-64 ASCII letters, digits, `-` or `_`.
pub(super) fn group_id(id: &str) -> R {
    if id.len() <= 64
        && all_of(id, |b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
        })
    {
        Ok(())
    } else {
        Err(format!("id {id:?} must be 1-64 letters, digits, - or _"))
    }
}

/// A group's display name: 1-100 characters without control characters.
pub(super) fn display_name(n: &str) -> R {
    let c = n.chars().count();
    if (1..=100).contains(&c) && !has_control(n) {
        Ok(())
    } else {
        Err("the name must be 1-100 characters without control characters".into())
    }
}

/// The school id: a lowercase UUID.
pub(super) fn school_id(s: &str) -> R {
    let b = s.as_bytes();
    let ok = b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        });
    if ok {
        Ok(())
    } else {
        Err(format!("{s:?} must be a lowercase UUID"))
    }
}

/// `[school] name`: 1 to 100 characters, no control characters.
pub(super) fn school_name(s: &str) -> R {
    let n = s.chars().count();
    if (1..=100).contains(&n) && !has_control(s) {
        Ok(())
    } else {
        Err("the school name must be 1-100 characters without line breaks or other control characters".into())
    }
}

/// `^[a-z0-9._%+-]+@[a-z0-9.-]+$` (lowercased), at most [`MAX_ENTRY_LEN`] bytes; the part before
/// `@` does not start with `%` or `+` (sudoers would read it as a group).
pub(super) fn admin_user(u: &str) -> R {
    let l = u.to_ascii_lowercase();
    let ok = l.len() <= MAX_ENTRY_LEN
        && match l.split_once('@') {
            Some((local, host)) => {
                !local.starts_with(['%', '+'])
                    && all_of(local, |b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
                    })
                    && all_of(host, |b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-')
                    })
            }
            None => false,
        };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "admin {u:?} must look like name@school.example (letters, digits and . _ % + -, not starting with % or +)"
        ))
    }
}

/// `^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$`
pub(super) fn timezone(tz: &str) -> R {
    let ok = tz.split('/').all(|s| {
        all_of(s, |b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-')
        })
    });
    if ok {
        Ok(())
    } else {
        Err(format!("time zone {tz:?} must look like Asia/Bangkok"))
    }
}

/// `^[a-z]{2,3}_[A-Z]{2}\.UTF-8$`
pub(super) fn locale(l: &str) -> R {
    let ok = l.strip_suffix(".UTF-8").is_some_and(|b| {
        b.split_once('_').is_some_and(|(lang, region)| {
            (2..=3).contains(&lang.len())
                && lang.bytes().all(|c| c.is_ascii_lowercase())
                && region.len() == 2
                && region.bytes().all(|c| c.is_ascii_uppercase())
        })
    });
    if ok {
        Ok(())
    } else {
        Err(format!("locale {l:?} must look like th_TH.UTF-8"))
    }
}

/// An `http://` or `https://` directory address (a mirror): no query, fragment, credentials,
/// `%`, whitespace or `..`; at most `max` bytes.
pub(super) fn mirror_url(url: &str, max: usize) -> R {
    let bad = |why: &str| {
        Err(format!(
            "{url:?} {why} (expected http:// or https:// plus host and directory)"
        ))
    };
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return bad("is not http:// or https://");
    };
    if url.len() > max {
        return bad("is too long");
    }
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return bad("contains whitespace, control or non-ASCII characters");
    }
    if url
        .bytes()
        .any(|b| matches!(b, b'?' | b'#' | b'@' | b'%' | b'\\'))
    {
        return bad("contains ? # @ % or a backslash: no query, fragment or credentials");
    }
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (name, port) = match host.rsplit_once(':') {
        Some((n, p)) if !host.ends_with(']') => (n, Some(p)),
        _ => (host, None),
    };
    if name.is_empty() || name.starts_with('.') || name.contains("..") {
        return bad("has an empty or malformed host");
    }
    if port.is_some_and(|p| p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit())) {
        return bad("has a bad port");
    }
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return bad("has . or .. in the path");
    }
    Ok(())
}

/// A network name: 1-32 bytes.
pub(super) fn wifi_ssid(ssid: &str) -> R {
    if ssid.is_empty() || ssid.len() > 32 {
        return Err(format!("{ssid:?} must be 1-32 bytes long"));
    }
    Ok(())
}

/// A WPA personal password: 8-63 printable ASCII characters or 64 hex digits. Never repeats the
/// password.
pub(super) fn wifi_password(p: &str) -> R {
    let printable = p.bytes().all(|b| (0x20..=0x7e).contains(&b));
    let ok = if p.len() == 64 {
        p.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        (8..=63).contains(&p.len()) && printable
    };
    if ok {
        Ok(())
    } else {
        Err("must be 8-63 printable ASCII characters or 64 hex digits; leave it out for an open network".into())
    }
}

fn has_userinfo(u: &str) -> bool {
    let rest = u.split_once("://").map_or("", |(_, r)| r);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .contains('@')
}

fn plain_uri(u: &str, schemes: &[&str], what: &str) -> R {
    if schemes.iter().any(|p| u.starts_with(p))
        && !u.chars().any(|c| c.is_control() || c.is_whitespace())
        && !has_userinfo(u)
    {
        Ok(())
    } else {
        Err(format!(
            "{what} address {u:?} must start with {}, contain no whitespace, and carry no credentials (user@)",
            schemes.join(", ")
        ))
    }
}

pub(super) fn printer_uri(u: &str) -> R {
    plain_uri(u, &["ipp://", "ipps://", "http://", "https://"], "printer")
}

pub(super) fn scanner_uri(u: &str) -> R {
    plain_uri(u, &["http://", "https://"], "scanner")
}

/// A printer or scanner name: 1-64 characters, no control characters.
pub(super) fn device_name(n: &str) -> R {
    if n.is_empty() || n.chars().count() > 64 || has_control(n) {
        Err(format!(
            "name {n:?} must be 1-64 characters with no control characters"
        ))
    } else {
        Ok(())
    }
}

/// The CUPS queue name of a printer name: whitespace, control characters and `/ \ ? ' " # @`
/// become `_`, cut to 127 bytes. Two printers with the same queue name (ignoring case) clash.
pub(super) fn printer_queue(name: &str) -> String {
    let mut q = String::with_capacity(name.len());
    for c in name.chars() {
        let c = if c.is_whitespace()
            || c.is_control()
            || matches!(c, '/' | '\\' | '?' | '\'' | '"' | '#' | '@')
        {
            '_'
        } else {
            c
        };
        if q.len() + c.len_utf8() > 127 {
            break;
        }
        q.push(c);
    }
    q
}

/// A web app of a person: `http(s)://` address without whitespace, quotes or backslash; a name
/// without control characters.
pub(super) fn web_app(name: &str, url: &str) -> R {
    if !(url.starts_with("http://") || url.starts_with("https://"))
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '`' | '\\'))
    {
        return Err(format!(
            "web app {name:?} has address {url:?}, which must start with http:// or https:// and contain no whitespace or any of \" ' ` \\"
        ));
    }
    if name.is_empty() || has_control(name) {
        return Err(format!(
            "web app name {name:?} must be non-empty with no control characters"
        ));
    }
    Ok(())
}

/// `^[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+){2,}$`
pub(super) fn flatpak_id(id: &str) -> R {
    let seg_ok = |s: &str| all_of(s, |b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    let parts: Vec<&str> = id.split('.').collect();
    if parts.len() >= 3
        && parts[0].starts_with(|c: char| c.is_ascii_alphabetic())
        && parts.iter().all(|p| seg_ok(p))
    {
        Ok(())
    } else {
        Err(format!(
            "Flatpak app id {id:?} is invalid: expected the form org.example.App"
        ))
    }
}

/// `^[a-z][a-z0-9-]{0,23}$`: an app id.
pub(super) fn app_id_ok(id: &str) -> bool {
    id.len() <= 24
        && id.starts_with(|c: char| c.is_ascii_lowercase())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// An app name: non-empty, at most 64 characters, no `:` (the passwd separator), `,` (the GECOS
/// separator) or control characters.
pub(super) fn app_name(name: &str) -> R {
    if name.trim().is_empty()
        || has_control(name)
        || name.contains([':', ','])
        || name.chars().count() > MAX_NAME_CHARS
    {
        return Err(format!(
            "name {name:?} must be non-empty, at most {MAX_NAME_CHARS} characters, and contain no colon, comma or control characters"
        ));
    }
    Ok(())
}

/// An icon is a `files/...` entry or an `https://` link; shape only.
pub(super) fn icon_shape_ok(icon: &str) -> bool {
    icon.starts_with("https://") || icon.starts_with("files/")
}

/// `https://` with content, no whitespace, control characters, quotes or backslash; the rest
/// after the scheme.
pub(super) fn https_url(u: &str) -> Result<&str, &'static str> {
    let Some(rest) = u.strip_prefix("https://") else {
        return Err("is not an https:// address");
    };
    if u.len() > MAX_URL_LEN {
        return Err("is too long");
    }
    if u.chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\'))
    {
        return Err("contains whitespace, control characters, quotes or a backslash");
    }
    if rest.is_empty() {
        return Err("has no host name");
    }
    Ok(rest)
}

/// The normalised host of an https address: no credentials; a port may be present.
pub(super) fn https_host(u: &str) -> Result<String, String> {
    let rest = https_url(u)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err("must not carry a user name or password (@)".into());
    }
    let h = match authority.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            if !matches!(port.parse::<u16>(), Ok(n) if n >= 1) {
                return Err(format!(
                    "has port {port} that is not a port number (1-65535)"
                ));
            }
            h
        }
        _ => authority,
    };
    host(h).map_err(|why| format!("has host name {h:?} that {why}"))
}

/// A host name: lowercased, no trailing dot, letters/digits/`.`/`-`, at least two labels of
/// 1-63 bytes, a top-level label that is not all digits; no `*`, path or port.
pub(super) fn host(d: &str) -> Result<String, String> {
    if !d.is_ascii() {
        return Err("contains non-ASCII characters (write internationalized domain names as punycode, xn--...)".into());
    }
    if d.contains('*') {
        return Err(
            "must not use the wildcard * (a host name already includes its subdomains)".into(),
        );
    }
    if d.contains(['/', ':']) {
        return Err("must not include a scheme, path or port".into());
    }
    let h = d.to_ascii_lowercase();
    let h = h.strip_suffix('.').unwrap_or(&h).to_string();
    if h.len() > MAX_ENTRY_LEN
        || !all_of(&h, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-')
        })
    {
        return Err("may contain only letters, digits, . and -".into());
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.iter().any(|l| l.is_empty() || l.len() > 63) {
        return Err("has an empty label or one longer than 63 bytes".into());
    }
    if labels
        .iter()
        .any(|l| l.starts_with('-') || l.ends_with('-'))
    {
        return Err("has a label starting or ending with -".into());
    }
    if labels.len() < 2 {
        return Err("has a single label (a whole top-level domain cannot be allowed)".into());
    }
    if labels
        .last()
        .is_some_and(|t| t.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(
            "is not a host name (the top-level label is all digits, like an IP address)".into(),
        );
    }
    Ok(h)
}

/// An absolute path under one of `prefixes` (each ends in `/`): every segment non-empty, not `.`
/// or `..`, only letters, digits, `.`, `_`, `-`, `+`. No arguments.
pub(super) fn abs_path_under(x: &str, prefixes: &[&str]) -> bool {
    x.len() <= 4096
        && prefixes.iter().any(|p| {
            x.strip_prefix(p).is_some_and(|rest| {
                rest.split('/').all(|seg| {
                    !seg.is_empty()
                        && seg != "."
                        && seg != ".."
                        && seg.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+')
                        })
                })
            })
        })
}

/// Chrome extension id: 32 letters a-p.
pub(super) fn extension_id_ok(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// Debian package name: `^[a-z0-9][a-z0-9+.-]+$`.
pub(super) fn package_name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2
        && b.len() <= 128
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'+' | b'.' | b'-')
        })
}

/// 64 lowercase hexadecimal digits.
pub(super) fn sha256_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `[[device]]` `asset_id` / `location`: 1-128 characters, no control characters.
pub(super) fn device_annotation(s: &str) -> R {
    let n = s.chars().count();
    if !(1..=128).contains(&n) {
        Err(format!(
            "the value has {n} characters, it must have 1 to 128"
        ))
    } else if has_control(s) {
        Err("the value must not contain control characters".into())
    } else {
        Ok(())
    }
}

/// A lock message: at most 500 characters.
pub(super) fn lock_message(m: &str) -> R {
    let n = m.chars().count();
    if n > 500 {
        Err(format!(
            "the message has {n} characters, at most 500 are allowed"
        ))
    } else {
        Ok(())
    }
}

/// A user agent: at most 512 bytes, no control characters.
pub(super) fn user_agent(ua: &str) -> R {
    if ua.len() > MAX_USER_AGENT_LEN || has_control(ua) {
        Err(format!(
            "must be at most {MAX_USER_AGENT_LEN} bytes with no control characters"
        ))
    } else {
        Ok(())
    }
}

/// A bundle member `files/<name><suffix>`, a safe path.
pub(super) fn files_member_with_suffix(f: &str, suffix: &str) -> bool {
    f.starts_with("files/")
        && f.len() > "files/".len() + suffix.len()
        && f.ends_with(suffix)
        && crate::check_member_path(f).is_ok()
}

/// A bundle member under `files/`, a safe path.
pub(super) fn files_member(f: &str) -> bool {
    files_member_with_suffix(f, "")
}

/// `chrome_pause_until`: a date `YYYY-MM-DD` at most [`MAX_CHROME_PAUSE_DAYS`] days after the
/// day of `issued_at`. A date in the past is no error (it has no effect).
pub(super) fn chrome_pause(date: &str, issued: chrono::NaiveDate) -> R {
    let ok = date.len() == 10 && date.as_bytes()[4] == b'-' && date.as_bytes()[7] == b'-';
    let d = ok
        .then(|| chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").ok())
        .flatten()
        .ok_or_else(|| format!("{date:?} must look like 2027-01-12"))?;
    let days = (d - issued).num_days();
    if days > MAX_CHROME_PAUSE_DAYS {
        return Err(format!(
            "Chrome updates are paused until {date}, {days} days after the settings were issued, but at most {MAX_CHROME_PAUSE_DAYS} days are allowed: pausing longer would miss security updates"
        ));
    }
    Ok(())
}

/// A TOML table as a Chrome JSON policy; the reason when it cannot be (a date, a non-finite
/// number). Keys are named in the path.
pub(super) fn table_to_json(t: &toml::Table) -> Result<serde_json::Map<String, Value>, String> {
    let mut m = serde_json::Map::new();
    for (k, v) in t {
        m.insert(k.clone(), to_json(v).map_err(|e| format!("key {k}: {e}"))?);
    }
    Ok(m)
}

fn to_json(v: &toml::Value) -> Result<Value, String> {
    Ok(match v {
        toml::Value::String(s) => Value::String(s.clone()),
        toml::Value::Integer(i) => Value::from(*i),
        toml::Value::Float(f) => match serde_json::Number::from_f64(*f) {
            Some(n) => Value::Number(n),
            None => {
                return Err(format!(
                    "non-finite number {f} is not supported in a Chrome policy"
                ))
            }
        },
        toml::Value::Boolean(b) => json!(*b),
        toml::Value::Datetime(_) => {
            return Err("datetime is not supported in a Chrome policy".into())
        }
        toml::Value::Array(a) => Value::Array(a.iter().map(to_json).collect::<Result<_, _>>()?),
        toml::Value::Table(t) => Value::Object(table_to_json(t)?),
    })
}
