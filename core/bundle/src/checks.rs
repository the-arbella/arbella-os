//! Format rules shared by the kiosk, deb and escrow code: pure functions.

/// `^[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+){2,}$`
pub fn flatpak_id(id: &str) -> Result<(), String> {
    let seg_ok = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    let parts: Vec<&str> = id.split('.').collect();
    let ok = parts.len() >= 3
        && parts[0].starts_with(|c: char| c.is_ascii_alphabetic())
        && parts.iter().all(|p| seg_ok(p));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "Flatpak app id {id:?} is invalid: expected the form org.example.App (at least three segments of letters, digits, _ and -)"
        ))
    }
}

/// `admin_users` 与 `allowed_domains` 每项最多这么多字节。
pub const MAX_ENTRY_LEN: usize = 254;
fn all_of(s: &str, f: impl Fn(u8) -> bool) -> bool {
    !s.is_empty() && s.bytes().all(f)
}

/// `^[a-z0-9.-]+$`：小写，不带 `@`，最多 [`MAX_ENTRY_LEN`] 字节。
pub fn allowed_domain(d: &str) -> Result<(), String> {
    if d.len() <= MAX_ENTRY_LEN
        && all_of(d, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-')
        })
    {
        Ok(())
    } else {
        Err(format!(
            "Allowed domain {d:?} must be lowercase letters, digits, . and - without @, at most {MAX_ENTRY_LEN} bytes"
        ))
    }
}

/// The spelling rules of [`update_mirror`], parameterized: `name` and `example` go into the error,
/// `max` is the length cap in bytes. Shared with `ubuntu_mirror` ([`crate::deb::check_mirror`]).
pub(crate) fn archive_url(url: &str, name: &str, example: &str, max: usize) -> Result<(), String> {
    let bad = |why: &str| {
        Err(format!(
            "{name} {url:?} {why} (expected http:// or https:// plus host and directory, e.g. {example})"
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

/// `[school].escrow_recipients` has at most this many entries.
pub const MAX_ESCROW_RECIPIENTS: usize = 8;

/// The school's escrow recipients (rulings 10, 27): at most [`MAX_ESCROW_RECIPIENTS`] age X25519
/// recipients (`age1…`), each written in its canonical (lowercase) form and none twice — a
/// machine seals its LUKS recovery key to every one of them, and compares the list to decide
/// whether to escrow again, so one recipient must have one spelling.
pub fn escrow_recipients(list: &[String]) -> Result<(), String> {
    if list.len() > MAX_ESCROW_RECIPIENTS {
        return Err(format!(
            "escrow_recipients has {} entries, at most {MAX_ESCROW_RECIPIENTS}",
            list.len()
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for r in list {
        let parsed = r.parse::<age::x25519::Recipient>().map_err(|e| {
            format!("escrow recipient {r:?} is not an age X25519 recipient (age1…): {e}")
        })?;
        if parsed.to_string() != *r {
            return Err(format!(
                "escrow recipient {r:?} is not in its canonical form {:?}",
                parsed.to_string()
            ));
        }
        if !seen.insert(r.as_str()) {
            return Err(format!("escrow recipient {r:?} is listed more than once"));
        }
    }
    Ok(())
}

/// One DNS name: at most 253 bytes of 1-63 byte labels of letters, digits or hyphens, no label
/// starting or ending with a hyphen.
pub fn is_dns_name(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Chrome 暂停更新最多到发布日之后这么多天（含）。
pub const MAX_CHROME_PAUSE_DAYS: i64 = 14;
/// `YYYY-MM-DD`。
pub fn chrome_date(s: &str) -> Result<chrono::NaiveDate, String> {
    let ok = s.len() == 10 && s.as_bytes()[4] == b'-' && s.as_bytes()[7] == b'-';
    ok.then(|| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
        .flatten()
        .ok_or_else(|| format!("Chrome pause date {s:?} must look like 2026-11-20"))
}

/// 暂停到 `date`（含）：距 `published_at` 不超过 [`MAX_CHROME_PAUSE_DAYS`] 天。已经过去的日期不算错（没有效果）。
pub fn chrome_pause(date: &str, published_at: chrono::NaiveDate) -> Result<(), String> {
    let d = chrome_date(date)?;
    let days = (d - published_at).num_days();
    if days > MAX_CHROME_PAUSE_DAYS {
        return Err(format!(
            "Chrome updates are paused until {date}, {days} days from today, but at most {MAX_CHROME_PAUSE_DAYS} days are allowed: pausing longer would miss security updates"
        ));
    }
    Ok(())
}

/// 机器上再校一次暂停（应用设置时、`agent chrome` 每一轮）：按**本机**的日期算，留 1 天余量——lint 按 UTC 的发布日算，
/// UTC 以西的时区里，发布当晚本机的日期还是前一天（复审 M3）。
pub fn chrome_pause_on_machine(date: &str, local_today: chrono::NaiveDate) -> Result<(), String> {
    chrome_pause(date, local_today.succ_opt().unwrap_or(local_today))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_bad_flatpak_id() {
        assert!(flatpak_id("libreoffice").is_err());
        assert!(flatpak_id("org.gnome").is_err());
        assert!(flatpak_id("1org.a.B").is_err());
        assert!(flatpak_id("org..B").is_err());
        assert!(flatpak_id("org.a.B c").is_err());
        assert!(flatpak_id("org.libreoffice.LibreOffice").is_ok());
        assert!(flatpak_id("org.a-b.C_d.E").is_ok());
    }

    #[test]
    fn check_uppercase_or_at_in_domain() {
        assert!(allowed_domain("school.ac.th").is_ok());
        assert!(allowed_domain("School.ac.th").is_err());
        assert!(allowed_domain("@school.ac.th").is_err());
        assert!(allowed_domain("").is_err());
    }

    #[test]
    fn pause_longer_than_14_days_is_error() {
        let day = |s: &str| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap();
        let published = day("2026-11-06");
        assert!(chrome_pause("2026-11-20", published).is_ok(), "正好 14 天");
        let e = chrome_pause("2026-11-21", published).unwrap_err();
        assert!(e.contains("14"), "{e}");
        assert!(
            chrome_pause("2026-11-01", published).is_ok(),
            "已经过去的日子不挡（没有效果）"
        );
        for bad in ["2026-11-31", "2026/11/20", "20261120", "2026-11-20 ", ""] {
            assert!(chrome_pause(bad, published).is_err(), "{bad:?}");
            assert!(chrome_date(bad).is_err(), "{bad:?}");
        }
        assert_eq!(chrome_date("2026-11-20").unwrap(), day("2026-11-20"));
    }
}
