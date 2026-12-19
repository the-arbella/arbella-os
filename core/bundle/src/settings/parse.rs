//! Reading a settings text: the TOML, the format number, then every rule of design §5.3.

use std::collections::BTreeSet;

use super::{check, Settings, FORMAT};
use crate::BundleError;

fn syntax_error(text: &str, e: &toml::de::Error) -> BundleError {
    let line = e
        .span()
        .map(|r| text[..r.start.min(text.len())].matches('\n').count() + 1);
    BundleError::Parse(match line {
        Some(l) => format!("line {l}: {}", e.message()),
        None => e.message().to_string(),
    })
}

/// Parse `text` and check every rule of design §5.3. `files` holds the archive member paths of
/// the package (`files/logo.png`): every file the settings name must be among them.
///
/// Errors name the key path, such as `device_group[1].wifi[0].ssid: ...`. Secrets are never
/// echoed.
pub fn parse(text: &str, files: &BTreeSet<String>) -> Result<Settings, BundleError> {
    let doc: toml::Table = text.parse().map_err(|e| syntax_error(text, &e))?;
    match doc.get("format") {
        Some(toml::Value::Integer(n)) if *n == i64::from(FORMAT) => {}
        Some(toml::Value::Integer(n)) if *n > i64::from(FORMAT) => {
            return Err(BundleError::FormatTooNew {
                found: u32::try_from(*n).unwrap_or(u32::MAX),
                max: FORMAT,
            })
        }
        Some(_) => return Err(BundleError::Invalid(format!("format: must be {FORMAT}"))),
        None => {}
    }
    let s: Settings = toml::from_str(text).map_err(|e| syntax_error(text, &e))?;
    check::check(&s, files).map_err(BundleError::Invalid)?;
    Ok(s)
}
