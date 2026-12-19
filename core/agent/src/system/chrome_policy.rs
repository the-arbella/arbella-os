//! Chrome policy.
//!
//! - The managed policy is a people setting (`chrome_policy`), rendered per person by the user layer
//!   (`user_layer::render`) from [`baseline`] and the person's `chrome_policy` table, and switched in at sign-in. This
//!   module only holds the pieces it shares: [`baseline`], [`render_policy`], [`to_json`] and the file's location. The
//!   TOML table goes into JSON as it is: the key names and values are Chrome's, only the format changes. A kiosk app is
//!   not affected: `pam_namespace` gives it its own managed directory (`kiosk::NS_POLYDIR`).

use anyhow::Result;

/// The managed policy directory (relative to the system root) and our file.
pub const POLICY_DIR: &str = "etc/opt/chrome/policies/managed";
pub const POLICY_FILE: &str = "arbella-os.json";

/// What a school laptop needs before the school writes any policy; a person's `chrome_policy` overrides any
/// of it by key. Shared machines with Guest on by default: no first-run prompts in every fresh home,
/// no personal Google profile or extensions, nothing sent to Google for usage statistics. Web sign-in
/// (Gmail in a tab) still works. Checked on Chrome 2026-10-31: all report OK in `chrome://policy`.
pub fn baseline() -> serde_json::Map<String, serde_json::Value> {
    let serde_json::Value::Object(map) = serde_json::json!({
        "BrowserAddPersonEnabled": false,
        "BrowserGuestModeEnabled": false,
        "BrowserSignin": 0,
        "DefaultBrowserSettingEnabled": false,
        "ExtensionInstallBlocklist": ["*"],
        "MetricsReportingEnabled": false,
        "PromotionalTabsEnabled": false,
        "RestoreOnStartup": 5,
    }) else {
        unreachable!("a JSON object literal")
    };
    map
}

/// TOML table to JSON object: the conversion is [`bundle::kiosk::toml_table_to_json`] (the policy of a kiosk app uses it
/// too). A datetime is an error ("datetime is not supported in a Chrome policy"); so is a non-finite float (`nan`, `inf`),
/// which JSON cannot represent.
pub fn to_json(t: &toml::Table) -> Result<serde_json::Map<String, serde_json::Value>> {
    bundle::kiosk::toml_table_to_json(t).map_err(anyhow::Error::msg)
}

/// The managed policy file's text: [`baseline`] with `policy` on top (same key: `policy` wins).
pub fn render_policy(policy: &toml::Table) -> Result<String> {
    let mut merged = baseline();
    merged.extend(to_json(policy)?);
    let mut text = serde_json::to_string_pretty(&merged)?;
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(s: &str) -> toml::Table {
        s.parse().unwrap()
    }

    fn rendered(policy: &toml::Table) -> serde_json::Value {
        serde_json::from_str(&render_policy(policy).unwrap()).unwrap()
    }

    #[test]
    fn policy_is_baseline_plus_the_table() {
        let t = table(
            "URLBlocklist = [\"example.org\", \"*.bad.th\"]\nRestoreOnStartup = 4\n\
             HomepageLocation = \"https://school.th/\"\n[ExtensionSettings.\"*\"]\ninstallation_mode = \"blocked\"\n",
        );
        let v = rendered(&t);
        let mut want = baseline();
        want.extend(
            serde_json::json!({
                "URLBlocklist": ["example.org", "*.bad.th"],
                "RestoreOnStartup": 4,
                "HomepageLocation": "https://school.th/",
                "ExtensionSettings": {"*": {"installation_mode": "blocked"}},
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        assert_eq!(v, serde_json::Value::Object(want));
        assert!(v["RestoreOnStartup"].is_i64(), "integers stay integers");
        // No table: exactly the baseline.
        assert_eq!(
            rendered(&toml::Table::new()),
            serde_json::Value::Object(baseline())
        );
    }

    /// A school can undo any baseline key: same key, the table wins; the others stay.
    #[test]
    fn the_table_overrides_the_baseline_by_key() {
        let got = rendered(&table(
            "BrowserSignin = 1\nExtensionInstallBlocklist = []\n",
        ));
        assert_eq!(got["BrowserSignin"], 1);
        assert_eq!(got["ExtensionInstallBlocklist"], serde_json::json!([]));
        assert_eq!(got["PromotionalTabsEnabled"], false);
    }

    #[test]
    fn a_datetime_is_refused() {
        let e = to_json(&table("A = 1\nWhen = 2026-10-16T08:00:00Z\n")).unwrap_err();
        assert!(
            format!("{e:#}").contains("datetime is not supported in a Chrome policy"),
            "{e:#}"
        );
        let e = to_json(&table("A = [{ b = 1979-05-27 }]\n")).unwrap_err();
        assert!(format!("{e:#}").contains("datetime"), "{e:#}");
    }
}
