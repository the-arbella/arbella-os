//! The machine's identity: serial, model and system version from DMI and os-release; the device id is the device
//! credential's ([`crate::credential`]).

use std::fs;

use bundle::settings::DeviceIdent;

use crate::config::AgentConfig;

/// 厂商没填序列号时 BIOS 里常见的占位值（比较时不分大小写）。
const PLACEHOLDERS: &[&str] = &[
    "to be filled by o.e.m.",
    "default string",
    "system serial number",
    "not specified",
    "not applicable",
    "none",
    "n/a",
    "unknown",
    "0",
];

fn read_trimmed(path: &std::path::Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let t = text.trim();
    (!t.is_empty()).then(|| t.to_string())
}

/// A DMI field under `dmi_dir`, `None` when missing, a vendor placeholder, or not a protocol identifier (protocol §3).
fn dmi_field(dmi_dir: &std::path::Path, name: &str) -> Option<String> {
    read_trimmed(&dmi_dir.join(name))
        .filter(|s| !PLACEHOLDERS.contains(&s.to_lowercase().as_str()))
        .filter(|s| bundle::wire::is_ident(s))
}

/// The serial number from DMI (`product_serial`), `None` for none or a placeholder.
pub fn serial_at(dmi_dir: &std::path::Path) -> Option<String> {
    dmi_field(dmi_dir, "product_serial")
}

/// The model from DMI (`product_name`), `None` for none or a placeholder.
pub fn model_at(dmi_dir: &std::path::Path) -> Option<String> {
    dmi_field(dmi_dir, "product_name")
}

/// The serial from DMI and the device id of the selected school's credential (the device layer is that school's:
/// its settings name the computer by that id); a free computer has an empty device id (nothing reads it there:
/// settings exist only on a joined computer).
pub fn read(cfg: &AgentConfig) -> DeviceIdent {
    let device_id = match crate::school::load(&cfg.state_dir) {
        Ok(s) => s
            .selected()
            .map(|s| s.credential.device_id.clone())
            .unwrap_or_default(),
        Err(e) => {
            log::warn!("reading the schools: {e:#}");
            String::new()
        }
    };
    DeviceIdent {
        serial: serial_at(&cfg.dmi_dir),
        device_id,
    }
}

pub fn model(cfg: &AgentConfig) -> Option<String> {
    read_trimmed(&cfg.dmi_dir.join("product_name"))
}

/// os-release 里优先取 `IMAGE_VERSION`，其次 `VERSION_ID`。
pub fn os_version(cfg: &AgentConfig) -> Option<String> {
    let text = fs::read_to_string(&cfg.os_release).ok()?;
    let get = |key: &str| {
        text.lines().find_map(|l| {
            let v = l.trim().strip_prefix(key)?.strip_prefix('=')?;
            let v = v.trim().trim_matches(|c| c == '"' || c == '\'');
            (!v.is_empty()).then(|| v.to_string())
        })
    };
    get("IMAGE_VERSION").or_else(|| get("VERSION_ID"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(dir: &std::path::Path) -> AgentConfig {
        AgentConfig {
            dmi_dir: dir.to_path_buf(),
            os_release: dir.join("os-release"),
            ..AgentConfig::default()
        }
    }

    #[test]
    fn serial_placeholder_is_none() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path());
        for v in ["To be filled by O.E.M.\n", "Default string", "  \n", ""] {
            fs::write(d.path().join("product_serial"), v).unwrap();
            assert_eq!(read(&c).serial, None, "{v:?}");
        }
        fs::write(d.path().join("product_serial"), " PF2ABC12 \n").unwrap();
        assert_eq!(read(&c).serial.as_deref(), Some("PF2ABC12"));
    }

    #[test]
    fn missing_serial_file_is_none() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(read(&cfg(d.path())).serial, None);
    }

    #[test]
    fn device_id_is_the_selected_schools_credentials() {
        let d = tempfile::tempdir().unwrap();
        let c = AgentConfig {
            state_dir: d.path().join("state"),
            ..cfg(d.path())
        };
        assert_eq!(read(&c).device_id, "", "no credential");
        let a = crate::school::test_join(&c.state_dir, d.path(), "school-a", "alice");
        assert_eq!(read(&c).device_id, a.credential.device_id);
        let b = crate::school::test_join(&c.state_dir, d.path(), "school-b", "bob");
        assert_eq!(read(&c).device_id, b.credential.device_id);
    }

    #[test]
    fn model_and_os_version() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path());
        assert_eq!(model(&c), None);
        assert_eq!(os_version(&c), None);
        fs::write(d.path().join("product_name"), "ThinkPad 11e\n").unwrap();
        assert_eq!(model(&c).as_deref(), Some("ThinkPad 11e"));
        fs::write(
            d.path().join("os-release"),
            "NAME=Arbella OS\nVERSION_ID=\"12\"\n",
        )
        .unwrap();
        assert_eq!(os_version(&c).as_deref(), Some("12"));
        fs::write(
            d.path().join("os-release"),
            "VERSION_ID=\"12\"\nIMAGE_VERSION=2026.10.1\n",
        )
        .unwrap();
        assert_eq!(os_version(&c).as_deref(), Some("2026.10.1"));
    }
}
