//! Picks the install target from `lsblk -J -b -o NAME,PATH,TYPE,SIZE,RM,TRAN,MODEL,PARTLABEL`.

use anyhow::{bail, Context, Result};
use serde_json::Value;

pub const MIN_DISK_BYTES: u64 = 48 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    pub path: String,
    pub model: Option<String>,
    pub size: u64,
    pub removable: bool,
    pub tran: Option<String>,
    /// The disk the installer started from; set by [`mark_installer_disk`], never by lsblk.
    pub is_installer: bool,
    /// Device paths of all partitions lsblk lists under this disk.
    pub parts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    One(Disk),
    Choose(Vec<Disk>),
    None,
}

/// Old lsblk versions print numbers as strings and booleans as "0"/"1": both are accepted.
fn as_u64(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str()?.trim().parse().ok())
}

fn as_bool(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_u64() == Some(1),
        Value::String(s) => s == "1" || s == "true",
        _ => false,
    }
}

fn as_text(v: &Value) -> Option<String> {
    let s = v.as_str()?.trim();
    (!s.is_empty()).then(|| s.to_string())
}

fn skipped_name(name: &str) -> bool {
    (name.starts_with("mmcblk") && name.contains("boot"))
        || name.starts_with("zram")
        || name.starts_with("loop")
}

pub fn parse_lsblk(json: &str) -> Result<Vec<Disk>> {
    let root: Value = serde_json::from_str(json).context("lsblk output is not JSON")?;
    let Some(devs) = root.get("blockdevices").and_then(Value::as_array) else {
        bail!("lsblk output has no blockdevices");
    };
    let mut out = Vec::new();
    for d in devs {
        let name = d.get("name").and_then(Value::as_str).unwrap_or("");
        if d.get("type").and_then(Value::as_str) != Some("disk") || skipped_name(name) {
            continue;
        }
        let path = match d.get("path").and_then(as_text) {
            Some(p) => p,
            None if !name.is_empty() => format!("/dev/{name}"),
            None => continue,
        };
        let parts = d
            .get("children")
            .and_then(Value::as_array)
            .map(|cs| {
                cs.iter()
                    .filter_map(|c| {
                        c.get("path").and_then(as_text).or_else(|| {
                            c.get("name")
                                .and_then(Value::as_str)
                                .map(|n| format!("/dev/{n}"))
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.push(Disk {
            path,
            model: d.get("model").and_then(as_text),
            size: d.get("size").and_then(as_u64).unwrap_or(0),
            removable: d.get("rm").is_some_and(as_bool),
            tran: d.get("tran").and_then(as_text),
            is_installer: false,
            parts,
        });
    }
    Ok(out)
}

fn is_nvme(d: &Disk) -> bool {
    d.tran.as_deref() == Some("nvme") || d.path.starts_with("/dev/nvme")
}

/// Leaves out the installer itself, removable disks, USB disks and disks under 48 GiB; of the rest, NVMe first, then by size, largest first.
pub fn choose_target(disks: &[Disk]) -> Target {
    let mut c: Vec<Disk> = disks
        .iter()
        .filter(|d| {
            !d.is_installer
                && !d.removable
                && d.tran.as_deref() != Some("usb")
                && d.size >= MIN_DISK_BYTES
        })
        .cloned()
        .collect();
    c.sort_by(|a, b| {
        is_nvme(b)
            .cmp(&is_nvme(a))
            .then(b.size.cmp(&a.size))
            .then(a.path.cmp(&b.path))
    });
    match c.len() {
        0 => Target::None,
        1 => Target::One(c.remove(0)),
        _ => Target::Choose(c),
    }
}

/// The disk that owns `part` (the ESP the installer booted from, or the exFAT partition the Ventoy initrd attached) is the
/// installer stick, so it must never be offered as a target, whatever lsblk says about rm/tran/size.
pub fn mark_installer_disk(disks: &mut [Disk], part: &str) -> Result<()> {
    match disks.iter_mut().find(|d| d.parts.iter().any(|p| p == part)) {
        Some(d) => {
            d.is_installer = true;
            Ok(())
        }
        None => bail!(
            "The installer stick is not in the disk list\nRe-plug the stick and restart the installer"
        ),
    }
}
