//! Which kind of installer stick this boot came from, read from the kernel command line.

/// File `os-installer-mount` writes (whole-stick installer) with the device path of the ESP the machine booted from.
pub const STICK_PART_FILE: &str = "/run/os-usb-esp.part";
/// File the initrd writes with the device path of that exFAT partition.
pub const VENTOY_PART_FILE: &str = "/run/os-ventoy.part";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Whole-stick installer: the stick is the disk of the ESP it booted from.
    Stick,
    /// Ventoy stick: the stick is the disk of the exFAT partition the initrd attached.
    Ventoy { version: String },
}

/// `arbella-os.ventoy=<version>` (non-empty) on the command line selects [`Mode::Ventoy`].
pub fn mode_from_cmdline(cmdline: &str) -> Mode {
    cmdline
        .split_whitespace()
        .find_map(|w| w.strip_prefix("arbella-os.ventoy="))
        .filter(|v| !v.is_empty())
        .map_or(Mode::Stick, |v| Mode::Ventoy {
            version: v.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_stick_by_default() {
        assert_eq!(mode_from_cmdline("root=tmpfs quiet"), Mode::Stick);
    }

    #[test]
    fn mode_ventoy() {
        assert_eq!(
            mode_from_cmdline("quiet arbella-os.ventoy=20261028.4 x=1"),
            Mode::Ventoy {
                version: "20261028.4".into()
            }
        );
    }

    #[test]
    fn mode_ventoy_empty_is_stick() {
        assert_eq!(mode_from_cmdline("arbella-os.ventoy="), Mode::Stick);
        assert_eq!(mode_from_cmdline("arbella-os.ventoy_size=123"), Mode::Stick);
        assert_eq!(
            mode_from_cmdline("quiet arbella-os.ventoy_sha256=abcdef0123"),
            Mode::Stick
        );
        assert_eq!(mode_from_cmdline("xarbella-os.ventoy=1"), Mode::Stick);
    }
}
