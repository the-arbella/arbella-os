//! Test helpers: settings written as TOML text in the settings format, a platform descriptor, and a fixture that
//! owns what an [`ApplyContext`] borrows.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use bundle::settings::{device_effective, DeviceIdent, DeviceView, Settings};
use bundle::Descriptor;

use crate::apply::{ApplyContext, Phase};

/// The school every fixture belongs to (a lowercase UUID).
pub const SCHOOL_ID: &str = "00000000-0000-4000-8000-00000000000a";
/// The `[school]` keys every fixture has; add more with [`Fixture::with_school`].
pub const SCHOOL_HEAD: &str =
    "id = \"00000000-0000-4000-8000-00000000000a\"\nname = \"Test School\"\n";
/// The public test key and recipient of the descriptor tests (no matching secret is used anywhere).
const KEY: &str = "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=";
const AGE: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";

/// The descriptor text of the tests: issuer `https://platform.example`, client id `arbella-os`.
pub fn descriptor_text() -> String {
    format!(
        "origin = \"https://platform.example\"\nissuer = \"https://platform.example\"\n\
         client_id = \"arbella-os\"\nsettings_keys = [\"{KEY}\"]\nescrow_recipient = \"{AGE}\"\n"
    )
}

pub fn descriptor() -> Descriptor {
    Descriptor::parse(&descriptor_text(), false).expect("the test descriptor is valid")
}

/// The identity of the test computer: serial `TEST0001`, device id `test-device`.
pub fn ident() -> DeviceIdent {
    DeviceIdent {
        serial: Some("TEST0001".into()),
        device_id: "test-device".into(),
    }
}

/// The full text of settings whose `[school]` has `school_keys` besides the id and name, then `rest` (the other
/// tables).
pub fn text(school_keys: &str, rest: &str) -> String {
    format!(
        "format = 1\nversion = 1\nissued_at = \"2027-01-05T08:00:00Z\"\n\n[school]\n{SCHOOL_HEAD}{school_keys}\n{rest}\n"
    )
}

/// Parses `text`, taking `files` (member paths such as `files/logo.png`) as the package's files. Panics on a refusal.
pub fn parse_with_files(text: &str, files: &[&str]) -> Settings {
    let names: BTreeSet<String> = files.iter().map(|f| (*f).to_string()).collect();
    match bundle::settings::parse(text, &names) {
        Ok(s) => s,
        Err(e) => panic!("test settings refused: {e}\n{text}"),
    }
}

/// Settings with the default `[school]` and `rest`, the package holding `files`.
pub fn settings_with_files(rest: &str, files: &[&str]) -> Settings {
    parse_with_files(&text("", rest), files)
}

/// Settings with the default `[school]` and `rest`, the package holding no file.
pub fn settings(rest: &str) -> Settings {
    settings_with_files(rest, &[])
}

/// Owns the settings, the computer's view, the descriptor and the flags an [`ApplyContext`] borrows.
pub struct Fixture {
    pub settings: Settings,
    pub device: DeviceView,
    pub descriptor: Descriptor,
    pub ident: DeviceIdent,
    pub superseded: AtomicBool,
    pub quiet: AtomicBool,
}

impl Fixture {
    /// `rest` is the settings text after the default `[school]` table.
    pub fn new(rest: &str) -> Fixture {
        Fixture::from_settings(settings(rest))
    }

    /// `school_keys` are added to the default `[school]` table.
    pub fn with_school(school_keys: &str, rest: &str) -> Fixture {
        Fixture::from_settings(parse_with_files(&text(school_keys, rest), &[]))
    }

    /// The package holds `files`.
    pub fn with_files(rest: &str, files: &[&str]) -> Fixture {
        Fixture::from_settings(settings_with_files(rest, files))
    }

    pub fn from_settings(settings: Settings) -> Fixture {
        let ident = ident();
        let device = device_effective(&settings, ident.serial.as_deref(), &ident.device_id);
        Fixture {
            settings,
            device,
            descriptor: descriptor(),
            ident,
            superseded: AtomicBool::new(false),
            quiet: AtomicBool::new(false),
        }
    }

    /// What the background jobs read of the same settings.
    pub fn current(&self) -> crate::jobs::CurrentGroup {
        crate::jobs::CurrentGroup::new(
            &crate::apply::Loaded {
                settings: self.settings.clone(),
                device: self.device.clone(),
            },
            &self.descriptor,
        )
    }

    pub fn ctx<'a>(&'a self, bundle_dir: &'a Path) -> ApplyContext<'a> {
        self.ctx_in(bundle_dir, Phase::Full)
    }

    pub fn ctx_in<'a>(&'a self, bundle_dir: &'a Path, phase: Phase) -> ApplyContext<'a> {
        ApplyContext {
            settings: &self.settings,
            device: &self.device,
            descriptor: &self.descriptor,
            ident: &self.ident,
            bundle_dir,
            phase,
            superseded: &self.superseded,
            quiet: &self.quiet,
        }
    }
}

/// Writes the test descriptor where the agent reads it below the system root `root`.
pub fn write_descriptor(root: &Path) {
    let path = root.join(bundle::DESCRIPTOR_PATH.trim_start_matches('/'));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, descriptor_text()).unwrap();
}
