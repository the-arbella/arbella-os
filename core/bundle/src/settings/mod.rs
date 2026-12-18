//! The settings format of design `docs/specs/2026-12-18-settings-and-binding-design.md` §5: the
//! one format a school's signed settings are written in.
//!
//! [`parse`] reads a text and judges every rule of §5.3; [`device_effective`] and
//! [`user_effective`] lay a computer's or a person's group over the defaults (§5.1, the one
//! combination rule) and pick the group ([`Person`], `match` of §5.3).
//!
//! Every type is `deny_unknown_fields`, so a key that is not in §5.3 (above all the keys §5.4
//! removed) is refused as unknown. No name is re-exported at the crate root: this module lives
//! beside the older manifest code, whose `School`, `Wifi`, `Script` and the like it must not meet.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

mod check;
mod combine;
mod matching;
mod parse;
mod rules;
#[cfg(test)]
mod tests;

pub use combine::{
    device_effective, user_effective, user_views, DeviceEffective, DeviceView, UserView,
};
pub use matching::{Facts, Person};
pub use parse::parse;
pub use rules::printer_queue;

/// What a computer knows of itself: the identity `[[device]]` entries are matched against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdent {
    /// The hardware serial number, when the firmware has one.
    pub serial: Option<String>,
    /// The device id generated at install.
    pub device_id: String,
}

/// The only format number this module reads.
pub const FORMAT: u32 = 1;

/// The most kiosk apps one layer may define.
pub const MAX_KIOSK_APPS: usize = 32;

/// The longest a script may run, in seconds.
pub const MAX_SCRIPT_TIMEOUT_SECS: u64 = 30 * 60;

/// The whole settings file. The four header values are required: the platform stamps them
/// before checking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Always [`FORMAT`].
    pub format: u32,
    /// Grows with every publish.
    pub version: u64,
    /// When the platform published this version, RFC 3339.
    pub issued_at: String,
    /// About the school.
    pub school: School,
    /// What every computer gets unless its group writes the setting.
    #[serde(default)]
    pub device_defaults: DeviceSettings,
    /// Computer groups, by id.
    #[serde(default)]
    pub device_group: Vec<DeviceGroup>,
    /// Single computers: which group, lock, asset id, location.
    #[serde(default)]
    pub device: Vec<Device>,
    /// What every person gets unless their group writes the setting.
    #[serde(default)]
    pub user_defaults: UserSettings,
    /// People groups, tried in file order.
    #[serde(default)]
    pub user_group: Vec<UserGroup>,
}

/// `[school]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct School {
    /// The school's id (a lowercase UUID), written by the platform at publish.
    pub id: String,
    /// Shown on the sign-in screen and in the quick menu.
    pub name: String,
    /// Sign-in names of the school's administrators, written by the platform from its roles.
    #[serde(default)]
    pub admins: Vec<String>,
    /// The computer's time zone.
    #[serde(default)]
    pub timezone: Option<String>,
    /// The computer's default language, such as `en_US.UTF-8`.
    #[serde(default)]
    pub locale: Option<String>,
    /// A PNG under `files/`, shown on the sign-in screen.
    #[serde(default)]
    pub logo: Option<String>,
    /// Where OS updates are fetched instead of the default.
    #[serde(default)]
    pub update_mirror: Option<String>,
}

/// A Wi-Fi network: `{ ssid, password?, hidden? }`. No password: an open network.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wifi {
    /// The network name as broadcast, 1-32 bytes.
    pub ssid: String,
    /// The WPA personal password; a secret, kept out of `Debug` output.
    #[serde(default)]
    pub password: Option<String>,
    /// Whether the network does not broadcast its name.
    #[serde(default)]
    pub hidden: bool,
}

impl fmt::Debug for Wifi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wifi")
            .field("ssid", &self.ssid)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("hidden", &self.hidden)
            .finish()
    }
}

/// A network printer or scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetDevice {
    /// The name people see, 1-64 characters.
    pub name: String,
    /// The address, without credentials.
    pub uri: String,
}

/// A file placed on the computer: `{ dest, src }` (`src` a file under `files/`) or
/// `{ dest, url, sha256 }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    /// An absolute path on the computer.
    pub dest: String,
    /// A file under `files/` in the package.
    #[serde(default)]
    pub src: Option<String>,
    /// An `https://` address to download from; with `sha256`.
    #[serde(default)]
    pub url: Option<String>,
    /// The download's SHA-256, 64 lowercase hex digits.
    #[serde(default)]
    pub sha256: Option<String>,
}

/// A script from the package, run when settings are applied (computers) or at sign-in (people).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Script {
    /// A file under `files/` in the package.
    pub path: String,
    /// How long it may run, 1 to [`MAX_SCRIPT_TIMEOUT_SECS`]; default 300.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// Where a locked exam app is offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShowOn {
    /// On the sign-in screen.
    LoginScreen,
    /// On the desktop; only together with `login_screen`.
    Desktop,
    /// In a signed-in person's app grid, opened in their own session.
    Apps,
}

fn default_show_on() -> Vec<ShowOn> {
    vec![ShowOn::LoginScreen]
}

/// The `.deb` of a locked exam app: `{ url, sha256, exec, packages? }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KioskDeb {
    /// An `https://` address of the `.deb` file.
    pub url: String,
    /// The exact file's SHA-256, 64 lowercase hex digits.
    pub sha256: String,
    /// The program it starts: an absolute path under `/opt/` or `/usr/`, no arguments.
    pub exec: String,
    /// Extra Ubuntu packages the program needs, at most 32.
    #[serde(default)]
    pub packages: Vec<String>,
}

/// A Chrome extension a locked exam app force-installs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KioskExtension {
    /// 32 lowercase letters a-p.
    pub id: String,
    /// The extension's update manifest, `https://`.
    pub update_url: String,
    /// The extension's managed configuration, passed as written.
    #[serde(default)]
    pub config: toml::Table,
}

/// `apps.kiosk.<id>`: a locked exam app. Exactly one of `url`, `flatpak`, `deb`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KioskApp {
    /// Shown on the sign-in screen and in the app grid, at most 64 characters.
    pub name: String,
    /// A file under `files/` or an `https://` link.
    #[serde(default)]
    pub icon: Option<String>,
    /// A web address (`https://`).
    #[serde(default)]
    pub url: Option<String>,
    /// A Flatpak id, installed automatically.
    #[serde(default)]
    pub flatpak: Option<String>,
    /// A `.deb`, installed automatically.
    #[serde(default)]
    pub deb: Option<KioskDeb>,
    /// Install and launch the `url` as a PWA.
    #[serde(default)]
    pub pwa: bool,
    /// Host names the session may open (subdomains included); empty: the host of `url`.
    #[serde(default)]
    pub allow: Vec<String>,
    /// A replacement user agent.
    #[serde(default)]
    pub user_agent: Option<String>,
    /// `"chromeos"`: the pages see ChromeOS.
    #[serde(default)]
    pub platform: Option<String>,
    /// A `files/….js` script run in the app's pages before their own.
    #[serde(default)]
    pub inject: Option<String>,
    /// Let the app's site read the computer's serial number, asset id and location.
    #[serde(default)]
    pub device_attributes: bool,
    /// A `files/….json` file the app's site reads as its managed configuration.
    #[serde(default)]
    pub managed_config: Option<String>,
    /// Chrome extensions force-installed in the session.
    #[serde(default)]
    pub extensions: Vec<KioskExtension>,
    /// Chrome policies laid over the session's default locks.
    #[serde(default)]
    pub chrome_policy: toml::Table,
    /// Where the app is offered; default `["login_screen"]`.
    #[serde(default = "default_show_on")]
    pub show_on: Vec<ShowOn>,
}

/// `apps` of a computer: only the locked exam apps.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceApps {
    /// Locked exam apps by id; at most [`MAX_KIOSK_APPS`]. One setting: a group that writes it
    /// replaces the whole map.
    #[serde(default)]
    pub kiosk: Option<BTreeMap<String, KioskApp>>,
}

/// Defines a computer settings table. `[device_defaults]` and `[[device_group]]` share the keys;
/// serde cannot flatten them under `deny_unknown_fields`, so one macro writes both.
macro_rules! device_settings_table {
    ($(#[$meta:meta])* $name:ident { $($extra:tt)* }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            $($extra)*
            /// Wi-Fi networks, available from the sign-in screen.
            #[serde(default)]
            pub wifi: Option<Vec<Wifi>>,
            /// Locked exam apps.
            #[serde(default)]
            pub apps: Option<DeviceApps>,
            /// Network printers.
            #[serde(default)]
            pub printers: Option<Vec<NetDevice>>,
            /// Network scanners.
            #[serde(default)]
            pub scanners: Option<Vec<NetDevice>>,
            /// Where `.deb` dependencies come from.
            #[serde(default)]
            pub ubuntu_mirror: Option<String>,
            /// The OS update channel, `stable` or `beta`.
            #[serde(default)]
            pub update_channel: Option<String>,
            /// No Chrome version change until this date, at most 14 days after `issued_at`.
            #[serde(default, deserialize_with = "rules::date_or_string")]
            pub chrome_pause_until: Option<String>,
            /// Files placed on the computer.
            #[serde(default)]
            pub files: Option<Vec<FileEntry>>,
            /// Scripts run when settings are applied.
            #[serde(default)]
            pub scripts: Option<Vec<Script>>,
        }
    };
}

device_settings_table!(
    /// `[device_defaults]`: what every computer gets.
    DeviceSettings {}
);

device_settings_table!(
    /// `[[device_group]]`: settings of some computers, each one replacing the default's whole
    /// value of that setting.
    DeviceGroup {
        /// Unique among computer groups; `[[device]]` and people `match` name it.
        pub id: String,
        /// Shown in the console.
        pub name: String,
    }
);

/// `[[device]]`: one computer, found by serial number or device id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    /// The hardware serial number; compared ignoring case and surrounding spaces.
    #[serde(default)]
    pub serial: Option<String>,
    /// The device id generated at install, for computers without a serial.
    #[serde(default)]
    pub device_id: Option<String>,
    /// The id of a `[[device_group]]`.
    #[serde(default)]
    pub group: Option<String>,
    /// Lock the computer (lost or stolen).
    #[serde(default)]
    pub locked: Option<Lock>,
    /// The school's asset tag, 1-128 characters.
    #[serde(default)]
    pub asset_id: Option<String>,
    /// Where the computer is, 1-128 characters.
    #[serde(default)]
    pub location: Option<String>,
}

/// `locked = { message }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lock {
    /// Shown on the sign-in screen of the locked computer, at most 500 characters.
    pub message: String,
}

/// `preset`: the starting point of what a person may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    /// Locked, like a ChromeOS student laptop.
    #[default]
    Learning,
    /// The full desktop.
    Full,
}

/// `home`: what happens to the home folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HomeMode {
    /// Tidied at sign-out (the default of `learning`).
    Tidy,
    /// Kept as the person left it (the default of `full`).
    Keep,
}

/// What `learning` can lift (`allow`). The terminal is not in the list: it is `full`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Allow {
    /// The file manager.
    FileManager,
    /// The system settings.
    Settings,
    /// User GNOME extensions.
    Extensions,
    /// Every installed app, not only those in the Dash.
    AllApps,
    /// User Flatpaks.
    UserApps,
}

/// A web app: a launcher that opens `url` in its own Chrome window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebApp {
    /// The launcher's name.
    pub name: String,
    /// `https://` (or `http://`).
    pub url: String,
    /// A file under `files/` or an `https://` link.
    #[serde(default)]
    pub icon: Option<String>,
}

/// A third-party `.deb` shown in a person's app grid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebApp {
    /// Shown in the app grid.
    pub name: String,
    /// An `https://` address of the `.deb` file.
    pub url: String,
    /// Written: only that exact file is installed.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Extra Ubuntu packages, at most 32.
    #[serde(default)]
    pub packages: Vec<String>,
    /// The program to start, an absolute path under `/opt/` or `/usr/`.
    #[serde(default)]
    pub exec: Option<String>,
    /// A file under `files/` or an `https://` link.
    #[serde(default)]
    pub icon: Option<String>,
}

/// `apps` of a person: each list or map is one setting.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserApps {
    /// Web apps.
    #[serde(default)]
    pub web: Option<Vec<WebApp>>,
    /// Flatpak ids.
    #[serde(default)]
    pub flatpak: Option<Vec<String>>,
    /// `.deb` apps by id.
    #[serde(default)]
    pub deb: Option<BTreeMap<String, DebApp>>,
}

/// Defines a people settings table; see [`device_settings_table`].
macro_rules! user_settings_table {
    ($(#[$meta:meta])* $name:ident { $($extra:tt)* }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            $($extra)*
            /// `learning` (locked) or `full`; default `learning`.
            #[serde(default)]
            pub preset: Option<Preset>,
            /// What `learning` lifts.
            #[serde(default)]
            pub allow: Option<Vec<Allow>>,
            /// Apps in the app grid.
            #[serde(default)]
            pub apps: UserApps,
            /// Chrome policies, each policy name its own setting.
            #[serde(default)]
            pub chrome_policy: toml::Table,
            /// Scripts run at sign-in.
            #[serde(default)]
            pub scripts: Option<Vec<Script>>,
            /// `tidy` or `keep`; default follows the preset.
            #[serde(default)]
            pub home: Option<HomeMode>,
        }
    };
}

user_settings_table!(
    /// `[user_defaults]`: what every person gets.
    UserSettings {}
);

user_settings_table!(
    /// `[[user_group]]`: settings of the people its `match` selects.
    UserGroup {
        /// Unique among people groups.
        pub id: String,
        /// Shown in the console.
        pub name: String,
        /// Who the group is for; required and not empty.
        #[serde(default, rename = "match")]
        pub match_: Option<Match>,
    }
);

/// `match` of a people group: all written conditions hold; a list matches any element.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Match {
    /// The person is (`true`) or is not (`false`) a guest.
    #[serde(default)]
    pub guest: Option<bool>,
    /// The person is in `[school] admins`.
    #[serde(default)]
    pub admin: Option<bool>,
    /// Sign-in names, compared ignoring case.
    #[serde(default)]
    pub user: Option<Vec<String>>,
    /// Ids of this computer's group.
    #[serde(default)]
    pub device_group: Option<Vec<String>>,
    /// Fact: the person's role in the organisation.
    #[serde(default)]
    pub org_role: Option<Vec<crate::user_layer::OrgRole>>,
    /// Fact: the person's role in at least one class.
    #[serde(default)]
    pub class_role: Option<Vec<crate::user_layer::ClassRole>>,
    /// Fact: class ids.
    #[serde(default)]
    pub class: Option<Vec<String>>,
    /// Fact: org-tree node ids (a node and all its ancestors count).
    #[serde(default)]
    pub org_node: Option<Vec<String>>,
    /// Fact: the person's age band.
    #[serde(default)]
    pub age_band: Option<Vec<crate::user_layer::AgeBand>>,
    /// Fact: the issuer subject ids.
    #[serde(default)]
    pub sub: Option<Vec<String>>,
}
