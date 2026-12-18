//! The one combination rule (design §5.1): a group that writes a setting replaces the default's
//! whole value of that setting; a setting the group does not write is the default's. Lists are
//! replaced whole. The exception is `chrome_policy`: each policy name is its own setting.

use std::collections::BTreeMap;

use super::matching::pick_group;
use super::{
    Allow, DebApp, DeviceGroup, DeviceSettings, FileEntry, HomeMode, KioskApp, NetDevice, Person,
    Preset, Script, Settings, UserGroup, UserSettings, WebApp, Wifi,
};

/// The channel when none is written.
pub const DEFAULT_UPDATE_CHANNEL: &str = "stable";

/// The effective computer settings: the defaults with the group's whole-value replacements.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceEffective {
    /// Wi-Fi networks.
    pub wifi: Vec<Wifi>,
    /// Locked exam apps by id.
    pub kiosk: BTreeMap<String, KioskApp>,
    /// Network printers.
    pub printers: Vec<NetDevice>,
    /// Network scanners.
    pub scanners: Vec<NetDevice>,
    /// Where `.deb` dependencies come from; `None`: the image's snapshot.
    pub ubuntu_mirror: Option<String>,
    /// `stable` or `beta`.
    pub update_channel: String,
    /// No Chrome version change until this date (`YYYY-MM-DD`).
    pub chrome_pause_until: Option<String>,
    /// Files placed on the computer.
    pub files: Vec<FileEntry>,
    /// Scripts run when settings are applied.
    pub scripts: Vec<Script>,
}

/// What one computer gets.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceView {
    /// The effective computer settings.
    pub settings: DeviceEffective,
    /// The id of the computer's group, if its `[[device]]` entry names one.
    pub group: Option<String>,
    /// The lock message, if the computer is locked.
    pub locked: Option<String>,
    /// The school's asset tag.
    pub asset_id: Option<String>,
    /// Where the computer is.
    pub location: Option<String>,
}

impl From<&DeviceGroup> for DeviceSettings {
    fn from(g: &DeviceGroup) -> Self {
        DeviceSettings {
            wifi: g.wifi.clone(),
            apps: g.apps.clone(),
            printers: g.printers.clone(),
            scanners: g.scanners.clone(),
            ubuntu_mirror: g.ubuntu_mirror.clone(),
            update_channel: g.update_channel.clone(),
            chrome_pause_until: g.chrome_pause_until.clone(),
            files: g.files.clone(),
            scripts: g.scripts.clone(),
        }
    }
}

fn effective(d: &DeviceSettings, g: Option<&DeviceSettings>) -> DeviceEffective {
    macro_rules! pick {
        ($f:ident) => {
            g.and_then(|g| g.$f.clone()).or_else(|| d.$f.clone())
        };
    }
    let kiosk = g
        .and_then(|g| g.apps.as_ref()?.kiosk.clone())
        .or_else(|| d.apps.as_ref()?.kiosk.clone());
    DeviceEffective {
        wifi: pick!(wifi).unwrap_or_default(),
        kiosk: kiosk.unwrap_or_default(),
        printers: pick!(printers).unwrap_or_default(),
        scanners: pick!(scanners).unwrap_or_default(),
        ubuntu_mirror: pick!(ubuntu_mirror),
        update_channel: pick!(update_channel).unwrap_or_else(|| DEFAULT_UPDATE_CHANNEL.into()),
        chrome_pause_until: pick!(chrome_pause_until),
        files: pick!(files).unwrap_or_default(),
        scripts: pick!(scripts).unwrap_or_default(),
    }
}

/// The `[[device]]` entry of a computer: the first in file order whose serial (ignoring case and
/// surrounding spaces) or device id is the computer's.
fn find_device<'a>(
    s: &'a Settings,
    serial: Option<&str>,
    device_id: &str,
) -> Option<&'a super::Device> {
    let serial = serial.map(str::trim).filter(|x| !x.is_empty());
    s.device.iter().find(|d| {
        let by_serial = matches!((d.serial.as_deref(), serial),
            (Some(a), Some(b)) if a.trim().eq_ignore_ascii_case(b));
        by_serial || d.device_id.as_deref() == Some(device_id)
    })
}

/// What the computer with this serial number and device id gets: `[device_defaults]` with its
/// group's settings laid over, the group id, the lock, asset id and location. A computer that is
/// not listed, or listed without a group, gets `[device_defaults]` only.
pub fn device_effective(s: &Settings, serial: Option<&str>, device_id: &str) -> DeviceView {
    let entry = find_device(s, serial, device_id);
    let group = entry
        .and_then(|e| e.group.as_deref())
        .and_then(|id| s.device_group.iter().find(|g| g.id == id));
    let layer = group.map(DeviceSettings::from);
    DeviceView {
        settings: effective(&s.device_defaults, layer.as_ref()),
        group: group.map(|g| g.id.clone()),
        locked: entry.and_then(|e| e.locked.as_ref().map(|l| l.message.clone())),
        asset_id: entry.and_then(|e| e.asset_id.clone()),
        location: entry.and_then(|e| e.location.clone()),
    }
}

/// What one person gets in their session.
#[derive(Debug, Clone, PartialEq)]
pub struct UserView {
    /// The id of the matched group; `None`: `[user_defaults]` alone.
    pub group: Option<String>,
    /// `learning` or `full`.
    pub preset: Preset,
    /// What `learning` lifts.
    pub allow: Vec<Allow>,
    /// What happens to the home folder.
    pub home: HomeMode,
    /// Web apps.
    pub web: Vec<WebApp>,
    /// Flatpak ids.
    pub flatpak: Vec<String>,
    /// `.deb` apps by id.
    pub deb: BTreeMap<String, DebApp>,
    /// Chrome policies, merged per policy name.
    pub chrome_policy: toml::Table,
    /// Scripts run at sign-in.
    pub scripts: Vec<Script>,
}

fn view_of(s: &Settings, g: Option<&UserGroup>) -> UserView {
    let d = &s.user_defaults;
    let none = UserSettings::default();
    let (gs, gid) = match g {
        Some(g) => (
            UserSettings {
                preset: g.preset,
                allow: g.allow.clone(),
                apps: g.apps.clone(),
                chrome_policy: g.chrome_policy.clone(),
                scripts: g.scripts.clone(),
                home: g.home,
            },
            Some(g.id.clone()),
        ),
        None => (none, None),
    };
    let preset = gs.preset.or(d.preset).unwrap_or_default();
    let mut chrome_policy = d.chrome_policy.clone();
    chrome_policy.extend(gs.chrome_policy.clone());
    UserView {
        group: gid,
        preset,
        allow: gs.allow.or_else(|| d.allow.clone()).unwrap_or_default(),
        home: gs.home.or(d.home).unwrap_or(match preset {
            Preset::Learning => HomeMode::Tidy,
            Preset::Full => HomeMode::Keep,
        }),
        web: gs
            .apps
            .web
            .or_else(|| d.apps.web.clone())
            .unwrap_or_default(),
        flatpak: gs
            .apps
            .flatpak
            .or_else(|| d.apps.flatpak.clone())
            .unwrap_or_default(),
        deb: gs
            .apps
            .deb
            .or_else(|| d.apps.deb.clone())
            .unwrap_or_default(),
        chrome_policy,
        scripts: gs.scripts.or_else(|| d.scripts.clone()).unwrap_or_default(),
    }
}

/// What the person `p`, on a computer of group `device_group`, gets: the first people group
/// whose `match` holds, laid over `[user_defaults]`.
pub fn user_effective(s: &Settings, p: &Person, device_group: Option<&str>) -> UserView {
    view_of(s, pick_group(s, p, device_group))
}

/// Every view a person on a computer of group `device_group` can get: first `[user_defaults]` alone
/// (`group` is `None`; it is what a person gets when no group matches), then each people group in
/// file order whose `match` does not exclude the computer's group. A group that needs facts or
/// names is listed too: whether a person meets them is known only at sign-in. For what is prepared
/// before anyone signs in (app lists, scripts, rendered session files).
pub fn user_views(s: &Settings, device_group: Option<&str>) -> Vec<UserView> {
    let reachable = |g: &&UserGroup| {
        g.match_
            .as_ref()
            .and_then(|m| m.device_group.as_ref())
            .is_none_or(|ids| device_group.is_some_and(|d| ids.iter().any(|i| i == d)))
    };
    std::iter::once(view_of(s, None))
        .chain(
            s.user_group
                .iter()
                .filter(reachable)
                .map(|g| view_of(s, Some(g))),
        )
        .collect()
}
