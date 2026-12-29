//! The per-person layer of the settings: what the agent applies to one person at sign-in (design
//! `docs/specs/2026-11-19-user-layer-design.md`, settings of `docs/specs/2026-12-18-settings-and-binding-design.md`
//! §5). This module holds the paths shared by its parts.
//!
//! A person gets one *view* of the settings: `[user_defaults]` laid under the first people group whose `match` holds,
//! or `[user_defaults]` alone ([`bundle::settings::UserView`]). Every view a person on this computer can get is
//! rendered at apply; a view is keyed by [`view_key`] (`defaults` or `g:<group id>`).

pub mod caps;
pub mod facts;
pub mod ready;
pub mod render;
pub mod session;
pub mod switch;

use std::path::Path;
use std::time::Duration;

use bundle::settings::{Allow, Preset, UserView};
pub use caps::{Capability, Caps, ALL_CAPS};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The issuer facts the login broker leaves for the PAM session, relative to the system root. One file
/// `<login name>.json` per login; see [`facts`].
pub const FACTS_DIR: &str = "run/arbella-os/facts";
/// A facts file older than this is not trusted.
pub const FACTS_MAX_AGE: Duration = Duration::from_secs(120);
/// The agent's per-session state of this layer, relative to the system root (root 0700).
pub const RUN_DIR: &str = "run/arbella-os/user-layer";
/// The marker of the active session of this layer inside [`RUN_DIR`].
pub const ACTIVE_FILE: &str = "active.json";
/// The directory name of the configuration used when nobody is signed in: everything blocked.
pub const NEUTRAL_DIR: &str = "neutral";
/// The [`view_key`] of `[user_defaults]` alone.
pub const DEFAULTS_KEY: &str = "defaults";

/// The key of a view: [`DEFAULTS_KEY`] for `[user_defaults]` alone, `g:<id>` for the people group `id`.
pub fn view_key(group: Option<&str>) -> String {
    match group {
        None => DEFAULTS_KEY.to_string(),
        Some(id) => format!("g:{id}"),
    }
}

/// The directory name of a view on disk: `u-` and the first 16 hex digits of the SHA-256 of its [`view_key`]. A key
/// is never used as a path component itself.
pub fn config_dir_name(id: &str) -> String {
    let digest = Sha256::digest(id.as_bytes());
    let mut out = String::from("u-");
    for b in &digest[..8] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// What a view lifts for exec-block and the session's locks: `full` lifts everything; `learning` lifts what `allow`
/// names. (The terminal is `full` only.)
pub fn caps_of(view: &UserView) -> Caps {
    let mut caps = match view.preset {
        Preset::Learning => Caps::new(),
        Preset::Full => ALL_CAPS.into_iter().collect(),
    };
    caps.extend(view.allow.iter().map(|a| match a {
        Allow::FileManager => Capability::FileManager,
        Allow::Settings => Capability::Settings,
        Allow::Extensions => Capability::Extensions,
        Allow::AllApps => Capability::AllApps,
        Allow::UserApps => Capability::UserApps,
    }));
    caps
}

/// The marker of the session this layer switched in ([`RUN_DIR`]/[`ACTIVE_FILE`], root 0600): who is signed in and
/// which pre-rendered config dir their session uses. Written at login, removed once the session is back to neutral.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Active {
    pub uid: u32,
    pub user: String,
    /// The [`view_key`] of the person's view.
    pub user_config: String,
    /// The pre-rendered config dir ([`config_dir_name`] or [`NEUTRAL_DIR`]).
    pub dir: String,
    /// The capabilities of that view.
    pub caps: Caps,
    pub state: ActiveState,
    /// When the session was opened (unix seconds).
    #[serde(default)]
    pub opened_at: u64,
    /// The agent has seen a logind session of `uid`.
    #[serde(default)]
    pub seen: bool,
    /// The session's capabilities are held until the next login: its view was removed mid-session, so it was switched
    /// to neutral with nothing lifted, except for the Chrome policy, which stays the one it had. While set, a reapply
    /// only ever narrows `caps` and nothing lifts them; a new login writes a fresh marker without it.
    #[serde(default)]
    pub held: bool,
}

/// Whether the session of an [`Active`] marker is still open or is being closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActiveState {
    Open,
    Closing,
}

/// The marker under `root` (the system root); `None` when it is missing or cannot be read or parsed.
pub fn read_active(root: &Path) -> Option<Active> {
    active_marker(root).ok().flatten()
}

/// The marker under `root`: `Ok(None)` when there is none, an error when one exists but cannot be read or parsed.
pub fn active_marker(root: &Path) -> anyhow::Result<Option<Active>> {
    let dir = match crate::safefs::open_dir(root, Path::new(RUN_DIR), false) {
        Ok(d) => d,
        Err(e) if crate::apply::is_not_found(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    match crate::safefs::read_at(&dir, ACTIVE_FILE)? {
        None => Ok(None),
        Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
    }
}

/// Whether `name` is a config dir name this layer writes: [`NEUTRAL_DIR`] or the shape of [`config_dir_name`].
pub fn is_config_dir(name: &str) -> bool {
    name == NEUTRAL_DIR
        || name.strip_prefix("u-").is_some_and(|h| {
            h.len() == 16
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// Whether the user layer is on for `pam-session` and `pam-check`: the policy says the computer is joined, or its
/// state is on disk (the index or the session marker, also when the marker cannot be read). State without such a
/// policy (an unreadable policy file) fails closed.
pub(crate) fn user_layer_on(
    root: &Path,
    paths: &crate::system::SysPaths,
    policy: Option<&crate::system::login::LoginPolicy>,
) -> bool {
    if policy.is_some_and(|p| p.user_layer) || switch::marker_present(root) {
        return true;
    }
    index_present(paths)
}

/// Whether an index is on disk, of whatever school (true when that cannot be told).
pub(crate) fn index_present(paths: &crate::system::SysPaths) -> bool {
    let index = paths
        .var_dir
        .join(render::STATE_SUB)
        .join(render::INDEX_FILE);
    match std::fs::symlink_metadata(&index) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_keys_are_distinct_and_never_collide_with_defaults() {
        assert_eq!(view_key(None), "defaults");
        assert_eq!(view_key(Some("teachers")), "g:teachers");
        assert_ne!(
            config_dir_name(&view_key(None)),
            config_dir_name(&view_key(Some("defaults")))
        );
    }

    #[test]
    fn full_lifts_everything_learning_what_allow_names() {
        let fx = crate::testutil::Fixture::new(
            r#"
[user_defaults]
allow = ["settings", "user_apps"]

[[user_group]]
id = "t"
name = "T"
match = { guest = false }
preset = "full"
"#,
        );
        let views = bundle::settings::user_views(&fx.settings, None);
        assert_eq!(
            caps_of(&views[0]),
            Caps::from([Capability::Settings, Capability::UserApps])
        );
        assert_eq!(caps_of(&views[1]), ALL_CAPS.into_iter().collect::<Caps>());
        assert!(caps_of(&views[1]).contains(&Capability::Terminal));
    }

    #[test]
    fn config_dir_name_is_fixed_width_hex_and_stable() {
        let a = config_dir_name("../etc");
        assert_eq!(a.len(), 18);
        assert!(a.starts_with("u-"));
        assert!(a[2..].bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(a, config_dir_name("../etc"));
        assert_ne!(a, config_dir_name("../etd"));
        // sha256("abc") = ba7816bf8f01cfea...
        assert_eq!(config_dir_name("abc"), "u-ba7816bf8f01cfea");
    }

    #[test]
    fn config_dir_shape() {
        assert!(is_config_dir(NEUTRAL_DIR));
        assert!(is_config_dir(&config_dir_name("x")));
        for bad in [
            "",
            "u-",
            "u-BA7816BF8F01CFEA",
            "u-ba7816bf8f01cfe",
            "arbella-os",
            "../u-ba7816bf8f01cfea",
        ] {
            assert!(!is_config_dir(bad), "{bad}");
        }
    }
}
