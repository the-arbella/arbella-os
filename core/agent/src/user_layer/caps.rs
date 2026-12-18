//! What a person's settings lift from the learning lock: the capabilities of design
//! `docs/specs/2026-12-18-settings-and-binding-design.md` §5. A person's set is the preset's, plus
//! `allow`, minus `deny` (see [`super::caps_of`]).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// The terminal: lifts the terminal stubs, `disable-command-line` and the terminal
    /// keybinding. It defeats every other lock.
    Terminal,
    /// The file manager (Files) in the session and the Dash.
    FileManager,
    /// The system settings, including user administration.
    Settings,
    /// User GNOME extensions.
    Extensions,
    /// Every installed app, not only those in the Dash.
    AllApps,
    /// User Flatpaks and `~/.config/environment.d`.
    UserApps,
}

impl Capability {
    /// As written in the settings file and in the lifted-state file.
    pub fn as_str(self) -> &'static str {
        match self {
            Capability::Terminal => "terminal",
            Capability::FileManager => "file_manager",
            Capability::Settings => "settings",
            Capability::Extensions => "extensions",
            Capability::AllApps => "all_apps",
            Capability::UserApps => "user_apps",
        }
    }
}

/// A set of capabilities.
pub type Caps = BTreeSet<Capability>;

/// Every capability, in order: what preset `full` gives.
pub const ALL_CAPS: [Capability; 6] = [
    Capability::Terminal,
    Capability::FileManager,
    Capability::Settings,
    Capability::Extensions,
    Capability::AllApps,
    Capability::UserApps,
];
