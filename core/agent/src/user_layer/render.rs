//! The `user-layer` step (design `docs/specs/2026-11-19-user-layer-design.md` §4.2): every view of the settings a
//! person on this computer can get ([`bundle::settings::user_views`]), plus the fully blocked [`neutral`] one, is
//! pre-rendered into its own directory, so that a sign-in only switches files (renames and a symlink) and never
//! renders.
//!
//! For one config directory `d` ([`config_dir_name`] of the view's [`view_key`], or [`NEUTRAL_DIR`]):
//!
//! - `<var_dir>/user-layer/<d>/chrome.json`: the managed Chrome policy ([`chrome_policy::render_policy`]), plus a
//!   copy `/etc/opt/chrome/policies/.os-staging/<d>.json` (root 0700, on the file system of `managed/` so the
//!   switch is a rename; never inside `managed/`, which Chrome reads in full);
//! - `<var_dir>/user-layer/<d>/dconf.d/50-arbella-os` and `locks/50-arbella-os`, compiled by `dconf compile` into
//!   `<var_dir>/user-layer/<d>/dconf.db` (root only; never in `/etc/dconf/db`, where `dconf update` would compile
//!   them world-readable); the step also runs the round's one `dconf update` (the device database, after `desktop`);
//! - `/var/lib/os-public/user-layer/<d>/`: `xdg/` (web app launchers and icons, `Hidden=true` overrides, D-Bus
//!   overrides), `login-scripts/` (with its index) and `session-mode` (`full` iff `user_apps` is lifted).
//!
//! And `<var_dir>/user-layer/index.json` (root 0600, [`Index`]): a stripped copy of the settings (what picks a
//! person's group at sign-in) and where each view was rendered. The legacy `/var/lib/os-public/session-mode` stays
//! `learning`.
//!
//! Last, the step follows the session (the reapply, and the boot apply, render from the active session's view or
//! neutral, never from the device settings alone), under [`switch::lock_active`]:
//!
//! - nobody signed in: neutral is switched in and everything blocked;
//! - a person signed in whose view is still reachable: its re-rendered files are switched in at once, and a
//!   capability it no longer has is blocked at once; one it gained is lifted only by the agent's
//!   [`session::after_login`] (tighten now, loosen later, §4.4);
//! - a person signed in whose view is gone (their group was removed, or no longer reaches this computer): neutral is
//!   switched in with nothing lifted, except for its Chrome policy, which has no web filter: the session keeps the one
//!   it has ([`switch::switch_keeping_chrome`]). Held until their next sign-in ([`super::Active::held`]), and
//!   [`ACTIVE_ITEM`] fails with [`REMOVED_CONFIG`];
//! - a session being closed is left to the agent's revert; a marker that cannot be read changes nothing.
//!
//! The render creates a config dir root-only (0700) and never changes the mode of an existing one (a sign-in may
//! open its dir while the step runs). This last part, under the same lock, also tidies the config dirs no session
//! uses (the marker, read under the lock, and the session link name the ones a session uses): those of views no
//! longer reachable are removed, the others closed. A busy lock or an unreadable marker leaves them all to the next
//! round.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::path::Path;

use crate::user_layer::{Capability, Caps};
use anyhow::{bail, Context, Result};
use bundle::settings::{
    user_views, HomeMode, Preset, School, Settings, UserGroup, UserSettings, UserView,
};
use bundle::{Descriptor, ItemResult};
use serde::{Deserialize, Serialize};

use super::switch::{self, switch_to};
use super::{
    active_marker, caps_of, config_dir_name, is_config_dir, session, view_key, Active, ActiveState,
    NEUTRAL_DIR,
};
use crate::apply::{is_not_found, ApplyContext};
use crate::deb_apps;
use crate::deb_apps::status::PublicApp;
use crate::runner::{run_ok, Cmd, Runner};
use crate::safefs;
use crate::system::desktop::{self, Downloads, SessionDconf};
use crate::system::{
    chrome_policy, exec_block, failed, flatpak, ok, public_dir, var_dir, Env, Step, SysPaths,
};

/// The report item of the step; each view adds `user-layer:config:<view key>` (the `config:` keeps them apart from the
/// agent's session items such as `user-layer:session`).
pub const ITEM: &str = "user-layer";
/// The report item of the signed-in session at the end of the step (only when something is wrong or worth saying).
pub const ACTIVE_ITEM: &str = "user-layer:active";
/// Why [`ACTIVE_ITEM`] fails when the signed-in person's view is no longer reachable on this computer.
pub const REMOVED_CONFIG: &str =
    "the signed-in person's view of the settings is gone; they get theirs at their next sign-in";
/// The step's directory under `var_dir` (root 0700) and under `public_dir` (0755).
pub const STATE_SUB: &str = "user-layer";
/// The stripped settings and the rendered views, in the `var_dir` part of [`STATE_SUB`] (0600).
pub const INDEX_FILE: &str = "index.json";
/// A config's managed Chrome policy, in its `var_dir` directory.
pub const CHROME_FILE: &str = "chrome.json";
/// The managed policy directory's parent and the staging directory in it (relative to the system root).
pub const POLICIES_DIR: &str = "etc/opt/chrome/policies";
pub const STAGING_SUB: &str = ".os-staging";
/// The dconf databases (relative to the system root).
pub const DCONF_DB_DIR: &str = "etc/dconf/db";
/// The compiled dconf database of the current session (switched in by Task 4; never has a `.d` directory).
pub const SESSION_DB: &str = "os-session";
/// The dconf profile of user sessions (relative to the system root): it takes precedence over the image's
/// `/usr/share/dconf/profile/user` (`user-db:user`, `system-db:arbella-os`). Written by the switch once [`SESSION_DB`]
/// exists (a profile naming a missing database makes every dconf client warn).
pub const PROFILE_DIR: &str = "etc/dconf/profile";
pub const PROFILE_FILE: &str = "user";
pub const SESSION_PROFILE: &str = "user-db:user\nsystem-db:os-session\nsystem-db:arbella-os\n";
/// The symlink in `public_dir` to the current session's config directory (Task 4).
pub const SESSION_LINK: &str = "session";
/// The parts of a config's `public_dir` directory.
pub const XDG_SUB: &str = "xdg";
/// The public [`STATE_SUB`]: traversable, not listable; the config dirs in it decide who reads them.
pub const PUBLIC_STATE_MODE: u32 = 0o711;
pub const SCRIPTS_SUB: &str = "login-scripts";

/// A config's dconf keyfile directory (with `locks/`) and its compiled database, in its `var_dir` directory (root
/// 0700). `dconf compile` writes the database there, where no one else can read it and `dconf update` never looks.
pub const DCONF_KEYFILE_SUB: &str = "dconf.d";
pub const DCONF_DB_FILE: &str = "dconf.db";
/// What `dconf compile` writes before it is renamed over [`DCONF_DB_FILE`].
pub const DCONF_DB_TMP: &str = "dconf.db.tmp";

/// The compiled dconf database of the config directory `dir` (root only), which the switch copies to [`SESSION_DB`].
/// The one place that names it.
pub fn compiled_db(_root: &Path, var_dir: &Path, dir: &str) -> std::path::PathBuf {
    var_dir.join(STATE_SUB).join(dir).join(DCONF_DB_FILE)
}

/// The view of a session nobody is signed in to: everything blocked, no apps, the baseline Chrome policy.
pub fn neutral() -> UserView {
    UserView {
        group: None,
        preset: Preset::Learning,
        allow: Vec::new(),
        home: HomeMode::Tidy,
        web: Vec::new(),
        flatpak: Vec::new(),
        deb: BTreeMap::new(),
        chrome_policy: toml::Table::new(),
        scripts: Vec::new(),
    }
}

/// Where one view was rendered and what the switch needs to know about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rendered {
    /// The config directory ([`config_dir_name`] or [`NEUTRAL_DIR`]).
    pub dir: String,
    pub caps: Caps,
    pub home: HomeMode,
}

/// `<var_dir>/user-layer/index.json`: everything the sign-in needs besides the facts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Index {
    /// The settings reduced to what picks a person's group: `school` id, name, and each people group's
    /// id, name and `match`; every other setting is empty ([`stripped`]). `user_effective` of it names the group.
    pub settings: Settings,
    /// The id of this computer's group, which a group's `match` may name.
    pub device_group: Option<String>,
    /// By [`view_key`].
    pub views: BTreeMap<String, Rendered>,
    pub neutral: Rendered,
}

/// `s` reduced to what [`bundle::settings::user_effective`] needs to pick a group: no setting of any layer, only the
/// people groups' ids, names and `match`, and the school's id and name.
pub fn stripped(s: &Settings) -> Settings {
    Settings {
        format: s.format,
        version: s.version,
        issued_at: s.issued_at.clone(),
        school: School {
            id: s.school.id.clone(),
            name: s.school.name.clone(),
            timezone: None,
            locale: None,
            logo: None,
            update_mirror: None,
        },
        device_defaults: Default::default(),
        device_group: Vec::new(),
        device: Vec::new(),
        user_defaults: UserSettings::default(),
        user_group: s
            .user_group
            .iter()
            .map(|g| UserGroup {
                id: g.id.clone(),
                name: g.name.clone(),
                match_: g.match_.clone(),
                ..UserGroup::default()
            })
            .collect(),
    }
}

/// The index under `var_dir`; `None` when missing or unreadable.
pub fn read_index(var_dir: &Path) -> Option<Index> {
    let dir = safefs::open_abs_dir(&var_dir.join(STATE_SUB), false).ok()?;
    let bytes = safefs::read_at(&dir, INDEX_FILE).ok()??;
    serde_json::from_slice(&bytes).ok()
}

/// Whether the index on disk is the one of the school `school`. A missing or unreadable one is of no school.
pub fn index_is_of(paths: &SysPaths, school: &str) -> bool {
    read_index(&paths.var_dir).is_some_and(|i| i.settings.school.id == school)
}

pub fn step() -> Step {
    Step {
        name: "user-layer",
        fast: true,
        run,
        free: Some(run_free),
    }
}

/// The free computer's user layer: none. Whatever the last school left goes ([`clear`]), in every free round, so that a
/// round cut short by a power failure, or a computer that kept the files before this step had a free side, is put
/// right by the next one. The homes and what other steps wrote are not this step's.
///
/// The school lock comes first and the marker's lock second. A school joined since this round started is left alone (its
/// own round comes next); so is a session still open, and the failed item brings the next round soon.
fn run_free(_: &Descriptor, env: &mut Env) -> Vec<ItemResult> {
    let paths = env.paths;
    let root = paths.root.as_path();
    let problem = |what: &str, e: anyhow::Error| vec![failed(ITEM, format!("{what}: {e:#}"))];
    let school = match crate::school::lock(&paths.state_dir, crate::school::LOCK_TIMEOUT) {
        Ok(l) => l,
        Err(e) => return problem("the school lock", e),
    };
    match crate::school::load(school.state_dir()) {
        Ok(s) if s.selected().is_some() => return Vec::new(),
        Ok(_) => {}
        Err(e) => return problem("reading the schools", e),
    }
    let _marker = match switch::lock_active(root, switch::LOCK_WAIT) {
        Ok(l) => l,
        Err(e) => return problem("the session marker's lock", e),
    };
    if switch::marker_present(root) {
        return vec![failed(
            ITEM,
            "someone is still signed in; the removed school's files go when they have signed out"
                .into(),
        )];
    }
    let errs = clear(paths, env.runner);
    vec![if errs.is_empty() {
        ok(ITEM)
    } else {
        failed(ITEM, errs.join("; "))
    }]
}

/// Removes everything this layer wrote. Each part is tried whatever happened to the others, and the index goes last
/// but always: while it is there, sign-in takes the computer for a school's ([`super::user_layer_on`]). It is emptied
/// first, so that a clear cut short leaves no index that names views with missing files.
fn clear(paths: &SysPaths, runner: &dyn Runner) -> Vec<String> {
    let root = paths.root.as_path();
    let mut errs = Vec::new();
    let mut part = |what: &str, r: Result<()>| {
        if let Err(e) = r {
            errs.push(format!("removing the last school's {what}: {e:#}"));
        }
    };
    let below = |dir: &str| existing(safefs::open_dir(root, Path::new(dir), false));
    let drop = |dir: Result<Option<OwnedFd>>, name: &str| match dir? {
        Some(d) => safefs::remove_at(&d, name),
        None => Ok(()),
    };
    let drop_tree = |dir: Result<Option<OwnedFd>>, name: &str| match dir? {
        Some(d) => safefs::remove_tree_at(&d, name),
        None => Ok(()),
    };
    part("claim on the views", disown_index(paths));
    part("blocked programs", exec_block::clear(paths, runner));
    part(
        "Chrome policy",
        drop(below(chrome_policy::POLICY_DIR), chrome_policy::POLICY_FILE),
    );
    part(
        "Chrome policy copies",
        drop_tree(below(POLICIES_DIR), STAGING_SUB),
    );
    // The profile first: one that names a missing database makes every dconf client warn
    part("dconf profile", drop(below(PROFILE_DIR), PROFILE_FILE));
    part("dconf database", drop(below(DCONF_DB_DIR), SESSION_DB));
    let public = || open_existing_abs(&paths.public_dir);
    part("session link", public().and_then(remove_session_link));
    part(
        "session mode",
        drop(public(), exec_block::SESSION_MODE_FILE),
    );
    part("session files", drop_tree(public(), STATE_SUB));
    match open_existing_abs(&paths.var_dir.join(STATE_SUB)) {
        Ok(Some(state)) => remove_each(&state, &|n| n != INDEX_FILE, |n, e| part(n, Err(e))),
        Ok(None) => {}
        Err(e) => part("views", Err(e)),
    }
    part("index", remove_index(paths));
    part(
        "views",
        drop_tree(open_existing_abs(&paths.var_dir), STATE_SUB),
    );
    errs
}

fn remove_session_link(public: Option<OwnedFd>) -> Result<()> {
    let Some(public) = public else {
        return Ok(());
    };
    match rustix::fs::unlinkat(&public, SESSION_LINK, rustix::fs::AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(e) => Err(std::io::Error::from(e).into()),
    }
}

fn run(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
    render_all(ctx, env)
}

/// What rendering one config gave: errors and remarks for its report item, and whether its dconf keyfiles (and
/// locks) were all written.
#[derive(Default)]
struct Outcome {
    errs: Vec<String>,
    notes: Vec<String>,
    keyfiles_written: bool,
}

fn render_all(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
    let (paths, runner) = (env.paths, env.runner);
    let sys = &mut *env.sys;
    let mut out = Vec::new();
    let mut errs = Vec::new();
    // Tightening first (R17): the legacy file is the one the exec-block's boot sync reads.
    if let Err(e) = exec_block::write_session_mode(paths, true) {
        errs.push(format!("session mode: {e:#}"));
    }
    // Schools share the names of the config dirs: an index left by another one would name dirs that hold this one's
    // files from the first write on, so it goes first (an unreadable one names nobody's). Under the marker's lock: a
    // sign-in checks the index and switches in the files it names while it holds that lock.
    if !index_is_of(paths, &ctx.settings.school.id) {
        let removed = switch::lock_active(&paths.root, switch::LOCK_WAIT)
            .context("the session marker's lock")
            .and_then(|_lock| remove_index(paths));
        if let Err(e) = removed {
            errs.push(format!("the old index cannot be removed: {e:#}"));
            return vec![failed(ITEM, errs.join("; "))];
        }
    }
    let device_group = ctx.device.group.as_deref();
    let views = user_views(ctx.settings, device_group);
    let kiosk = desktop::kiosk_dock(paths);
    let public =
        deb_apps::status::read_public(&paths.public_dir.join(deb_apps::status::PUBLIC_NAME));
    let neutral = neutral();
    let mut index = BTreeMap::new();
    {
        let lists: Vec<_> = views.iter().map(|v| &v.web).collect();
        let mut dl = Downloads::new(sys, desktop::icon_key(&lists));
        for v in &views {
            let key = view_key(v.group.as_deref());
            let dir = config_dir_name(&key);
            let mut r = render_one(ctx, paths, v, &dir, &kiosk, &public, &mut dl);
            if let Err(e) = compile_db(paths, runner, &dir, r.keyfiles_written) {
                r.errs.push(format!("dconf: {e:#}"));
            }
            out.push(item(&item_of(&key), r));
            index.insert(
                key,
                Rendered {
                    dir,
                    caps: caps_of(v),
                    home: v.home,
                },
            );
        }
        let mut r = render_one(ctx, paths, &neutral, NEUTRAL_DIR, &kiosk, &public, &mut dl);
        if let Err(e) = compile_db(paths, runner, NEUTRAL_DIR, r.keyfiles_written) {
            r.errs.push(format!("dconf: {e:#}"));
        }
        errs.extend(r.errs.into_iter().map(|e| format!("neutral: {e}")));
    }
    // The device's `arbella-os` database (the `desktop` step leaves its update to this step: one per round)
    if let Err(e) = desktop::dconf_update(runner, sys) {
        errs.push(format!("dconf: {e:#}"));
    }
    // The index last: it names only directories rendered above.
    let written = write_index(
        paths,
        &Index {
            settings: stripped(ctx.settings),
            device_group: device_group.map(str::to_string),
            views: index.clone(),
            neutral: neutral_rendered(),
        },
    );
    if let Err(e) = written {
        errs.push(format!("index: {e:#}"));
    }
    // Last, under the marker's lock: the session follows, and the dirs no session uses are removed or closed
    let followed = follow_session(paths, runner, &index);
    errs.extend(followed.tidy_errs);
    out.push(if errs.is_empty() {
        ok(ITEM)
    } else {
        failed(ITEM, errs.join("; "))
    });
    out.extend(followed.active);
    out
}

pub(super) fn neutral_rendered() -> Rendered {
    let n = neutral();
    Rendered {
        dir: NEUTRAL_DIR.into(),
        caps: caps_of(&n),
        home: n.home,
    }
}

/// What [`follow_session`] gives the step: the [`ACTIVE_ITEM`], if any, and what went wrong removing the config dirs no
/// longer reachable (reported in [`ITEM`]).
#[derive(Debug, Default)]
struct Followed {
    active: Option<ItemResult>,
    tidy_errs: Vec<String>,
}

impl Followed {
    fn active(item: Option<ItemResult>) -> Followed {
        Followed {
            active: item,
            tidy_errs: Vec::new(),
        }
    }
}

/// The end of the step: the session follows the views just rendered (see the module documentation). `configs` are
/// this round's rendered views by [`view_key`].
///
/// Also under the marker's lock, and only there: the config dirs of no session are removed (no longer reachable)
/// or closed ([`tidy`]). The lock is the one `on_open` holds while it switches a person in from the index it read, so a
/// dir a sign-in has just claimed is always named by the marker or the session link when this runs. A busy lock or a
/// marker that cannot be read removes and closes nothing this round.
fn follow_session(
    paths: &SysPaths,
    runner: &dyn Runner,
    configs: &BTreeMap<String, Rendered>,
) -> Followed {
    let root = paths.root.as_path();
    let lock = match switch::lock_active(root, switch::LOCK_WAIT) {
        Ok(l) => l,
        Err(e) if switch::is_lock_busy(&e) => {
            return Followed::active(Some(busy(paths, configs, &e)))
        }
        Err(e) => return Followed::active(Some(failed(ACTIVE_ITEM, format!("{e:#}")))),
    };
    let a = match active_marker(root) {
        Ok(Some(a)) => a,
        Ok(None) => {
            let done = session::to_neutral(paths, runner);
            return Followed {
                tidy_errs: tidy(paths, configs, &[]),
                active: done
                    .err()
                    .map(|e| failed(ACTIVE_ITEM, format!("nobody is signed in: {e:#}"))),
            };
        }
        Err(e) => {
            return Followed {
                active: Some(failed(
                    ACTIVE_ITEM,
                    format!(
                    "the signed-in session's marker cannot be read ({e:#}); nothing was switched"
                ),
                )),
                tidy_errs: vec![
                    "the signed-in session's marker cannot be read; kept every config this round"
                        .into(),
                ],
            }
        }
    };
    if a.state == ActiveState::Closing {
        return Followed {
            tidy_errs: tidy(paths, configs, &[&a.dir]),
            active: None,
        };
    }
    let named = a.dir.clone();
    let Some(r) = configs.get(&a.user_config) else {
        let item = removed(paths, runner, a);
        // `removed` rewrote the marker's dir; the dir it named before stays this round too (unreadable now: nothing is
        // removed or closed)
        let tidy_errs = match active_marker(root) {
            Ok(Some(now)) => tidy(paths, configs, &[&named, &now.dir]),
            _ => vec![
                "the signed-in session's marker is missing or cannot be read after the switch to neutral; kept every config this round"
                    .into(),
            ],
        };
        return Followed {
            active: Some(item),
            tidy_errs,
        };
    };
    let (mut errs, loosen) = keep(paths, runner, a, r);
    let tidy_errs = tidy(paths, configs, &[&named, &r.dir]);
    drop(lock);
    // A capability the view gained: lifted by the agent's after-login step, which takes the lock itself
    if loosen {
        match session::after_login(paths, runner) {
            Ok(()) => {}
            Err(e) if switch::is_lock_busy(&e) => {
                log::info!(
                    "user layer: lifting the session's new capabilities: {e:#}; left to the agent"
                );
            }
            Err(e) => errs.push(format!("{e:#}")),
        }
    }
    Followed {
        active: (!errs.is_empty()).then(|| failed(ACTIVE_ITEM, errs.join("; "))),
        tidy_errs,
    }
}

/// The config dirs no session uses, called under the marker's lock (see [`follow_session`]). A dir is spared when it
/// is [`NEUTRAL_DIR`], in `live` (the dirs the marker names, read under the lock) or the [`SESSION_LINK`]'s target (a
/// switch that failed half way may leave the session there). Of the others, those of no view in `configs` are removed
/// everywhere the step writes them (the root-only state, the public dir, the staging copy), and those still reachable
/// are closed (0700) in the public dir: the render never changes an existing dir's mode, since a login may open one while
/// it runs. Only names of the exact shape of a config dir ([`is_config_dir`]) are touched. Each entry that fails is
/// logged and the next one is still done; removal failures are returned for the step's report, close failures only
/// logged (a dir left open is closed by the next round, and the session is never looser for it).
fn tidy(paths: &SysPaths, configs: &BTreeMap<String, Rendered>, live: &[&str]) -> Vec<String> {
    let reachable: BTreeSet<&str> = configs.values().map(|r| r.dir.as_str()).collect();
    let mut errs = Vec::new();
    let linked = open_existing_abs(&paths.public_dir)
        .ok()
        .flatten()
        .and_then(|p| safefs::read_link_at(&p, SESSION_LINK));
    let linked = linked
        .as_deref()
        .and_then(|l| l.strip_prefix(&format!("{STATE_SUB}/")));
    let spared = |name: &str| name == NEUTRAL_DIR || live.contains(&name) || Some(name) == linked;
    let gone = |name: &str| is_config_dir(name) && !spared(name) && !reachable.contains(name);
    let mut remove_failed = |what: &str, e: anyhow::Error| {
        let msg = format!("removing the config {what} no longer used: {e:#}");
        log::warn!("user layer: {msg}");
        errs.push(msg);
    };
    match state_dir(paths) {
        Ok(state) => remove_each(&state, &gone, |n, e| remove_failed(n, e)),
        Err(e) => remove_failed("state", e),
    }
    match staging_dir(paths) {
        Ok(staging) => match safefs::list_at(&staging) {
            Ok(names) => {
                for name in names {
                    if name.strip_suffix(".json").is_some_and(gone) {
                        if let Err(e) = safefs::remove_at(&staging, &name) {
                            remove_failed(&name, e);
                        }
                    }
                }
            }
            Err(e) => remove_failed("staging copies", e),
        },
        Err(e) => remove_failed("staging copies", e),
    }
    let public = match open_existing_abs(&paths.public_dir)
        .and_then(|p| p.map(|p| safefs::open_child_dir(&p, STATE_SUB)).transpose())
    {
        Ok(p) => p.flatten(),
        Err(e) => {
            remove_failed("session files", e);
            None
        }
    };
    let Some(public) = public else {
        return errs;
    };
    remove_each(&public, &gone, |n, e| remove_failed(n, e));
    let names = match safefs::list_at(&public) {
        Ok(n) => n,
        Err(e) => {
            log::warn!("user layer: closing the config directories no session uses: {e:#}");
            return errs;
        }
    };
    for name in names {
        if !is_config_dir(&name) || spared(&name) {
            continue;
        }
        let closed = safefs::open_dir_at(&public, Path::new(&name), false).and_then(|d| {
            if mode_of(&d)? != 0o700 {
                safefs::set_mode(&d, 0o700)?;
            }
            Ok(())
        });
        if let Err(e) = closed {
            log::warn!("user layer: closing the config directory {name} no session uses: {e:#}");
        }
    }
    errs
}

/// Removes every entry of `dir` that is `gone`; each failure goes to `failed` and the next entry is still done.
fn remove_each(
    dir: &OwnedFd,
    gone: &dyn Fn(&str) -> bool,
    mut failed: impl FnMut(&str, anyhow::Error),
) {
    match safefs::list_at(dir) {
        Ok(names) => {
            for name in names.iter().filter(|n| gone(n)) {
                if let Err(e) = safefs::remove_tree_at(dir, name) {
                    failed(name, e);
                }
            }
        }
        Err(e) => failed("directory listing", e),
    }
}

/// The capabilities the marker `a` may keep under its config's rendering `r`: the config's, or only those it already had
/// when it is held.
fn allowed(a: &Active, r: &Rendered) -> Caps {
    if a.held {
        a.caps.intersection(&r.caps).copied().collect()
    } else {
        r.caps.clone()
    }
}

/// The capabilities lifted now; unreadable state counts as nothing lifted (the caller then blocks everything).
fn lifted_now(paths: &SysPaths) -> Caps {
    exec_block::read_lifted(paths)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// The signed-in session `a` keeps its config `r`, under the marker's lock: what is lifted and no longer allowed is
/// blocked first (even when the switch then fails), then `r` is switched in and the marker updated. Returns the errors
/// and whether something allowed is not lifted yet; never that after an error (a failed step leaves the session
/// stricter, never looser, §4.4), and after an error the marker's capabilities only narrow.
fn keep(paths: &SysPaths, runner: &dyn Runner, mut a: Active, r: &Rendered) -> (Vec<String>, bool) {
    let mut errs = Vec::new();
    let caps = allowed(&a, r);
    let kept: Caps = lifted_now(paths).intersection(&caps).copied().collect();
    if let Err(e) = exec_block::apply_lifted(paths, runner, &kept) {
        errs.push(format!(
            "blocking the capabilities the view no longer has: {e:#}"
        ));
    }
    if let Err(e) = switch_to(
        &paths.root,
        &paths.public_dir,
        &paths.var_dir,
        r,
        Some(a.uid),
    ) {
        errs.push(format!("switching to the re-rendered view: {e:#}"));
    }
    let record: Caps = if errs.is_empty() {
        caps.clone()
    } else {
        a.caps.intersection(&caps).copied().collect()
    };
    if a.caps != record || a.dir != r.dir {
        a.caps = record;
        a.dir = r.dir.clone();
        // A marker that cannot be written keeps its old capabilities; `session::after_login` lifts only what the
        // rendered config still grants, so a capability removed here is never lifted from it.
        if let Err(e) = switch::write_active(&paths.root, &a) {
            errs.push(format!("updating the session marker: {e:#}"));
        }
    }
    let loosen = errs.is_empty() && !a.held && !caps.is_subset(&kept);
    (errs, loosen)
}

/// The signed-in session `a` lost its view: everything blocked, neutral switched in except for its Chrome policy (the
/// session keeps its web filter) and the marker held with nothing lifted until the next sign-in.
fn removed(paths: &SysPaths, runner: &dyn Runner, mut a: Active) -> ItemResult {
    let mut errs = vec![REMOVED_CONFIG.to_string()];
    if let Err(e) = exec_block::apply_lifted(paths, runner, &Caps::new()) {
        errs.push(format!("blocking everything: {e:#}"));
    }
    if let Err(e) = switch::switch_keeping_chrome(
        &paths.root,
        &paths.public_dir,
        &paths.var_dir,
        NEUTRAL_DIR,
        None,
    ) {
        errs.push(format!("switching to neutral: {e:#}"));
    }
    a.dir = NEUTRAL_DIR.to_string();
    a.caps = Caps::new();
    a.held = true;
    // Unwritten, the marker still names the removed view, which `session::after_login` never lifts anything for
    if let Err(e) = switch::write_active(&paths.root, &a) {
        errs.push(format!("updating the session marker: {e:#}"));
    }
    failed(ACTIVE_ITEM, errs.join("; "))
}

/// The marker's lock is held (a sign-in, sign-out or revert is changing the session): nothing is done and the next round
/// tries again. Read without the lock: when a capability the session may no longer have is still lifted, the item fails
/// so that the next apply comes soon.
fn busy(paths: &SysPaths, configs: &BTreeMap<String, Rendered>, e: &anyhow::Error) -> ItemResult {
    let allowed = match super::read_active(&paths.root) {
        Some(a) if a.state == ActiveState::Closing => None,
        Some(a) => Some(
            configs
                .get(&a.user_config)
                .map(|r| allowed(&a, r))
                .unwrap_or_default(),
        ),
        None => Some(Caps::new()),
    };
    match allowed {
        Some(caps) if !lifted_now(paths).is_subset(&caps) => failed(
            ACTIVE_ITEM,
            format!("{e:#}; a capability the session no longer has is still lifted; retried at the next apply"),
        ),
        _ => ItemResult {
            detail: Some(format!("{e:#}; retried next round")),
            ..ok(ACTIVE_ITEM)
        },
    }
}

fn item_of(id: &str) -> String {
    format!("{ITEM}:config:{id}")
}

fn item(name: &str, r: Outcome) -> ItemResult {
    if r.errs.is_empty() {
        ItemResult {
            detail: (!r.notes.is_empty()).then(|| r.notes.join("; ")),
            ..ok(name)
        }
    } else {
        let mut all = r.errs;
        all.extend(r.notes);
        failed(name, all.join("; "))
    }
}

/// Opens (creating) `rel` under `dir` and forces `mode`.
fn sub(dir: &OwnedFd, rel: &str, mode: u32) -> Result<OwnedFd> {
    let d = safefs::open_dir_at(dir, Path::new(rel), true)?;
    safefs::set_mode(&d, mode)?;
    Ok(d)
}

fn state_dir(paths: &SysPaths) -> Result<OwnedFd> {
    sub(&var_dir(paths)?, STATE_SUB, 0o700)
}

fn staging_dir(paths: &SysPaths) -> Result<OwnedFd> {
    let policies = safefs::open_dir(&paths.root, Path::new(POLICIES_DIR), true)?;
    sub(&policies, STAGING_SUB, 0o700)
}

/// Renders the view `c` into the config directory `dir`. Each part that fails is reported and the others still run; a
/// Chrome policy that cannot be rendered leaves no policy file, so that the switch to this config fails (closed).
#[allow(clippy::too_many_arguments)]
fn render_one(
    ctx: &ApplyContext,
    paths: &SysPaths,
    c: &UserView,
    dir: &str,
    kiosk: &[String],
    public: &BTreeMap<String, PublicApp>,
    dl: &mut Downloads,
) -> Outcome {
    let mut r = Outcome::default();
    if let Err(e) = render_chrome(paths, c, dir) {
        r.errs.push(format!("Chrome policy: {e:#}"));
    }
    let caps = caps_of(c);
    let lifted = |cap: Capability| caps.contains(&cap);
    let pdir = match public_dir(paths)
        .and_then(|p| sub(&p, STATE_SUB, PUBLIC_STATE_MODE))
        .and_then(|s| config_dir(&s, dir))
    {
        Ok(d) => d,
        Err(e) => {
            r.errs.push(format!("session files: {e:#}"));
            return r;
        }
    };
    let xdg_abs = paths.public_dir.join(STATE_SUB).join(dir).join(XDG_SUB);
    let (webapps, flatpaks, debs) = match sub(&pdir, XDG_SUB, 0o755) {
        Ok(xdg) => {
            let webapps = match desktop::write_webapps(ctx, &c.web, &xdg, &xdg_abs, dl) {
                Ok((ids, items)) => {
                    for i in items {
                        match (i.ok, i.detail) {
                            (false, d) => {
                                r.errs
                                    .push(format!("{}: {}", i.item, d.unwrap_or_default()))
                            }
                            (true, Some(d)) => r.notes.push(format!("{}: {d}", i.item)),
                            (true, None) => {}
                        }
                    }
                    ids
                }
                Err(e) => {
                    r.errs.push(format!("web apps: {e:#}"));
                    Vec::new()
                }
            };
            let flatpaks = flatpak::dock_apps(paths, &c.flatpak);
            let debs = desktop::deb_dock_from(&c.deb, public);
            if let Err(e) = write_overrides(paths, &xdg, c, &webapps, &flatpaks, &debs) {
                r.errs.push(format!("overrides: {e:#}"));
            }
            (webapps, flatpaks, debs)
        }
        Err(e) => {
            r.errs.push(format!("xdg directory: {e:#}"));
            (Vec::new(), Vec::new(), Vec::new())
        }
    };
    let mode: &[u8] = if lifted(Capability::UserApps) {
        b"full\n"
    } else {
        b"learning\n"
    };
    if let Err(e) = safefs::write_at(&pdir, exec_block::SESSION_MODE_FILE, mode, 0o644) {
        r.errs.push(format!("session mode: {e:#}"));
    }
    let scripts: Vec<_> = c.scripts.iter().collect();
    for i in
        crate::login_queue::export_into(&scripts, ctx.bundle_dir, sub(&pdir, SCRIPTS_SUB, 0o755))
    {
        r.errs.push(format!(
            "login script {}: {}",
            i.item,
            i.detail.unwrap_or_default()
        ));
    }
    let locks = desktop::session_locks(c.preset, &c.allow);
    let session = SessionDconf {
        locks: &locks,
        dock_files: lifted(Capability::FileManager),
        dock_apps: true,
    };
    let (keyfile, lockfile) =
        desktop::render_session_dconf(&session, &webapps, kiosk, &debs, &flatpaks);
    let written = state_dir(paths)
        .and_then(|s| sub(&s, dir, 0o700))
        .and_then(|c| sub(&c, DCONF_KEYFILE_SUB, 0o700))
        .and_then(|k| {
            let shown = format!("{dir}/{DCONF_KEYFILE_SUB}");
            desktop::write_dconf_at(&k, &shown, &keyfile, &lockfile)
        });
    match written {
        Ok(_) => r.keyfiles_written = true,
        Err(e) => r.errs.push(format!("dconf: {e:#}")),
    }
    r
}

/// The public config dir `dir` under the public [`STATE_SUB`] `parent`. [`NEUTRAL_DIR`] is always 0755 (nothing in it
/// is private; the greeter and boot state use it). A view's config dir is created 0700, so that a signed-in person cannot
/// read the other configs' scripts and settings; an existing one keeps its mode: only the switch opens one (for the
/// session it signs in, possibly after this step read the marker) and the end of the step closes the others
/// ([`close_others`], under the marker's lock).
fn config_dir(parent: &OwnedFd, dir: &str) -> Result<OwnedFd> {
    if dir != NEUTRAL_DIR {
        match safefs::open_dir_at(parent, Path::new(dir), false) {
            Ok(d) => return Ok(d),
            Err(e) if is_not_found(&e) => {}
            Err(e) => return Err(e),
        }
    }
    let d = safefs::open_dir_at(parent, Path::new(dir), true)?;
    let mode = if dir == NEUTRAL_DIR { 0o755 } else { 0o700 };
    safefs::set_mode(&d, mode)?;
    Ok(d)
}

fn mode_of(fd: &OwnedFd) -> Result<u32> {
    let st = rustix::fs::fstat(fd).map_err(std::io::Error::from)?;
    Ok(st.st_mode & 0o7777)
}

/// Compiles the keyfiles of the config dir `dir` into its [`DCONF_DB_FILE`] (`dconf compile`, which reads the
/// keyfile directory and its `locks/` exactly as `dconf update` does), every round: through a temporary file renamed
/// over it (0600), so the database always matches the keyfiles of this round. When the keyfiles could not all be
/// written (`keyfiles_written` false) or the compile fails, the database is removed: the switch to this config then
/// fails (closed) instead of using an older one, and the next round compiles again.
fn compile_db(
    paths: &SysPaths,
    runner: &dyn Runner,
    dir: &str,
    keyfiles_written: bool,
) -> Result<()> {
    let cdir = sub(&state_dir(paths)?, dir, 0o700)?;
    let compiled = if keyfiles_written {
        compile_into(paths, runner, &cdir, dir)
    } else {
        Ok(())
    };
    if !keyfiles_written || compiled.is_err() {
        let _ = safefs::remove_at(&cdir, DCONF_DB_TMP);
        safefs::remove_at(&cdir, DCONF_DB_FILE)?;
    }
    compiled
}

fn compile_into(paths: &SysPaths, runner: &dyn Runner, cdir: &OwnedFd, dir: &str) -> Result<()> {
    safefs::remove_at(cdir, DCONF_DB_TMP)?;
    let abs = paths.var_dir.join(STATE_SUB).join(dir);
    let (out, src) = (abs.join(DCONF_DB_TMP), abs.join(DCONF_KEYFILE_SUB));
    let (Some(out), Some(src)) = (out.to_str(), src.to_str()) else {
        bail!("the state directory's path is not UTF-8");
    };
    run_ok(runner, Cmd::new("dconf", &["compile", out, src]))?;
    let Some(f) = safefs::open_file_at(cdir, DCONF_DB_TMP)? else {
        bail!("dconf compile wrote no database");
    };
    rustix::fs::fchmod(&f, rustix::fs::Mode::from_raw_mode(0o600))
        .map_err(std::io::Error::from)
        .context("making the compiled database root-only")?;
    safefs::rename_at(cdir, DCONF_DB_TMP, DCONF_DB_FILE)
}

/// The policy file of `c` and its staging copy; on a render error both are removed.
fn render_chrome(paths: &SysPaths, c: &UserView, dir: &str) -> Result<()> {
    let cdir = sub(&state_dir(paths)?, dir, 0o700)?;
    let staging = staging_dir(paths)?;
    let staged = format!("{dir}.json");
    match chrome_policy::render_policy(&c.chrome_policy) {
        Ok(text) => {
            safefs::write_at(&cdir, CHROME_FILE, text.as_bytes(), 0o644)
                .with_context(|| format!("write {CHROME_FILE}"))?;
            safefs::write_at(&staging, &staged, text.as_bytes(), 0o644)
                .with_context(|| format!("write the staging copy {staged}"))?;
            Ok(())
        }
        Err(e) => {
            safefs::remove_at(&cdir, CHROME_FILE)?;
            safefs::remove_at(&staging, &staged)?;
            Err(e)
        }
    }
}

/// The `Hidden=true` overrides (none when `all_apps` is lifted) and the D-Bus overrides of the file manager and the
/// settings (unless lifted) of the view `c`, in its xdg directory.
fn write_overrides(
    paths: &SysPaths,
    xdg: &OwnedFd,
    c: &UserView,
    webapps: &[String],
    flatpaks: &[String],
    debs: &[String],
) -> Result<()> {
    let caps = caps_of(c);
    let lifted = |cap: Capability| caps.contains(&cap);
    let mut dbus = Vec::new();
    if !lifted(Capability::FileManager) {
        dbus.extend([desktop::NAUTILUS_SERVICE, desktop::FILE_MANAGER1_SERVICE]);
    }
    if !lifted(Capability::Settings) {
        dbus.push(desktop::SETTINGS_SERVICE);
    }
    desktop::write_dbus_overrides(xdg, &dbus)?;
    if lifted(Capability::AllApps) {
        return desktop::remove_hidden_in(xdg);
    }
    let mut keep = vec![desktop::CHROME_DESKTOP.to_string()];
    keep.extend(webapps.iter().cloned());
    keep.extend(debs.iter().cloned());
    if lifted(Capability::FileManager) {
        keep.push(desktop::NAUTILUS_DESKTOP.to_string());
    }
    desktop::write_overrides_in(&paths.root, xdg, &keep, flatpaks)
}

fn write_index(paths: &SysPaths, index: &Index) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(index)?;
    safefs::write_at(&state_dir(paths)?, INDEX_FILE, &bytes, 0o600)
        .with_context(|| format!("write {INDEX_FILE}"))?;
    Ok(())
}

/// Leaves an index, if there is one, that is of no school ([`index_is_of`]).
fn disown_index(paths: &SysPaths) -> Result<()> {
    match open_existing_abs(&paths.var_dir.join(STATE_SUB))? {
        Some(dir) if super::index_present(paths) => {
            safefs::write_at(&dir, INDEX_FILE, b"", 0o600).map(|_| ())
        }
        _ => Ok(()),
    }
}

fn remove_index(paths: &SysPaths) -> Result<()> {
    match open_existing_abs(&paths.var_dir.join(STATE_SUB))? {
        Some(dir) => safefs::remove_at(&dir, INDEX_FILE),
        None => Ok(()),
    }
}

fn open_existing_abs(path: &Path) -> Result<Option<OwnedFd>> {
    existing(safefs::open_abs_dir(path, false))
}

/// An opened directory; `None` when it is missing.
fn existing(opened: Result<OwnedFd>) -> Result<Option<OwnedFd>> {
    match opened {
        Ok(d) => Ok(Some(d)),
        Err(e) if is_not_found(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
pub(crate) mod tests;
