//! One `agent deb-apps` round (spec §4.2-§4.9), run by `os-deb-apps.service`.
//!
//! **Flow.** Take the work directory's `flock` (a second round fails at once) → the exam quiet is on: stop here, nothing
//! downloaded, resolved or merged, results untouched → reconcile what the last start switched ([`reconcile`]) → fetch every
//! main package ([`fetch`]: a pinned `sha256` downloads once, a mismatch is not retried for a day; without one a
//! conditional GET at most once a day, `apps/<id>/checked-at`; a download that is not an amd64 package never replaces the
//! last good one) → resolve the dependencies of all apps in **one** apt run when anything they depend on changed (main
//! packages, `packages`, `ubuntu_mirror`, the image's `SYSEXT_LEVEL`; with a mirror also once a day; after an image change
//! the cached packages first, offline) → build the changed trees into the staging directory ([`super::build`]; a changed app whose
//! build failed is not built again from the same inputs for a day; a tree that already waits for the same inputs is not
//! built again) → check overlaps against `google-chrome`, the installed and the new trees (the later-built one fails) →
//! merge what is new at once, and leave the rest waiting → mark removed apps for removal → write `state.json`,
//! `result.json` and the public status.
//!
//! **What waits** (design §6.9). Nothing that runs is replaced: a new version of an installed app, new shared dependencies
//! (with the apps that were resolved with them), and the removal of an app wait for the next start. A tree waits as
//! a tree in the staging directory (written into `state.json` as `staged_*`); a removal is a line in the staging directory's `.remove`;
//! `os-sysext-swap.service` ([`sysext::apply_waiting`]) switches and removes them while the computer starts, before
//! systemd-sysext merges. An app added to the settings is merged at once (nothing of it runs yet), and so is a tree whose
//! installed version was built for another image (its `SYSEXT_LEVEL` no longer matches, so nothing of it is merged).
//!
//! **Lock order.** The work directory's `flock` for the whole round; [`sysext::MERGE_LOCK`] only inside
//! [`sysext::swap_in_all`] (in the first-install unit), never the other way round.
//!
//! **Work directory** (`/var/lib/arbella-os/deb-apps`, 0700): `wanted.json` (from the resident agent), `state.json` (what is
//! installed and the last resolution), `result.json`, `apps/<id>/` (`app.deb`, `fetched.json` with the validators,
//! `checked-at`, an `https://` icon, `installed.deb` — the package the merged tree was built from, used when it must be
//! rebuilt for a new image (always for an unpinned app; a pinned one while its source is unreachable) — and `pin-failed` after a pinned download did not match),
//! `apt/` (apt's private directory; `apt/archives` is the dependency cache, kept under
//! apt's own names and pruned to what the latest resolution uses), `opt-root/` (see [`super::build`]).
//! `apps/` and `apt/` are separate levels because an app id may be any lowercase word, `apt` or `archives` included.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::assemble::ImageOwned;
pub use super::build::FreeSpace;
use super::build::{self, app_ext, AppSpec, Build, BuiltApp, DEPS_EXT};
use super::inputs::{
    app_key, dep_label, dependencies, fetch, icon_for, keep_installed, prune_archives, when, Main,
};
use super::status::{
    read_saved, write_public, write_saved, AppResult, AppState, PublicApp, Saved, Wanted,
    PUBLIC_FILE,
};
use super::{apt, UBUNTU_SOURCE, WORK_DIR};
use crate::runner::Runner;
use crate::safefs;
use crate::sysext;

pub(super) const DAY: i64 = 86_400;
const STATE_FILE: &str = "state.json";
const CHROME_EXT: &str = "google-chrome";

/// Where a round reads and writes; [`Default`] is the system's.
#[derive(Debug, Clone)]
pub struct RoundPaths {
    pub work: PathBuf,
    /// `/var/lib/extensions`.
    pub ext_dir: PathBuf,
    /// [`sysext::STAGED_DIR`]: where trees wait for the next start.
    pub staged_dir: PathBuf,
    pub public_file: PathBuf,
    /// `/opt` as the unit sees it (merged).
    pub opt_root: PathBuf,
    /// The image's factory dpkg file lists.
    pub factory_info: PathBuf,
    /// The image's list of `/usr` ([`super::assemble::USR_PATHS`]).
    pub usr_paths: PathBuf,
    pub ubuntu_source: PathBuf,
}

impl Default for RoundPaths {
    fn default() -> Self {
        RoundPaths {
            work: WORK_DIR.into(),
            ext_dir: "/var/lib/extensions".into(),
            staged_dir: sysext::STAGED_DIR.into(),
            public_file: PUBLIC_FILE.into(),
            opt_root: "/opt".into(),
            factory_info: "/usr/share/factory/var/lib/dpkg/info".into(),
            usr_paths: super::assemble::USR_PATHS.into(),
            ubuntu_source: UBUNTU_SOURCE.into(),
        }
    }
}

pub struct RoundEnv {
    pub runner: Arc<dyn Runner>,
    pub http: reqwest::Client,
    pub paths: RoundPaths,
    /// Unix seconds.
    pub now: i64,
    /// The effective settings (`<work>/wanted.json`); `None`: none recorded yet, the round changes nothing.
    pub wanted: Option<Wanted>,
    /// The image's `SYSEXT_LEVEL` (`/usr/lib/os-release`).
    pub sysext_level: String,
    /// Free space of a path's file system ([`build::statvfs_free`]).
    pub free_space: FreeSpace,
}

impl RoundEnv {
    /// The system's: settings from `<work>/wanted.json`, the level from `/usr/lib/os-release`.
    pub fn production(runner: Arc<dyn Runner>) -> Result<RoundEnv> {
        let os = std::fs::read_to_string("/usr/lib/os-release").context("reading os-release")?;
        let level = os
            .lines()
            .find_map(|l| l.strip_prefix("SYSEXT_LEVEL="))
            .map(|v| v.trim().trim_matches(|c| c == '"' || c == '\'').to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow!("/usr/lib/os-release has no SYSEXT_LEVEL"))?;
        let paths = RoundPaths::default();
        Ok(RoundEnv {
            runner,
            http: crate::fetch::http_client(crate::fetch::HttpOpts {
                connect: Duration::from_secs(30),
                read: None,
                total: None,
            }),
            wanted: super::status::read_wanted(&paths.work),
            paths,
            now: chrono::Utc::now().timestamp(),
            sysext_level: level,
            free_space: Arc::new(build::statvfs_free),
        })
    }
}

/// What is in `/var/lib/extensions` and how it was built.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct RoundState {
    #[serde(default)]
    pub(super) apps: BTreeMap<String, Installed>,
    #[serde(default)]
    pub(super) deps: Option<DepsInstalled>,
    #[serde(default)]
    pub(super) resolved: Option<Resolved>,
    /// App id → the tree that waits in the staging directory for the next start (`key` is what the tree holds as its marker).
    #[serde(default)]
    pub(super) staged_apps: BTreeMap<String, Installed>,
    /// The shared dependencies that wait in the staging directory.
    #[serde(default)]
    pub(super) staged_deps: Option<DepsInstalled>,
    /// App id → the last failed build of a changed app: the same inputs ([`app_key`]) are not built again for a day.
    #[serde(default)]
    pub(super) build_failed: BTreeMap<String, BuildFailed>,
    /// App id → the school whose settings last had it: only that school is told what became of it.
    #[serde(default)]
    pub(super) listed_by: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Installed {
    /// [`app_key`] of what was built.
    pub(super) key: String,
    /// The sha256 of the main package it was built from (empty in state written before it was recorded).
    #[serde(default)]
    pub(super) deb_sha256: String,
    pub(super) package: String,
    pub(super) version: String,
    pub(super) exec: String,
    pub(super) kiosk: bool,
    pub(super) level: String,
    pub(super) pruned: usize,
    pub(super) setid: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct BuildFailed {
    pub(super) key: String,
    /// Unix seconds.
    pub(super) at: i64,
    pub(super) why: String,
}

impl BuildFailed {
    /// Still holding back a build of `key` at `now`?
    fn holds(&self, key: &str, now: i64) -> bool {
        self.key == key && self.at <= now + DAY && now - self.at < DAY
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct DepsInstalled {
    pub(super) files: Vec<String>,
    pub(super) level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Resolved {
    pub(super) key: String,
    pub(super) level: String,
    /// File names in `apt/archives`.
    pub(super) files: Vec<String>,
    /// Unix seconds.
    pub(super) at: i64,
}

/// Runs a blocking closure with the runner off the async threads.
pub(super) async fn blocking<T: Send + 'static>(
    env: &RoundEnv,
    f: impl FnOnce(&dyn Runner) -> Result<T> + Send + 'static,
) -> Result<T> {
    let r = env.runner.clone();
    tokio::task::spawn_blocking(move || f(r.as_ref()))
        .await
        .map_err(|e| anyhow!("a blocking step exited abnormally: {e}"))?
}

async fn quiet_active(env: &RoundEnv) -> bool {
    blocking(env, |r| Ok(crate::quiet::target_active(r)))
        .await
        .unwrap_or(false)
}

fn lock_work(work: &Path) -> Result<OwnedFd> {
    let w = safefs::open_abs_dir(work, true)?;
    safefs::set_mode(&w, 0o700)?;
    if rustix::fs::flock(&w, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_err() {
        bail!("another .deb apps round is in progress; skipping this one");
    }
    Ok(w)
}
/// `id` failed this round; the installed version (if any) stays.
fn failed(id: &str, st: &RoundState, why: String) -> AppResult {
    let mut r = AppResult::new(id, AppState::Failed);
    r.detail = Some(match st.apps.get(id) {
        Some(i) => {
            r.package = Some(i.package.clone());
            r.version = Some(i.version.clone());
            format!("{why}; keeping the installed version")
        }
        None => why,
    });
    r
}

fn ready_from(id: &str, i: &Installed, deps: &[String], note: Option<String>) -> AppResult {
    AppResult {
        id: id.to_string(),
        state: AppState::Ready,
        package: Some(i.package.clone()),
        version: Some(i.version.clone()),
        deps: deps.to_vec(),
        pruned: i.pruned,
        setid: i.setid.clone(),
        detail: note,
    }
}

fn has(ext: &OwnedFd, name: &str) -> bool {
    safefs::open_child_dir(ext, name).ok().flatten().is_some()
}

/// The image's file list and the root partition's `/opt` skeleton, made once per round before the first build.
type Prepared = (Arc<ImageOwned>, PathBuf);

async fn prepare(env: &RoundEnv, cache: &mut Option<Prepared>) -> Result<Prepared> {
    if let Some(x) = cache {
        return Ok(x.clone());
    }
    let p = &env.paths;
    let (fi, up, opt, ext_dir, w) = (
        p.factory_info.clone(),
        p.usr_paths.clone(),
        p.opt_root.clone(),
        p.ext_dir.clone(),
        p.work.clone(),
    );
    let x: Prepared = blocking(env, move |_| {
        let owned = super::assemble::image_owned(&fi, &up)?;
        let mirror = build::mirror_root_opt(&opt, &ext_dir, &w)?;
        Ok((Arc::new(owned), mirror))
    })
    .await?;
    *cache = Some(x.clone());
    Ok(x)
}

/// One round (see the module docs); the result per app, or the error of the round as a whole.
pub async fn run_once(env: &RoundEnv) -> Vec<AppResult> {
    let work = match lock_work(&env.paths.work) {
        Ok(w) => w,
        Err(e) => {
            log::warn!("deb-apps: {e:#}");
            return safefs::open_abs_dir(&env.paths.work, false)
                .ok()
                .and_then(|w| read_saved(&w))
                .map(|s| s.apps.into_values().collect())
                .unwrap_or_default();
        }
    };
    let saved = read_saved(&work);
    let same_school = |s: &Saved| env.wanted.as_ref().is_none_or(|w| w.school == s.school);
    let prev = saved
        .filter(same_school)
        .map(|s| s.apps)
        .unwrap_or_default();
    if quiet_active(env).await {
        log::info!("deb-apps: a locked session is running (exam quiet); nothing done this round");
        return prev.into_values().collect();
    }
    let Some(wanted) = env.wanted.clone() else {
        log::info!("deb-apps: no settings recorded yet; nothing done this round");
        return prev.into_values().collect();
    };
    let mut st: RoundState = safefs::read_at(&work, STATE_FILE)
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    if let Some(s) = &wanted.school {
        let listed = wanted.apps.keys().map(|id| (id.clone(), s.clone()));
        st.listed_by.extend(listed);
    }
    let mut notes = vec![];
    let (mut apps, error) = match round(env, &work, &wanted, &mut st, &mut notes).await {
        Ok(a) => (a, None),
        Err(e) => {
            log::warn!("deb-apps: {e:#}");
            let kept = prev
                .into_iter()
                .filter(|(k, _)| wanted.apps.contains_key(k))
                .collect();
            (kept, Some(format!("{e:#}")))
        }
    };
    // What another school installed is counted, not named.
    let all = apps.len();
    apps.retain(|id, _| {
        wanted.apps.contains_key(id) || st.listed_by.get(id) == wanted.school.as_ref()
    });
    if apps.len() < all {
        notes.push(format!(
            "{} apps that are not known to be this school's are removed at the next start",
            all - apps.len()
        ));
    }
    let installed = &st.apps;
    st.listed_by
        .retain(|id, _| wanted.apps.contains_key(id) || installed.contains_key(id));
    if let Err(e) = serde_json::to_vec(&st)
        .map_err(anyhow::Error::from)
        .and_then(|b| safefs::write_at(&work, STATE_FILE, &b, 0o600).map(drop))
    {
        log::warn!("deb-apps: cannot write {STATE_FILE}: {e:#}");
    }
    let saved = Saved {
        school: wanted.school.clone(),
        apps,
        error,
        notes,
        finished_at: env.now,
    };
    if let Err(e) = write_saved(&work, &saved) {
        log::warn!("deb-apps: cannot write the results: {e:#}");
    }
    let ext = safefs::open_abs_dir(&env.paths.ext_dir, false).ok();
    let merged = |id: &str| -> Option<&Installed> {
        st.apps.get(id).filter(|i| {
            i.level == env.sysext_level && ext.as_ref().is_some_and(|e| has(e, &app_ext(id)))
        })
    };
    let ready = |id: &str, i: &Installed| PublicApp {
        state: AppState::Ready,
        exec: Some(i.exec.clone()),
        kiosk: i.kiosk,
        desktop: format!("os-app-{id}.desktop"),
    };
    let mut public: BTreeMap<String, PublicApp> = wanted
        .apps
        .iter()
        .map(|(id, cfg)| {
            let p = match merged(id) {
                Some(i) => ready(id, i),
                None => PublicApp {
                    state: saved
                        .apps
                        .get(id)
                        .map(|a| a.state)
                        .filter(|s| *s != AppState::Ready)
                        .unwrap_or(AppState::Installing),
                    exec: None,
                    kiosk: cfg.kiosk,
                    desktop: format!("os-app-{id}.desktop"),
                },
            };
            (id.clone(), p)
        })
        .collect();
    // removed from the settings but still merged (in use, or the round stopped first): it is there until it is gone
    for id in st.apps.keys().filter(|id| !wanted.apps.contains_key(*id)) {
        if let Some(i) = merged(id) {
            public.insert(id.clone(), ready(id, i));
        }
    }
    if let Err(e) = write_public(&env.paths.public_file, &public) {
        log::warn!("deb-apps: cannot write the public status: {e:#}");
    }
    drop(work);
    saved.apps.into_values().collect()
}

async fn round(
    env: &RoundEnv,
    work: &OwnedFd,
    wanted: &Wanted,
    st: &mut RoundState,
    notes: &mut Vec<String>,
) -> Result<BTreeMap<String, AppResult>> {
    let p = &env.paths;
    let level = env.sysext_level.clone();
    let ext = safefs::open_abs_dir(&p.ext_dir, true)?;
    let sg = safefs::open_abs_dir(&p.staged_dir, true)?;
    safefs::set_mode(&sg, 0o700)?;

    // 1. what the last start switched or removed, and the removals an app wanted again cancels
    reconcile(&ext, &sg, st);
    for id in wanted.apps.keys() {
        sysext::cancel_removal(&sg, &app_ext(id))?;
    }
    let u = apt::read_ubuntu_source(
        &std::fs::read_to_string(&p.ubuntu_source)
            .with_context(|| format!("reading {}", p.ubuntu_source.display()))?,
    )?;

    // 2. the main packages
    let mut out: BTreeMap<String, AppResult> = BTreeMap::new();
    let mut mains: BTreeMap<String, Main> = BTreeMap::new();
    for (id, app) in &wanted.apps {
        match fetch(env, work, id, app, st.apps.get(id)).await {
            Ok(m) => {
                mains.insert(id.clone(), m);
            }
            Err(e) => {
                out.insert(id.clone(), failed(id, st, format!("{e:#}")));
            }
        }
    }

    // 3. the shared dependencies, all apps together. An installed app whose package is not at hand this round (its
    // download or record check failed) still runs on the installed dependencies: they are neither resolved again nor
    // changed (nor the cache pruned) until it is back, and nothing that would need new ones is merged meanwhile.
    let held: Vec<String> = st
        .apps
        .iter()
        .filter(|(id, i)| {
            wanted.apps.contains_key(*id) && i.level == level && !mains.contains_key(*id)
        })
        .map(|(id, _)| id.clone())
        .collect();
    let deps = if held.is_empty() {
        dependencies(env, &u, wanted, &mains, st, notes).await
    } else {
        notes.push(format!(
            "the shared dependencies stay as they are while {} cannot be fetched or checked",
            held.join(", ")
        ));
        Ok(st
            .deps
            .as_ref()
            .filter(|d| d.level == level)
            .map(|d| d.files.clone())
            .unwrap_or_default())
    };
    if matches!(&deps, Ok(f) if !f.is_empty()) {
        sysext::cancel_removal(&sg, DEPS_EXT)?;
    }
    let frozen = !held.is_empty();
    let labels: Vec<String> = deps
        .as_ref()
        .map(|f| f.iter().map(|n| dep_label(n)).collect())
        .unwrap_or_default();

    // 4. build what changed (unpacked privately, then moved into the staging directory)
    let mut prepared: Option<Prepared> = None;
    let mut new_deps = false;
    let mut new_apps: BTreeMap<String, (BuiltApp, String)> = BTreeMap::new();
    // the apps whose tree waits from an earlier round (unchanged inputs)
    let mut waiting_apps: BTreeSet<String> = BTreeSet::new();
    match &deps {
        Err(e) => {
            for id in mains.keys() {
                out.insert(
                    id.clone(),
                    failed(id, st, format!("resolving the dependencies failed: {e}")),
                );
            }
        }
        Ok(files) => {
            let want = DepsInstalled {
                files: files.clone(),
                level: level.clone(),
            };
            // what each app tree would be built from (IT's icon included)
            let mut inputs = BTreeMap::new();
            for (id, m) in &mains {
                let app = &wanted.apps[id];
                let (icon, icon_note) = icon_for(env, wanted, id, app).await;
                let key = app_key(m, app, &icon, &level);
                inputs.insert(id.clone(), (icon, icon_note, key));
            }
            // An installed app whose changed package failed to build within the day stays as it is, so the
            // dependencies resolved for its new version would only be built to be discarded (step 7): not built
            let waiting: Vec<String> = mains
                .iter()
                .filter(|(id, m)| {
                    st.apps.get(*id).is_some_and(|i| i.level == level)
                        && main_changed(st, id, m, &level)
                        && st
                            .build_failed
                            .get(*id)
                            .is_some_and(|f| f.holds(&inputs[*id].2, env.now))
                })
                .map(|(id, _)| id.clone())
                .collect();
            // dependencies that already wait for the same inputs are not built again; ones that wait for other inputs
            // than the ones wanted now are dropped (built again below when still needed)
            let deps_waiting = st.staged_deps.as_ref() == Some(&want) && has(&sg, DEPS_EXT);
            if !deps_waiting && st.staged_deps.is_some() && !frozen {
                build::discard(&p.staged_dir, DEPS_EXT);
                st.staged_deps = None;
            }
            let deps_change = !frozen
                && !files.is_empty()
                && !deps_waiting
                && (st.deps.as_ref() != Some(&want) || !has(&ext, DEPS_EXT));
            let deps_skipped = deps_change && !waiting.is_empty();
            if deps_skipped {
                notes.push(format!(
                    "the shared dependencies change together with {}, whose update failed to build; tried again 24 hours later",
                    waiting.join(", ")
                ));
            }
            let mut deps_ok = true;
            if deps_change && !deps_skipped {
                let built = async {
                    let (owned, mirror) = prepare(env, &mut prepared).await?;
                    let debs: Vec<PathBuf> = files
                        .iter()
                        .map(|f| p.work.join("apt/archives").join(f))
                        .collect();
                    let (staged_dir, w, lv) = (p.staged_dir.clone(), p.work.clone(), level.clone());
                    let free = env.free_space.clone();
                    let key = deps_key(&want);
                    blocking(env, move |r| {
                        let b = Build {
                            runner: r,
                            staged_dir: &staged_dir,
                            work: &w,
                            owned: &owned,
                            opt_root: &mirror,
                            level: &lv,
                            free: &free,
                        };
                        build::build_deps(&b, &debs, &key)
                    })
                    .await
                }
                .await;
                match built {
                    Ok(()) => new_deps = true,
                    Err(e) => {
                        build::discard(&p.staged_dir, DEPS_EXT);
                        deps_ok = false;
                        for id in mains.keys() {
                            out.insert(
                                id.clone(),
                                failed(id, st, format!("building the dependencies failed: {e:#}")),
                            );
                        }
                    }
                }
            }
            for (id, m) in mains.iter().filter(|_| deps_ok) {
                let app = &wanted.apps[id];
                let (icon, icon_note, key) = inputs.remove(id).expect("every main has its inputs");
                let note = [m.note.clone(), icon_note]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>();
                let note = (!note.is_empty()).then(|| note.join("; "));
                // a tree that already waits for these inputs stays as it is; one that waits for others is dropped
                let new_tree = app_ext(id);
                match st.staged_apps.get(id) {
                    Some(w) if w.key == key && has(&sg, &new_tree) => {
                        let r = waiting_result(st, id, m, &labels, w, note.clone());
                        waiting_apps.insert(id.clone());
                        out.insert(id.clone(), r);
                        continue;
                    }
                    Some(_) if !frozen => {
                        build::discard(&p.staged_dir, &new_tree);
                        st.staged_apps.remove(id);
                    }
                    _ => {}
                }
                if let Some(i) = st.apps.get(id).filter(|i| i.key == key) {
                    if has(&ext, &app_ext(id)) {
                        out.insert(id.clone(), ready_from(id, i, &labels, note));
                        continue;
                    }
                }
                if frozen && main_changed(st, id, m, &level) {
                    let why = format!(
                        "the update waits until {} can be fetched again (the shared dependencies are held)",
                        held.join(", ")
                    );
                    out.insert(id.clone(), held_back(st, id, m, &labels, why));
                    continue;
                }
                if let Some(f) = st.build_failed.get(id).filter(|f| f.holds(&key, env.now)) {
                    let why = format!(
                        "building it failed at {} ({}); tried again 24 hours later, or as soon as the package or its settings change",
                        when(f.at),
                        f.why
                    );
                    out.insert(id.clone(), failed(id, st, why));
                    continue;
                }
                if deps_skipped && main_changed(st, id, m, &level) {
                    out.insert(
                        id.clone(),
                        held_back(
                            st,
                            id,
                            m,
                            &labels,
                            "the update waits for the shared dependencies to change".into(),
                        ),
                    );
                    continue;
                }
                let spec = AppSpec {
                    id: id.clone(),
                    name: app.name.clone(),
                    kiosk: app.kiosk,
                    exec: app.exec.clone(),
                    deb: m.path.clone(),
                    package: m.package.clone(),
                    key: key.clone(),
                    icon,
                };
                let built = async {
                    let (owned, mirror) = prepare(env, &mut prepared).await?;
                    let (staged_dir, w, lv) = (p.staged_dir.clone(), p.work.clone(), level.clone());
                    let free = env.free_space.clone();
                    blocking(env, move |r| {
                        let b = Build {
                            runner: r,
                            staged_dir: &staged_dir,
                            work: &w,
                            owned: &owned,
                            opt_root: &mirror,
                            level: &lv,
                            free: &free,
                        };
                        build::build_app(&b, &spec)
                    })
                    .await
                }
                .await;
                let mut r = AppResult::new(id, AppState::Installing);
                r.package = Some(m.package.clone());
                r.version = Some(m.version.clone());
                r.deps = labels.clone();
                r.detail = note;
                match built {
                    Ok(b) => {
                        st.build_failed.remove(id);
                        r.pruned = b.pruned;
                        r.setid = b.setid.clone();
                        new_apps.insert(id.clone(), (b, key));
                    }
                    Err(e) => {
                        build::discard(&p.staged_dir, &app_ext(id));
                        // free space comes back: only a failure of the package itself waits a day
                        if !e.chain().any(|c| c.is::<build::NoSpace>()) {
                            st.build_failed.insert(
                                id.clone(),
                                BuildFailed {
                                    key,
                                    at: env.now,
                                    why: format!("{e:#}"),
                                },
                            );
                        }
                        r.state = AppState::Failed;
                        r = AppResult {
                            detail: failed(id, st, format!("{e:#}")).detail,
                            ..r
                        };
                    }
                }
                out.insert(id.clone(), r);
            }
        }
    }

    // 5. overlaps: Chrome, the installed trees that stay, then the new ones; the later one fails. (google-chrome is read
    // without the merge lock: only its own unit changes it, and a tree swapped meanwhile is caught by the next round.)
    {
        let mut trees: Vec<(String, OwnedFd)> = vec![];
        // `dir` is the tree as it will be merged (the waiting one when there is one), under the extension's own name
        let add = |from: &OwnedFd, name: &str, trees: &mut Vec<(String, OwnedFd)>| {
            if let Some(d) = safefs::open_child_dir(from, name).ok().flatten() {
                trees.push((name.to_string(), d));
            }
        };
        add(&ext, CHROME_EXT, &mut trees);
        if !new_deps {
            if st.staged_deps.is_some() && has(&sg, DEPS_EXT) {
                add(&sg, DEPS_EXT, &mut trees);
            } else {
                add(&ext, DEPS_EXT, &mut trees);
            }
        }
        for id in wanted.apps.keys().filter(|id| !new_apps.contains_key(*id)) {
            let name = app_ext(id);
            if waiting_apps.contains(id) {
                add(&sg, &name, &mut trees);
            } else {
                add(&ext, &name, &mut trees);
            }
        }
        let check = |trees: &[(String, OwnedFd)], name: &str| -> Result<OwnedFd> {
            let new = safefs::open_child_dir(&sg, name)?
                .ok_or_else(|| anyhow!("{name} is missing from the staging directory"))?;
            let mut v: Vec<(String, &OwnedFd)> =
                trees.iter().map(|(n, d)| (n.clone(), d)).collect();
            v.push((name.to_string(), &new));
            super::assemble::check_overlaps(&v)?;
            Ok(new)
        };
        if new_deps {
            match check(&trees, DEPS_EXT) {
                Ok(d) => trees.push((DEPS_EXT.into(), d)),
                Err(e) => {
                    new_deps = false;
                    build::discard(&p.staged_dir, DEPS_EXT);
                    for id in std::mem::take(&mut new_apps).into_keys() {
                        build::discard(&p.staged_dir, &app_ext(&id));
                        out.insert(id.clone(), failed(&id, st, format!("{e:#}")));
                    }
                }
            }
        }
        for id in new_apps.keys().cloned().collect::<Vec<_>>() {
            match check(&trees, &app_ext(&id)) {
                Ok(d) => trees.push((app_ext(&id), d)),
                Err(e) => {
                    new_apps.remove(&id);
                    build::discard(&p.staged_dir, &app_ext(&id));
                    let keep = out.get(&id).cloned();
                    let mut r = failed(&id, st, format!("{e:#}"));
                    if let Some(k) = keep {
                        r.package = r.package.or(k.package);
                        r.version = r.version.or(k.version);
                    }
                    out.insert(id, r);
                }
            }
        }
    }

    // 6. An installed app whose package changed is not being updated (failed, overlapping): the new dependencies were
    // resolved for its new version, so they are not merged under its old one
    let deps_built = new_deps;
    if new_deps {
        let blockers: Vec<String> = mains
            .iter()
            .filter(|(id, m)| {
                st.apps.get(*id).is_some_and(|i| i.level == level)
                    && main_changed(st, id, m, &level)
                    && !new_apps.contains_key(*id)
                    && !waiting_apps.contains(*id)
            })
            .map(|(id, _)| id.clone())
            .collect();
        if !blockers.is_empty() {
            new_deps = false;
            notes.push(format!(
                "the shared dependencies change together with {}, which is not updated this round",
                blockers.join(", ")
            ));
        }
    }
    if deps_built && !new_deps {
        build::discard(&p.staged_dir, DEPS_EXT);
        // the apps whose package changed need the new dependencies
        for id in new_apps.keys().cloned().collect::<Vec<_>>() {
            let m = &mains[&id];
            if main_changed(st, &id, m, &level) {
                new_apps.remove(&id);
                build::discard(&p.staged_dir, &app_ext(&id));
                let r = held_back(
                    st,
                    &id,
                    m,
                    &labels,
                    "the update waits for the shared dependencies to change".into(),
                );
                out.insert(id, r);
            }
        }
    }

    // 7. Merged at once: a tree whose app (or the dependencies) is not installed yet, and one whose installed tree was
    // built for another image (its SYSEXT_LEVEL does not match, so nothing of it is merged). Everything else waits for the
    // next start (module docs): the tree stays in the staging directory and is recorded as staged.
    let app_running = |st: &RoundState, id: &str| {
        has(&ext, &app_ext(id)) && !st.apps.get(id).is_some_and(|i| i.level != level)
    };
    let deps_running = has(&ext, DEPS_EXT) && !st.deps.as_ref().is_some_and(|d| d.level != level);
    let want_deps = DepsInstalled {
        files: deps.as_ref().cloned().unwrap_or_default(),
        level: level.clone(),
    };
    let deps_waits = deps_running && (new_deps || st.staged_deps.is_some());
    let mut pairs: Vec<String> = vec![];
    if new_deps {
        if deps_waits {
            st.staged_deps = Some(want_deps.clone());
            notes.push("the shared dependencies change at the next start".into());
        } else {
            pairs.push(DEPS_EXT.into());
        }
    }
    let mut now_apps: BTreeMap<String, (BuiltApp, String)> = BTreeMap::new();
    for (id, (b, key)) in std::mem::take(&mut new_apps) {
        let built = Installed {
            key: key.clone(),
            deb_sha256: mains[&id].sha256.clone(),
            package: mains[&id].package.clone(),
            version: mains[&id].version.clone(),
            exec: b.exec.clone(),
            kiosk: wanted.apps.get(&id).is_some_and(|a| a.kiosk),
            level: level.clone(),
            pruned: b.pruned,
            setid: b.setid.clone(),
        };
        if deps_waits || app_running(st, &id) {
            keep_installed(&p.work, &id, &mains[&id]);
            let r = out.get_mut(&id).expect("built apps have a result");
            let was = r.detail.take();
            *r = waiting_result(st, &id, &mains[&id], &labels, &built, was);
            st.staged_apps.insert(id, built);
        } else {
            pairs.push(app_ext(&id));
            now_apps.insert(id, (b, key));
        }
    }

    // 8. merge what is new, all as one change (one refresh; a failure puts every one of them back)
    if !pairs.is_empty() {
        // the services may only write the staging directory: the unit moves the trees in (a tree built for another image,
        // which is not merged, is replaced there) and merges, all as one change
        let names = pairs.clone();
        let dir = p.ext_dir.clone();
        let swapped = blocking(env, move |r| {
            crate::runner::run_ok(
                r,
                sysext::first_install_cmd().timeout(std::time::Duration::from_secs(300)),
            )?;
            let ext = safefs::open_abs_dir(&dir, false)?;
            for n in &names {
                anyhow::ensure!(
                    safefs::open_child_dir(&ext, n)?.is_some(),
                    "{n} was not moved into place"
                );
            }
            Ok(())
        })
        .await;
        match swapped {
            Ok(()) => {
                if new_deps && !deps_waits {
                    st.deps = Some(want_deps.clone());
                }
                for (id, (b, key)) in std::mem::take(&mut now_apps) {
                    keep_installed(&p.work, &id, &mains[&id]);
                    let r = out.get_mut(&id).expect("built apps have a result");
                    r.state = AppState::Ready;
                    st.apps.insert(
                        id.clone(),
                        Installed {
                            key,
                            deb_sha256: mains[&id].sha256.clone(),
                            package: r.package.clone().unwrap_or_default(),
                            version: r.version.clone().unwrap_or_default(),
                            exec: b.exec,
                            kiosk: wanted.apps.get(&id).is_some_and(|a| a.kiosk),
                            level: level.clone(),
                            pruned: b.pruned,
                            setid: b.setid,
                        },
                    );
                }
            }
            Err(e) => {
                if new_deps && !deps_waits {
                    notes.push(format!("merging the shared dependencies failed: {e:#}"));
                }
                for id in std::mem::take(&mut now_apps).into_keys() {
                    let f = failed(&id, st, format!("merging failed: {e:#}"));
                    let r = out.get_mut(&id).expect("built apps have a result");
                    r.state = AppState::Failed;
                    r.detail = f.detail;
                }
            }
        }
    }

    // 9. What the settings no longer have is marked for removal at the next start; what is already gone is forgotten.
    let mut gone: BTreeSet<String> = st
        .apps
        .keys()
        .chain(st.staged_apps.keys())
        .cloned()
        .collect();
    for n in safefs::list_at(&ext)? {
        if let Some(id) = n.strip_prefix("app-") {
            if n != DEPS_EXT && !id.contains('.') {
                gone.insert(id.to_string());
            }
        }
    }
    gone.retain(|id| !wanted.apps.contains_key(id));
    for id in gone {
        let name = app_ext(&id);
        build::discard(&p.staged_dir, &name);
        st.staged_apps.remove(&id);
        if has(&ext, &name) {
            sysext::queue_removal(&sg, &name)?;
            let mut r = AppResult::new(&id, AppState::WaitingForRestart);
            r.detail = Some("removed from the settings; removed at the next start".into());
            out.insert(id, r);
            continue;
        }
        st.apps.remove(&id);
        st.build_failed.remove(&id);
        if let Ok(apps) = safefs::open_dir_at(work, Path::new("apps"), true) {
            if let Err(e) = safefs::remove_tree_at(&apps, &id) {
                log::warn!("deb-apps: removing the work directory of {id}: {e:#}");
            }
        }
        log::info!("deb-apps: uninstalled {id}");
    }
    // the shared dependencies: marked for removal when every installed app is being removed, or when every installed app
    // was resolved to need none
    let all_removed = st.apps.keys().all(|id| !wanted.apps.contains_key(id));
    let no_deps_needed =
        matches!(&deps, Ok(f) if f.is_empty()) && st.apps.keys().all(|id| mains.contains_key(id));
    if (all_removed || no_deps_needed) && has(&ext, DEPS_EXT) {
        build::discard(&p.staged_dir, DEPS_EXT);
        st.staged_deps = None;
        sysext::queue_removal(&sg, DEPS_EXT)?;
    }
    st.build_failed
        .retain(|id, _| wanted.apps.contains_key(id) || st.apps.contains_key(id));
    if wanted.apps.is_empty() && st.apps.is_empty() {
        prune_archives(&p.work.join("apt/archives"), &[]);
        st.resolved = None;
    }
    // work directories of apps neither wanted nor installed
    if let Some(apps) = safefs::open_child_dir(work, "apps")? {
        for n in safefs::list_at(&apps)? {
            if !wanted.apps.contains_key(&n) && !st.apps.contains_key(&n) {
                let _ = safefs::remove_tree_at(&apps, &n);
            }
        }
    }
    Ok(out)
}

/// What a tree of the shared dependencies holds as its marker.
fn deps_key(d: &DepsInstalled) -> String {
    serde_json::to_string(d).expect("a plain struct serializes")
}

/// The marker of `<ext>/<name>` (what it was built from), if it has one.
fn marker_of(ext: &OwnedFd, name: &str) -> Option<String> {
    let d = safefs::open_child_dir(ext, name).ok().flatten()?;
    safefs::read_at(&d, sysext::READY_MARKER)
        .ok()
        .flatten()
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
}

/// Brings `st` in line with what the last start did to `/var/lib/extensions`: a waiting tree whose marker is now the
/// current tree's is installed; one that is neither current nor still waiting is forgotten; an app or the dependencies
/// that were removed are gone from the record.
fn reconcile(ext: &OwnedFd, sg: &OwnedFd, st: &mut RoundState) {
    let marked = sysext::removals(sg).unwrap_or_default();
    for id in st.staged_apps.keys().cloned().collect::<Vec<_>>() {
        let name = app_ext(&id);
        let staged = &st.staged_apps[&id];
        if marker_of(ext, &name).as_deref() == Some(staged.key.as_str()) {
            let i = st.staged_apps.remove(&id).expect("listed above");
            st.apps.insert(id, i);
        } else if !has(sg, &name) {
            st.staged_apps.remove(&id);
        }
    }
    if let Some(d) = st.staged_deps.clone() {
        if marker_of(ext, DEPS_EXT).as_deref() == Some(deps_key(&d).as_str()) {
            st.deps = st.staged_deps.take();
        } else if !has(sg, DEPS_EXT) {
            st.staged_deps = None;
        }
    }
    if st.deps.is_some() && !has(ext, DEPS_EXT) && !marked.contains(DEPS_EXT) {
        st.deps = None;
    }
}

/// The result of an app whose tree waits for the next start: what will be installed, and what runs until then.
fn waiting_result(
    st: &RoundState,
    id: &str,
    m: &Main,
    labels: &[String],
    built: &Installed,
    note: Option<String>,
) -> AppResult {
    let until = match st.apps.get(id) {
        Some(i) => format!("{} runs until then", i.version),
        None => "it is installed then".to_string(),
    };
    let why = format!("takes effect at the next start; {until}");
    AppResult {
        package: Some(m.package.clone()),
        version: Some(m.version.clone()),
        deps: labels.to_vec(),
        pruned: built.pruned,
        setid: built.setid.clone(),
        detail: Some(match note {
            Some(n) => format!("{n}; {why}"),
            None => why,
        }),
        ..AppResult::new(id, AppState::WaitingForRestart)
    }
}

/// Is the main package of `id` not the one its installed tree was built from (or is it not installed for this image)?
fn main_changed(st: &RoundState, id: &str, m: &Main, level: &str) -> bool {
    st.apps
        .get(id)
        .is_none_or(|i| i.deb_sha256 != m.sha256 || i.level != level)
}

/// The result of an app whose new tree is not merged this round: the installed one stays ready, else it is installing.
fn held_back(st: &RoundState, id: &str, m: &Main, labels: &[String], why: String) -> AppResult {
    match st.apps.get(id) {
        Some(i) => ready_from(id, i, labels, Some(why)),
        None => AppResult {
            package: Some(m.package.clone()),
            version: Some(m.version.clone()),
            deps: labels.to_vec(),
            detail: Some(why),
            ..AppResult::new(id, AppState::Installing)
        },
    }
}
