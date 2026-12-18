//! Step `kiosk`: brings the locked exam apps of this computer (`apps.kiosk` of the computer settings) to the state
//! the settings describe.
//!
//! `show_on` says where an app is offered, and each place has its own part:
//! - `login_screen`: an account `kiosk-<id>` (uid from [`KIOSK_UIDS`], 1900-1989; no password, shell `/bin/bash`, GECOS
//!   = `name`) that starts the app's session from the sign-in screen. Its home directory, cleanup and session
//!   mechanism are shared with the guest ([`super::ephemeral`]). An app whose `show_on` lacks `login_screen` has no
//!   account and no sign-in screen entry;
//! - `desktop`: a launcher on the desktop (written by the `desktop` step) that ends the session and returns to the
//!   sign-in screen;
//! - `apps`: a window of a signed-in person's own session (design
//!   docs/specs/2026-12-14-signed-in-kiosk-window-design.md): only `PUBLIC_DIR/<id>/`, no account, record, drop-in or
//!   `namespace.conf` line. An app that turns `apps`-only loses its account as if removed and keeps its directory.
//!
//! Every app has:
//! - [`PUBLIC_DIR`]`/<id>/` (root 0755, readable by the kiosk account, not writable): `launch.json` ([`Launch`], read by
//!   `kiosk run`), `policies/os-kiosk.json` (this app's Chrome policy alone; `pam_namespace` swaps it in for
//!   `/etc/opt/chrome/policies/managed` in the session; a local program has one that forbids everything, too), `icon`
//!   (the local copy of the icon) and, with an account, `accountsservice` (the template of the AccountsService record,
//!   which cleanup restores each time, see [`ACCOUNTS_TEMPLATE`]).
//!
//! An app with an account also has:
//! - [`ACCOUNTS_DIR`]`/kiosk-<id>`: `Session=os-kiosk`, `SystemAccount` (true when the app is not listed on the sign-in
//!   screen: GDM does not list it), `Icon`;
//! - `/etc/systemd/system/user@<uid>.service.d/`[`DROPIN_FILE`]: when its user manager stops,
//!   `os-ephemeral-cleanup@kiosk-<id>.service` starts;
//! - a line in [`NAMESPACE_CONF`] (all kiosk accounts, one list).
//!
//! A `.deb` app ([`KioskApp::deb`]) is listed on the sign-in screen only when the deb-apps round has it `ready` and its
//! program is there; the program it starts is the one the round verified (the public status' `exec`), never the one the
//! settings name. Until then its account is kept (off the sign-in screen) and `launch.json` has [`DEB_NOT_READY_EXEC`].
//!
//! Order: create = policy source and launch description, then account and AccountsService, `namespace.conf` last;
//! delete = reverse: first out of `namespace.conf`, then end the session, wait for its slice to stop, `userdel`, run one
//! cleanup **in this process** ([`ephemeral::cleanup`]: the `login` step ran earlier and already took the account off
//! the sign-in policy's list, so the `ephemeral-cleanup` unit no longer knows it), finally delete the AccountsService
//! record, `PUBLIC_DIR/<id>` and the drop-in. The uid and name of an account are kept in
//! [`super::SysState::kiosk_accounts`], which deleting relies on.
//!
//! The policy of a web or PWA app needs the exam extension's id and update address: the image's [`EXAM_EXT_FILE`]. When
//! it cannot be read or is invalid, these apps are skipped and reported failed; local programs are not affected. An app
//! that fails a step is reported and its existing account and files stay as they were (the last configuration).
//!
//! The quick apply at boot (`Phase::Boot`) starts one cleanup per kiosk account: after a power cut with someone in a
//! locked session, the first person in gets a fresh tmpfs. Items are `kiosk:<id>`; errors of `namespace.conf`,
//! `daemon-reload` and the like as a whole are reported under `kiosk`.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use bundle::kiosk::{self, ExamExtension};
use bundle::settings::KioskApp;
use bundle::ItemResult;
use serde::{Deserialize, Serialize};

use super::desktop::{self, Definitive};
use super::ephemeral::{
    self, account, cleanup, remove_named, reset_password, wait_slice_gone, EphemeralEnv,
    ProcMounts, SystemdProcs, CMD_TIMEOUT, KIOSK_UIDS, LINGER_DIR,
};
use super::text::keyfile_escape;
use super::{failed, public_dir, Env, Step};
use crate::apply::{is_not_found, ApplyContext, Phase};
use crate::deb_apps;
use crate::deb_apps::status::{AppState, PublicApp};
use crate::runner::{run_ok, Cmd, Runner};
use crate::safefs;

pub mod platform_ext;
pub mod policy;

use policy::How;

/// The report item of the step as a whole (one app is `kiosk:<id>`).
pub const ITEM: &str = "kiosk";
/// One directory per app (relative to the system root): `launch.json`, `policies/`, `icon`, `accountsservice`.
pub const PUBLIC_DIR: &str = "var/lib/os-public/kiosk";
pub const LAUNCH_FILE: &str = "launch.json";
pub const POLICIES_DIR: &str = "policies";
pub const POLICY_FILE: &str = "os-kiosk.json";
pub const ICON_FILE: &str = "icon";
/// The https address `icon` was downloaded from (another address downloads again).
pub const ICON_URL_FILE: &str = "icon.url";
/// The template of the AccountsService record: cleanup deletes everything AccountsService keeps by name (the last
/// person's session choice, avatar and so on) and restores the record from it.
pub const ACCOUNTS_TEMPLATE: &str = "accountsservice";
/// The `pam_namespace` configuration (relative to the system root).
pub const NAMESPACE_CONF: &str = "etc/security/namespace.d/os-kiosk.conf";
/// The directory made per-session and the prefix of the instance directories (the first two columns of `namespace.conf`).
pub const NS_POLYDIR: &str = "/etc/opt/chrome/policies/managed";
pub const NS_INSTANCE_PREFIX: &str = "/var/lib/os-kiosk-ns/";
/// The records AccountsService keeps by user name (relative to the system root).
pub const ACCOUNTS_DIR: &str = "var/lib/AccountsService/users";
/// The session (`/usr/share/wayland-sessions/os-kiosk.desktop`, in the image).
pub const SESSION: &str = "os-kiosk";
/// The exam extension's id and update address (relative to the system root; the image writes it for lab or release).
pub const EXAM_EXT_FILE: &str = "usr/lib/arbella-os/kiosk-ext.json";
/// The user manager's drop-in directory (relative to the system root) and the file name.
pub const UNIT_DIR: &str = "etc/systemd/system";
pub const DROPIN_FILE: &str = "50-os-kiosk.conf";

/// `launch.json`: how `kiosk run <id>` starts the app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    pub id: String,
    pub name: String,
    pub kind: LaunchKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// The app's platform extension's start page (`chrome-extension://<platform extension id>/start.html`) that Chrome
    /// opens instead of the `url` of a web app with `platform` or `inject` (design
    /// docs/specs/2026-11-06-kiosk-platform-inject-design.md §3.3); absent for every other app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    /// The app is offered in the app grid (`show_on` has `apps`) and opens as a window of a signed-in person's session:
    /// `os-kiosk-window` serves only such an app.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub signed_in: bool,
    /// An `apps` app's issuer host (the platform descriptor's issuer, as a host-only cookie's `host_key` names it): the
    /// window's profile gets the person's cookies of this host alone (`kiosk-window` prepare). Absent for every other app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum LaunchKind {
    Web {
        url: String,
    },
    /// `--app=<url>`; the policy also has `WebAppInstallForceList`.
    Pwa {
        url: String,
    },
    /// A Flatpak id, or an absolute path under `/usr/` or `/opt/` (`/opt/` is a program the `.deb` app's extension
    /// provides).
    Exec {
        target: String,
    },
}

/// One entry of [`super::SysState::kiosk_accounts`]: the uid and name deleting the account needs (cleanup restores the
/// GECOS from the name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KioskAccountState {
    pub uid: u32,
    pub name: String,
    /// The password reset after creation (`passwd -d`, `chage`) and the first cleanup both succeeded. If one of the two
    /// fails after `useradd`, the account's password is locked and it has no tmpfs: with false, every round does them
    /// again, and only when both succeed is it recorded true. An older state file does not have it and reads as false
    /// (doing it again is harmless).
    #[serde(default)]
    pub initialized: bool,
}

/// The program in `launch.json` of a `.deb` app that is not ready (deb-apps design §4.7): such an app is off the
/// sign-in screen, and should anyone still reach its session, the program exits at once and the session ends (a local
/// program that exits ends the session). The settings' `deb.exec` is never used: only the program the deb-apps round
/// verified as provided by the app's extension.
pub const DEB_NOT_READY_EXEC: &str = "/usr/bin/false";

/// The programs of the `.deb` apps in `public` (the status the deb-apps round left under `paths.public_dir`; unreadable:
/// no app is ready) that can be started: by app id. A `ready` app whose program is not there counts as not ready: after
/// an image upgrade the old extension is no longer merged (`SYSEXT_LEVEL`) while the status still says ready until the
/// next round, and the sign-in screen must not offer a session that ends at once. So does one whose program is not a
/// regular file owned by the owner of the system root (root on a computer) or is writable by its group or others: the
/// session would run whatever someone put there.
pub(super) fn ready_programs(paths: &super::SysPaths) -> BTreeMap<String, String> {
    deb_apps::status::read_public(&paths.public_dir.join(deb_apps::status::PUBLIC_NAME))
        .into_iter()
        .filter(|(_, p): &(String, PublicApp)| p.state == AppState::Ready)
        .filter_map(|(id, p)| {
            let exec = p.exec?;
            let present = exec.starts_with('/')
                && trusted_program(&paths.root, &paths.root.join(exec.trim_start_matches('/')));
            present.then_some((id, exec))
        })
        .collect()
}

/// `path` (links followed) is a regular file owned by `root`'s owner and not writable by group or others.
fn trusted_program(root: &Path, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (Ok(owner), Ok(m)) = (std::fs::metadata(root), std::fs::metadata(path)) else {
        return false;
    };
    m.is_file() && m.uid() == owner.uid() && m.mode() & 0o022 == 0
}

/// Whether `app` is listed on the sign-in screen: it is on it by `show_on`, and a `.deb` app has its program ready.
pub fn listed(id: &str, app: &KioskApp, ready: &BTreeMap<String, String>) -> bool {
    policy::on_login_screen(app) && (app.deb.is_none() || ready.contains_key(id))
}

pub fn step() -> Step {
    Step {
        name: "kiosk",
        fast: true,
        run,
        free: None,
    }
}

/// The launch description of an app (`launch.json`). `program` is the verified program of a `.deb` app (`None`: not
/// ready, [`DEB_NOT_READY_EXEC`]).
pub fn launch_of(id: &str, app: &KioskApp, program: Option<&str>) -> Result<Launch, String> {
    let kind = match policy::launch(app)? {
        How::Web { url, pwa: false } => LaunchKind::Web { url: url.into() },
        How::Web { url, pwa: true } => LaunchKind::Pwa { url: url.into() },
        How::Flatpak(id) => LaunchKind::Exec { target: id.into() },
        How::Deb(_) => LaunchKind::Exec {
            target: program.unwrap_or(DEB_NOT_READY_EXEC).into(),
        },
    };
    Ok(Launch {
        id: id.into(),
        name: app.name.clone(),
        kind,
        user_agent: app.user_agent.clone(),
        start: None,
        signed_in: policy::in_apps(app),
        issuer_host: None,
    })
}

/// The uid of `id`: the recorded one if there is one; otherwise the smallest of [`KIOSK_UIDS`] that no other app has
/// recorded and `getent passwd` does not know. `None` when all are taken.
pub fn uid_for(
    runner: &dyn Runner,
    state: &BTreeMap<String, KioskAccountState>,
    id: &str,
) -> Result<Option<u32>> {
    if let Some(s) = state.get(id) {
        return Ok(Some(s.uid));
    }
    let taken: BTreeSet<u32> = state.values().map(|s| s.uid).collect();
    for uid in KIOSK_UIDS {
        if !taken.contains(&uid) && !uid_in_use(runner, uid)? {
            return Ok(Some(uid));
        }
    }
    Ok(None)
}

/// `getent passwd <uid>`: exit 0 means somebody has it, 2 nobody; any other code is an error (no guessing).
fn uid_in_use(runner: &dyn Runner, uid: u32) -> Result<bool> {
    let out =
        runner.run(&Cmd::new("getent", &["passwd", &uid.to_string()]).timeout(CMD_TIMEOUT))?;
    match out.code {
        0 => Ok(true),
        2 => Ok(false),
        c => bail!("getent passwd {uid} exited with code {c}"),
    }
}

/// The AccountsService record (GKeyFile). GDM shows the name from the GECOS; `RealName` is written too (design §4.1);
/// `Icon` is the absolute path of the cached icon, left out without one (GDM uses the default avatar). `listed`: the
/// app is on the sign-in screen (otherwise a system account, which GDM does not list).
pub fn render_accounts(app: &KioskApp, icon: Option<&str>, listed: bool) -> String {
    let mut s = format!(
        "[User]\nRealName={}\nSession={SESSION}\n",
        keyfile_escape(&app.name)
    );
    if let Some(i) = icon {
        s.push_str(&format!("Icon={}\n", keyfile_escape(i)));
    }
    s.push_str(&format!("SystemAccount={}\n", !listed));
    s
}

/// The `user@<uid>.service` drop-in: when the user manager stops (every session has ended), clean up.
pub fn render_dropin(user: &str) -> String {
    let unit = format!("os-ephemeral-cleanup@{user}.service");
    format!(
        "# Generated by agent (kiosk app {user}); do not edit.\n\
         [Unit]\nOnSuccess={unit}\nOnFailure={unit}\n"
    )
}

/// The `pam_namespace` configuration: in the sessions of `users` (sorted by name), `/etc/opt/chrome/policies/managed`
/// is replaced by an instance of its own (the image's `namespace.init` copies `PUBLIC_DIR/<id>/policies/` into it).
pub fn render_namespace(users: &[String]) -> String {
    format!(
        "# Generated by agent (kiosk apps); do not edit.\n\
         {NS_POLYDIR}  {NS_INSTANCE_PREFIX}  user  ~{}\n",
        users.join(",")
    )
}

/// Reads the exam extension in the image (ruling R1) and checks it; on failure, the reason for the report.
fn load_exam(root: &Path) -> Result<ExamExtension, String> {
    let why = |w: String| {
        format!("/{EXAM_EXT_FILE} in the image {w}: web and PWA locked apps need the exam extension force-installed; skipping this item")
    };
    let p = Path::new(EXAM_EXT_FILE);
    let (Some(dir), Some(name)) = (p.parent(), p.file_name().and_then(|n| n.to_str())) else {
        return Err(why("is not a normalized path".into()));
    };
    let bytes = safefs::open_dir(root, dir, false)
        .and_then(|d| safefs::read_at(&d, name))
        .map_err(|e| why(format!("cannot be read ({e:#})")))?
        .ok_or_else(|| why("does not exist".into()))?;
    let ext: ExamExtension =
        serde_json::from_slice(&bytes).map_err(|e| why(format!("cannot be parsed ({e})")))?;
    ext.check().map_err(why)?;
    Ok(ext)
}

/// One app ready to write: the launch description, the Chrome policy, and the platform extension of `platform` / `inject`.
struct Planned {
    launch: Launch,
    policy: serde_json::Map<String, serde_json::Value>,
    platform: Option<platform_ext::Prepared>,
}

/// The launch description, the Chrome policy and (for `platform` / `inject`) the platform extension of one app; the
/// reason when it cannot be made. The exam extension is read once, and only when there is a web or PWA app.
fn plan(
    ctx: &ApplyContext,
    paths: &super::SysPaths,
    id: &str,
    app: &KioskApp,
    program: Option<&str>,
    exam: &mut Option<Result<ExamExtension, String>>,
) -> Result<Planned, String> {
    let root = paths.root.as_path();
    let mut launch = launch_of(id, app, program)?;
    if launch.signed_in {
        launch.issuer_host = super::login::issuer_host(&ctx.descriptor.issuer);
    }
    let mut platform = None;
    // A local program has a policy that forbids everything, too (final review I1: a link inside the program starts
    // Chrome), but it needs no exam extension: kiosk-ext.json is not read, and without it in the image a local program
    // is still made (the placeholder id is not a valid extension id, so it cannot clash with `extensions`).
    let policy = match launch.kind {
        LaunchKind::Exec { .. } => {
            let none = ExamExtension {
                id: String::new(),
                update_url: String::new(),
            };
            policy::chrome_policy(app, &none, None)?
        }
        LaunchKind::Web { .. } | LaunchKind::Pwa { .. } => {
            let ext = exam
                .get_or_insert_with(|| load_exam(root))
                .as_ref()
                .map_err(Clone::clone)?;
            // platform / inject: the start page, the disguise and the script go into the app's platform extension,
            // built here (design §3.4); a bad or missing script skips the app like any other failure
            if policy::uses_start_page(app) {
                let p = platform_ext::prepare(
                    ctx.bundle_dir,
                    &paths.var_dir,
                    root,
                    id,
                    app,
                    &ext.id,
                    ctx.device,
                    ctx.ident,
                )
                .map_err(|e| format!("{e:#}"))?;
                launch.start = Some(platform_ext::start_url(&p.ext.id));
                platform = Some(p);
            }
            let p = platform.as_ref().map(|p: &platform_ext::Prepared| &p.ext);
            policy::chrome_policy(app, ext, p)?
        }
    };
    Ok(Planned {
        launch,
        policy,
        platform,
    })
}

/// 一轮里图标下载的共享状态（同 `desktop`）：截止时刻与换一轮也不会好的失败。
struct Icons<'a> {
    deadline: Instant,
    failed: &'a mut BTreeSet<String>,
}

/// 一轮里各个应用共用的东西。
struct Round<'a> {
    base: OwnedFd,
    icons: Icons<'a>,
    exam: Option<Result<ExamExtension, String>>,
    units_changed: bool,
    /// 要拉起的清理单元（去重；daemon-reload 之后才拉起）。
    kicks: BTreeSet<String>,
    /// 其中拉起成功就算建好了的：单元 → 应用 id（[`KioskAccountState::initialized`]）。
    init: BTreeMap<String, String>,
}

fn run(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
    let mut out = Vec::new();
    let mut errs: Vec<String> = Vec::new();
    let base = match kiosk_base(env) {
        Ok(b) => b,
        Err(e) => return vec![failed(ITEM, format!("open /{PUBLIC_DIR}: {e:#}"))],
    };
    let apps = &ctx.device.settings.kiosk;
    let ready = ready_programs(env.paths);
    // An app with `apps` but without `login_screen` opens in the person's own session (design
    // docs/specs/2026-12-14-signed-in-kiosk-window-design.md): its files as for any kiosk app, and no account.
    let has_account = |id: &String| apps.get(id).is_some_and(policy::on_login_screen);
    let mut icon_failed = std::mem::take(&mut env.sys.kiosk_icon_failures);
    let mut round = Round {
        base,
        icons: Icons {
            deadline: Instant::now() + desktop::icon_budget(),
            failed: &mut icon_failed,
        },
        exam: None,
        units_changed: false,
        kicks: BTreeSet::new(),
        init: BTreeMap::new(),
    };

    // 1. 清单里的应用：策略源与启动描述 → AccountsService 与账号
    for (id, app) in apps {
        let item = format!("kiosk:{id}");
        let program = ready.get(id).map(String::as_str);
        let planned = match plan(ctx, env.paths, id, app, program, &mut round.exam) {
            Ok(p) => p,
            Err(why) => {
                let why = if env.sys.kiosk_accounts.contains_key(id) {
                    format!("{why}; the previous account and configuration are left as they were")
                } else {
                    why
                };
                out.push(failed(&item, why));
                continue;
            }
        };
        let done = if policy::on_login_screen(app) {
            let listed = listed(id, app, &ready);
            ensure(ctx, env, &mut round, id, app, listed, &planned)
        } else {
            ensure_window(ctx, &mut round, id, app, &planned)
        };
        match done {
            Ok(detail) => out.push(ItemResult {
                item,
                ok: true,
                detail,
            }),
            Err(e) => out.push(failed(&item, format!("{e:#}"))),
        }
    }

    // 2. namespace.conf：建的时候最后写、删的时候最先写（下面的删除之前）
    let users: Vec<String> = env
        .sys
        .kiosk_accounts
        .keys()
        .filter(|id| has_account(id))
        .map(|id| kiosk::account_name(id))
        .collect();
    if let Err(e) = write_namespace(&env.paths.root, &users) {
        errs.push(format!("/{NAMESPACE_CONF}: {e:#}"));
    }

    // 3. 清单里没有了的：结束会话、userdel、清理，再删文件；删完才从状态里去掉
    let gone: Vec<(String, KioskAccountState)> = env
        .sys
        .kiosk_accounts
        .iter()
        .filter(|(id, _)| !has_account(id))
        .map(|(id, s)| (id.clone(), s.clone()))
        .collect();
    for (id, st) in gone {
        // an app that is no longer on the login screen keeps the files step 1 just wrote
        match remove(env, &mut round, &id, &st, apps.contains_key(&id)) {
            Ok(()) => {
                env.sys.kiosk_accounts.remove(&id);
            }
            Err(e) => out.push(failed(
                &format!("kiosk:{id}"),
                format!(
                    "delete locked app account {}: {e:#}",
                    kiosk::account_name(&id)
                ),
            )),
        }
    }
    // 状态这一轮没读出来时不扫：不在状态里的不等于不是我们的
    if env.sys.load_failed {
        log::warn!("system-state.json could not be read this round; not cleaning up kiosk directories and drop-ins missing from the state");
    } else if let Err(e) = sweep(env, &mut round, apps) {
        errs.push(format!("clean up unused directories and drop-ins: {e:#}"));
    }

    // 4. drop-in 变了（或上次没 reload 成功）才 daemon-reload；之后才拉起清理
    if round.units_changed {
        env.sys.kiosk_reload_pending = true;
    }
    if env.sys.kiosk_reload_pending {
        match run_ok(
            env.runner,
            Cmd::new("systemctl", &["daemon-reload"]).timeout(CMD_TIMEOUT),
        ) {
            Ok(_) => env.sys.kiosk_reload_pending = false,
            Err(e) => errs.push(format!("systemctl daemon-reload: {e:#}")),
        }
    }
    // 开机：断电时可能有人在锁定会话里，每个账号都清理一次（第一位进来的人拿到新的 tmpfs）
    if ctx.phase == Phase::Boot {
        for id in env.sys.kiosk_accounts.keys().filter(|id| has_account(id)) {
            round.kicks.insert(format!(
                "os-ephemeral-cleanup@{}.service",
                kiosk::account_name(id)
            ));
        }
    }
    for unit in &round.kicks {
        // --no-block：开机快速应用（os-agent-local）里也跑这一步，清理单元排在它之后
        match run_ok(
            env.runner,
            Cmd::new("systemctl", &["start", "--no-block", unit]).timeout(CMD_TIMEOUT),
        ) {
            Ok(_) => {
                if let Some(k) = round
                    .init
                    .get(unit)
                    .and_then(|id| env.sys.kiosk_accounts.get_mut(id))
                {
                    k.initialized = true;
                }
            }
            Err(e) => errs.push(format!("start {unit}: {e:#}")),
        }
    }

    // 图标下载失败的记录只留清单里还用着的地址
    let used: BTreeSet<&str> = apps.values().filter_map(|a| a.icon.as_deref()).collect();
    icon_failed.retain(|u| used.contains(u.as_str()));
    env.sys.kiosk_icon_failures = icon_failed;

    if !errs.is_empty() {
        out.push(failed(ITEM, errs.join("; ")));
    }
    out
}

/// `PUBLIC_DIR`（root 0755；`public_dir` 也强制 0755）。
fn kiosk_base(env: &Env) -> Result<OwnedFd> {
    let pubd = public_dir(env.paths)?;
    sub_dir(&pubd, "kiosk")
}

/// `dir` 里的子目录 `name`（必要时建出，不跟随链接），强制 0755。
fn sub_dir(dir: &OwnedFd, name: &str) -> Result<OwnedFd> {
    let d = safefs::open_dir_at(dir, Path::new(name), true)?;
    safefs::set_mode(&d, 0o755)?;
    Ok(d)
}

/// 建或更新一个应用。返回回报的 `detail`（图标用不上时写明）。
fn ensure(
    ctx: &ApplyContext,
    env: &mut Env,
    round: &mut Round,
    id: &str,
    app: &KioskApp,
    listed: bool,
    planned: &Planned,
) -> Result<Option<String>> {
    let r = env.runner;
    let user = kiosk::account_name(id);
    let existing = account(r, &user)?;
    let uid = match existing {
        Some((u, _)) if !KIOSK_UIDS.contains(&u) => bail!(
            "the existing {user} account has uid {u}, not in {}-{}; leaving it alone",
            KIOSK_UIDS.start(),
            KIOSK_UIDS.end()
        ),
        Some((u, _)) => u,
        None => uid_for(r, &env.sys.kiosk_accounts, id)?.ok_or_else(|| {
            anyhow!(
                "all uids in {}-{} are taken",
                KIOSK_UIDS.start(),
                KIOSK_UIDS.end()
            )
        })?,
    };

    let (dir, has_icon, detail) = write_files(ctx, round, id, app, planned)?;

    // AccountsService 的记录与模板（先于 useradd：accounts-daemon 看到新账号时就读得到）、drop-in
    let icon = has_icon.then(|| format!("/{PUBLIC_DIR}/{id}/{ICON_FILE}"));
    let keyfile = render_accounts(app, icon.as_deref(), listed);
    safefs::write_at(&dir, ACCOUNTS_TEMPLATE, keyfile.as_bytes(), 0o644)
        .context("write the AccountsService record template")?;
    let users = safefs::open_dir(&env.paths.root, Path::new(ACCOUNTS_DIR), true)?;
    safefs::write_at(&users, &user, keyfile.as_bytes(), 0o600)
        .with_context(|| format!("write /{ACCOUNTS_DIR}/{user}"))?;
    round.units_changed |= write_dropin(&env.paths.root, uid, &user)?;

    // 账号
    let acct = ephemeral::kiosk(id, uid, &app.name);
    let known = env.sys.kiosk_accounts.get(id).cloned();
    match existing {
        None => {
            // 先记下：useradd 失败或之后的步骤失败，下一轮仍知道这个 uid 归它、删的时候也找得到
            env.sys.kiosk_accounts.insert(
                id.to_string(),
                KioskAccountState {
                    uid,
                    name: app.name.clone(),
                    initialized: false,
                },
            );
            let uid_s = uid.to_string();
            run_ok(
                r,
                Cmd::new(
                    "useradd",
                    &[
                        "--uid",
                        &uid_s,
                        "--user-group",
                        "--no-create-home",
                        "--home-dir",
                        &acct.home.to_string_lossy(),
                        "--shell",
                        "/bin/bash",
                        "--comment",
                        &app.name,
                        &user,
                    ],
                )
                .timeout(CMD_TIMEOUT),
            )?;
        }
        Some(_)
            if known
                .as_ref()
                .is_none_or(|k| k.uid != uid || k.name != app.name) =>
        {
            // 改了名字，或状态里没有它（状态丢过）：GECOS 改成现在的名字，清理每次照它恢复。状态丢过的账号不知道建好
            // 没有，按没建好再做一次
            run_ok(
                r,
                Cmd::new("usermod", &["-c", &app.name, &user]).timeout(CMD_TIMEOUT),
            )?;
            env.sys.kiosk_accounts.insert(
                id.to_string(),
                KioskAccountState {
                    uid,
                    name: app.name.clone(),
                    initialized: known.is_some_and(|k| k.uid == uid && k.initialized),
                },
            );
        }
        Some(_) => {}
    }
    let initialized = env
        .sys
        .kiosk_accounts
        .get(id)
        .is_some_and(|k| k.initialized);
    if !initialized {
        // 口令清空（useradd 建的是锁着的 `!`）、第一份 tmpfs 由清理备好（登录策略的名单在 login 步骤里已写上它，单元
        // 认得）。拉起成功才在 run() 里记 initialized
        reset_password(r, &acct)?;
        let unit = acct.cleanup_unit();
        round.kicks.insert(unit.clone());
        round.init.insert(unit, id.to_string());
    }
    Ok(detail)
}

/// An app that is only in the app grid: its files as for any kiosk app (the launcher shows its icon, the window unit
/// binds its policy directory), and no AccountsService template, which only a kiosk account uses.
fn ensure_window(
    ctx: &ApplyContext,
    round: &mut Round,
    id: &str,
    app: &KioskApp,
    planned: &Planned,
) -> Result<Option<String>> {
    let (dir, _, detail) = write_files(ctx, round, id, app, planned)?;
    safefs::remove_at(&dir, ACCOUNTS_TEMPLATE)
        .context("remove the AccountsService record template")?;
    Ok(detail)
}

/// `PUBLIC_DIR/<id>`: the platform extension, `launch.json`, the Chrome policy and the icon. Returns the directory,
/// whether there is an icon, and what to report when there is none.
fn write_files(
    ctx: &ApplyContext,
    round: &mut Round,
    id: &str,
    app: &KioskApp,
    planned: &Planned,
) -> Result<(OwnedFd, bool, Option<String>)> {
    // 策略源与启动描述；平台扩展在它们之前（策略与起始页都指着它）
    let dir = sub_dir(&round.base, id)?;
    match &planned.platform {
        Some(p) => platform_ext::place(&dir, p).context("write the platform extension")?,
        None => platform_ext::unplace(&dir).context("remove the platform extension")?,
    }
    safefs::write_at(
        &dir,
        LAUNCH_FILE,
        &serde_json::to_vec_pretty(&planned.launch)?,
        0o644,
    )
    .context("write launch.json")?;
    // 每种应用都有（终审 I1）：namespace.init 把它拷进会话的托管策略目录
    let pd = sub_dir(&dir, POLICIES_DIR)?;
    safefs::write_at(
        &pd,
        POLICY_FILE,
        &serde_json::to_vec_pretty(&planned.policy)?,
        0o644,
    )
    .context("write the Chrome policy")?;
    let (has_icon, detail) = place_icon(ctx, &dir, app, &mut round.icons);
    Ok((dir, has_icon, detail))
}

/// 放好图标缓存 `icon`：返回有没有图标，以及用不上时给回报的话。用不上时删掉旧的缓存（用通用的头像）。
fn place_icon(
    ctx: &ApplyContext,
    dir: &OwnedFd,
    app: &KioskApp,
    icons: &mut Icons,
) -> (bool, Option<String>) {
    match try_icon(ctx, dir, app, icons) {
        Ok(has) => (has, None),
        Err(why) => {
            let _ = safefs::remove_at(dir, ICON_FILE);
            let _ = safefs::remove_at(dir, ICON_URL_FILE);
            (false, Some(format!("{why}; using the generic avatar")))
        }
    }
}

fn try_icon(
    ctx: &ApplyContext,
    dir: &OwnedFd,
    app: &KioskApp,
    icons: &mut Icons,
) -> Result<bool, String> {
    let fs_err = |e: anyhow::Error| format!("write icon: {e:#}");
    let Some(src) = app.icon.as_deref() else {
        safefs::remove_at(dir, ICON_FILE).map_err(fs_err)?;
        safefs::remove_at(dir, ICON_URL_FILE).map_err(fs_err)?;
        return Ok(false);
    };
    if src.starts_with("files/") {
        let bytes = desktop::read_bundle_file(ctx.bundle_dir, src)
            .map_err(|e| format!("cannot read icon {src} from the bundle: {e:#}"))?;
        if let Some(p) = desktop::icon_problem(&bytes) {
            return Err(p);
        }
        safefs::write_at(dir, ICON_FILE, &bytes, 0o644).map_err(fs_err)?;
        safefs::remove_at(dir, ICON_URL_FILE).map_err(fs_err)?;
        return Ok(true);
    }
    if !src.starts_with("https://") {
        return Err(format!(
            "icon {src} is neither in the bundle nor an https link"
        ));
    }
    let cached = safefs::read_at(dir, ICON_URL_FILE).ok().flatten();
    if cached.as_deref() == Some(src.as_bytes())
        && matches!(safefs::open_file_at(dir, ICON_FILE), Ok(Some(_)))
    {
        return Ok(true);
    }
    if ctx.phase != Phase::Full {
        return Err("icon not downloaded yet (the quick apply at boot does not download)".into());
    }
    if icons.failed.contains(src) {
        return Err(
            "icon download failed last time; will retry when the icon address changes".into(),
        );
    }
    if ctx.superseded.load(std::sync::atomic::Ordering::SeqCst) {
        return Err("a newer apply request is pending; not downloading icons this round".into());
    }
    let left = icons.deadline.saturating_duration_since(Instant::now());
    if left < Duration::from_secs(1) {
        return Err(
            "icon download time for this round is used up; will download next round".into(),
        );
    }
    match desktop::download_icon(src, left) {
        Err(e) => {
            if e.downcast_ref::<Definitive>().is_some() {
                icons.failed.insert(src.to_string());
            }
            Err(format!("icon download failed: {e:#}"))
        }
        Ok(bytes) => {
            if let Some(p) = desktop::icon_problem(&bytes) {
                icons.failed.insert(src.to_string());
                return Err(p);
            }
            safefs::write_at(dir, ICON_FILE, &bytes, 0o644).map_err(fs_err)?;
            safefs::write_at(dir, ICON_URL_FILE, src.as_bytes(), 0o644).map_err(fs_err)?;
            Ok(true)
        }
    }
}

/// `user@<uid>.service.d/50-os-kiosk.conf`；内容变了返回 `true`。
fn write_dropin(root: &Path, uid: u32, user: &str) -> Result<bool> {
    let units = safefs::open_dir(root, Path::new(UNIT_DIR), true)?;
    let d = sub_dir(&units, &format!("user@{uid}.service.d"))?;
    safefs::write_at(&d, DROPIN_FILE, render_dropin(user).as_bytes(), 0o644)
        .with_context(|| format!("write user@{uid}.service.d/{DROPIN_FILE}"))
}

/// 删掉 `user@<uid>.service.d` 里我们的 drop-in（目录空了一并删）；原来有它返回 `true`。
fn remove_dropin(root: &Path, uid: u32) -> Result<bool> {
    let units = match safefs::open_dir(root, Path::new(UNIT_DIR), false) {
        Ok(d) => d,
        Err(e) if is_not_found(&e) => return Ok(false),
        Err(e) => return Err(e),
    };
    let name = format!("user@{uid}.service.d");
    let Some(d) = safefs::open_child_dir(&units, &name)? else {
        return Ok(false);
    };
    let had = safefs::open_file_at(&d, DROPIN_FILE)?.is_some();
    safefs::remove_at(&d, DROPIN_FILE)?;
    if safefs::list_at(&d)?.is_empty() {
        safefs::remove_tree_at(&units, &name)?;
    }
    Ok(had)
}

/// 写 [`NAMESPACE_CONF`]；名单为空时删掉。
fn write_namespace(root: &Path, users: &[String]) -> Result<()> {
    let p = Path::new(NAMESPACE_CONF);
    let (Some(dir), Some(name)) = (p.parent(), p.file_name().and_then(|n| n.to_str())) else {
        bail!("not a normalized path");
    };
    if users.is_empty() {
        return match safefs::open_dir(root, dir, false) {
            Ok(d) => safefs::remove_at(&d, name),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(e) => Err(e),
        };
    }
    let d = safefs::open_dir(root, dir, true)?;
    safefs::write_at(&d, name, render_namespace(users).as_bytes(), 0o644)?;
    Ok(())
}

/// 删掉清单里没有了的应用 `id`（账号 `kiosk-<id>`、uid 与名字取自状态）。顺序见模块文档：会话结束、slice 停下之后才
/// userdel 与清理，清理在本进程里跑（登录策略已经没有它，`ephemeral-cleanup` 单元不认）。
fn remove(
    env: &mut Env,
    round: &mut Round,
    id: &str,
    st: &KioskAccountState,
    keep_files: bool,
) -> Result<()> {
    let r = env.runner;
    let user = kiosk::account_name(id);
    let acct = ephemeral::kiosk(id, st.uid, &st.name);
    let procs = SystemdProcs {
        runner: r,
        timeout: CMD_TIMEOUT,
    };
    let eenv = EphemeralEnv {
        runner: r,
        procs: &procs,
        root: &env.paths.root,
        uid: acct.uid,
        mounts: &ProcMounts,
        acct: &acct,
    };
    // linger 文件 userdel 不删，留着 user manager 就停不下（同访客，复审 I2）
    remove_named(&eenv, LINGER_DIR, &user)?;
    // 没登录时 terminate-user 退出码非 0：不算错，下面等 slice 停下才是判据
    let _ = r.run(&Cmd::new("loginctl", &["terminate-user", &user]).timeout(CMD_TIMEOUT));
    wait_slice_gone(&eenv)?;
    match account(r, &user)? {
        Some((u, _)) if u != st.uid => {
            bail!(
                "the {user} account has uid {u}, not the recorded {}; not deleting it",
                st.uid
            )
        }
        Some(_) => {
            run_ok(r, Cmd::new("userdel", &[&user]).timeout(CMD_TIMEOUT))?;
        }
        None => {}
    }
    // 账号已不在：清理只卸掉家目录、清 /tmp 等处属于这个 uid 的东西、删按名字留下的与标记，不挂、不写标记
    cleanup(&eenv).context("cleanup")?;
    remove_named(&eenv, ACCOUNTS_DIR, &user)?;
    round.units_changed |= remove_dropin(&env.paths.root, st.uid)?;
    if !keep_files {
        safefs::remove_tree_at(&round.base, id)?;
        platform_ext::remove_keys_except(&env.paths.var_dir, &|k| k != id)?;
    }
    Ok(())
}

/// 不在状态里的 `PUBLIC_DIR/<id>` 与 1900–1989 的 drop-in（状态丢过、或写到一半失败）：删掉。
fn sweep(env: &mut Env, round: &mut Round, apps: &BTreeMap<String, KioskApp>) -> Result<()> {
    let keep: &BTreeMap<String, KioskAccountState> = &env.sys.kiosk_accounts;
    // an app without a login-screen session has files and no account
    let used = |id: &str| {
        keep.contains_key(id) || apps.get(id).is_some_and(|a| !policy::on_login_screen(a))
    };
    for name in safefs::list_at(&round.base)? {
        if !used(&name) {
            safefs::remove_tree_at(&round.base, &name)?;
        }
    }
    platform_ext::remove_keys_except(&env.paths.var_dir, &|k| used(k))?;
    let uids: BTreeSet<u32> = keep.values().map(|s| s.uid).collect();
    let units = match safefs::open_dir(&env.paths.root, Path::new(UNIT_DIR), false) {
        Ok(d) => d,
        Err(e) if is_not_found(&e) => return Ok(()),
        Err(e) => return Err(e),
    };
    for name in safefs::list_at(&units)? {
        let Some(uid) = name
            .strip_prefix("user@")
            .and_then(|s| s.strip_suffix(".service.d"))
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if KIOSK_UIDS.contains(&uid) && !uids.contains(&uid) {
            round.units_changed |= remove_dropin(&env.paths.root, uid)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
