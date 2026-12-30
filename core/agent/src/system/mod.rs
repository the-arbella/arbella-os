//! `SystemApplier`：真正改系统的那一层。由一串步骤（[`Step`]）组成，按顺序跑：
//!
//! - 每一步返回自己的结果；失败只是一条失败的结果，其余步骤照跑。不靠 `catch_unwind`
//!   （`panic = "abort"`）：步骤自己不得 panic，进程因 bug 退出由 `Restart=on-failure` 拉起。
//! - `Phase::Boot` (`apply-local`, before GDM) and `Phase::Quick` (a school whose user layer is not on disk yet, ahead
//!   of its full round) run only the `fast` steps.
//! - 每一步之前看 `superseded`：应用任务收到了更新的请求就停下，由应用任务从第一步重来
//!   （Ruling 17）。`quiet` (the exam quiet started) stops it the same way.
//! - 步骤之间共享的持久状态是 [`SysState`]，每次应用读写各一次；后台任务的状态各存各的文件。
//!
//! 写系统文件一律经 [`crate::safefs`]；每个写入的目录都列在 [`WRITE_ROOTS`] 里，
//! 其中 `/etc` 下的由测试与镜像的 `/etc` 策略表交叉核对。

pub mod banner;
pub mod branding;
pub mod chrome_policy;
pub mod desktop;
pub mod ephemeral;
pub mod exec_block;
pub mod flatpak;
pub mod guest;
pub mod home_tidy;
pub mod kiosk;
pub mod locale;
pub mod login;
pub mod printing;
pub mod sessions;
pub mod text;
pub mod update_channel;
pub mod wifi;

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::Result;
use bundle::{Descriptor, ItemResult};
use serde::{Deserialize, Serialize};

use crate::apply::{Applier, ApplyContext, Phase};
use crate::runner::Runner;
use crate::safefs;
use crate::user_layer::render;

/// `SystemApplier` 会写入的每个目录。4b 各任务往这里追加。
pub const WRITE_ROOTS: &[&str] = &[
    "/etc/sysupdate.d",
    "/etc/authd/oidc/broker.conf.d",
    // the broker's expected-org file (login.rs EXPECTED_ORG_FILE)
    "/etc/authd/oidc",
    "/etc/authd/brokers.d",
    "/var/lib/os-system",
    "/var/lib/os-public",
    "/etc/dconf/db/arbella-os.d",
    "/etc/dconf/db/arbella-os.d/locks",
    // The user layer (format 3): the switched-in session database `os-session` (the per-config keyfiles and
    // compiled databases live root-only in /var/lib/os-system/user-layer), and the first layout's leftovers it
    // removes.
    "/etc/dconf/db",
    // The user layer's dconf profile `user` (format 3 only), over the image's /usr/share/dconf/profile/user.
    "/etc/dconf/profile",
    "/etc/opt/chrome/policies/managed",
    // The user layer's staging copies of the managed policy (`.os-staging/`, root 0700): on the file system
    // of `managed/` so the switch is a rename, but never inside it (Chrome reads every file of `managed/`).
    "/etc/opt/chrome/policies",
    "/var/lib/os-public/xdg",
    "/etc/NetworkManager/system-connections",
    "/etc/netplan",
    "/etc/sane.d/airscan.d",
    "/etc/dconf/db/gdm.d",
    "/var/lib/os-public/login-scripts",
    // The user layer's per user config session files (xdg dir, login scripts, session mode).
    "/var/lib/os-public/user-layer",
    // School name and logo for the login screen and quick settings (branding.json, logo.png).
    "/var/lib/os-public/branding",
    // 锁定应用（计划 9 Task 5）：启动描述与策略源、AccountsService 的记录、pam_namespace 的配置、user@<uid> 的 drop-in
    "/var/lib/os-public/kiosk",
    "/var/lib/AccountsService/users",
    "/etc/security/namespace.d",
    "/etc/systemd/system",
];

const SYS_STATE: &str = "system-state.json";

#[derive(Debug, Clone)]
pub struct SysPaths {
    /// 系统根；测试里指向临时目录。
    pub root: PathBuf,
    /// `SystemApplier` 自己的状态（0700）。
    pub var_dir: PathBuf,
    /// 用户会话要读到的东西（xdg 覆盖、导出的 login 脚本），root 0755；不放秘密。
    pub public_dir: PathBuf,
    /// agent 的状态目录。
    pub state_dir: PathBuf,
}

impl Default for SysPaths {
    fn default() -> Self {
        SysPaths {
            root: "/".into(),
            var_dir: "/var/lib/os-system".into(),
            public_dir: "/var/lib/os-public".into(),
            state_dir: "/var/lib/arbella-os".into(),
        }
    }
}

/// 存在 `<var_dir>/system-state.json`（0600），只由 `SystemApplier` 读写。后续任务各自加
/// `#[serde(default)]` 字段。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysState {
    /// `/etc/sysupdate.d/` 里有我们写的通道覆盖。
    #[serde(default)]
    pub channel_override: bool,
    /// broker 配置变了而 authd 还没重启成功（`login` 步骤下一轮内容没变也再重启）。
    #[serde(default)]
    pub broker_restart_pending: bool,
    /// dconf 的 keyfile 变了而 `dconf update` 还没成功（`desktop` 步骤下一轮内容没变也再编译）。
    #[serde(default)]
    pub dconf_update_pending: bool,
    /// 下载失败过的网页应用图标地址（`desktop` 步骤）；网页应用清单变了（`key` 对不上）就清掉重试。
    #[serde(default)]
    pub icon_failures: IconFailures,
    /// `wifi` 步骤写下的连接文件名（`arbella-os-*.nmconnection`，只记文件名，不记 SSID 或 PSK）。
    #[serde(default)]
    pub wifi: std::collections::BTreeSet<String>,
    /// `wifi` 步骤写过的连接的 UUID（累积）：清单里去掉的网络被 NM 搬进 netplan 时，凭它找到 `90-NM-<uuid>.yaml` 删掉。
    /// 一个不在清单里的 UUID 只在确认 netplan 里已没有它的 yaml 之后才去掉；删不掉或目录读不了就一直记着、每轮再试。
    #[serde(default)]
    pub wifi_uuids: std::collections::BTreeSet<String>,
    /// 连接文件变了而 `nmcli connection reload` 还没成功（`wifi` 步骤下一轮内容没变也再 reload）。
    #[serde(default)]
    pub wifi_reload_pending: bool,
    /// `printers` 步骤的队列：队列名（打印机名称整理后，见 `checks::printer_queue`）→ 设备 URI。**归属只看这里**：只删、只改这里
    /// 记着的队列，本机已有的同名队列不动。每台在跑 `lpadmin -p` 之前先记下（`lpadmin` 带 `-E` 时队列在取打印机能力之前就建了，
    /// 失败或超时会留下半个队列）；失败也留着，下一轮重试，清单里去掉了就删。
    #[serde(default)]
    pub printers: std::collections::BTreeMap<String, String>,
    /// `scanners` 步骤上次写进 `airscan.d/arbella-os.conf` 的扫描仪：名称 → URI。清单里某一项改坏了，照这里保留它原来那一行。
    #[serde(default)]
    pub scanners: std::collections::BTreeMap<String, String>,
    /// `kiosk` 步骤建过的锁定应用账号：id → uid 与名字（[`kiosk::KioskAccountState`]）。应用从清单里删掉时凭它结束会话、
    /// 清理、删账号；在 `useradd` 之前就记下，删完才去掉。
    #[serde(default)]
    pub kiosk_accounts: std::collections::BTreeMap<String, kiosk::KioskAccountState>,
    /// kiosk 账号的 drop-in 变了而 `systemctl daemon-reload` 还没成功（`kiosk` 步骤下一轮内容没变也再 reload）。
    #[serde(default)]
    pub kiosk_reload_pending: bool,
    /// The GDM branding snippet changed and `dconf update` has not succeeded yet (the `branding` step
    /// runs it again next time even when the content is unchanged).
    #[serde(default)]
    pub branding_dconf_pending: bool,
    /// 下载失败过、换一轮也不会好的锁定应用图标地址；清单里不再用的地址去掉。
    #[serde(default)]
    pub kiosk_icon_failures: std::collections::BTreeSet<String>,
    /// 这一轮 `system-state.json` 读失败、用的是默认值（不存盘）：上面的记录可能丢了，
    /// 步骤按「可能有未完成的事」处理（例如 `login` 在 broker 配置存在时再重启一次）。
    #[serde(skip)]
    pub load_failed: bool,
}

/// 见 [`SysState::icon_failures`]。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IconFailures {
    /// 网页应用清单（序列化后）的 `slug`。
    pub key: String,
    pub urls: std::collections::BTreeSet<String>,
}

impl SysState {
    /// 不存在为默认值；解析不了也退回默认值（记日志），不挡应用。
    pub fn load(paths: &SysPaths) -> Result<SysState> {
        let dir = var_dir(paths)?;
        Ok(match safefs::read_at(&dir, SYS_STATE)? {
            None => SysState::default(),
            Some(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
                log::error!("failed to parse {SYS_STATE} ({e}); rebuilding from defaults");
                SysState::default()
            }),
        })
    }

    /// 给别的进程只读地看一眼：目录或文件不存在为 `None`（没有种子的机器），不建目录、不改权限。
    pub fn peek(paths: &SysPaths) -> Result<Option<SysState>> {
        let dir = match safefs::open_abs_dir(&paths.var_dir, false) {
            Ok(d) => d,
            Err(e) if crate::apply::is_not_found(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        match safefs::read_at(&dir, SYS_STATE)? {
            None => Ok(None),
            Some(b) => Ok(Some(serde_json::from_slice(&b)?)),
        }
    }

    pub fn save(&self, paths: &SysPaths) -> Result<()> {
        let dir = var_dir(paths)?;
        safefs::write_at(&dir, SYS_STATE, &serde_json::to_vec_pretty(self)?, 0o600)?;
        Ok(())
    }
}

/// 打开（必要时建出）`var_dir`，并收紧到 0700。
pub(crate) fn var_dir(paths: &SysPaths) -> Result<std::os::fd::OwnedFd> {
    let dir = safefs::open_abs_dir(&paths.var_dir, true)?;
    safefs::set_mode(&dir, 0o700)?;
    Ok(dir)
}

/// 打开（必要时建出）`public_dir`，并强制 0755：用户会话要读得到（Ruling 7、9），与收紧到 0700 的
/// [`var_dir`] 分开。里面只放所有用户本来就该读到的东西。
pub fn public_dir(paths: &SysPaths) -> Result<std::os::fd::OwnedFd> {
    let dir = safefs::open_abs_dir(&paths.public_dir, true)?;
    safefs::set_mode(&dir, 0o755)?;
    Ok(dir)
}

pub struct Env<'a> {
    pub paths: &'a SysPaths,
    pub runner: &'a dyn Runner,
    pub sys: &'a mut SysState,
}

pub type StepFn = fn(&ApplyContext, &mut Env) -> Vec<ItemResult>;
/// What a step does on a free computer (no settings): it gets the platform descriptor.
pub type FreeFn = fn(&Descriptor, &mut Env) -> Vec<ItemResult>;

/// 一个系统步骤。**每一步都必须是声明式、可重复执行的（幂等）**：被更新的请求打断的一轮
/// 会从第一步重来，定期重应用与失败重试也会把同一份设置再跑一遍；步骤要按「期望的状态」
/// 收敛，而不是「再做一次某个动作」。
pub struct Step {
    pub name: &'static str,
    /// 开机在 GDM 之前（`Phase::Boot`）也跑。
    pub fast: bool,
    pub run: StepFn,
    /// What to run on a free computer; `None`: nothing.
    pub free: Option<FreeFn>,
}

/// 全部步骤，按顺序。
pub fn steps() -> Vec<Step> {
    vec![
        login::step(),
        // After login: the school name and logo for the login screen (fast: no network).
        branding::step(),
        locale::timezone_step(),
        locale::locale_step(),
        guest::step(),
        // 锁定应用的账号：排在 guest 之后（设计 §4.1），在 login 之后（登录策略的名单先写好，清理单元才认得新账号）
        kiosk::step(),
        desktop::step(),
        // Format 3: every reachable user config pre-rendered; runs the round's one `dconf update` (after desktop).
        crate::user_layer::render::step(),
        update_channel::step(),
        // login 脚本导出到用户读得到的地方（Task 18）；快，开机在 GDM 之前也跑
        crate::login_queue::step(),
        wifi::step(),
        printing::scanners_step(),
        // 最后：每台打印机要连上它取能力，最慢。
        printing::printers_step(),
    ]
}

pub struct SystemApplier {
    paths: SysPaths,
    runner: Arc<dyn Runner>,
    steps: Vec<Step>,
}

impl SystemApplier {
    pub fn new(paths: SysPaths, runner: Arc<dyn Runner>) -> Self {
        Self::with_steps(paths, runner, steps())
    }

    /// 测试用：换一串步骤。
    pub fn with_steps(paths: SysPaths, runner: Arc<dyn Runner>, steps: Vec<Step>) -> Self {
        SystemApplier {
            paths,
            runner,
            steps,
        }
    }

    /// 读一次 `SysState`、按顺序跑 `run`（返回 `None` 的步骤跳过）、写一次。
    /// `stop` 在每一步之前看，成立就停下。
    fn run_steps(
        &self,
        phase: Phase,
        stop: &dyn Fn() -> bool,
        mut run: impl FnMut(&Step, &mut Env) -> Option<Vec<ItemResult>>,
    ) -> Vec<ItemResult> {
        let mut out = Vec::new();
        let (mut sys, loaded) = match SysState::load(&self.paths) {
            Ok(s) => (s, true),
            Err(e) => {
                out.push(failed(
                    "system:state",
                    format!("failed to read {SYS_STATE}: {e:#}"),
                ));
                (
                    SysState {
                        load_failed: true,
                        ..SysState::default()
                    },
                    false,
                )
            }
        };
        let before = sys.clone();
        for step in &self.steps {
            if phase != Phase::Full && !step.fast {
                continue;
            }
            if stop() {
                log::info!(
                    "a newer apply request is pending; stopping before {}",
                    step.name
                );
                break;
            }
            let mut env = Env {
                paths: &self.paths,
                runner: self.runner.as_ref(),
                sys: &mut sys,
            };
            if let Some(r) = run(step, &mut env) {
                out.extend(r);
            }
        }
        // 读失败时不写：免得用默认值盖掉一份只是暂时读不到的状态。
        if loaded && sys != before {
            if let Err(e) = sys.save(&self.paths) {
                out.push(failed(
                    "system:state",
                    format!("failed to save {SYS_STATE}: {e:#}"),
                ));
            }
        }
        out
    }
}

impl Applier for SystemApplier {
    fn apply(&self, ctx: &ApplyContext) -> Vec<ItemResult> {
        // The user layer on disk is not this school's (just joined): the fast steps first, so that a sign-in does not
        // wait for downloads and printers. The full round below does them again and reports.
        if ctx.phase == Phase::Full && !render::index_is_of(&self.paths, &ctx.settings.school.id) {
            self.run_phase(&ApplyContext {
                phase: Phase::Quick,
                ..*ctx
            });
        }
        self.run_phase(ctx)
    }

    fn apply_free(&self, descriptor: &Descriptor, phase: Phase) -> Vec<ItemResult> {
        self.run_steps(phase, &|| false, |step, env| {
            step.free.map(|f| f(descriptor, env))
        })
    }
}

impl SystemApplier {
    /// The steps of `ctx.phase`, once.
    fn run_phase(&self, ctx: &ApplyContext) -> Vec<ItemResult> {
        // Checked between steps only. Known limit: a step already running when the quiet starts (printers, desktop
        // downloads, kiosk) checks only `superseded` inside and finishes.
        self.run_steps(
            ctx.phase,
            &|| ctx.superseded.load(Ordering::SeqCst) || ctx.quiet.load(Ordering::SeqCst),
            |step, env| Some((step.run)(ctx, env)),
        )
    }
}

/// Leftovers of settings that are no longer in force and could not be removed: how many, in the item `item`. They may be
/// of the school selected before, so the report does not name them; the computer's log does.
#[derive(Default)]
pub(crate) struct Leftovers(usize);

impl Leftovers {
    pub(crate) fn add(&mut self, what: &str) {
        log::warn!("not removed: {what}");
        self.0 += 1;
    }

    pub(crate) fn report(self, item: &str) -> Option<ItemResult> {
        let detail = format!(
            "{} no longer in the settings could not be removed; the computer's log names them",
            self.0
        );
        (self.0 > 0).then(|| failed(item, detail))
    }
}

pub(crate) fn failed(item: &str, detail: String) -> ItemResult {
    ItemResult {
        item: item.into(),
        ok: false,
        detail: Some(detail),
    }
}

pub(crate) fn ok(item: &str) -> ItemResult {
    ItemResult {
        item: item.into(),
        ok: true,
        detail: None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::runner::{Cmd, FakeRunner};
    use crate::user_layer::render::tests::{of_other_school, seed_index};
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    pub(crate) fn paths(root: &Path) -> SysPaths {
        SysPaths {
            root: root.to_path_buf(),
            var_dir: root.join("var/lib/os-system"),
            public_dir: root.join("var/lib/os-public"),
            state_dir: root.join("var/lib/arbella-os"),
        }
    }

    pub(crate) fn tmp_root() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("var/lib")).unwrap();
        d
    }

    /// Hands an [`ApplyContext`] of `fx` (in `phase`, in an empty package directory) to `f`.
    pub(crate) fn with_ctx<R>(
        fx: &crate::testutil::Fixture,
        phase: Phase,
        f: impl FnOnce(&ApplyContext) -> R,
    ) -> R {
        let dir = tempfile::tempdir().unwrap();
        f(&fx.ctx_in(dir.path(), phase))
    }

    fn call(env: &mut Env, what: &str) {
        env.runner.run(&Cmd::new(what, &[])).unwrap();
    }

    fn fast_step(_: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
        call(env, "fast");
        vec![ok("system:fast")]
    }

    fn slow_step(_: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
        call(env, "slow");
        vec![ok("system:slow")]
    }

    fn failing_step(_: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
        call(env, "failing");
        vec![failed("system:failing", "坏了".into())]
    }

    fn superseding_step(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
        call(env, "first");
        ctx.superseded.store(true, Ordering::SeqCst);
        vec![ok("system:first")]
    }

    fn step(name: &'static str, fast: bool, run: StepFn) -> Step {
        Step {
            name,
            fast,
            run,
            free: None,
        }
    }

    fn applier(root: &Path, steps: Vec<Step>) -> (SystemApplier, Arc<FakeRunner>) {
        let r = Arc::new(FakeRunner::new());
        (SystemApplier::with_steps(paths(root), r.clone(), steps), r)
    }

    #[test]
    fn boot_phase_runs_only_fast_steps() {
        let root = tmp_root();
        let (a, r) = applier(
            root.path(),
            vec![
                step("slow", false, slow_step),
                step("fast", true, fast_step),
            ],
        );
        let fx = crate::testutil::Fixture::new("");
        seed_index(&paths(root.path()), &fx);
        let out = with_ctx(&fx, Phase::Boot, |c| a.apply(c));
        assert_eq!(r.calls(), vec!["fast"]);
        assert_eq!(out, vec![ok("system:fast")]);
        let out = with_ctx(&fx, Phase::Full, |c| a.apply(c));
        assert_eq!(r.calls(), vec!["fast", "slow", "fast"]);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn failing_step_is_reported_and_others_run() {
        let root = tmp_root();
        let (a, r) = applier(
            root.path(),
            vec![
                step("failing", true, failing_step),
                step("slow", false, slow_step),
            ],
        );
        let fx = crate::testutil::Fixture::new("");
        seed_index(&paths(root.path()), &fx);
        let out = with_ctx(&fx, Phase::Full, |c| a.apply(c));
        assert_eq!(r.calls(), vec!["failing", "slow"]);
        assert_eq!(
            out,
            vec![failed("system:failing", "坏了".into()), ok("system:slow")]
        );
    }

    #[test]
    fn superseded_stops_between_steps() {
        let root = tmp_root();
        let (a, r) = applier(
            root.path(),
            vec![
                step("first", true, superseding_step),
                step("slow", false, slow_step),
            ],
        );
        let fx = crate::testutil::Fixture::new("");
        seed_index(&paths(root.path()), &fx);
        let out = with_ctx(&fx, Phase::Full, |c| a.apply(c));
        assert_eq!(r.calls(), vec!["first"], "第二步不该跑");
        assert_eq!(out, vec![ok("system:first")]);
    }

    fn slow_phase(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
        call(env, &format!("slow {:?}", ctx.phase));
        vec![ok("system:slow")]
    }

    fn fast_phase(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
        call(env, &format!("fast {:?}", ctx.phase));
        vec![ok(&format!("system:fast {:?}", ctx.phase))]
    }

    /// The calls and results of one apply of `fx` in `phase`, the slow step first.
    fn phases_of(
        root: &Path,
        fx: &crate::testutil::Fixture,
        phase: Phase,
    ) -> (Vec<String>, Vec<ItemResult>) {
        let (a, r) = applier(
            root,
            vec![
                step("slow", false, slow_phase),
                step("fast", true, fast_phase),
            ],
        );
        let out = with_ctx(fx, phase, |c| a.apply(c));
        (r.calls(), out)
    }

    /// A school whose user layer is not on disk yet: the fast steps run ahead of the round, so that a sign-in does not
    /// wait for downloads and printers. The report is the full round's alone.
    #[test]
    fn a_new_schools_fast_steps_run_ahead_of_the_full_round() {
        let fx = crate::testutil::Fixture::new("");
        let quick_then_full = (
            vec![
                "fast Quick".to_string(),
                "slow Full".into(),
                "fast Full".into(),
            ],
            vec![ok("system:slow"), ok("system:fast Full")],
        );
        // no index: a first join, or a join after a removal
        let root = tmp_root();
        assert_eq!(phases_of(root.path(), &fx, Phase::Full), quick_then_full);
        // the index of another school
        seed_index(
            &paths(root.path()),
            &of_other_school(crate::testutil::Fixture::new("")),
        );
        assert_eq!(phases_of(root.path(), &fx, Phase::Full), quick_then_full);
        // its own: one round
        seed_index(&paths(root.path()), &fx);
        assert_eq!(
            phases_of(root.path(), &fx, Phase::Full).0,
            vec!["slow Full", "fast Full"]
        );
    }

    /// At boot the fast steps run once, whatever is on disk.
    #[test]
    fn the_boot_round_is_not_doubled() {
        let root = tmp_root();
        let fx = crate::testutil::Fixture::new("");
        assert_eq!(
            phases_of(root.path(), &fx, Phase::Boot).0,
            vec!["fast Boot"]
        );
    }

    #[test]
    fn a_newer_request_during_the_quick_round_skips_the_full_one() {
        let root = tmp_root();
        let (a, r) = applier(
            root.path(),
            vec![
                step("slow", false, slow_step),
                step("first", true, superseding_step),
            ],
        );
        let fx = crate::testutil::Fixture::new("");
        with_ctx(&fx, Phase::Full, |c| a.apply(c));
        assert_eq!(r.calls(), vec!["first"]);
    }

    /// The sign-in policy says "joined" before the index does: a sign-in waits on both.
    #[test]
    fn login_comes_before_the_user_layer() {
        let names: Vec<_> = steps().iter().map(|s| s.name).collect();
        let at = |n: &str| names.iter().position(|x| *x == n).unwrap();
        assert!(at("login") < at("user-layer"), "{names:?}");
    }

    #[test]
    fn free_runs_only_steps_that_have_it() {
        fn nb(_: &Descriptor, env: &mut Env) -> Vec<ItemResult> {
            call(env, "nb");
            vec![]
        }
        let root = tmp_root();
        let (a, r) = applier(
            root.path(),
            vec![
                step("slow", false, slow_step),
                Step {
                    name: "nb",
                    fast: true,
                    run: fast_step,
                    free: Some(nb),
                },
            ],
        );
        a.apply_free(&crate::testutil::descriptor(), Phase::Boot);
        assert_eq!(r.calls(), vec!["nb"]);
    }

    /// 用户会话要读的东西（xdg 覆盖、login 脚本）放 `public_dir`：它是 0755，`var_dir` 仍是 0700。
    #[test]
    fn public_dir_is_0755_and_var_dir_stays_0700() {
        let root = tmp_root();
        let p = paths(root.path());
        let mode = |q: &Path| std::fs::metadata(q).unwrap().permissions().mode() & 0o7777;
        // 不存在时建出来；已有但被收紧成 0700（或被放宽）的，强制回 0755。
        let _ = public_dir(&p).unwrap();
        assert_eq!(mode(&p.public_dir), 0o755);
        std::fs::set_permissions(&p.public_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = public_dir(&p).unwrap();
        assert_eq!(mode(&p.public_dir), 0o755);
        std::fs::set_permissions(&p.public_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let _ = public_dir(&p).unwrap();
        assert_eq!(mode(&p.public_dir), 0o755);
        // 两个目录互不影响：先后打开都不改对方的模式。
        let _ = var_dir(&p).unwrap();
        let _ = public_dir(&p).unwrap();
        assert_eq!(mode(&p.var_dir), 0o700);
        assert_eq!(mode(&p.public_dir), 0o755);
        assert_ne!(p.public_dir, p.var_dir);
        assert_eq!(
            SysPaths::default().public_dir,
            PathBuf::from("/var/lib/os-public")
        );
    }

    #[test]
    fn sys_state_roundtrips_and_is_0600() {
        let root = tmp_root();
        let p = paths(root.path());
        assert_eq!(SysState::load(&p).unwrap(), SysState::default());
        let s = SysState {
            channel_override: true,
            broker_restart_pending: true,
            ..SysState::default()
        };
        s.save(&p).unwrap();
        assert_eq!(SysState::load(&p).unwrap(), s);
        let mode = |q: &Path| std::fs::metadata(q).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&p.var_dir.join(SYS_STATE)), 0o600);
        assert_eq!(mode(&p.var_dir), 0o700);
        // 损坏的文件：退回默认值，不挡应用。
        std::fs::write(p.var_dir.join(SYS_STATE), b"{garbage").unwrap();
        assert_eq!(SysState::load(&p).unwrap(), SysState::default());
    }

    /// Ruling 3：`SystemApplier` 写入的每个 /etc 目录，它自己或某个祖先在策略表里是 dir 或 copy，
    /// 而且从 /etc 到它的每一级都不是默认的 L（每一级都在表里，或在某个 copy 之下）。
    #[test]
    fn write_roots_are_covered_by_etc_policy() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../image/etc-policy.conf"
        ))
        .unwrap();
        let mut dirs = BTreeSet::new();
        let mut copies = BTreeSet::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (kind, path) = line.split_once(char::is_whitespace).unwrap();
            match kind {
                "dir" => dirs.insert(path.trim().to_string()),
                "refresh" => dirs.insert(path.trim().to_string()),
                "copy" => copies.insert(path.trim().to_string()),
                other => panic!("策略表里有未知的类别 {other}"),
            };
        }
        let under_copy = |p: &Path| p.ancestors().any(|a| copies.contains(a.to_str().unwrap()));
        let mut checked = 0;
        for root in WRITE_ROOTS.iter().filter(|r| r.starts_with("/etc/")) {
            let p = Path::new(root);
            let levels: Vec<&Path> = p
                .ancestors()
                .take_while(|a| *a != Path::new("/etc"))
                .collect();
            for level in levels {
                let s = level.to_str().unwrap();
                assert!(
                    dirs.contains(s) || copies.contains(s) || under_copy(level),
                    "{root}：{s} 在策略表里不是 dir 或 copy，会是指向 factory 的链接（L），写不进去"
                );
            }
            checked += 1;
        }
        assert!(checked > 0);
    }
}
