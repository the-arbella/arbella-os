//! The main loop of a joined computer: fetch the school's settings (`GET settings?after=<stored version>`,
//! [`crate::sync`]) → store → hand to the apply task → report (`POST status`). Failures back off; a refused envelope
//! is remembered and not looked at again.
//!
//! A free computer has no school: it applies the free settings ([`Applier::apply_free`]) and fetches, reports and
//! subscribes to nothing. It joins at sign-in ([`crate::join`], in pam-session, before the session opens). Every
//! wake reads the school index again ([`Agent::take_schools`]): a join, a `select` or a removal in another process
//! changes the selected school, whose stored settings are then applied without the network.
//!
//! No polling (MQTT push plan, spec §6.1–6.2). Settings are fetched at startup (retried with the backoff until one
//! fetch succeeds), on a doorbell for a version above the stored one or a (re)connect of the MQTT task
//! ([`crate::push`], started behind the same gate as the first report), on a wake (SIGUSR1) and when someone logs in.
//! A `401` (the computer was removed) keeps the settings and the school: the computer stays joined and backs off.
//!
//! The apply runs in its own task ([`crate::apply_worker`], Ruling 17): accepting new settings, the start, and a
//! wake after a round with failures each only hand in an apply request; the results are merged into `state.json`
//! (the main loop is its only writer) and reported. Retries and periodic re-applies are the apply task's.
//!
//! Boot (`apply-local`, before GDM) opens the stored envelope and applies it without the network.
//!
//! Inbox (spec §6.3, [`crate::inbox`]): synced at startup, on an inbox doorbell above `inbox_after`, and on a
//! (re)connect of the MQTT task; a failed sync is retried with the backoff until it succeeds. Each joined school's inbox
//! is synced with its credential; its position lives in `state.json` (`inbox_seen`, by device id). Once a factory reset
//! has started (`resetting`) no more apply requests and no more inbox syncs.
//!
//! 登录（计划 4b Task 18，Ruling 9、10，[`crate::login_queue`]）：被叫醒（以及启动）时先取走登录队列，同步一次设置。
//! 拉取回来（超过 [`LOGIN_FETCH_WAIT`] 还没回来就当「没有新版本」）就给每个人发过期提示（设置可能过期时），并在
//! 阻塞线程里对每个 uid 跑 `login` 脚本——只有这次拉取接受了新包时才先等它的应用跑完（新脚本要先导出）；上一轮有失败项
//! 而被叫醒触发的重应用不等（复审 I1：打印机关着之类的失败在学校是常态，登录不能排在整轮重应用之后）。每个 uid 一个
//! 阻塞任务，同一个人同一时刻只有一个，不同的人互不等。脚本的哈希按 uid 合并回主循环（state.json 仍只有主循环一个写者）。
//! 已知：拉取满 [`LOGIN_FETCH_WAIT`] 后才下载完的新包，这次登录跑的是旧脚本，新脚本下次登录再跑。

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use bundle::push::Doorbell;
use bundle::settings::DeviceIdent;
use bundle::wire::Licence;
use bundle::{Descriptor, ItemResult};
use chrono::{DateTime, Utc};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{mpsc, Notify};
use tokio::time::{sleep_until, Instant};
use tokio_util::sync::CancellationToken;

use crate::apply::{Applier, ApplyContext, Phase};
use crate::apply_worker::{self, ApplyHandle, ApplyOutcome, ApplyRequest};
use crate::client::Client;
use crate::config::{AgentConfig, FALLBACK_SECS};
use crate::inbox;
use crate::jobs::{self, CurrentGroup, Job, JobCtx, SideResults};
use crate::licence;
use crate::login_queue::{self, Batch};
use crate::placed::{self, Begun};
use crate::push::{self, PushEvent, PushTiming};
use crate::report::{self, Machine, Placement};
use crate::runner::{RealRunner, Runner};
use crate::school::{self, School};
use crate::state::{self, Package, State};
use crate::sync::{self, Fetched};
use crate::system::SysPaths;

/// The status item of refused settings; its detail is the §5.4 code.
const SETTINGS_ITEM: &str = "settings";
/// 只为更新 `last_fetch_ok` 而写 state.json 的最短间隔（过期按天算，不必每分钟写盘）。
const FETCH_OK_SAVE_EVERY: chrono::TimeDelta = chrono::TimeDelta::hours(1);
/// 第一份回报最多等 `gates_first_report()` 的后台任务（恢复密钥托管）这么久：托管通常几秒内
/// 完成；服务端连不上时托管请求自己 30 秒超时。等不到也照常回报，不让回报一直缺席。
const FIRST_REPORT_GATE: Duration = Duration::from_secs(90);
/// 退出时等正在跑的应用交回结果最多这么久（systemd 默认 TimeoutStopSec=90s）。
const SHUTDOWN_APPLY_GRACE: Duration = Duration::from_secs(60);
/// The settings sync after a login wake-up: not back after this long counts as "nothing new", and
/// the login scripts run without waiting for it.
const LOGIN_FETCH_WAIT: Duration = Duration::from_secs(3);

/// Runs until `shutdown`. SIGUSR1 syncs settings once (and re-applies at once when the last round
/// had failures).
pub async fn run(
    cfg: AgentConfig,
    applier: Arc<dyn Applier>,
    jobs: Vec<Arc<dyn Job>>,
    shutdown: CancellationToken,
) -> Result<()> {
    let wake = Arc::new(Notify::new());
    let mut usr1 = signal(SignalKind::user_defined1()).context("register SIGUSR1")?;
    let w = wake.clone();
    let forward = tokio::spawn(async move {
        while usr1.recv().await.is_some() {
            w.notify_one();
        }
    });
    let r = run_with_wake(cfg, applier, jobs, shutdown, wake).await;
    forward.abort();
    r
}

/// Like `run`, but the sync is triggered by `wake`: tests need not send a real signal.
pub async fn run_with_wake(
    cfg: AgentConfig,
    applier: Arc<dyn Applier>,
    jobs: Vec<Arc<dyn Job>>,
    shutdown: CancellationToken,
    wake: Arc<Notify>,
) -> Result<()> {
    run_with_login_runner(cfg, applier, jobs, shutdown, wake, Arc::new(RealRunner)).await
}

/// Like `run_with_wake`; the login hooks' commands (`systemctl is-active`, `systemd-run`) and the
/// factory reset's go through `login_runner` (tests: a `FakeRunner`). The login queue and the
/// export directory are under `cfg.root`.
pub async fn run_with_login_runner(
    cfg: AgentConfig,
    applier: Arc<dyn Applier>,
    jobs: Vec<Arc<dyn Job>>,
    shutdown: CancellationToken,
    wake: Arc<Notify>,
    login_runner: Arc<dyn Runner>,
) -> Result<()> {
    run_resident(
        cfg,
        applier,
        jobs,
        shutdown,
        wake,
        login_runner,
        PushSource::Spawn,
    )
    .await
}

/// Like `run_with_wake`, but no MQTT task is started: the main loop takes its push events from
/// `events` (tests ring the doorbells). The login hooks' and the factory reset's commands go
/// through `runner`.
pub async fn run_with_push_events(
    cfg: AgentConfig,
    applier: Arc<dyn Applier>,
    jobs: Vec<Arc<dyn Job>>,
    shutdown: CancellationToken,
    wake: Arc<Notify>,
    events: mpsc::Receiver<(String, PushEvent)>,
    runner: Arc<dyn Runner>,
) -> Result<()> {
    run_resident(
        cfg,
        applier,
        jobs,
        shutdown,
        wake,
        runner,
        PushSource::Events(events),
    )
    .await
}

/// Where the main loop's push events come from.
enum PushSource {
    /// The MQTT task ([`push::spawn`]), started behind the first-report gate.
    Spawn,
    /// A channel the caller feeds: each event with the device id of the school's credential it came with.
    Events(mpsc::Receiver<(String, PushEvent)>),
}

async fn run_resident(
    cfg: AgentConfig,
    applier: Arc<dyn Applier>,
    jobs: Vec<Arc<dyn Job>>,
    shutdown: CancellationToken,
    wake: Arc<Notify>,
    login_runner: Arc<dyn Runner>,
    push_source: PushSource,
) -> Result<()> {
    // 第一份回报压到托管任务的第一轮之后（包括 start 里接受缓存包时的那一份）。
    let mut agent = Agent::start(cfg, applier, Mode::Resident, true).await?;
    agent.login.runner = login_runner.clone();
    agent.runner = login_runner;
    // Startup syncs both, whether or not the MQTT task ever connects (spec §6.2).
    agent.sync_settings = true;
    agent.sync_inbox = true;
    match push_source {
        PushSource::Events(rx) => agent.push_rx = Some(rx),
        PushSource::Spawn => {
            agent.push_shutdown = Some(shutdown.clone());
            agent.plan_push();
        }
    }
    // Boot is neutral (spec §4.8): unless a session is open while the agent restarts
    agent.boot_neutral().await;
    // agent 没在跑时登录的人（记号留在队列里）：照样拉取之后跑
    agent.take_logins();
    // 后台任务的第一轮就看得到本地包选中的分组（Flatpak 对账）
    agent.publish_current();
    // The quiet monitor runs only in the resident agent (`apply-local` has no kiosk session to protect).
    // The apply worker already listens on `agent.quiet` (it was spawned in `Agent::start`).
    let quiet_tx = agent
        .quiet_tx
        .take()
        .context("the quiet sender was already taken")?;
    let quiet_rx = agent.quiet.clone();
    let cx = Arc::new(JobCtx {
        ident: agent.machine.ident.clone(),
        paths: sys_paths(&agent.cfg),
        runner: Arc::new(RealRunner),
        current: agent.current.subscribe(),
        reapply: agent.reapply.clone(),
        fetch_error: agent.fetch_error.subscribe(),
        quiet: quiet_rx,
        clients: agent.clients.subscribe(),
        descriptor: agent.descriptor.clone(),
    });
    let spawned = jobs::spawn_all(
        jobs,
        cx,
        agent.side.clone(),
        shutdown.clone(),
        agent.job_wake.clone(),
    );
    agent.side_changed = Some(spawned.changed.clone());
    // Lifts after a login and reverts to neutral after a logout (also a session left over from before a restart).
    tokio::spawn(crate::user_layer::session::monitor(
        sys_paths(&agent.cfg),
        agent.runner.clone(),
        agent.side.clone(),
        spawned.changed.clone(),
        agent.session_kick.clone(),
        shutdown.clone(),
    ));
    // Spawned after the jobs: it reports a failing `loginctl` among their results.
    tokio::spawn(crate::quiet::monitor(
        Arc::new(RealRunner),
        quiet_tx,
        agent.side.clone(),
        spawned.changed.clone(),
        shutdown.clone(),
    ));
    // Neither the apply nor the fetch waits for the escrow; only the report does.
    agent.request_apply();
    agent.save();
    if spawned.first_rounds.is_empty() {
        agent.reports_held = false;
        agent.start_push();
    } else {
        let open = Arc::new(Notify::new());
        let (o, rounds) = (open.clone(), spawned.first_rounds);
        tokio::spawn(async move {
            let all = async {
                for rx in rounds {
                    let _ = rx.await;
                }
            };
            if tokio::time::timeout(FIRST_REPORT_GATE, all).await.is_err() {
                log::warn!(
                    "background jobs did not finish their first round within {} seconds; reporting now",
                    FIRST_REPORT_GATE.as_secs()
                );
            }
            o.notify_one();
        });
        agent.report_gate = Some(open);
    }
    let _ = agent.report().await;
    while agent.cycle(&shutdown, &wake).await {}
    agent.finish().await;
    for t in spawned.handles {
        let _ = t.await;
    }
    // The tasks end on `shutdown` (or now that their receiver is gone).
    drop(agent.push_tx.take());
    drop(agent.push_rx.take());
    for (t, _) in std::mem::take(&mut agent.push_tasks).into_values() {
        let _ = t.await;
    }
    Ok(())
}

/// The system paths under `cfg.root` (production: `/`, so the defaults), as the login queue is: the jobs' and the
/// status files land in a test's temporary root.
pub(crate) fn sys_paths(cfg: &AgentConfig) -> SysPaths {
    let d = SysPaths::default();
    SysPaths {
        var_dir: cfg_root_join(&cfg.root, &d.var_dir.to_string_lossy()),
        public_dir: cfg_root_join(&cfg.root, &d.public_dir.to_string_lossy()),
        root: cfg.root.clone(),
        state_dir: cfg.state_dir.clone(),
    }
}

/// Fetches and applies once, then returns; an error when the fetch or the report failed (the stored settings are
/// applied all the same). A free computer applies the free settings and fetches nothing.
pub async fn once(cfg: AgentConfig, applier: Arc<dyn Applier>) -> Result<()> {
    let mut agent = Agent::start(cfg, applier, Mode::Resident, false).await?;
    let fetched = agent.fetch_once().await;
    if !agent.apply_pending() {
        agent.request_apply();
    }
    agent.settle().await;
    agent.save();
    let reported = agent.report().await;
    agent.finish().await;
    fetched.and(reported)
}

/// Runs at boot before GDM (`agent apply-local`, Ruling 15): opens the stored settings and applies them
/// (`Phase::Boot`, `SystemApplier` runs only its quick steps) without the network; a free computer applies the free
/// settings. No files placed, no scripts, no report: the full apply is the resident `run`'s.
pub async fn apply_local(cfg: AgentConfig, applier: Arc<dyn Applier>) -> Result<()> {
    apply_local_with(cfg, applier, Arc::new(RealRunner)).await
}

fn warn_boot_failures(results: &[ItemResult]) {
    for r in results.iter().filter(|r| !r.ok) {
        log::warn!(
            "boot apply of {} failed: {}",
            r.item,
            r.detail.as_deref().unwrap_or("")
        );
    }
}

/// As `apply_local`; the device status's commands go through `runner` (tests: a `FakeRunner`).
pub async fn apply_local_with(
    cfg: AgentConfig,
    applier: Arc<dyn Applier>,
    runner: Arc<dyn Runner>,
) -> Result<()> {
    let mut agent = Agent::start(cfg, applier, Mode::Local, false).await?;
    let results = agent.apply_direct(Phase::Boot).await;
    warn_boot_failures(&results);
    agent.save();
    // After the boot apply rendered neutral, before GDM: the files the last session switched in survived the reboot.
    agent.boot_neutral().await;
    // Before GDM starts: the login screen says why there is no network, no settings or no browser yet.
    let (paths, joined, has_bundle, fetch_error) = (
        sys_paths(&agent.cfg),
        !agent.clients.borrow().is_empty(),
        agent.bundle.is_some(),
        agent.fetch_error.borrow().clone(),
    );
    if let Err(e) = tokio::task::spawn_blocking(move || {
        crate::status::refresh_once(
            &paths,
            runner.as_ref(),
            joined,
            has_bundle,
            fetch_error.as_deref(),
        )
    })
    .await
    {
        log::warn!("device status: {e}");
    }
    Ok(())
}

/// 常驻（`run`、`once`）有应用任务并回报；`apply-local` 两样都没有。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Resident,
    Local,
}

enum Wake {
    Shutdown,
    Woken,
    Elapsed,
    Report,
    Applied(ApplyOutcome),
    /// 托管任务的第一轮跑完了：放开回报。
    GateOpen,
    /// 后台任务改了应用步骤要读的状态（Flatpak 装好或卸掉了）：再应用一次。
    Reapply,
    /// 后台任务的结果变了：回报一次。
    SideChanged,
    /// 登录叫醒之后的那次拉取被挂住够久了：不等它，当作没有新版本。
    LoginDue,
    /// 一个人的 login 脚本跑完了（阻塞线程出错时为 None）。
    LoginDone(Option<(Batch, Option<String>)>),
    /// An event of the MQTT task; None: its channel closed.
    Push(Option<(String, PushEvent)>),
    /// A failed inbox sync may be retried.
    InboxRetry,
    /// The exam quiet started or ended (`Agent::quiet` changed).
    QuietChanged,
}

/// 登录钩子在主循环里的状态（见模块文档）。
struct Login {
    /// 登录队列（`<root>/run/arbella-os/login-queue`）。
    queue: PathBuf,
    /// 导出的 login 脚本（`<root>/var/lib/os-public/login-scripts`）。
    export: PathBuf,
    /// The session's login scripts under the user layer (`<root>/var/lib/os-public/session/login-scripts`).
    session_export: PathBuf,
    /// Who signed in when ([`crate::homes::sign_ins::SIGN_INS`] under the root).
    sign_ins: PathBuf,
    runner: Arc<dyn Runner>,
    /// 取到了、还没跑的 uid。
    pending: BTreeSet<u32>,
    /// 取到了、还没发过期提示的 uid（拉取回来就发，不等应用、不等别人的脚本）。
    notify: BTreeSet<u32>,
    /// 叫醒之后的那次拉取还没回来：等到这个时刻为止。
    fetch_wait: Option<Instant>,
    /// 开始等那次拉取时本机的版本：拉取回来时变了，说明接受了新包，脚本要等它的应用（导出）。
    version_at_wake: Option<u64>,
    /// 要等应用任务闲下来再跑（这次拉取接受了新包）。
    wait_apply: bool,
    /// 正在跑的：每个 uid 一个阻塞任务。
    tasks: tokio::task::JoinSet<Batch>,
    /// Task id → its uid (known too when the task crashes) and the school whose scripts it runs.
    running: Running,
    /// The last result of each script, whoever signed in, by the school whose script it is and the item
    /// (`login-script:<path>`).
    results: BTreeMap<(Option<String>, String), ItemResult>,
    /// The name of the school a sign-in joined in this wake: the people of this wake's login queue are told.
    joined: Option<String>,
}

struct Agent {
    cfg: AgentConfig,
    applier: Arc<dyn Applier>,
    state: State,
    machine: Machine,
    /// The selected school, as stored ([`crate::school`]); `None` while the computer is free.
    school: Option<School>,
    /// The other joined schools by id, for their fetches and status reports.
    others: BTreeMap<String, Other>,
    /// The settings applied now; `None` while free, or when the stored envelope did not open.
    bundle: Option<Arc<Package>>,
    placement: Placement,
    /// 上一次应用的逐项结果。
    results: Vec<ItemResult>,
    /// 应用任务；`apply-local` 没有。
    worker: Option<ApplyHandle>,
    /// 上一轮应用有失败项（被 SIGUSR1 叫醒时立即重应用）。
    last_had_failures: bool,
    /// Wakes the user layer's session monitor ([`crate::user_layer::session::monitor`]) after the login queue was
    /// taken: lift after a login, revert after a logout.
    session_kick: Arc<Notify>,
    /// 后台任务的结果，回报时追加在应用结果之后。
    side: SideResults,
    /// 叫醒后台任务（主循环被叫醒时 `notify_waiters`）。
    job_wake: Arc<Notify>,
    /// 为真时 `report()` 什么都不发（第一份回报等托管任务，见 `run_with_wake`）。
    reports_held: bool,
    /// 托管任务的第一轮跑完（或等够了）时被通知：放开回报、立即回报一次。
    report_gate: Option<Arc<Notify>>,
    /// 后台任务的结果变了（例如托管从失败变成功）：立即回报，不等定时回报。
    side_changed: Option<Arc<Notify>>,
    mode: Mode,
    /// The `settings` item of the last refusal (its §5.4 code); cleared when a version is accepted.
    rejected: Option<ItemResult>,
    /// Consecutive failed fetches since the last good one: the next wait is
    /// [`crate::backoff::backoff`] of this (ruling 59).
    backoff_attempt: u32,
    /// 拒收后下一次拉取前等多久：从 reject_wait 起翻倍，上限 FALLBACK_SECS；接受新包后复位。
    reject_backoff: Duration,
    last_report: Instant,
    last_fetch_ok_saved: Option<chrono::DateTime<Utc>>,
    /// 已经开始恢复出厂（请求已设、重启已发出）：不再交应用请求。
    resetting: bool,
    /// Settings must be fetched: set at startup, by a doorbell, a (re)connect, a wake or a failed fetch; cleared
    /// when a fetch starts.
    sync_settings: bool,
    /// The inbox must be synced: set at startup, by an inbox doorbell above `inbox_after`, a
    /// (re)connect or a failed sync; cleared when a sync starts.
    sync_inbox: bool,
    /// A failed inbox sync is retried no earlier than this ([`crate::backoff`]).
    inbox_retry: Option<Instant>,
    /// Consecutive failed inbox syncs.
    inbox_attempt: u32,
    /// Runs the factory reset's commands.
    runner: Arc<dyn Runner>,
    /// Events of the MQTT tasks (or of a test), each with the device id of the school's credential it came with.
    push_rx: Option<mpsc::Receiver<(String, PushEvent)>>,
    /// The sender of `push_rx` the MQTT tasks' events are forwarded to.
    push_tx: Option<mpsc::Sender<(String, PushEvent)>>,
    /// Ends the MQTT task; set by `run_resident` when it spawns one (once the computer is joined).
    push_shutdown: Option<CancellationToken>,
    /// The MQTT tasks waiting to start behind the first-report gate, one per joined school.
    push_pending: Vec<Client>,
    /// The MQTT task of each joined school by device id, with the token that ends it.
    push_tasks: BTreeMap<String, (tokio::task::JoinHandle<()>, CancellationToken)>,
    /// The `push` report item of each joined school by device id: its MQTT task's latest status.
    push: BTreeMap<String, ItemResult>,
    /// 这台机器眼下选中的分组，交应用请求时发布（后台任务的 `JobCtx::current`）。
    current: tokio::sync::watch::Sender<Option<Arc<CurrentGroup>>>,
    /// 后台任务要求再应用一次（`JobCtx::reapply`）。
    reapply: Arc<Notify>,
    /// The latest settings fetch's error, `None` after a good one (`JobCtx::fetch_error`, the status job).
    fetch_error: tokio::sync::watch::Sender<Option<String>>,
    /// Since when the exam quiet is on (`Status::quiet_since`); constantly `None` outside the resident loop.
    quiet: crate::quiet::QuietRx,
    /// The sender of `quiet`, until `run_resident` hands it to the quiet monitor.
    quiet_tx: Option<tokio::sync::watch::Sender<Option<DateTime<Utc>>>>,
    login: Login,
    /// The device API of each joined school, in join order (`JobCtx::clients`); empty while free.
    clients: tokio::sync::watch::Sender<Vec<Client>>,
    /// The image's platform descriptor (`JobCtx::descriptor`).
    descriptor: Option<Arc<Descriptor>>,
}

/// A joined school other than the selected one.
struct Other {
    school: School,
    /// What its status report names (from its stored settings).
    placement: Placement,
    /// The `settings` item of its last refusal; cleared when a version is accepted.
    rejected: Option<ItemResult>,
}

/// What one fetch round brought: the selected school's fetch, and each other joined school's by id.
type FetchRound = (Result<Fetched>, Vec<(String, Result<Fetched>)>);

/// Opens the stored settings of `school` and unpacks their files.
fn open_package(state_dir: &Path, descriptor: &Descriptor, school: &School) -> Result<Package> {
    let o = sync::open_stored(state_dir, descriptor, school)?;
    let p = Package {
        version: o.version,
        contents: o.contents,
    };
    state::unpack(state_dir, &p).context("unpacking the stored settings")?;
    Ok(p)
}

impl Agent {
    async fn start(
        cfg: AgentConfig,
        applier: Arc<dyn Applier>,
        mode: Mode,
        hold_reports: bool,
    ) -> Result<Agent> {
        // Tightened at every start: it holds the credential and settings that may carry Wi-Fi passwords.
        if let Err(e) = state::ensure_state_dir(&cfg.state_dir) {
            log::error!(
                "failed to tighten the permissions of {}: {e:#}",
                cfg.state_dir.display()
            );
        }
        let state = state::load(&cfg.state_dir)?;
        // Before anything saves `state.json`, which no longer keeps them.
        crate::placed::Placed::take_over(&cfg.state_dir, &state.managed_paths)?;
        // The sign-in screen's view of the schools, written again at every start (contract 1).
        // And the login policy by the last answers about the licences, before the jobs run: the power may have gone
        // between an answer and the policy.
        let paths = sys_paths(&cfg);
        let published = tokio::task::spawn_blocking(move || -> Result<()> {
            let schools = match school::lock(&paths.state_dir, school::LOCK_TIMEOUT) {
                Ok(lock) => school::load(lock.state_dir()).map(|s| (lock, s)),
                Err(e) => Err(anyhow::anyhow!("the school lock: {e:#}")),
            };
            match &schools {
                Ok((lock, s)) => {
                    school::publish(&paths.root, s);
                    let stopped = licence::stops_cleanup(lock, s);
                    crate::system::login::refresh_policy(lock, &paths, stopped)
                }
                Err(_) => crate::system::login::stop_cleanup(&paths),
            }
            .context("the login policy")?;
            schools.map(|_| ())
        })
        .await;
        match published {
            Ok(Ok(())) => {}
            Ok(Err(e)) => log::error!("publishing the schools at start: {e:#}"),
            Err(e) => log::error!("publishing the schools at start panicked: {e}"),
        }
        let machine = Machine::read(&cfg);
        let descriptor = match crate::apply::load_descriptor(&cfg.root) {
            Ok(d) => Some(Arc::new(d)),
            Err(e) => {
                log::error!("{e:#}");
                None
            }
        };
        // 下载用：不设总超时（大文件），只限连接与两次读之间的间隔。
        let http = crate::fetch::http_client(crate::fetch::HttpOpts {
            connect: Duration::from_secs(30),
            read: Some(Duration::from_secs(120)),
            total: None,
        });
        let cfg_root = cfg.root.clone();
        // The quiet monitor publishes here (`run_resident` takes the sender); without it the quiet never starts.
        // Resident: start from the target's state, so a restart during a kiosk session applies nothing held before
        // the monitor's first round.
        let initial_quiet = if mode == Mode::Resident {
            tokio::task::spawn_blocking(|| crate::quiet::initial(&RealRunner))
                .await
                .unwrap_or(None)
        } else {
            None
        };
        let (quiet_tx, quiet) = tokio::sync::watch::channel(initial_quiet);
        let worker = (mode == Mode::Resident).then(|| {
            apply_worker::spawn(applier.clone(), cfg.clone(), http.clone(), quiet.clone())
        });
        let rejected = state
            .refusal_code()
            .map(|c| failed(SETTINGS_ITEM, c.to_string()));
        let mut agent = Agent {
            backoff_attempt: 0,
            reject_backoff: cfg.reject_wait,
            last_fetch_ok_saved: state.last_fetch_ok,
            cfg,
            applier,
            state,
            machine,
            school: None,
            others: BTreeMap::new(),
            bundle: None,
            placement: free_placement(),
            results: vec![],
            worker,
            last_had_failures: false,
            session_kick: Arc::new(Notify::new()),
            side: Arc::new(Mutex::new(Default::default())),
            job_wake: Arc::new(Notify::new()),
            reports_held: hold_reports,
            report_gate: None,
            side_changed: None,
            mode,
            rejected,
            last_report: Instant::now(),
            resetting: false,
            sync_settings: false,
            sync_inbox: false,
            inbox_retry: None,
            inbox_attempt: 0,
            runner: Arc::new(RealRunner),
            push_rx: None,
            push_tx: None,
            push_shutdown: None,
            push_pending: Vec::new(),
            push_tasks: BTreeMap::new(),
            push: BTreeMap::new(),
            current: tokio::sync::watch::channel(None).0,
            reapply: Arc::new(Notify::new()),
            fetch_error: tokio::sync::watch::channel(None).0,
            quiet,
            quiet_tx: Some(quiet_tx),
            clients: tokio::sync::watch::channel(Vec::new()).0,
            descriptor,
            login: Login {
                queue: cfg_root_join(&cfg_root, login_queue::QUEUE_DIR),
                export: cfg_root_join(&cfg_root, login_queue::EXPORT_DIR),
                session_export: cfg_root_join(&cfg_root, login_queue::SESSION_EXPORT_DIR),
                sign_ins: cfg_root_join(&cfg_root, crate::homes::sign_ins::SIGN_INS),
                runner: Arc::new(RealRunner),
                pending: BTreeSet::new(),
                notify: BTreeSet::new(),
                fetch_wait: None,
                version_at_wake: None,
                wait_apply: false,
                tasks: tokio::task::JoinSet::new(),
                running: Default::default(),
                results: BTreeMap::new(),
                joined: None,
            },
        };
        agent.take_schools();
        // The apply task has not started a round yet: no directory but the one `current` names is in use.
        state::gc_keep_current(&agent.cfg.state_dir, None);
        agent.save();
        Ok(agent)
    }

    /// The accepted version (`None` while free): the floor of every fetch.
    fn version(&self) -> Option<u64> {
        self.school.as_ref().map(|s| s.version)
    }

    /// Reads the school index ([`crate::school`]): the device API of each joined school, and the selected school's
    /// stored settings (opened and unpacked). At start and on every wake: a join, a `select` or a removal happens in
    /// another process (pam-session, the support host), which wakes this one. True when the selected school, its
    /// version or the joined schools changed.
    fn take_schools(&mut self) -> bool {
        // A remote reset takes its people's home folders after it saved the index: this may be the wake after a look that saw
        // the index already, or the first look of an agent that was not running
        let known = self.state.login_script_hashes.len();
        login_queue::forget_lost_homes(
            &mut self.state.login_script_hashes,
            &self.cfg.root,
            self.login.runner.as_ref(),
        );
        if self.state.login_script_hashes.len() != known {
            self.save();
        }
        let schools = match school::load(&self.cfg.state_dir) {
            Ok(s) => s,
            Err(e) => {
                log::error!("reading the school index failed: {e:#}");
                return false;
            }
        };
        let clients: Vec<Client> = match &self.descriptor {
            Some(d) => schools
                .joined()
                .iter()
                .map(|s| {
                    self.clients
                        .borrow()
                        .iter()
                        .find(|c| *c.cred() == s.credential)
                        .cloned()
                        .unwrap_or_else(|| Client::new(&d.origin, s.credential.clone()))
                })
                .collect(),
            None => {
                if !schools.is_free() {
                    log::error!("joined, but the platform descriptor is missing");
                }
                Vec::new()
            }
        };
        let same_clients = {
            let old = self.clients.borrow();
            old.len() == clients.len()
                && old.iter().zip(&clients).all(|(a, b)| a.cred() == b.cred())
        };
        if !same_clients {
            self.clients.send_replace(clients);
        }
        let selected = schools.selected().cloned();
        self.refresh_others(&schools);
        if same_clients && selected == self.school {
            return false;
        }
        // Inbox positions of schools no longer on the computer go.
        let devices: BTreeSet<&str> = schools
            .joined()
            .iter()
            .map(|s| s.credential.device_id.as_str())
            .collect();
        self.state
            .inbox_seen
            .retain(|d, _| devices.contains(d.as_str()));
        if selected != self.school {
            match &selected {
                Some(s) => log::info!(
                    "selected {} ({}), settings v{}",
                    s.school_name,
                    s.school_id,
                    s.version
                ),
                None => log::info!("no school is joined"),
            }
            // The device id is the selected school's credential.
            self.machine = Machine::read(&self.cfg);
            self.bundle = match (&selected, self.descriptor.as_deref()) {
                (Some(s), Some(d)) => open_package(&self.cfg.state_dir, d, s)
                    .map_err(|e| log::error!("settings v{}: {e:#}", s.version))
                    .ok()
                    .map(Arc::new),
                _ => None,
            };
            let was = self.school.as_ref().map(|s| &s.school_id);
            if was.is_some() && was != selected.as_ref().map(|s| &s.school_id) {
                // The refusal was the previously selected school's (at start it is the selected school's).
                self.state.clear_refusal();
                self.rejected = None;
            }
            let other = was != selected.as_ref().map(|s| &s.school_id);
            self.school = selected;
            self.placement = placement_for(self.bundle.as_deref(), &self.machine.ident);
            if other {
                // What the last school's settings left (files, scripts, apps) is not reported to this one.
                self.results.clear();
                self.publish_current();
                jobs::forget_school(&self.side);
            }
        }
        true
    }

    /// The other joined schools from the index: a changed record reopens its stored settings for its status report.
    fn refresh_others(&mut self, schools: &school::Schools) {
        let selected = schools.selected().map(|s| s.school_id.as_str());
        let mut others = BTreeMap::new();
        for s in schools.joined() {
            if Some(s.school_id.as_str()) == selected {
                continue;
            }
            let o = match self.others.remove(&s.school_id) {
                Some(o) if o.school == *s => o,
                Some(o) if o.school.version == s.version => Other {
                    school: s.clone(),
                    ..o
                },
                _ => Other {
                    placement: self.stored_placement(s),
                    school: s.clone(),
                    rejected: None,
                },
            };
            others.insert(s.school_id.clone(), o);
        }
        self.others = others;
    }

    /// What `school`'s stored settings place this computer in (free when they do not open).
    fn stored_placement(&self, school: &School) -> Placement {
        let Some(d) = self.descriptor.as_deref() else {
            return free_placement();
        };
        match sync::open_stored(&self.cfg.state_dir, d, school) {
            Ok(o) => placement_for(
                Some(&Package {
                    version: o.version,
                    contents: o.contents,
                }),
                &self.ident_for(school),
            ),
            Err(e) => {
                log::error!(
                    "settings v{} of {}: {e:#}",
                    school.version,
                    school.school_id
                );
                free_placement()
            }
        }
    }

    /// This computer's identity as `school`'s settings see it: its device id is that school's credential.
    fn ident_for(&self, school: &School) -> DeviceIdent {
        DeviceIdent {
            serial: self.machine.ident.serial.clone(),
            device_id: school.credential.device_id.clone(),
        }
    }

    /// The device API of a joined school.
    fn client_for(&self, school: &School) -> Option<Client> {
        self.clients
            .borrow()
            .iter()
            .find(|c| *c.cred() == school.credential)
            .cloned()
    }

    /// The stored version of the joined school whose credential is `device_id`.
    fn version_of_device(&self, device_id: &str) -> Option<u64> {
        self.school
            .iter()
            .chain(self.others.values().map(|o| &o.school))
            .find(|s| s.credential.device_id == device_id)
            .map(|s| s.version)
    }

    /// The device API of the selected school; `None` while free.
    fn client(&self) -> Option<Client> {
        self.client_for(self.school.as_ref()?)
    }

    /// The fetch of every joined school, each with its credential (the selected school first), owning what it needs
    /// (the loop handles events while it is out); `None` while free.
    fn fetch_future(
        &self,
    ) -> Option<impl std::future::Future<Output = FetchRound> + Send + 'static> {
        let client = self.client()?;
        let school = self.school.clone()?;
        let descriptor = self.descriptor.clone()?;
        let others: Vec<(Client, School, DeviceIdent)> = self
            .others
            .values()
            .filter_map(|o| {
                Some((
                    self.client_for(&o.school)?,
                    o.school.clone(),
                    self.ident_for(&o.school),
                ))
            })
            .collect();
        let (root, dir, ident, st) = (
            self.cfg.root.clone(),
            self.cfg.state_dir.clone(),
            self.machine.ident.clone(),
            self.state.clone(),
        );
        Some(async move {
            let main = sync::fetch(&client, &root, &dir, &descriptor, &school, &ident, |s| {
                st.refused_before(s)
            })
            .await;
            let mut rest = Vec::new();
            for (c, s, ident) in others {
                // Another school's refusal is not remembered across fetches: it is looked at again.
                let r = sync::fetch(&c, &root, &dir, &descriptor, &s, &ident, |_| false).await;
                rest.push((s.school_id, r));
            }
            (main, rest)
        })
    }

    /// One fetch without the loop (`once`); nothing on a free computer.
    async fn fetch_once(&mut self) -> Result<()> {
        let Some(f) = self.fetch_future() else {
            return Ok(());
        };
        let r = f.await;
        let err = r.0.as_ref().err().map(|e| anyhow::anyhow!("{e:#}"));
        self.take_fetched(r).await;
        err.map_or(Ok(()), Err)
    }

    /// Takes the outcome of a fetch: new settings are unpacked, applied and reported; a refusal is recorded and
    /// reported with its code; an error (no answer, `401` on a removed computer, `503`) keeps the settings. Returns
    /// how long to wait before the next fetch (`None`: only when something asks for one).
    async fn take_fetched(&mut self, (r, rest): FetchRound) -> Option<Duration> {
        self.take_others_fetched(rest);
        self.fetch_result(r.as_ref().err());
        match r {
            Ok(Fetched::Nothing) => {
                self.fetch_ok();
                None
            }
            Ok(Fetched::Accepted { school, opened }) => {
                let p = Package {
                    version: opened.version,
                    contents: opened.contents,
                };
                // The record is stored already; unpacking again is what the next fetch (or start) does.
                if let Err(e) = state::unpack(&self.cfg.state_dir, &p) {
                    log::warn!("unpacking settings v{} failed: {e:#}", p.version);
                    self.fetch_error
                        .send_replace(Some(format!("settings could not be stored: {e:#}")));
                    self.sync_settings = true;
                    return Some(self.next_backoff());
                }
                log::info!("accepted settings v{}", p.version);
                self.school = Some(school);
                self.bundle = Some(Arc::new(p));
                self.state.accepted_at = Some(Utc::now());
                self.state.clear_refusal();
                self.rejected = None;
                self.reject_backoff = self.cfg.reject_wait;
                self.fetch_ok();
                self.save();
                self.request_apply();
                let _ = self.report().await;
                None
            }
            Ok(Fetched::Refused { code, sha256 }) => {
                log::warn!("settings refused: {code}");
                self.fetch_error
                    .send_replace(Some(format!("settings refused: {code}")));
                self.state.record_refusal(sha256, code);
                self.backoff_attempt = 0;
                self.save();
                self.rejected = Some(failed(SETTINGS_ITEM, code.to_string()));
                let _ = self.report().await;
                Some(self.next_reject_backoff())
            }
            Ok(Fetched::RefusedBefore) => {
                self.fetch_error.send_replace(Some(
                    "settings refused: the same settings as refused before".into(),
                ));
                Some(self.next_reject_backoff())
            }
            Err(e) => {
                log::warn!("fetching the settings failed: {e:#}");
                // Retried after the backoff until one fetch succeeds (spec §6.2).
                self.sync_settings = true;
                Some(self.next_backoff())
            }
        }
    }

    /// Takes the other schools' fetches: a new version is stored already (its status report names it); a refusal is
    /// reported to that school; an error keeps what the school had.
    fn take_others_fetched(&mut self, rest: Vec<(String, Result<Fetched>)>) {
        for (id, r) in rest {
            let ident = self.others.get(&id).map(|o| self.ident_for(&o.school));
            let (Some(o), Some(ident)) = (self.others.get_mut(&id), ident) else {
                continue;
            };
            match r {
                Ok(Fetched::Accepted { school, opened }) => {
                    log::info!("accepted settings v{} of {id}", opened.version);
                    o.placement = placement_for(
                        Some(&Package {
                            version: opened.version,
                            contents: opened.contents,
                        }),
                        &ident,
                    );
                    o.school = school;
                    o.rejected = None;
                }
                Ok(Fetched::Refused { code, .. }) => {
                    log::warn!("settings of {id} refused: {code}");
                    o.rejected = Some(failed(SETTINGS_ITEM, code.to_string()));
                }
                Ok(Fetched::Nothing | Fetched::RefusedBefore) => {}
                Err(e) => log::warn!("fetching the settings of {id} failed: {e:#}"),
            }
        }
    }

    /// The selected school.
    fn school_id(&self) -> Option<String> {
        self.school.as_ref().map(|s| s.school_id.clone())
    }

    fn apply_pending(&self) -> bool {
        self.worker.as_ref().is_some_and(|w| w.pending())
    }

    /// 交一份应用请求（`Phase::Full`）；`apply-local` 没有应用任务、或已经开始恢复出厂时什么都不做。
    fn request_apply(&mut self) {
        if self.resetting || self.worker.is_none() {
            return;
        }
        self.placement = placement_for(self.bundle.as_deref(), &self.machine.ident);
        self.publish_current();
        let request = ApplyRequest {
            school: self.school_id(),
            bundle: self.bundle.clone(),
            ident: self.machine.ident.clone(),
            phase: Phase::Full,
            script_hashes: self.state.script_hashes.clone(),
        };
        if let Some(w) = &mut self.worker {
            w.request(request);
        }
    }

    /// 发布这台机器眼下选中的分组（没变就不通知，后台任务不会白跑）。已经开始恢复出厂时发布 None（复审 M4：
    /// 后台任务不该在恢复出厂期间按清单装软件）。
    fn publish_current(&self) {
        let bundle = if self.resetting {
            None
        } else {
            self.bundle.as_deref()
        };
        let now = bundle.and_then(|b| {
            let loaded = crate::apply::load_settings(&b.contents, &self.machine.ident)
                .map_err(|e| log::warn!("cannot read the settings of the current package: {e}"))
                .ok()?;
            Some(Arc::new(CurrentGroup::new(&loaded, self.school_id())))
        });
        self.current.send_if_modified(|cur| {
            if *cur == now {
                return false;
            }
            *cur = now;
            true
        });
    }

    /// 合并应用任务交回的结果并保存。
    fn merge(&mut self, o: ApplyOutcome) {
        self.state.script_hashes = o.script_hashes;
        let own = o.school == self.school_id();
        // A round of the school selected before: the record above is the computer's, the results are not reported.
        if own {
            self.results = o.results;
            self.last_had_failures = o.had_failures;
        }
        self.save();
        if let Some(w) = &self.worker {
            w.gc(&self.cfg.state_dir);
        }
        let current = self.worker.as_ref().is_none_or(|w| w.told_since_switch());
        if own && current && o.in_force {
            self.mark_applied();
        }
        if o.gave_back && self.take_schools() {
            self.schools_changed();
        }
    }

    /// The selected school's package is applied (downloads may follow): `agent school select` waits for this
    /// ([`crate::school_cmd::APPLIED_FILE`]). A failure is logged (that select then fails).
    fn mark_applied(&self) {
        let Some(s) = &self.school else {
            return;
        };
        let p = Path::new(crate::school_cmd::APPLIED_FILE);
        let (Some(dir), Some(name)) = (p.parent(), p.file_name().and_then(|n| n.to_str())) else {
            return;
        };
        let r = crate::safefs::open_dir(&self.cfg.root, dir, true)
            .and_then(|d| crate::safefs::write_at(&d, name, s.school_id.as_bytes(), 0o644));
        if let Err(e) = r {
            log::warn!("writing /{}: {e:#}", crate::school_cmd::APPLIED_FILE);
        }
    }

    /// Under a format 3 bundle with no session open: switch the user layer to neutral
    /// ([`crate::user_layer::session::boot_neutral`]). Failures are logged.
    async fn boot_neutral(&self) {
        if self.bundle.is_none() {
            return;
        }
        let (paths, runner) = (sys_paths(&self.cfg), self.runner.clone());
        match tokio::task::spawn_blocking(move || {
            crate::user_layer::session::boot_neutral(&paths, runner.as_ref())
        })
        .await
        {
            Ok(Ok(true)) => log::info!("user layer: switched to neutral"),
            Ok(Ok(false)) => {}
            Ok(Err(e)) => log::warn!("user layer: switching to neutral at start: {e:#}"),
            Err(e) => log::warn!("user layer: switching to neutral at start: {e}"),
        }
    }

    /// 等到最近一次请求的结果回来（`once` 用）。
    async fn settle(&mut self) {
        while self.apply_pending() {
            let Some(o) = self.worker.as_mut().map(|w| w.next_outcome()) else {
                return;
            };
            match o.await {
                Some(o) => self.merge(o),
                None => return,
            }
        }
    }

    /// 退出前：让应用任务停在下一个步骤之前，合并它交回的结果并保存。
    async fn finish(&mut self) {
        let Some(w) = self.worker.take() else {
            return;
        };
        match tokio::time::timeout(SHUTDOWN_APPLY_GRACE, w.finish()).await {
            Ok(outcomes) => {
                for o in outcomes {
                    self.merge(o);
                }
            }
            Err(_) => log::warn!(
                "the apply task did not stop within {} seconds at exit",
                SHUTDOWN_APPLY_GRACE.as_secs()
            ),
        }
    }

    /// 被 SIGUSR1（或测试的 wake）叫醒：同步一次设置；上一轮有失败项就立即再请求一次应用；取走登录队列。
    fn woken(&mut self) {
        let known: Vec<crate::credential::DeviceCred> = self
            .clients
            .borrow()
            .iter()
            .map(|c| c.cred().clone())
            .collect();
        if self.take_schools() {
            // A join selects the school it joined: a credential this agent did not know is a sign-in's join.
            self.login.joined = self
                .school
                .as_ref()
                .filter(|s| !known.contains(&s.credential))
                .map(|s| s.school_name.clone());
            self.schools_changed();
        }
        self.sync_settings = true;
        if self.last_had_failures && !self.apply_pending() {
            self.request_apply();
        }
        self.take_logins();
        self.job_wake.notify_waiters();
    }

    /// 取走登录队列：有人登录就记下，等接下来的那次拉取（最多 [`LOGIN_FETCH_WAIT`]）。
    fn take_logins(&mut self) {
        if self.mode != Mode::Resident {
            return;
        }
        // Taken and recorded in one step, before any job is woken: every round of the home cleanup sees the sign-in. One
        // small file, written synchronously; a failure is only logged
        let uids = crate::homes::drain_and_record(&self.login.queue, &self.login.sign_ins);
        // The user layer after every wake-up, also a logout's (its queue is empty): lift, or revert to neutral
        self.session_kick.notify_one();
        if uids.is_empty() {
            // The join's notice waits for the person: `pam-session` wakes the agent once before their session is queued
            return;
        }
        if let Some(name) = self.login.joined.take() {
            let locale = crate::i18n::system_language(None, &self.cfg.root);
            for &uid in &uids {
                let (r, loc, name) = (self.login.runner.clone(), locale.clone(), name.clone());
                tokio::task::spawn_blocking(move || {
                    login_queue::notify_joined(uid, &name, loc.as_ref(), r.as_ref())
                });
            }
        }
        log::info!(
            "{} sessions logged in; running login scripts after the fetch",
            uids.len()
        );
        self.login.pending.extend(uids.iter().copied());
        self.login.notify.extend(uids);
        if self.login.fetch_wait.is_none() {
            self.login.version_at_wake = self.version();
        }
        self.login.fetch_wait = Some(Instant::now() + LOGIN_FETCH_WAIT);
    }

    /// 拉取回来了（或不再等它）：这次拉取接受了新包就让脚本等它的应用；发过期提示；条件都满足就开始跑。
    fn login_fetched(&mut self) {
        if self.login.fetch_wait.take().is_some() && self.version() != self.login.version_at_wake {
            self.login.wait_apply = true;
        }
        if self.login.fetch_wait.is_none() {
            self.send_notices();
        }
        self.maybe_start_login();
    }

    /// 设置可能过期就给拉取回来之前登录的每个人发提示，每人一个阻塞任务（不挡脚本、不挡主循环）。
    fn send_notices(&mut self) {
        let uids = std::mem::take(&mut self.login.notify);
        let now = Utc::now();
        if self.resetting || login_queue::stale_notice(&self.state, now).is_none() {
            return;
        }
        // the daemon's own LANG is the one systemd had at boot: the system locale is read afresh (crate::i18n)
        let locale = crate::i18n::system_language(None, &self.cfg.root);
        for uid in uids {
            let (st, r, loc) = (
                self.state.clone(),
                self.login.runner.clone(),
                locale.clone(),
            );
            tokio::task::spawn_blocking(move || {
                login_queue::notify_if_stale(uid, &st, now, loc.as_ref(), r.as_ref())
            });
        }
    }

    /// 叫醒后的拉取已回来、（接受了新包时）它的应用也跑完了：给每个等着、手上没有正在跑的任务的 uid 起一个阻塞任务。
    fn maybe_start_login(&mut self) {
        if self.login.pending.is_empty() || self.login.fetch_wait.is_some() || self.resetting {
            return;
        }
        if self.login.wait_apply {
            if self.apply_pending() {
                return;
            }
            self.login.wait_apply = false;
        }
        let Some(scripts) = self.login_scripts() else {
            self.login.pending.clear();
            return;
        };
        let busy: BTreeSet<u32> = self.login.running.values().map(|(uid, _)| *uid).collect();
        let ready: Vec<u32> = self
            .login
            .pending
            .iter()
            .copied()
            .filter(|u| !busy.contains(u))
            .collect();
        for uid in ready {
            self.login.pending.remove(&uid);
            let (export, session_export, runner, scripts) = (
                self.login.export.clone(),
                self.login.session_export.clone(),
                self.login.runner.clone(),
                scripts.clone(),
            );
            let hashes = login_queue::hashes_of(&self.state.login_script_hashes, uid);
            let h = self.login.tasks.spawn_blocking(move || {
                login_queue::run_batch(
                    uid,
                    &scripts,
                    &export,
                    &session_export,
                    hashes,
                    runner.as_ref(),
                )
            });
            let school = self.school_id();
            self.login.running.insert(h.id(), (uid, school));
        }
    }

    /// The sign-in scripts of every people group a person on this computer can get (`None` without readable settings):
    /// the recorded hashes and results of the session's scripts are kept for them.
    fn login_scripts(&self) -> Option<Vec<bundle::settings::Script>> {
        let b = self.bundle.as_deref()?;
        let loaded = crate::apply::load_settings(&b.contents, &self.machine.ident).ok()?;
        Some(login_queue::login_scripts(
            &loaded.settings,
            loaded.device.group.as_deref(),
        ))
    }

    /// 一个人的 login 脚本跑完：按 uid 合并哈希、记结果、去掉清单里已没有的脚本的哈希、保存；再看还有没有等着的人。
    fn login_done(&mut self, b: Option<(Batch, Option<String>)>) {
        if let Some((b, school)) = b {
            login_queue::merge_hashes(&mut self.state.login_script_hashes, &b);
            for r in b.results {
                let key = (school.clone(), r.item.clone());
                self.login.results.insert(key, r);
            }
            if let Some(g) = self.login_scripts() {
                login_queue::prune_hashes(&mut self.state.login_script_hashes, &g);
            }
            self.save();
        }
        self.maybe_start_login();
    }

    /// 回报里的 login 脚本结果：只留当前配置里还有的脚本。
    fn login_results(&self) -> Vec<ItemResult> {
        match self.login_scripts() {
            Some(g) => {
                let school = self.school_id();
                let own = self.login.results.iter().filter(|((s, _), _)| *s == school);
                login_queue::current_results(own.map(|(_, r)| r), &g)
            }
            None => vec![],
        }
    }

    /// Calls the applier in this task (`apply-local`); `apply_free` when there is no package.
    async fn apply_direct(&mut self, phase: Phase) -> Vec<ItemResult> {
        let applier = self.applier.clone();
        let bundle = self.bundle.clone();
        let ident = self.machine.ident.clone();
        let dir = bundle
            .as_deref()
            .map(|b| state::version_dir(&self.cfg.state_dir, b))
            .unwrap_or_default();
        self.placement = placement_for(bundle.as_deref(), &ident);
        let (paths, free) = (sys_paths(&self.cfg), self.school.is_none());
        let root = self.cfg.root.clone();
        tokio::task::spawn_blocking(move || {
            let descriptor = match crate::apply::load_descriptor(&root) {
                Ok(d) => d,
                Err(e) => return vec![failed("descriptor", format!("{e:#}"))],
            };
            let begin = |school: Option<&str>, wanted| match placed::begin(&paths, school, wanted) {
                Begun::Go(r) => Ok(r),
                Begun::Held { results, .. } => Err(results),
            };
            let Some(b) = bundle else {
                let begun = if free {
                    begin(None, &BTreeMap::new())
                } else {
                    Ok(vec![])
                };
                return begun.map_or_else(
                    |held| held,
                    |mut r| {
                        r.extend(applier.apply_free(&descriptor, phase));
                        r
                    },
                );
            };
            let loaded = match crate::apply::load_settings(&b.contents, &ident) {
                Ok(l) => l,
                Err(e) => return vec![failed("settings", e.to_string())],
            };
            // The files of the school before go here too: a switch may have been cut off by a power failure.
            let wanted = crate::apply::wanted(&loaded.device.settings.files, &dir);
            let mut results = match begin(Some(&loaded.settings.school.id), &wanted) {
                Ok(r) => r,
                Err(held) => return held,
            };
            let superseded = AtomicBool::new(false);
            results.extend(applier.apply(&ApplyContext {
                settings: &loaded.settings,
                device: &loaded.device,
                descriptor: &descriptor,
                ident: &ident,
                bundle_dir: &dir,
                phase,
                superseded: &superseded,
                quiet: &AtomicBool::new(false),
            }));
            results
        })
        .await
        .unwrap_or_else(|e| vec![failed("applier", format!("crashed: {e}"))])
    }

    /// The schools changed in another process (a join, a `select`, a removal): apply the selected school's
    /// settings, sync the inbox, connect push.
    fn schools_changed(&mut self) {
        // A join delivered the package: a successful fetch.
        self.state.last_fetch_ok = Some(Utc::now());
        self.save();
        self.sync_inbox = true;
        self.request_apply();
        self.plan_push();
        if !self.reports_held {
            self.start_push();
        }
    }

    fn save(&self) {
        if let Err(e) = state::save(&self.cfg.state_dir, &self.state) {
            log::error!("failed to save state.json: {e:#}");
        }
    }

    /// Publishes the outcome of a settings fetch for the status job: the error, or `None` when the server answered.
    fn fetch_result(&self, err: Option<&anyhow::Error>) {
        self.fetch_error.send_replace(err.map(|e| format!("{e:#}")));
    }

    fn fetch_ok(&mut self) {
        let now = Utc::now();
        self.state.last_fetch_ok = Some(now);
        self.backoff_attempt = 0;
        let due = self
            .last_fetch_ok_saved
            .is_none_or(|t| now - t >= FETCH_OK_SAVE_EVERY);
        if due {
            self.save();
            self.last_fetch_ok_saved = Some(now);
        }
    }

    /// 托管任务的第一轮跑完了：放开回报，把之前压着的立即发一份。
    async fn open_reports(&mut self) {
        self.report_gate = None;
        self.reports_held = false;
        self.start_push();
        let _ = self.report().await;
    }

    /// Whether an inbox sync is due now (asked for, no reset under way, past any retry backoff).
    fn inbox_due(&self) -> bool {
        self.sync_inbox && !self.resetting && self.inbox_retry.is_none_or(|t| Instant::now() >= t)
    }

    /// When a pending inbox retry is due (none without one).
    fn inbox_retry_due(&self) -> Option<Instant> {
        // Not during the exam quiet: `maybe_sync_inbox` would skip it and the due timer would spin the loop.
        self.inbox_retry
            .filter(|_| self.sync_inbox && !self.resetting && self.quiet.borrow().is_none())
    }

    /// Syncs the inbox when due ([`inbox::sync`]).
    /// A failure keeps `sync_inbox` set and retries after the backoff (ruling 59) until one sync
    /// succeeds; a 401 (the device credential was refused) also syncs settings. A 404
    /// `not_available` is no failure: the next sync is 6 h later (jittered), the backoff unchanged.
    async fn maybe_sync_inbox(&mut self) {
        // Exam quiet: no fetch, and `sync_inbox` stays set so the sync happens once the quiet ends.
        if !self.inbox_due() || self.quiet.borrow().is_some() {
            return;
        }
        self.sync_inbox = false;
        // Each joined school's inbox with its credential; a free computer has none (joining asks for a sync).
        let clients = self.clients.borrow().clone();
        let mut error: Option<anyhow::Error> = None;
        for client in &clients {
            let dev = client.cred().device_id.clone();
            let after = self.state.inbox_seen.get(&dev).copied().unwrap_or(0);
            log::debug!("push: inbox sync of {dev} requested (after {after})");
            let base = self.state.clone();
            let dir = self.cfg.state_dir.clone();
            let d = dev.clone();
            let persist = move |n: u64| {
                let mut s = base.clone();
                s.inbox_seen.insert(d.clone(), n);
                if let Err(e) = state::save(&dir, &s) {
                    log::error!("saving state.json failed: {e:#}");
                }
            };
            let out = inbox::sync(&self.inbox_ctx(client, &persist), after).await;
            if out.inbox_after != after {
                self.state.inbox_seen.insert(dev, out.inbox_after);
                self.save();
            }
            match (out.error, &error) {
                (Some(e), None) => error = Some(e),
                (Some(e), Some(_)) => log::warn!("inbox sync failed: {e:#}"),
                (None, _) => {}
            }
            if out.removed {
                // This school is gone from the computer: the others stay, a new selection applies.
                if self.take_schools() {
                    self.schools_changed();
                }
            }
            if out.resetting {
                self.resetting = true;
                // The jobs see None and install nothing more during the reset.
                self.publish_current();
                break;
            }
        }
        match error {
            None => {
                self.inbox_attempt = 0;
                self.inbox_retry = None;
            }
            Some(e) if e.downcast_ref::<crate::client::NotAvailable>().is_some() => {
                let d = crate::backoff::jittered(
                    crate::client::NOT_AVAILABLE_RETRY,
                    self.cfg.jitter.unit(),
                );
                log::info!(
                    "inbox: the server does not offer the inbox yet; asking again in {} min",
                    d.as_secs() / 60
                );
                self.inbox_retry = Some(later(d));
                self.sync_inbox = true;
            }
            Some(e) => {
                log::warn!("inbox sync failed: {e:#}");
                if e.downcast_ref::<crate::client::Unauthorized>().is_some() {
                    self.sync_settings = true;
                }
                let d = crate::backoff::backoff(
                    self.inbox_attempt,
                    self.cfg.backoff_start,
                    self.cfg.backoff_max,
                    self.cfg.jitter.unit(),
                );
                self.inbox_attempt = self.inbox_attempt.saturating_add(1);
                self.inbox_retry = Some(later(d));
                self.sync_inbox = true;
            }
        }
    }

    fn inbox_ctx<'a>(
        &'a self,
        client: &'a crate::client::Client,
        persist: &'a (dyn Fn(u64) + Send + Sync),
    ) -> inbox::InboxCtx<'a> {
        let selected = self
            .school
            .as_ref()
            .filter(|s| s.credential == *client.cred());
        let school_id = selected
            .or_else(|| {
                self.others
                    .values()
                    .map(|o| &o.school)
                    .find(|s| s.credential == *client.cred())
            })
            .map(|s| s.school_id.clone())
            .unwrap_or_default();
        let selected = selected.is_some();
        inbox::InboxCtx {
            client,
            runner: self.runner.clone(),
            sysfs: self.cfg.root.join("sys"),
            dev: self.cfg.root.join("dev"),
            clock: &Utc::now,
            persist,
            // What this school's inbox queues goes with its credential only.
            upload_queue: crate::upload::queue::Queue::for_device(
                &self.cfg.state_dir,
                &client.cred().device_id,
                false,
            ),
            school_id,
            selected,
            state_dir: self.cfg.state_dir.clone(),
            root: self.cfg.root.clone(),
        }
    }

    /// The MQTT task of each joined school waits behind the first-report gate; a free computer has none. The task of
    /// a school no longer on the computer ends.
    fn plan_push(&mut self) {
        if self.push_shutdown.is_none() {
            return;
        }
        let clients = self.clients.borrow().clone();
        let joined: BTreeSet<&str> = clients
            .iter()
            .map(|c| c.cred().device_id.as_str())
            .collect();
        self.push_tasks.retain(|d, (_, token)| {
            let keep = joined.contains(d.as_str());
            if !keep {
                token.cancel();
            }
            keep
        });
        self.push.retain(|d, _| joined.contains(d.as_str()));
        self.push_pending = clients
            .iter()
            .filter(|c| !self.push_tasks.contains_key(&c.cred().device_id))
            .cloned()
            .collect();
        if self.push_tx.is_none() {
            let (tx, rx) = mpsc::channel(16);
            self.push_tx = Some(tx);
            self.push_rx = Some(rx);
        }
    }

    /// Starts the planned MQTT tasks (once the first report may go out); each one's events are forwarded with the
    /// device id of its school's credential.
    fn start_push(&mut self) {
        let (Some(shutdown), Some(events)) = (self.push_shutdown.clone(), self.push_tx.clone())
        else {
            return;
        };
        for client in std::mem::take(&mut self.push_pending) {
            let dev = client.cred().device_id.clone();
            let token = shutdown.child_token();
            let (tx, mut rx) = mpsc::channel(16);
            let task = push::spawn(client, PushTiming::standard(), tx, token.clone());
            let (events, d) = (events.clone(), dev.clone());
            tokio::spawn(async move {
                while let Some(e) = rx.recv().await {
                    if events.send((d.clone(), e)).await.is_err() {
                        break;
                    }
                }
            });
            self.push_tasks.insert(dev, (task, token));
        }
    }

    async fn on_push(&mut self, device_id: String, e: PushEvent) {
        match e {
            PushEvent::Connected => {
                self.sync_settings = true;
                self.sync_inbox = true;
            }
            PushEvent::Bell(Doorbell::Settings(n)) => {
                if n > self.version_of_device(&device_id).unwrap_or(0) {
                    self.sync_settings = true;
                }
            }
            PushEvent::Bell(Doorbell::Inbox(m)) => {
                if m > self.state.inbox_seen.get(&device_id).copied().unwrap_or(0) {
                    self.sync_inbox = true;
                }
            }
            PushEvent::Status(i) => {
                if self.push.get(&device_id) != Some(&i) {
                    self.push.insert(device_id, i);
                    let _ = self.report().await;
                }
            }
        }
    }

    /// `POST status` (§4.4) on a joined computer; a free computer reports nothing. A failure is only logged: the
    /// next event or the report timer sends again.
    async fn report(&mut self) -> Result<()> {
        if self.mode == Mode::Local || self.reports_held {
            return Ok(());
        }
        let Some(client) = self.client() else {
            return Ok(());
        };
        self.last_report = Instant::now();
        let r = self.status_report();
        report::save_last(&self.cfg.state_dir, &r);
        let sent = client.status(&r).await;
        match &sent {
            Ok(l) => self.take_licence(&client, *l).await,
            Err(e) => log::warn!("failed to report status: {e:#}"),
        }
        // Each other joined school, with its credential, about its own settings (protocol §4.4).
        let others: Vec<(Client, bundle::wire::Status)> = self
            .others
            .values()
            .filter_map(|o| Some((self.client_for(&o.school)?, self.other_report(o))))
            .collect();
        for (c, r) in others {
            match c.status(&r).await {
                Ok(l) => self.take_licence(&c, l).await,
                Err(e) => log::warn!("failed to report status to {}: {e:#}", c.cred().device_id),
            }
        }
        sent.map(|_| ())
    }

    /// Takes up what the answer to `client`'s report says of the licence. A failure is only logged: the next answer
    /// comes with the next report.
    async fn take_licence(&self, client: &Client, l: Option<Licence>) {
        let Some(l) = l else {
            return;
        };
        let paths = sys_paths(&self.cfg);
        let device = client.cred().device_id.clone();
        let taken = tokio::task::spawn_blocking(move || {
            licence::take_answer(&paths, &device, l, school::LOCK_TIMEOUT)
        })
        .await;
        match taken {
            Ok(Ok(())) => {}
            Ok(Err(e)) => log::error!("taking up the answer about the licence: {e:#}"),
            Err(e) => log::error!("taking up the answer about the licence panicked: {e}"),
        }
    }

    /// What to report to `o`: its settings, its refusal and its push status; no user group (that is the selected
    /// school's session).
    fn other_report(&self, o: &Other) -> bundle::wire::Status {
        let dev = &o.school.credential.device_id;
        let mut machine = self.machine.clone();
        machine.ident.device_id = dev.clone();
        let mut results: Vec<ItemResult> = o.rejected.iter().cloned().collect();
        results.extend(self.push.get(dev).cloned());
        let mut r = report::build(
            &machine,
            &o.placement,
            self.state.last_fetch_ok,
            results,
            Utc::now(),
        );
        r.os_pending_version = report::os_pending_version(&self.cfg.root, r.os_version.as_deref());
        r.chrome_version = crate::chrome_sysext::installed_version(&self.cfg.root);
        r.quiet_since = self.quiet.borrow().map(|t| t.to_rfc3339());
        r
    }

    /// What to report now.
    fn status_report(&self) -> bundle::wire::Status {
        // The refusal first: neither the result cap nor the detail budget cuts it.
        let mut results: Vec<ItemResult> = self.rejected.iter().cloned().collect();
        results.extend(self.results.iter().cloned());
        let dev = self.school.as_ref().map(|s| &s.credential.device_id);
        results.extend(dev.and_then(|d| self.push.get(d)).cloned());
        results.extend(self.login_results());
        results.extend(jobs::snapshot(&self.side));
        let mut r = report::build(
            &self.machine,
            &self.placement,
            self.state.last_fetch_ok,
            results,
            Utc::now(),
        );
        // read for every report: update-run writes it whenever a round installs a newer version
        r.os_pending_version = report::os_pending_version(&self.cfg.root, r.os_version.as_deref());
        r.chrome_version = crate::chrome_sysext::installed_version(&self.cfg.root);
        r.quiet_since = self.quiet.borrow().map(|t| t.to_rfc3339());
        r.user_group = report::active_user_config(&self.cfg.root);
        r
    }

    /// Waits until `until` (a backoff), or, without one, until there is something to sync. Meanwhile
    /// reports, apply results, logins and push events are handled; push events
    /// only set what to sync. Returns early on a wake (Woken) or shutdown (Shutdown), else Elapsed.
    async fn wait(
        &mut self,
        until: Option<Instant>,
        shutdown: &CancellationToken,
        wake: &Notify,
    ) -> Wake {
        loop {
            self.maybe_sync_inbox().await;
            if until.is_none() && self.sync_settings {
                return Wake::Elapsed;
            }
            let next_report = self.last_report + self.cfg.report_every;
            let inbox_retry = self.inbox_retry_due();
            let w = tokio::select! {
                biased;
                _ = shutdown.cancelled() => Wake::Shutdown,
                _ = gate_opened(&self.report_gate) => Wake::GateOpen,
                _ = gate_opened(&self.side_changed) => Wake::SideChanged,
                _ = wake.notified() => Wake::Woken,
                _ = self.reapply.notified() => Wake::Reapply,
                o = next_outcome(&mut self.worker) => Wake::Applied(o),
                b = login_finished(&mut self.login.tasks, &mut self.login.running) => Wake::LoginDone(b),
                _ = login_due(self.login.fetch_wait) => Wake::LoginDue,
                e = next_push(&mut self.push_rx) => Wake::Push(e),
                _ = until_due(inbox_retry) => Wake::InboxRetry,
                _ = quiet_changed(&mut self.quiet) => Wake::QuietChanged,
                _ = until_due(until) => Wake::Elapsed,
                _ = sleep_until(next_report) => Wake::Report,
            };
            match w {
                Wake::QuietChanged => {
                    if self.quiet.borrow_and_update().is_none() {
                        // Quiet ended: fetch the inbox now (the loop's top) and let the jobs run.
                        self.sync_inbox = true;
                        self.inbox_retry = None;
                        self.job_wake.notify_waiters();
                    }
                    // IT sees the start and the end of the quiet now, not at the next periodic report.
                    let _ = self.report().await;
                }
                Wake::Report => {
                    let _ = self.report().await;
                }
                Wake::GateOpen => self.open_reports().await,
                Wake::SideChanged => {
                    let _ = self.report().await;
                }
                Wake::Reapply => self.request_apply(),
                Wake::LoginDue => self.login_fetched(),
                Wake::LoginDone(b) => {
                    self.login_done(b);
                    let _ = self.report().await;
                }
                Wake::Applied(o) => {
                    self.merge(o);
                    self.maybe_start_login();
                    let _ = self.report().await;
                }
                Wake::Push(Some((d, e))) => self.on_push(d, e).await,
                // The loop's top syncs it.
                Wake::InboxRetry => {}
                // The MQTT task is gone (it only stops on shutdown).
                Wake::Push(None) => self.push_rx = None,
                Wake::Woken => {
                    self.woken();
                    return Wake::Woken;
                }
                other => return other,
            }
        }
    }

    /// One round: fetch what is due, or wait until something is. Returns false when it is time to exit.
    async fn cycle(&mut self, shutdown: &CancellationToken, wake: &Notify) -> bool {
        self.maybe_sync_inbox().await;
        if !self.sync_settings {
            return !matches!(self.wait(None, shutdown, wake).await, Wake::Shutdown);
        }
        self.sync_settings = false;
        let Some(fetch) = self.fetch_future() else {
            // A free computer fetches nothing: it joins at sign-in. The logins waiting for a fetch go on.
            self.login_fetched();
            return true;
        };
        tokio::pin!(fetch);
        // While the fetch is out, apply results, logins and reports are handled as usual.
        let outcome = loop {
            let next_report = self.last_report + self.cfg.report_every;
            let ev = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return false,
                _ = gate_opened(&self.report_gate) => Wake::GateOpen,
                _ = gate_opened(&self.side_changed) => Wake::SideChanged,
                _ = wake.notified() => Wake::Woken,
                _ = self.reapply.notified() => Wake::Reapply,
                o = next_outcome(&mut self.worker) => Wake::Applied(o),
                b = login_finished(&mut self.login.tasks, &mut self.login.running) => Wake::LoginDone(b),
                _ = login_due(self.login.fetch_wait) => Wake::LoginDue,
                _ = sleep_until(next_report) => Wake::Report,
                r = &mut fetch => break r,
            };
            match ev {
                Wake::Woken => {
                    // Woken: drop this fetch, fetch again from the top.
                    self.woken();
                    return true;
                }
                Wake::Applied(o) => {
                    self.merge(o);
                    self.maybe_start_login();
                    let _ = self.report().await;
                }
                Wake::LoginDue => self.login_fetched(),
                Wake::LoginDone(b) => {
                    self.login_done(b);
                    let _ = self.report().await;
                }
                Wake::GateOpen => self.open_reports().await,
                Wake::SideChanged | Wake::Report => {
                    let _ = self.report().await;
                }
                Wake::Reapply => self.request_apply(),
                _ => {}
            }
        };
        let wait = self.take_fetched(outcome).await;
        // The fetch is back (whatever it brought): the waiting logins may run (after the apply of new settings).
        self.login_fetched();
        match wait {
            Some(d) => !matches!(
                self.wait(Some(later(d)), shutdown, wake).await,
                Wake::Shutdown
            ),
            None => true,
        }
    }

    /// 拒收后这一次要等多久，并把下一次的翻倍（上限 FALLBACK_SECS）。
    fn next_reject_backoff(&mut self) -> Duration {
        let d = self.reject_backoff;
        let cap = Duration::from_secs(FALLBACK_SECS).max(self.cfg.reject_wait);
        self.reject_backoff = (d * 2).min(cap);
        d
    }

    /// How long to wait after this failed fetch (ruling 59, [`crate::backoff`]): `backoff_start`
    /// doubled per consecutive failure, capped at `backoff_max`, times a random factor in
    /// [0.8, 1.2]. Every failed fetch round takes this path — a 503, a failed connection, a timeout,
    /// and also a 401, another unexpected answer or a bundle that could not be stored (as before
    /// the jitter); a rejected bundle waits per [`Self::next_reject_backoff`] instead.
    fn next_backoff(&mut self) -> Duration {
        let d = crate::backoff::backoff(
            self.backoff_attempt,
            self.cfg.backoff_start,
            self.cfg.backoff_max,
            self.cfg.jitter.unit(),
        );
        self.backoff_attempt = self.backoff_attempt.saturating_add(1);
        d
    }
}

fn failed(item: &str, detail: String) -> ItemResult {
    ItemResult {
        item: item.into(),
        ok: false,
        detail: Some(detail),
    }
}

/// The quiet value changed; never completes once its sender is gone (so `select!` does not spin).
async fn quiet_changed(rx: &mut crate::quiet::QuietRx) {
    if rx.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// 这个通知到了（没有时永远等着）。
async fn gate_opened(g: &Option<Arc<Notify>>) {
    match g {
        Some(n) => n.notified().await,
        None => std::future::pending().await,
    }
}

/// The sign-in scripts running now.
type Running = std::collections::HashMap<tokio::task::Id, (u32, Option<String>)>;

/// 某个人的 login 脚本跑完（阻塞线程出错时为 None）；没有在跑的时永远等着。取消安全：`join_next` 被别的分支
/// 抢先时不丢结果。
async fn login_finished(
    tasks: &mut tokio::task::JoinSet<Batch>,
    running: &mut Running,
) -> Option<(Batch, Option<String>)> {
    let Some(r) = tasks.join_next_with_id().await else {
        return std::future::pending().await;
    };
    match r {
        Ok((id, b)) => {
            let school = running.remove(&id).and_then(|(_, school)| school);
            Some((b, school))
        }
        Err(e) => {
            running.remove(&e.id());
            log::warn!("the login script thread crashed: {e}");
            None
        }
    }
}

/// `now + d`, or far in the future when that does not fit.
fn later(d: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(d)
        .unwrap_or_else(|| now + Duration::from_secs(100 * 365 * 24 * 3600))
}

/// Reached `t` (never, without one).
async fn until_due(t: Option<Instant>) {
    match t {
        Some(t) => sleep_until(t).await,
        None => std::future::pending().await,
    }
}

/// The next event of the MQTT task; None once its channel closed. Without one, never.
/// Cancel-safe (`mpsc::Receiver::recv`).
async fn next_push(
    rx: &mut Option<mpsc::Receiver<(String, PushEvent)>>,
) -> Option<(String, PushEvent)> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// 到了 `t`（没有时永远等着）。
async fn login_due(t: Option<Instant>) {
    match t {
        Some(t) => sleep_until(t).await,
        None => std::future::pending().await,
    }
}

/// `root` 下的绝对路径 `abs`（生产 root 是 `/`）。
fn cfg_root_join(root: &Path, abs: &str) -> PathBuf {
    root.join(abs.trim_start_matches('/'))
}

/// 应用任务的下一份结果；没有应用任务（或它已退出）时永远等着。
async fn next_outcome(w: &mut Option<ApplyHandle>) -> ApplyOutcome {
    if let Some(h) = w {
        if let Some(o) = h.next_outcome().await {
            return o;
        }
    }
    std::future::pending().await
}

/// Which version and which group this computer runs now. Without settings it is free.
fn placement_for(bundle: Option<&Package>, ident: &DeviceIdent) -> Placement {
    let Some(loaded) = bundle.and_then(|b| crate::apply::load_settings(&b.contents, ident).ok())
    else {
        return free_placement();
    };
    Placement {
        settings_version: Some(loaded.settings.version),
        device_group: loaded.device.group.clone(),
    }
}

/// A free computer: no settings, no group.
fn free_placement() -> Placement {
    Placement {
        settings_version: None,
        device_group: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::{NullApplier, RecordingApplier};
    use crate::join::tests::{Computer, Platform, SCHOOL_A, SCHOOL_B};
    use bundle::push::InboxPage;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const USER: &str = "alice@a.example";

    fn cfg_of(pc: &Computer) -> AgentConfig {
        AgentConfig {
            state_dir: pc.state(),
            dmi_dir: pc.dmi(),
            os_release: pc.tmp.path().join("os-release"),
            root: pc.root(),
            ..AgentConfig::default()
        }
    }

    async fn agent_of(pc: &Computer, applier: Arc<dyn Applier>) -> Agent {
        Agent::start(cfg_of(pc), applier, Mode::Local, false)
            .await
            .unwrap()
    }

    /// A computer of the stand-in platform that joined school A at a sign-in.
    async fn joined(p: &Platform, serial: &str) -> Computer {
        let pc = Computer::new(&p.base, serial);
        pc.install_descriptor(&p.base);
        pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
        pc.joins(USER).await;
        pc
    }

    /// A local-mode agent of a computer joined to one school whose platform is `server` (the stored package does not
    /// open: no settings).
    async fn inbox_agent(dir: &Path, server: &MockServer) -> Agent {
        let pc = Computer::new(&server.uri(), "PF-INBOX");
        pc.install_descriptor(&server.uri());
        let cred = school::test_join(&pc.state(), &pc.root(), SCHOOL_A, USER).credential;
        let mut cfg = cfg_of(&pc);
        // The computer's files live as long as the test's directory.
        let keep = dir.join("pc");
        std::fs::rename(pc.tmp.path(), &keep).unwrap();
        for p in [
            &mut cfg.state_dir,
            &mut cfg.dmi_dir,
            &mut cfg.os_release,
            &mut cfg.root,
        ] {
            *p = keep.join(p.strip_prefix(pc.tmp.path()).unwrap());
        }
        let agent = Agent::start(cfg, Arc::new(NullApplier), Mode::Local, false)
            .await
            .unwrap();
        assert_eq!(agent.machine.ident.device_id, cred.device_id);
        assert_eq!(agent.client().map(|c| c.cred().clone()), Some(cred));
        agent
    }

    async fn inbox_server() -> MockServer {
        let srv = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/device/v2/inbox"))
            .respond_with(ResponseTemplate::new(200).set_body_json(InboxPage {
                messages: vec![],
                last_seq: 0,
            }))
            .mount(&srv)
            .await;
        srv
    }

    async fn inbox_gets(srv: &MockServer) -> usize {
        srv.received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/api/device/v2/inbox")
            .count()
    }

    /// Boot applies the stored settings without the network (the descriptor's origin answers nothing); a free
    /// computer applies the free settings.
    #[tokio::test]
    async fn boot_applies_stored_settings_without_network() {
        let p = Platform::start().await;
        let pc = joined(&p, "PF-BOOT").await;
        pc.install_descriptor("http://127.0.0.1:9");
        let rec = Arc::new(RecordingApplier::default());
        let mut agent = agent_of(&pc, rec.clone()).await;
        assert_eq!(agent.bundle.as_ref().map(|b| b.version), agent.version());
        agent.apply_direct(Phase::Boot).await;
        assert_eq!(rec.calls().len(), 1, "the school's settings applied");
        assert!(rec.free_calls().is_empty());
        assert_eq!(agent.placement.settings_version, agent.version());

        let free = Computer::new("http://127.0.0.1:9", "PF-FREE");
        free.install_descriptor("http://127.0.0.1:9");
        let rec = Arc::new(RecordingApplier::default());
        let mut agent = agent_of(&free, rec.clone()).await;
        assert!(agent.school.is_none());
        agent.apply_direct(Phase::Boot).await;
        assert!(rec.calls().is_empty());
        assert_eq!(rec.free_calls(), vec![Phase::Boot]);
    }

    /// The sign-in joined the computer in pam-session (another process); the wake that follows makes the agent take
    /// the school, the credential and the settings, and fetch.
    #[tokio::test]
    async fn school_is_taken_on_the_wake_after_sign_in() {
        let p = Platform::start().await;
        let pc = Computer::new(&p.base, "PF-WAKE");
        pc.install_descriptor(&p.base);
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        assert!(agent.school.is_none() && agent.client().is_none());
        pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
        let school = pc.joins(USER).await;
        agent.woken();
        assert_eq!(agent.school.as_ref(), Some(&school));
        assert_eq!(
            agent.bundle.as_ref().map(|b| b.version),
            Some(school.version)
        );
        assert_eq!(agent.machine.ident.device_id, pc.device_id());
        assert!(agent.client().is_some());
        assert!(agent.sync_settings && agent.sync_inbox);
        // A newer publish is fetched and taken.
        let v = p.publish(SCHOOL_A, "").await;
        agent.fetch_once().await.unwrap();
        assert_eq!(agent.version(), Some(v));
        assert_eq!(agent.bundle.as_ref().map(|b| b.version), Some(v));
    }

    /// [Select] / SessionInSelected: a second school joined in pam-session is taken on the wake; selecting the first
    /// again (the support host, another process) applies its stored package on the next wake, without the network.
    #[tokio::test]
    async fn select_applies_the_cached_package_without_network() {
        let p = Platform::start().await;
        let pc = joined_two(&p, "PF-SELECT").await;
        let a_version = pc.schools().get(SCHOOL_A).unwrap().version;
        // The platform is gone from here on.
        pc.install_descriptor("http://127.0.0.1:9");
        let rec = Arc::new(RecordingApplier::default());
        let mut agent = agent_of(&pc, rec.clone()).await;
        assert_eq!(
            agent.school.as_ref().map(|s| s.school_id.as_str()),
            Some(SCHOOL_B)
        );
        assert_eq!(
            agent.clients.borrow().len(),
            2,
            "one device API per joined school"
        );
        {
            let lock = school::lock(&pc.state(), school::LOCK_TIMEOUT).unwrap();
            assert!(school::select(&lock, &pc.root(), SCHOOL_A, None).unwrap());
        }
        agent.woken();
        assert_eq!(
            agent.school.as_ref().map(|s| s.school_id.as_str()),
            Some(SCHOOL_A)
        );
        assert_eq!(agent.bundle.as_ref().map(|b| b.version), Some(a_version));
        assert_eq!(agent.machine.ident.device_id, pc.cred(SCHOOL_A).device_id);
        agent.apply_direct(Phase::Full).await;
        assert_eq!(
            rec.calls().len(),
            1,
            "the selected school's settings applied"
        );
        // A wake with nothing changed takes nothing.
        assert!(!agent.take_schools());
    }

    /// The apply of the selected school's package, with nothing more to apply, names that school for `agent school
    /// select` (it waits for it).
    #[tokio::test]
    async fn an_apply_with_nothing_pending_names_the_selected_school() {
        let p = Platform::start().await;
        let pc = joined_two(&p, "PF-APPLIED").await;
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        let f = pc.root().join(crate::school_cmd::APPLIED_FILE);
        let outcome = |school: &str, in_force: bool| ApplyOutcome {
            school: Some(school.into()),
            results: vec![],
            script_hashes: BTreeMap::new(),
            had_failures: !in_force,
            in_force,
            gave_back: false,
            interim: false,
        };
        // A round that was held back, and one of the school selected before, name nobody.
        agent.merge(outcome(SCHOOL_B, false));
        agent.merge(outcome(SCHOOL_A, true));
        assert!(!f.exists());
        agent.merge(outcome(SCHOOL_B, true));
        assert_eq!(std::fs::read_to_string(&f).unwrap(), SCHOOL_B);
        // The worker selected the school before again: the agent follows.
        let lock = school::lock(&pc.state(), school::LOCK_TIMEOUT).unwrap();
        school::select(&lock, &pc.root(), SCHOOL_A, None).unwrap();
        drop(lock);
        agent.merge(ApplyOutcome {
            gave_back: true,
            ..outcome(SCHOOL_B, false)
        });
        assert_eq!(agent.school.as_ref().unwrap().school_id, SCHOOL_A);
    }

    /// What one school's settings left (files, scripts, apps) is never reported to another: not after the switch, and not
    /// when a round or a sign-in script of the first school ends only then. What is about the computer stays.
    #[tokio::test]
    async fn results_of_the_last_school_are_not_reported_to_the_next() {
        let p = Platform::start().await;
        let pc = joined_two(&p, "PF-PRIVATE").await;
        // Both schools have a sign-in script of the same path.
        let text =
            "[school]\nname = \"x\"\n[user_defaults]\nscripts = [{ path = \"files/a.sh\" }]\n";
        let files = serde_json::json!({ "files/a.sh": "IyEvYmluL3NoCg==" });
        for school in [SCHOOL_A, SCHOOL_B] {
            let body = serde_json::json!({
                "school_id": school, "settings_text": text, "files": files.clone(),
            });
            p.admin("publish", body).await;
        }
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        agent.fetch_once().await.unwrap();
        let item = |item: &str| ItemResult {
            item: item.into(),
            ok: true,
            detail: Some("of the last school".into()),
        };
        let outcome = |school: &str, name: &str| ApplyOutcome {
            school: Some(school.into()),
            results: vec![item(name)],
            script_hashes: BTreeMap::from([(name.to_string(), "sha".to_string())]),
            had_failures: false,
            in_force: true,
            gave_back: false,
            interim: false,
        };
        let batch = || Batch {
            uid: 1001,
            hashes: BTreeMap::new(),
            results: vec![item("login-script:files/a.sh")],
        };
        let items = |a: &Agent| -> Vec<String> {
            let r = a.status_report().results;
            r.into_iter().map(|r| r.item).collect()
        };
        agent.merge(outcome(SCHOOL_B, "/etc/skel/b.pdf"));
        agent.login_done(Some((batch(), Some(SCHOOL_B.into()))));
        for name in ["deb-apps", "deb:b-app", "flatpak:org.b", "luks"] {
            agent.side.lock().unwrap().insert(name.into(), item(name));
        }
        let of_b = items(&agent);
        for own in ["/etc/skel/b.pdf", "login-script:files/a.sh", "deb:b-app"] {
            assert!(of_b.iter().any(|i| i == own), "{of_b:?}");
        }
        {
            let lock = school::lock(&pc.state(), school::LOCK_TIMEOUT).unwrap();
            assert!(school::select(&lock, &pc.root(), SCHOOL_A, None).unwrap());
        }
        agent.woken();
        assert_eq!(items(&agent), ["luks"]);

        // Both end only now. What they did to the computer is still recorded.
        agent.merge(outcome(SCHOOL_B, "/etc/skel/late.pdf"));
        agent.login_done(Some((batch(), Some(SCHOOL_B.into()))));
        assert_eq!(items(&agent), ["luks"]);
        assert!(agent.state.script_hashes.contains_key("/etc/skel/late.pdf"));

        agent.merge(outcome(SCHOOL_A, "/etc/skel/a.pdf"));
        assert_eq!(items(&agent), ["/etc/skel/a.pdf", "luks"]);

        // Back at B: the script does not run again for a person it ran for, so its result is still there.
        {
            let lock = school::lock(&pc.state(), school::LOCK_TIMEOUT).unwrap();
            assert!(school::select(&lock, &pc.root(), SCHOOL_B, None).unwrap());
        }
        agent.woken();
        assert_eq!(items(&agent), ["login-script:files/a.sh", "luks"]);
    }

    /// Contract 1 of the interface with the sign-in screen: every start writes the public view of the schools again
    /// (a write that failed before, or a view lost with /var/lib/os-public, comes back).
    #[tokio::test]
    async fn every_start_publishes_the_schools() {
        let p = Platform::start().await;
        let pc = joined_two(&p, "PF-PUBLIC").await;
        let f = pc.root().join(crate::school::PUBLIC_FILE);
        std::fs::remove_file(&f).unwrap();
        let _agent = agent_of(&pc, Arc::new(NullApplier)).await;
        let view: crate::school::PublicSchools =
            serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        assert_eq!(view.selected, SCHOOL_B);
        assert_eq!(view.schools.len(), 2);
    }

    fn school_policy(paths: &SysPaths) {
        let p = crate::system::login::LoginPolicy {
            from_bundle: true,
            user_layer: true,
            ..crate::system::login::free_policy()
        };
        crate::system::login::write_policy(paths, &p).unwrap();
    }

    fn cleans(paths: &SysPaths) -> bool {
        crate::system::login::policy_at(paths).unwrap().from_bundle
    }

    /// Licence.tla AnsLock..AnsWrite: every joined school's report is answered, and each answer counts, the selected
    /// school's and the others'. A platform that says nothing changes nothing.
    #[tokio::test]
    async fn the_answers_to_the_reports_stop_and_start_the_cleanup() {
        let p = Platform::start().await;
        let pc = joined_two(&p, "PF-LICENCE").await;
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        agent.mode = Mode::Resident;
        agent.reports_held = false;
        let paths = sys_paths(&agent.cfg);
        school_policy(&paths);
        agent.report().await.unwrap();
        assert!(cleans(&paths), "204");
        for school in [SCHOOL_A, SCHOOL_B] {
            p.licence(school, "ended").await;
            agent.report().await.unwrap();
            assert!(!cleans(&paths), "{school}");
            p.licence(school, "ok").await;
            agent.report().await.unwrap();
            assert!(cleans(&paths), "{school}");
        }
    }

    /// Licence.tla Start: a power cut between the answer and the policy. The jobs start after this.
    #[tokio::test]
    async fn every_start_writes_the_policy_from_the_answers() {
        let p = Platform::start().await;
        let pc = joined(&p, "PF-CUT").await;
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        agent.mode = Mode::Resident;
        agent.reports_held = false;
        let paths = sys_paths(&agent.cfg);
        p.licence(SCHOOL_A, "ended").await;
        agent.report().await.unwrap();
        drop(agent);
        school_policy(&paths);
        let _agent = agent_of(&pc, Arc::new(NullApplier)).await;
        assert!(!cleans(&paths));
    }

    /// No home is removed while the list of schools cannot be read or names none. The jobs start after this.
    #[tokio::test]
    async fn a_start_that_does_not_know_the_schools_stops_the_cleanup() {
        use crate::system::login::{free_policy, policy_at, write_policy, LoginPolicy};
        let p = Platform::start().await;
        let pc = joined(&p, "PF-INDEX").await;
        let paths = sys_paths(&cfg_of(&pc));
        let index = paths.state_dir.join(school::SCHOOLS_FILE);
        let whole = std::fs::read(&index).unwrap();
        let cleans = LoginPolicy {
            from_bundle: true,
            user_layer: true,
            ..free_policy()
        };
        let stopped = LoginPolicy {
            from_bundle: false,
            ..cleans.clone()
        };
        write_policy(&paths, &cleans).unwrap();
        drop(agent_of(&pc, Arc::new(NullApplier)).await);
        assert_eq!(policy_at(&paths).as_ref(), Some(&cleans), "the whole list");
        let none = serde_json::to_vec(&school::Schools::default()).unwrap();
        let half = &whole[..whole.len() / 2];
        for (what, bytes) in [
            ("damaged", Some(&b"{not json"[..])),
            ("an empty file", Some(&b""[..])),
            ("cut short", Some(half)),
            ("a field is missing", Some(&b"{\"joined\":[]}"[..])),
            ("no school in it", Some(&none[..])),
            ("gone", None),
        ] {
            write_policy(&paths, &cleans).unwrap();
            match bytes {
                Some(b) => std::fs::write(&index, b).unwrap(),
                None => std::fs::remove_file(&index).unwrap(),
            }
            drop(agent_of(&pc, Arc::new(NullApplier)).await);
            assert_eq!(policy_at(&paths).as_ref(), Some(&stopped), "{what}");
        }
    }

    /// Nor while the school lock cannot be taken.
    #[tokio::test]
    async fn a_start_without_the_school_lock_stops_the_cleanup() {
        use crate::system::login::{free_policy, policy_at, write_policy, LoginPolicy};
        let p = Platform::start().await;
        let pc = joined(&p, "PF-LOCK").await;
        let paths = sys_paths(&cfg_of(&pc));
        let cleans = LoginPolicy {
            from_bundle: true,
            user_layer: true,
            ..free_policy()
        };
        write_policy(&paths, &cleans).unwrap();
        let lock = paths.state_dir.join("school.lock");
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir(&lock).unwrap();
        drop(agent_of(&pc, Arc::new(NullApplier)).await);
        let stopped = LoginPolicy {
            from_bundle: false,
            ..cleans
        };
        assert_eq!(policy_at(&paths), Some(stopped));
    }

    /// A login step that did not get the lock stops the cleanup and fails. The next wake runs it again, also with a
    /// platform that never says anything about the licence.
    #[tokio::test]
    async fn a_login_step_without_the_lock_is_run_again_on_the_next_wake() {
        use crate::system::{login, Env, Step, SystemApplier};
        fn step(ctx: &crate::apply::ApplyContext, env: &mut Env) -> Vec<ItemResult> {
            login::run_in(ctx, env, Duration::from_millis(100))
        }
        // Shorter than the worker's own retry (RETRY_MIN_SECS): only the wake can bring the second round.
        async fn round(agent: &mut Agent) {
            loop {
                let next = next_outcome(&mut agent.worker);
                let o = tokio::time::timeout(Duration::from_secs(30), next)
                    .await
                    .unwrap();
                let last = !o.interim;
                agent.merge(o);
                if last {
                    return;
                }
            }
        }
        let p = Platform::start().await;
        let pc = joined(&p, "PF-NOLOCK").await;
        let paths = sys_paths(&cfg_of(&pc));
        let decl = pc.root().join("usr/lib/arbella-os/authd/oidc-broker.conf");
        std::fs::create_dir_all(decl.parent().unwrap()).unwrap();
        std::fs::write(decl, "[authd]\nname = OIDC\n").unwrap();
        let login = Step {
            name: "login",
            fast: true,
            run: step,
            free: None,
        };
        let runner = Arc::new(crate::runner::FakeRunner::new());
        let applier = SystemApplier::with_steps(paths.clone(), runner, vec![login]);
        let mut agent = Agent::start(cfg_of(&pc), Arc::new(applier), Mode::Resident, false)
            .await
            .unwrap();
        // Somebody holds the lock for the whole round, which runs the step twice: the school is new to this computer.
        let held = school::lock(&paths.state_dir, Duration::from_millis(500)).unwrap();
        agent.request_apply();
        round(&mut agent).await;
        assert!(!cleans(&paths));
        drop(held);
        agent.report().await.unwrap();
        assert!(!cleans(&paths), "204 says nothing");
        agent.woken();
        round(&mut agent).await;
        assert!(cleans(&paths));
    }

    /// End to end against the stand-in with two schools (Join.tla Select, RemoveFirst, SessionInSelected): the
    /// computer joins A, then B (selected); the sign-in screen's `select` of A returns once the agent has applied
    /// A, and the agent then speaks for A first; the local removal of A leaves B selected, the broker's file naming
    /// B, and the agent with B's credential only, which fetches B's settings. A's person's home stays, and is there
    /// when they join A again.
    #[tokio::test]
    async fn two_schools_end_to_end_select_then_remove_locally() {
        let p = Platform::start().await;
        let pc = joined_two(&p, "PF-E2E2").await;
        let paths = sys_paths(&cfg_of(&pc));
        let work = |who: &str| pc.root().join("home").join(who).join("work.txt");
        for who in [USER, BOB] {
            std::fs::create_dir_all(pc.root().join("home").join(who)).unwrap();
            std::fs::write(work(who), who).unwrap();
        }
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        assert_eq!(agent.school.as_ref().unwrap().school_id, SCHOOL_B);
        let key_a = school::school_key(SCHOOL_A);
        let (sel_paths, sel_key) = (paths.clone(), key_a.clone());
        let select = std::thread::spawn(move || {
            crate::school_cmd::select(
                &sel_paths,
                &sel_key,
                &crate::runner::FakeRunner::new(),
                Duration::from_secs(20),
            )
        });
        // The agent's wake (USR1): it takes the selection and applies it.
        while pc.selected().as_deref() != Some(SCHOOL_A) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        agent.woken();
        agent.merge(ApplyOutcome {
            school: Some(SCHOOL_A.into()),
            results: vec![],
            script_hashes: BTreeMap::new(),
            had_failures: false,
            in_force: true,
            gave_back: false,
            interim: false,
        });
        assert!(select.join().unwrap().unwrap(), "select answered ok");
        assert_eq!(agent.school.as_ref().unwrap().school_id, SCHOOL_A);
        assert_eq!(pc.expected_org().as_deref(), Some(SCHOOL_A));
        // Remove A on the computer.
        let runner = crate::runner::FakeRunner::new();
        assert!(crate::school_cmd::remove(&paths, &key_a, &runner).unwrap());
        agent.woken();
        assert_eq!(pc.selected().as_deref(), Some(SCHOOL_B));
        assert_eq!(pc.expected_org().as_deref(), Some(SCHOOL_B));
        for who in [USER, BOB] {
            assert_eq!(
                std::fs::read_to_string(work(who)).ok().as_deref(),
                Some(who)
            );
        }
        let view: school::PublicSchools =
            serde_json::from_slice(&std::fs::read(pc.root().join(school::PUBLIC_FILE)).unwrap())
                .unwrap();
        let ids: Vec<&str> = view.schools.iter().map(|s| s.id.as_str()).collect();
        assert_eq!((view.selected.as_str(), ids), (SCHOOL_B, vec![SCHOOL_B]));
        let creds: Vec<String> = agent
            .clients
            .borrow()
            .iter()
            .map(|c| c.cred().device_id.clone())
            .collect();
        assert_eq!(creds, [pc.cred(SCHOOL_B).device_id]);
        let vb = p.publish(SCHOOL_B, "").await;
        agent.fetch_once().await.unwrap();
        assert_eq!(agent.school.as_ref().unwrap().version, vb);
        pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
        pc.joins(USER).await;
        agent.woken();
        assert_eq!(pc.selected().as_deref(), Some(SCHOOL_A));
        assert_eq!(std::fs::read_to_string(work(USER)).unwrap(), USER);
    }

    const BOB: &str = "bob@b.example";

    /// A computer that joined school A, then school B (selected).
    async fn joined_two(p: &Platform, serial: &str) -> Computer {
        let pc = joined(p, serial).await;
        pc.hand_over(BOB, SCHOOL_B, &p.token(BOB, Some(SCHOOL_B)).await);
        pc.joins(BOB).await;
        pc
    }

    /// [Fetch] per school with its credential: a new version of each joined school is stored for that school; the
    /// selected school's is taken (PackageOfItsSchool, VersionNeverDecreases).
    #[tokio::test]
    async fn fetch_asks_each_joined_school_with_its_credential() {
        let p = Platform::start().await;
        let pc = joined_two(&p, "PF-FETCH2").await;
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        let va = p.publish(SCHOOL_A, "").await;
        let vb = p.publish(SCHOOL_B, "").await;
        agent.fetch_once().await.unwrap();
        let s = pc.schools();
        assert_eq!(s.get(SCHOOL_A).unwrap().version, va);
        assert_eq!(s.get(SCHOOL_B).unwrap().version, vb);
        assert_eq!(agent.version(), Some(vb));
        assert_eq!(agent.bundle.as_ref().map(|b| b.version), Some(vb));
    }

    /// Status per school (protocol §4.4): each joined school gets a report with its own credential and device id,
    /// naming its own settings version.
    #[tokio::test]
    async fn status_goes_to_each_joined_school() {
        let p = Platform::start().await;
        p.publish(SCHOOL_B, "").await;
        let pc = joined_two(&p, "PF-STATUS2").await;
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        agent.mode = Mode::Resident;
        agent.reports_held = false;
        agent.report().await.unwrap();
        let devices = p.devices().await;
        for id in [SCHOOL_A, SCHOOL_B] {
            let s = pc.schools().get(id).unwrap().clone();
            let d = devices
                .iter()
                .find(|d| d["device_id"] == s.credential.device_id)
                .unwrap();
            assert_eq!(d["status"]["settings_version"], s.version, "{id}: {d}");
        }
    }

    /// Add-ons per school (protocol §4.6): the inbox of each joined school is synced with its credential.
    #[tokio::test]
    async fn inbox_synced_per_school_with_its_credential() {
        let (dir, srv) = (tempfile::tempdir().unwrap(), inbox_server().await);
        let mut agent = inbox_agent(dir.path(), &srv).await;
        let a = agent.machine.ident.device_id.clone();
        let b = school::test_join(&agent.cfg.state_dir, &agent.cfg.root, SCHOOL_B, BOB);
        agent.woken();
        agent.maybe_sync_inbox().await;
        let devices: BTreeSet<String> = srv
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/api/device/v2/inbox")
            .map(|r| r.headers["X-Arbella-Device"].to_str().unwrap().to_string())
            .collect();
        assert_eq!(devices, BTreeSet::from([a, b.credential.device_id]));
    }

    /// A settings doorbell is compared with the version of the school whose credential it came with.
    #[tokio::test]
    async fn settings_doorbell_is_compared_per_school() {
        let p = Platform::start().await;
        p.publish(SCHOOL_B, "").await;
        p.publish(SCHOOL_B, "").await;
        let pc = joined_two(&p, "PF-BELL").await;
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        let a = pc.schools().get(SCHOOL_A).unwrap().clone();
        assert!(agent.version().unwrap() > a.version + 1);
        agent.sync_settings = false;
        let dev = a.credential.device_id.clone();
        agent
            .on_push(dev.clone(), PushEvent::Bell(Doorbell::Settings(a.version)))
            .await;
        assert!(!agent.sync_settings);
        agent
            .on_push(dev, PushEvent::Bell(Doorbell::Settings(a.version + 1)))
            .await;
        assert!(agent.sync_settings);
    }

    /// The person whose sign-in joined the computer gets a notice naming the school (design §6.3.2), once.
    #[tokio::test]
    async fn the_sign_in_that_joined_sees_a_notice() {
        let p = Platform::start().await;
        let pc = Computer::new(&p.base, "PF-NOTICE");
        pc.install_descriptor(&p.base);
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        agent.mode = Mode::Resident;
        let r = Arc::new(crate::runner::FakeRunner::new());
        agent.login.runner = r.clone();
        pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
        let school = pc.joins(USER).await;
        // the sign-in wakes the agent for the school's settings before its session is queued: the notice is kept
        agent.woken();
        login_queue::enqueue_at(&pc.root(), 1001, r.as_ref()).unwrap();
        agent.woken();
        let want = format!("This computer joined {}.", school.school_name);
        let seen = |r: &crate::runner::FakeRunner| {
            r.calls()
                .iter()
                .filter(|c| c.contains("notify-send") && c.ends_with(&want))
                .count()
        };
        for _ in 0..50 {
            if seen(&r) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(seen(&r), 1, "{:?}", r.calls());
        // The next sign-in, no new school: no notice.
        login_queue::enqueue_at(&pc.root(), 1001, r.as_ref()).unwrap();
        agent.woken();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(seen(&r), 1, "{:?}", r.calls());
    }

    /// A removal on the computer leaves the homes: what ran in them is not forgotten by it.
    #[tokio::test]
    async fn a_local_removal_forgets_no_login_script() {
        let p = Platform::start().await;
        let pc = joined_two(&p, "PF-SCRIPTS-KEPT").await;
        let paths = sys_paths(&cfg_of(&pc));
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        let r = Arc::new(crate::runner::FakeRunner::new());
        for (uid, who) in [(1001, USER), (1002, BOB)] {
            std::fs::create_dir_all(pc.root().join("home").join(who)).unwrap();
            let line = format!("{who}:x:{uid}:{uid}::/home/{who}:/bin/bash\n");
            for _ in 0..8 {
                r.respond(
                    &format!("getent passwd {uid}"),
                    crate::runner::Output::ok(&line),
                );
            }
            agent
                .state
                .login_script_hashes
                .insert(format!("{uid}:scripts/a.sh"), "h".into());
        }
        agent.login.runner = r.clone();
        let before = agent.state.login_script_hashes.clone();
        let key_a = school::school_key(SCHOOL_A);
        assert!(crate::school_cmd::remove(&paths, &key_a, r.as_ref()).unwrap());
        agent.woken();
        assert_eq!(agent.state.login_script_hashes, before);
    }

    /// The person of a school reset by the platform comes back to an empty home folder: the scripts that ran in the old one run again. Who
    /// kept their home folder, and an account nobody can name now, keep what they have run.
    #[tokio::test]
    async fn a_removed_persons_login_scripts_run_again() {
        let p = Platform::start().await;
        let pc = joined_two(&p, "PF-SCRIPTS").await;
        for who in [USER, BOB] {
            std::fs::create_dir_all(pc.root().join("home").join(who)).unwrap();
        }
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        let r = Arc::new(crate::runner::FakeRunner::new());
        // An answer is used once: enough of them for every look
        for _ in 0..8 {
            for (uid, who) in [(1001, USER), (1002, BOB)] {
                let line = format!("{who}:x:{uid}:{uid}::/home/{who}:/bin/bash\n");
                r.respond(
                    &format!("getent passwd {uid}"),
                    crate::runner::Output::ok(&line),
                );
            }
            r.respond("getent passwd 1003", crate::runner::Output::fail(2, ""));
        }
        agent.login.runner = r.clone();
        for uid in [1001, 1002, 1003] {
            agent
                .state
                .login_script_hashes
                .insert(format!("{uid}:scripts/a.sh"), "h".into());
        }
        {
            let lock =
                school::lock(&cfg_of(&pc).state_dir, std::time::Duration::from_secs(1)).unwrap();
            let delete = crate::removal::Homes::Delete;
            assert!(crate::removal::remove_locally(
                &lock,
                &pc.root(),
                SCHOOL_A,
                delete,
                r.as_ref()
            )
            .unwrap());
        }
        agent.woken();
        let left: Vec<&String> = agent.state.login_script_hashes.keys().collect();
        assert_eq!(left, ["1002:scripts/a.sh", "1003:scripts/a.sh"]);

        // A wake between the two halves of a removal (the index is saved, the homes are still there), and then the
        // removal's own, which finds the index as it was
        let sch_b = school::load(&cfg_of(&pc).state_dir)
            .unwrap()
            .selected()
            .unwrap()
            .school_id
            .clone();
        {
            let lock =
                school::lock(&cfg_of(&pc).state_dir, std::time::Duration::from_secs(1)).unwrap();
            school::remove(&lock, &pc.root(), &sch_b).unwrap();
        }
        agent.woken();
        assert_eq!(agent.state.login_script_hashes.len(), 2);
        std::fs::remove_dir_all(pc.root().join("home").join(BOB)).unwrap();
        agent.woken();
        let left: Vec<&String> = agent.state.login_script_hashes.keys().collect();
        assert_eq!(left, ["1003:scripts/a.sh"]);
    }

    /// A join delivers the package, so it counts as a successful fetch: a computer that joined and never fetched
    /// again is stale once [`crate::config::STALE_WARN_DAYS`] days have passed since the join, and not before; the
    /// time survives a restart.
    #[tokio::test]
    async fn join_counts_as_a_successful_fetch() {
        let p = Platform::start().await;
        let pc = Computer::new(&p.base, "PF-JOINOK");
        pc.install_descriptor(&p.base);
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
        let before = Utc::now();
        pc.joins(USER).await;
        agent.woken();
        let days = chrono::Duration::days(crate::config::STALE_WARN_DAYS);
        let stale = |last, at| crate::report::is_stale(last, at);
        let last = agent.state.last_fetch_ok;
        assert!(!stale(last, before + days - chrono::Duration::hours(1)));
        assert!(stale(last, Utc::now() + days + chrono::Duration::hours(1)));
        let saved = crate::state::load(&pc.state()).unwrap().last_fetch_ok;
        assert_eq!(saved, last);
    }

    /// The status carries the installed Chrome version, null without Chrome.
    #[tokio::test]
    async fn status_carries_the_installed_chrome_version() {
        let p = Platform::start().await;
        let pc = joined(&p, "PF-CHROME").await;
        let agent = agent_of(&pc, Arc::new(NullApplier)).await;
        assert_eq!(agent.status_report().chrome_version, None);
        let ext = pc.root().join("var/lib/extensions/google-chrome");
        std::fs::create_dir_all(&ext).unwrap();
        std::fs::write(ext.join(".os-version"), "155.0.8059.39-1\n").unwrap();
        assert_eq!(
            agent.status_report().chrome_version.as_deref(),
            Some("155.0.8059.39-1")
        );
    }

    /// A refused envelope is reported as the `settings` item with its §5.4 code, also after a restart.
    #[tokio::test]
    async fn refused_settings_are_reported_with_their_code() {
        let p = Platform::start().await;
        let pc = joined(&p, "PF-REFUSE").await;
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        let sha = "ab".repeat(32);
        agent
            .take_fetched((
                Ok(Fetched::Refused {
                    code: "signature_invalid",
                    sha256: sha.clone(),
                }),
                vec![],
            ))
            .await;
        let want = failed(SETTINGS_ITEM, "signature_invalid".into());
        assert_eq!(agent.status_report().results.first(), Some(&want));
        let agent = agent_of(&pc, Arc::new(NullApplier)).await;
        assert!(agent.state.refused_before(&sha));
        assert_eq!(agent.status_report().results.first(), Some(&want));
    }

    /// The status reaches the platform with the settings version; 7 days without a successful fetch is `stale`.
    #[tokio::test]
    async fn status_reaches_the_platform_and_says_stale() {
        let p = Platform::start().await;
        let pc = joined(&p, "PF-STATUS").await;
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        agent.mode = Mode::Resident;
        agent.reports_held = false;
        agent.state.last_fetch_ok = Some(Utc::now() - chrono::TimeDelta::days(8));
        agent.report().await.unwrap();
        let devices = p.devices().await;
        let d = devices
            .iter()
            .find(|d| d["device_id"] == pc.device_id())
            .unwrap();
        assert_eq!(d["status"]["stale"], true, "{d}");
        assert_eq!(
            d["status"]["settings_version"],
            agent.version().unwrap(),
            "{d}"
        );
    }

    /// A free computer fetches, reports and syncs nothing.
    #[tokio::test]
    async fn free_computer_fetches_and_reports_nothing() {
        let srv = MockServer::start().await;
        let pc = Computer::new(&srv.uri(), "PF-NOTHING");
        pc.install_descriptor(&srv.uri());
        let mut agent = agent_of(&pc, Arc::new(NullApplier)).await;
        agent.mode = Mode::Resident;
        agent.reports_held = false;
        agent.sync_settings = true;
        agent.sync_inbox = true;
        let (shutdown, wake) = (CancellationToken::new(), Notify::new());
        assert!(agent.cycle(&shutdown, &wake).await);
        agent.report().await.unwrap();
        agent.fetch_once().await.unwrap();
        assert!(srv.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn inbox_not_synced_while_quiet() {
        let (dir, srv) = (tempfile::tempdir().unwrap(), inbox_server().await);
        let mut agent = inbox_agent(dir.path(), &srv).await;
        agent
            .quiet_tx
            .as_ref()
            .unwrap()
            .send(Some(Utc::now()))
            .unwrap();
        agent.sync_inbox = true;
        agent.maybe_sync_inbox().await;
        assert_eq!(inbox_gets(&srv).await, 0);
        assert!(agent.sync_inbox, "the request must survive the quiet");
        // Control: once loud, the same call syncs.
        agent.quiet_tx.as_ref().unwrap().send(None).unwrap();
        agent.maybe_sync_inbox().await;
        assert_eq!(inbox_gets(&srv).await, 1);
        assert!(!agent.sync_inbox);
    }

    #[tokio::test]
    async fn inbox_synced_on_quiet_exit() {
        let (dir, srv) = (tempfile::tempdir().unwrap(), inbox_server().await);
        let mut agent = inbox_agent(dir.path(), &srv).await;
        agent
            .quiet_tx
            .as_ref()
            .unwrap()
            .send(Some(Utc::now()))
            .unwrap();
        agent.quiet.borrow_and_update();
        // A backoff pending from before the quiet must not delay the sync after it.
        agent.inbox_retry = Some(Instant::now() + Duration::from_secs(3600));
        agent.sync_inbox = false;
        let (shutdown, wake) = (CancellationToken::new(), Notify::new());
        let jobs = agent.job_wake.clone();
        let mut jobs_woken = std::pin::pin!(jobs.notified());
        jobs_woken.as_mut().enable();
        // Quiet ends while the loop waits.
        agent.quiet_tx.as_ref().unwrap().send(None).unwrap();
        let w = agent
            .wait(Some(later(Duration::from_millis(300))), &shutdown, &wake)
            .await;
        assert!(matches!(w, Wake::Elapsed));
        assert_eq!(inbox_gets(&srv).await, 1, "one sync right after the quiet");
        assert!(!agent.sync_inbox);
        assert!(futures_now_or_never(jobs_woken).is_some(), "jobs woken");
    }

    fn futures_now_or_never<F: std::future::Future>(f: F) -> Option<F::Output> {
        let mut f = std::pin::pin!(f);
        let waker = std::task::Waker::noop();
        match std::future::Future::poll(f.as_mut(), &mut std::task::Context::from_waker(waker)) {
            std::task::Poll::Ready(v) => Some(v),
            std::task::Poll::Pending => None,
        }
    }

    #[tokio::test]
    async fn inbox_retry_timer_idle_while_quiet() {
        let (dir, srv) = (tempfile::tempdir().unwrap(), inbox_server().await);
        let mut agent = inbox_agent(dir.path(), &srv).await;
        agent
            .quiet_tx
            .as_ref()
            .unwrap()
            .send(Some(Utc::now()))
            .unwrap();
        agent.quiet.borrow_and_update();
        agent.sync_inbox = true;
        agent.inbox_retry = Some(Instant::now() - Duration::from_secs(1));
        // Due retry, but quiet: no timer armed (it would complete at once and spin the loop).
        assert!(agent.inbox_retry_due().is_none());
        let (shutdown, wake) = (CancellationToken::new(), Notify::new());
        let w = agent
            .wait(Some(later(Duration::from_millis(200))), &shutdown, &wake)
            .await;
        assert!(matches!(w, Wake::Elapsed));
        assert_eq!(inbox_gets(&srv).await, 0);
        assert!(agent.sync_inbox);
        // Loud again: the retry is armed.
        agent.quiet_tx.as_ref().unwrap().send(None).unwrap();
        assert!(agent.inbox_retry_due().is_some());
    }

    /// The server does not offer the inbox yet (404 `not_available`): the next sync in 6 h, and
    /// not counted as a failure.
    #[tokio::test]
    async fn inbox_not_available_retries_in_six_hours() {
        let (dir, srv) = (tempfile::tempdir().unwrap(), MockServer::start().await);
        Mock::given(method("GET"))
            .and(path("/api/device/v2/inbox"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!(
                {"error": {"code": "not_available", "message": "not offered"}}
            )))
            .mount(&srv)
            .await;
        let mut agent = inbox_agent(dir.path(), &srv).await;
        agent.cfg.jitter = crate::backoff::Jitter::fixed(0.5);
        agent.sync_inbox = true;
        agent.sync_settings = false;
        agent.maybe_sync_inbox().await;
        assert_eq!(inbox_gets(&srv).await, 1);
        let want = Instant::now() + Duration::from_secs(6 * 3600);
        let got = agent.inbox_retry.expect("a retry is set");
        let off = if got > want { got - want } else { want - got };
        assert!(off <= Duration::from_secs(1), "off by {off:?}");
        assert_eq!(agent.inbox_attempt, 0);
        assert!(agent.sync_inbox);
        assert!(!agent.sync_settings);
    }

    /// Entering the quiet is reported at once (IT sees the exam), not at the next periodic report.
    #[tokio::test]
    async fn quiet_change_reports_at_once() {
        let (dir, srv) = (tempfile::tempdir().unwrap(), inbox_server().await);
        Mock::given(method("POST"))
            .and(path("/api/device/v2/status"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&srv)
            .await;
        let mut agent = inbox_agent(dir.path(), &srv).await;
        agent.mode = Mode::Resident;
        agent.reports_held = false;
        agent.cfg.report_every = Duration::from_secs(3600);
        agent.last_report = Instant::now();
        agent.sync_inbox = false;
        let (shutdown, wake) = (CancellationToken::new(), Notify::new());
        agent
            .quiet_tx
            .as_ref()
            .unwrap()
            .send(Some(Utc::now()))
            .unwrap();
        let w = agent
            .wait(Some(later(Duration::from_millis(300))), &shutdown, &wake)
            .await;
        assert!(matches!(w, Wake::Elapsed));
        let reports: Vec<serde_json::Value> = srv
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/api/device/v2/status")
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect();
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert!(reports[0]["quiet_since"].is_string(), "{:?}", reports[0]);
    }
}
