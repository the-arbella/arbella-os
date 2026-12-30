//! 应用任务（Ruling 17）：应用在自己的 tokio 任务里跑，不挡拉取循环。
//!
//! - 主循环把「应用请求」交给它（`watch`，只保留最新一份）；`request` 同时把正在跑的那一轮的
//!   `superseded` 置位，`SystemApplier` 在步骤之间看到就停下，这一轮作废、从第一步重来。
//! - 每一轮的顺序见 [`Worker::apply_once`]；`Phase::Boot` 与没有包时只有 applier 一段。applier 这段被作废时
//!   后面几段不跑。
//! - 结果经 `mpsc` 交回主循环，由它合并进 `state.json`（仍只有一个写者）。脚本记录以应用任务自己上一轮的结果为准，
//!   请求里带的只作第一轮的初值——免得主循环还没合并上一轮的结果时发来的新请求让脚本重跑。The record of placed files
//!   ([`crate::placed`]) is this task's own file.
//! - Exam quiet (`quiet`): a round does not start while quiet; requests that arrive meanwhile only replace the held one,
//!   and the newest is applied once the quiet ends. Quiet starting mid-round stops the applier between steps (and
//!   keeps the files and the apply scripts from starting); the same request then runs again after the quiet. A
//!   closed quiet sender (shutdown) keeps its last value: a held request stays held until the worker ends.
//! - 有失败项时 `RETRY_MIN_SECS` 后重跑同一份请求，之后翻倍、上限 `FALLBACK_SECS`；没有失败项时
//!   每 `REAPPLY_SECS` 也整体重应用一次（spec §4.4：下一次同步时覆盖本机改动）。

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bundle::settings::DeviceIdent;
use bundle::ItemResult;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::apply::{self, Applier, ApplyContext, Phase};
use crate::config::{AgentConfig, FALLBACK_SECS};
use crate::placed::{self, Begun, Placed};
use crate::quiet::{wait_until_loud, QuietRx};
use crate::scripts;
use crate::state::{self, Package, State};
use crate::system::login;
use crate::user_layer::ready;

/// 有失败项时第一次重试的间隔；之后翻倍，上限 `FALLBACK_SECS`。
pub const RETRY_MIN_SECS: u64 = 60;
/// 没有失败项时也这么久整体重应用一次。
pub const REAPPLY_SECS: u64 = 6 * 3600;

#[derive(Clone)]
pub struct ApplyRequest {
    /// Whose settings `bundle` is (the school id); the outcome carries it back.
    pub school: Option<String>,
    pub bundle: Option<Arc<Package>>,
    /// This computer's identity as the settings see it (its device id is the credential's, which a join may make).
    pub ident: DeviceIdent,
    pub phase: Phase,
    pub script_hashes: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    /// The school of the request.
    pub school: Option<String>,
    pub results: Vec<ItemResult>,
    pub script_hashes: BTreeMap<String, String>,
    pub had_failures: bool,
    /// People can sign in under the school's settings ([`ready::in_force`]), and no script is still to run; downloads may
    /// be missing (their items say so).
    pub in_force: bool,
    /// Files of this school keep another one out, and it is selected again: the school index changed.
    pub gave_back: bool,
    /// More of this round follows: the downloads.
    pub interim: bool,
}

type Tagged<T> = (u64, T);

/// The round that is running, or the last one.
#[derive(Clone, Default)]
struct Running {
    school: Option<String>,
    /// A newer request is waiting, or the agent stops: the steps end.
    superseded: Arc<AtomicBool>,
    /// The newer request is another school's, or the agent stops: a download ends at once. A newer version of the same
    /// school's settings waits for it.
    leave: CancellationToken,
}

pub struct ApplyHandle {
    tx: watch::Sender<Option<Tagged<ApplyRequest>>>,
    current: Arc<Mutex<Running>>,
    rx: mpsc::Receiver<Tagged<ApplyOutcome>>,
    sent: AtomicU64,
    done: u64,
    /// The newest request with an outcome, interim ones included.
    told: u64,
    /// The school of the last request, and the first request since it is that one.
    school: Option<String>,
    since: u64,
    /// 应用任务这一轮正在用的包目录名（`versions/<名字>`）；清理旧目录时留着它。
    pinned: Arc<Mutex<Option<String>>>,
    task: JoinHandle<()>,
}

impl ApplyHandle {
    /// 交一份新的请求（替换还没开始的那份），并让正在跑的一轮在下一个步骤之前停下。A request for another school also
    /// ends the download of the running round.
    ///
    /// 置位与发送在同一把锁里，应用任务取请求、换新标志也在这把锁里：两者不会交错，
    /// 新请求要么被这一轮取到，要么打断这一轮。
    pub fn request(&mut self, r: ApplyRequest) {
        let gen = self.sent.fetch_add(1, Ordering::SeqCst) + 1;
        if self.since == 0 || self.school != r.school {
            (self.school, self.since) = (r.school.clone(), gen);
        }
        let g = self.current.lock().unwrap_or_else(|e| e.into_inner());
        g.superseded.store(true, Ordering::SeqCst);
        if g.school != r.school {
            g.leave.cancel();
        }
        self.tx.send_replace(Some((gen, r)));
    }

    /// 删掉 `versions/` 里没人用的包目录：留下 `current` 指向的与应用任务这一轮正在用的。
    /// 只由主循环调用（包目录也只由它建），与应用任务登记「正在用」共用一把锁。
    pub fn gc(&self, state_dir: &std::path::Path) {
        let pinned = self.pinned.lock().unwrap_or_else(|e| e.into_inner());
        state::gc_keep_current(state_dir, pinned.clone());
    }

    /// 下一份结果；应用任务已退出时为 None。
    pub async fn next_outcome(&mut self) -> Option<ApplyOutcome> {
        let (gen, o) = self.rx.recv().await?;
        self.told = self.told.max(gen);
        if !o.interim {
            self.done = self.done.max(gen);
        }
        Some(o)
    }

    /// There was an outcome, interim or not, since the school was last changed: an older one says nothing about now, also
    /// when it is of the same school.
    pub fn told_since_switch(&self) -> bool {
        self.told >= self.since
    }

    /// 最近一次请求还没有结果。
    pub fn pending(&self) -> bool {
        self.done < self.sent.load(Ordering::SeqCst)
    }

    /// 退出：正在跑的一轮在下一个步骤之前停下（a download too; copying files and scripts run to their end），
    /// 返回之后交回的结果，供调用方合并保存。
    pub async fn finish(mut self) -> Vec<ApplyOutcome> {
        {
            let g = self.current.lock().unwrap_or_else(|e| e.into_inner());
            g.superseded.store(true, Ordering::SeqCst);
            g.leave.cancel();
        }
        drop(self.tx);
        let mut out = Vec::new();
        while let Some((gen, mut o)) = self.rx.recv().await {
            o.in_force &= gen >= self.since;
            out.push(o);
        }
        let _ = self.task.await;
        out
    }
}

/// 起应用任务。
pub fn spawn(
    applier: Arc<dyn Applier>,
    cfg: AgentConfig,
    http: reqwest::Client,
    quiet: QuietRx,
) -> ApplyHandle {
    let (tx, rx) = watch::channel(None);
    let (out_tx, out_rx) = mpsc::channel(4);
    let current = Arc::new(Mutex::new(Running::default()));
    let pinned = Arc::new(Mutex::new(None));
    let w = Worker {
        applier,
        cfg,
        http,
        pinned: pinned.clone(),
        quiet,
    };
    let task = tokio::spawn(w.run(rx, current.clone(), out_tx));
    ApplyHandle {
        tx,
        current,
        rx: out_rx,
        sent: AtomicU64::new(0),
        done: 0,
        told: 0,
        school: None,
        since: 0,
        pinned,
        task,
    }
}

struct Worker {
    applier: Arc<dyn Applier>,
    cfg: AgentConfig,
    http: reqwest::Client,
    pinned: Arc<Mutex<Option<String>>>,
    /// Since when the exam quiet is on; while it is, requests are taken but not applied.
    quiet: QuietRx,
}

/// Aborts the task when dropped (the per-round quiet watcher).
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// 这一轮结束（含提前返回）时撤下「正在用」的登记。
struct Pin<'a>(&'a Mutex<Option<String>>);

impl Drop for Pin<'_> {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

type Hashes = BTreeMap<String, String>;

/// How a round ended.
enum Round {
    Applied(ApplyOutcome),
    /// Superseded or quiet.
    Stopped,
}

impl Worker {
    async fn run(
        self,
        mut rx: watch::Receiver<Option<Tagged<ApplyRequest>>>,
        current: Arc<Mutex<Running>>,
        out: mpsc::Sender<Tagged<ApplyOutcome>>,
    ) {
        let min = Duration::from_secs(RETRY_MIN_SECS);
        let cap = Duration::from_secs(FALLBACK_SECS).max(min);
        let mut retry = min;
        // 下一次自己重跑（重试或定期重应用）之前等多久；None 表示只等新请求。
        let mut rerun: Option<Duration> = None;
        let mut last: Option<Tagged<ApplyRequest>> = None;
        let mut hashes: Option<Hashes> = None;
        loop {
            let fresh = match rerun {
                None => rx.changed().await.is_ok().then_some(true),
                Some(d) => tokio::select! {
                    // 新请求优先于到点的重跑：重跑的是旧请求。
                    biased;
                    r = rx.changed() => r.is_ok().then_some(true),
                    _ = tokio::time::sleep(d) => Some(false),
                },
            };
            let Some(mut fresh) = fresh else {
                return; // 主循环退出了
            };
            // Hold while quiet: newer requests replace the held one (taken below), nothing is applied. A closed
            // sender (the monitor stopped at shutdown) keeps the last value: quiet holds until the requests end.
            let mut quiet = self.quiet.clone();
            while quiet.borrow().is_some() {
                let open = quiet.has_changed().is_ok();
                tokio::select! {
                    _ = wait_until_loud(&mut quiet), if open => {}
                    r = rx.changed() => {
                        if r.is_err() {
                            return; // 主循环退出了
                        }
                        fresh = true;
                    }
                }
            }
            let running = {
                // 与 `request` 同一把锁：取请求与换上新标志之间不会插进一个请求。
                let mut g = current.lock().unwrap_or_else(|e| e.into_inner());
                if fresh || rx.has_changed().unwrap_or(false) {
                    last = rx.borrow_and_update().clone();
                    retry = min;
                }
                *g = Running {
                    school: last.as_ref().and_then(|(_, r)| r.school.clone()),
                    ..Running::default()
                };
                g.clone()
            };
            let Some((gen, req)) = last.clone() else {
                rerun = None;
                continue;
            };
            let init = hashes.clone().unwrap_or_else(|| req.script_hashes.clone());
            // Set when the quiet starts during this round; the watcher ends with the round. Starts set when the quiet
            // began after the hold above, before the watcher runs.
            let quiet_flag = Arc::new(AtomicBool::new(self.is_quiet()));
            let watcher = {
                let (mut q, f) = (self.quiet.clone(), quiet_flag.clone());
                AbortOnDrop(tokio::spawn(async move {
                    // A closed sender keeps its last value, as in the hold above.
                    if q.wait_for(|v| v.is_some()).await.is_ok() {
                        f.store(true, Ordering::SeqCst);
                    }
                }))
            };
            // The downloads' interim outcome; the main loop always takes outcomes.
            let tell = |o: ApplyOutcome| {
                let school = req.school.clone();
                let out = &out;
                async move {
                    let _ = out.send((gen, ApplyOutcome { school, ..o })).await;
                }
            };
            let o = self
                .apply_once(&req, init, &running, quiet_flag.clone(), tell)
                .await;
            drop(watcher);
            let o = match o {
                Round::Applied(o) => o,
                Round::Stopped => {
                    if !running.superseded.load(Ordering::SeqCst)
                        && quiet_flag.load(Ordering::SeqCst)
                    {
                        // Stopped by the quiet: come straight back, wait for it to end and run the same request again.
                        rerun = Some(Duration::ZERO);
                    } else {
                        // 作废：新请求已在 watch 里（或主循环在退出），下一圈立即拿到。
                        rerun = None;
                    }
                    continue;
                }
            };
            hashes = Some(o.script_hashes.clone());
            if o.had_failures {
                rerun = Some(retry);
                retry = (retry * 2).min(cap);
            } else {
                rerun = Some(Duration::from_secs(REAPPLY_SECS));
                retry = min;
            }
            let o = ApplyOutcome {
                school: req.school.clone(),
                ..o
            };
            if out.send((gen, o)).await.is_err() {
                return;
            }
        }
    }

    /// The quiet is on now (a closed sender keeps its last value, as in the hold in `run`).
    fn is_quiet(&self) -> bool {
        self.quiet.borrow().is_some()
    }

    /// Before the files and before the apply scripts: has the quiet started? Checks the receiver too, so the answer
    /// does not depend on when the watcher task ran; sets `quiet` when it has.
    fn quiet_started(&self, quiet: &AtomicBool) -> bool {
        if self.is_quiet() {
            quiet.store(true, Ordering::SeqCst);
        }
        quiet.load(Ordering::SeqCst)
    }

    /// One round, in the order of `user_layer/spec/ApplyGate.tla`: the files of the school before go and this school's
    /// are recorded ([`placed::begin`]), the system steps, the files that come with the package, then `tell` that the
    /// settings are in place, and only then the downloads. The scripts run last; when one has to run, nothing is told
    /// before it.
    ///
    /// Stopped when a newer request came during the steps, when one of another school (or the end of the agent) came
    /// during a download, and when the quiet started before the files or before the scripts.
    async fn apply_once<F: Future<Output = ()>>(
        &self,
        req: &ApplyRequest,
        hashes: Hashes,
        running: &Running,
        quiet: Arc<AtomicBool>,
        tell: impl Fn(ApplyOutcome) -> F,
    ) -> Round {
        let applier = self.applier.clone();
        let phase = req.phase;
        let root = self.cfg.root.clone();
        let paths = crate::run::sys_paths(&self.cfg);
        let Some(bundle) = req.bundle.clone() else {
            // A selected school whose package does not open is not a computer without a school: its files stay.
            let free = req.school.is_none();
            let round = tokio::task::spawn_blocking(move || {
                let mut results = Vec::new();
                if free {
                    match placed::begin(&paths, None, &BTreeMap::new()) {
                        Begun::Go(r) => results = r,
                        Begun::Held { results, .. } => return results,
                    }
                }
                results.extend(match crate::apply::load_descriptor(&root) {
                    Ok(d) => applier.apply_free(&d, phase),
                    Err(e) => vec![failed("descriptor", format!("{e:#}"))],
                });
                results
            });
            let results = round
                .await
                .unwrap_or_else(|e| vec![failed("applier", format!("crashed: {e}"))]);
            return Round::Applied(self.outcome(results, hashes));
        };
        // 这一轮从头到尾只用这个包自己的目录（解好之后不再改动）；登记为正在用，主循环不会删它。
        *self.pinned.lock().unwrap_or_else(|e| e.into_inner()) = Some(state::version_name(&bundle));
        let _pin = Pin(&self.pinned);
        let bundle_dir = state::version_dir(&self.cfg.state_dir, &bundle);
        let loaded = match crate::apply::load_settings(&bundle.contents, &req.ident) {
            Ok(l) => l,
            Err(e) => {
                let results = vec![failed("settings", e.to_string())];
                return Round::Applied(self.outcome(results, hashes));
            }
        };
        let descriptor = match crate::apply::load_descriptor(&root) {
            Ok(d) => d,
            Err(e) => {
                let results = vec![failed("descriptor", format!("{e:#}"))];
                return Round::Applied(self.outcome(results, hashes));
            }
        };
        let (ident, loaded_c) = (req.ident.clone(), loaded.clone());
        let (dir, f, q) = (
            bundle_dir.clone(),
            running.superseded.clone(),
            quiet.clone(),
        );
        let round = tokio::task::spawn_blocking(move || {
            let wanted = apply::wanted(&loaded_c.device.settings.files, &dir);
            let school = &loaded_c.settings.school.id;
            let mut results = match placed::begin(&paths, Some(school), &wanted) {
                Begun::Go(r) => r,
                held => return held,
            };
            results.extend(applier.apply(&ApplyContext {
                settings: &loaded_c.settings,
                device: &loaded_c.device,
                descriptor: &descriptor,
                ident: &ident,
                bundle_dir: &dir,
                phase,
                superseded: &f,
                quiet: &q,
            }));
            Begun::Go(results)
        });
        let mut results = match round.await {
            Ok(Begun::Go(r)) => r,
            Ok(Begun::Held { results, gave_back }) => {
                return Round::Applied(ApplyOutcome {
                    in_force: false,
                    gave_back,
                    ..self.outcome(results, hashes)
                })
            }
            Err(e) => vec![failed("applier", format!("crashed: {e}"))],
        };
        if running.superseded.load(Ordering::SeqCst) || self.quiet_started(&quiet) {
            return Round::Stopped;
        }
        if phase == Phase::Boot {
            return Round::Applied(self.outcome(results, hashes));
        }

        let (files, scripts) = (
            loaded.device.settings.files.clone(),
            loaded.device.settings.scripts.clone(),
        );
        let school = loaded.settings.school.id.clone();
        for r in apply::copy_files(&files, &bundle_dir, &root) {
            let dest = r.item.trim_start_matches("file:").to_string();
            results.push(self.noted(r, &dest, &school));
        }
        let mut missing = Vec::new();
        for f in files.iter().filter(|f| f.src.is_none()) {
            match apply::is_there(f, &root) {
                Ok(false) => missing.push(f),
                r => {
                    let r = apply::result(apply::download_item(&f.dest), r.map(|_| ()));
                    results.push(self.noted(r, &f.dest, &school));
                }
            }
        }
        if !missing.is_empty() {
            let mut so_far = self.outcome(results.clone(), hashes.clone());
            let later = "not downloaded yet".to_string();
            so_far.results.extend(
                missing
                    .iter()
                    .map(|f| failed(&apply::download_item(&f.dest), later.clone())),
            );
            tell(ApplyOutcome {
                interim: true,
                in_force: so_far.in_force && !scripts::any_due(&scripts, &bundle_dir, &hashes),
                ..so_far
            })
            .await;
        }
        for f in missing {
            let r = tokio::select! {
                biased;
                _ = running.leave.cancelled() => return Round::Stopped,
                r = apply::fetch_file(f, &root, &self.http) => r,
            };
            let r = apply::result(apply::download_item(&f.dest), r);
            results.push(self.noted(r, &f.dest, &school));
        }
        if running.leave.is_cancelled() || self.quiet_started(&quiet) {
            return Round::Stopped;
        }
        let work = match state::run_dir(&self.cfg.state_dir) {
            Ok(w) => w,
            Err(e) => {
                results.push(failed(
                    "scripts",
                    format!("failed to prepare the execution directory: {e:#}"),
                ));
                return Round::Applied(self.outcome(results, hashes));
            }
        };
        let mut st = State {
            script_hashes: hashes.clone(),
            ..State::default()
        };
        match tokio::task::spawn_blocking(move || {
            let r = scripts::run_apply(&scripts, &bundle_dir, &work, &mut st);
            (st, r)
        })
        .await
        {
            Ok((st, r)) => {
                results.extend(r);
                Round::Applied(self.outcome(results, st.script_hashes))
            }
            Err(e) => {
                results.push(failed("scripts", format!("crashed: {e}")));
                Round::Applied(self.outcome(results, hashes))
            }
        }
    }

    /// Notes in the record that `dest` is in its place, when `r` says so. The worker is the record's only writer.
    fn noted(&self, r: ItemResult, dest: &str, school: &str) -> ItemResult {
        if !r.ok {
            return r;
        }
        let dir = &self.cfg.state_dir;
        let note = Placed::load(dir).and_then(|mut p| {
            let before = p.clone();
            p.done(dest, school);
            if p == before {
                return Ok(());
            }
            p.save(dir)
        });
        apply::result(r.item, note)
    }

    fn outcome(&self, results: Vec<ItemResult>, script_hashes: Hashes) -> ApplyOutcome {
        let paths = crate::run::sys_paths(&self.cfg);
        ApplyOutcome {
            school: None,
            had_failures: results.iter().any(|r| !r.ok),
            results,
            script_hashes,
            in_force: ready::in_force(&paths, login::policy_at(&paths).as_ref()),
            gave_back: false,
            interim: false,
        }
    }
}

fn failed(item: &str, detail: String) -> ItemResult {
    ItemResult {
        item: item.into(),
        ok: false,
        detail: Some(detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{Cmd, FakeRunner};
    use crate::system::{Env, Step, SysPaths, SystemApplier};
    use bundle::Contents;
    use tokio::time::{timeout, Instant};

    fn bundle() -> Arc<Package> {
        bundle_with("")
    }

    /// A package whose settings text is the default `[school]` followed by `rest`.
    fn bundle_with(rest: &str) -> Arc<Package> {
        bundle_files(rest, &[])
    }

    fn bundle_files(rest: &str, files: &[(&str, &[u8])]) -> Arc<Package> {
        Arc::new(Package {
            version: 1,
            contents: Contents {
                manifest_text: crate::testutil::text("", rest),
                files: files
                    .iter()
                    .map(|(n, b)| ((*n).to_string(), b.to_vec()))
                    .collect(),
            },
        })
    }

    fn req() -> ApplyRequest {
        ApplyRequest {
            school: None,
            bundle: Some(bundle()),
            ident: DeviceIdent {
                serial: None,
                device_id: "dev".into(),
            },
            phase: Phase::Full,
            script_hashes: BTreeMap::new(),
        }
    }

    fn call(env: &mut Env, what: &str) {
        env.runner.run(&Cmd::new(what, &[])).unwrap();
    }

    fn slow_first(_: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
        call(env, "first");
        std::thread::sleep(Duration::from_millis(200));
        vec![]
    }

    fn second(_: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
        call(env, "second");
        vec![]
    }

    fn fails(_: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
        call(env, "try");
        vec![failed("system:x", "坏了".into())]
    }

    fn step(name: &'static str, run: crate::system::StepFn) -> Step {
        Step {
            name,
            fast: true,
            run,
            free: None,
        }
    }

    fn worker(steps: Vec<Step>) -> (ApplyHandle, Arc<FakeRunner>, tempfile::TempDir) {
        worker_quiet(steps, watch::channel(None).1)
    }

    /// Same as [`worker`], with the given quiet receiver.
    fn worker_quiet(
        steps: Vec<Step>,
        quiet: QuietRx,
    ) -> (ApplyHandle, Arc<FakeRunner>, tempfile::TempDir) {
        worker_http(steps, quiet, reqwest::Client::new())
    }

    fn worker_http(
        steps: Vec<Step>,
        quiet: QuietRx,
        http: reqwest::Client,
    ) -> (ApplyHandle, Arc<FakeRunner>, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        let runner = Arc::new(FakeRunner::new());
        let cfg = AgentConfig {
            state_dir: d.path().join("state"),
            root: d.path().join("root"),
            ..AgentConfig::default()
        };
        let paths = crate::run::sys_paths(&cfg);
        crate::testutil::write_descriptor(&d.path().join("root"));
        std::fs::create_dir_all(d.path().join("root/var/lib")).unwrap();
        // The school's user layer is on disk: a round is one pass over the steps.
        crate::user_layer::render::tests::seed_index(&paths, &crate::testutil::Fixture::new(""));
        let applier = Arc::new(SystemApplier::with_steps(paths, runner.clone(), steps));
        let h = spawn(applier, cfg, http, quiet);
        (h, runner, d)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn newer_request_preempts_running_apply() {
        let (mut h, r, _d) = worker(vec![step("first", slow_first), step("second", second)]);
        h.request(req());
        // 等第一轮进了第一步（它要睡 200 ms），再交一份新的。
        let t0 = Instant::now();
        while r.calls().is_empty() {
            assert!(t0.elapsed() < Duration::from_secs(5), "第一轮没开始");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        h.request(req());
        assert!(h.pending());
        let o = timeout(Duration::from_secs(5), h.next_outcome())
            .await
            .unwrap()
            .unwrap();
        assert!(!o.had_failures, "{:?}", o.results);
        assert_eq!(
            r.calls(),
            vec!["first", "first", "second"],
            "第一轮停在第一步之后，第二轮从头跑完"
        );
        assert!(!h.pending());
        // 作废的那一轮不交结果。
        assert!(timeout(Duration::from_millis(300), h.next_outcome())
            .await
            .is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn failures_are_retried_with_backoff() {
        let (mut h, r, _d) = worker(vec![step("fails", fails)]);
        h.request(req());
        let o = h.next_outcome().await.unwrap();
        assert!(o.had_failures);
        let mut t = Instant::now();
        for want in [RETRY_MIN_SECS, RETRY_MIN_SECS * 2, RETRY_MIN_SECS * 4] {
            let o = h.next_outcome().await.unwrap();
            assert!(o.had_failures);
            let gap = t.elapsed();
            assert!(
                gap >= Duration::from_secs(want) && gap < Duration::from_secs(want + 1),
                "期望约 {want} 秒后重试，实际 {gap:?}"
            );
            t = Instant::now();
        }
        assert_eq!(r.calls().len(), 4);
        // 新请求把退避复位，并立即跑。
        h.request(req());
        h.next_outcome().await.unwrap();
        assert!(t.elapsed() < Duration::from_secs(1));
        let o = h.next_outcome().await.unwrap();
        assert!(o.had_failures);
        let gap = t.elapsed();
        assert!(
            gap >= Duration::from_secs(RETRY_MIN_SECS)
                && gap < Duration::from_secs(RETRY_MIN_SECS + 1),
            "{gap:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn success_is_reapplied_periodically() {
        let (mut h, r, _d) = worker(vec![step("second", second)]);
        h.request(req());
        assert!(!h.next_outcome().await.unwrap().had_failures);
        let t = Instant::now();
        h.next_outcome().await.unwrap();
        let gap = t.elapsed();
        assert!(
            gap >= Duration::from_secs(REAPPLY_SECS) && gap < Duration::from_secs(REAPPLY_SECS + 1),
            "{gap:?}"
        );
        assert_eq!(r.calls(), vec!["second", "second"]);
        assert!(h.finish().await.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn maps_from_previous_round_win_over_stale_request() {
        // 主循环还没合并上一轮的结果就发来新请求（带旧的空记录）：用应用任务自己的。
        let (mut h, _r, _d) = worker(vec![]);
        let mut first = req();
        first
            .script_hashes
            .insert("scripts/a.sh".into(), "h1".into());
        h.request(first);
        let o = h.next_outcome().await.unwrap();
        assert_eq!(
            o.script_hashes.get("scripts/a.sh").map(String::as_str),
            Some("h1")
        );
        h.request(req());
        let o = h.next_outcome().await.unwrap();
        assert_eq!(
            o.script_hashes.get("scripts/a.sh").map(String::as_str),
            Some("h1")
        );
    }

    /// Task 16（Ruling 13）：Flatpak 装一个大应用（这里睡 15 秒）期间，应用任务收到把这台机器挂失的新包 → 真正的 `lock`
    /// 步骤（Task 17）在 5 秒内写好锁定的策略、结束学生的会话。只有一个工作线程：Flatpak 任务若在它上面同步等命令，
    /// 应用任务根本排不上（测试本身跑在 block_on 的线程上）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn slow_install_does_not_block_apply() {
        use crate::jobs::{spawn_all, JobCtx};
        use crate::system::flatpak::FlatpakJob;
        let fp = Arc::new(FakeRunner::new());
        // The install must clearly outlast the apply even on a loaded machine; the bounds below are a third of it.
        fp.delay("systemd-run", Duration::from_secs(15));
        let d = tempfile::tempdir().unwrap();
        let cur = crate::testutil::Fixture::new(
            "[user_defaults]\npreset = \"full\"\n[user_defaults.apps]\nflatpak = [\"org.libreoffice.LibreOffice\"]\n",
        )
        .current();
        let (_tx, rx) = watch::channel(Some(Arc::new(cur)));
        let cx = Arc::new(JobCtx {
            ident: DeviceIdent {
                serial: None,
                device_id: "dev".into(),
            },
            paths: SysPaths {
                root: d.path().join("root"),
                var_dir: d.path().join("var"),
                public_dir: d.path().join("public"),
                state_dir: d.path().join("state"),
            },
            runner: fp.clone(),
            current: rx,
            reapply: Default::default(),
            fetch_error: watch::channel(None).1,
            quiet: watch::channel(None).1,
            clients: watch::channel(Vec::new()).1,
            descriptor: None,
        });
        let shutdown = tokio_util::sync::CancellationToken::new();
        let jobs = spawn_all(
            vec![Arc::new(FlatpakJob::new(fp.clone()))],
            cx,
            Default::default(),
            shutdown.clone(),
            Default::default(),
        );
        // 等到正在装：在本线程上同步地看（不靠运行时的计时器——工作线程被占住时计时器也不走）
        let t0 = std::time::Instant::now();
        while !fp.calls().iter().any(|c| c.contains("flatpak install")) {
            assert!(t0.elapsed() < Duration::from_secs(10), "没开始装");
            std::thread::sleep(Duration::from_millis(5));
        }
        let (mut h, r, _d2) = worker(vec![step("second", second)]);
        let t1 = std::time::Instant::now();
        h.request(ApplyRequest {
            bundle: Some(bundle_with("[[device]]\ndevice_id = \"dev\"\n")),
            ..req()
        });
        let o = timeout(Duration::from_secs(5), h.next_outcome())
            .await
            .expect("装 Flatpak 挡住了应用")
            .unwrap();
        assert!(t1.elapsed() < Duration::from_secs(5), "{:?}", t1.elapsed());
        assert!(
            t0.elapsed() < Duration::from_secs(15),
            "装完了才应用：{:?}",
            t0.elapsed()
        );
        assert!(!o.had_failures, "{:?}", o.results);
        assert!(r.calls().contains(&"second".to_string()), "{:?}", r.calls());
        shutdown.cancel();
        for h in jobs.handles {
            h.await.unwrap();
        }
    }

    fn quiet_now() -> Option<chrono::DateTime<chrono::Utc>> {
        Some(chrono::Utc::now())
    }

    /// A request taken while quiet is held (nothing runs), then applied once the quiet ends.
    #[tokio::test(start_paused = true)]
    async fn held_while_quiet_then_applied() {
        let (qtx, qrx) = watch::channel(quiet_now());
        let (mut h, r, _d) = worker_quiet(vec![step("second", second)], qrx);
        h.request(req());
        assert!(
            timeout(Duration::from_secs(10), h.next_outcome())
                .await
                .is_err(),
            "applied while quiet"
        );
        assert!(r.calls().is_empty(), "{:?}", r.calls());
        assert!(h.pending());
        qtx.send_replace(None);
        let o = h.next_outcome().await.unwrap();
        assert!(!o.had_failures, "{:?}", o.results);
        assert_eq!(r.calls(), vec!["second"]);
        assert!(!h.pending());
    }

    /// The quiet sender goes away (the monitor stopped at shutdown) while quiet: the held request is not applied,
    /// up to the end of the worker.
    #[tokio::test(start_paused = true)]
    async fn closed_quiet_sender_keeps_holding() {
        let (qtx, qrx) = watch::channel(quiet_now());
        let (mut h, r, _d) = worker_quiet(vec![step("second", second)], qrx);
        h.request(req());
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(qtx);
        assert!(
            timeout(Duration::from_secs(10), h.next_outcome())
                .await
                .is_err(),
            "applied after the quiet sender closed"
        );
        let out = h.finish().await;
        assert!(out.is_empty());
        assert!(r.calls().is_empty(), "{:?}", r.calls());
    }

    const A: &str = crate::testutil::SCHOOL_ID;
    const B: &str = "00000000-0000-4000-8000-00000000000b";
    /// A file from the package and one from an address that never answers.
    const FILES: &str = "files = [{ src = \"files/a.txt\", dest = \"/etc/a.txt\" }, \
        { url = \"https://slow.example/big\", sha256 = \"SHA\", dest = \"/etc/skel/big\" }]";

    /// What the login and user-layer steps leave when they work; the school name "Broken" stands for one that does not.
    fn in_force_step(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
        if ctx.settings.school.name == "Broken" {
            return vec![failed("system:user-layer", "broken".into())];
        }
        let fx = crate::testutil::Fixture::from_settings(ctx.settings.clone());
        crate::user_layer::render::tests::seed_index(env.paths, &fx);
        let f = env.paths.var_dir.join("login/policy.json");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, r#"{"user_layer":true}"#).unwrap();
        vec![]
    }

    /// A computer that joined A and B, with settings of its own choosing for each.
    struct Two {
        h: ApplyHandle,
        r: Arc<FakeRunner>,
        d: tempfile::TempDir,
        paths: SysPaths,
        /// The name of the school in the settings asked for.
        name: &'static str,
        /// Somebody asked the slow address.
        asked: mpsc::UnboundedReceiver<tokio::net::TcpStream>,
    }

    impl Two {
        /// The user layer on disk is A's.
        async fn new() -> Two {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let (tx, asked) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Ok((c, _)) = l.accept().await {
                    let _ = tx.send(c);
                }
            });
            let http = reqwest::Client::builder()
                .resolve("slow.example", addr)
                .build()
                .unwrap();
            let steps = vec![step("second", second), step("user-layer", in_force_step)];
            let (h, r, d) = worker_http(steps, watch::channel(None).1, http);
            let cfg = AgentConfig {
                state_dir: d.path().join("state"),
                root: d.path().join("root"),
                ..AgentConfig::default()
            };
            let paths = crate::run::sys_paths(&cfg);
            std::fs::create_dir_all(&paths.state_dir).unwrap();
            for (id, who) in [(A, "a@a.example"), (B, "b@b.example")] {
                crate::school::test_join(&paths.state_dir, &paths.root, id, who);
            }
            Two {
                h,
                r,
                d,
                paths,
                name: "Test School",
                asked,
            }
        }

        /// Asks for the settings `device` (keys of `[device_defaults]`) of `school`, as after it was selected.
        fn ask(&mut self, school: &str, device: &str) {
            let lock = crate::school::lock(&self.paths.state_dir, Duration::from_secs(5)).unwrap();
            crate::school::select(&lock, &self.paths.root, school, None).unwrap();
            let device = device.replace("SHA", &"0".repeat(64));
            let text = crate::testutil::text("", &format!("[device_defaults]\n{device}\n"));
            let files = [
                ("files/a.txt", "of the package"),
                ("files/s.sh", "#!/bin/sh\n"),
            ];
            let p = Package {
                version: 1,
                contents: Contents {
                    manifest_text: text.replace(A, school).replace("Test School", self.name),
                    files: files.map(|(n, b)| (n.into(), b.into())).into(),
                },
            };
            state::unpack(&self.paths.state_dir, &p).unwrap();
            self.h.request(ApplyRequest {
                school: Some(school.into()),
                bundle: Some(Arc::new(p)),
                ..req()
            });
        }

        async fn next(&mut self) -> ApplyOutcome {
            let o = timeout(Duration::from_secs(10), self.h.next_outcome());
            o.await.expect("an outcome").unwrap()
        }

        fn has(&self, path: &str) -> bool {
            self.paths.root.join(path).exists()
        }

        fn selected(&self) -> String {
            let s = crate::school::load(&self.paths.state_dir).unwrap();
            s.selected().unwrap().school_id.clone()
        }
    }

    fn item<'a>(o: &'a ApplyOutcome, name: &str) -> Option<&'a ItemResult> {
        o.results.iter().find(|r| r.item == name)
    }

    /// The settings are told to be in place before the downloads, which are shown as missing. Neither a newer version of the
    /// school's settings nor its wake ends a download; the other school's settings do, and get their turn at once.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_switch_does_not_wait_for_a_download() {
        let mut t = Two::new().await;
        t.ask(A, FILES);
        let o = t.next().await;
        assert!(o.interim && o.in_force && !o.had_failures, "{o:?}");
        assert!(item(&o, "file:/etc/a.txt").unwrap().ok);
        assert!(!item(&o, "download:/etc/skel/big").unwrap().ok);
        assert!(t.h.told_since_switch() && t.h.pending());
        let _c = t.asked.recv().await.unwrap();

        t.ask(A, FILES);
        assert!(t.h.told_since_switch(), "it is still in force");
        assert!(
            timeout(Duration::from_millis(500), t.asked.recv())
                .await
                .is_err(),
            "the download was begun again"
        );
        assert!(t.has("etc/a.txt"));

        let t0 = Instant::now();
        t.ask(B, "");
        assert!(!t.h.told_since_switch());
        let o = t.next().await;
        assert!(t0.elapsed() < Duration::from_secs(5));
        assert_eq!(o.school.as_deref(), Some(B));
        assert!(!o.interim && o.in_force && !o.had_failures, "{o:?}");
        assert!(!t.has("etc/a.txt"), "a file of the school before");
        assert!(!t.h.pending());
        // Back again: the file and the download are there again.
        t.ask(A, FILES);
        assert!(t.next().await.interim);
        assert!(t.has("etc/a.txt"));
        let _c2 = timeout(Duration::from_secs(5), t.asked.recv())
            .await
            .expect("the download goes on after the school is back");
    }

    /// The agent stops: a download does not hold it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_download_does_not_hold_the_end() {
        let mut t = Two::new().await;
        t.ask(A, FILES);
        assert!(t.next().await.interim);
        let _c = t.asked.recv().await.unwrap();
        let left = timeout(Duration::from_secs(5), t.h.finish()).await;
        assert!(left.expect("still downloading").is_empty());
        drop(t.d);
    }

    /// A newer version of the school's settings came before the interim outcome was taken: the school is in force all the
    /// same. An outcome from before a switch away and back is not.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_interim_outcome_counts_for_a_newer_version_too() {
        let mut t = Two::new().await;
        t.ask(A, FILES);
        let _c = t.asked.recv().await.unwrap();
        t.ask(A, FILES);
        let o = t.next().await;
        assert!(o.interim && o.in_force && t.h.told_since_switch(), "{o:?}");
        t.ask(B, "");
        t.ask(A, FILES);
        assert!(!t.h.told_since_switch());
    }

    /// A script has to run: the settings are not told to be in force before it has, but what is missing is.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_script_that_has_to_run_is_waited_for() {
        let mut t = Two::new().await;
        t.ask(
            A,
            &format!("{FILES}\nscripts = [{{ path = \"files/s.sh\" }}]"),
        );
        let o = t.next().await;
        assert!(o.interim && !o.in_force, "{o:?}");
        assert!(!item(&o, "download:/etc/skel/big").unwrap().ok);
    }

    /// Rounds that end without the school's settings in force do not say so.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_round_that_brought_nothing_into_force_says_so() {
        let mut t = Two::new().await;
        t.ask(A, "");
        assert!(t.next().await.in_force);
        t.name = "Broken";
        t.ask(B, "");
        assert!(!t.next().await.in_force, "a step failed");
        t.h.request(ApplyRequest {
            school: Some(B.into()),
            bundle: None,
            ..req()
        });
        assert!(!t.next().await.in_force, "the package does not open");
        t.name = "Test School";
        t.ask(B, "");
        assert!(t.next().await.in_force);
    }

    /// An administrator's folder keeps a file of A: nothing of B is applied, A is selected again and goes on.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_that_stays_gives_the_computer_back() {
        const ONE: &str = "files = [{ src = \"files/a.txt\", dest = \"/etc/a.txt\" }, \
            { src = \"files/a.txt\", dest = \"/etc/b.txt\" }]";
        let mut t = Two::new().await;
        t.ask(A, ONE);
        assert!(!t.next().await.had_failures);
        let f = t.paths.root.join("etc/a.txt");
        std::fs::remove_file(&f).unwrap();
        std::fs::create_dir(&f).unwrap();
        let ran = t.r.calls().len();
        t.ask(B, "");
        let o = t.next().await;
        assert!(!o.in_force && o.gave_back && o.had_failures, "{o:?}");
        assert!(!format!("{o:?}").contains("a.txt"), "named to B: {o:?}");
        assert_eq!(t.r.calls().len(), ran, "steps of B ran");
        assert_eq!(t.selected(), A);
        assert!(!t.has("etc/b.txt"), "the others were removed");
        // A, told by its name; what was removed is there again
        t.ask(A, ONE);
        let o = t.next().await;
        assert!(o.in_force && !item(&o, "file:/etc/a.txt").unwrap().ok);
        assert!(t.has("etc/b.txt"));
        // out of the way: B gets its turn
        std::fs::remove_dir(&f).unwrap();
        t.ask(B, "");
        let o = t.next().await;
        assert!(o.in_force && !o.had_failures, "{o:?}");
        assert_eq!(t.selected(), B);
    }

    /// The quick apply at boot has 60 s, and the power can go at any moment: as long as the removal has not come to its end,
    /// whatever cut it short, nobody gets in under the school that was selected.
    #[tokio::test(flavor = "multi_thread")]
    async fn nobody_gets_in_before_the_removal_is_done() {
        let mut t = Two::new().await;
        t.ask(A, FILES);
        assert!(t.next().await.in_force);
        let in_force = |t: &Two| ready::in_force(&t.paths, login::policy_at(&t.paths).as_ref());
        assert!(in_force(&t));
        {
            let lock = crate::school::lock(&t.paths.state_dir, Duration::from_secs(5)).unwrap();
            crate::school::select(&lock, &t.paths.root, B, None).unwrap();
        }
        assert!(!in_force(&t), "selected, nothing removed yet");
        let begin = || placed::begin(&t.paths, Some(B), &BTreeMap::new());
        let busy = crate::user_layer::switch::lock_active(&t.paths.root, Duration::ZERO).unwrap();
        assert!(matches!(begin(), Begun::Held { .. }));
        assert!(t.has("etc/a.txt") && !in_force(&t));
        drop(busy);
        assert!(matches!(begin(), Begun::Go(_)));
        assert!(!t.has("etc/a.txt"));
        assert!(!in_force(&t), "removed, B's steps have not run");
    }

    /// Somebody of A is still signed in: their files stay, and B's round is put off.
    #[tokio::test(flavor = "multi_thread")]
    async fn files_of_an_open_session_stay() {
        let mut t = Two::new().await;
        t.ask(A, FILES);
        assert!(t.next().await.interim);
        let run = t.paths.root.join(crate::user_layer::RUN_DIR);
        std::fs::create_dir_all(&run).unwrap();
        let marker = run.join(crate::user_layer::ACTIVE_FILE);
        std::fs::write(&marker, "{}").unwrap();
        t.ask(B, "");
        let o = t.next().await;
        assert!(!o.in_force && !o.gave_back && o.had_failures, "{o:?}");
        assert!(t.has("etc/a.txt"));
        std::fs::remove_file(&marker).unwrap();
        t.ask(B, "");
        assert!(t.next().await.in_force);
        assert!(!t.has("etc/a.txt"));
    }

    /// Two requests while quiet: only the newest is applied after the quiet ends.
    #[tokio::test(start_paused = true)]
    async fn newest_request_wins_after_quiet() {
        let (qtx, qrx) = watch::channel(quiet_now());
        let (mut h, r, _d) = worker_quiet(vec![step("second", second)], qrx);
        for v in ["5", "6"] {
            let mut x = req();
            x.script_hashes.insert("version".into(), v.into());
            h.request(x);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(r.calls().is_empty(), "{:?}", r.calls());
        qtx.send_replace(None);
        let o = h.next_outcome().await.unwrap();
        assert_eq!(
            o.script_hashes.get("version").map(String::as_str),
            Some("6")
        );
        assert!(!h.pending());
        // No outcome for version 5 (the next one would be the periodic reapply).
        assert!(timeout(Duration::from_secs(60), h.next_outcome())
            .await
            .is_err());
        assert_eq!(r.calls(), vec!["second"]);
    }

    /// The quiet sender for [`quiet_on_once`] (only `quiet_mid_round_stops_and_reruns` uses it).
    static MID_QUIET: Mutex<Option<watch::Sender<Option<chrono::DateTime<chrono::Utc>>>>> =
        Mutex::new(None);
    static MID_QUIET_DONE: AtomicBool = AtomicBool::new(false);

    fn one(_: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
        call(env, "one");
        vec![]
    }

    /// Turns the quiet on the first time it runs, and waits until the worker has noticed (`ctx.quiet`).
    fn quiet_on_once(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
        call(env, "two");
        if !MID_QUIET_DONE.swap(true, Ordering::SeqCst) {
            if let Some(tx) = MID_QUIET.lock().unwrap().as_ref() {
                tx.send_replace(quiet_now());
            }
            let t0 = std::time::Instant::now();
            while !ctx.quiet.load(Ordering::SeqCst) {
                assert!(
                    t0.elapsed() < Duration::from_secs(10),
                    "the worker did not notice the quiet"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        vec![]
    }

    fn three(_: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
        call(env, "three");
        vec![]
    }

    /// Quiet starting in the middle of a round stops it before the next step; after the quiet the same request is
    /// applied again from the first step.
    #[tokio::test(flavor = "multi_thread")]
    async fn quiet_mid_round_stops_and_reruns() {
        let (qtx, qrx) = watch::channel(None);
        *MID_QUIET.lock().unwrap() = Some(qtx.clone());
        let (mut h, r, _d) = worker_quiet(
            vec![
                step("one", one),
                step("two", quiet_on_once),
                step("three", three),
            ],
            qrx,
        );
        h.request(req());
        let t0 = Instant::now();
        while qtx.borrow().is_none() {
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "step two did not run"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            timeout(Duration::from_secs(2), h.next_outcome())
                .await
                .is_err(),
            "a round finished while quiet"
        );
        assert_eq!(r.calls(), vec!["one", "two"], "step three ran while quiet");
        qtx.send_replace(None);
        let o = timeout(Duration::from_secs(5), h.next_outcome())
            .await
            .unwrap()
            .unwrap();
        assert!(!o.had_failures, "{:?}", o.results);
        assert_eq!(r.calls(), vec!["one", "two", "one", "two", "three"]);
        *MID_QUIET.lock().unwrap() = None;
    }
}
