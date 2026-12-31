//! The machine's inbox (MQTT push spec §5.1a, §6.3; protocol §4.6): commands from the server, fetched over
//! HTTPS with the device credential ([`Client`]); MQTT only rings the doorbell.
//!
//! [`sync`] takes `GET /api/device/v2/inbox?after=inbox_after` and handles the messages in
//! ascending `seq`, skipping any at or below `after` (the server hands a message out again until it
//! is acked). Each message is acked first; only a successful ack advances `inbox_after` (and saves
//! it). A failed ack ends the sync: the main loop retries it with the backoff.
//!
//! Per message, by the machine's clock read at that moment: a clock before [`clock_floor`] or a
//! passed `expires_at` is acked `failed` and nothing runs (a factory reset checks again right
//! before its `running` ack: the precheck can take over 30 s); an unknown `kind` is acked `failed` ([`DETAIL_UNSUPPORTED`],
//! not skipped, not retried).
//!
//! `factory-reset` (orchestrator's call, 2026-12-19, design §6.6, §6.7): decided under the school lock. When other
//! schools are joined it removes this school alone ([`crate::removal`]): it waits, unacked, while a person is signed
//! in or a new person's card is open; then `running`, the removal, `done` (or `failed`), and the sync of this inbox ends. When this is the only
//! school, the computer is erased:
//! 1. [`reset::precheck`] (TPM usable); not met → `failed` with the reason.
//! 2. Ack `running` and make sure the server recorded it: after `running` the server stops handing
//!    the message out, which is what keeps the reset from running twice. Not acked (network error,
//!    5xx, anything) → stop this sync, run nothing, do not advance. Refused (409: the message is
//!    already final there, e.g. expired by the server's clock) → run nothing, send nothing more,
//!    pass the seq.
//! 3. `systemd-factory-reset request` → `systemctl reboot`; either failing is acked `failed`
//!    naming the step. Once the reset started, later messages wait (the sync stops).
//!
//! The new system never acks `done` for a factory reset: the reset wipes the encrypted root and
//! with it the device credential (protocol §3.1), so the new system could not authenticate the
//! ack, and nothing needs it: the platform stops handing a command out once it was acked
//! `running`.
//!
//! `collect-diagnostics` (remote diagnostics design 4, Ruling P6): from a school that is not the selected one it is
//! acked `failed` ([`DETAIL_DIAG_NOT_SELECTED`]; the logs are the whole computer's). A payload that does not
//! validate is acked `failed` `bad payload: …`. Otherwise ack `running` (recorded, as for the
//! factory reset: a refused `running` runs nothing), queue a `collect` item
//! ([`crate::upload::queue`]) and start `os-upload.service`; the sync goes straight on
//! to the next message. The upload service collects, uploads and acks `done` `diag:<id>` or
//! `failed`. The item is on disk, so a restart or a reboot mid-way resumes it. A queue that
//! cannot be written is acked `failed` `queue: …`.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use bundle::diag::{CollectDiagnostics, KIND_COLLECT_DIAGNOSTICS};
use bundle::push::{
    InboxMessage, InboxResult, InboxResultState, INBOX_DETAIL_MAX_CHARS, KIND_FACTORY_RESET,
};
use chrono::{DateTime, Utc};

use crate::client::{Client, ResultAck};
use crate::removal;
use crate::reset::{self, ResetCtx};
use crate::runner::Runner;
use crate::school;

/// `2026-01-01T00:00:00Z`: a machine clock earlier than this is wrong.
pub const CLOCK_FLOOR_SECS: i64 = 1_767_225_600;
pub const DETAIL_EXPIRED: &str = "expired on the machine";
pub const DETAIL_CLOCK: &str = "the machine clock is wrong";
pub const DETAIL_UNSUPPORTED: &str = "unsupported: needs a newer system";
pub const DETAIL_RUNNING: &str = "factory resetting";
pub const DETAIL_COLLECTING: &str = "collecting diagnostics";
/// The ack details of a remote reset from a school that is not the computer's only one.
pub const DETAIL_REMOVING: &str = "removing this school from the computer";
pub const DETAIL_REMOVED: &str = "removed this school from the computer; the other schools stay";
/// The ack detail of a `collect-diagnostics` from a school that is not the selected one.
pub const DETAIL_DIAG_NOT_SELECTED: &str =
    "diagnostics only for the selected school of a computer with several schools";

/// The earliest plausible machine time ([`CLOCK_FLOOR_SECS`]).
pub fn clock_floor() -> DateTime<Utc> {
    DateTime::from_timestamp(CLOCK_FLOOR_SECS, 0).expect("a valid timestamp")
}

pub struct InboxCtx<'a> {
    /// The v2 device client (it carries the credential).
    pub client: &'a Client,
    /// Runs the factory reset's commands.
    pub runner: Arc<dyn Runner>,
    /// `/sys` and `/dev` for the TPM probe.
    pub sysfs: PathBuf,
    pub dev: PathBuf,
    /// The machine's clock, read whenever a check needs the time (production: `Utc::now`).
    pub clock: &'a (dyn Fn() -> DateTime<Utc> + Send + Sync),
    /// Saves a new `inbox_after` (called after every successful ack that advances it).
    pub persist: &'a (dyn Fn(u64) + Send + Sync),
    /// The upload queue `collect-diagnostics` goes into.
    pub upload_queue: crate::upload::queue::Queue,
    /// The joined school whose inbox this is, and whether it is the selected school.
    pub school_id: String,
    pub selected: bool,
    /// The agent's state directory (the school index) and the system root.
    pub state_dir: PathBuf,
    pub root: PathBuf,
}

#[derive(Debug)]
pub struct SyncOutcome {
    /// The highest `seq` handled (acked).
    pub inbox_after: u64,
    /// A factory reset has started: the reboot is under way.
    pub resetting: bool,
    /// A remote reset removed this school from the computer (the other schools stay): reload the schools.
    pub removed: bool,
    /// The sync stopped early (fetch or ack failed): retry with the backoff. `None`: complete.
    pub error: Option<anyhow::Error>,
}

/// What became of one message.
enum Step {
    /// Acked: advance past it.
    Acked,
    /// Acked `running` and the reset started: advance, stop.
    Resetting,
    /// Acked `running` and this school was removed from the computer: advance, stop (its inbox is gone).
    Removed,
    /// Not acked (`past`: an earlier ack of it succeeded, advance anyway): stop.
    Stopped { past: bool, error: anyhow::Error },
}

/// See the module docs.
pub async fn sync(cx: &InboxCtx<'_>, after: u64) -> SyncOutcome {
    let mut out = SyncOutcome {
        inbox_after: after,
        resetting: false,
        removed: false,
        error: None,
    };
    let page = match cx.client.inbox(after).await {
        Ok(p) => p,
        Err(e) => {
            out.error = Some(e);
            return out;
        }
    };
    let mut messages = page.messages;
    messages.sort_by_key(|m| m.seq);
    for m in messages {
        if m.seq <= out.inbox_after {
            continue;
        }
        let (advance, stop) = match handle(cx, &m).await {
            Step::Acked => (true, false),
            Step::Resetting => {
                out.resetting = true;
                (true, true)
            }
            Step::Removed => {
                out.removed = true;
                (true, true)
            }
            Step::Stopped { past, error } => {
                out.error = Some(error);
                (past, true)
            }
        };
        if advance {
            out.inbox_after = m.seq;
            (cx.persist)(m.seq);
        }
        if stop {
            break;
        }
    }
    out
}

/// Why `m` must not run at `now` (the `failed` detail), if so.
fn not_runnable(m: &InboxMessage, now: DateTime<Utc>) -> Option<&'static str> {
    if now < clock_floor() {
        log::warn!("inbox: seq {} not run, the machine clock is wrong", m.seq);
        return Some(DETAIL_CLOCK);
    }
    if m.expires_at.is_some_and(|t| t <= now) {
        log::warn!("inbox: seq {} expired on the machine, not run", m.seq);
        return Some(DETAIL_EXPIRED);
    }
    None
}

async fn handle(cx: &InboxCtx<'_>, m: &InboxMessage) -> Step {
    if let Some(why) = not_runnable(m, (cx.clock)()) {
        return ack(cx, m.seq, InboxResultState::Failed, why).await;
    }
    match m.kind.as_str() {
        KIND_FACTORY_RESET => factory_reset(cx, m).await,
        KIND_COLLECT_DIAGNOSTICS => collect_diagnostics(cx, m).await,
        other => {
            log::warn!("inbox: seq {} has an unsupported kind {other:?}", m.seq);
            ack(cx, m.seq, InboxResultState::Failed, DETAIL_UNSUPPORTED).await
        }
    }
}

async fn ack(cx: &InboxCtx<'_>, seq: u64, state: InboxResultState, detail: &str) -> Step {
    // 409 is fine here: a `failed` (or `done`) the server already has as final.
    match send(cx, seq, state, detail).await {
        Ok(_) => Step::Acked,
        Err(error) => Step::Stopped { past: false, error },
    }
}

async fn send(
    cx: &InboxCtx<'_>,
    seq: u64,
    state: InboxResultState,
    detail: &str,
) -> Result<ResultAck> {
    let r = InboxResult {
        state,
        detail: Some(detail.chars().take(INBOX_DETAIL_MAX_CHARS).collect()),
    };
    cx.client
        .inbox_result(seq, &r)
        .await
        .map_err(|e| e.context(format!("acking inbox seq {seq} failed")))
}

async fn factory_reset(cx: &InboxCtx<'_>, m: &InboxMessage) -> Step {
    // Orchestrator's call, 2026-12-19 (design §6.6, §6.7): on a computer that holds other schools, a school's remote
    // reset removes that school alone. Decided under the school lock, held to the end: no join lands in between.
    let dir = cx.state_dir.clone();
    let lock =
        match tokio::task::spawn_blocking(move || school::lock(&dir, school::LOCK_TIMEOUT)).await {
            Ok(Ok(l)) => l,
            Ok(Err(error)) => return Step::Stopped { past: false, error },
            Err(e) => {
                return Step::Stopped {
                    past: false,
                    error: anyhow!(e),
                }
            }
        };
    let others = match school::load(lock.state_dir()) {
        Ok(s) => s.joined().iter().any(|x| x.school_id != cx.school_id),
        Err(error) => return Step::Stopped { past: false, error },
    };
    if others {
        return remove_school(cx, m, lock).await;
    }
    let step = erase(cx, m).await;
    drop(lock);
    step
}

/// A remote reset from a school that is not the computer's only one ([`crate::removal`]). RemoveFirst happens at the
/// sign-in screen with no new person's card open (Join.tla `Screen`, `~newp`): until then it waits, unacked.
async fn remove_school(cx: &InboxCtx<'_>, m: &InboxMessage, lock: school::Lock) -> Step {
    let seq = m.seq;
    // Asked here, before the ack, so that it waits. The removal itself asks again: whoever signs in while `running` is
    // on its way keeps school and home, and the server is told `failed` (it does not hand the message out again)
    let (r, root) = (cx.runner.clone(), cx.root.clone());
    let nobody =
        tokio::task::spawn_blocking(move || removal::nobody_signed_in(&root, r.as_ref()).map(drop))
            .await
            .map_err(|e| anyhow!(e))
            .and_then(|n| n);
    if let Err(e) = nobody {
        return Step::Stopped {
            past: false,
            error: e.context(format!(
                "inbox seq {seq}: the remote reset of this school waits until nobody is signed in"
            )),
        };
    }
    if cx.root.join(crate::join::NEW_PERSON).exists() {
        return Step::Stopped {
            past: false,
            error: anyhow!(
                "inbox seq {seq}: the remote reset of this school waits until the new person's card is closed"
            ),
        };
    }
    match send(cx, seq, InboxResultState::Running, DETAIL_REMOVING).await {
        Ok(ResultAck::Recorded) => {}
        Ok(ResultAck::Refused) => {
            log::warn!("inbox: remote reset (seq {seq}) refused by the server (409), not run");
            return Step::Acked;
        }
        Err(error) => return Step::Stopped { past: false, error },
    }
    (cx.persist)(seq);
    log::warn!("inbox: remote reset (seq {seq}): removing this school; the other schools stay");
    let (root, id, r) = (cx.root.clone(), cx.school_id.clone(), cx.runner.clone());
    let done = tokio::task::spawn_blocking(move || {
        removal::remove_locally(&lock, &root, &id, removal::Homes::Delete, r.as_ref())
    })
    .await
    .map_err(|e| anyhow!(e))
    .and_then(|r| r);
    let (state, detail) = match done {
        Ok(_) => (InboxResultState::Done, DETAIL_REMOVED.to_string()),
        Err(e) => {
            log::error!("inbox: remote reset (seq {seq}): removing the school failed: {e:#}");
            (InboxResultState::Failed, format!("removing: {e:#}"))
        }
    };
    // The platform still knows this credential (a local removal does not tell it): the ack goes with it.
    match send(cx, seq, state, &detail).await {
        Ok(_) => Step::Removed,
        Err(error) => {
            log::warn!("inbox: remote reset (seq {seq}): {error:#}");
            Step::Removed
        }
    }
}

/// The remote reset of the computer: the factory reset (the module docs).
async fn erase(cx: &InboxCtx<'_>, m: &InboxMessage) -> Step {
    let seq = m.seq;
    let rcx = ResetCtx {
        runner: cx.runner.clone(),
        sysfs: cx.sysfs.clone(),
        dev: cx.dev.clone(),
    };
    if let Err(why) = reset::precheck(&rcx).await {
        log::warn!("inbox: factory reset (seq {seq}) not run: {why}");
        return ack(
            cx,
            seq,
            InboxResultState::Failed,
            &format!("not run: {why}"),
        )
        .await;
    }
    // The precheck (TPM probe) may have taken a while: check the clock again before starting.
    if let Some(why) = not_runnable(m, (cx.clock)()) {
        return ack(cx, seq, InboxResultState::Failed, why).await;
    }
    match send(cx, seq, InboxResultState::Running, DETAIL_RUNNING).await {
        Ok(ResultAck::Recorded) => {}
        Ok(ResultAck::Refused) => {
            // Final on the server (expired by its clock, cancelled, finished): a stale factory
            // reset never starts. Nothing more to report; pass it.
            log::warn!("inbox: factory reset (seq {seq}) refused by the server (409), not run");
            return Step::Acked;
        }
        Err(error) => {
            // The server may not know it started: it hands the message out again; run nothing now.
            return Step::Stopped { past: false, error };
        }
    }
    // The server no longer hands it out: never handle it again here either.
    (cx.persist)(seq);
    // After `running`, a failure is acked `failed`; if even that ack fails the server marks the
    // message `failed` after a day without news.
    let failed = |why: String| async move {
        log::warn!("inbox: factory reset (seq {seq}): {why}");
        match send(cx, seq, InboxResultState::Failed, &why).await {
            Ok(_) => Step::Acked,
            Err(error) => Step::Stopped { past: true, error },
        }
    };
    log::warn!("inbox: factory reset (seq {seq}): requesting the reset and rebooting");
    if let Err(why) = reset::request(&rcx).await {
        return failed(why).await;
    }
    if let Err(why) = reset::reboot(&rcx).await {
        // The EFI variable is set: the reset still happens at the next reboot (the server keeps the `failed`).
        return failed(format!(
            "the factory reset is requested, but {why}; it resets at the next reboot"
        ))
        .await;
    }
    Step::Resetting
}

async fn collect_diagnostics(cx: &InboxCtx<'_>, m: &InboxMessage) -> Step {
    let seq = m.seq;
    // Orchestrator's call, 2026-12-19: the logs are the whole computer's, so only the selected school's IT gets them.
    if !cx.selected {
        log::info!("inbox: collect-diagnostics (seq {seq}) refused: not the selected school");
        return ack(cx, seq, InboxResultState::Failed, DETAIL_DIAG_NOT_SELECTED).await;
    }
    let request = serde_json::from_value::<CollectDiagnostics>(m.payload.clone())
        .map_err(|e| e.to_string())
        .and_then(|r| r.validate().map(|()| r));
    let request = match request {
        Ok(r) => r,
        Err(why) => {
            log::warn!("inbox: collect-diagnostics (seq {seq}) not run: bad payload: {why}");
            return ack(
                cx,
                seq,
                InboxResultState::Failed,
                &format!("bad payload: {why}"),
            )
            .await;
        }
    };
    match send(cx, seq, InboxResultState::Running, DETAIL_COLLECTING).await {
        Ok(ResultAck::Recorded) => {}
        Ok(ResultAck::Refused) => {
            log::warn!(
                "inbox: collect-diagnostics (seq {seq}) refused by the server (409), not run"
            );
            return Step::Acked;
        }
        Err(error) => return Step::Stopped { past: false, error },
    }
    if let Err(e) = cx
        .upload_queue
        .enqueue_collect(seq, request, m.expires_at, (cx.clock)())
    {
        let why = format!("queue: {e:#}");
        log::warn!("inbox: collect-diagnostics (seq {seq}): {why}");
        return match send(cx, seq, InboxResultState::Failed, &why).await {
            Ok(_) => Step::Acked,
            Err(error) => Step::Stopped { past: true, error },
        };
    }
    log::info!("inbox: collect-diagnostics (seq {seq}) queued");
    crate::upload::kick(cx.runner.as_ref());
    Step::Acked
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::DeviceCred;
    use crate::reset::FACTORY_RESET;
    use crate::runner::{FakeRunner, Output};
    use bundle::push::{InboxClass, InboxMessage, InboxPage, KIND_FACTORY_RESET};
    use std::fs;
    use std::sync::Mutex;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    const REQUEST: &str = "/usr/lib/systemd/systemd-factory-reset request";
    const REBOOT: &str = "systemctl reboot";

    fn t(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().to_utc()
    }

    fn now() -> DateTime<Utc> {
        t("2026-10-27T08:00:00Z")
    }

    fn msg(seq: u64, kind: &str, expires_at: Option<&str>) -> InboxMessage {
        InboxMessage {
            seq,
            class: InboxClass::Command,
            kind: kind.into(),
            payload: serde_json::json!({}),
            created_at: t("2026-10-27T07:00:00Z"),
            expires_at: expires_at.map(t),
        }
    }

    fn reset_msg(seq: u64) -> InboxMessage {
        msg(seq, KIND_FACTORY_RESET, Some("2026-10-28T07:00:00Z"))
    }

    /// A fake machine: `/sys` and `/dev` with a SHA-256 TPM (none when `tpm` is
    /// false).
    struct Box_ {
        _tmp: tempfile::TempDir,
        sysfs: PathBuf,
        dev: PathBuf,
    }

    impl Box_ {
        /// The upload queue of this machine (its state directory is the temporary root).
        fn queue(&self) -> crate::upload::queue::Queue {
            crate::upload::queue::Queue::new(self._tmp.path())
        }

        fn state(&self) -> &std::path::Path {
            self._tmp.path()
        }

        fn root(&self) -> PathBuf {
            self._tmp.path().join("root")
        }

        /// `login`'s home folder, with a file in it.
        fn home(&self, login: &str) -> PathBuf {
            let h = self.root().join("home").join(login);
            fs::create_dir_all(&h).unwrap();
            fs::write(h.join("work.txt"), "mine").unwrap();
            h
        }
    }

    fn machine(tpm: bool) -> Box_ {
        let tmp = tempfile::tempdir().unwrap();
        let sysfs = tmp.path().join("sys");
        let dev = tmp.path().join("dev");
        for d in [&sysfs, &dev] {
            fs::create_dir_all(d).unwrap();
        }
        if tpm {
            fs::create_dir_all(sysfs.join("class/tpm/tpm0/pcr-sha256")).unwrap();
            fs::write(dev.join("tpmrm0"), "").unwrap();
        }
        Box_ {
            _tmp: tmp,
            sysfs,
            dev,
        }
    }

    /// Everything that happened, in order: acks (`ack:<seq>:<state>`) and commands (`cmd:<line>`).
    type Events = Arc<Mutex<Vec<String>>>;

    /// A FakeRunner that logs its commands into `events`.
    struct Spy {
        inner: FakeRunner,
        events: Events,
    }

    impl Runner for Spy {
        fn run(&self, cmd: &crate::runner::Cmd) -> anyhow::Result<Output> {
            let line = cmd.line();
            self.events.lock().unwrap().push(format!("cmd:{line}"));
            self.inner.run(cmd)
        }
    }

    fn spy(tpm: bool, events: &Events) -> Arc<Spy> {
        let f = FakeRunner::new();
        let has = if tpm {
            "yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n"
        } else {
            "no\n-firmware\n-driver\n+system\n+subsystem\n+libraries\n"
        };
        f.respond("systemd-analyze has-tpm2", Output::fail(1, has));
        Arc::new(Spy {
            inner: f,
            events: events.clone(),
        })
    }

    /// Answers every result POST with `code` (`running` with `running_code`), logging it.
    struct Acks {
        events: Events,
        bodies: Arc<Mutex<Vec<(u64, InboxResult)>>>,
        code: u16,
        running_code: u16,
    }

    impl Respond for Acks {
        fn respond(&self, r: &Request) -> ResponseTemplate {
            let seq: u64 = r
                .url
                .path()
                .split('/')
                .nth_back(1)
                .unwrap()
                .parse()
                .unwrap();
            let body: InboxResult = serde_json::from_slice(&r.body).unwrap();
            let state = serde_json::to_string(&body.state).unwrap();
            self.events
                .lock()
                .unwrap()
                .push(format!("ack:{seq}:{}", state.trim_matches('"')));
            let code = if body.state == InboxResultState::Running {
                self.running_code
            } else {
                self.code
            };
            self.bodies.lock().unwrap().push((seq, body));
            ResponseTemplate::new(code)
        }
    }

    struct Srv {
        srv: MockServer,
        events: Events,
        bodies: Arc<Mutex<Vec<(u64, InboxResult)>>>,
    }

    async fn server(messages: Vec<InboxMessage>, running_code: u16) -> Srv {
        let srv = MockServer::start().await;
        let events: Events = Default::default();
        let bodies: Arc<Mutex<Vec<(u64, InboxResult)>>> = Default::default();
        let last_seq = messages.iter().map(|m| m.seq).max().unwrap_or(0);
        Mock::given(method("GET"))
            .and(path("/api/device/v2/inbox"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(InboxPage { messages, last_seq }),
            )
            .mount(&srv)
            .await;
        Mock::given(method("POST"))
            .and(wiremock::matchers::path_regex(
                r"^/api/device/v2/inbox/\d+/result$",
            ))
            .respond_with(Acks {
                events: events.clone(),
                bodies: bodies.clone(),
                code: 204,
                running_code,
            })
            .mount(&srv)
            .await;
        Srv {
            srv,
            events,
            bodies,
        }
    }

    fn cred() -> DeviceCred {
        DeviceCred {
            device_id: "dev-1".into(),
            secret: "s3cret-device".into(),
        }
    }

    /// Runs one sync on machine `m` against `s` at `now`; returns the outcome and what `persist`
    /// was called with.
    async fn run(
        m: &Box_,
        runner: Arc<dyn Runner>,
        s: &Srv,
        now: DateTime<Utc>,
        after: u64,
    ) -> (SyncOutcome, Vec<u64>) {
        let clock = move || now;
        run_clock(m, runner, s, &clock, after).await
    }

    /// Like `run`, the machine's clock read through `clock` each time.
    async fn run_clock(
        m: &Box_,
        runner: Arc<dyn Runner>,
        s: &Srv,
        clock: &(dyn Fn() -> DateTime<Utc> + Send + Sync),
        after: u64,
    ) -> (SyncOutcome, Vec<u64>) {
        run_as(m, runner, s, clock, after, ("s-1", true)).await
    }

    /// Like `run_clock`, as the inbox of `school` (its id, and whether it is the selected one).
    async fn run_as(
        m: &Box_,
        runner: Arc<dyn Runner>,
        s: &Srv,
        clock: &(dyn Fn() -> DateTime<Utc> + Send + Sync),
        after: u64,
        school: (&str, bool),
    ) -> (SyncOutcome, Vec<u64>) {
        let saved = Mutex::new(vec![]);
        let persist = |n: u64| saved.lock().unwrap().push(n);
        let c = Client::new(&s.srv.uri(), cred());
        let out = sync(
            &InboxCtx {
                client: &c,
                runner,
                sysfs: m.sysfs.clone(),
                dev: m.dev.clone(),
                clock,
                persist: &persist,
                upload_queue: m.queue(),
                school_id: school.0.into(),
                selected: school.1,
                state_dir: m.state().to_path_buf(),
                root: m.root(),
            },
            after,
        )
        .await;
        let saved = saved.into_inner().unwrap();
        (out, saved)
    }

    fn acks(s: &Srv) -> Vec<(u64, InboxResultState, String)> {
        s.bodies
            .lock()
            .unwrap()
            .iter()
            .map(|(q, b)| (*q, b.state, b.detail.clone().unwrap_or_default()))
            .collect()
    }

    fn cmds(events: &Events) -> Vec<String> {
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("cmd:"))
            .cloned()
            .collect()
    }

    /// Every inbox-side request goes under the v2 device prefix of the origin, carrying the
    /// device credential headers (and nothing else to authenticate with).
    #[tokio::test]
    async fn inbox_requests_use_the_v2_prefix_and_device_headers() {
        let m = machine(true);
        let s = server(vec![msg(1, "x-new", None)], 204).await;
        let r = spy(true, &s.events);
        let (out, _) = run(&m, r, &s, now(), 0).await;
        assert!(out.error.is_none(), "{:?}", out.error);
        let q = s.srv.received_requests().await.unwrap();
        assert_eq!(q.len(), 2, "the page and one ack");
        for r in &q {
            assert!(
                r.url.path().starts_with("/api/device/v2/inbox"),
                "{}",
                r.url
            );
            let h = |n: &str| r.headers.get(n).map(|v| v.to_str().unwrap().to_string());
            assert_eq!(h("x-arbella-device").as_deref(), Some("dev-1"));
            assert_eq!(
                h("x-arbella-device-secret").as_deref(),
                Some("s3cret-device")
            );
            assert!(h("authorization").is_none());
        }
    }

    /// 401 (any reason, protocol §3.1) is `Unauthorized`; 404 `not_available` is `NotAvailable`;
    /// 403 is `ServerRefused` (v2 has no separate rejected-credential error).
    #[tokio::test]
    async fn inbox_fetch_errors_are_typed() {
        use crate::client::{NotAvailable, ServerRefused, Unauthorized};
        let m = machine(true);
        for (code, body) in [
            (
                401,
                serde_json::json!({"error": {"code": "unauthorized", "message": "x"}}),
            ),
            (
                404,
                serde_json::json!({"error": {"code": "not_available", "message": "x"}}),
            ),
            (
                403,
                serde_json::json!({"error": {"code": "forbidden", "message": "x"}}),
            ),
        ] {
            let srv = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/api/device/v2/inbox"))
                .respond_with(ResponseTemplate::new(code).set_body_json(body))
                .mount(&srv)
                .await;
            let s = Srv {
                srv,
                events: Default::default(),
                bodies: Default::default(),
            };
            let r = spy(true, &s.events);
            let (out, saved) = run(&m, r, &s, now(), 5).await;
            let e = out.error.expect("the sync stops");
            assert_eq!(out.inbox_after, 5);
            assert!(saved.is_empty());
            match code {
                401 => assert!(e.downcast_ref::<Unauthorized>().is_some(), "{e:#}"),
                404 => assert!(e.downcast_ref::<NotAvailable>().is_some(), "{e:#}"),
                _ => assert!(e.downcast_ref::<ServerRefused>().is_some(), "{e:#}"),
            }
        }
    }

    #[tokio::test]
    async fn inbox_dedups_by_seq() {
        let m = machine(true);
        // Out of order, with two at or below `after`.
        let s = server(
            vec![
                msg(5, "x-new", None),
                msg(2, "x-new", None),
                msg(3, "x-new", None),
                msg(1, "x-new", None),
            ],
            204,
        )
        .await;
        let r = spy(true, &s.events);
        let (out, saved) = run(&m, r, &s, now(), 2).await;
        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(out.inbox_after, 5);
        assert!(!out.resetting);
        let seqs: Vec<u64> = acks(&s).iter().map(|a| a.0).collect();
        assert_eq!(seqs, [3, 5], "ascending, nothing at or below after");
        assert_eq!(saved, [3, 5], "saved after each ack");
        let q = s.srv.received_requests().await.unwrap();
        assert!(q
            .iter()
            .any(|r| r.url.path() == "/api/device/v2/inbox" && r.url.query() == Some("after=2")));
    }

    #[tokio::test]
    async fn reset_not_run_without_running_ack() {
        let m = machine(true);
        let s = server(vec![reset_msg(4)], 500).await;
        let r = spy(true, &s.events);
        let (out, saved) = run(&m, r.clone(), &s, now(), 3).await;
        assert!(out.error.is_some(), "the sync stops");
        assert!(!out.resetting);
        assert_eq!(out.inbox_after, 3, "not advanced");
        assert!(saved.is_empty());
        let c = cmds(&s.events);
        assert!(
            !c.iter()
                .any(|l| l.contains(FACTORY_RESET) || l.contains(REBOOT)),
            "{c:?}"
        );
        assert_eq!(
            acks(&s).iter().map(|a| a.1).collect::<Vec<_>>(),
            [InboxResultState::Running],
            "no other ack after the failed running ack"
        );
    }

    #[tokio::test]
    async fn reset_runs_after_running_ack() {
        let m = machine(true);
        // A later message is not touched once the reset started.
        let s = server(vec![reset_msg(7), msg(8, "x-new", None)], 204).await;
        let r = spy(true, &s.events);
        let (out, saved) = run(&m, r.clone(), &s, now(), 6).await;
        assert!(out.error.is_none(), "{:?}", out.error);
        assert!(out.resetting);
        assert_eq!(out.inbox_after, 7);
        assert!(saved.contains(&7));
        let ev: Vec<String> = s
            .events
            .lock()
            .unwrap()
            .iter()
            // The TPM probe's own commands (precheck) are not part of the order.
            .filter(|e| e.starts_with("ack:") || e.contains(FACTORY_RESET) || e.contains(REBOOT))
            .cloned()
            .collect();
        assert_eq!(
            ev,
            [
                "ack:7:running".to_string(),
                format!("cmd:{REQUEST}"),
                format!("cmd:{REBOOT}"),
            ],
            "running ack, then request, then reboot; nothing for seq 8"
        );
        assert_eq!(
            acks(&s).iter().map(|a| (a.0, a.1)).collect::<Vec<_>>(),
            [(7, InboxResultState::Running)],
            "no `done` ack: the new system has no credential (see the module docs)"
        );
        assert_eq!(acks(&s)[0].2, DETAIL_RUNNING);
    }

    #[tokio::test]
    async fn reset_precheck_failure_reports_failed() {
        let m = machine(false);
        let s = server(vec![reset_msg(2)], 204).await;
        let r = spy(false, &s.events);
        let (out, saved) = run(&m, r, &s, now(), 1).await;
        assert!(out.error.is_none());
        assert!(!out.resetting);
        assert_eq!(out.inbox_after, 2);
        assert_eq!(saved, [2]);
        let a = acks(&s);
        assert_eq!(a.len(), 1, "{a:?}");
        assert_eq!(a[0].1, InboxResultState::Failed);
        assert!(a[0].2.contains("TPM"), "{a:?}");
        let c = cmds(&s.events);
        assert!(
            !c.iter()
                .any(|l| l.contains(FACTORY_RESET) || l.contains(REBOOT)),
            "{c:?}"
        );
    }

    #[tokio::test]
    async fn request_failure_reports_failed() {
        let m = machine(true);
        let s = server(vec![reset_msg(2)], 204).await;
        let r = spy(true, &s.events);
        r.inner
            .respond(REQUEST, Output::fail(1, "Failed to set EFI variable"));
        let (out, _) = run(&m, r, &s, now(), 1).await;
        assert!(!out.resetting);
        assert_eq!(out.inbox_after, 2);
        let a = acks(&s);
        assert_eq!(
            a.iter().map(|a| a.1).collect::<Vec<_>>(),
            [InboxResultState::Running, InboxResultState::Failed]
        );
        assert!(a[1].2.contains("systemd-factory-reset request"), "{a:?}");
        assert!(a[1].2.contains("Failed to set EFI variable"), "{a:?}");
        assert!(!cmds(&s.events).iter().any(|l| l.contains(REBOOT)));
    }

    #[tokio::test]
    async fn expired_locally_not_run() {
        let m = machine(true);
        let s = server(
            vec![msg(3, KIND_FACTORY_RESET, Some("2026-10-27T07:59:59Z"))],
            204,
        )
        .await;
        let r = spy(true, &s.events);
        let (out, _) = run(&m, r, &s, now(), 0).await;
        assert_eq!(out.inbox_after, 3);
        assert_eq!(
            acks(&s),
            [(3, InboxResultState::Failed, DETAIL_EXPIRED.to_string())]
        );
        assert!(cmds(&s.events).is_empty());
    }

    #[tokio::test]
    async fn clock_before_2026_not_run() {
        let m = machine(true);
        let s = server(
            vec![msg(3, KIND_FACTORY_RESET, Some("2025-06-02T00:00:00Z"))],
            204,
        )
        .await;
        let r = spy(true, &s.events);
        let (out, _) = run(&m, r, &s, t("2025-12-31T23:59:59Z"), 0).await;
        assert_eq!(out.inbox_after, 3);
        assert_eq!(
            acks(&s),
            [(3, InboxResultState::Failed, DETAIL_CLOCK.to_string())]
        );
        assert!(cmds(&s.events).is_empty());
    }

    #[tokio::test]
    async fn unknown_kind_fails() {
        let m = machine(true);
        let s = server(vec![msg(9, "reboot", Some("2026-10-28T00:00:00Z"))], 204).await;
        let r = spy(true, &s.events);
        let (out, _) = run(&m, r, &s, now(), 0).await;
        assert_eq!(out.inbox_after, 9);
        assert_eq!(
            acks(&s),
            [(9, InboxResultState::Failed, DETAIL_UNSUPPORTED.to_string())]
        );
        assert!(cmds(&s.events).is_empty());
    }

    #[tokio::test]
    async fn failed_ack_stops_the_sync() {
        let m = machine(true);
        let srv = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/device/v2/inbox"))
            .respond_with(ResponseTemplate::new(200).set_body_json(InboxPage {
                messages: vec![msg(1, "x-new", None), msg(2, "x-new", None)],
                last_seq: 2,
            }))
            .mount(&srv)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&srv)
            .await;
        let s = Srv {
            srv,
            events: Default::default(),
            bodies: Default::default(),
        };
        let r = spy(true, &s.events);
        let (out, saved) = run(&m, r, &s, now(), 0).await;
        assert!(out.error.is_some());
        assert_eq!(out.inbox_after, 0);
        assert!(saved.is_empty());
        let posts = s
            .srv
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.method == wiremock::http::Method::POST)
            .count();
        assert_eq!(posts, 1, "stops at the first failed ack");
    }

    /// The server refuses `running` with 409 (the message expired or was otherwise finished
    /// there): nothing runs, no `failed` ack follows, and the seq is passed (it is final there).
    #[tokio::test]
    async fn reset_not_run_when_running_ack_conflicts() {
        let m = machine(true);
        let s = server(vec![reset_msg(4), msg(5, "x-new", None)], 409).await;
        let r = spy(true, &s.events);
        let (out, saved) = run(&m, r, &s, now(), 3).await;
        assert!(out.error.is_none(), "{:?}", out.error);
        assert!(!out.resetting);
        assert_eq!(out.inbox_after, 5, "past the refused one, on to the next");
        assert!(saved.contains(&4));
        let c = cmds(&s.events);
        assert!(
            !c.iter()
                .any(|l| l.contains(FACTORY_RESET) || l.contains(REBOOT)),
            "{c:?}"
        );
        assert_eq!(
            acks(&s).iter().map(|a| (a.0, a.1)).collect::<Vec<_>>(),
            [
                (4, InboxResultState::Running),
                (5, InboxResultState::Failed)
            ],
            "no failed ack for the refused reset"
        );
    }

    /// The clock is read when each check is made: a command that expires while the precheck runs
    /// (the TPM probe can take over 30 s) is not started.
    #[tokio::test]
    async fn reset_expiring_during_precheck_not_run() {
        let m = machine(true);
        let s = server(
            vec![msg(4, KIND_FACTORY_RESET, Some("2026-10-27T08:00:30Z"))],
            204,
        )
        .await;
        let r = spy(true, &s.events);
        let reads = std::sync::atomic::AtomicUsize::new(0);
        // First read: 08:00:00 (not yet expired); every later read: 08:01:00.
        let clock = || {
            if reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                now()
            } else {
                t("2026-10-27T08:01:00Z")
            }
        };
        let (out, _) = run_clock(&m, r, &s, &clock, 3).await;
        assert_eq!(out.inbox_after, 4);
        assert_eq!(
            acks(&s),
            [(4, InboxResultState::Failed, DETAIL_EXPIRED.to_string())]
        );
        let c = cmds(&s.events);
        assert!(
            !c.iter()
                .any(|l| l.contains(FACTORY_RESET) || l.contains(REBOOT)),
            "{c:?}"
        );
    }

    fn collect_msg(seq: u64, payload: serde_json::Value) -> InboxMessage {
        let mut m = msg(seq, KIND_COLLECT_DIAGNOSTICS, Some("2026-10-28T07:00:00Z"));
        m.payload = payload;
        m
    }

    const START_UPLOAD: &str = "cmd:systemctl --no-ask-password start --no-block os-upload.service";

    /// The collection is only queued: the next message is handled in the same sync, nothing is
    /// collected in the agent, the upload service is started.
    #[tokio::test]
    async fn collect_does_not_block_next_inbox_message() {
        let m = machine(true);
        let s = server(
            vec![
                collect_msg(5, serde_json::json!({"boots": 2})),
                msg(6, "x-new", None),
            ],
            204,
        )
        .await;
        let r = spy(true, &s.events);
        let (out, saved) = run(&m, r, &s, now(), 4).await;
        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(out.inbox_after, 6);
        assert_eq!(saved, [5, 6]);
        assert_eq!(
            acks(&s),
            [
                (5, InboxResultState::Running, DETAIL_COLLECTING.to_string()),
                (6, InboxResultState::Failed, DETAIL_UNSUPPORTED.to_string()),
            ]
        );
        let c = cmds(&s.events);
        assert_eq!(
            c,
            [START_UPLOAD],
            "only the service start, no collecting here"
        );
        let items = m.queue().list().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].job,
            crate::upload::queue::Job::Collect {
                seq: 5,
                request: CollectDiagnostics {
                    boots: Some(2),
                    since_hours: None
                },
                expires_at: Some(t("2026-10-28T07:00:00Z")),
                tries: 0,
            }
        );
    }

    #[tokio::test]
    async fn invalid_payload_is_failed_not_run() {
        let m = machine(true);
        let s = server(
            vec![
                collect_msg(1, serde_json::json!({"boots": 1, "since_hours": 2})),
                collect_msg(2, serde_json::json!({"boots": 9})),
                collect_msg(3, serde_json::json!({"boots": "many"})),
            ],
            204,
        )
        .await;
        let r = spy(true, &s.events);
        let (out, _) = run(&m, r, &s, now(), 0).await;
        assert_eq!(out.inbox_after, 3);
        let a = acks(&s);
        assert_eq!(a.len(), 3, "{a:?}");
        for (_, state, detail) in &a {
            assert_eq!(*state, InboxResultState::Failed);
            assert!(detail.starts_with("bad payload: "), "{detail}");
        }
        assert!(cmds(&s.events).is_empty());
        assert!(m.queue().list().unwrap().is_empty());
    }

    /// Two schools on the computer: A (selected) and B, each with a person's home folder.
    const SCHOOL_A: &str = "00000000-0000-4000-8000-00000000000a";
    const SCHOOL_B: &str = "00000000-0000-4000-8000-00000000000b";
    const ALICE: &str = "alice@a.example";
    const BOB: &str = "bob@b.example";

    fn two_schools(m: &Box_) {
        fs::create_dir_all(m.root()).unwrap();
        crate::school::test_join(m.state(), &m.root(), SCHOOL_A, ALICE);
        crate::school::test_join(m.state(), &m.root(), SCHOOL_B, BOB);
        let lock = crate::school::lock(m.state(), crate::school::LOCK_TIMEOUT).unwrap();
        assert!(crate::school::select(&lock, &m.root(), SCHOOL_A, None).unwrap());
        m.home(ALICE);
        m.home(BOB);
    }

    fn expected_org(m: &Box_) -> Option<String> {
        fs::read_to_string(
            m.root()
                .join(crate::system::login::ORG_DIR)
                .join(crate::system::login::EXPECTED_ORG_FILE),
        )
        .ok()
    }

    /// Orchestrator's call, 2026-12-19 (design §6.7): a school's remote reset on a computer that holds other schools
    /// removes that school alone, as the sign-in screen's Remove does: its record, credential, keys and package, and
    /// its people's home folders; the broker's file names the school selected next. Nothing of the other school
    /// changes and nothing is erased.
    #[tokio::test]
    async fn a_remote_reset_removes_only_its_school() {
        let m = machine(true);
        two_schools(&m);
        let s = server(vec![reset_msg(3)], 204).await;
        let r = spy(true, &s.events);
        let clock = now;
        let (out, saved) = run_as(&m, r, &s, &clock, 2, (SCHOOL_A, true)).await;
        assert!(out.error.is_none(), "{:?}", out.error);
        assert!(out.removed && !out.resetting);
        assert_eq!(out.inbox_after, 3);
        assert_eq!(saved.last(), Some(&3));
        assert_eq!(
            acks(&s),
            [
                (3, InboxResultState::Running, DETAIL_REMOVING.to_string()),
                (3, InboxResultState::Done, DETAIL_REMOVED.to_string()),
            ]
        );
        assert!(
            !cmds(&s.events)
                .iter()
                .any(|c| c.contains("factory-reset") || c.contains("reboot")),
            "{:?}",
            cmds(&s.events)
        );
        let left = crate::school::load(m.state()).unwrap();
        let ids: Vec<&str> = left.joined().iter().map(|x| x.school_id.as_str()).collect();
        assert_eq!(ids, [SCHOOL_B]);
        assert_eq!(
            left.selected().map(|x| x.school_id.as_str()),
            Some(SCHOOL_B)
        );
        assert!(expected_org(&m).is_some_and(|f| f.contains(SCHOOL_B)));
        assert!(!m.root().join("home").join(ALICE).exists());
        assert!(m.root().join("home").join(BOB).join("work.txt").exists());
    }

    /// RemoveFirst happens at the sign-in screen (Join.tla: `Screen`): while a person is signed in, the removal waits
    /// (no ack, the seq not passed: the server hands the message out again).
    #[tokio::test]
    async fn a_remote_reset_waits_while_a_person_is_signed_in() {
        let m = machine(true);
        two_schools(&m);
        let s = server(vec![reset_msg(3)], 204).await;
        let f = FakeRunner::new();
        f.respond(
            "loginctl list-users",
            Output::ok(r#"[{"uid":60001,"user":"alice@a.example"}]"#),
        );
        let clock = now;
        let (out, saved) = run_as(&m, Arc::new(f), &s, &clock, 2, (SCHOOL_A, true)).await;
        assert!(out.error.is_some());
        assert!(!out.removed && !out.resetting);
        assert_eq!(out.inbox_after, 2);
        assert!(saved.is_empty());
        assert!(acks(&s).is_empty());
        assert_eq!(crate::school::load(m.state()).unwrap().joined().len(), 2);
        assert!(m.root().join("home").join(ALICE).exists());
    }

    /// A session that is only just opened, or being closed, is in the marker and not yet, or no longer, in logind: the
    /// removal waits in the same way.
    #[tokio::test]
    async fn a_remote_reset_waits_while_a_session_is_marked() {
        let m = machine(true);
        two_schools(&m);
        let run = m.root().join(crate::user_layer::RUN_DIR);
        fs::create_dir_all(&run).unwrap();
        fs::write(run.join(crate::user_layer::ACTIVE_FILE), b"{}").unwrap();
        let s = server(vec![reset_msg(3)], 204).await;
        let r = spy(true, &s.events);
        let clock = now;
        let (out, saved) = run_as(&m, r, &s, &clock, 2, (SCHOOL_A, true)).await;
        assert!(m.root().join("home").join(ALICE).exists());
        assert_eq!(crate::school::load(m.state()).unwrap().joined().len(), 2);
        assert!(out.error.is_some());
        assert!(!out.removed && !out.resetting);
        assert_eq!(out.inbox_after, 2);
        assert!(saved.is_empty());
        assert!(acks(&s).is_empty());
    }

    /// Nobody at first; from the second question on Alice is signed in.
    #[derive(Default)]
    struct SignsInMeanwhile(std::sync::atomic::AtomicUsize);

    impl Runner for SignsInMeanwhile {
        fn run(&self, cmd: &crate::runner::Cmd) -> Result<Output> {
            let first = cmd.program == "loginctl"
                && self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            Ok(Output::ok(if first {
                "[]"
            } else {
                r#"[{"uid":60001,"user":"alice@a.example"}]"#
            }))
        }
    }

    /// Somebody signs in while `running` is on its way: nothing is removed, and as the server does not hand the
    /// message out again, it is told so.
    #[tokio::test]
    async fn a_remote_reset_overtaken_by_a_sign_in_fails_and_removes_nothing() {
        let m = machine(true);
        two_schools(&m);
        let s = server(vec![reset_msg(3)], 204).await;
        let clock = now;
        let r = Arc::new(SignsInMeanwhile::default());
        let (out, _) = run_as(&m, r, &s, &clock, 2, (SCHOOL_A, true)).await;
        assert!(m.root().join("home").join(ALICE).exists());
        assert_eq!(crate::school::load(m.state()).unwrap().joined().len(), 2);
        assert!(!out.resetting);
        let a = acks(&s);
        assert_eq!(a.len(), 2, "{a:?}");
        assert_eq!(a[0].1, InboxResultState::Running);
        assert_eq!(a[1].1, InboxResultState::Failed);
        assert!(a[1].2.contains("somebody is signed in"), "{}", a[1].2);
    }

    /// RemoveFirst needs `~newp` (Join.tla), as the sign-in screen's Remove does: while the card of a person new to the
    /// computer is open, the removal waits in the same way.
    #[tokio::test]
    async fn a_remote_reset_waits_while_a_new_persons_card_is_open() {
        let m = machine(true);
        two_schools(&m);
        let marker = m.root().join(crate::join::NEW_PERSON);
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(&marker, b"").unwrap();
        let s = server(vec![reset_msg(3)], 204).await;
        let r = spy(true, &s.events);
        let clock = now;
        let (out, saved) = run_as(&m, r, &s, &clock, 2, (SCHOOL_A, true)).await;
        assert!(out.error.is_some());
        assert!(!out.removed && !out.resetting);
        assert_eq!(out.inbox_after, 2);
        assert!(saved.is_empty());
        assert!(acks(&s).is_empty());
        assert_eq!(crate::school::load(m.state()).unwrap().joined().len(), 2);
        assert!(m.root().join("home").join(ALICE).exists());
    }

    /// The only school on the computer: its remote reset erases the computer, as before.
    #[tokio::test]
    async fn a_remote_reset_of_the_only_school_erases_the_computer() {
        let m = machine(true);
        fs::create_dir_all(m.root()).unwrap();
        crate::school::test_join(m.state(), &m.root(), SCHOOL_A, ALICE);
        let s = server(vec![reset_msg(3)], 204).await;
        let r = spy(true, &s.events);
        let clock = now;
        let (out, _) = run_as(&m, r, &s, &clock, 2, (SCHOOL_A, true)).await;
        assert!(out.resetting && !out.removed, "{:?}", out.error);
        assert!(cmds(&s.events).iter().any(|c| c.contains(REQUEST)));
    }

    /// Orchestrator's call, 2026-12-19: system logs are the whole computer's, so only the selected school's IT
    /// gets diagnostics; another school's request is acked `failed`, nothing queued.
    #[tokio::test]
    async fn diagnostics_only_for_the_selected_school() {
        let m = machine(true);
        two_schools(&m);
        let s = server(vec![collect_msg(5, serde_json::json!({"boots": 2}))], 204).await;
        let r = spy(true, &s.events);
        let clock = now;
        let (out, _) = run_as(&m, r, &s, &clock, 4, (SCHOOL_B, false)).await;
        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(
            acks(&s),
            [(
                5,
                InboxResultState::Failed,
                DETAIL_DIAG_NOT_SELECTED.to_string()
            )]
        );
        assert!(cmds(&s.events).is_empty());
        assert!(m.queue().list().unwrap().is_empty());
    }

    /// `running` refused (409): nothing is queued, nothing started.
    #[tokio::test]
    async fn collect_not_queued_when_running_is_refused() {
        let m = machine(true);
        let s = server(vec![collect_msg(4, serde_json::json!({}))], 409).await;
        let r = spy(true, &s.events);
        let (out, _) = run(&m, r, &s, now(), 3).await;
        assert!(out.error.is_none());
        assert_eq!(out.inbox_after, 4);
        assert!(cmds(&s.events).is_empty());
        assert!(m.queue().list().unwrap().is_empty());
    }
}
