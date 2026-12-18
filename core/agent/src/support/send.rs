//! Sending feedback tickets (protocol §4.7), inside `agent upload drain`: the upload queue's `support` item for a
//! ticket ([`step`]).
//!
//! The support store ([`Store`]) stays the record of each ticket (what the person sent, who, its state and number,
//! which `status` answers) and holds its logs archive; the upload queue item only says "send it" and carries the retry
//! state, so backoff, `Retry-After`, kicks and the lost-wakeup rerun are the queue's. Every read-modify-write of the
//! store holds [`Store::lock`] (the host writes too), never across a network call.
//!
//! One pass of an item:
//! 1. The logs: collect the journal from [`ATTACH_BEFORE_MINUTES`] minutes before the ticket was made to
//!    [`ATTACH_AFTER_MINUTES`] after (however late it is sent), and the screenshot if the person attached one, into
//!    `<client_id>.tar.zst` of at most 5 MiB (the collector leaves out the oldest logs to fit). The ticket announces
//!    their size and SHA-256, so they come first. Never held for low battery: it is a few seconds of work and the
//!    person is waiting for their ticket number. A collection that fails or never finishes ([`MAX_COLLECT_TRIES`]
//!    starts) fails the ticket.
//! 2. `POST support` with the credential of [`ticket_credential`], or none. `401`: the same ticket again without
//!    credential headers (and without `login_name`, which needs them), and every later send of it too. `400`: the
//!    ticket failed for good. `404`: the platform does not offer feedback; again after
//!    [`NOT_AVAILABLE_RETRY`] (jittered), nothing shown. `429`, `5xx`, no answer: the queue's backoff or the
//!    answer's `Retry-After`. The answer's number is recorded, state `sent`.
//! 3. `PUT` the logs to the URL of the answer (none: the platform holds them). `403`, or a URL whose `expires_in`
//!    has passed on the monotonic clock: back to step 2 for a fresh URL ([`ROUNDS`] times a pass). `400`: the logs
//!    differ from what the ticket announced; the ticket is made again under a new `client_id` ([`rebuild`]).
//!    `429`, `5xx`, no answer: backoff. `2xx`: the ticket is finished; its logs and screenshot go.
//!
//! [`sweep`] (every pass) deletes finished tickets after [`FINISHED_KEEP_DAYS`] days and orphan screenshots, and
//! repairs a ticket whose upload item was lost.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bundle::diag::{DiagKind, ErrorAction};
use bundle::wire::{SupportAnswer, SupportLogs, SUPPORT_LOGS_MAX_BYTES};
use chrono::{DateTime, TimeDelta, Utc};

use super::store::{Item, ItemState, Store};
use crate::client::{DeviceCred, DiagUploadError, NOT_AVAILABLE_RETRY};
use crate::diag::{collect, CollectOpts};
use crate::upload::drain::{self, DrainCtx, MAX_COLLECT_TRIES};
use crate::upload::queue::{support_name, Item as QueueItem, Job};

/// The support store under the agent's state directory ([`super::QUEUE_DIR`] in production).
pub const STORE_DIR: &str = "support-queue";
/// A finished ticket (number and logs in, or refused) is kept this long for `status`.
pub const FINISHED_KEEP_DAYS: i64 = 7;
/// The logs' journal is the window around the ticket's `created_at`, never around the send (sent hours later, the
/// latest logs may be another person's or the sign-in screen's): from this many minutes before …
pub const ATTACH_BEFORE_MINUTES: i64 = 30;
/// … to this many after.
pub const ATTACH_AFTER_MINUTES: i64 = 2;
/// A screenshot without its ticket (a crash between the two writes) older than this is deleted.
pub const ORPHAN_SCREENSHOT_AGE: Duration = Duration::from_secs(10 * 60);
/// `POST support` and `PUT` rounds in one pass: a fresh URL is asked for this many times.
pub const ROUNDS: u32 = 3;

/// The support store of the machine at `paths`.
pub fn store(paths: &crate::system::SysPaths) -> Store {
    Store::new(paths.state_dir.join(STORE_DIR))
}

/// `f` on the store under its lock; a failure is logged and is `None`.
fn locked<T>(store: &Store, f: impl FnOnce(&Store) -> Result<T>) -> Option<T> {
    let r = store.lock().and_then(|lock| {
        let r = f(store);
        drop(lock);
        r
    });
    match r {
        Ok(v) => Some(v),
        Err(e) => {
            log::warn!("support queue: {e:#}");
            None
        }
    }
}

/// `f` on the stored ticket `id`, kept; the item as kept, or `None` when that failed.
fn update(store: &Store, id: &str, f: impl FnOnce(&mut Item)) -> Option<Item> {
    locked(store, |s| {
        let mut cur = s.get(id)?.context("the ticket vanished")?;
        f(&mut cur);
        s.update(&cur)?;
        Ok(cur)
    })
}

/// The credential a ticket is sent with (protocol §4.7): the school of the person who made it, or the school selected
/// on the sign-in screen (`place` `login`, no `login_name`). `None`: no credential headers, which is a free computer's.
///
/// Today a computer has one school, so it is that school's credential.
fn ticket_credential(
    state_dir: &Path,
    _place: &str,
    _login_name: Option<&str>,
) -> Result<Option<DeviceCred>> {
    if crate::school::load(state_dir)?.is_none() {
        return Ok(None);
    }
    crate::credential::load(state_dir)
}

/// What a failed call leaves to do.
enum Next {
    /// Try again later: after `Some` wait, else the queue's backoff.
    Retry(Option<Duration>),
    /// The ticket is lost for good, and why.
    Fail(String),
}

/// The upload queue's `support` item `job` (see the module docs).
pub async fn step(cx: &DrainCtx<'_>, mut job: QueueItem, now: DateTime<Utc>) {
    let Job::Support { client_id, tries } = job.job.clone() else {
        return;
    };
    let store = store(&cx.paths);
    let Some(found) = locked(&store, |s| s.get(&client_id)) else {
        return;
    };
    let Some(mut item) = found else {
        log::warn!("support: {client_id} is not in the support queue; dropping its upload item");
        return drain::remove(cx, &job);
    };
    if item.finished() {
        return drain::remove(cx, &job);
    }
    let kicked = cx.queue.kicked_at();
    if !job.retry.due(now, kicked) {
        return;
    }
    job.retry.take_kick(kicked);
    let held = item
        .logs
        .clone()
        .filter(|_| store.archive_path(&client_id).is_ok_and(|p| p.is_file()));
    let logs = match held {
        Some(l) => l,
        None => {
            if tries >= MAX_COLLECT_TRIES {
                let why = format!("collect: did not finish in {tries} tries");
                return fail(cx, &store, &job, &client_id, &why);
            }
            if let Job::Support { tries, .. } = &mut job.job {
                *tries += 1;
            }
            if !drain::put(cx, &job) {
                return;
            }
            match collect_logs(cx, &store, &item).await {
                Ok(l) => {
                    let kept = l.clone();
                    match update(&store, &client_id, |i| i.logs = Some(kept)) {
                        Some(i) => item = i,
                        None => return,
                    }
                    l
                }
                Err(e) => return fail(cx, &store, &job, &client_id, &format!("collect: {e:#}")),
            }
        }
    };
    deliver(cx, &store, job, item, logs).await
}

/// Steps 2 and 3 of the module docs.
async fn deliver(
    cx: &DrainCtx<'_>,
    store: &Store,
    mut job: QueueItem,
    mut item: Item,
    logs: SupportLogs,
) {
    let id = item.client_id().to_string();
    let archive = match store.archive_path(&id) {
        Ok(p) => p,
        Err(e) => return fail(cx, store, &job, &id, &format!("{e:#}")),
    };
    for round in 1..=ROUNDS {
        let asked = Instant::now();
        let answer = match post(cx, store, &mut item, &logs).await {
            Ok(a) => a,
            Err(next) => return next_step(cx, store, &mut job, &id, next),
        };
        let Some(upload) = answer.upload else {
            return done(cx, store, &job, &id);
        };
        if asked.elapsed() >= Duration::from_secs(upload.expires_in) {
            log::info!("support: the logs URL of {id} expired before the PUT (round {round})");
            continue;
        }
        match cx.support.put(&upload, &archive).await {
            Ok(_) => return done(cx, store, &job, &id),
            Err(e) if e.status == Some(403) => {
                log::info!("support: the logs URL of {id} was refused (403); asking for a new one");
            }
            Err(e) if e.status == Some(400) => return rebuild(cx, store, &job, &item),
            Err(e) => {
                log::warn!("support: sending the logs of {id} failed: {e}; trying again later");
                return next_step(cx, store, &mut job, &id, Next::Retry(e.retry_after));
            }
        }
    }
    next_step(cx, store, &mut job, &id, Next::Retry(None))
}

fn next_step(cx: &DrainCtx<'_>, store: &Store, job: &mut QueueItem, id: &str, next: Next) {
    match next {
        Next::Retry(after) => {
            job.retry.failed((cx.clock)(), after, cx.jitter.unit());
            drain::put(cx, job);
        }
        Next::Fail(why) => fail(cx, store, job, id, &why),
    }
}

/// `POST support` (step 2): the answer, with the ticket recorded `sent`.
async fn post(
    cx: &DrainCtx<'_>,
    store: &Store,
    item: &mut Item,
    logs: &SupportLogs,
) -> Result<SupportAnswer, Next> {
    let id = item.client_id().to_string();
    loop {
        let cred = if item.anonymous {
            None
        } else {
            match ticket_credential(
                &cx.paths.state_dir,
                &item.ticket.place,
                item.ticket.login_name.as_deref(),
            ) {
                Ok(c) => c,
                Err(e) => {
                    log::warn!("support: the credential of {id}: {e:#}");
                    return Err(Next::Retry(None));
                }
            }
        };
        let req = item
            .ticket
            .request(item.created_at, logs.clone(), cred.is_none());
        match cx.support.post(cred.as_ref(), &req).await {
            Ok(a) => {
                log::info!("support: {id} is ticket {}", a.ticket);
                let anonymous = cred.is_none();
                let number = a.ticket.clone();
                let kept = update(store, &id, |i| {
                    i.state = ItemState::Sent;
                    i.number = Some(number);
                    i.anonymous = anonymous;
                });
                // Not kept: sent again later, the same client id gets the same ticket.
                *item = kept.ok_or(Next::Retry(None))?;
                return Ok(a);
            }
            Err(e) if e.status == Some(401) && cred.is_some() => {
                log::info!("support: the platform does not know the credential; {id} goes without");
                *item = update(store, &id, |i| i.anonymous = true).ok_or(Next::Retry(None))?;
            }
            Err(e) => return Err(classify(cx, e)),
        }
    }
}

/// How a refused or failed `POST support` goes on (§4.7).
fn classify(cx: &DrainCtx<'_>, e: DiagUploadError) -> Next {
    match (e.status, e.action) {
        (Some(400), _) | (None, ErrorAction::Drop) => Next::Fail(e.detail),
        (Some(404), _) => {
            log::info!("support: the platform does not offer feedback; trying again later");
            Next::Retry(Some(crate::backoff::jittered(
                NOT_AVAILABLE_RETRY,
                cx.jitter.unit(),
            )))
        }
        _ => {
            log::warn!("support: sending the ticket failed: {e}; trying again later");
            Next::Retry(e.retry_after)
        }
    }
}

/// The ticket failed for good: the dialog says so; its logs and screenshot go.
fn fail(cx: &DrainCtx<'_>, store: &Store, job: &QueueItem, id: &str, why: &str) {
    log::error!("support: giving up {id}: {why}");
    let done = locked(store, |s| {
        if let Some(mut cur) = s.get(id)? {
            cur.state = ItemState::Failed;
            s.update(&cur)?;
        }
        s.remove_screenshot(id)?;
        s.remove_archive(id)
    });
    if done.is_some() {
        drain::remove(cx, job);
    }
}

/// The platform has the logs: the ticket is finished; its logs and screenshot go.
fn done(cx: &DrainCtx<'_>, store: &Store, job: &QueueItem, id: &str) {
    log::info!("support: the logs of {id} are in");
    let kept = locked(store, |s| {
        if let Some(mut cur) = s.get(id)? {
            cur.logs_done = true;
            s.update(&cur)?;
        }
        s.remove_screenshot(id)?;
        s.remove_archive(id)
    });
    if kept.is_some() {
        drain::remove(cx, job);
    }
}

/// The platform refused the logs as not the announced ones (`400` on the `PUT`): the ticket is made again under a
/// new `client_id`, its logs collected again, and the old one forgotten (§4.7: the old `client_id` would be answered
/// with the old size and SHA-256).
fn rebuild(cx: &DrainCtx<'_>, store: &Store, job: &QueueItem, item: &Item) {
    let old = item.client_id().to_string();
    let fresh_id = uuid::Uuid::new_v4().to_string();
    log::warn!("support: the logs of {old} do not match; making the ticket again as {fresh_id}");
    let moved = locked(store, |s| {
        let png = s.screenshot(&old)?;
        let mut fresh = item.clone();
        fresh.ticket.client_id = fresh_id.clone();
        fresh.state = ItemState::Queued;
        fresh.number = None;
        fresh.logs = None;
        fresh.logs_done = false;
        // The sender's item first, as the host does.
        cx.queue.enqueue_support(&fresh_id, item.created_at)?;
        s.put_new(&fresh, png.as_deref())?;
        s.remove(&old)
    });
    if moved.is_some() {
        drain::remove(cx, job);
    }
}

/// The logs of `item` collected into the store (step 1): their size and SHA-256.
async fn collect_logs(cx: &DrainCtx<'_>, store: &Store, item: &Item) -> Result<SupportLogs> {
    let id = item.client_id().to_string();
    let root = cx.paths.root.clone();
    // The collector reads the screenshot through the root and checks only its size and PNG signature.
    let screenshot = item
        .ticket
        .screenshot
        .then(|| store.dir().join(format!("{id}.png")))
        .and_then(|p| match p.strip_prefix(&root) {
            Ok(rel) => Some(PathBuf::from("/").join(rel)),
            Err(_) => {
                log::warn!("support: the screenshot is outside the system root; not attached");
                None
            }
        });
    let o = CollectOpts {
        root,
        kind: DiagKind::Ticket,
        boots: 1,
        since_minutes: None,
        journal_window: Some((
            item.created_at - TimeDelta::minutes(ATTACH_BEFORE_MINUTES),
            item.created_at + TimeDelta::minutes(ATTACH_AFTER_MINUTES),
        )),
        screenshot,
        max_bytes: SUPPORT_LOGS_MAX_BYTES,
    };
    let runner = cx.runner.clone();
    let out = store.dir().to_path_buf();
    let now = (cx.clock)();
    // The manifest names the ticket where a device id would go: a free computer has none.
    let name = id.clone();
    let c = tokio::task::spawn_blocking(move || collect(&o, &name, &out, runner.as_ref(), now))
        .await
        .context("the collector stopped")??;
    let dest = store.archive_path(&id)?;
    if let Err(e) = std::fs::rename(&c.path, &dest) {
        let _ = std::fs::remove_file(&c.path);
        return Err(anyhow::Error::new(e).context("keeping the logs"));
    }
    Ok(SupportLogs {
        bytes: c.bytes,
        sha256: c.sha256,
    })
}

/// Every pass, under the store's lock:
/// - deletes tickets finished [`FINISHED_KEEP_DAYS`] days after they were made;
/// - queues again an unfinished ticket that has nothing in the upload queue;
/// - deletes screenshots older than [`ORPHAN_SCREENSHOT_AGE`] that have no ticket.
pub fn sweep(cx: &DrainCtx<'_>, now: DateTime<Utc>) {
    let store = store(&cx.paths);
    if !store.dir().is_dir() {
        return;
    }
    locked(&store, |s| {
        let items = s.list()?;
        for i in &items {
            let id = i.client_id();
            if i.finished() {
                if i.created_at + TimeDelta::days(FINISHED_KEEP_DAYS) <= now {
                    log::info!("support: forgetting {id}");
                    s.remove(id)?;
                }
                continue;
            }
            if !cx.queue.has(&support_name(id)) {
                log::warn!("support: {id} had nothing queued to send it; queueing it again");
                cx.queue.enqueue_support(id, i.created_at)?;
            }
        }
        for id in s.screenshots_older_than(ORPHAN_SCREENSHOT_AGE)? {
            if !items.iter().any(|i| i.client_id() == id) {
                log::warn!("support: removing the screenshot {id}.png, which has no ticket");
                s.remove_screenshot(&id)?;
            }
        }
        Ok(())
    });
}

#[cfg(test)]
mod tests;
