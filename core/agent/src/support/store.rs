//! The local feedback queue (protocol §4.7): `/var/lib/arbella-os/support-queue/` (root 0700), one
//! `<client_id>.json` (0600, an [`Item`]) per ticket, its `<client_id>.png` (0600) when the person attached a
//! screenshot, its `<client_id>.tar.zst` (0600) once the logs are collected, plus `rate.json` (0600), the submit times
//! and uids of the last hour ([`SUPPORT_MAX_PER_HOUR`] per machine, [`MAX_PER_UID_PER_HOUR`] per uid). The queue holds at
//! most [`MAX_QUEUE_ITEMS`] unfinished items or [`MAX_QUEUE_BYTES`]; when it is full new tickets are refused, never
//! queued ones dropped. The sender ([`super::send`]) keeps finished items a week for `status`, then deletes them.
//!
//! Two processes write here: the support host (new items, the rate file) and the sender (logs, ticket, state). Every
//! read-modify-write holds [`Store::lock`] (`flock` on `.lock`), so the single-writer rule of [`safefs::TmpFile`] holds
//! per file.
//!
//! An item survives a restart or a power cut: it is written (fsync, rename) before the person is told "queued", and its
//! `client_id` never changes (except for a rebuild of the logs, §4.7), so a resend after a crash gets the same ticket
//! from the platform.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use bundle::wire::{SupportLogs, SupportRequest};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::safefs;

pub const RATE_FILE: &str = "rate.json";
/// Most tickets one computer takes per hour (the platform's own limit for a computer without credential is 3 new
/// tickets an hour per address, §4.7 rule 3).
pub const SUPPORT_MAX_PER_HOUR: u32 = 3;
/// Most submits one uid makes per hour, inside the machine's [`SUPPORT_MAX_PER_HOUR`]: one account (the guest, a kiosk
/// app) cannot use the whole budget.
pub const MAX_PER_UID_PER_HOUR: usize = 2;
/// Most items in the queue.
pub const MAX_QUEUE_ITEMS: usize = 20;
/// Most bytes of the queue's items and screenshots together.
pub const MAX_QUEUE_BYTES: u64 = 50 * 1024 * 1024;
const LOCK_FILE: &str = ".lock";
const ITEM_EXT: &str = ".json";
const SCREENSHOT_EXT: &str = ".png";
const ARCHIVE_EXT: &str = ".tar.zst";

/// Where a ticket is, as the dialogs show it (`status` answers this).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ItemState {
    /// On this machine, not accepted by the platform yet.
    Queued,
    /// The platform gave it a ticket ([`Item::number`]).
    Sent,
    /// The platform refused it for good (`invalid`) or its logs could not be collected; kept only so the dialog can
    /// say so.
    Failed,
}

/// What the person sent and what the computer knows about the place, as built when Send was pressed. The
/// `POST support` body ([`Ticket::request`]) is made from it once the logs are collected.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    /// Made by the computer (lowercase UUID); a resend carries the same one and gets the same ticket.
    pub client_id: String,
    /// `login`, `desktop` or `kiosk:<app id>`.
    pub place: String,
    pub text: String,
    /// The signed-in person as the computer knows them; never typed into the form.
    pub login_name: Option<String>,
    /// Typed on the sign-in screen only.
    pub reply_email: Option<String>,
    pub serial: Option<String>,
    pub model: Option<String>,
    pub os_version: Option<String>,
    /// Whether the person attached a screenshot (`<client_id>.png`).
    pub screenshot: bool,
}

impl Ticket {
    /// The `POST support` body (§4.7). `anonymous`: it goes without credential headers, so it carries no
    /// `login_name` (rule 2).
    pub fn request(
        &self,
        created_at: DateTime<Utc>,
        logs: SupportLogs,
        anonymous: bool,
    ) -> SupportRequest {
        SupportRequest {
            client_id: self.client_id.clone(),
            created_at: created_at.to_rfc3339(),
            place: self.place.clone(),
            text: self.text.clone(),
            login_name: self.login_name.clone().filter(|_| !anonymous),
            reply_email: self.reply_email.clone(),
            serial: self.serial.clone(),
            model: self.model.clone(),
            os_version: self.os_version.clone(),
            logs,
        }
    }

    /// Every limit of the body but the logs (which are not collected yet) holds.
    pub fn validate(&self, created_at: DateTime<Utc>) -> Result<(), String> {
        let logs = SupportLogs {
            bytes: 1,
            sha256: "0".repeat(64),
        };
        self.request(created_at, logs, false).validate()
    }
}

/// `<client_id>.json`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub ticket: Ticket,
    /// The peer uid that submitted it: only that uid may ask for its status.
    pub uid: u32,
    pub state: ItemState,
    /// The platform's ticket id, once it has taken the ticket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
    pub created_at: DateTime<Utc>,
    /// The logs archive `<client_id>.tar.zst` as collected; the ticket announces exactly these.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logs: Option<SupportLogs>,
    /// The ticket goes without credential headers: the platform refused the credential (`401`) or the computer has
    /// none. Kept, so that every later send of this `client_id` is the same ticket (§4.7 rule 4).
    #[serde(default)]
    pub anonymous: bool,
    /// The logs have been taken by the platform: nothing left to send.
    #[serde(default)]
    pub logs_done: bool,
}

impl Item {
    pub fn new(ticket: Ticket, uid: u32, now: DateTime<Utc>) -> Item {
        Item {
            ticket,
            uid,
            state: ItemState::Queued,
            number: None,
            created_at: now,
            logs: None,
            anonymous: false,
            logs_done: false,
        }
    }

    pub fn client_id(&self) -> &str {
        &self.ticket.client_id
    }

    /// Nothing left to send: the ticket and its logs are in, or the platform refused it.
    pub fn finished(&self) -> bool {
        match self.state {
            ItemState::Queued => false,
            ItemState::Sent => self.logs_done,
            ItemState::Failed => true,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Default)]
struct Rate {
    #[serde(default)]
    submitted: Vec<Submitted>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
struct Submitted {
    at: DateTime<Utc>,
    uid: u32,
}

/// The queue directory. Opening is lazy: every call opens the directory (creating it 0700) by its absolute path.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
    max_items: usize,
    max_bytes: u64,
}

/// Held while reading and writing the queue; released on drop.
pub struct StoreLock {
    _fd: OwnedFd,
}

/// A client id is a lowercase UUID, which is also what keeps it a plain file name.
fn item_name(client_id: &str, ext: &str) -> Result<String> {
    anyhow::ensure!(
        bundle::valid_school_id(client_id),
        "not a client id: {client_id:?}"
    );
    Ok(format!("{client_id}{ext}"))
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>) -> Store {
        Store {
            dir: dir.into(),
            max_items: MAX_QUEUE_ITEMS,
            max_bytes: MAX_QUEUE_BYTES,
        }
    }

    /// Other queue limits than [`MAX_QUEUE_ITEMS`] and [`MAX_QUEUE_BYTES`] (tests).
    pub fn with_limits(mut self, max_items: usize, max_bytes: u64) -> Store {
        self.max_items = max_items;
        self.max_bytes = max_bytes;
        self
    }

    /// Whether the queue has room for one more item: fewer unfinished items ([`Item::finished`]) than its item limit,
    /// and all its items and screenshots together under its byte limit. Finished items stay a week for `status`
    /// (Task 5b) and are small. Hold the lock.
    pub fn has_room(&self) -> Result<bool> {
        let d = self.open()?;
        let finished = self.list()?.iter().filter(|i| i.finished()).count();
        let (mut items, mut bytes) = (0usize, 0u64);
        for name in safefs::list_at(&d)? {
            let Some(id) = name
                .strip_suffix(ITEM_EXT)
                .or_else(|| name.strip_suffix(SCREENSHOT_EXT))
                .or_else(|| name.strip_suffix(ARCHIVE_EXT))
            else {
                continue;
            };
            if !bundle::valid_school_id(id) {
                continue;
            }
            if name.ends_with(ITEM_EXT) {
                items += 1;
            }
            let st = rustix::fs::statat(&d, name.as_str(), rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                .map_err(std::io::Error::from)
                .with_context(|| format!("checking {name}"))?;
            bytes = bytes.saturating_add(u64::try_from(st.st_size).unwrap_or(0));
        }
        Ok(items.saturating_sub(finished) < self.max_items && bytes < self.max_bytes)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn open(&self) -> Result<OwnedFd> {
        let d = safefs::open_abs_dir(&self.dir, true)
            .with_context(|| format!("opening {}", self.dir.display()))?;
        safefs::set_mode(&d, 0o700)?;
        Ok(d)
    }

    /// Takes the queue's lock (blocking).
    pub fn lock(&self) -> Result<StoreLock> {
        use rustix::fs::{flock, openat, FlockOperation, Mode, OFlags};
        let d = self.open()?;
        let fd = openat(
            &d,
            LOCK_FILE,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(std::io::Error::from)
        .context("opening the support queue lock")?;
        flock(&fd, FlockOperation::LockExclusive)
            .map_err(std::io::Error::from)
            .context("locking the support queue")?;
        Ok(StoreLock { _fd: fd })
    }

    /// Writes a new item and its screenshot (screenshot first: an item never points at a missing one). Hold the lock.
    pub fn put_new(&self, item: &Item, screenshot: Option<&[u8]>) -> Result<()> {
        let d = self.open()?;
        let shot = item_name(item.client_id(), SCREENSHOT_EXT)?;
        if let Some(png) = screenshot {
            safefs::write_at(&d, &shot, png, 0o600)?;
        }
        let written = self.write_item(&d, item);
        if written.is_err() && screenshot.is_some() {
            // Not left without its item (the sender's sweep would find it only after a while).
            if let Err(e) = safefs::remove_at(&d, &shot) {
                log::warn!("support queue: removing {shot} failed: {e:#}");
            }
        }
        written
    }

    /// The client ids of screenshots last written longer than `age` ago. Hold the lock.
    pub fn screenshots_older_than(&self, age: std::time::Duration) -> Result<Vec<String>> {
        let d = self.open()?;
        let mut out = vec![];
        for name in safefs::list_at(&d)? {
            let Some(id) = name.strip_suffix(SCREENSHOT_EXT) else {
                continue;
            };
            if !bundle::valid_school_id(id) {
                continue;
            }
            let old = safefs::mtime_at(&d, &name)?
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|a| a >= age);
            if old {
                out.push(id.to_string());
            }
        }
        Ok(out)
    }

    /// Replaces an existing item (the sender: ticket, state, attachment). Hold the lock.
    pub fn update(&self, item: &Item) -> Result<()> {
        let d = self.open()?;
        self.write_item(&d, item)
    }

    fn write_item(&self, d: &OwnedFd, item: &Item) -> Result<()> {
        let name = item_name(item.client_id(), ITEM_EXT)?;
        safefs::write_at(d, &name, &serde_json::to_vec_pretty(item)?, 0o600)?;
        Ok(())
    }

    /// The item with this client id; `None` when there is none or the id is not a client id.
    pub fn get(&self, client_id: &str) -> Result<Option<Item>> {
        let Ok(name) = item_name(client_id, ITEM_EXT) else {
            return Ok(None);
        };
        let d = self.open()?;
        match safefs::read_at(&d, &name)? {
            None => Ok(None),
            Some(b) => Ok(Some(
                serde_json::from_slice(&b).with_context(|| format!("parsing {name}"))?,
            )),
        }
    }

    /// Every item, oldest first. One that does not parse is logged and skipped (left on disk for IT to look at).
    pub fn list(&self) -> Result<Vec<Item>> {
        let d = self.open()?;
        let mut out = Vec::new();
        for name in safefs::list_at(&d)? {
            let Some(id) = name.strip_suffix(ITEM_EXT) else {
                continue;
            };
            if !bundle::valid_school_id(id) {
                continue;
            }
            let Some(b) = safefs::read_at(&d, &name)? else {
                continue;
            };
            match serde_json::from_slice::<Item>(&b) {
                Ok(i) => out.push(i),
                Err(e) => log::error!("support queue: {name} does not parse ({e}); skipping it"),
            }
        }
        out.sort_by_key(|i| i.created_at);
        Ok(out)
    }

    /// The screenshot of that item, if it has one.
    pub fn screenshot(&self, client_id: &str) -> Result<Option<Vec<u8>>> {
        let d = self.open()?;
        safefs::read_at(&d, &item_name(client_id, SCREENSHOT_EXT)?)
    }

    /// Removes the screenshot only (the attachment is done or given up). Hold the lock.
    pub fn remove_screenshot(&self, client_id: &str) -> Result<()> {
        let d = self.open()?;
        safefs::remove_at(&d, &item_name(client_id, SCREENSHOT_EXT)?)
    }

    /// The logs archive of that item.
    pub fn archive_path(&self, client_id: &str) -> Result<PathBuf> {
        Ok(self.dir.join(item_name(client_id, ARCHIVE_EXT)?))
    }

    /// Removes the logs archive only (taken by the platform, or about to be built again). Hold the lock.
    pub fn remove_archive(&self, client_id: &str) -> Result<()> {
        let d = self.open()?;
        safefs::remove_at(&d, &item_name(client_id, ARCHIVE_EXT)?)
    }

    /// Removes the item, its screenshot and its logs. Hold the lock.
    pub fn remove(&self, client_id: &str) -> Result<()> {
        let d = self.open()?;
        safefs::remove_at(&d, &item_name(client_id, ARCHIVE_EXT)?)?;
        safefs::remove_at(&d, &item_name(client_id, SCREENSHOT_EXT)?)?;
        safefs::remove_at(&d, &item_name(client_id, ITEM_EXT)?)
    }

    /// The submits still inside the hour before `now`. Times after `now` (the clock was set back) are dropped, so a
    /// clock change cannot lock the machine out. A rate file that does not parse counts as empty.
    fn recent(&self, d: &OwnedFd, now: DateTime<Utc>) -> Result<Vec<Submitted>> {
        let rate: Rate = match safefs::read_at(d, RATE_FILE)? {
            None => Rate::default(),
            Some(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
                log::error!("support queue: {RATE_FILE} does not parse ({e}); starting it again");
                Rate::default()
            }),
        };
        let from = now - Duration::hours(1);
        Ok(rate
            .submitted
            .into_iter()
            .filter(|s| s.at > from && s.at <= now)
            .collect())
    }

    /// Whether `uid` may submit at `now`: under [`SUPPORT_MAX_PER_HOUR`] for the machine and
    /// [`MAX_PER_UID_PER_HOUR`] for the uid in the last hour. Hold the lock.
    pub fn rate_allows(&self, now: DateTime<Utc>, uid: u32) -> Result<bool> {
        let d = self.open()?;
        let recent = self.recent(&d, now)?;
        let mine = recent.iter().filter(|s| s.uid == uid).count();
        Ok(recent.len() < SUPPORT_MAX_PER_HOUR as usize && mine < MAX_PER_UID_PER_HOUR)
    }

    /// Counts a submit by `uid` at `now`. Hold the lock.
    pub fn record_submit(&self, now: DateTime<Utc>, uid: u32) -> Result<()> {
        let d = self.open()?;
        let mut submitted = self.recent(&d, now)?;
        submitted.push(Submitted { at: now, uid });
        let bytes = serde_json::to_vec(&Rate { submitted })?;
        safefs::write_at(&d, RATE_FILE, &bytes, 0o600)?;
        Ok(())
    }
}
