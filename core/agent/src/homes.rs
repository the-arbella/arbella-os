//! The home directories of school accounts on a shared computer. They stay on the computer; when the disk runs low, the
//! files of people who have been away for more than [`sign_ins::KEEP_DAYS`] days are removed, longest away first.
//!
//! Who signed in when is in [`sign_ins`]. [`HomeCleanupJob`] runs a round every hour (sooner while the clock is not
//! synchronized) and when a new bundle arrives, not when a sign-in wakes the agent:
//! 1. Empty the trash directory ([`trash::TRASH`]): what a crash or a power cut left of the round before.
//! 2. With a login policy of a school in force and the signed-in users known: count the day, renew the entry of everyone
//!    who is signed in, start one for every owner of a home without one. Without the users, the record is not touched and
//!    nobody is removed. Without such a policy no day is counted, nobody gets an entry and nobody is removed; whoever is
//!    signed in still has their entry renewed, or somebody signed in all the while would be days away at the next count.
//!    A computer whose policy is not from a bundle has no school, a school's licence has ended ([`crate::licence`]), or
//!    the list of schools cannot be locked or read ([`crate::system::login::stop_cleanup`]).
//! 3. Stop here unless the free space is below the line of [`needs_cleanup`].
//! 4. [`candidates`]: people who are away, whose name has an `@` and is the name of their directory. Never the guest, a
//!    kiosk account or a local account.
//! 5. One by one: check the sessions and the slice again, then, under the lock of the record, the policy, the record and
//!    the login queue, and move the home into the trash at once. `pam-session` writes the record (or, if it cannot, the marker in the
//!    queue) before it uses the home, so a sign-in is either seen here or comes after the move and gets a new home from
//!    `pam_mkhomedir`. Then empty the trash; stop when there is [`enough`] space.
//!
//! Still low after that, with nothing gone wrong: everybody's files are too recent to remove, and the round reports
//! [`ITEM_FULL`] for the school's administrators.
//!
//! Reports and logs hold counts and sizes, never names or uids. Whatever cannot be found out means "do not remove". The model
//! is `homes/spec/HomeCleanup.tla`.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod sign_ins;
pub mod trash;

use std::collections::BTreeSet;
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use bundle::ItemResult;
use chrono::{DateTime, Utc};
use rustix::fs::{AtFlags, FileType};

use crate::jobs::{Job, JobCtx};
use crate::runner::{Cmd, Runner};
use crate::safefs;
use crate::system::login::{LoginPolicy, MAX_POLICY_BYTES};
use crate::system::sessions::{self, LOGIN_CMD_TIMEOUT};
use crate::system::SysPaths;
use sign_ins::Record;
pub use trash::Removal;

/// 登录策略在 `var_dir` 下的位置（`login::POLICY_PATH`）。
const POLICY_SUBDIR: &str = "login";
const POLICY_FILE: &str = "policy.json";
/// 回报项。
pub const ITEM: &str = "homes";
/// Reported only while the disk is low and nobody's files may be removed.
pub const ITEM_FULL: &str = "homes:full";
/// 家目录所在。
pub const HOME_DIR: &str = "/home";
const GIB: u64 = 1 << 30;
const EVERY: Duration = Duration::from_secs(3600);
/// After a round that could not count the day: the first one of a start comes before the network and the time, and many a
/// laptop is not on for an hour.
const EVERY_WITHOUT_DATE: Duration = Duration::from_secs(300);

fn split(path: &Path) -> Result<(&Path, &str)> {
    let parent = path.parent().context("the path has no parent directory")?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("the last path component is malformed")?;
    Ok((parent, name))
}

fn is_missing(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Takes the login queue ([`crate::login_queue::drain`]) and records each uid as signed in, before the main loop wakes any
/// job. The markers go only after the record is written; if it cannot be, they stay, and protect their people until the next
/// wake-up.
pub fn drain_and_record(queue: &Path, sign_ins: &Path) -> Vec<u32> {
    crate::login_queue::drain_with(queue, |uids| {
        match sign_ins::record(sign_ins, uids, sign_ins::LOCK_WAIT) {
            Ok(()) => true,
            Err(e) => {
                log::warn!(
                    "recording the sign-ins failed; the login queue markers are kept: {e:#}"
                );
                false
            }
        }
    })
}

// ---------------------------------------------------------------------------
// 纯判断
// ---------------------------------------------------------------------------

/// 要清理：可用空间低于总量的 15% 与 10 GiB 中较大的那个。
pub fn needs_cleanup(free: u64, total: u64) -> bool {
    let pct = (u128::from(total) * 15 / 100) as u64;
    free < pct.max(10 * GIB)
}

/// 清理够了：可用空间不少于总量的 25% 与 15 GiB 中较大的那个（比 [`needs_cleanup`] 的线高，小盘也不会每小时再删一个）。
pub fn enough(free: u64, total: u64) -> bool {
    u128::from(free) * 100 >= u128::from(total) * 25 && free >= 15 * GIB
}

// ---------------------------------------------------------------------------
// 系统
// ---------------------------------------------------------------------------

/// 文件系统一侧（测试换成假的）。
pub trait HomeFs: Send + Sync {
    /// `(可用, 总量)`，字节。
    fn space(&self) -> Result<(u64, u64)>;
    /// 家目录所在目录里的真实子目录（不跟随链接）：`(名字, 属主)`。不含回收目录，不是 UTF-8 的名字跳过。
    fn homes(&self) -> Result<Vec<(String, u32)>>;
    /// 把 `name`（属主须是 `uid`）原子地挪进回收目录（[`trash::to_trash`]）。`Err`：没挪走；`Ok(false)`：挪走了、
    /// 没能收成 root 0700。
    fn to_trash(&self, name: &str, uid: u32) -> Result<bool>;
    /// 删空回收目录（没有回收目录时什么都不做）；回收目录不可信是错误。
    fn empty_trash(&self) -> Result<Removal>;
}

/// 真的 `/home`。
pub struct RealHomeFs {
    pub dir: PathBuf,
}

impl RealHomeFs {
    fn open(&self) -> Result<std::os::fd::OwnedFd> {
        safefs::open_abs_dir(&self.dir, false)
    }
}

/// Free and total bytes. The space reserved for the system ([`crate::disk_reserve`]) counts as free here: it must not make
/// a cleanup start earlier and cost someone their home.
fn free_and_total(s: &rustix::fs::StatVfs) -> (u64, u64) {
    (
        s.f_bfree.saturating_mul(s.f_frsize),
        s.f_blocks.saturating_mul(s.f_frsize),
    )
}

impl HomeFs for RealHomeFs {
    fn space(&self) -> Result<(u64, u64)> {
        let s = rustix::fs::statvfs(&self.dir)
            .map_err(std::io::Error::from)
            .context("statvfs /home")?;
        Ok(free_and_total(&s))
    }

    fn homes(&self) -> Result<Vec<(String, u32)>> {
        let d = self.open()?;
        let mut out = Vec::new();
        for e in rustix::fs::Dir::read_from(&d).map_err(std::io::Error::from)? {
            let e = e.map_err(std::io::Error::from)?;
            let Ok(name) = std::str::from_utf8(e.file_name().to_bytes()) else {
                continue;
            };
            if name == "." || name == ".." || name == trash::TRASH {
                continue;
            }
            match rustix::fs::statat(&d, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Directory => {
                    out.push((name.to_string(), st.st_uid));
                }
                Ok(_) | Err(rustix::io::Errno::NOENT) => {}
                Err(e) => return Err(std::io::Error::from(e).into()),
            }
        }
        out.sort();
        Ok(out)
    }

    fn to_trash(&self, name: &str, uid: u32) -> Result<bool> {
        let home = self.open()?;
        let t =
            trash::open_trash(&home, true)?.context("the trash directory could not be created")?;
        trash::to_trash(&home, &t, name, uid)
    }

    fn empty_trash(&self) -> Result<Removal> {
        let home = self.open()?;
        let Some(t) = trash::open_trash(&home, false)? else {
            return Ok(Removal::default());
        };
        let b = trash::Boundary::of(&home)?;
        Ok(trash::empty_trash(&t, &b))
    }
}

/// The name of `uid` (`getent passwd`). `None`: nobody has it. `Err`: not known.
pub(crate) fn name_of(uid: u32, runner: &dyn Runner) -> Result<Option<String>> {
    let id = uid.to_string();
    let out = runner.run(&Cmd::new("getent", &["passwd", "--", &id]).timeout(LOGIN_CMD_TIMEOUT))?;
    match out.code {
        0 => {}
        2 => return Ok(None),
        code => anyhow::bail!("getent failed (exit code {code})"),
    }
    let f: Vec<&str> = out
        .stdout
        .lines()
        .next()
        .unwrap_or_default()
        .split(':')
        .collect();
    Ok((f.len() >= 3 && f[2] == id && !f[0].is_empty()).then(|| f[0].to_string()))
}

/// Whether `user-<uid>.slice` is in use: only a clear inactive or failed says no. `Err`: not known.
fn slice_active(uid: u32, runner: &dyn Runner) -> Result<bool> {
    let unit = format!("user-{uid}.slice");
    let o = runner.run(&Cmd::new("systemctl", &["is-active", &unit]).timeout(LOGIN_CMD_TIMEOUT))?;
    match (o.code, o.stdout.trim()) {
        (0, _) => Ok(true),
        (code, "") => anyhow::bail!("systemctl is-active failed (exit code {code})"),
        (_, state) => Ok(!matches!(state, "inactive" | "failed")),
    }
}

/// 登录着的 uid（`loginctl list-users`）；列不出、解析不了是错误。
fn logged_in(runner: &dyn Runner) -> Result<BTreeSet<u32>> {
    sessions::list_users(runner).and_then(|j| sessions::logged_in_uids(&j))
}

/// 登录队列（Task 18 的 `pam-session` 放的记号，agent 还没取走）里的 uid。只读、不取；目录不存在为空。
fn queued(paths: &SysPaths) -> Result<BTreeSet<u32>> {
    let p = paths
        .root
        .join(crate::login_queue::QUEUE_DIR.trim_start_matches('/'));
    let dir = match safefs::open_abs_dir(&p, false) {
        Ok(d) => d,
        Err(e) if is_missing(&e) => return Ok(BTreeSet::new()),
        Err(e) => return Err(e),
    };
    Ok(safefs::list_at(&dir)?
        .iter()
        .filter_map(|n| n.parse().ok())
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    name: String,
    uid: u32,
    /// Their entry in the record.
    day: u32,
}

/// The homes that may be removed, longest away first, and how many are left out because their owner is not known now.
fn candidates(
    homes: &[(String, u32)],
    record: &Record,
    runner: &dyn Runner,
) -> (Vec<Candidate>, usize) {
    let mut unknown = 0;
    let mut out: Vec<Candidate> = homes
        .iter()
        .filter(|(dir, uid)| *uid != 0 && dir.contains('@') && record.away(*uid))
        .filter(|(dir, uid)| match name_of(*uid, runner) {
            Ok(name) => name.as_ref() == Some(dir),
            Err(e) => {
                unknown += 1;
                log::warn!("homes: cannot look up the owner of a home directory: {e:#}");
                false
            }
        })
        .filter_map(|(dir, uid)| {
            Some(Candidate {
                name: dir.clone(),
                uid: *uid,
                day: *record.people.get(uid)?,
            })
        })
        .collect();
    out.sort_by_key(|c| (c.day, c.uid));
    (out, unknown)
}

/// 登录策略读不到、或还不是设置包写的。
enum PolicyUnknown {
    Unreadable,
    NotFromBundle,
}

/// 登录策略：文件缺失、超过 `MAX_POLICY_BYTES`、解析不了，或不是由设置包写的，都不行。
fn check_policy(paths: &SysPaths) -> std::result::Result<(), PolicyUnknown> {
    let read = || -> Result<LoginPolicy> {
        let dir = safefs::open_abs_dir(&paths.var_dir.join(POLICY_SUBDIR), false)?;
        let f = safefs::open_file_at(&dir, POLICY_FILE)?.context("no login policy file")?;
        let mut buf = Vec::new();
        f.take(MAX_POLICY_BYTES as u64 + 1).read_to_end(&mut buf)?;
        anyhow::ensure!(
            buf.len() <= MAX_POLICY_BYTES,
            "the login policy is too large"
        );
        serde_json::from_slice(&buf).context("parsing the login policy")
    };
    match read() {
        Ok(p) if p.from_bundle => Ok(()),
        Ok(_) => Err(PolicyUnknown::NotFromBundle),
        Err(e) => {
            log::warn!("homes: cannot read the login policy: {e:#}");
            Err(PolicyUnknown::Unreadable)
        }
    }
}

/// When the record last turned out to be corrupt ([`sign_ins::SIGN_INS_BAD`]).
fn bad_mtime(record: &Path) -> Option<SystemTime> {
    let dir = safefs::open_abs_dir(record.parent()?, false).ok()?;
    safefs::mtime_at(&dir, sign_ins::SIGN_INS_BAD)
        .ok()
        .flatten()
}

fn result(ok: bool, detail: String) -> ItemResult {
    ItemResult {
        item: ITEM.into(),
        ok,
        detail: Some(detail),
    }
}

fn failed(detail: String) -> ItemResult {
    result(false, detail)
}

/// 字节数写成人看的（MiB / GiB）。
fn human(b: u64) -> String {
    if b >= GIB {
        format!("{:.1} GiB", b as f64 / GIB as f64)
    } else {
        format!("{} MiB", b >> 20)
    }
}

/// 这一轮要附在回报里的提示（`ok` 为假的那些），与正文用「；」连起来。
fn with_notes(ok: bool, body: String, notes: &[String]) -> ItemResult {
    let mut d = body;
    for n in notes {
        d.push('；');
        d.push_str(n);
    }
    result(ok && notes.is_empty(), d)
}

/// What one round leaves for the next.
#[derive(Default)]
pub struct Seen {
    /// When the corrupt record reported last was made; each is reported once.
    bad: Mutex<Option<SystemTime>>,
    /// The last round could count no day because the clock was not synchronized.
    no_date: AtomicBool,
}

/// One round (blocking), see the module documentation.
pub fn cleanup(
    fs: &dyn HomeFs,
    runner: &dyn Runner,
    paths: &SysPaths,
    clock: &dyn Fn() -> DateTime<Utc>,
    seen: &Seen,
) -> Vec<ItemResult> {
    let mut notes = vec![];
    // What cannot be removed is counted again by every empty_trash: each home only answers for what it adds
    let mut stale_left = match fs.empty_trash() {
        Ok(r) => {
            if r.left() > 0 {
                notes.push(format!(
                    "entries in the trash directory that still cannot be removed: {} (mount points or errors); retrying next round",
                    r.left()
                ));
            } else if r.removed > 0 {
                log::info!(
                    "homes: removed {} entries left in the trash directory",
                    r.removed
                );
            }
            r.left()
        }
        Err(e) => return vec![failed(format!("{e:#}"))],
    };
    let homes = match fs.homes() {
        Ok(h) => h,
        Err(e) => return vec![failed(format!("cannot list home directories: {e:#}"))],
    };
    let path = sign_ins::path_in(paths);
    let record = count_round(&homes, runner, paths, &path, clock, &seen.no_date);
    if let Err(NoCount::Record) = record {
        notes.push("the sign-in record cannot be read or written; nobody is removed".into());
    }
    if let Some(m) = bad_mtime(&path) {
        let mut g = seen.bad.lock().unwrap_or_else(|e| e.into_inner());
        if *g != Some(m) {
            *g = Some(m);
            notes.push(format!(
                "the sign-in record was corrupt and was renamed to {}; everyone counts from now",
                sign_ins::SIGN_INS_BAD
            ));
        }
    }
    let (free0, total) = match fs.space() {
        Ok(s) => s,
        Err(e) => {
            return vec![failed(format!(
                "cannot read the free space of the home partition: {e:#}"
            ))]
        }
    };
    if !needs_cleanup(free0, total) {
        return vec![with_notes(
            true,
            "enough free space; no cleanup needed".into(),
            &notes,
        )];
    }
    let record = match record {
        Ok(r) => r,
        Err(why) => return vec![with_notes(false, why.detail().into(), &notes)],
    };
    let (candidates, mut errors) = candidates(&homes, &record, runner);
    let (mut removed, mut partial, mut left) = (0usize, 0usize, 0usize);
    let mut free = free0;
    let mut stopped = None;
    for c in candidates {
        let here =
            logged_in(runner).and_then(|a| Ok(a.contains(&c.uid) || slice_active(c.uid, runner)?));
        match here {
            Ok(false) => {}
            Ok(true) => continue,
            Err(e) => {
                errors += 1;
                log::warn!("homes: cannot tell whether a person is signed in: {e:#}");
                continue;
            }
        }
        let moved = sign_ins::with_record(&path, sign_ins::LOCK_WAIT, |r| {
            // Earlier removals can have taken long: the school can have stopped it since
            if let Err(why) = check_policy(paths) {
                stopped = Some(why);
                return Ok(None);
            }
            // The queue last: pam-session can give up on the lock and leave its marker while this holds it
            if !r.away(c.uid) || queued(paths)?.contains(&c.uid) {
                return Ok(None);
            }
            fs.to_trash(&c.name, c.uid).map(Some)
        });
        if stopped.is_some() {
            break;
        }
        match moved {
            Ok(Ok(None)) => {
                log::info!("homes: a candidate signed in before removal; skipping it");
                continue;
            }
            Ok(Ok(Some(true))) => {}
            // Moved, but not made root's 0700: it is gone from its place, so it is removed and its space counts
            Ok(Ok(Some(false))) => errors += 1,
            Ok(Err(e)) => {
                errors += 1;
                log::warn!("homes: moving a home directory away failed: {e:#}");
                continue;
            }
            Err(e) => {
                errors += 1;
                log::warn!("homes: cannot use the sign-in record; stopping: {e:#}");
                break;
            }
        }
        removed += 1;
        match fs.empty_trash() {
            Ok(r) => {
                let new_left = r.left().saturating_sub(stale_left);
                stale_left = r.left();
                log::info!(
                    "homes: removed a home directory ({} entries, {} left)",
                    r.removed,
                    new_left
                );
                if new_left > 0 {
                    partial += 1;
                    left += new_left;
                }
            }
            Err(e) => {
                errors += 1;
                log::warn!("homes: removing the trash directory failed: {e:#}");
            }
        }
        match fs.space() {
            Ok((f, _)) => free = f,
            Err(e) => {
                log::warn!("homes: cannot read free space after removal; stopping: {e:#}");
                errors += 1;
                break;
            }
        }
        if enough(free, total) {
            break;
        }
    }
    let mut body = format!(
        "home directories removed: {removed}, freed {}",
        human(free.saturating_sub(free0))
    );
    if partial > 0 {
        body.push_str(&format!(
            "; partly removed: {partial} ({left} mount points or unremovable entries left in the trash directory)"
        ));
    }
    if errors > 0 {
        body.push_str(&format!("; failed removals: {errors}"));
    }
    let low = needs_cleanup(free, total);
    if low {
        body.push_str("; still low on space");
    }
    let clean = errors == 0 && partial == 0 && stopped.is_none();
    if let Some(why) = stopped {
        notes.push(NoCount::Policy(why).detail().into());
    }
    let mut out = vec![with_notes(clean && !low, body, &notes)];
    // Every home that could go is gone, and nothing waits in the trash: only people can make space now
    if low && clean && stale_left == 0 {
        out.push(ItemResult {
            item: ITEM_FULL.into(),
            ok: false,
            detail: Some(
                "low on space, and nobody else's files may be removed automatically".into(),
            ),
        });
    }
    out
}

/// Why this round neither counts nor removes.
enum NoCount {
    Policy(PolicyUnknown),
    Sessions,
    Record,
}

impl NoCount {
    fn detail(&self) -> &'static str {
        match self {
            NoCount::Policy(PolicyUnknown::Unreadable) => {
                "cannot read the login policy; not cleaning up this round"
            }
            NoCount::Policy(PolicyUnknown::NotFromBundle) => {
                "the computer has no school, or a school's licence has ended; not cleaning up this round"
            }
            NoCount::Sessions => "cannot list signed-in users; not cleaning up this round",
            NoCount::Record => "low on space; not cleaning up this round",
        }
    }
}

/// Step 2 of the round; the record as it is after it.
fn count_round(
    homes: &[(String, u32)],
    runner: &dyn Runner,
    paths: &SysPaths,
    path: &Path,
    clock: &dyn Fn() -> DateTime<Utc>,
    no_date: &AtomicBool,
) -> std::result::Result<Record, NoCount> {
    no_date.store(false, Ordering::Relaxed);
    let owners: BTreeSet<u32> = homes.iter().map(|(_, u)| *u).collect();
    let policy = check_policy(paths).map_err(NoCount::Policy);
    let signed_in = logged_in(runner).map_err(|e| {
        log::warn!("homes: cannot list signed-in users: {e:#}");
        NoCount::Sessions
    });
    // Somebody who stays signed in for weeks is not away
    let renew = |r: &mut Record, signed_in: BTreeSet<u32>| {
        for uid in signed_in {
            if r.people.contains_key(&uid) {
                r.sign_in(uid);
            }
        }
    };
    if let Err(stopped) = policy {
        if let Ok(who) = signed_in {
            if let Err(e) = sign_ins::with_record(path, sign_ins::LOCK_WAIT, |r| renew(r, who)) {
                log::warn!("homes: cannot use the sign-in record: {e:#}");
            }
        }
        return Err(stopped);
    }
    let signed_in = signed_in?;
    let today = sign_ins::today(runner, clock);
    no_date.store(today.is_none(), Ordering::Relaxed);
    let record = sign_ins::with_record(path, sign_ins::LOCK_WAIT, |r| {
        if let Some(d) = today {
            r.count(d);
        }
        renew(r, signed_in);
        r.fill_unseen(&owners);
        r.clone()
    });
    record.map_err(|e| {
        log::warn!("homes: cannot use the sign-in record: {e:#}");
        NoCount::Record
    })
}

/// 后台任务 `homes`：每小时一轮 [`cleanup`]。
pub struct HomeCleanupJob {
    runner: Arc<dyn Runner>,
    fs: Arc<dyn HomeFs>,
    seen: Arc<Seen>,
}

impl HomeCleanupJob {
    pub fn new(runner: Arc<dyn Runner>) -> Self {
        Self::with_fs(
            runner,
            Arc::new(RealHomeFs {
                dir: HOME_DIR.into(),
            }),
        )
    }

    pub fn with_fs(runner: Arc<dyn Runner>, fs: Arc<dyn HomeFs>) -> Self {
        HomeCleanupJob {
            runner,
            fs,
            seen: Default::default(),
        }
    }
}

impl Job for HomeCleanupJob {
    fn name(&self) -> &'static str {
        "homes"
    }

    fn every(&self) -> Duration {
        match self.seen.no_date.load(Ordering::Relaxed) {
            true => EVERY_WITHOUT_DATE,
            false => EVERY,
        }
    }

    /// Not on a sign-in: the person's own PAM session phase is running then. A round can still start during one (a new
    /// bundle, the hour); what makes that safe is step 5 of the module documentation, not this.
    fn wake_on_signal(&self) -> bool {
        false
    }

    fn wake_on_new_bundle(&self) -> bool {
        true
    }

    /// [`ITEM_FULL`] goes with the first round that does not report it.
    fn replaces_items(&self) -> Option<&'static str> {
        Some(ITEM)
    }

    fn run<'a>(
        &'a self,
        cx: &'a JobCtx,
    ) -> Pin<Box<dyn Future<Output = Vec<ItemResult>> + Send + 'a>> {
        Box::pin(async move {
            let (runner, fs, paths, seen) = (
                self.runner.clone(),
                self.fs.clone(),
                cx.paths.clone(),
                self.seen.clone(),
            );
            match tokio::task::spawn_blocking(move || {
                cleanup(fs.as_ref(), runner.as_ref(), &paths, &Utc::now, &seen)
            })
            .await
            {
                Ok(r) => r,
                Err(e) => vec![failed(format!("exited abnormally: {e}"))],
            }
        })
    }
}

#[cfg(test)]
mod tests;
