//! How much of the disk one person may use: `/etc`, `/var` and `/home` share one ext4 file system, and files of people who
//! signed in lately are never removed ([`crate::homes`]), so without a limit one person can take all of it.
//!
//! - [`turn_on`] (`agent quota-on`, `os-home-quota.service`, before the login screen): the kernel counts and enforces per
//!   uid. The image has no fstab line for the root and its file system was made without the quota feature, so this mounts
//!   the root again with a quota file, counts the files, and switches the quota on, at every start. If it fails or takes
//!   too long, the computer runs without limits until the next start.
//! - [`QuotaJob`]: gives every school account that is signed in, or signed in today, its limit ([`limit::limit_kib`]) and
//!   tells the person in front of the computer when they come near it and when they reach it.
//!
//! Measured 2026-12-30 on a lab computer (kernel 7.0, quota 4.09): the count of 200,000 files with a cold cache takes
//! 0.4 s on an SSD. `quotacheck` without `-c` keeps the limits, also after a power cut; with `-c` it makes a new file and
//! every limit is gone, so that is only for a file it refuses to read. While the quota is on it refuses to run (exit 6).

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod limit;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use bundle::ItemResult;

use crate::homes::{self, sign_ins};
use crate::i18n;
use crate::jobs::{Job, JobCtx};
use crate::login_queue;
use crate::runner::{run_ok, Cmd, RealRunner, Runner};
use crate::system::sessions;
use limit::Level;

/// The report item. Not under `homes`: the cleanup replaces every item that starts so.
pub const ITEM: &str = "disk-quota";
/// Shown to the person at 80% of their limit.
pub const MSG_NEARLY: &str =
    "You have used most of your space on this computer. Delete files you no longer need.";
/// Shown to the person at their limit.
pub const MSG_FULL: &str =
    "Your space on this computer is full. To save new files, delete some you no longer need.";

/// For counting the files at the start. The login screen waits for it.
const COUNT_TIMEOUT: Duration = Duration::from_secs(15);
const CMD_TIMEOUT: Duration = Duration::from_secs(10);
const EVERY: Duration = Duration::from_secs(300);

/// Where the root is mounted from.
#[derive(Debug, PartialEq, Eq)]
struct RootMount {
    fs: String,
    source: String,
    /// `major:minor`.
    dev: String,
}

/// The root of `/proc/self/mountinfo`. The last one listed is on top.
fn root_mount(mountinfo: &str) -> Option<RootMount> {
    mountinfo.lines().rev().find_map(|l| {
        let (mount, fs) = l.split_once(" - ")?;
        let mut mount = mount.split(' ').skip(2);
        let (dev, _, at) = (mount.next()?, mount.next()?, mount.next()?);
        let mut fs = fs.split(' ');
        (at == "/").then_some(RootMount {
            fs: fs.next()?.into(),
            source: fs.next()?.into(),
            dev: dev.into(),
        })
    })
}

/// Switches the quota on. `Ok(false)`: the root is not ext4. `root` is `/`, a temporary directory in tests.
fn turn_on(root: &Path, runner: &dyn Runner) -> Result<bool> {
    let info = std::fs::read_to_string(root.join("proc/self/mountinfo"))
        .context("reading /proc/self/mountinfo")?;
    let mount = root_mount(&info).context("the mount table has no root")?;
    if mount.fs != "ext4" {
        return Ok(false);
    }
    name_device(root, &mount)?;
    let cmd = |program: &str, args: &[&str]| Cmd::new(program, args).timeout(CMD_TIMEOUT);
    run_ok(
        runner,
        cmd(
            "mount",
            &["-o", "remount,usrjquota=aquota.user,jqfmt=vfsv1", "/"],
        ),
    )?;
    // Only on when this ran before in the same start; the count refuses to run then
    run_ok(runner, cmd("quotaoff", &["-u", "/"]))?;
    // A count that a full disk, the timeout or a power cut ended leaves it, and quotacheck never writes over one
    match std::fs::remove_file(root.join("aquota.user.new")) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).context("removing what an unfinished count left")
        }
        _ => {}
    }
    let count = |args: &[&str]| runner.run(&Cmd::new("quotacheck", args).timeout(COUNT_TIMEOUT));
    let first = count(&["-u", "-m", "-F", "vfsv1", "/"])?;
    match first.code {
        0 => {}
        1 => {
            log::warn!(
                "quota: the quota file cannot be used; making a new one, limits are set again as people sign in: {}",
                first.stderr.trim()
            );
            let again = count(&["-u", "-m", "-c", "-F", "vfsv1", "/"])?;
            ensure!(
                again.code == 0,
                "making a new quota file failed (exit code {}): {}",
                again.code,
                again.stderr.trim()
            );
        }
        code => bail!(
            "counting the files failed (exit code {code}): {}",
            first.stderr.trim()
        ),
    }
    run_ok(runner, cmd("quotaon", &["-u", "/"]))?;
    Ok(true)
}

/// The quota tools open the device by its name in the mount table. For the root that is `/dev/mapper/root`, which only the
/// initrd had.
fn name_device(root: &Path, mount: &RootMount) -> Result<()> {
    let name = root.join(mount.source.trim_start_matches('/'));
    if name.symlink_metadata().is_ok() {
        return Ok(());
    }
    ensure!(
        name.parent() == Some(&root.join("dev/mapper")),
        "the root's device {} does not exist",
        mount.source
    );
    let block = std::fs::read_link(root.join("sys/dev/block").join(&mount.dev))
        .context("finding the root's device in /sys")?;
    let kernel = block
        .file_name()
        .context("the root's device in /sys has no name")?;
    std::os::unix::fs::symlink(Path::new("..").join(kernel), &name)
        .with_context(|| format!("naming the root's device {}", mount.source))
}

/// `agent quota-on`.
pub fn main() -> ExitCode {
    match turn_on(Path::new("/"), &RealRunner) {
        Ok(true) => {
            log::info!("quota: on");
            ExitCode::SUCCESS
        }
        Ok(false) => ExitCode::SUCCESS,
        Err(e) => {
            log::error!("quota: not on; nobody has a limit until the next start: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// `repquota -n -O csv`: uid → (used, hard limit), KiB.
fn parse_report(csv: &str) -> BTreeMap<u32, (u64, u64)> {
    csv.lines()
        .filter_map(|l| {
            let mut f = l.strip_prefix('#')?.split(',');
            let uid = f.next()?.parse().ok()?;
            let used = f.nth(2)?.parse().ok()?;
            let hard = f.nth(1)?.parse().ok()?;
            Some((uid, (used, hard)))
        })
        .collect()
}

/// One round (blocking). `told`: the level each person was told last. `today`: who signed in today, from the sign-in
/// record. Returns whom to tell what.
fn round(
    total_kib: u64,
    runner: &dyn Runner,
    told: &Mutex<BTreeMap<u32, Level>>,
    today: &BTreeSet<u32>,
) -> (ItemResult, Vec<(u32, &'static str)>) {
    let mut tell = vec![];
    match set_limits(total_kib, runner, told, today, &mut tell) {
        Ok(0) => (result(true, "on".into()), tell),
        Ok(n) => (
            result(false, format!("on; limits that could not be set: {n}")),
            tell,
        ),
        Err(e) => (result(false, format!("{e:#}")), tell),
    }
}

/// How many limits could not be set; whom to tell what goes into `tell`.
fn set_limits(
    total_kib: u64,
    runner: &dyn Runner,
    told: &Mutex<BTreeMap<u32, Level>>,
    today: &BTreeSet<u32>,
    tell: &mut Vec<(u32, &'static str)>,
) -> Result<usize> {
    let cmd = |program: &str, args: &[&str]| Cmd::new(program, args).timeout(CMD_TIMEOUT);
    // School accounts: only their names have an @
    let listed: BTreeSet<u32> = sessions::parse_users(&sessions::list_users(runner)?)?
        .into_iter()
        .filter(|u| u.uid != 0 && u.user.contains('@'))
        .map(|u| u.uid)
        .collect();
    // Asked first: with the quota off, repquota and setquota work on the file and succeed, but nothing holds. It exits
    // with 1 when the quota is on, and also when it fails, but then it prints nothing
    let state = runner.run(&cmd("quotaon", &["-p", "-u", "/"]))?;
    ensure!(
        state.code == 1 && !state.stdout.trim().is_empty(),
        "the disk quota is off; nobody has a limit until the next start"
    );
    let mut told = told.lock().unwrap_or_else(|e| e.into_inner());
    // Whoever signs in again is told again
    told.retain(|uid, _| listed.contains(uid));
    // A sign-in wakes the agent before logind lists the person, and the next round is minutes away
    let mut people = listed.clone();
    people.extend(today.iter().filter(|uid| {
        **uid != 0
            && !listed.contains(uid)
            && matches!(homes::name_of(**uid, runner), Ok(Some(name)) if name.contains('@'))
    }));
    if people.is_empty() {
        return Ok(0);
    }
    let report = parse_report(&run_ok(
        runner,
        cmd("repquota", &["-n", "-O", "csv", "-u", "/"]),
    )?);
    let share = limit::share(total_kib);
    let mut failures = 0;
    for uid in people {
        // Without files and a limit a person is not in the report
        let (used, old) = report.get(&uid).copied().unwrap_or_default();
        let new = limit::limit_kib(share, used, old);
        if new != old {
            let (id, hard) = (uid.to_string(), new.to_string());
            if let Err(e) = run_ok(
                runner,
                cmd("setquota", &["-u", &id, "0", &hard, "0", "0", "/"]),
            ) {
                log::warn!("quota: setting a limit failed: {e:#}");
                failures += 1;
                continue;
            }
        }
        if !listed.contains(&uid) {
            continue;
        }
        let now = limit::level(used, new);
        let before = told.insert(uid, now).unwrap_or(Level::Fine);
        if now > before {
            match now {
                Level::Fine => {}
                Level::Nearly => tell.push((uid, MSG_NEARLY)),
                Level::Full => tell.push((uid, MSG_FULL)),
            }
        }
    }
    Ok(failures)
}

fn result(ok: bool, detail: String) -> ItemResult {
    ItemResult {
        item: ITEM.into(),
        ok,
        detail: Some(detail),
    }
}

/// The size of the file system the people's files are on, in KiB.
fn total_kib() -> Result<u64> {
    let s = rustix::fs::statvfs("/")
        .map_err(std::io::Error::from)
        .context("statvfs /")?;
    Ok(s.f_blocks.saturating_mul(s.f_frsize) >> 10)
}

/// The background job: a [`round`] every few minutes and when a sign-in wakes the agent.
pub struct QuotaJob {
    runner: Arc<dyn Runner>,
    told: Arc<Mutex<BTreeMap<u32, Level>>>,
}

impl QuotaJob {
    pub fn new(runner: Arc<dyn Runner>) -> Self {
        QuotaJob {
            runner,
            told: Default::default(),
        }
    }
}

impl Job for QuotaJob {
    fn name(&self) -> &'static str {
        ITEM
    }

    fn every(&self) -> Duration {
        EVERY
    }

    fn run<'a>(
        &'a self,
        cx: &'a JobCtx,
    ) -> Pin<Box<dyn Future<Output = Vec<ItemResult>> + Send + 'a>> {
        Box::pin(async move {
            let (runner, told) = (self.runner.clone(), self.told.clone());
            let today = sign_ins::signed_in_today(&sign_ins::path_in(&cx.paths));
            let done = tokio::task::spawn_blocking(move || match total_kib() {
                Ok(total) => round(total, runner.as_ref(), &told, &today),
                Err(e) => (result(false, format!("{e:#}")), vec![]),
            })
            .await;
            let (item, tell) = match done {
                Ok(r) => r,
                Err(e) => return vec![result(false, format!("exited abnormally: {e}"))],
            };
            // On their own: a session that is still starting is waited for, and the report is not
            let locale = i18n::system_language(None, &cx.paths.root);
            for (uid, msgid) in tell {
                let (runner, locale) = (self.runner.clone(), locale.clone());
                tokio::task::spawn_blocking(move || {
                    login_queue::notify(uid, msgid, locale.as_ref(), runner.as_ref())
                });
            }
            vec![item]
        })
    }
}

#[cfg(test)]
mod tests;
