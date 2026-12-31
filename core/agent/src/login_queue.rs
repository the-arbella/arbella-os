//! 登录钩子（Ruling 9、10；计划 4b Task 18）：每次登录都叫醒 agent 立即拉取，`login` 脚本以本人身份跑，
//! 设置可能过期时提示。
//!
//! - [`enqueue`]（`pam-session` 的 open_session，root，在 PAM 里）：往 [`QUEUE_DIR`] 放一个空文件 `<uid>`
//!   （目录 0700 root），再 `systemctl kill -s USR1 --kill-whom=main os-agent.service`。任何一步失败只往 stderr
//!   记一行，**永远不让登录失败**；agent 没在跑时记号留在队列里，agent 下次启动时取走。
//! - 主循环被叫醒（以及启动）时 [`drain`] 取走队列（读完即删），照常拉取；拉取与这一轮应用都结束之后，在阻塞线程里
//!   对取到的每个 uid 跑 [`run_batch`]，不挡主循环（见 `run.rs`）。
//! - A person's sign-in scripts (`scripts` of their view of the settings) are exported by the `user-layer` step into
//!   the pre-rendered directory of each view ([`export_into`]); the session link points at the signed-in person's.
//!   Nothing is read from the bundle at sign-in. The step `login-scripts-export` ([`step`]) only removes the older
//!   device-wide export. Exported scripts are readable by every user of the computer (they run as the user, so they
//!   must be) - **do not put secrets in a sign-in script**.
//! - 脚本在该用户的 user manager 里跑：先等 `user@<uid>.service` active（最多 30 秒），再
//!   `systemd-run --machine=<uid>@.host --user --wait --pipe --collect -p RuntimeMaxSec=<超时> <导出的脚本>`，超时由
//!   systemd 终止。`--machine=` 用**数字 uid**：SSO 用户名里有 `@`，写名字有歧义（VM 实测 systemd 259 接受数字 uid）。
//!   按 `"<uid>:<路径>"` 记执行前读出的内容哈希（`State::login_script_hashes`，只在本机），退出码 0 才记，同一内容每人只
//!   成功跑一次；访客（uid 1999）的家目录每次会话都是新的，每次都跑、不记。
//!   On learning-mode devices (locked session) they also run at every login without recording a hash, because the
//!   home is put back to a known state at every login; full mode runs each content once as above.
//! - 超时的判断：`systemd-run --wait` 在单元被 `RuntimeMaxSec` 终止时退出码是 [`SYSTEMD_RUN_TIMEOUT_CODE`]，与脚本自己
//!   `exit 1` 相同（systemd 255 与 259 实测），所以不加 `--quiet`，再认它结尾的状态行 `Finished with result: timeout`。
//! - 回报项 `login-script:<路径>`，同一脚本多个用户时只留最近一次真的跑了的结果（跳过的不出结果）；`detail` 只有
//!   退出码或「超时」，**不带脚本的输出**（里面可能有用户名、家目录路径），也不带 uid。
//! - `login` 脚本是方便用的机制，不是强制点（复审 N3）：它在用户自己的 user manager 里跑，用户能用自己的
//!   `~/.config/systemd/user` 改它的单元、让它不做事或回报成功/失败。必须做到的事放 `apply` 脚本与设置项。
//! - 已知限制（复审 M7）：队列取出即删、等着的 uid 与跑完未合并的哈希只在内存里；agent 恰在这之间重启，这次登录的脚本
//!   要到下次登录才跑，或已跑过的会再跑一次。
//! - Stale-settings notice ([`notify_if_stale`]): when `report::is_stale` holds (7 days without a successful fetch,
//!   protocol §4.4), the same `systemd-run` sends one `notify-send` with the number of days. The text is in the system
//!   language through the
//!   `os-system` catalogue ([`crate::i18n`], [`StaleNotice`]).

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bundle::settings::{user_views, Script, Settings, MAX_SCRIPT_TIMEOUT_SECS};
use bundle::ItemResult;
use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::apply::{sha256_hex, ApplyContext};
use crate::config::DEFAULT_SCRIPT_TIMEOUT_SECS;
use crate::i18n::{self, Locale};
use crate::runner::{Cmd, RealRunner, Runner};
use crate::safefs;
use crate::state::State;
use crate::system::guest::GUEST_UID;
use crate::system::text::slug;
use crate::system::{Env, Step, SysPaths};

pub const QUEUE_DIR: &str = "/run/arbella-os/login-queue";
const RUN_DIR: &str = "run/arbella-os";
const QUEUE_NAME: &str = "login-queue";
/// The device-wide export of the earlier layout (under `public_dir`, [`EXPORT_SUB`]); only ever removed.
pub const EXPORT_DIR: &str = "/var/lib/os-public/login-scripts";
const EXPORT_SUB: &str = "login-scripts";
/// The sign-in scripts of the session's view, pre-rendered with their [`INDEX`] and reached through the `session` link
/// the switch points at the view's directory (`crate::user_layer::switch`). The runner reads only this set ([`run_batch`]).
pub const SESSION_EXPORT_DIR: &str = "/var/lib/os-public/session/login-scripts";
/// 导出目录里的索引：脚本路径 → 文件名与超时。
pub const INDEX: &str = "index.json";
/// 回报项的前缀（后面是脚本路径）。
pub const ITEM_PREFIX: &str = "login-script:";
const AGENT_UNIT: &str = "os-agent.service";
/// PAM 里叫醒 agent 最多等这么久（之后 RealRunner 再给 5 秒 TERM 宽限；叫醒只是尽力而为，记号留在队列里）。
const SIGNAL_TIMEOUT: Duration = Duration::from_secs(1);
/// 等 `user@<uid>.service` active 最多这么久、每隔这么久看一次。
const USER_WAIT: Duration = Duration::from_secs(30);
const USER_POLL: Duration = Duration::from_secs(1);
const HOME_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(10);
/// `systemd-run` 本身比脚本的超时多给这么久（单元由 systemd 按 RuntimeMaxSec 终止，这只是兜底）。
const RUN_SLACK: Duration = Duration::from_secs(60);
/// `systemd-run --wait` 在单元因 RuntimeMaxSec 被终止时的退出码（VM 实测；与脚本自己退出 1 相同，见模块文档）。
pub const SYSTEMD_RUN_TIMEOUT_CODE: i32 = 1;
/// `systemd-run --wait`（不带 `--quiet`）在单元结束后打在 stderr 结尾的状态行。
const TIMEOUT_RESULT: &str = "Finished with result: timeout";
/// 状态行在 stderr 的最后这么多行里找（systemd 255 打 6 行）。
const RESULT_TAIL_LINES: usize = 12;
/// 发提示：GNOME Shell 可能比 user manager 晚几秒起来，`notify-send` 失败就隔一会儿再试。
const NOTIFY_TRIES: u32 = 6;
const NOTIFY_PAUSE: Duration = Duration::from_secs(5);
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(20);

// ---------------------------------------------------------------------------
// 队列
// ---------------------------------------------------------------------------

/// 记下 `uid` 开了一个会话并叫醒 agent（`pam-session`）。永远返回 Ok：失败只往 stderr 记一行。
pub fn enqueue(uid: u32) -> Result<()> {
    enqueue_at(Path::new("/"), uid, &RealRunner)
}

/// 同 [`enqueue`]，队列在 `root` 下（测试用临时目录）、命令经 `runner`。
pub fn enqueue_at(root: &Path, uid: u32, runner: &dyn Runner) -> Result<()> {
    if let Err(e) = put(root, uid) {
        warn(&format!(
            "cannot write to the login queue (login scripts are skipped this time; sign-in goes ahead): {e:#}"
        ));
    }
    // 记号写没写进去都叫醒：每次登录都立即拉取一次（spec §6.6）。
    wake_agent(runner);
    Ok(())
}

/// Wakes the agent (`SIGUSR1` to its main process, at most [`SIGNAL_TIMEOUT`]). A failure only writes one line to
/// stderr: if the agent is not running it finds the queue and the user layer's marker when it next starts.
pub fn wake_agent(runner: &dyn Runner) {
    let cmd = Cmd::new(
        "systemctl",
        &[
            "--no-ask-password",
            "kill",
            "-s",
            "USR1",
            "--kill-whom=main",
            AGENT_UNIT,
        ],
    )
    .timeout(SIGNAL_TIMEOUT);
    match runner.run(&cmd) {
        Ok(o) if o.code == 0 => {}
        Ok(o) => warn(&format!(
            "waking the agent failed (systemctl exit code {}; if the agent is not running it takes the queue when it next starts)",
            o.code
        )),
        Err(e) => warn(&format!("waking the agent failed: {e:#}")),
    }
}

pub(crate) fn put(root: &Path, uid: u32) -> Result<()> {
    // `/run/arbella-os` 与队列目录都由 tmpfiles 建成 root:root 0700；PAM 里自己建出来时进程的 egid 可能是登录用户的组
    // （VM 实测：root:student）、umask 也是继承来的，所以两级都收回 root:root 0700（复审 M5）
    let parent = safefs::open_dir(root, Path::new(RUN_DIR), true)?;
    own_root_0700(&parent)?;
    let dir = safefs::open_dir_at(&parent, Path::new(QUEUE_NAME), true)?;
    own_root_0700(&dir)?;
    safefs::write_at(&dir, &uid.to_string(), b"", 0o600)?;
    Ok(())
}

/// 是 root 时 chown root:root；都 chmod 0700（测试里不是 root，只改权限）。
pub(crate) fn own_root_0700(dir: &std::os::fd::OwnedFd) -> Result<()> {
    if rustix::process::geteuid().is_root() {
        safefs::set_owner(dir, 0, 0)?;
    }
    safefs::set_mode(dir, 0o700)
}

/// 队列目录可信：属主是本进程（agent 是 root），组与其他人没有任何权限。
fn trusted_dir(dir: &std::os::fd::OwnedFd) -> Result<()> {
    let st = rustix::fs::fstat(dir).map_err(std::io::Error::from)?;
    let me = rustix::process::geteuid().as_raw();
    if st.st_uid != me || st.st_mode as u32 & 0o077 != 0 {
        anyhow::bail!(
            "owner {}, mode {:o} (expected owner {me}, 0700)",
            st.st_uid,
            st.st_mode as u32 & 0o7777
        );
    }
    Ok(())
}

/// PAM 里没有日志：写一行 stderr（pam_exec 交给 journal）。
pub(crate) fn warn(msg: &str) {
    let _ = writeln!(std::io::stderr(), "agent pam-session: {msg}");
}

/// 取走队列里的 uid（读完即删；认不出的名字也删）。目录不存在为空。按 uid 排序、去重。
/// 目录不是 agent 自己的、或组与其他人有权限时一个都不取（记日志）：那样的目录里的记号不可信（复审 M5）。
pub fn drain(dir: &Path) -> Vec<u32> {
    drain_with(dir, |_| true)
}

/// 同 [`drain`]，但先读出 uid、交给 `before_ack`，它返回真才删掉这些 uid 的记号（Task 19 复审 R1：先把登录记录写进去
/// 再删记号，「记号没了」就意味着「记录已在盘上」；写失败时记号留着，这个人仍算正在用，下次叫醒再来）。
/// 认不出的名字照样删。返回读出的 uid（不论删没删记号）。
pub fn drain_with(dir: &Path, before_ack: impl FnOnce(&[u32]) -> bool) -> Vec<u32> {
    let fd = match safefs::open_abs_dir(dir, false) {
        Ok(d) => d,
        Err(e) => {
            log::debug!("cannot open the login queue (nobody has signed in): {e:#}");
            return vec![];
        }
    };
    if let Err(e) = trusted_dir(&fd) {
        log::warn!("the login queue directory is not trusted; not taking from it: {e:#}");
        return vec![];
    }
    let names = match safefs::list_at(&fd) {
        Ok(n) => n,
        Err(e) => {
            log::warn!("reading the login queue failed: {e:#}");
            return vec![];
        }
    };
    let mut out = BTreeSet::new();
    let mut marks = vec![];
    for n in names {
        match n.parse::<u32>() {
            Ok(uid) => {
                out.insert(uid);
                marks.push(n);
            }
            Err(_) => {
                log::warn!("unrecognized name {n:?} in the login queue; removing it");
                if let Err(e) = safefs::remove_at(&fd, &n) {
                    log::warn!("removing a marker from the login queue failed: {e:#}");
                }
            }
        }
    }
    let uids: Vec<u32> = out.into_iter().collect();
    if uids.is_empty() || !before_ack(&uids) {
        return uids;
    }
    for n in marks {
        if let Err(e) = safefs::remove_at(&fd, &n) {
            log::warn!("removing a marker from the login queue failed: {e:#}");
        }
    }
    uids
}

// ---------------------------------------------------------------------------
// 导出（步骤 `login-scripts-export`）
// ---------------------------------------------------------------------------

/// 导出目录里这个脚本的文件名：`sha256(路径)` 的前 12 位（与脚本路径里有什么字符无关）。
pub fn exported_name(path: &str) -> String {
    slug(path)
}

fn item(path: &str) -> String {
    format!("{ITEM_PREFIX}{path}")
}

fn failed(path: &str, detail: String) -> ItemResult {
    ItemResult {
        item: item(path),
        ok: false,
        detail: Some(detail),
    }
}

/// The sign-in scripts of every view a person on a computer of group `device_group` can get ([`user_views`]), each
/// path once. The session runs its own view's set ([`run_batch`]); this list only keeps their hashes and results.
pub fn login_scripts(s: &Settings, device_group: Option<&str>) -> Vec<Script> {
    let mut seen = BTreeSet::new();
    let mut out = vec![];
    for view in user_views(s, device_group) {
        for script in view.scripts {
            if seen.insert(script.path.clone()) {
                out.push(script);
            }
        }
    }
    out
}

/// A script's timeout in seconds: the default when not written, clamped to the maximum.
fn timeout_of(s: &Script) -> u64 {
    s.timeout_secs
        .unwrap_or(DEFAULT_SCRIPT_TIMEOUT_SECS)
        .min(MAX_SCRIPT_TIMEOUT_SECS)
}

#[derive(Serialize, serde::Deserialize)]
struct IndexEntry {
    file: String,
    timeout_secs: u64,
}

/// The step `login-scripts-export` (fast). Under the settings format only the session's pre-rendered set exists
/// (the `user-layer` step writes it), so this step removes the device-wide export of the earlier layout.
pub fn step() -> Step {
    Step {
        name: "login-scripts-export",
        fast: true,
        run: run_export,
        free: Some(free_export),
    }
}

fn run_export(_: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
    remove_export(env.paths)
}

fn free_export(_: &bundle::Descriptor, env: &mut Env) -> Vec<ItemResult> {
    remove_export(env.paths)
}

/// Removes [`EXPORT_SUB`] from the public directory; a failure is only logged (nothing reads it any more).
fn remove_export(paths: &SysPaths) -> Vec<ItemResult> {
    let removed = match safefs::open_abs_dir(&paths.public_dir, false) {
        Ok(p) => safefs::remove_tree_at(&p, EXPORT_SUB),
        Err(e) if crate::apply::is_not_found(&e) => Ok(()),
        Err(e) => Err(e),
    };
    if let Err(e) = removed {
        log::warn!("removing the device-wide login script export failed: {e:#}");
    }
    vec![]
}

/// Exports `scripts` into the directory `dir` (already 0755; an error fails every script) with [`INDEX`], and
/// removes the files of `dir` that are not needed any more. Reports only the failed scripts (`login-script:<path>`).
pub(crate) fn export_into(
    scripts: &[&Script],
    bundle_dir: &Path,
    dir: Result<std::os::fd::OwnedFd>,
) -> Vec<ItemResult> {
    let dir = match dir {
        Ok(d) => d,
        Err(e) => {
            return scripts
                .iter()
                .map(|s| failed(&s.path, format!("export failed: {e:#}")))
                .collect()
        }
    };
    let mut out = vec![];
    let mut index = BTreeMap::new();
    let mut keep = BTreeSet::from([INDEX.to_string()]);
    for s in scripts {
        let name = exported_name(&s.path);
        let written = std::fs::read(bundle_dir.join(&s.path))
            .context("the bundle has no such script")
            .and_then(|b| safefs::write_at(&dir, &name, &b, 0o755));
        match written {
            Ok(_) => {
                index.insert(
                    s.path.clone(),
                    IndexEntry {
                        file: name.clone(),
                        timeout_secs: timeout_of(s),
                    },
                );
                keep.insert(name);
            }
            Err(e) => out.push(failed(&s.path, format!("export failed: {e:#}"))),
        }
    }
    let idx = serde_json::to_vec_pretty(&index)
        .map_err(anyhow::Error::from)
        .and_then(|b| safefs::write_at(&dir, INDEX, &b, 0o644));
    if let Err(e) = idx {
        log::warn!("writing {INDEX} failed: {e:#}");
    }
    match safefs::list_at(&dir) {
        Ok(names) => {
            for n in names.iter().filter(|n| !keep.contains(*n)) {
                if let Err(e) = safefs::remove_at(&dir, n) {
                    log::warn!("removing the unneeded login script {n} failed: {e:#}");
                }
            }
        }
        Err(e) => log::warn!("reading the login script export directory failed: {e:#}"),
    }
    out
}

// ---------------------------------------------------------------------------
// 以用户身份运行
// ---------------------------------------------------------------------------

/// `systemd-run --machine=<uid>@.host --user`：连到这个 uid 的 user manager（数字 uid，不用名字）。
fn user_run(uid: u32, rest: &[&str]) -> Cmd {
    let machine = format!("--machine={uid}@.host");
    let mut args = vec![machine.as_str(), "--user"];
    args.extend_from_slice(rest);
    Cmd::new("systemd-run", &args)
}

/// 等 `user@<uid>.service` active，最多 `wait`。
fn wait_user(uid: u32, runner: &dyn Runner, wait: Duration) -> bool {
    let unit = format!("user@{uid}.service");
    let deadline = Instant::now() + wait;
    loop {
        let cmd =
            Cmd::new("systemctl", &["is-active", "--quiet", &unit]).timeout(SYSTEMCTL_TIMEOUT);
        if runner.run(&cmd).is_ok_and(|o| o.code == 0) {
            return true;
        }
        if Instant::now() + USER_POLL > deadline {
            return false;
        }
        std::thread::sleep(USER_POLL);
    }
}

fn timed_out(o: &crate::runner::Output) -> bool {
    o.code == SYSTEMD_RUN_TIMEOUT_CODE
        && o.stderr
            .lines()
            .rev()
            .take(RESULT_TAIL_LINES)
            .any(|l| l.trim() == TIMEOUT_RESULT)
}

/// One exported login script: its path in the bundle, the exported file and its timeout.
struct Exported {
    path: String,
    file: std::path::PathBuf,
    timeout_secs: u64,
}

/// What the session link says about a batch.
enum SessionSet {
    /// There is no session link: nothing runs.
    Absent,
    /// The session is the batch's uid: its view's sign-in scripts, and whether its mode is `full`.
    Mine { scripts: Vec<Exported>, full: bool },
    /// The link exists but its session is not the batch's uid (or cannot be read): nothing runs.
    Skip(String),
}

/// The session's set for a batch of `uid`. `session_dir` is [`SESSION_EXPORT_DIR`] (`<public>/session/login-scripts`):
/// the link is read once and its config dir opened as an fd (no link followed after that), and everything (the `uid`
/// file the switch writes before it points the link, the session mode, the index) is read through that fd. The scripts'
/// files are named by the config dir, not by the link, so a later switch cannot swap them under the batch.
fn session_set(session_dir: &Path, uid: u32) -> SessionSet {
    use crate::user_layer::{is_config_dir, render::STATE_SUB, switch::UID_FILE};
    let (Some(link_path), Some(sub)) = (
        session_dir.parent(),
        session_dir.file_name().and_then(|n| n.to_str()),
    ) else {
        return SessionSet::Skip(format!("malformed session dir {}", session_dir.display()));
    };
    let (Some(public), Some(link)) = (
        link_path.parent(),
        link_path.file_name().and_then(|n| n.to_str()),
    ) else {
        return SessionSet::Skip(format!("malformed session link {}", link_path.display()));
    };
    let pub_fd = match safefs::open_abs_dir(public, false) {
        Ok(fd) => fd,
        Err(e) if crate::apply::is_not_found(&e) => return SessionSet::Absent,
        Err(e) => return SessionSet::Skip(format!("{}: {e:#}", public.display())),
    };
    let Some(target) = safefs::read_link_at(&pub_fd, link) else {
        return match rustix::fs::statat(&pub_fd, link, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => SessionSet::Absent,
            _ => SessionSet::Skip(format!("{link} is not a link")),
        };
    };
    let Some(d) = target
        .strip_prefix(STATE_SUB)
        .and_then(|t| t.strip_prefix('/'))
        .filter(|d| is_config_dir(d))
    else {
        return SessionSet::Skip(format!("{link} points at {target:?}, not a user config"));
    };
    let cfg = match safefs::open_dir_at(&pub_fd, &Path::new(STATE_SUB).join(d), false) {
        Ok(fd) => fd,
        Err(e) => return SessionSet::Skip(format!("{target}: {e:#}")),
    };
    let read = |fd: &std::os::fd::OwnedFd, name: &str| -> Option<String> {
        String::from_utf8(safefs::read_at(fd, name).ok()??).ok()
    };
    let owner = read(&cfg, UID_FILE).and_then(|t| t.trim().parse::<u32>().ok());
    if owner != Some(uid) {
        return SessionSet::Skip(match owner {
            Some(o) => format!("the session is uid {o}'s"),
            None => "the session belongs to nobody".to_string(),
        });
    }
    let full = read(&cfg, crate::system::exec_block::SESSION_MODE_FILE)
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("full"));
    let scripts_fd = match safefs::open_dir_at(&cfg, Path::new(sub), false) {
        Ok(fd) => fd,
        Err(e) => return SessionSet::Skip(format!("{target}/{sub}: {e:#}")),
    };
    let Some(bytes) = safefs::read_at(&scripts_fd, INDEX).ok().flatten() else {
        return SessionSet::Skip(format!("{target}/{sub} has no readable {INDEX}"));
    };
    let Ok(index) = serde_json::from_slice::<BTreeMap<String, IndexEntry>>(&bytes) else {
        return SessionSet::Skip(format!("{target}/{sub}/{INDEX} is malformed"));
    };
    let dir = public.join(STATE_SUB).join(d).join(sub);
    let scripts = index
        .into_iter()
        .filter(|(_, e)| !e.file.is_empty() && !e.file.contains('/') && !e.file.starts_with('.'))
        .map(|(path, e)| Exported {
            path,
            file: dir.join(&e.file),
            timeout_secs: e.timeout_secs.min(MAX_SCRIPT_TIMEOUT_SECS),
        })
        .collect();
    SessionSet::Mine { scripts, full }
}

fn run_exported(
    uid: u32,
    scripts: &[Exported],
    every_login: bool,
    state: &mut State,
    runner: &dyn Runner,
    wait: Duration,
) -> Vec<ItemResult> {
    let mut out = vec![];
    // 先读出导出的内容：没导出的直接失败，这个人已经成功跑过同一内容的跳过（不出结果，也就不会因为会话没就绪而回报失败，复审 N1）
    let mut todo = vec![];
    for s in scripts {
        let file = s.file.clone();
        let Ok(bytes) = std::fs::read(&file) else {
            out.push(failed(&s.path, "this script was not exported".into()));
            continue;
        };
        let hash = sha256_hex(&bytes);
        let key = format!("{uid}:{}", s.path);
        if !every_login && state.login_script_hashes.get(&key) == Some(&hash) {
            continue;
        }
        todo.push((s, file, key, hash));
    }
    if todo.is_empty() {
        return out;
    }
    if !wait_user(uid, runner, wait) {
        out.extend(todo.iter().map(|(s, ..)| {
            failed(
                &s.path,
                format!(
                    "the user session was not ready (the user manager did not start within {} s); not run this time",
                    wait.as_secs()
                ),
            )
        }));
        return out;
    }
    for (s, file, key, hash) in todo {
        let secs = s.timeout_secs;
        let max = format!("RuntimeMaxSec={secs}");
        let file_s = file.to_string_lossy();
        let cmd = user_run(uid, &["--wait", "--pipe", "--collect", "-p", &max, &file_s])
            .timeout(Duration::from_secs(secs) + RUN_SLACK);
        // detail 不带输出：脚本的输出里可能有用户名、家目录路径。
        let (ok, detail) = match runner.run(&cmd) {
            Ok(o) if o.code == 0 => (true, None),
            Ok(o) if timed_out(&o) => (
                false,
                Some(format!(
                    "timed out: did not finish within {secs} s; stopped by systemd"
                )),
            ),
            Ok(o) => (false, Some(format!("exit code {}", o.code))),
            // RealRunner 的错误只带程序名（「systemd-run 无法运行」「systemd-run 超时……」）
            Err(e) => (false, Some(format!("{e:#}"))),
        };
        // 跑的过程中下一轮应用可能换掉了导出的文件（复审 M1）：跑完再读一次，内容没变才记，变了就不记、下次登录照新内容再跑
        let unchanged = || std::fs::read(&file).is_ok_and(|b| sha256_hex(&b) == hash);
        if ok && !every_login && unchanged() {
            state.login_script_hashes.insert(key, hash);
        }
        out.push(ItemResult {
            item: item(&s.path),
            ok,
            detail,
        });
    }
    out
}

/// 一个人这一次登录（主循环交给阻塞线程的）跑完的结果：这个 uid 的哈希（只有 `"<uid>:…"` 的键）与各项结果。
pub struct Batch {
    pub uid: u32,
    pub hashes: BTreeMap<String, String>,
    pub results: Vec<ItemResult>,
}

/// `hashes` 里属于 `uid` 的那些键。
pub fn hashes_of(hashes: &BTreeMap<String, String>, uid: u32) -> BTreeMap<String, String> {
    let prefix = format!("{uid}:");
    hashes
        .iter()
        .filter(|(k, _)| k.starts_with(&prefix))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// 把一个人跑完的哈希并进总表：先去掉这个 uid 的旧键，再放进新的（各人的键互不相交，几个人的批次可以同时跑）。
pub fn merge_hashes(all: &mut BTreeMap<String, String>, b: &Batch) {
    let prefix = format!("{}:", b.uid);
    all.retain(|k, _| !k.starts_with(&prefix));
    all.extend(b.hashes.iter().map(|(k, v)| (k.clone(), v.clone())));
}

/// Keeps only the hashes of scripts that are still among `scripts` (a script removed from the settings no longer
/// takes room in `state.json`).
pub fn prune_hashes(all: &mut BTreeMap<String, String>, scripts: &[Script]) {
    let paths: BTreeSet<&str> = scripts.iter().map(|s| s.path.as_str()).collect();
    all.retain(|k, _| k.split_once(':').is_some_and(|(_, p)| paths.contains(p)));
}

/// Forgets what was run by the people whose home folder is gone (a remote reset of their school): they start again in an empty one.
/// An account that cannot be looked up keeps its hashes.
pub fn forget_lost_homes(all: &mut BTreeMap<String, String>, root: &Path, runner: &dyn Runner) {
    let uids: BTreeSet<String> = all
        .keys()
        .filter_map(|k| k.split_once(':').map(|(uid, _)| uid.to_string()))
        .collect();
    let lost: BTreeSet<String> = uids
        .into_iter()
        .filter(|uid| {
            let cmd = Cmd::new("getent", &["passwd", uid]).timeout(HOME_LOOKUP_TIMEOUT);
            let line = match runner.run(&cmd) {
                Ok(o) if o.code == 0 => o.stdout,
                _ => return false,
            };
            let home = line.lines().next().and_then(|l| l.split(':').nth(5));
            home.and_then(|h| h.strip_prefix('/')).is_some_and(|h| {
                root.join(h)
                    .symlink_metadata()
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            })
        })
        .collect();
    all.retain(|k, _| !k.split_once(':').is_some_and(|(uid, _)| lost.contains(uid)));
}

/// Keeps only the results of scripts that are still among `scripts`.
pub fn current_results<'a>(
    results: impl Iterator<Item = &'a ItemResult>,
    scripts: &[Script],
) -> Vec<ItemResult> {
    let keep: BTreeSet<String> = scripts.iter().map(|s| item(&s.path)).collect();
    results
        .filter(|r| keep.contains(&r.item))
        .cloned()
        .collect()
}

/// Runs the session's sign-in scripts once as `uid` (`hashes` needs only this uid's key). Only the set the session link
/// next to `session_dir` points at ([`SESSION_EXPORT_DIR`]) runs, and only when the session is `uid`'s
/// ([`session_set`]): every sign-in unless its mode is `full` (or for the guest, always). Without a link nothing runs.
/// `_scripts` and `_export_dir` are what the caller used to pass for the device-wide export, which is gone.
pub fn run_batch(
    uid: u32,
    _scripts: &[Script],
    _export_dir: &Path,
    session_dir: &Path,
    hashes: BTreeMap<String, String>,
    runner: &dyn Runner,
) -> Batch {
    run_batch_with(uid, session_dir, hashes, runner, USER_WAIT)
}

fn run_batch_with(
    uid: u32,
    session_dir: &Path,
    hashes: BTreeMap<String, String>,
    runner: &dyn Runner,
    wait: Duration,
) -> Batch {
    let mut st = State {
        login_script_hashes: hashes,
        ..State::default()
    };
    let results = match session_set(session_dir, uid) {
        SessionSet::Mine { scripts, full } => {
            let every_login = uid == GUEST_UID || !full;
            run_exported(uid, &scripts, every_login, &mut st, runner, wait)
        }
        SessionSet::Absent => vec![],
        // Never another person's set: this sign-in's scripts are skipped
        SessionSet::Skip(why) => {
            eprintln!(
                "agent: login scripts of uid {uid} skipped: {why} (the session was switched since this login)"
            );
            vec![]
        }
    };
    Batch {
        uid,
        hashes: hashes_of(&st.login_script_hashes, uid),
        results,
    }
}

// ---------------------------------------------------------------------------
// 过期提示
// ---------------------------------------------------------------------------

/// The stale-settings notice; `%s` is the number of days. A msgid of `os-system` ([`crate::i18n`]).
pub const MSG_STALE_DAYS: &str = "Settings have not been confirmed up to date for %s days. Please connect to the network; if this persists, contact IT.";

/// The settings are stale: no successful fetch for this many days ([`MSG_STALE_DAYS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaleNotice(pub i64);

impl StaleNotice {
    /// The notice's text in `locale` (English for `None`), see [`crate::i18n::text`].
    pub fn text(self, runner: &dyn Runner, locale: Option<&Locale>) -> String {
        i18n::text1(runner, locale, MSG_STALE_DAYS, &self.0.to_string())
    }
}

/// The notice to show when the settings are stale ([`crate::report::is_stale`]: 7 days without a successful fetch,
/// protocol §4.4); `None` when they are not. The days run from the last successful fetch.
pub fn stale_notice(state: &State, now: DateTime<Utc>) -> Option<StaleNotice> {
    if !crate::report::is_stale(state.last_fetch_ok, now) {
        return None;
    }
    let since = state.last_fetch_ok.filter(|t| *t < now).unwrap_or(now);
    Some(StaleNotice((now - since).num_days().max(1)))
}

/// Shown in the session of the person whose sign-in joined this computer to a school (design §6.3.2, §6.10); `%s` is
/// the school's name.
pub const MSG_JOINED: &str = "This computer joined %s.";

/// Shows `uid` that this computer joined `school` (the school's name), in `locale`; waits for the user manager like the
/// stale notice.
pub fn notify_joined(uid: u32, school: &str, locale: Option<&Locale>, runner: &dyn Runner) {
    let text = i18n::text1(runner, locale, MSG_JOINED, school);
    notify_with(uid, &text, runner, USER_WAIT, NOTIFY_PAUSE, NOTIFY_TRIES);
}

/// When the settings may be stale, shows `uid` a desktop notice in `locale` (waits for the user manager; a failed
/// `notify-send` is retried a few times, seconds apart).
pub fn notify_if_stale(
    uid: u32,
    state: &State,
    now: DateTime<Utc>,
    locale: Option<&Locale>,
    runner: &dyn Runner,
) {
    if let Some(n) = stale_notice(state, now) {
        let text = n.text(runner, locale);
        notify_with(uid, &text, runner, USER_WAIT, NOTIFY_PAUSE, NOTIFY_TRIES);
    }
}

/// Shows `uid` the notice `msgid` in `locale`, waiting for the session like the stale notice.
pub fn notify(uid: u32, msgid: &str, locale: Option<&Locale>, runner: &dyn Runner) {
    let text = i18n::text(runner, locale, msgid);
    notify_with(uid, &text, runner, USER_WAIT, NOTIFY_PAUSE, NOTIFY_TRIES);
}

/// Shows `text` as a notification in every signed-in person's session (`loginctl list-users`:
/// SSO accounts, local people and the guest; never root, GDM's greeter or other system
/// accounts). One try each, no waiting for a session that is still starting: the login screen
/// shows its own line from `status.json` ([`crate::status::set_collecting`]). Best effort.
pub fn notify_sessions(text: &str, runner: &dyn Runner) {
    let uids = crate::system::sessions::list_users(runner)
        .and_then(|out| crate::system::sessions::person_uids(&out));
    match uids {
        Ok(uids) => {
            for uid in uids {
                notify_with(uid, text, runner, Duration::ZERO, Duration::ZERO, 1);
            }
        }
        Err(e) => log::warn!("listing the sessions for a notice failed: {e:#}"),
    }
}

fn notify_with(
    uid: u32,
    text: &str,
    runner: &dyn Runner,
    wait: Duration,
    pause: Duration,
    tries: u32,
) {
    if !wait_user(uid, runner, wait) {
        log::warn!("the user session of {uid} was not ready; no notice sent");
        return;
    }
    for i in 0..tries {
        let cmd = user_run(
            uid,
            &[
                "--wait",
                "--quiet",
                "--collect",
                "/usr/bin/notify-send",
                "--app-name=Arbella OS",
                "Arbella OS",
                text,
            ],
        )
        .timeout(NOTIFY_TIMEOUT);
        match runner.run(&cmd) {
            Ok(o) if o.code == 0 => return,
            Ok(o) => log::info!(
                "the notice was not sent (exit code {}); retrying later",
                o.code
            ),
            Err(e) => log::info!("the notice was not sent: {e:#}"),
        }
        if i + 1 < tries {
            std::thread::sleep(pause);
        }
    }
    log::warn!("the notice to {uid} was not sent after {tries} tries");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::sha256_hex;
    use crate::runner::{FakeRunner, Output};
    use crate::system::guest::GUEST_UID;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn script(path: &str, timeout_secs: Option<u64>) -> Script {
        Script {
            path: path.into(),
            timeout_secs,
        }
    }

    fn runs(r: &FakeRunner) -> Vec<String> {
        r.calls()
            .into_iter()
            .filter(|c| c.starts_with("systemd-run"))
            .collect()
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    const CFG: &str = "user-layer/u-0123456789abcdef";

    /// A pre-rendered session: `<public>/session` points at a config dir whose `login-scripts` hold each (path,
    /// timeout, body), owned by uid 1001 and in `full` mode.
    struct Sess {
        public: tempfile::TempDir,
    }

    impl Sess {
        fn new(scripts: &[(&str, Option<u64>, &str)]) -> Sess {
            let public = tempfile::tempdir().unwrap();
            let d = public.path().join(CFG);
            fs::create_dir_all(d.join("login-scripts")).unwrap();
            std::os::unix::fs::symlink(CFG, public.path().join("session")).unwrap();
            let s = Sess { public };
            s.owner(1001);
            s.mode("full\n");
            let mut index = BTreeMap::new();
            for (p, t, body) in scripts {
                s.body(p, body);
                index.insert(
                    (*p).to_string(),
                    IndexEntry {
                        file: exported_name(p),
                        timeout_secs: t.unwrap_or(300),
                    },
                );
            }
            fs::write(
                s.dir().join("login-scripts").join(INDEX),
                serde_json::to_vec(&index).unwrap(),
            )
            .unwrap();
            s
        }

        fn dir(&self) -> std::path::PathBuf {
            self.public.path().join(CFG)
        }

        fn session_dir(&self) -> std::path::PathBuf {
            self.public.path().join("session/login-scripts")
        }

        fn owner(&self, uid: u32) {
            fs::write(self.dir().join("uid"), format!("{uid}\n")).unwrap();
        }

        fn mode(&self, m: &str) {
            fs::write(self.dir().join("session-mode"), m).unwrap();
        }

        fn body(&self, path: &str, body: &str) {
            fs::write(
                self.dir().join("login-scripts").join(exported_name(path)),
                body,
            )
            .unwrap();
        }

        fn file(&self, path: &str) -> std::path::PathBuf {
            self.dir().join("login-scripts").join(exported_name(path))
        }

        /// A batch of `uid` (the session is made `uid`'s), its hashes merged into `st`.
        fn run(&self, uid: u32, st: &mut State, r: &dyn Runner) -> Vec<ItemResult> {
            self.run_with(uid, st, r, USER_WAIT)
        }

        fn run_with(
            &self,
            uid: u32,
            st: &mut State,
            r: &dyn Runner,
            wait: Duration,
        ) -> Vec<ItemResult> {
            self.owner(uid);
            let hashes = hashes_of(&st.login_script_hashes, uid);
            let b = run_batch_with(uid, &self.session_dir(), hashes, r, wait);
            merge_hashes(&mut st.login_script_hashes, &b);
            b.results
        }
    }

    /// The session's set (through the `session` link) runs; its session mode decides whether the hashes are recorded.
    #[test]
    fn session_login_scripts_run_by_config_dir() {
        let s = Sess::new(&[("scripts/teacher.sh", Some(60), "#!/bin/sh\necho t\n")]);
        fs::write(
            s.dir().join("login-scripts").join(INDEX),
            format!(r#"{{"scripts/teacher.sh":{{"file":"{}","timeout_secs":60}},"scripts/bad.sh":{{"file":"../x","timeout_secs":1}}}}"#, exported_name("scripts/teacher.sh")),
        )
        .unwrap();
        for (mode, recorded) in [("full\n", true), ("learning\n", false), ("", false)] {
            s.mode(mode);
            let r = FakeRunner::new();
            let mut st = State::default();
            let res = s.run(1001, &mut st, &r);
            let calls = runs(&r);
            assert_eq!(calls.len(), 1, "{calls:?}");
            // named by the config dir, not by the link
            assert!(
                calls[0].contains(&format!(
                    "{CFG}/login-scripts/{}",
                    exported_name("scripts/teacher.sh")
                )),
                "{calls:?}"
            );
            assert!(calls[0].contains("RuntimeMaxSec=60"), "{calls:?}");
            assert_eq!(res.len(), 1);
            assert_eq!(res[0].item, "login-script:scripts/teacher.sh");
            assert_eq!(
                st.login_script_hashes
                    .contains_key("1001:scripts/teacher.sh"),
                recorded,
                "{mode:?}"
            );
        }
        // Without the link nothing runs
        fs::remove_file(s.public.path().join("session")).unwrap();
        let r = FakeRunner::new();
        assert!(s.run(1001, &mut State::default(), &r).is_empty());
        assert!(r.calls().is_empty(), "{:?}", r.calls());
    }

    /// The session's set runs only for the uid the session belongs to: by batch time the link may point at another
    /// person's config (or neutral, or something malformed). Then nothing runs.
    #[test]
    fn session_login_scripts_of_another_uid_are_skipped() {
        let s = Sess::new(&[("scripts/teacher.sh", Some(60), "#!/bin/sh\necho t\n")]);
        fs::create_dir_all(s.public.path().join("user-layer/neutral/login-scripts")).unwrap();
        let link = s.public.path().join("session");
        let point = |target: &str| {
            let _ = fs::remove_file(&link);
            std::os::unix::fs::symlink(target, &link).unwrap();
        };
        let nothing_runs = |why: &str| {
            let r = FakeRunner::new();
            let b = run_batch_with(1001, &s.session_dir(), BTreeMap::new(), &r, USER_WAIT);
            assert!(r.calls().is_empty(), "{why}: {:?}", r.calls());
            assert!(b.results.is_empty(), "{why}");
            assert!(b.hashes.is_empty(), "{why}");
        };
        s.owner(1002);
        nothing_runs("another person's session");
        fs::write(s.dir().join("uid"), "garbage").unwrap();
        nothing_runs("an unreadable uid");
        fs::remove_file(s.dir().join("uid")).unwrap();
        nothing_runs("a session of nobody");
        point("user-layer/neutral");
        nothing_runs("neutral");
        point("user-layer/u-ffffffffffffffff");
        nothing_runs("a dangling link");
        point("/etc");
        nothing_runs("a link out of the user layer");
        // The same set runs once the session is the batch's uid again
        point(CFG);
        let r = FakeRunner::new();
        s.run(1001, &mut State::default(), &r);
        assert_eq!(runs(&r).len(), 1);
    }

    /// The hashes and results of the session's scripts are kept for every view a person here can get, each path once.
    #[test]
    fn login_scripts_are_every_reachable_views_each_path_once() {
        let fx = crate::testutil::Fixture::new("");
        assert!(login_scripts(&fx.settings, None).is_empty());
        let rest = r#"
[[device_group]]
id = "lab"
name = "Lab"

[[device]]
serial = "TEST0001"
group = "lab"

[user_defaults]
scripts = [{ path = "files/d.sh" }]

[[user_group]]
id = "teachers"
name = "Teachers"
match = { user = ["it@school.ac.th"] }
scripts = [{ path = "files/t.sh", timeout_secs = 60 }, { path = "files/d.sh" }]

[[user_group]]
id = "other-lab"
name = "Other lab"
match = { device_group = ["other"] }
scripts = [{ path = "files/o.sh" }]
"#;
        let fx =
            crate::testutil::Fixture::with_files(rest, &["files/d.sh", "files/t.sh", "files/o.sh"]);
        let got = login_scripts(&fx.settings, fx.device.group.as_deref());
        let paths: Vec<&str> = got.iter().map(|s| s.path.as_str()).collect();
        // the group of another computer group is not reachable here; the defaults' script is listed once
        assert_eq!(paths, vec!["files/d.sh", "files/t.sh"]);
        assert_eq!(got[1].timeout_secs, Some(60));
    }

    #[test]
    fn export_step_removes_the_device_wide_export() {
        let root = crate::system::tests::tmp_root();
        let p = crate::system::tests::paths(root.path());
        let old = p.public_dir.join("login-scripts");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("index.json"), "{}").unwrap();
        assert!(remove_export(&p).is_empty());
        assert!(!old.exists());
        // nothing there: fine
        assert!(remove_export(&p).is_empty());
    }

    /// 队列目录建不出来（路径上有个普通文件）：返回 Ok、照样去叫醒 agent，登录不受影响。
    #[test]
    fn enqueue_never_fails_login() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("run"), b"not a dir").unwrap();
        let r = FakeRunner::new();
        assert!(enqueue_at(d.path(), 1001, &r).is_ok());
        assert_eq!(
            r.calls(),
            vec!["systemctl --no-ask-password kill -s USR1 --kill-whom=main os-agent.service"]
        );
        // agent 没在跑：systemctl 失败也是 Ok。
        let d = tempfile::tempdir().unwrap();
        let r = FakeRunner::new();
        r.respond(
            "systemctl",
            Output::fail(5, "Unit os-agent.service not loaded."),
        );
        assert!(enqueue_at(d.path(), 1001, &r).is_ok());
        let q = d.path().join(QUEUE_DIR.trim_start_matches('/'));
        assert!(
            q.join("1001").exists(),
            "the marker is written; the agent takes it when it next starts"
        );
        assert_eq!(mode(&q), 0o700);
    }

    #[test]
    fn drain_reads_and_removes() {
        let d = tempfile::tempdir().unwrap();
        let r = FakeRunner::new();
        for uid in [1001, 1002, 1001] {
            enqueue_at(d.path(), uid, &r).unwrap();
        }
        let q = d.path().join(QUEUE_DIR.trim_start_matches('/'));
        fs::write(q.join("junk"), b"").unwrap();
        assert_eq!(drain(&q), vec![1001, 1002]);
        assert!(
            fs::read_dir(&q).unwrap().next().is_none(),
            "removed after reading, unrecognized ones too"
        );
        assert!(drain(&q).is_empty());
        assert!(drain(&d.path().join("missing")).is_empty());
    }

    /// The same uid does not run a script twice; another uid does; a changed content runs again for both.
    #[test]
    fn login_script_runs_once_per_user_and_hash() {
        let s = Sess::new(&[("scripts/hello.sh", None, "#!/bin/sh\necho 1\n")]);
        let r = FakeRunner::new();
        let mut st = State::default();
        let first = s.run(1001, &mut st, &r);
        assert_eq!(first.len(), 1);
        assert!(first[0].ok, "{first:?}");
        assert_eq!(first[0].item, "login-script:scripts/hello.sh");
        assert_eq!(runs(&r).len(), 1);
        assert_eq!(
            st.login_script_hashes.get("1001:scripts/hello.sh"),
            Some(&sha256_hex(b"#!/bin/sh\necho 1\n"))
        );
        // The same person again: not run, no result (it does not overwrite another person's latest)
        assert!(s.run(1001, &mut st, &r).is_empty());
        assert_eq!(runs(&r).len(), 1);
        // Another person: runs
        s.run(1002, &mut st, &r);
        assert_eq!(runs(&r).len(), 2);
        // Changed content: both run again
        s.body("scripts/hello.sh", "#!/bin/sh\necho 2\n");
        s.run(1001, &mut st, &r);
        s.run(1002, &mut st, &r);
        assert_eq!(runs(&r).len(), 4);
        // A failure is not recorded and runs again next time
        r.respond("systemd-run", Output::fail(3, ""));
        let mut st2 = State::default();
        let res = s.run(1003, &mut st2, &r);
        assert!(!res[0].ok);
        assert_eq!(res[0].detail.as_deref(), Some("exit code 3"));
        assert!(st2.login_script_hashes.is_empty());
        s.run(1003, &mut st2, &r);
        assert_eq!(runs(&r).len(), 6);
    }

    /// `learning`: the home is put back to a known state at every sign-in, so the scripts run every time and no
    /// hash is recorded.
    #[test]
    fn learning_runs_scripts_every_login() {
        let s = Sess::new(&[("scripts/hello.sh", None, "#!/bin/sh\n")]);
        s.mode("learning\n");
        let r = FakeRunner::new();
        let mut st = State::default();
        s.run(1001, &mut st, &r);
        s.run(1001, &mut st, &r);
        assert_eq!(runs(&r).len(), 2);
        assert!(st.login_script_hashes.is_empty());
    }

    /// `full`: the same content runs once per person.
    #[test]
    fn full_runs_scripts_once() {
        let s = Sess::new(&[("scripts/hello.sh", None, "#!/bin/sh\n")]);
        let r = FakeRunner::new();
        let mut st = State::default();
        s.run(1001, &mut st, &r);
        s.run(1001, &mut st, &r);
        assert_eq!(runs(&r).len(), 1);
        assert_eq!(st.login_script_hashes.len(), 1);
    }

    /// The guest's home is new every session: the scripts run every time and no hash is recorded.
    #[test]
    fn guest_runs_every_session() {
        let s = Sess::new(&[("scripts/hello.sh", None, "#!/bin/sh\n")]);
        let r = FakeRunner::new();
        let mut st = State::default();
        s.run(GUEST_UID, &mut st, &r);
        s.run(GUEST_UID, &mut st, &r);
        assert_eq!(runs(&r).len(), 2);
        assert!(st.login_script_hashes.is_empty());
    }

    /// systemd ends it at RuntimeMaxSec: systemd-run exits [`SYSTEMD_RUN_TIMEOUT_CODE`] and the last status line is
    /// `Finished with result: timeout` (measured on a VM, see the module documentation). The script's own `exit 1` is
    /// no timeout.
    #[test]
    fn login_script_timeout_is_reported() {
        let s = Sess::new(&[("scripts/slow.sh", Some(5), "#!/bin/sh\nsleep 600\n")]);
        let r = FakeRunner::new();
        r.respond(
            "systemd-run",
            Output::fail(
                SYSTEMD_RUN_TIMEOUT_CODE,
                // systemd 259 (VM 165) verbatim: the status line is right-aligned, with leading spaces
                "Running as unit: run-p1662-i12657.service; invocation ID: 013c5856a75c4617ae939c4b8a14211d\n          Finished with result: timeout\nMain processes terminated with: code=killed, status=15/TERM\n               Service runtime: 5.178s\n             CPU time consumed: 8ms\n                   Memory peak: 1.7M (swap: 0B)\n",
            ),
        );
        let mut st = State::default();
        let res = s.run(1001, &mut st, &r);
        assert!(!res[0].ok);
        let d = res[0].detail.as_deref().unwrap();
        assert!(d.contains("timed out"), "{d}");
        assert!(d.contains('5'), "{d}");
        assert!(st.login_script_hashes.is_empty());
        assert!(
            runs(&r)[0].contains("-p RuntimeMaxSec=5 "),
            "{:?}",
            runs(&r)
        );
        // The same exit code without that line: the script failed by itself
        r.respond(
            "systemd-run",
            Output::fail(SYSTEMD_RUN_TIMEOUT_CODE, "boom\n"),
        );
        let res = s.run(1001, &mut st, &r);
        assert_eq!(
            res[0].detail.as_deref(),
            Some(format!("exit code {SYSTEMD_RUN_TIMEOUT_CODE}").as_str())
        );
    }

    /// Neither item nor detail of a result holds the uid (so no user name: it is not known here); the script's
    /// output stays out of the report.
    #[test]
    fn login_results_have_no_uid() {
        let s = Sess::new(&[
            ("scripts/ok.sh", None, "#!/bin/sh\n"),
            ("scripts/fail.sh", None, "#!/bin/sh\nexit 2\n"),
            ("scripts/slow.sh", Some(5), "#!/bin/sh\nsleep 600\n"),
            ("scripts/missing.sh", None, ""),
        ]);
        fs::remove_file(s.file("scripts/missing.sh")).unwrap();
        let r = FakeRunner::new();
        r.respond(
            "systemd-run --machine=4242@.host --user --wait --pipe --collect -p RuntimeMaxSec=300 ",
            Output {
                code: 0,
                stdout: "hello 4242 /home/alice@school.ac.th\n".into(),
                stderr: String::new(),
            },
        );
        r.respond(
            "systemd-run",
            Output::fail(2, "uid=4242 alice@school.ac.th\n"),
        );
        r.respond(
            "systemd-run",
            Output::fail(
                SYSTEMD_RUN_TIMEOUT_CODE,
                "4242\nFinished with result: timeout\n",
            ),
        );
        let mut st = State::default();
        let mut res = s.run(4242, &mut st, &r);
        // The user session is not ready
        let r2 = FakeRunner::new();
        r2.respond("systemctl is-active", Output::fail(3, "inactive"));
        res.extend(s.run_with(4242, &mut State::default(), &r2, Duration::ZERO));
        assert_eq!(res.len(), 8, "{res:?}");
        for i in &res {
            let text = format!("{} {}", i.item, i.detail.as_deref().unwrap_or(""));
            assert!(!text.contains("4242"), "{text}");
            assert!(!text.contains("alice"), "{text}");
            assert!(i.item.starts_with(ITEM_PREFIX), "{text}");
        }
        assert_eq!(res.iter().filter(|i| i.ok).count(), 1, "{res:?}");
    }

    /// Written under the public directory (directory 0755, scripts 0755, index.json 0644), the unneeded removed.
    #[test]
    fn export_into_is_0755_and_removes_the_unneeded() {
        let bundle = tempfile::tempdir().unwrap();
        fs::create_dir_all(bundle.path().join("files")).unwrap();
        fs::write(bundle.path().join("files/a.sh"), "#!/bin/sh\necho a\n").unwrap();
        fs::write(bundle.path().join("files/b.sh"), "#!/bin/sh\necho b\n").unwrap();
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().join("login-scripts");
        let open = || {
            let d = safefs::open_dir_at(
                &safefs::open_abs_dir(out.path(), false).unwrap(),
                Path::new("login-scripts"),
                true,
            )?;
            safefs::set_mode(&d, 0o755)?;
            Ok(d)
        };
        let (a, b) = (script("files/a.sh", Some(9)), script("files/b.sh", None));
        assert!(export_into(&[&a, &b], bundle.path(), open()).is_empty());
        assert_eq!(mode(&dir), 0o755);
        let af = dir.join(exported_name("files/a.sh"));
        assert_eq!(fs::read_to_string(&af).unwrap(), "#!/bin/sh\necho a\n");
        assert_eq!(mode(&af), 0o755);
        assert_eq!(mode(&dir.join(INDEX)), 0o644);
        let idx: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join(INDEX)).unwrap()).unwrap();
        assert_eq!(idx["files/a.sh"]["file"], exported_name("files/a.sh"));
        assert_eq!(idx["files/a.sh"]["timeout_secs"], 9);
        assert_eq!(idx["files/b.sh"]["timeout_secs"], 300);
        // b removed from the settings, a missing from the package: b's file goes; a is reported failed and its old
        // export goes too (the old content never runs)
        fs::remove_file(bundle.path().join("files/a.sh")).unwrap();
        let res = export_into(&[&a], bundle.path(), open());
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].item, "login-script:files/a.sh");
        assert!(!res[0].ok);
        assert!(!af.exists());
        assert!(!dir.join(exported_name("files/b.sh")).exists());
        assert!(dir.join(INDEX).exists());
    }

    #[test]
    fn systemd_run_uses_numeric_uid() {
        let s = Sess::new(&[("scripts/hello.sh", Some(7), "#!/bin/sh\n")]);
        let r = FakeRunner::new();
        s.run(1001, &mut State::default(), &r);
        assert_eq!(
            r.calls(),
            vec![
                "systemctl is-active --quiet user@1001.service".to_string(),
                format!(
                    "systemd-run --machine=1001@.host --user --wait --pipe --collect -p RuntimeMaxSec=7 {}",
                    s.file("scripts/hello.sh").display()
                ),
            ]
        );
        let r = FakeRunner::new();
        notify_if_stale(1001, &stale_state(), Utc::now(), None, &r);
        let n = r.calls().pop().unwrap();
        assert!(
            n.starts_with("systemd-run --machine=1001@.host --user "),
            "{n}"
        );
    }

    /// The person whose sign-in joined the computer sees which school it joined.
    #[test]
    fn joined_notice_names_the_school() {
        let r = FakeRunner::new();
        notify_joined(1001, "Lincoln School", None, &r);
        let n = notices(&r);
        assert_eq!(n.len(), 1, "{:?}", r.calls());
        assert!(
            n[0].ends_with(" Arbella OS This computer joined Lincoln School."),
            "{}",
            n[0]
        );
    }

    fn stale_state() -> State {
        State {
            last_fetch_ok: Some(Utc::now() - chrono::TimeDelta::days(8)),
            ..State::default()
        }
    }

    fn notices(r: &FakeRunner) -> Vec<String> {
        r.calls()
            .into_iter()
            .filter(|c| c.contains("notify-send"))
            .collect()
    }

    /// The last successful fetch 8 days ago → one notify-send with the days; English without a locale, and no gettext.
    #[test]
    fn stale_state_sends_notification() {
        let r = FakeRunner::new();
        notify_if_stale(1001, &stale_state(), Utc::now(), None, &r);
        let n = notices(&r);
        assert_eq!(n.len(), 1, "{:?}", r.calls());
        assert!(n[0].contains("/usr/bin/notify-send"), "{}", n[0]);
        assert!(
            n[0].ends_with(
                " Arbella OS Settings have not been confirmed up to date for 8 days. Please connect to the \
                 network; if this persists, contact IT."
            ),
            "{}",
            n[0]
        );
        assert!(!r.calls().iter().any(|c| c.contains("gettext")));
        // 不过期：什么都不发
        let r = FakeRunner::new();
        let fresh = State {
            last_fetch_ok: Some(Utc::now() - chrono::TimeDelta::days(6)),
            ..State::default()
        };
        notify_if_stale(1001, &fresh, Utc::now(), None, &r);
        assert!(r.calls().is_empty());
    }

    /// Never fetched (a computer that just joined): not stale.
    #[test]
    fn never_fetched_is_not_stale() {
        assert_eq!(stale_notice(&State::default(), Utc::now()), None);
    }

    /// With a locale the notice is gettext's translation, the number in place of %s, run before notify-send.
    #[test]
    fn stale_notice_is_translated() {
        let th = Locale::from_name("th_TH.UTF-8").unwrap();
        let r = FakeRunner::new();
        r.respond(
            &format!(
                "/usr/bin/env LC_ALL=th_TH.UTF-8 LANGUAGE=th_TH TEXTDOMAIN=os-system \
                 TEXTDOMAINDIR=/usr/share/locale /usr/bin/gettext -- {MSG_STALE_DAYS}"
            ),
            Output::ok("ยังไม่ได้ยืนยันการตั้งค่า %s วัน"),
        );
        notify_if_stale(1001, &stale_state(), Utc::now(), Some(&th), &r);
        let calls = r.calls();
        assert!(
            calls[0].contains("/usr/bin/gettext -- Settings"),
            "{calls:?}"
        );
        let n = notices(&r);
        assert_eq!(n.len(), 1, "{calls:?}");
        assert!(
            n[0].ends_with(" Arbella OS ยังไม่ได้ยืนยันการตั้งค่า 8 วัน"),
            "{}",
            n[0]
        );
        // gettext missing or failing: English
        let r = FakeRunner::new();
        r.respond("/usr/bin/env", Output::fail(127, "no gettext"));
        notify_if_stale(1001, &stale_state(), Utc::now(), Some(&th), &r);
        assert!(notices(&r)[0].ends_with(" contact IT."), "{:?}", r.calls());
    }

    /// 队列目录不是 agent 自己的、或组与其他人有权限：一个都不取、记号原样留着（复审 M5）。
    #[test]
    fn drain_refuses_untrusted_dir() {
        let d = tempfile::tempdir().unwrap();
        enqueue_at(d.path(), 1001, &FakeRunner::new()).unwrap();
        let q = d.path().join(QUEUE_DIR.trim_start_matches('/'));
        assert_eq!(mode(&q), 0o700);
        assert_eq!(
            mode(q.parent().unwrap()),
            0o700,
            "/run/arbella-os is tightened too"
        );
        for m in [0o750, 0o705, 0o777] {
            fs::set_permissions(&q, fs::Permissions::from_mode(m)).unwrap();
            assert!(drain(&q).is_empty(), "{m:o}");
            assert!(q.join("1001").exists());
        }
        fs::set_permissions(&q, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(drain(&q), vec![1001]);
        // 链接不跟随
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&q, &link).unwrap();
        enqueue_at(d.path(), 1002, &FakeRunner::new()).unwrap();
        assert!(drain(&link).is_empty());
        assert!(q.join("1002").exists());
    }

    /// root 跑时两级目录都收回 root:root（只在 Linux 上以 root 跑测试时验，例如 CI 的容器）。
    #[cfg(target_os = "linux")]
    #[test]
    fn enqueue_as_root_owns_dirs() {
        use std::os::unix::fs::MetadataExt;
        if !rustix::process::geteuid().is_root() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let q = d.path().join(QUEUE_DIR.trim_start_matches('/'));
        fs::create_dir_all(&q).unwrap();
        std::os::unix::fs::chown(&q, Some(1000), Some(1000)).unwrap();
        std::os::unix::fs::chown(q.parent().unwrap(), Some(1000), Some(1000)).unwrap();
        enqueue_at(d.path(), 1001, &FakeRunner::new()).unwrap();
        for p in [&q, &q.parent().unwrap().to_path_buf()] {
            let m = fs::metadata(p).unwrap();
            assert_eq!((m.uid(), m.gid(), mode(p)), (0, 0, 0o700), "{p:?}");
        }
    }

    /// A person who already ran the same content gets no failure when the session is not ready.
    #[test]
    fn not_ready_skips_scripts_already_done() {
        let s = Sess::new(&[
            ("scripts/a.sh", None, "#!/bin/sh\n"),
            ("scripts/b.sh", None, "#!/bin/sh\nb\n"),
        ]);
        let mut st = State::default();
        st.login_script_hashes
            .insert("1001:scripts/a.sh".into(), sha256_hex(b"#!/bin/sh\n"));
        let r = FakeRunner::new();
        r.respond("systemctl is-active", Output::fail(3, ""));
        let res = s.run_with(1001, &mut st, &r, Duration::ZERO);
        assert_eq!(res.len(), 1, "{res:?}");
        assert_eq!(res[0].item, "login-script:scripts/b.sh");
        // All done: not even is-active is asked
        st.login_script_hashes
            .insert("1001:scripts/b.sh".into(), sha256_hex(b"#!/bin/sh\nb\n"));
        let r = FakeRunner::new();
        assert!(s.run(1001, &mut st, &r).is_empty());
        assert!(r.calls().is_empty());
    }

    /// The exported file is replaced during the run (the next apply): the hash is not recorded, the next sign-in
    /// runs the new content.
    #[test]
    fn export_replaced_during_run_is_not_recorded() {
        struct Swap(std::path::PathBuf);
        impl Runner for Swap {
            fn run(&self, cmd: &Cmd) -> Result<crate::runner::Output> {
                if cmd.program == "systemd-run" {
                    fs::write(&self.0, "#!/bin/sh\necho new\n").unwrap();
                }
                Ok(Output::ok(""))
            }
        }
        let s = Sess::new(&[("scripts/a.sh", None, "#!/bin/sh\necho old\n")]);
        let mut st = State::default();
        let res = s.run(1001, &mut st, &Swap(s.file("scripts/a.sh")));
        assert!(res[0].ok);
        assert!(st.login_script_hashes.is_empty());
    }

    /// Merged per uid (several people's batches may run at once); the hashes and results of scripts removed from the
    /// settings go.
    #[test]
    fn hashes_merge_per_uid_and_prune() {
        let g = [script("scripts/a.sh", None)];
        let mut all = BTreeMap::from([
            ("1002:scripts/a.sh".to_string(), "x".to_string()),
            ("1001:scripts/gone.sh".to_string(), "y".to_string()),
        ]);
        let b = run_batch(
            1001,
            &g,
            Path::new(""),
            // no session link next to it: nothing runs
            Path::new("/nonexistent/session/login-scripts"),
            hashes_of(&all, 1001),
            &FakeRunner::new(),
        );
        assert_eq!(b.uid, 1001);
        assert!(b.hashes.keys().all(|k| k.starts_with("1001:")));
        merge_hashes(&mut all, &b);
        assert_eq!(
            all.keys().collect::<Vec<_>>(),
            vec!["1001:scripts/gone.sh", "1002:scripts/a.sh"],
            "1001's keys are replaced with this round's, 1002 is untouched; dropping removed scripts is prune's job"
        );
        all.insert("1003:scripts/gone.sh".into(), "z".into());
        all.insert("1001:scripts/a.sh".into(), "w".into());
        prune_hashes(&mut all, &g);
        assert_eq!(
            all.keys().collect::<Vec<_>>(),
            vec!["1001:scripts/a.sh", "1002:scripts/a.sh"]
        );
        let results = [
            failed("scripts/a.sh", "x".into()),
            failed("scripts/gone.sh", "y".into()),
        ];
        let kept = current_results(results.iter(), &g);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].item, "login-script:scripts/a.sh");
    }

    /// The days count from the last successful fetch.
    #[test]
    fn stale_days_count_from_the_last_successful_fetch() {
        let now = Utc::now();
        let st = State {
            accepted_at: Some(now - chrono::TimeDelta::days(20)),
            last_fetch_ok: Some(now - chrono::TimeDelta::days(8)),
            ..State::default()
        };
        assert_eq!(stale_notice(&st, now), Some(StaleNotice(8)));
    }
}
