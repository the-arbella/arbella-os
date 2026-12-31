#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use agent::runner::RealRunner;
use agent::system::{SysPaths, SystemApplier};
use agent::AgentConfig;
use clap::{Parser, Subcommand};
use tokio::signal::unix::{signal, SignalKind};
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(
    name = "agent",
    version = bundle::source::version(env!("CARGO_PKG_VERSION"))
)]
struct Cli {
    /// The state directory on the encrypted root (credential, school record, settings, state.json).
    #[arg(long, global = true, default_value = "/var/lib/arbella-os")]
    state_dir: PathBuf,
    /// DMI 信息目录（序列号、型号）。
    #[arg(long, global = true, default_value = "/sys/class/dmi/id")]
    dmi_dir: PathBuf,
    /// 系统版本从这里读。
    #[arg(long, global = true, default_value = "/etc/os-release")]
    os_release: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Resident: syncs settings at startup, on MQTT doorbells and on SIGUSR1, and applies them.
    Run,
    /// 拉取并应用一次后退出。
    Once,
    /// 开机在 GDM 之前：只跑快速步骤；还没有包时先试拉一次（合计不超过 45 秒）。
    ApplyLocal,
    /// 更新一次 Chrome sysext 后退出（os-chrome.timer 驱动；有没有种子都跑）。失败时退出码 1。
    Chrome {
        /// 由定时器触发（os-chrome.service 带上）：没设更新时段时，上一次查源不到 6 小时就不联网。
        /// IT 在 shell 里手动跑时不带它，照常查。
        #[arg(long)]
        scheduled: bool,
    },
    /// While the computer starts, before systemd-sysext merges (os-sysext-swap.service): moves every waiting tree
    /// (Chrome, .deb apps) from the staging directory in place of the installed one and deletes the extensions marked
    /// for removal. With `--first-installs` (os-sysext-first-install.service, while the computer runs): moves in only the
    /// trees whose name is not installed yet and refreshes. Exit code 1 when a step failed.
    SysextSwap {
        #[arg(long)]
        first_installs: bool,
    },
    /// Builds and merges the .deb app extensions once, then exits (os-deb-apps.service). Exit code 1 when an app failed.
    DebApps,
    /// Runs the protocol v2 conformance run against a platform and prints one JSON report
    /// (needs no root). Exit code 1 when a step failed.
    ProtocolCheck {
        /// The platform's origin (https://, or http:// to loopback).
        #[arg(long)]
        platform: String,
        /// The descriptor file (platform.toml) whose settings keys and escrow recipient are trusted.
        #[arg(long)]
        descriptor: PathBuf,
        /// A command that prints an access token; run with the argument `member-a`, `member-b` or
        /// `no-school` appended.
        #[arg(long)]
        token_cmd: String,
        /// A command that removes a computer from its school; run with its device id appended.
        #[arg(long)]
        remove_cmd: String,
        /// The working folder; the run writes only under it.
        #[arg(long)]
        dir: PathBuf,
    },
    /// Remote diagnostics.
    Diag {
        #[command(subcommand)]
        cmd: DiagCmd,
    },
    /// The upload queue (/var/lib/arbella-os/upload-queue); run as root.
    Upload {
        #[command(subcommand)]
        cmd: UploadCmd,
    },
}

#[derive(Subcommand)]
enum UploadCmd {
    /// Works through the queue: collects, uploads, acks; exits when nothing is due soon
    /// (os-upload.service).
    Drain,
    /// Makes every queued item due now and starts os-upload.service when anything is
    /// queued (the NetworkManager dispatcher, on full connectivity).
    Kick,
}

#[derive(Subcommand)]
enum DiagCmd {
    /// Collects the diagnostics archive (tar.zst, the same collector as `collect-diagnostics`) into a file; run as root.
    #[command(group(clap::ArgGroup::new("range").required(true).args(["boots", "since_minutes"])))]
    Collect {
        /// The archive to write (replaced when it exists).
        #[arg(long)]
        out: PathBuf,
        /// The journal of the last N boots.
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=agent::diag::collect::MAX_BOOTS as i64))]
        boots: Option<u8>,
        /// Only the journal of the last M minutes.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=10080))]
        since_minutes: Option<u32>,
        /// A PNG to attach.
        #[arg(long)]
        screenshot: Option<PathBuf>,
    },
}

/// `diag collect`: collects into the folder of `out`, then renames the archive to `out`.
fn diag_collect(
    state_dir: &std::path::Path,
    out: PathBuf,
    boots: Option<u8>,
    since_minutes: Option<u32>,
    screenshot: Option<PathBuf>,
) -> anyhow::Result<()> {
    use agent::diag::{collect, CollectOpts};
    use anyhow::Context;
    use bundle::diag::{DiagKind, DIAG_INBOX_MAX_BYTES};
    // only the device id of the selected school's credential, never its secret
    let device_id = agent::school::load(state_dir)
        .ok()
        .and_then(|s| s.selected().map(|s| s.credential.device_id.clone()))
        .unwrap_or_else(|| "unknown".into());
    let dir = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let o = CollectOpts {
        root: "/".into(),
        kind: DiagKind::Inbox,
        boots: boots.unwrap_or(1),
        since_minutes,
        journal_window: None,
        screenshot: screenshot
            .map(std::path::absolute)
            .transpose()
            .context("resolving the screenshot path")?,
        max_bytes: DIAG_INBOX_MAX_BYTES,
    };
    let c = collect(&o, &device_id, &dir, &RealRunner, chrono::Utc::now())?;
    std::fs::rename(&c.path, &out)
        .with_context(|| format!("renaming {} to {}", c.path.display(), out.display()))?;
    println!(
        "{} bytes={} sha256={} truncated={} skipped={}",
        out.display(),
        c.bytes,
        c.sha256,
        c.manifest.truncated,
        c.manifest.skipped.len()
    );
    Ok(())
}

/// 日志写到 stderr，交给 journald。
struct StderrLog;

impl log::Log for StderrLog {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= log::max_level()
    }
    fn log(&self, r: &log::Record) {
        if self.enabled(r.metadata()) {
            eprintln!("{} {}", r.level(), r.args());
        }
    }
    fn flush(&self) {}
}

/// The log level from `ARBELLA_OS_LOG_LEVEL`: `debug` or `trace` (exactly), anything else is `info`. Nothing in the image sets it
/// today (the USB diagnostics switch that did was removed); kept for a debug drop-in and the planned remote `diag-verbose`.
fn level_from_env(v: Option<&str>) -> log::LevelFilter {
    match v {
        Some("debug") => log::LevelFilter::Debug,
        Some("trace") => log::LevelFilter::Trace,
        _ => log::LevelFilter::Info,
    }
}

fn env_level() -> log::LevelFilter {
    level_from_env(std::env::var("ARBELLA_OS_LOG_LEVEL").ok().as_deref())
}

/// PAM 调用的子命令（`pam-check`、`pam-session`）、临时账号的清理（`ephemeral-cleanup`、`guest-cleanup`）与锁定会话的
/// `kiosk` 在设日志、解析参数、
/// 建 tokio 运行时**之前**按 `argv[1]` 分出去：它们要在 10 ms 级完成、不能往 stderr 打日志、
/// 出错时按各自规定的方向失败而不是被 clap 的退出码 2 带偏。其余子命令照旧。
fn main() -> ExitCode {
    let sub = std::env::args_os().nth(1);
    if sub.as_deref() == Some(OsStr::new("pam-check")) {
        return agent::system::login::pam_check_main(std::env::args_os().skip(2));
    }
    // pam-session 不收参数（PAM 以固定的 argv 调它，参数照样不看）；guest-cleanup、ephemeral-cleanup 同样是同步的，不要运行时
    if sub.as_deref() == Some(OsStr::new("pam-session")) {
        return agent::system::guest::pam_session_main();
    }
    if sub.as_deref() == Some(OsStr::new("guest-cleanup")) {
        return agent::system::guest::guest_cleanup_main();
    }
    // 临时账号的清理（`os-ephemeral-cleanup@<user>.service`）：与 guest-cleanup 同一条路，账号名是第二个参数
    if sub.as_deref() == Some(OsStr::new("ephemeral-cleanup")) {
        return agent::system::ephemeral::cleanup_main(std::env::args_os().nth(2).as_deref());
    }
    // 锁定会话里的 `kiosk run / exit-host / enter`（计划 9 Task 6）：以会话的用户身份跑，同步；exit-host 的
    // stdout 是 native messaging 的通道，不能有别的输出
    if sub.as_deref() == Some(OsStr::new("kiosk")) {
        return agent::kiosk_session::main(std::env::args_os().skip(2));
    }
    // The sign-in handoff (docs/specs/2026-11-05-browser-signin-handoff-design.md): the card unit's ExecStartPre/ExecStopPost
    // as root, and the user unit as the user; synchronous, quick, their own exit codes
    // The signed-in kiosk window's request (docs/specs/2026-12-14-signed-in-kiosk-window-design.md): one connection on
    // stdin, as root; synchronous, its log lines on stderr (the journal)
    if sub.as_deref() == Some(OsStr::new("kiosk-window")) {
        let _ = log::set_logger(&StderrLog).map(|()| log::set_max_level(env_level()));
        return agent::kiosk_window::serve_main(std::env::args_os().skip(2));
    }
    if sub.as_deref() == Some(OsStr::new("signin-handoff")) {
        return agent::signin_handoff::handoff_main(std::env::args_os().skip(2));
    }
    if sub.as_deref() == Some(OsStr::new("signin-import")) {
        return agent::signin_handoff::import_main();
    }
    // Get help (plan 2026-11-05 Task 5): `support host` behind os-support.socket (root; its log lines go to stderr
    // and the journal) and `support native-host` for the kiosk extension (as the kiosk account; stdout is the message
    // channel). Synchronous entry points with their own runtime and exit codes
    if sub.as_deref() == Some(OsStr::new("support")) {
        let _ = log::set_logger(&StderrLog).map(|()| log::set_max_level(env_level()));
        return agent::support::main(std::env::args_os().skip(2));
    }
    // os-home-quota.service, before the login screen; synchronous
    if sub.as_deref() == Some(OsStr::new("quota-on")) {
        let _ = log::set_logger(&StderrLog).map(|()| log::set_max_level(env_level()));
        return agent::home_quota::main();
    }
    // The sign-in screen's erase (settings design §6.6), started by `support host` as os-erase.service; synchronous
    if sub.as_deref() == Some(OsStr::new("erase")) {
        let _ = log::set_logger(&StderrLog).map(|()| log::set_max_level(env_level()));
        return agent::erase::main();
    }
    // The sign-in screen's school menu (design §6.7, §6.10), started by `support host` as os-school-select@<key> and
    // os-school-remove@<key>; synchronous
    if sub.as_deref() == Some(OsStr::new("school")) {
        let _ = log::set_logger(&StderrLog).map(|()| log::set_max_level(env_level()));
        return agent::school_cmd::main(std::env::args_os().skip(2));
    }
    // systemd-sysext.service 合并或刷新之后（镜像里的 drop-in）：按记下的模式重挂浏览器模式的桩，同步的
    if sub.as_deref() == Some(OsStr::new("exec-block")) {
        return agent::system::exec_block::sync_main();
    }
    // bootloader-update 换 shim 之前：新 shim 能不能链到这台的活动 db（4b Task 22）；同步的，退出码 0 / 1 / 2 有约定
    if sub.as_deref() == Some(OsStr::new("shim-check")) {
        return agent::secureboot::shim_check_main(std::env::args_os().skip(2));
    }
    // bootloader-update, after shim-check and before any write: add the new shim's SbatLevel to the pcrlock policy
    // (plan 5 Task 8); synchronous, exit 0 = prepared or not needed, 1 = failed (the shim is replaced anyway)
    if sub.as_deref() == Some(OsStr::new("shim-prepare")) {
        // its log lines (e.g. removing the PIN credential failed) go to stderr, which bootloader-update captures
        let _ = log::set_logger(&StderrLog).map(|()| log::set_max_level(env_level()));
        return agent::shim_predict::shim_prepare_main(std::env::args_os().skip(2));
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Error: failed to build the tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    // 建好运行时就先装上 SIGUSR1 的处理（复审 M8）：登录（pam-session）与网络连上（NM dispatcher）随时会发 SIGUSR1，
    // 默认动作是终止进程；装上之后、`run` 自己的接收端起来之前收到的只是被吞掉——登录队列在盘上，`run` 启动时会取走。
    // tokio 装的处理在进程里一直有效（丢掉这个接收端也不卸），剩下的窗口只有 exec 到这里的几毫秒
    let _usr1 = rt.block_on(async { signal(SignalKind::user_defined1()).ok() });
    let r = rt.block_on(agent_main());
    // 有意对所有阻塞线程都只等 5 秒（复审 M7）：Flatpak 装到一半（限时 15 分钟）、超过 SHUTDOWN_APPLY_GRACE 还没停下的
    // 应用任务、LuksJob 的 systemd-cryptenroll 都一样不等。它们的命令在自己的进程组里；systemctl stop 时 systemd 收掉
    // 整个 cgroup，自己退出（出错返回）时由 Restart=on-failure 重新拉起、下一轮重做（Flatpak 靠 pending 补记）
    rt.shutdown_timeout(std::time::Duration::from_secs(5));
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e:?}");
            ExitCode::FAILURE
        }
    }
}

async fn agent_main() -> anyhow::Result<()> {
    let _ = log::set_logger(&StderrLog).map(|()| log::set_max_level(env_level()));
    let cli = Cli::parse();
    let cfg = AgentConfig {
        state_dir: cli.state_dir,
        dmi_dir: cli.dmi_dir,
        os_release: cli.os_release,
        ..AgentConfig::default()
    };
    let paths = SysPaths {
        state_dir: cfg.state_dir.clone(),
        ..SysPaths::default()
    };
    let applier = Arc::new(SystemApplier::new(paths.clone(), Arc::new(RealRunner)));
    match cli.cmd {
        Cmd::Once => agent::once(cfg, applier).await,
        Cmd::ApplyLocal => {
            // First of all: what follows writes, and someone's files may have filled the disk
            match tokio::task::spawn_blocking(|| {
                agent::disk_reserve::ensure(std::path::Path::new("/"), &RealRunner)
            })
            .await
            {
                Ok(Ok(true)) => {
                    log::info!("disk: space on the root partition reserved for the system")
                }
                Ok(Ok(false)) => {}
                Ok(Err(e)) => log::warn!("disk: reserving space for the system failed: {e:#}"),
                Err(e) => log::warn!("disk: reserving space for the system: {e}"),
            }
            // 先按盘上的模式挂好浏览器模式的桩，再等网络、拉包（复审 T13 发现 4：后面失败或超时，GDM 之前照样挂着）
            let p = paths.clone();
            match tokio::task::spawn_blocking(move || {
                agent::system::exec_block::sync(&p, &RealRunner)
            })
            .await
            {
                Ok(Err(e)) => log::warn!("exec-block: {e:#}"),
                Err(e) => log::warn!("exec-block: {e}"),
                Ok(Ok(_)) => {}
            }
            agent::apply_local(cfg, applier).await
        }
        Cmd::Diag {
            cmd:
                DiagCmd::Collect {
                    out,
                    boots,
                    since_minutes,
                    screenshot,
                },
        } => {
            let state_dir = cfg.state_dir.clone();
            tokio::task::spawn_blocking(move || {
                diag_collect(&state_dir, out, boots, since_minutes, screenshot)
            })
            .await?
        }
        Cmd::Upload { cmd } => match cmd {
            UploadCmd::Drain => agent::upload::drain::drain_main(&cfg).await,
            UploadCmd::Kick => agent::upload::kick_main(&cfg.state_dir, &RealRunner),
        },
        Cmd::Chrome { scheduled } => {
            let job =
                agent::chrome_sysext::ChromeJob::new(Arc::new(RealRunner)).scheduled(scheduled);
            if !job.update_once().await.ok {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::SysextSwap { first_installs } => {
            use agent::sysext::Mode;
            let mode = if first_installs {
                Mode::FirstInstalls
            } else {
                Mode::Boot
            };
            let done = agent::sysext::apply_waiting(
                std::path::Path::new("/var/lib/extensions"),
                std::path::Path::new(agent::sysext::STAGED_DIR),
                mode,
                &RealRunner,
            )?;
            log::info!(
                "sysext-swap ({mode:?}): switched {:?}, removed {:?}, discarded incomplete {:?}",
                done.swapped,
                done.removed,
                done.discarded
            );
            Ok(())
        }
        Cmd::DebApps => {
            use agent::deb_apps::{round, status::AppState};
            let env = round::RoundEnv::production(Arc::new(RealRunner))?;
            let results = round::run_once(&env).await;
            if results.iter().any(|r| r.state == AppState::Failed) {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::ProtocolCheck {
            platform,
            descriptor,
            token_cmd,
            remove_cmd,
            dir,
        } => {
            use agent::protocol_check::{run_check, CheckInput};
            let report = run_check(&CheckInput {
                platform,
                descriptor,
                token_cmd,
                remove_cmd,
                dir,
            })
            .await;
            println!("{}", serde_json::to_string(&report)?);
            if !report.ok {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::Run => {
            let shutdown = CancellationToken::new();
            let mut term = signal(SignalKind::terminate())?;
            let mut int = signal(SignalKind::interrupt())?;
            let s = shutdown.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
                s.cancel();
            });
            // 后台任务：恢复密钥托管与 pcrlock（Task 8）；Chrome（Task 9）只回报——更新由 os-chrome.timer 跑
            // `agent chrome`，有没有种子都跑，这里不再更新，免得两个更新者；Flatpak 的装卸与每日更新（4b Task 16）；
            // 共用机磁盘紧张时清 SSO 用户的家目录（4b Task 19）
            let jobs: Vec<Arc<dyn agent::jobs::Job>> = vec![
                Arc::new(agent::luks::LuksJob::new(Arc::new(RealRunner))),
                Arc::new(agent::chrome_sysext::ChromeStatus::new(
                    agent::chrome_sysext::WORK_DIR.into(),
                )),
                // Device status for the login screen and the locked session (offline, no settings, no browser yet).
                Arc::new(agent::status::StatusJob::new(
                    agent::chrome_sysext::ChromeStatus::new(agent::chrome_sysext::WORK_DIR.into()),
                    agent::system::desktop::CHROME_BIN.into(),
                )),
                Arc::new(agent::system::flatpak::FlatpakJob::new(Arc::new(
                    RealRunner,
                ))),
                Arc::new(agent::system::flatpak::FlatpakUpdateJob::new(Arc::new(
                    RealRunner,
                ))),
                Arc::new(agent::homes::HomeCleanupJob::new(Arc::new(RealRunner))),
                // How much disk one person may use
                Arc::new(agent::home_quota::QuotaJob::new(Arc::new(RealRunner))),
                // .deb apps: hands new settings to os-deb-apps.service and starts it, reports its results
                Arc::new(agent::deb_apps::status::DebAppsStatus::new(Arc::new(
                    RealRunner,
                ))),
            ];
            agent::run(cfg, applier, jobs, shutdown).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::level_from_env;
    use log::LevelFilter;

    #[test]
    fn level_from_env_values() {
        assert_eq!(level_from_env(None), LevelFilter::Info);
        assert_eq!(level_from_env(Some("")), LevelFilter::Info);
        assert_eq!(level_from_env(Some("debug")), LevelFilter::Debug);
        assert_eq!(level_from_env(Some("trace")), LevelFilter::Trace);
        assert_eq!(level_from_env(Some("verbose")), LevelFilter::Info);
        assert_eq!(level_from_env(Some("DEBUG")), LevelFilter::Info);
    }
}
