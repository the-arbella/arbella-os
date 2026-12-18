//! agent 的路径与退避参数；字段都能在测试里指到临时目录。

use std::path::PathBuf;
use std::time::Duration;

/// The cap of the backoff after a failed fetch (spec §6.6), and the status report interval.
pub const FALLBACK_SECS: u64 = 15 * 60;
/// This many days without a successful fetch and the report says `stale` (protocol §4.4); the platform uses the
/// same number.
pub const STALE_WARN_DAYS: i64 = 7;
/// `apply` 脚本没写 `timeout_secs` 时的超时（spec §5.5）。
pub const DEFAULT_SCRIPT_TIMEOUT_SECS: u64 = 300;

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub state_dir: PathBuf,
    pub dmi_dir: PathBuf,
    pub os_release: PathBuf,
    /// 系统根；测试里指向临时目录，生产为 "/"。
    pub root: PathBuf,
    /// The first wait after a failed fetch; doubled per consecutive failure up to `backoff_max`,
    /// each wait multiplied by a factor in [0.8, 1.2] from `jitter` (ruling 59, [`crate::backoff`]).
    pub backoff_start: Duration,
    pub backoff_max: Duration,
    /// The random source of the backoff's factor; tests inject a fixed one.
    pub jitter: crate::backoff::Jitter,
    /// How long to wait before the next fetch after settings were refused (§5.4).
    pub reject_wait: Duration,
    /// 没有别的事件时，至少隔这么久回报一次状态。
    pub report_every: Duration,
}

impl Default for AgentConfig {
    fn default() -> Self {
        AgentConfig {
            state_dir: "/var/lib/arbella-os".into(),
            dmi_dir: "/sys/class/dmi/id".into(),
            os_release: "/etc/os-release".into(),
            root: "/".into(),
            backoff_start: Duration::from_secs(5),
            backoff_max: Duration::from_secs(FALLBACK_SECS),
            jitter: crate::backoff::Jitter::system(),
            reject_wait: Duration::from_secs(60),
            report_every: Duration::from_secs(FALLBACK_SECS),
        }
    }
}
