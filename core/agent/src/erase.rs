//! Erase from the sign-in screen (settings design §6.6): `agent erase`, run as root by `os-erase.service`, which
//! `agent support host` starts when the sign-in screen asks (the screen is the only caller; the host checks who asks).
//!
//! - refused on a computer the school's settings lock (`locked` in the login policy), so a lost computer stays
//!   locked; a policy file that is there but unreadable also refuses (it may be a lock);
//! - otherwise the same steps as the remote reset ([`crate::reset`]): the TPM check, `systemd-factory-reset request`,
//!   `systemctl reboot`. The encrypted root is rebuilt at the next boot and the computer is free.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use crate::runner::{Cmd, RealRunner, Runner};
use crate::system::login::LoginPolicy;
use crate::system::SysPaths;
use crate::{reset, safefs};

/// The unit `agent support host` starts (it needs the root's full rights; the host is sandboxed).
pub const UNIT: &str = "os-erase.service";

/// The login policy's lock. No policy file (a free computer, or settings never applied): not locked. A file that
/// cannot be read or parsed: an error, so the erase is refused.
pub fn locked(paths: &SysPaths) -> Result<bool, String> {
    let read = || -> anyhow::Result<Option<Vec<u8>>> {
        let var = match safefs::open_abs_dir(&paths.var_dir, false) {
            Ok(d) => d,
            Err(e) if crate::apply::is_not_found(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let dir = match safefs::open_dir_at(&var, Path::new("login"), false) {
            Ok(d) => d,
            Err(e) if crate::apply::is_not_found(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        safefs::read_at(&dir, "policy.json")
    };
    match read() {
        Ok(None) => Ok(false),
        Ok(Some(b)) => serde_json::from_slice::<LoginPolicy>(&b)
            .map(|p| p.locked)
            .map_err(|e| format!("the login policy cannot be parsed: {e}")),
        Err(e) => Err(format!("the login policy cannot be read: {e:#}")),
    }
}

/// Refuse a locked computer; otherwise request the reset and reboot. Err: why nothing (or not everything) happened.
pub async fn run(
    paths: &SysPaths,
    runner: Arc<dyn Runner>,
    sysfs: PathBuf,
    dev: PathBuf,
) -> Result<(), String> {
    if locked(paths)? {
        return Err("this computer is locked by its school".into());
    }
    reset::tpm_usable(runner.clone(), sysfs, dev.clone()).await?;
    let step = |c: Cmd, what: &'static str| {
        let r = runner.clone();
        async move { reset::run_step(r, c, what).await }
    };
    step(
        Cmd::new(reset::FACTORY_RESET, &["request"]),
        "systemd-factory-reset request",
    )
    .await?;
    step(Cmd::new("systemctl", &["reboot"]), "systemctl reboot").await
}

/// `agent erase`.
pub fn main() -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Error: cannot build the tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let paths = SysPaths::default();
    match rt.block_on(run(
        &paths,
        Arc::new(RealRunner),
        "/sys".into(),
        "/dev".into(),
    )) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("erase: {why}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{FakeRunner, Output};
    use std::fs;

    const REQUEST: &str = "/usr/lib/systemd/systemd-factory-reset request";
    const REBOOT: &str = "systemctl reboot";

    struct Machine {
        _tmp: tempfile::TempDir,
        paths: SysPaths,
        sysfs: PathBuf,
        dev: PathBuf,
    }

    fn machine(policy: Option<&str>) -> Machine {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let paths = SysPaths {
            root: root.to_path_buf(),
            var_dir: root.join("var"),
            public_dir: root.join("public"),
            state_dir: root.join("state"),
        };
        let (sysfs, dev) = (root.join("sys"), root.join("dev"));
        fs::create_dir_all(sysfs.join("class/tpm/tpm0/pcr-sha256")).unwrap();
        fs::create_dir_all(&dev).unwrap();
        fs::write(dev.join("tpmrm0"), "").unwrap();
        if let Some(p) = policy {
            fs::create_dir_all(paths.var_dir.join("login")).unwrap();
            fs::write(paths.var_dir.join("login/policy.json"), p).unwrap();
        }
        Machine {
            _tmp: tmp,
            paths,
            sysfs,
            dev,
        }
    }

    fn runner() -> Arc<FakeRunner> {
        let f = FakeRunner::new();
        f.respond(
            "systemd-analyze has-tpm2",
            Output::fail(
                1,
                "yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n",
            ),
        );
        Arc::new(f)
    }

    async fn go(m: &Machine, r: &Arc<FakeRunner>) -> Result<(), String> {
        run(&m.paths, r.clone(), m.sysfs.clone(), m.dev.clone()).await
    }

    fn requested(r: &FakeRunner) -> bool {
        r.calls().iter().any(|c| c.starts_with(REQUEST))
    }

    #[tokio::test]
    async fn a_locked_computer_refuses_and_runs_nothing() {
        let m = machine(Some(r#"{"methods":["sso"],"locked":true}"#));
        let r = runner();
        let why = go(&m, &r).await.unwrap_err();
        assert!(why.contains("locked"), "{why}");
        assert!(!requested(&r) && !r.calls().iter().any(|c| c.starts_with(REBOOT)));
    }

    #[tokio::test]
    async fn an_unreadable_policy_refuses() {
        let m = machine(Some("{not json"));
        let r = runner();
        assert!(go(&m, &r).await.is_err());
        assert!(!requested(&r));
    }

    #[tokio::test]
    async fn an_unlocked_computer_requests_then_reboots() {
        let m = machine(Some(r#"{"methods":["sso"],"locked":false}"#));
        let r = runner();
        go(&m, &r).await.unwrap();
        let calls = r.calls();
        let at = |p: &str| calls.iter().position(|c| c.starts_with(p)).unwrap();
        assert!(at(REQUEST) < at(REBOOT), "{calls:?}");
    }

    #[tokio::test]
    async fn a_computer_without_a_policy_is_free() {
        let m = machine(None);
        let r = runner();
        go(&m, &r).await.unwrap();
        assert!(requested(&r));
    }

    #[tokio::test]
    async fn no_usable_tpm_refuses_before_the_request() {
        let m = machine(None);
        let r = Arc::new(FakeRunner::new());
        r.respond(
            "systemd-analyze has-tpm2",
            Output::fail(
                1,
                "no\n-firmware\n-driver\n+system\n+subsystem\n+libraries\n",
            ),
        );
        fs::remove_file(m.dev.join("tpmrm0")).unwrap();
        fs::remove_dir_all(m.sysfs.join("class")).unwrap();
        assert!(go(&m, &r).await.unwrap_err().contains("TPM"));
        assert!(!requested(&r));
    }

    #[tokio::test]
    async fn a_failed_request_does_not_reboot() {
        let m = machine(None);
        let r = runner();
        r.respond(REQUEST, Output::fail(1, "Failed to set EFI variable"));
        let why = go(&m, &r).await.unwrap_err();
        assert!(why.contains("Failed to set EFI variable"), "{why}");
        assert!(!r.calls().iter().any(|c| c.starts_with(REBOOT)));
    }
}
