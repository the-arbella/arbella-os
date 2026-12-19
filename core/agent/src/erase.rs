//! Erase from the sign-in screen (settings design §6.6): `agent erase`, run as root by `os-erase.service`, which
//! `agent support host` starts when the sign-in screen asks (the screen is the only caller; the host checks who asks).
//!
//! Every computer may be erased (no lock, owner 2026-12-18): the same steps as the remote reset ([`crate::reset`]): the
//! TPM check, `systemd-factory-reset request`, `systemctl reboot`. The encrypted root is rebuilt at the next boot and
//! the computer is free.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use crate::reset;
use crate::runner::{Cmd, RealRunner, Runner};

/// The unit `agent support host` starts (it needs the root's full rights; the host is sandboxed).
pub const UNIT: &str = "os-erase.service";

/// Requests the reset and reboots. Err: why nothing (or not everything) happened.
pub async fn run(runner: Arc<dyn Runner>, sysfs: PathBuf, dev: PathBuf) -> Result<(), String> {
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
    match rt.block_on(run(Arc::new(RealRunner), "/sys".into(), "/dev".into())) {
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
        sysfs: PathBuf,
        dev: PathBuf,
    }

    fn machine() -> Machine {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (sysfs, dev) = (root.join("sys"), root.join("dev"));
        fs::create_dir_all(sysfs.join("class/tpm/tpm0/pcr-sha256")).unwrap();
        fs::create_dir_all(&dev).unwrap();
        fs::write(dev.join("tpmrm0"), "").unwrap();
        Machine {
            _tmp: tmp,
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
        run(r.clone(), m.sysfs.clone(), m.dev.clone()).await
    }

    fn requested(r: &FakeRunner) -> bool {
        r.calls().iter().any(|c| c.starts_with(REQUEST))
    }

    #[tokio::test]
    async fn requests_then_reboots() {
        let m = machine();
        let r = runner();
        go(&m, &r).await.unwrap();
        let calls = r.calls();
        let at = |p: &str| calls.iter().position(|c| c.starts_with(p)).unwrap();
        assert!(at(REQUEST) < at(REBOOT), "{calls:?}");
    }

    #[tokio::test]
    async fn no_usable_tpm_refuses_before_the_request() {
        let m = machine();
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
        let m = machine();
        let r = runner();
        r.respond(REQUEST, Output::fail(1, "Failed to set EFI variable"));
        let why = go(&m, &r).await.unwrap_err();
        assert!(why.contains("Failed to set EFI variable"), "{why}");
        assert!(!r.calls().iter().any(|c| c.starts_with(REBOOT)));
    }
}
