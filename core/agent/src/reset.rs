//! Factory reset (MQTT push spec §6.3): the steps the inbox's `factory-reset` command runs
//! ([`crate::inbox`] owns the order, the acks and the de-duplication).
//!
//! - [`precheck`]: `tpm::probe` is `Usable` (without a usable TPM repart cannot create the new data partition after
//!   deleting the old one). Nothing else is checked or recorded: the new system does not report `done` (the reset
//!   wipes the device credential with the encrypted root).
//! - [`request`]: `systemd-factory-reset request` (sets the `FactoryResetRequest` EFI variable;
//!   the initrd's confirmation unit only looks at the kernel command line, it does not ask).
//! - [`reboot`]: `systemctl reboot`.
//!
//! The old bundle path (`[[device]].reset`, `reset-done`, `requested_at`) is gone: the server
//! stops handing a command out once the machine acked it `running`.

use std::path::PathBuf;
use std::sync::Arc;

use crate::runner::{Cmd, Runner};
use crate::tpm::{self, ProbeEnv, TpmVerdict};

/// Report item name.
pub const ITEM: &str = "reset";
/// The start of the report detail while a factory reset is under way.
pub const RESETTING: &str = "factory resetting";
/// Sets the `FactoryResetRequest` EFI variable (systemd 258 and later).
pub const FACTORY_RESET: &str = "/usr/lib/systemd/systemd-factory-reset";

pub struct ResetCtx {
    pub runner: Arc<dyn Runner>,
    /// `/sys` and `/dev` for the TPM probe.
    pub sysfs: PathBuf,
    pub dev: PathBuf,
}

/// The preconditions (see the module docs). Err: why not, for the `failed` ack.
pub async fn precheck(cx: &ResetCtx) -> Result<(), String> {
    tpm_usable(cx.runner.clone(), cx.sysfs.clone(), cx.dev.clone()).await
}

/// The TPM is usable: without one repart cannot create the new data partition after deleting the old one.
/// Shared by the remote reset ([`precheck`]) and the local erase ([`crate::erase`]).
pub async fn tpm_usable(
    runner: Arc<dyn Runner>,
    sysfs: PathBuf,
    dev: PathBuf,
) -> Result<(), String> {
    match probe_tpm(runner, sysfs, dev).await {
        TpmVerdict::Usable => Ok(()),
        TpmVerdict::Unusable(u) => Err(format!(
            "the TPM is unusable ({}), no new data partition could be created after the reset",
            u.text()
        )),
        TpmVerdict::Undecided(why) => Err(format!(
            "could not tell whether the TPM is usable ({why}), a new data partition might not be created after the reset"
        )),
    }
}

/// `systemd-factory-reset request`. Err: what failed, for the `failed` ack.
pub async fn request(cx: &ResetCtx) -> Result<(), String> {
    step(
        cx,
        Cmd::new(FACTORY_RESET, &["request"]),
        "systemd-factory-reset request",
    )
    .await
}

/// `systemctl reboot`. Err: what failed, for the `failed` ack.
pub async fn reboot(cx: &ResetCtx) -> Result<(), String> {
    step(cx, Cmd::new("systemctl", &["reboot"]), "systemctl reboot").await
}

async fn step(cx: &ResetCtx, c: Cmd, what: &str) -> Result<(), String> {
    run_step(cx.runner.clone(), c, what).await
}

/// One command of the reset, off the async thread. Err: what failed.
pub async fn run_step(r: Arc<dyn Runner>, c: Cmd, what: &str) -> Result<(), String> {
    let out = tokio::task::spawn_blocking(move || r.run(&c))
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
        .and_then(|r| r);
    match out {
        Ok(o) if o.code == 0 => Ok(()),
        Ok(o) => Err(format!(
            "{what} failed (exit code {}): {}",
            o.code,
            crate::runner::last_lines(&o.stderr, 3)
        )),
        Err(e) => Err(format!("{what} could not be run: {e:#}")),
    }
}

/// `tpm::probe` is synchronous and may take over 30 s: run it on a blocking thread.
async fn probe_tpm(runner: Arc<dyn Runner>, sysfs: PathBuf, dev: PathBuf) -> TpmVerdict {
    tokio::task::spawn_blocking(move || {
        tpm::probe(&ProbeEnv {
            runner: runner.as_ref(),
            sysfs: &sysfs,
            dev: &dev,
            sleep: &std::thread::sleep,
        })
    })
    .await
    .unwrap_or_else(|e| TpmVerdict::Undecided(format!("the probe panicked: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{FakeRunner, Output};
    use std::fs;

    struct Box_ {
        _tmp: tempfile::TempDir,
        sysfs: PathBuf,
        dev: PathBuf,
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

    fn fake(tpm: bool) -> Arc<FakeRunner> {
        let f = FakeRunner::new();
        let has = if tpm {
            "yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n"
        } else {
            "no\n-firmware\n-driver\n+system\n+subsystem\n+libraries\n"
        };
        f.respond("systemd-analyze has-tpm2", Output::fail(1, has));
        Arc::new(f)
    }

    fn cx(m: &Box_, runner: Arc<FakeRunner>) -> ResetCtx {
        ResetCtx {
            runner,
            sysfs: m.sysfs.clone(),
            dev: m.dev.clone(),
        }
    }

    #[tokio::test]
    async fn precheck_passes_with_a_usable_tpm() {
        let m = machine(true);
        assert!(precheck(&cx(&m, fake(true))).await.is_ok());
    }

    #[tokio::test]
    async fn precheck_refuses_without_usable_tpm() {
        let m = machine(false);
        let why = precheck(&cx(&m, fake(false))).await.unwrap_err();
        assert!(why.contains("TPM"), "{why}");
    }

    #[tokio::test]
    async fn request_failure_names_the_step() {
        let m = machine(true);
        let f = fake(true);
        f.respond(
            "/usr/lib/systemd/systemd-factory-reset request",
            Output::fail(1, "Failed to set EFI variable"),
        );
        let why = request(&cx(&m, f.clone())).await.unwrap_err();
        assert!(why.contains("systemd-factory-reset request"), "{why}");
        assert!(why.contains("Failed to set EFI variable"), "{why}");
        assert!(reboot(&cx(&m, f)).await.is_ok());
    }
}
