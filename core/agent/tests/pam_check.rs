//! `agent pam-check`'s exit codes and output: runs the built binary with the hidden `--policy` argument pointing into a
//! temporary directory.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_agent");

struct Dirs {
    _tmp: tempfile::TempDir,
    policy: PathBuf,
}

fn dirs() -> Dirs {
    let tmp = tempfile::tempdir().unwrap();
    let login = tmp.path().join("system/login");
    fs::create_dir_all(&login).unwrap();
    Dirs {
        policy: login.join("policy.json"),
        _tmp: tmp,
    }
}

fn pam_check(d: &Dirs, env: &[(&str, &str)], extra: &[&str]) -> Output {
    let mut c = Command::new(BIN);
    c.env_clear()
        .arg("pam-check")
        .arg("--policy")
        .arg(&d.policy)
        .args(extra);
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn login(d: &Dirs, user: &str) -> Output {
    pam_check(
        d,
        &[("PAM_USER", user), ("PAM_SERVICE", "gdm-password")],
        &[],
    )
}

fn assert_allowed(o: &Output) {
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(o.stdout.is_empty(), "{o:?}");
}

fn assert_denied(o: &Output) -> String {
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!err.contains("panicked"), "{err}");
    String::from_utf8(o.stdout.clone()).unwrap()
}

#[test]
fn pam_check_exit_codes() {
    // No policy file: nobody but system accounts gets in.
    let d = dirs();
    assert!(assert_denied(&login(&d, "alice@school.example")).contains("login settings"));
    assert_allowed(&pam_check(
        &d,
        &[
            ("PAM_USER", "gdm-greeter-2"),
            ("PAM_SERVICE", "gdm-launch-environment"),
        ],
        &[],
    ));

    // A free computer: school accounts and the guest; no local account; the guest only from GDM.
    let free = r#"{"admin_users":[],"locked":false,"from_bundle":false,"kiosk_users":[],"user_layer":false}"#;
    fs::write(&d.policy, free).unwrap();
    assert_allowed(&login(&d, "alice@school.example"));
    assert_allowed(&login(&d, "guest"));
    assert!(assert_denied(&login(&d, "alice")).contains("Local accounts"));
    let o = pam_check(&d, &[("PAM_USER", "guest"), ("PAM_SERVICE", "login")], &[]);
    assert!(assert_denied(&o).contains("Guest"));

    // Locked: only administrators.
    let policy =
        r#"{"admin_users":["boss@school.example"],"locked":true,"lock_message":"Return to IT"}"#;
    fs::write(&d.policy, policy).unwrap();
    assert_allowed(&login(&d, "Boss@School.example"));
    assert!(assert_denied(&login(&d, "alice@school.example")).contains("locked"));
    assert!(assert_denied(&login(&d, "guest")).contains("locked"));
    // Services that are not a sign-in pass.
    assert_allowed(&pam_check(
        &d,
        &[("PAM_USER", "alice"), ("PAM_SERVICE", "cron")],
        &[],
    ));

    // A damaged policy file counts as none.
    fs::write(&d.policy, b"{garbage").unwrap();
    assert!(assert_denied(&login(&d, "alice@school.example")).contains("login settings"));

    // No PAM_USER, an invalid name, an unknown argument: denied.
    fs::write(&d.policy, free).unwrap();
    assert_denied(&pam_check(&d, &[("PAM_SERVICE", "gdm-password")], &[]));
    for bad in ["", "-x", "--help", "a\nb", "a\tb"] {
        assert_denied(&login(&d, bad));
    }
    for extra in [
        &["--allow-all"][..],
        &["--seed-dir", "/tmp"],
        &["--state-dir", "/tmp"],
    ] {
        let o = pam_check(
            &d,
            &[
                ("PAM_USER", "alice@school.example"),
                ("PAM_SERVICE", "gdm-password"),
            ],
            extra,
        );
        let why = assert_denied(&o);
        assert!(why.contains("bad arguments"), "{extra:?}: {why}");
    }
}

/// A policy that cannot be read: denied, exit 1, no panic.
#[test]
fn pam_check_unreadable_policy_denies() {
    let d = dirs();
    fs::create_dir(&d.policy).unwrap();
    let login_dir = d.policy.parent().unwrap().to_path_buf();
    fs::set_permissions(&login_dir, fs::Permissions::from_mode(0o000)).unwrap();
    let o = login(&d, "alice@school.example");
    fs::set_permissions(&login_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let why = assert_denied(&o);
    assert!(why.contains("login settings"), "{why}");
}

/// The other subcommands still go through clap and the tokio runtime.
#[test]
fn other_subcommands_still_parse() {
    let o = Command::new(BIN).arg("--version").output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(String::from_utf8_lossy(&o.stdout).contains("agent"));
    let o = Command::new(BIN)
        .arg("no-such-subcommand")
        .output()
        .unwrap();
    assert_ne!(o.status.code(), Some(0));
    assert!(!Path::new(BIN).as_os_str().is_empty());
}

/// Locked exam apps through the built binary: the list is in the policy file, they enter only from GDM; an unlisted
/// `kiosk-` name is denied.
#[test]
fn pam_check_kiosk_accounts() {
    let d = dirs();
    let gdm =
        |user: &str, svc: &str| pam_check(&d, &[("PAM_USER", user), ("PAM_SERVICE", svc)], &[]);
    let policy = r#"{"locked":false,"kiosk_users":[{"user":"kiosk-nwea","name":"NWEA MAP"}]}"#;
    fs::write(&d.policy, policy).unwrap();
    assert_allowed(&gdm("kiosk-nwea", "gdm-password"));
    assert_allowed(&gdm("kiosk-nwea", "gdm-authd"));
    assert_allowed(&gdm("kiosk-nwea", "systemd-user"));
    for svc in ["login", "sshd", "su", "cron", "atd"] {
        assert!(
            assert_denied(&gdm("kiosk-nwea", svc)).contains("sign-in screen"),
            "{svc}"
        );
    }
    assert!(assert_denied(&gdm("kiosk-old", "gdm-password")).contains("no longer set up"));
    // No policy: denied.
    fs::write(&d.policy, b"{garbage").unwrap();
    assert_denied(&gdm("kiosk-nwea", "gdm-password"));
    let locked = r#"{"locked":true,"kiosk_users":[{"user":"kiosk-nwea","name":"NWEA MAP"}]}"#;
    fs::write(&d.policy, locked).unwrap();
    assert!(assert_denied(&gdm("kiosk-nwea", "gdm-password")).contains("locked"));
}

/// A school account whose name starts with `kiosk-` is no exam app: an administrator passes the lock, others follow the
/// rules for school accounts.
#[test]
fn pam_check_kiosk_prefixed_school_account() {
    let d = dirs();
    let policy = r#"{"locked":true,"admin_users":["kiosk-it@school.example"],
        "kiosk_users":[{"user":"kiosk-nwea","name":"NWEA MAP"}]}"#;
    fs::write(&d.policy, policy).unwrap();
    assert_allowed(&login(&d, "kiosk-it@school.example"));
    fs::write(&d.policy, r#"{"locked":false}"#).unwrap();
    assert_allowed(&login(&d, "kiosk-x@school.example"));
    assert!(assert_denied(&login(&d, "kiosk-x")).contains("no longer set up"));
}

/// `--version` names the source commit (`unknown` in a build without ARBELLA_OS_SOURCE_COMMIT).
#[test]
fn version_names_the_source_commit() {
    let o = Command::new(BIN).arg("--version").output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert_eq!(
        String::from_utf8(o.stdout).unwrap(),
        format!(
            "agent {} (source {})\n",
            env!("CARGO_PKG_VERSION"),
            bundle::source::SOURCE_COMMIT
        )
    );
}
