//! Who is signed in: `loginctl list-users`, parsed. Used by the home tidy (who is using a home, who lingers), the
//! login queue (which sessions get a notice) and the home cleanup.

use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Deserialize;

use super::login;
use crate::runner::{run_ok, Cmd, Runner};

/// The timeout of `loginctl`, `systemctl` and `getent` calls about sessions.
pub const LOGIN_CMD_TIMEOUT: Duration = Duration::from_secs(10);

/// One row of `loginctl list-users --json=short` (only the columns used; a column older versions lack defaults).
#[derive(Deserialize)]
pub(crate) struct LoginUser {
    pub(crate) uid: u32,
    pub(crate) user: String,
    #[serde(default)]
    pub(crate) linger: bool,
    #[serde(default)]
    pub(crate) state: String,
}

/// Parses `loginctl list-users --no-legend --json=short`; empty output is no users.
pub(crate) fn parse_users(json: &str) -> Result<Vec<LoginUser>> {
    if json.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(json).context("parse the output of loginctl list-users")
}

/// Whether this is a person: a name with `@` (an SSO account) whatever its uid (as `login::decide`: if authd's uid
/// range is ever set above 60000, school accounts must not drop out), otherwise a uid in 1000-59999
/// (`!login::is_system_uid`; the guest, 1999, is in). root (uid 0) is never a person.
pub(crate) fn is_person(u: &LoginUser) -> bool {
    u.uid != 0 && (u.user.contains('@') || !login::is_system_uid(u.uid))
}

/// The uids of the people signed in. `loginctl_users` is the output of `loginctl list-users --no-legend --json=short`.
/// root, GDM's `gdm` and the dynamic `gdm-greeter*` and other system accounts are not people. Output that cannot be
/// parsed is an error, not "nobody".
pub fn person_uids(loginctl_users: &str) -> Result<Vec<u32>> {
    Ok(parse_users(loginctl_users)?
        .iter()
        .filter(|u| is_person(u))
        .map(|u| u.uid)
        .collect())
}

/// Every uid in `loginctl list-users --no-legend --json=short`, whoever it is (the home cleanup asks "in use?").
/// Output that cannot be parsed is an error.
pub fn logged_in_uids(loginctl_users: &str) -> Result<BTreeSet<u32>> {
    Ok(parse_users(loginctl_users)?.iter().map(|u| u.uid).collect())
}

fn login_cmd(program: &str, args: &[&str]) -> Cmd {
    Cmd::new(program, args).timeout(LOGIN_CMD_TIMEOUT)
}

/// The output of `loginctl list-users --no-legend --json=short` as it is.
pub(crate) fn list_users(runner: &dyn Runner) -> Result<String> {
    run_ok(
        runner,
        // JSON is chosen by `--json=`; `--output=json` is the log output format and list-users still prints a table
        // (measured on systemd 259).
        login_cmd("loginctl", &["list-users", "--no-legend", "--json=short"]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kiosk_and_guest_accounts_are_people() {
        let json = r#"[
            {"uid":120,"user":"gdm","linger":false,"state":"online"},
            {"uid":1900,"user":"kiosk-nwea","linger":false,"state":"active"},
            {"uid":1989,"user":"kiosk-zz","linger":false,"state":"online"},
            {"uid":1999,"user":"guest","linger":false,"state":"online"}
        ]"#;
        assert_eq!(person_uids(json).unwrap(), vec![1900, 1989, 1999]);
    }

    #[test]
    fn greeter_root_and_system_uids_are_not_people() {
        let json = r#"[
            {"uid":0,"user":"root","linger":false,"state":"online"},
            {"uid":120,"user":"gdm","linger":false,"state":"online"},
            {"uid":60578,"user":"gdm-greeter","linger":false,"state":"active"},
            {"uid":1001,"user":"student","linger":false,"state":"active"},
            {"uid":65534,"user":"nobody","linger":false,"state":"online"}
        ]"#;
        assert_eq!(person_uids(json).unwrap(), vec![1001]);
        assert_eq!(person_uids("").unwrap(), Vec::<u32>::new());
        assert_eq!(person_uids("[]").unwrap(), Vec::<u32>::new());
        // Output that cannot be parsed is an error, not "nobody".
        assert!(person_uids("not json").is_err());
    }

    /// Every uid of `loginctl list-users` (root and gdm count as "in use"); output that cannot be parsed is an error.
    #[test]
    fn logged_in_uids_lists_everyone() {
        let json = r#"[{"uid":0,"user":"root"},{"uid":10001,"user":"s@school.ac.th"},{"uid":120,"user":"gdm"}]"#;
        assert_eq!(
            logged_in_uids(json).unwrap(),
            BTreeSet::from([0, 120, 10001])
        );
        assert!(logged_in_uids("").unwrap().is_empty());
        assert!(logged_in_uids("UID USER").is_err());
    }

    /// SSO accounts (a name with @) are people whatever their uid, as in pam-check's `decide`; names without @ go by
    /// the uid range; root never.
    #[test]
    fn sso_accounts_are_people_regardless_of_uid() {
        let json = r#"[
            {"uid":1000000123,"user":"student2@school.ac.th","linger":false,"state":"active"},
            {"uid":70000,"user":"s3@school.ac.th","linger":true,"state":"lingering"},
            {"uid":70002,"user":"gdm-greeter-2","linger":false,"state":"active"},
            {"uid":0,"user":"root@x","linger":false,"state":"online"}
        ]"#;
        assert_eq!(person_uids(json).unwrap(), vec![1000000123, 70000]);
    }

    /// The exact output of `--json=short` on systemd 259 (26.04); `--output=json` prints a table, which must be an error.
    #[test]
    fn real_loginctl_output() {
        let json = "[{\"uid\":1000,\"user\":\"student\",\"linger\":false,\"state\":\"active\"}]\n";
        assert_eq!(person_uids(json).unwrap(), vec![1000]);
        assert!(parse_users("1000 student no active\n").is_err());
    }

    #[test]
    fn login_commands_have_short_timeout() {
        assert_eq!(login_cmd("loginctl", &["x"]).timeout, LOGIN_CMD_TIMEOUT);
        assert!(LOGIN_CMD_TIMEOUT <= Duration::from_secs(10));
    }
}
