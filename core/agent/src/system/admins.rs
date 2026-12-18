//! Administrators (Ruling 6): the sign-in names in `[school] admins` are administrators on every computer of the school.
//! The platform writes the list from its roles, so an administrator stays one offline.
//!
//! - sudoers: `/etc/sudoers.d/os-admins` (0440). Written first as `.os-admins.check` in the same directory (the dot keeps
//!   sudo's `@includedir` from reading it); only when `visudo -cf` passes is it renamed into place. A failing check
//!   deletes the temporary file, keeps the old file and reports a failure, so a bad rendering never disables `sudo` on the
//!   whole machine. Known cost (kept on purpose): while the check fails the OLD list is still in force, so a person just
//!   removed can still `sudo` until a rendering passes (polkit is already updated). The input is validated when the
//!   settings are parsed, so `visudo` rejecting it is very unlikely, and the other way round (installing a bad file)
//!   would break `sudo` everywhere.
//! - polkit: `/etc/polkit-1/rules.d/49-os-admins.rules` (0644), `addAdminRule` returns the list. polkitd merges
//!   `/etc/polkit-1/rules.d` and `/usr/share/polkit-1/rules.d`, sorts by file name and uses the first rule that returns a
//!   non-empty list. Ubuntu makes `sudo` and `admin` polkit administrators in
//!   `/usr/share/polkit-1/rules.d/49-ubuntu-admin.rules`; our file name sorts before it (test
//!   `polkit_file_sorts_before_ubuntu_admin`), so once it is written those two groups are no longer polkit
//!   administrators. With an empty list the file is deleted and the distribution's default applies (the two groups are
//!   empty then, see below).
//! - The distribution's administrator groups `sudo` and `admin` (`%sudo` and `%admin` in `/etc/sudoers`): on a managed
//!   computer the only legitimate administrators come through our sudoers and polkit files. Every member except `root`
//!   is removed (somebody ticked "Administrator" in GNOME Settings, or an administrator was `usermod -aG sudo`ed and
//!   later left the list; there is no local back-door administrator). Local users also leave `adm` and `lpadmin` (which
//!   GNOME's administrator account type adds: read the system log, manage printers without a password); system accounts
//!   (such as `syslog`) stay.
//! - The guest is not a local user ([`local_humans`] excludes it) and cannot be in the list (no `@` in its name); if it
//!   was put into any group above, it is removed.
//! - Names are lowercased: `pam-check` compares case-insensitively, sudoers and polkit do not (authd gives lowercase
//!   user names). The settings parser has already refused names that are not valid.
//! - A free computer (no settings) has no administrators from a list: [`free`] deletes both files and empties the groups.
//! - Reports carry no user names: `visudo` and `gpasswd` stderr may contain names, only exit codes are reported.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{bail, Context, Result};
use bundle::{Descriptor, ItemResult};

use super::{failed, ok, Env, Step};
use crate::apply::{is_not_found, ApplyContext};
use crate::runner::{run_ok_redacted, Cmd};
use crate::safefs;

/// The report item's name.
pub const ITEM: &str = "admins";

/// The sudoers drop-in directory (relative to the system root), our file and the temporary file for the check.
pub const SUDOERS_DIR: &str = "etc/sudoers.d";
pub const SUDOERS_FILE: &str = "os-admins";
pub const SUDOERS_CHECK: &str = ".os-admins.check";

/// The polkit rules directory (relative to the system root) and our file.
pub const POLKIT_DIR: &str = "etc/polkit-1/rules.d";
pub const POLKIT_FILE: &str = "49-os-admins.rules";

/// The distribution's administrator groups (GNOME Settings' "Administrator" switch adds `sudo`; `/etc/sudoers` also
/// knows `%admin`).
pub const SUDO_GROUP: &str = "sudo";
pub const ADMIN_GROUPS: &[&str] = &[SUDO_GROUP, "admin"];
/// Groups accountsservice also adds for an "Administrator" account (not root, but not for local users either).
pub const EXTRA_ADMIN_GROUPS: &[&str] = &["adm", "lpadmin"];
/// The rule file that makes `sudo` and `admin` polkit administrators on Ubuntu (`/usr/share/polkit-1/rules.d/`).
pub const UBUNTU_ADMIN_RULE: &str = "49-ubuntu-admin.rules";
/// The guest account (not a local user, never an administrator).
const GUEST: &str = super::login::GUEST_USER;

/// Local users' uid range: `[1000, 60000)` (the same system account boundary as `pam-check`).
const HUMAN_UID_MIN: u32 = 1000;
const HUMAN_UID_END: u32 = 60000;

pub fn step() -> Step {
    Step {
        name: "admins",
        fast: true,
        run,
        free: Some(free),
    }
}

/// Lowercased, de-duplicated and sorted.
pub fn normalize_admins(admins: &[String]) -> Vec<String> {
    admins
        .iter()
        .map(|a| a.to_ascii_lowercase())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// One line `"<name>" ALL=(ALL:ALL) ALL` per account (quoted: the `@` and `.` of a name need no escaping). An empty list
/// gives an empty string (the file is deleted). `admins` takes only the result of [`normalize_admins`].
pub fn render_sudoers(admins: &[String]) -> String {
    if admins.is_empty() {
        return String::new();
    }
    let mut s = String::from("# Generated by agent from the settings; do not edit.\n");
    for a in admins {
        s.push_str(&format!("\"{a}\" ALL=(ALL:ALL) ALL\n"));
    }
    s
}

/// `polkit.addAdminRule(function(action, subject) { return [...]; });`, the list is JSON (names escaped by `serde_json`),
/// one `unix-user:<name>` per account. An empty list gives an empty string.
pub fn render_polkit(admins: &[String]) -> String {
    if admins.is_empty() {
        return String::new();
    }
    let ids: Vec<String> = admins.iter().map(|a| format!("unix-user:{a}")).collect();
    // Serializing a Vec<String> does not fail; if it did, an empty list makes polkit ask the next rule.
    let list = serde_json::to_string(&ids).unwrap_or_else(|_| "[]".into());
    format!(
        "// Generated by agent from the settings; do not edit.\n\
         polkit.addAdminRule(function(action, subject) {{ return {list}; }});\n"
    )
}

/// The local users of `/etc/passwd`: uid in `[1000, 60000)`, not `guest`, no `@` in the name (platform accounts come from
/// authd through NSS and are not in this file; a name with `@` does not count). In file order.
pub fn local_humans(passwd: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in passwd.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        let name = f[0];
        let Ok(uid) = f[2].parse::<u32>() else {
            continue;
        };
        if !portable_name(name)
            || name == GUEST
            || name.contains('@')
            || name.starts_with(['+', '-'])
            || !(HUMAN_UID_MIN..HUMAN_UID_END).contains(&uid)
        {
            continue;
        }
        if !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
    }
    out
}

/// shadow-utils' portable user name: `[a-z_][a-z0-9_.-]*\$?`, at most 32 bytes (a name with a comma or white space must
/// not slip into a comma-joined member list).
fn portable_name(n: &str) -> bool {
    let b = n.as_bytes();
    let body = b.strip_suffix(b"$").unwrap_or(b);
    !body.is_empty()
        && n.len() <= 32
        && (body[0].is_ascii_lowercase() || body[0] == b'_')
        && body.iter().all(|&c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.' | b'-')
        })
}

/// The members of group `name` in `/etc/group`; `None` when there is no such group.
fn group_members(group: &str, name: &str) -> Option<Vec<String>> {
    group.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        (f.len() == 4 && f[0] == name).then(|| {
            f[3].split(',')
                .filter(|m| !m.is_empty())
                .map(str::to_string)
                .collect()
        })
    })
}

fn run(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
    apply_list(env, &normalize_admins(&ctx.settings.school.admins))
}

/// A free computer has no administrators from a list.
fn free(_: &Descriptor, env: &mut Env) -> Vec<ItemResult> {
    apply_list(env, &[])
}

fn apply_list(env: &Env, admins: &[String]) -> Vec<ItemResult> {
    let root = env.paths.root.clone();
    let mut problems = apply_files(env, &root, admins);
    problems.extend(apply_groups(env, &root));
    report(problems)
}

fn apply_files(env: &Env, root: &Path, admins: &[String]) -> Vec<String> {
    let mut problems = Vec::new();
    if let Err(e) = apply_sudoers(env, root, &render_sudoers(admins)) {
        problems.push(format!("sudoers: {e:#}"));
    }
    if let Err(e) = apply_polkit(root, &render_polkit(admins)) {
        problems.push(format!("polkit: {e:#}"));
    }
    problems
}

fn report(problems: Vec<String>) -> Vec<ItemResult> {
    if problems.is_empty() {
        vec![ok(ITEM)]
    } else {
        vec![failed(ITEM, problems.join("; "))]
    }
}

/// Writes sudoers: empty text deletes the file (and a leftover check file); otherwise check file, `visudo -cf`, `renameat`.
fn apply_sudoers(env: &Env, root: &Path, text: &str) -> Result<()> {
    let dir = match safefs::open_dir(root, Path::new(SUDOERS_DIR), !text.is_empty()) {
        Ok(d) => d,
        Err(e) if text.is_empty() && is_not_found(&e) => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("open /{SUDOERS_DIR}")),
    };
    safefs::remove_at(&dir, SUDOERS_CHECK).context("delete the leftover check file")?;
    if text.is_empty() {
        return safefs::remove_at(&dir, SUDOERS_FILE);
    }
    safefs::write_at(&dir, SUDOERS_CHECK, text.as_bytes(), 0o440)
        .with_context(|| format!("write /{SUDOERS_DIR}/{SUDOERS_CHECK}"))?;
    let check = root.join(SUDOERS_DIR).join(SUDOERS_CHECK);
    let out = env
        .runner
        .run(&Cmd::new("visudo", &["-cf", &check.to_string_lossy()]));
    let passed = match &out {
        Ok(o) if o.code == 0 => true,
        Ok(o) => {
            // stderr may contain a name of the list: local log only, not the report.
            log::warn!(
                "visudo -cf failed (exit code {}): {}",
                o.code,
                o.stderr.trim()
            );
            false
        }
        Err(e) => {
            log::warn!("cannot run visudo: {e:#}");
            false
        }
    };
    if !passed {
        let _ = safefs::remove_at(&dir, SUDOERS_CHECK);
        match out {
            Ok(o) => bail!(
                "visudo check failed (exit code {}); not installed, keeping the old file",
                o.code
            ),
            Err(e) => bail!("{e:#}; not installed, keeping the old file"),
        }
    }
    safefs::rename_at(&dir, SUDOERS_CHECK, SUDOERS_FILE)
}

/// Writes the polkit rule: empty text deletes it; otherwise 0644 (polkitd watches the directory and reloads itself).
fn apply_polkit(root: &Path, text: &str) -> Result<()> {
    let dir = match safefs::open_dir(root, Path::new(POLKIT_DIR), !text.is_empty()) {
        Ok(d) => d,
        Err(e) if text.is_empty() && is_not_found(&e) => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("open /{POLKIT_DIR}")),
    };
    if text.is_empty() {
        safefs::remove_at(&dir, POLKIT_FILE)
    } else {
        safefs::write_at(&dir, POLKIT_FILE, text.as_bytes(), 0o644).map(|_| ())
    }
}

/// Removes the members the groups must not have. Returns the problems (without names).
fn apply_groups(env: &Env, root: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let read = |name: &str| -> Result<String> {
        let etc = safefs::open_dir(root, Path::new("etc"), false)?;
        let bytes =
            safefs::read_at(&etc, name)?.with_context(|| format!("/etc/{name} does not exist"))?;
        String::from_utf8(bytes).with_context(|| format!("/etc/{name} is not UTF-8"))
    };
    let (passwd, group) = match (read("passwd"), read("group")) {
        (Ok(p), Ok(g)) => (p, g),
        (Err(e), _) | (_, Err(e)) => {
            problems.push(format!("failed to read users and groups: {e:#}"));
            return problems;
        }
    };
    let humans = local_humans(&passwd);
    let mut failures = 0;
    for (g, drop) in group_removals(&group, &humans) {
        for m in drop {
            if run_ok_redacted(env.runner, Cmd::new("gpasswd", &["-d", &m, g])).is_err() {
                failures += 1;
            }
        }
    }
    if failures > 0 {
        problems.push(format!(
            "{failures} member(s) could not be removed from the administrator group"
        ));
    }
    problems
}

/// The members to remove from each administrator group (a missing group is skipped):
/// - `sudo`, `admin`: everybody but `root`.
/// - `adm`, `lpadmin`: the guest, and the local users (system accounts stay).
fn group_removals(group: &str, humans: &[String]) -> Vec<(&'static str, Vec<String>)> {
    let mut out = Vec::new();
    for &g in ADMIN_GROUPS {
        let Some(members) = group_members(group, g) else {
            continue;
        };
        out.push((g, members.into_iter().filter(|m| m != "root").collect()));
    }
    for &g in EXTRA_ADMIN_GROUPS {
        let Some(members) = group_members(group, g) else {
            continue;
        };
        let drop: Vec<String> = members
            .into_iter()
            .filter(|m| m == GUEST || humans.contains(m))
            .collect();
        out.push((g, drop));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::tests::{paths, tmp_root, with_ctx};
    use super::super::{steps, SysState};
    use super::*;
    use crate::apply::Phase;
    use crate::runner::{FakeRunner, Output};
    use crate::testutil::Fixture;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
        sys:x:999:999::/var/lib/sys:/usr/sbin/nologin\n\
        alice:x:1001:1001:Alice:/home/alice:/bin/bash\n\
        bob:x:1002:1002::/home/bob:/bin/bash\n\
        guest:x:1999:1999:Guest:/home/guest:/bin/bash\n\
        it@x.th:x:1500:1500::/home/it@x.th:/bin/bash\n\
        nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n\
        dyn:x:61000:61000::/:/usr/sbin/nologin\n";

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// A temporary root: `/etc/passwd`, `/etc/group` (the members of `sudo` are given), sudoers.d and rules.d.
    fn root_with(sudo: &str) -> tempfile::TempDir {
        let root = tmp_root();
        let etc = root.path().join("etc");
        fs::create_dir_all(etc.join("sudoers.d")).unwrap();
        fs::create_dir_all(etc.join("polkit-1/rules.d")).unwrap();
        fs::write(etc.join("passwd"), PASSWD).unwrap();
        fs::write(etc.join("group"), format!("root:x:0:\nsudo:x:27:{sudo}\n")).unwrap();
        root
    }

    fn apply_with(root: &Path, runner: &FakeRunner, admins: &[&str]) -> Vec<ItemResult> {
        let p = paths(root);
        let list: Vec<String> = admins.iter().map(|a| format!("\"{a}\"")).collect();
        let fx = Fixture::with_school(&format!("admins = [{}]\n", list.join(", ")), "");
        let mut sys = SysState::default();
        with_ctx(&fx, Phase::Full, |ctx| {
            run(
                ctx,
                &mut Env {
                    paths: &p,
                    runner,
                    sys: &mut sys,
                },
            )
        })
    }

    fn sudoers(root: &Path) -> std::path::PathBuf {
        root.join(SUDOERS_DIR).join(SUDOERS_FILE)
    }

    fn polkit(root: &Path) -> std::path::PathBuf {
        root.join(POLKIT_DIR).join(POLKIT_FILE)
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    /// The JSON list between `return ` and `;` in a polkit rule.
    fn polkit_list(text: &str) -> Vec<String> {
        let start = text.find("return ").unwrap() + "return ".len();
        let end = start + text[start..].find(';').unwrap();
        serde_json::from_str(&text[start..end]).unwrap()
    }

    #[test]
    fn sudoers_quotes_each_admin() {
        let text = render_sudoers(&s(&["a@x.th", "b.c+d@y.th"]));
        let rules: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(
            rules,
            [
                "\"a@x.th\" ALL=(ALL:ALL) ALL",
                "\"b.c+d@y.th\" ALL=(ALL:ALL) ALL"
            ]
        );
        assert_eq!(render_sudoers(&[]), "");
    }

    #[test]
    fn polkit_rule_is_valid_js_list() {
        let text = render_polkit(&s(&["a@x.th", "b%c@y.th"]));
        assert!(text.contains("polkit.addAdminRule(function(action, subject) { return "));
        assert_eq!(
            polkit_list(&text),
            s(&["unix-user:a@x.th", "unix-user:b%c@y.th"])
        );
        assert_eq!(render_polkit(&[]), "");
    }

    #[test]
    fn school_admins_are_written_and_an_empty_list_removes_the_files() {
        let root = root_with("");
        let r = FakeRunner::new();
        assert_eq!(apply_with(root.path(), &r, &["it@x.th"]), vec![ok(ITEM)]);
        assert_eq!(mode(&sudoers(root.path())), 0o440);
        assert_eq!(mode(&polkit(root.path())), 0o644);
        assert_eq!(apply_with(root.path(), &r, &[]), vec![ok(ITEM)]);
        assert!(!sudoers(root.path()).exists());
        assert!(!polkit(root.path()).exists());
        assert!(!root.path().join(SUDOERS_DIR).join(SUDOERS_CHECK).exists());
        // No directories and an empty list: nothing to do, which is a success too.
        let bare = tmp_root();
        fs::create_dir_all(bare.path().join("etc")).unwrap();
        fs::write(bare.path().join("etc/passwd"), PASSWD).unwrap();
        fs::write(bare.path().join("etc/group"), "sudo:x:27:\n").unwrap();
        assert_eq!(apply_with(bare.path(), &r, &[]), vec![ok(ITEM)]);
    }

    #[test]
    fn free_computer_has_no_administrators() {
        let root = root_with("alice");
        let r = FakeRunner::new();
        apply_with(root.path(), &r, &["it@x.th"]);
        assert!(sudoers(root.path()).exists());
        let p = paths(root.path());
        let mut sys = SysState::default();
        let out = free(
            &crate::testutil::descriptor(),
            &mut Env {
                paths: &p,
                runner: &r,
                sys: &mut sys,
            },
        );
        assert_eq!(out, vec![ok(ITEM)]);
        assert!(!sudoers(root.path()).exists());
        assert!(!polkit(root.path()).exists());
        assert!(step().free.is_some());
    }

    #[test]
    fn sudoers_checked_by_visudo_before_rename() {
        let root = root_with("");
        let r = FakeRunner::new();
        apply_with(root.path(), &r, &["it@x.th"]);
        let check = root.path().join(SUDOERS_DIR).join(SUDOERS_CHECK);
        assert!(r
            .calls()
            .contains(&format!("visudo -cf {}", check.display())));
        assert!(!check.exists());
    }

    #[test]
    fn invalid_sudoers_is_not_installed() {
        let root = root_with("");
        fs::write(sudoers(root.path()), "\"old@x.th\" ALL=(ALL:ALL) ALL\n").unwrap();
        let r = FakeRunner::new();
        r.respond("visudo", Output::fail(1, "parse error near \"it@x.th\""));
        let out = apply_with(root.path(), &r, &["it@x.th"]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].item, ITEM);
        assert!(!out[0].ok);
        let d = out[0].detail.as_deref().unwrap();
        assert!(d.contains("visudo"), "{d}");
        assert!(
            !d.contains("it@x.th"),
            "the report must not hold a name: {d}"
        );
        assert_eq!(
            fs::read_to_string(sudoers(root.path())).unwrap(),
            "\"old@x.th\" ALL=(ALL:ALL) ALL\n"
        );
        let names: Vec<String> = fs::read_dir(root.path().join(SUDOERS_DIR))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, [SUDOERS_FILE], "no .check leftover");
        // polkit is written as usual.
        assert!(polkit(root.path()).exists());
    }

    #[test]
    fn local_humans_excludes_system_guest_and_sso() {
        assert_eq!(local_humans(PASSWD), s(&["alice", "bob"]));
        assert_eq!(local_humans(""), Vec::<String>::new());
        assert_eq!(
            local_humans("x:x:abc:1::/:/bin/sh\nshort:x:1000\n"),
            Vec::<String>::new()
        );
    }

    /// Everybody but root leaves `sudo` and `admin`: a person ticked in GNOME Settings, a platform account that was
    /// `usermod -aG sudo`ed, a system account, the guest.
    fn removals(sudo: &str, admin: Option<&str>) -> Vec<String> {
        let root = root_with(sudo);
        if let Some(a) = admin {
            let g = fs::read_to_string(root.path().join("etc/group")).unwrap();
            fs::write(
                root.path().join("etc/group"),
                format!("{g}admin:x:117:{a}\n"),
            )
            .unwrap();
        }
        let r = FakeRunner::new();
        apply_with(root.path(), &r, &["it@x.th"]);
        r.calls()
            .into_iter()
            .filter(|c| c.starts_with("gpasswd -d"))
            .collect()
    }

    #[test]
    fn everybody_but_root_leaves_the_distribution_admin_groups() {
        assert_eq!(
            removals("root,old@x.th,sys,alice,guest", Some("it@x.th,bob")),
            [
                "gpasswd -d old@x.th sudo",
                "gpasswd -d sys sudo",
                "gpasswd -d alice sudo",
                "gpasswd -d guest sudo",
                "gpasswd -d it@x.th admin",
                "gpasswd -d bob admin"
            ]
        );
        // No `admin` group: only `sudo` is handled.
        assert_eq!(removals("old@x.th", None), ["gpasswd -d old@x.th sudo"]);
    }

    #[test]
    fn local_humans_leave_adm_and_lpadmin() {
        let root = root_with("");
        let g = fs::read_to_string(root.path().join("etc/group")).unwrap();
        fs::write(
            root.path().join("etc/group"),
            format!("{g}adm:x:4:syslog,alice,guest\nlpadmin:x:104:bob\n"),
        )
        .unwrap();
        let r = FakeRunner::new();
        apply_with(root.path(), &r, &[]);
        let dels: Vec<String> = r
            .calls()
            .into_iter()
            .filter(|c| c.starts_with("gpasswd -d"))
            .collect();
        assert_eq!(
            dels,
            [
                "gpasswd -d alice adm",
                "gpasswd -d guest adm",
                "gpasswd -d bob lpadmin"
            ]
        );
    }

    /// A passwd line whose name has a comma would be split into two members of a comma-joined list.
    #[test]
    fn odd_passwd_names_are_not_local_humans() {
        let passwd = "x,guest:x:1003:1003::/:/bin/sh\nUpper:x:1004:1::/:/bin/sh\nsp ace:x:1005:1::/:/bin/sh\n\
                      1abc:x:1006:1::/:/bin/sh\nok_1.a-b:x:1007:1::/:/bin/sh\nmach$:x:1008:1::/:/bin/sh\n";
        assert_eq!(local_humans(passwd), s(&["ok_1.a-b", "mach$"]));
    }

    /// polkit merges both directories by file name: our administrator rule must come before the one that makes
    /// sudo/admin administrators on Ubuntu.
    #[test]
    fn polkit_file_sorts_before_ubuntu_admin() {
        assert!(POLKIT_FILE < UBUNTU_ADMIN_RULE);
        assert!(POLKIT_FILE < "50-default.rules");
    }

    #[test]
    fn gpasswd_failure_is_reported_without_names() {
        let root = root_with("alice");
        let r = FakeRunner::new();
        r.respond(
            "gpasswd -d",
            Output::fail(3, "gpasswd: user 'alice' is not a member"),
        );
        let out = apply_with(root.path(), &r, &[]);
        assert!(!out[0].ok);
        let d = out[0].detail.as_deref().unwrap();
        assert!(!d.contains("alice"), "{d}");
        assert!(
            d.contains("1 member(s) could not be removed from the administrator group"),
            "{d}"
        );
    }

    #[test]
    fn admins_are_lowercased_and_deduplicated() {
        assert_eq!(
            normalize_admins(&s(&["IT@School.ac.th", "it@school.ac.th"])),
            s(&["it@school.ac.th"])
        );
        let root = root_with("");
        let r = FakeRunner::new();
        apply_with(root.path(), &r, &["IT@School.ac.th"]);
        let su = fs::read_to_string(sudoers(root.path())).unwrap();
        assert!(su.contains("\"it@school.ac.th\" ALL=(ALL:ALL) ALL"), "{su}");
        assert!(!su.contains("IT@"));
        let pk = fs::read_to_string(polkit(root.path())).unwrap();
        assert_eq!(polkit_list(&pk), s(&["unix-user:it@school.ac.th"]));
    }

    #[test]
    fn admins_is_a_fast_step_after_guest() {
        let all = steps();
        let names: Vec<&str> = all.iter().map(|s| s.name).collect();
        let i = names.iter().position(|n| *n == "admins").unwrap();
        assert!(all[i].fast);
        assert!(i > names.iter().position(|n| *n == "guest").unwrap());
        assert!(super::super::WRITE_ROOTS.contains(&"/etc/sudoers.d"));
        assert!(super::super::WRITE_ROOTS.contains(&"/etc/polkit-1/rules.d"));
    }
}
