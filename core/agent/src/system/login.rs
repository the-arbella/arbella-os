//! Who may sign in on this computer (settings design 2026-12-18 §6.2, §6.3).
//!
//! - Only two kinds of people sign in: school members through the platform (accounts whose name contains `@`) and the
//!   guest (always on). A local account is denied; locked exam apps (`kiosk-<id>`)
//!   open only from the sign-in screen.
//! - The decision is made in PAM's account stage: `account requisite pam_exec.so quiet stdout
//!   /usr/lib/arbella-os/agent pam-check` comes first in `common-account`, so GDM's services, tty `login`, `sshd` and
//!   `su` all pass through it. [`pam_check_main`] reads [`POLICY_PATH`] and hands it to the pure function [`decide`].
//!   Without a readable policy file nobody but the greeter and system accounts gets in (fail closed).
//! - The policy file is written by the `login` step with [`write_policy`]:
//!   [`policy_from_settings`] on a joined computer, [`free_policy`] on a free one.
//! - The authd OIDC broker gets the platform's issuer and client id from the image's descriptor, in a drop-in
//!   ([`render_broker_conf`]), and its registration (`/etc/authd/brokers.d/oidc.conf`, copied from [`BROKER_DECL_SRC`]),
//!   on free and joined computers alike. The computer's state for the broker (patch 0007) is [`EXPECTED_ORG_FILE`]
//!   beside `broker.conf`: the joined school's id ([`write_expected_org`]); no file on a free computer. A missing file
//!   means free to the broker, so a joined computer that cannot write it turns school sign-in off (no drop-in, no
//!   registration) instead of leaving the broker to admit any school.
//! - The sign-in card (image: `os-login-browser.service`) runs Chrome with a policy of its own,
//!   [`render_login_browser_policy`]: any `https` page except what the guest's own `URLBlocklist` blocks, or only the
//!   issuer when that list blocks everything.
//! - `pam-check` never panics; every read error counts as "nothing" and falls towards a denial (the module-level deny
//!   guards unwrap / expect / panic).

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bundle::settings::{user_effective, DeviceView, Person, ShowOn};
use bundle::{Descriptor, ItemResult};
use serde::{Deserialize, Serialize};

use super::{failed, ok, public_dir, var_dir, Env, Step, SysPaths};
use crate::apply::{is_not_found, ApplyContext};
use crate::runner::{run_ok, Cmd};
use crate::safefs;

/// The report item.
pub const ITEM: &str = "login";

/// The policy file (0644: PAM reads it as root, it holds no secret; its parent `/var/lib/os-system` is 0700).
pub const POLICY_PATH: &str = "/var/lib/os-system/login/policy.json";
/// [`POLICY_PATH`]'s directory and file name under `SysPaths::var_dir`.
const POLICY_SUBDIR: &str = "login";
const POLICY_FILE: &str = "policy.json";

/// The authd OIDC broker's drop-in directory (relative to the system root) and our file in it (0600, the directory
/// 0700).
pub const BROKER_DIR: &str = "etc/authd/oidc/broker.conf.d";
pub const BROKER_FILE: &str = "10-arbella-os.conf";
/// The directory of `broker.conf`, relative to the system root: [`EXPECTED_ORG_FILE`] sits in it, outside
/// `broker.conf.d/` (a broker without patch 0007 would refuse to start on an unknown key).
pub const ORG_DIR: &str = "etc/authd/oidc";
/// The broker's expected-organisation file (patch 0007): one lowercase UUID line, the joined school's id, plus `#`
/// comments. Absent: the computer is free. The patched broker reads it at the start of every authentication.
pub const EXPECTED_ORG_FILE: &str = "os-expected-org";

/// The broker registration that ships in the image (not active there), relative to the system root.
pub const BROKER_DECL_SRC: &str = "usr/lib/arbella-os/authd/oidc-broker.conf";
/// Where authd reads broker registrations (relative to the system root; a real directory, see etc-policy.conf).
pub const BROKER_DECL_DIR: &str = "etc/authd/brokers.d";
pub const BROKER_DECL_FILE: &str = "oidc.conf";

/// Where the sign-in card's Chrome policy lives, under [`SysPaths::public_dir`] (the greeter's browser reads it; it holds
/// only the issuer's host and the guest's blocklist). The image's unit binds the directory over
/// `/etc/opt/chrome/policies/managed`.
pub const LOGIN_BROWSER_DIR: &str = "login-browser/policies";
pub const LOGIN_BROWSER_FILE: &str = "os-login.json";
/// The broker's redirect (`0003-authorization-code-on-greeter.patch`, `authCodeRedirect`) as a URL-filter entry.
pub const LOGIN_REDIRECT_FILTER: &str = "127.0.0.1:48123/callback";

/// What runs after the broker's configuration changed. The broker (`authd-oidc.service`) is D-Bus activated, reads its
/// configuration at start and then stays up, so restarting authd alone does not change what it read; both get
/// `try-restart`: one that is not running is not started, and reads the new configuration when next activated.
pub const RESTART_AUTHD: &[&str] = &["try-restart", "authd-oidc.service", "authd.service"];

/// These PAM services are not a sign-in and pass: scheduled jobs, the user's systemd manager, sudo, polkit, and GDM's own
/// login screen (`gdm-launch-environment`, user `gdm` or the dynamic `gdm-greeter*`; blocking it leaves no login
/// screen).
pub const PASSTHROUGH_SERVICES: &[&str] = &[
    "cron",
    "systemd-user",
    "sudo",
    "sudo-i",
    "polkit-1",
    "gdm-launch-environment",
];

/// The only services a guest (and a locked exam app's account) signs in from: GDM's login screen. With authd installed
/// GDM uses `gdm-authd` for everyone in its user list; `gdm-password` is the one without authd. Both have `pam-session`
/// first in their session stack (the guest's tmpfs check); tty `login`, `sshd` and `su` are not among them.
pub const GUEST_SERVICES: &[&str] = &["gdm-password", "gdm-authd"];

/// A guest is always denied on these services, even though they are in [`PASSTHROUGH_SERVICES`].
pub const GUEST_DENIED_SCHEDULERS: &[&str] = &["cron", "atd"];

/// The guest's account name.
pub const GUEST_USER: &str = "guest";

/// The prefix of a locked exam app's account (`kiosk-<id>`, as `bundle::kiosk::account_name`). Reserved for them.
pub const KIOSK_PREFIX: &str = "kiosk-";

/// The most `pam-check` reads of the policy file and of `getent`'s output; a larger policy file counts as none.
pub const MAX_POLICY_BYTES: usize = 1024 * 1024;
const MAX_READ: u64 = MAX_POLICY_BYTES as u64;

/// `getent`'s absolute path: pam_exec's environment may have no `PATH`.
const GETENT: &str = "/usr/bin/getent";
/// The longest `getent` may take (authd's users are looked up over NSS too; a stuck authd must not hang every login).
const GETENT_TIMEOUT: Duration = Duration::from_secs(5);

/// The policy file. `LoginPolicy` has no `deny_unknown_fields`: a field an older agent wrote is ignored.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct LoginPolicy {
    /// Written from accepted settings, and no joined school's licence is ended ([`crate::licence`]); false on a free
    /// computer. The home cleanup acts only when it is true.
    #[serde(default)]
    pub from_bundle: bool,
    /// The accounts of the locked exam apps offered on the sign-in screen, sorted by `user`.
    #[serde(default)]
    pub kiosk_users: Vec<KioskUser>,
    /// The computer has the school's people settings: `pam-session` switches each human session to the user config its
    /// group chooses ([`crate::user_layer::switch`]). True on every joined computer, false on a free one.
    #[serde(default)]
    pub user_layer: bool,
}

/// A locked exam app's account: `pam-session` and `ephemeral-cleanup` build [`super::ephemeral::kiosk`] from it (`name`
/// is the account's name, restored after every cleanup); the uid is not here, it is always looked up with `getent`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct KioskUser {
    /// `kiosk-<id>`.
    pub user: String,
    /// The app's `name`.
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserClass {
    Guest,
    Local,
    Sso,
    /// A locked exam app's account: the name starts with [`KIOSK_PREFIX`] **and** is in the policy's `kiosk_users`.
    Kiosk,
}

/// What [`decide`] knows of the user layer's session marker (read by [`pam_check_main`]).
#[derive(Debug, Clone, Copy)]
pub enum Marker<'a> {
    /// No session is signed in.
    Absent,
    /// A marker exists but cannot be read or parsed: fails closed.
    Unreadable,
    /// A session is open or being closed.
    Present(&'a crate::user_layer::Active),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    /// Why (bilingual); `pam-check` prints it to stdout and GDM shows it.
    Deny(&'static str),
}

pub const DENY_BAD_USER: &str = "用户名不合规，不能登录 / Invalid user name";
pub const DENY_BAD_ARGS: &str =
    "登录检查的参数不对（系统配置错误），请联系 IT / Login check misconfigured (bad arguments); please contact IT";
pub const DENY_GUEST_SERVICE: &str =
    "访客只能在登录界面登录 / Guest can only sign in from the login screen";
pub const DENY_NO_POLICY: &str = "这台电脑还没有拿到学校的登录设置，暂时不能登录；请连上网络稍后再试，或联系 IT / \
     This computer has no login settings from the school yet; connect to the network and try again, or contact IT";
pub const DENY_LOCAL: &str =
    "这台电脑不允许本机账号登录 / Local accounts cannot sign in on this computer";
pub const DENY_KIOSK: &str =
    "这个锁定应用只能从登录界面进入 / This app can only be opened from the sign-in screen";
/// A kiosk account whose session was changed in the greeter's gear (not `os-kiosk`): refused by `pam-session`.
pub const DENY_KIOSK_SESSION: &str =
    "这个锁定应用只能在它自己的会话里打开，请在登录界面的齿轮里改回原来的会话 / This app only opens in its own session: switch the session back in the gear menu at sign-in";
/// A kiosk account opens a session while another user's session is still on the seat: refused by `pam-session`.
pub const DENY_KIOSK_OTHER_SESSION: &str =
    "这台电脑上还有别的会话没有注销，请先回到那个会话注销，再打开这个锁定应用；注销不了就举手找老师 / Another session is still open on this computer: sign out of it first, then open this app, or ask a teacher";
/// As above, but logind could not be asked (falls towards a denial).
pub const DENY_KIOSK_SEAT_UNKNOWN: &str =
    "暂时查不到这台电脑上的其他会话，请稍候再试或举手找老师 / Could not check for other sessions on this computer; try again shortly or ask a teacher";
pub const DENY_KIOSK_UNKNOWN: &str =
    "这个锁定应用已不在这台电脑的设置里 / This app is no longer set up on this computer";
/// Another person's session (any human account of another uid) is still signed in or being closed: one human session at a
/// time (user layer design §4.7). Only for a marker of another uid; never names the other person.
pub const DENY_SESSION_BUSY: &str = "Someone is still signed in on this device. They need to sign out first, or restart the device.";
/// The user layer could not get the session ready, with no other person's session in the way: the marker cannot be read,
/// the same person's previous session is still being closed, the marker's lock stays busy, or the chosen
/// config cannot be switched in (user layer design §4.7, §4.9).
pub const DENY_SESSION_UNAVAILABLE: &str =
    "This device could not get your session ready. Try again in a moment, or restart the device.";

/// The settings of the computer's school are not in force yet, or cannot be applied ([`crate::user_layer::ready`]).
pub const DENY_SESSION_NOT_READY: &str = "This computer is not ready yet. Try again in a few minutes. If that does not help, restart the computer.";
/// Before each text pam-session and pam-check print in the computer's language, for the sign-in screen's extension
/// (`people.js` `agentMessage`), which cannot know it by its words: a refusal, or [`SESSION_PROGRESS`]. Both are invisible.
pub const REFUSAL_MARK: char = '\u{2063}';
pub const PROGRESS_MARK: char = '\u{2064}';
/// Shown while a sign-in waits for the school's settings; not a refusal.
pub const SESSION_PROGRESS: &str = "Getting this computer ready. This can take up to a minute.";

/// `guest` is the guest; a name with `@` is a school account (as `common-password`'s `pam_succeed_if user !~ *@*`); a
/// name with [`KIOSK_PREFIX`] in `policy`'s `kiosk_users` is a locked exam app (without a policy it is not); anything
/// else is local. Names compare exactly: Linux user names are case sensitive, `Guest` and `Kiosk-x` are other accounts.
pub fn classify(user: &str, policy: Option<&LoginPolicy>) -> UserClass {
    if user == GUEST_USER {
        UserClass::Guest
    } else if user.contains('@') {
        // Before kiosk: a name with @ slipped into the list never lets a school account past the school's rules
        UserClass::Sso
    } else if is_listed_kiosk(policy, user) {
        UserClass::Kiosk
    } else {
        UserClass::Local
    }
}

/// The names reserved for locked exam apps: a **local** name (no `@`) that starts with [`KIOSK_PREFIX`].
pub fn is_reserved_kiosk_name(user: &str) -> bool {
    user.starts_with(KIOSK_PREFIX) && !user.contains('@')
}

/// The name starts with [`KIOSK_PREFIX`] and is exactly in `policy`'s list.
pub fn is_listed_kiosk(policy: Option<&LoginPolicy>, user: &str) -> bool {
    user.starts_with(KIOSK_PREFIX)
        && policy.is_some_and(|p| p.kiosk_users.iter().any(|k| k.user == user))
}

/// System and dynamic accounts: uid < 1000 or ≥ 60000 (GDM's `gdm`, the dynamic `gdm-greeter*`, `nobody` 65534).
pub fn is_system_uid(uid: u32) -> bool {
    !(1000..60000).contains(&uid)
}

/// Whether `PAM_USER` may be judged (and passed to `getent`): not empty, not starting with `-`, no control characters.
pub(crate) fn user_name_ok(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 256
        && !user.starts_with('-')
        && !user.chars().any(char::is_control)
}

/// In order:
/// 1. an invalid user name → denied (empty, starting with `-`, control characters);
/// 2. the guest on cron / at ([`GUEST_DENIED_SCHEDULERS`]) → denied;
/// 3. a locked exam app's account (a listed `kiosk-<id>`, or any local name with the reserved prefix,
///    [`is_reserved_kiosk_name`]; `kiosk-x@school` is a school account) on cron / at → denied ([`DENY_KIOSK`] when
///    listed, [`DENY_KIOSK_UNKNOWN`] when not);
/// 4. a service in [`PASSTHROUGH_SERVICES`] → allowed (a kiosk session's `systemd-user` goes here);
/// 5. a locked exam app's account (as in 3), **before** the system account rule (a uid in the system range is no
///    exception): no policy → denied ([`DENY_NO_POLICY`]); not listed → denied ([`DENY_KIOSK_UNKNOWN`]); a service not
///    in [`GUEST_SERVICES`] → denied ([`DENY_KIOSK`]); otherwise allowed;
/// 6. a system or dynamic uid whose name has no `@` → allowed (a uid that cannot be looked up is no such uid);
/// 7. one human session at a time: the user layer's marker (see below);
/// 8. the guest on a service not in [`GUEST_SERVICES`] → denied;
/// 9. no policy → denied;
/// 10. a local account → denied ([`DENY_LOCAL`]); the guest and school accounts → allowed (which school may sign in is
///     the broker's check, patch 0007).
pub fn decide(
    service: &str,
    policy: Option<&LoginPolicy>,
    user: &str,
    uid: Option<u32>,
    marker: Marker,
) -> Decision {
    if !user_name_ok(user) {
        return Decision::Deny(DENY_BAD_USER);
    }
    // A guest's cron or at job would keep running outside user-1999.slice into the next guest's session: denied before
    // the passthrough list. The image has neither cron nor at, and /etc/cron.deny and /etc/at.deny list guest: a third
    // line.
    if user == GUEST_USER && GUEST_DENIED_SCHEDULERS.contains(&service) {
        return Decision::Deny(DENY_GUEST_SERVICE);
    }
    let class = classify(user, policy);
    // `kiosk-` is a reserved prefix of local names: an unlisted local account of that name can neither pass for a
    // locked app nor sign in as a local account. A name with @ is a school account (classify made it Sso).
    let kiosk = class == UserClass::Kiosk || is_reserved_kiosk_name(user);
    let listed = class == UserClass::Kiosk;
    // A kiosk account's scheduled jobs, like the guest's, would outlive its locked session
    if kiosk && GUEST_DENIED_SCHEDULERS.contains(&service) {
        return Decision::Deny(if listed {
            DENY_KIOSK
        } else {
            DENY_KIOSK_UNKNOWN
        });
    }
    if PASSTHROUGH_SERVICES.contains(&service) {
        return Decision::Allow;
    }
    if kiosk {
        return decide_kiosk(service, policy, listed);
    }
    // System and dynamic accounts have no @ in their names; school accounts never take this way, so that a uid range of
    // authd configured above 60000 one day would not let every school account past the lock.
    if class != UserClass::Sso && uid.is_some_and(is_system_uid) {
        return Decision::Allow;
    }
    // One human session at a time (user layer design §4.7): another uid's marker (open or closing) refuses with the busy
    // message; a closing marker of the same uid, a marker that cannot be read and a uid that cannot be looked up refuse
    // with the unavailable one (nobody else is known to be signed in); no admin override. pam-session guards only GDM,
    // and this is the only gate of tty login, sshd and su.
    let refusal = match marker {
        Marker::Absent => None,
        Marker::Unreadable => Some(DENY_SESSION_UNAVAILABLE),
        // Without a uid it cannot be told that the person is someone else (pam-session's rule too)
        Marker::Present(_) if uid.is_none() => Some(DENY_SESSION_UNAVAILABLE),
        Marker::Present(a) if uid != Some(a.uid) => Some(DENY_SESSION_BUSY),
        Marker::Present(a) if a.state != crate::user_layer::ActiveState::Open => {
            Some(DENY_SESSION_UNAVAILABLE)
        }
        Marker::Present(_) => None,
    };
    if let Some(msg) = refusal {
        return Decision::Deny(msg);
    }
    if class == UserClass::Guest && !GUEST_SERVICES.contains(&service) {
        return Decision::Deny(DENY_GUEST_SERVICE);
    }
    if policy.is_none() {
        return Decision::Deny(DENY_NO_POLICY);
    }
    match class {
        UserClass::Local => Decision::Deny(DENY_LOCAL),
        // Kiosk accounts were judged by decide_kiosk above
        UserClass::Guest | UserClass::Sso | UserClass::Kiosk => Decision::Allow,
    }
}

/// Rule 5 of [`decide`]: a locked exam app's account (the service is no longer cron / at, nor in the passthrough list).
fn decide_kiosk(service: &str, policy: Option<&LoginPolicy>, listed: bool) -> Decision {
    if policy.is_none() {
        return Decision::Deny(DENY_NO_POLICY);
    }
    if !listed {
        return Decision::Deny(DENY_KIOSK_UNKNOWN);
    }
    if !GUEST_SERVICES.contains(&service) {
        return Decision::Deny(DENY_KIOSK);
    }
    Decision::Allow
}

/// The policy of a computer joined to the school of `settings`: the accounts of the exam apps it offers on the
/// sign-in screen.
pub fn policy_from_settings(device: &DeviceView) -> LoginPolicy {
    LoginPolicy {
        from_bundle: true,
        kiosk_users: kiosk_users(device),
        user_layer: true,
    }
}

/// The policy of a free computer: school accounts (they join the computer as they sign in) and the guest.
pub fn free_policy() -> LoginPolicy {
    LoginPolicy {
        from_bundle: false,
        kiosk_users: Vec::new(),
        user_layer: false,
    }
}

/// `kiosk-<id>` for every exam app shown on the sign-in screen, sorted by account; an app only in `apps` opens in the
/// person's own session and has no account. The ids were checked when the settings were parsed.
fn kiosk_users(device: &DeviceView) -> Vec<KioskUser> {
    let mut out: Vec<KioskUser> = device
        .settings
        .kiosk
        .iter()
        .filter(|(_, app)| app.show_on.contains(&ShowOn::LoginScreen))
        .map(|(id, app)| KioskUser {
            user: bundle::kiosk::account_name(id),
            name: app.name.clone(),
        })
        .collect();
    out.sort_by(|a, b| a.user.cmp(&b.user));
    out
}

/// The authd OIDC broker drop-in: the platform's issuer and client id. `allowed_users = ALL` is the image's
/// `broker.conf`. No `offline_access`: a sign-in goes through the platform's page every time, so nothing uses a refresh
/// token and none should sit on disk.
pub fn render_broker_conf(descriptor: &Descriptor) -> String {
    format!(
        "# Generated by agent from the platform descriptor; do not edit.\n\
         [oidc]\n\
         issuer = {}\n\
         client_id = {}\n",
        descriptor.issuer, descriptor.client_id
    )
}

/// [`EXPECTED_ORG_FILE`]'s content: `school_id` as written (a damaged id makes the broker deny everyone, which is
/// closed already).
pub fn render_expected_org(school_id: &str) -> String {
    format!(
        "# Generated by agent: the selected school of this computer; do not edit.\n{school_id}\n"
    )
}

/// Writes [`EXPECTED_ORG_FILE`] for `school_id` (0644, by rename; the directory stays as the image made it). Returns
/// whether it changed. The one writer of the file: the `login` step and joining both use it.
pub fn write_expected_org(root: &Path, school_id: &str) -> Result<bool> {
    let dir = safefs::open_dir(root, Path::new(ORG_DIR), true)?;
    safefs::write_at(
        &dir,
        EXPECTED_ORG_FILE,
        render_expected_org(school_id).as_bytes(),
        0o644,
    )
    .with_context(|| format!("write /{ORG_DIR}/{EXPECTED_ORG_FILE}"))
}

/// Removes [`EXPECTED_ORG_FILE`] (a free computer). Returns whether it was there.
pub(crate) fn remove_expected_org(root: &Path) -> Result<bool> {
    let dir = match safefs::open_dir(root, Path::new(ORG_DIR), false) {
        Ok(d) => d,
        Err(e) if is_not_found(&e) => return Ok(false),
        Err(e) => return Err(e),
    };
    if safefs::open_file_at(&dir, EXPECTED_ORG_FILE)?.is_none() {
        return Ok(false);
    }
    safefs::remove_at(&dir, EXPECTED_ORG_FILE)?;
    Ok(true)
}

/// The Chrome URL filter that matches the issuer's origin and nothing wider. A bare host would also match its subdomains
/// and every scheme and port, and a filter without a port matches any port, so the filter pins the scheme, starts the host
/// with a dot (Chrome: no subdomain matching) and always carries the port, the scheme's default included. An IP address
/// has no subdomains and takes no dot. `None` unless the issuer parses as an http(s) URL with a valid DNS name or IP and
/// no credentials.
pub fn issuer_url_filter(issuer: &str) -> Option<String> {
    let url = reqwest::Url::parse(issuer).ok()?;
    let scheme = url.scheme();
    // The parser repairs `https:///x`, `https:x` and backslashes into a host: the issuer has to name one as written.
    let rest = issuer.strip_prefix(scheme)?.strip_prefix("://")?;
    if rest.starts_with('/') || issuer.contains('\\') {
        return None;
    }
    if !matches!(scheme, "https" | "http") || !url.username().is_empty() || url.password().is_some()
    {
        return None;
    }
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if unbracketed.parse::<std::net::IpAddr>().is_ok() {
        return Some(format!("{scheme}://{host}:{port}"));
    }
    bundle::checks::is_dns_name(host).then(|| format!("{scheme}://.{host}:{port}"))
}

/// The issuer's host as a host-only cookie's `host_key` names it (lowercase, no scheme, port or dot), for an issuer
/// [`issuer_url_filter`] accepts.
pub fn issuer_host(issuer: &str) -> Option<String> {
    issuer_url_filter(issuer)?;
    Some(
        reqwest::Url::parse(issuer)
            .ok()?
            .host_str()?
            .to_ascii_lowercase(),
    )
}

/// The issuer's origin as Chrome's per-site policies take it (`https://host:port`): this host only, no subdomain. `None`
/// for an issuer on plain http (Chrome gives a camera to secure pages only) or one [`issuer_url_filter`] refuses.
pub fn issuer_media_origin(issuer: &str) -> Option<String> {
    let filter = issuer_url_filter(issuer)?;
    let rest = filter.strip_prefix("https://")?;
    Some(format!(
        "https://{}",
        rest.strip_prefix('.').unwrap_or(rest)
    ))
}

/// The `URLAllowlist` entry that makes a card open: every `https` page. Chrome lets the allowlist win a tie with the
/// blocklist's `"*"` (both name any host), and any more specific `URLBlocklist` entry still beats it. An issuer-only card
/// never has it (its entries pin a host), which is how `signin-import` tells the two apart
/// ([`crate::signin_handoff::cookies::card_hosts`]).
pub const OPEN_CARD_FILTER: &str = "https://*";

/// What every card's `URLBlocklist` starts with: everything (`"*"`, so an unknown scheme never opens) and Chrome's own pages,
/// which `"*"` does not cover (found by `image/tests/card-policy-chrome-test.sh` on Chrome 158: `chrome://settings/`
/// opened under `["*"]` alone).
pub const CARD_BLOCKLIST: &[&str] = &["*", "chrome://*"];

/// The most entries of the guest's own `URLBlocklist` an open card takes over.
pub const MAX_CARD_DEVICE_BLOCKS: usize = 1000;

/// The guest's web filter, as the open card keeps it: the string entries of its `chrome_policy` `URLBlocklist`, at most
/// [`MAX_CARD_DEVICE_BLOCKS`]. `None` when that list blocks everything (`"*"`): such a computer allows only listed sites
/// to its guest, so its card reaches only the issuer.
pub fn card_device_blocks(chrome_policy: &toml::Table) -> Option<Vec<String>> {
    let list = match chrome_policy.get("URLBlocklist") {
        Some(toml::Value::Array(a)) => a,
        _ => return Some(Vec::new()),
    };
    let mut out: Vec<String> = Vec::new();
    for e in list.iter().filter_map(|v| v.as_str()) {
        if e.trim() == "*" {
            return None;
        }
        if !e.is_empty() && !out.iter().any(|o| o == e) && out.len() < MAX_CARD_DEVICE_BLOCKS {
            out.push(e.to_string());
        }
    }
    Some(out)
}

/// The sign-in card's Chrome policy. The card is a `--app` window without an address bar, and the login screen closes any
/// other window it opens, so a person can only follow what the pages link or redirect to. Everything is blocked
/// (`URLBlocklist` `"*"`, so an unknown scheme never opens), and the `URLAllowlist` lets through:
///
/// - with `device_blocks` (see [`card_device_blocks`]): any `https` page ([`OPEN_CARD_FILTER`]), the issuer as written and
///   the redirect back to the broker, so the platform's upstream providers just work; the guest's own blocklist is added
///   to the blocklist, so the card opens no site the guest could not;
/// - with `None` (a guest that may open only listed sites): only the issuer and the redirect.
///
/// Either way nothing a website could use to leave the card (downloads, new windows, printing, file dialogs, developer
/// tools, extensions, a search engine for selected text) is available. The camera, the microphone and sound that starts
/// by itself are the issuer's alone ([`issuer_media_origin`]), without a question: its sign-in page may read a QR code
/// or speak. `None` when the issuer gives no filter ([`issuer_url_filter`]).
pub fn render_login_browser_policy(
    issuer: &str,
    device_blocks: Option<&[String]>,
) -> Option<String> {
    let mut allow = vec![issuer_url_filter(issuer)?];
    let mut block: Vec<String> = CARD_BLOCKLIST.iter().map(|e| e.to_string()).collect();
    if let Some(device) = device_blocks {
        allow.insert(0, OPEN_CARD_FILTER.into());
        block.extend(
            device
                .iter()
                .filter(|e| !block.contains(e))
                .cloned()
                .collect::<Vec<_>>(),
        );
    }
    allow.push(LOGIN_REDIRECT_FILTER.into());
    let mut policy = serde_json::json!({
        "URLBlocklist": block,
        "URLAllowlist": allow,
        "DefaultSearchProviderEnabled": false,
        "DownloadRestrictions": 3,
        "DeveloperToolsAvailability": 2,
        "PrintingEnabled": false,
        "ExtensionInstallBlocklist": ["*"],
        "IncognitoModeAvailability": 1,
        "BrowserSignin": 0,
        "SyncDisabled": true,
        "PasswordManagerEnabled": false,
        "AutofillAddressEnabled": false,
        "AutofillCreditCardEnabled": false,
        "AllowFileSelectionDialogs": false,
        "BrowserAddPersonEnabled": false,
        "BrowserGuestModeEnabled": false,
        "EditBookmarksEnabled": false,
        "DefaultPopupsSetting": 2,
        "DefaultNotificationsSetting": 2,
        "DefaultGeolocationSetting": 2,
        "AudioCaptureAllowed": false,
        "VideoCaptureAllowed": false,
        "ScreenCaptureAllowed": false,
        "TranslateEnabled": false,
        "MetricsReportingEnabled": false,
    });
    if let Some(origin) = issuer_media_origin(issuer) {
        for key in [
            "VideoCaptureAllowedUrls",
            "AudioCaptureAllowedUrls",
            "AutoplayAllowlist",
        ] {
            policy[key] = serde_json::json!([origin]);
        }
    }
    serde_json::to_string_pretty(&policy).ok()
}

/// Writes [`POLICY_PATH`] through `safefs` (`login/` 0755, the file 0644; `var_dir` stays 0700). Returns whether it
/// changed.
pub fn write_policy(paths: &SysPaths, p: &LoginPolicy) -> Result<bool> {
    let bytes = serde_json::to_vec_pretty(p)?;
    let var = var_dir(paths)?;
    let dir = safefs::open_dir_at(&var, Path::new(POLICY_SUBDIR), true)?;
    safefs::set_mode(&dir, 0o755)?;
    safefs::write_at(&dir, POLICY_FILE, &bytes, 0o644)
        .with_context(|| format!("write {POLICY_PATH}"))
}

/// While no school is known (none in the list, the list cannot be read, no lock) nobody knows whose the homes are: none is
/// removed ([`crate::homes`]) until a school's round that knows it writes the policy again. The rest of the policy stays.
/// Without the lock too: false is always safe.
pub fn stop_cleanup(paths: &SysPaths) -> Result<()> {
    if let Some(p) = policy_at(paths).filter(|p| p.from_bundle) {
        write_policy(
            paths,
            &LoginPolicy {
                from_bundle: false,
                ..p
            },
        )?;
    }
    Ok(())
}

/// Writes `from_bundle` again: a school's policy in force, unless the cleanup is `stopped`. Nothing else changes. A
/// policy that is missing or cannot be read is left to the login step.
pub fn refresh_policy(_lock: &crate::school::Lock, paths: &SysPaths, stopped: bool) -> Result<()> {
    if stopped {
        return stop_cleanup(paths);
    }
    let Some(mut p) = policy_at(paths) else {
        return Ok(());
    };
    p.from_bundle = p.user_layer;
    write_policy(paths, &p)?;
    Ok(())
}

pub fn step() -> Step {
    Step {
        name: "login",
        fast: true,
        run,
        free: Some(run_free),
    }
}

/// The `chrome_policy` a guest gets on this computer: the open card takes its `URLBlocklist`, so it opens no site the
/// guest could not.
fn guest_chrome_policy(ctx: &ApplyContext) -> toml::Table {
    let guest = Person {
        guest: true,
        login_name: None,
        facts: None,
    };
    user_effective(ctx.settings, &guest, ctx.device.group.as_deref()).chrome_policy
}

fn run(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
    run_in(ctx, env, crate::school::LOCK_TIMEOUT)
}

/// The step, waiting for the school lock no longer than `wait`.
pub(crate) fn run_in(ctx: &ApplyContext, env: &mut Env, wait: Duration) -> Vec<ItemResult> {
    let policy = policy_from_settings(ctx.device);
    let blocks = card_device_blocks(&guest_chrome_policy(ctx));
    let (org, written) = sync_school(env, wait, Some(&policy));
    let org = org.map(|_| ());
    apply(env, written, ctx.descriptor, org, blocks.as_deref())
}

/// The free computer's login step. Under the school lock, pam-session may have joined a school since this round
/// started: then os-expected-org names the selected school, and neither it nor its school's policy is replaced by
/// the free one; this round does nothing more here and the agent applies the school's settings next.
fn run_free(descriptor: &Descriptor, env: &mut Env) -> Vec<ItemResult> {
    let (org, written) = sync_school(env, crate::school::LOCK_TIMEOUT, None);
    match org {
        Ok(Some(_)) => vec![ItemResult {
            item: ITEM.into(),
            ok: true,
            detail: Some("the computer joined a school; its settings come next".into()),
        }],
        Ok(None) => apply(env, written, descriptor, Ok(()), Some(&[])),
        Err(e) if e.free => apply(env, written, descriptor, Err(e), Some(&[])),
        Err(mut e) => {
            if let Err(w) = written {
                e.problem += &format!("; writing the login policy failed: {w:#}");
            }
            vec![failed(ITEM, e.problem)]
        }
    }
}

/// Why os-expected-org is not as it should be ([`sync_school`]).
struct OrgError {
    problem: String,
    /// The computer is free (the file could not be removed): school sign-in stays on, only the file's school can sign
    /// in until it is removed.
    free: bool,
}

/// LoginStep (Join.tla): under the school lock ([`crate::school::lock`]), os-expected-org names the selected school,
/// and is removed only on a free computer (ExpectedOrgNeverFree). Every writer of the file holds the lock, so a join's
/// commit, a selection or a removal is never undone by a round that read the schools before it. Returns the selected
/// school; the error says what failed (with a selected school, school sign-in goes off until the file is written).
///
/// Under the same lock it writes the policy (LogLock in Licence.tla), and returns how that went: the free policy on a
/// free computer; `settings`, the policy of a school's round, with `from_bundle` by what the schools' licences say
/// ([`crate::licence::stops_cleanup`]). Without the lock or the schools nobody knows that: the cleanup stops, and this
/// failed step is run again. A free round (`settings` is `None`) that finds a school or does not get the lock leaves the
/// policy; one that cannot read the schools stops the cleanup in the policy there is. A school removed after this round
/// read the schools stops the cleanup ([`stop_cleanup`]) after it, not before.
fn sync_school(
    env: &Env,
    wait: Duration,
    settings: Option<&LoginPolicy>,
) -> (std::result::Result<Option<String>, OrgError>, Result<()>) {
    let write = |p: LoginPolicy| write_policy(env.paths, &p).map(|_| ());
    let lock = crate::school::lock(&env.paths.state_dir, wait);
    let read = match &lock {
        Ok(l) => crate::school::load(l.state_dir())
            .map(|s| (l, s))
            .map_err(|e| format!("reading the schools: {e:#}")),
        Err(e) => Err(format!("the school lock: {e:#}")),
    };
    let (lock, schools) = match read {
        Ok(r) => r,
        Err(problem) => {
            let written = match (settings, &lock) {
                (Some(p), _) => write(LoginPolicy {
                    from_bundle: false,
                    ..p.clone()
                }),
                (None, Ok(_)) => stop_cleanup(env.paths),
                (None, Err(_)) => Ok(()),
            };
            let free = false;
            return (Err(OrgError { problem, free }), written);
        }
    };
    let written = match settings {
        Some(p) => write(LoginPolicy {
            from_bundle: p.from_bundle && !crate::licence::stops_cleanup(lock, &schools),
            ..p.clone()
        }),
        None if schools.is_free() => write(free_policy()),
        None => Ok(()),
    };
    (sync_expected_org(env, &schools), written)
}

/// os-expected-org as `schools` say; the caller holds the school lock.
fn sync_expected_org(
    env: &Env,
    schools: &crate::school::Schools,
) -> std::result::Result<Option<String>, OrgError> {
    match schools.selected() {
        Some(s) => {
            write_expected_org(&env.paths.root, &s.school_id).map_err(|e| OrgError {
                problem: format!(
                    "broker expected-org file: {e:#}; school sign-in is off until it is written"
                ),
                free: false,
            })?;
            Ok(Some(s.school_id.clone()))
        }
        None => {
            remove_expected_org(&env.paths.root).map_err(|e| OrgError {
                problem: format!(
                    "removing the broker expected-org file failed: {e:#}; only its school can sign in until it is removed"
                ),
                free: true,
            })?;
            Ok(None)
        }
    }
}

/// Writes the broker's drop-in and registration and the sign-in card's policy, and restarts authd when the drop-in or
/// the registration changed (or the last restart failed). `policy` and `org` are how [`sync_school`] went: when `org`
/// failed, the problem is reported, and school sign-in goes off unless the computer was free (a joined computer
/// without the file would be free to the broker). The broker reads the expected-org file at every authentication: no
/// restart for it.
fn apply(
    env: &mut Env,
    policy: Result<()>,
    descriptor: &Descriptor,
    org: std::result::Result<(), OrgError>,
    card_blocks: Option<&[String]>,
) -> Vec<ItemResult> {
    let mut problems = Vec::new();
    if let Err(e) = policy {
        problems.push(format!("writing the login policy failed: {e:#}"));
    }
    let sign_in = match org {
        Ok(()) => true,
        Err(e) => {
            problems.push(e.problem);
            e.free
        }
    };
    let want = sign_in.then(|| render_broker_conf(descriptor));
    match sync_broker(&env.paths.root, want.as_deref()) {
        Ok(changed) => env.sys.broker_restart_pending |= changed,
        Err(e) => problems.push(format!("broker drop-in: {e:#}")),
    }
    match sync_broker_decl(&env.paths.root, sign_in) {
        Ok(changed) => env.sys.broker_restart_pending |= changed,
        Err(e) => problems.push(format!("broker registration: {e:#}")),
    }
    // The sign-in card goes with the drop-in.
    let browser_policy = want
        .as_ref()
        .and_then(|_| render_login_browser_policy(&descriptor.issuer, card_blocks));
    if want.is_some() && browser_policy.is_none() {
        problems.push("the platform's issuer gives no sign-in card filter".into());
    }
    if let Err(e) = sync_login_browser(env.paths, browser_policy.as_deref()) {
        problems.push(format!("sign-in card policy: {e:#}"));
    }
    // The state could not be read: a pending restart may have been lost. With a drop-in, restart once more.
    if env.sys.load_failed && want.is_some() {
        env.sys.broker_restart_pending = true;
    }
    if env.sys.broker_restart_pending {
        match run_ok(env.runner, Cmd::new("systemctl", RESTART_AUTHD)) {
            Ok(_) => env.sys.broker_restart_pending = false,
            Err(e) => problems.push(format!("restarting authd failed: {e:#}")),
        }
    }
    vec![if problems.is_empty() {
        ok(ITEM)
    } else {
        failed(ITEM, problems.join("; "))
    }]
}

/// Writes the drop-in when `want` is `Some` (directory 0700, file 0600), otherwise removes it. Returns whether it changed.
fn sync_broker(root: &Path, want: Option<&str>) -> Result<bool> {
    match want {
        Some(text) => {
            let dir = safefs::open_dir(root, Path::new(BROKER_DIR), true)?;
            safefs::set_mode(&dir, 0o700)?;
            safefs::write_at(&dir, BROKER_FILE, text.as_bytes(), 0o600)
        }
        None => {
            let dir = match safefs::open_dir(root, Path::new(BROKER_DIR), false) {
                Ok(d) => d,
                Err(e) if is_not_found(&e) => return Ok(false),
                Err(e) => return Err(e),
            };
            if safefs::open_file_at(&dir, BROKER_FILE)?.is_none() {
                return Ok(false);
            }
            safefs::remove_at(&dir, BROKER_FILE)?;
            Ok(true)
        }
    }
}

/// Writes the sign-in card's policy (directories 0755, file 0644: the greeter's browser reads it) or removes it.
fn sync_login_browser(paths: &SysPaths, want: Option<&str>) -> Result<()> {
    let public = public_dir(paths)?;
    match want {
        Some(text) => {
            let dir = safefs::open_dir_at(&public, Path::new(LOGIN_BROWSER_DIR), true)?;
            safefs::set_mode(&dir, 0o755)?;
            safefs::write_at(&dir, LOGIN_BROWSER_FILE, text.as_bytes(), 0o644)?;
        }
        None => {
            let dir = match safefs::open_dir_at(&public, Path::new(LOGIN_BROWSER_DIR), false) {
                Ok(d) => d,
                Err(e) if is_not_found(&e) => return Ok(()),
                Err(e) => return Err(e),
            };
            if safefs::open_file_at(&dir, LOGIN_BROWSER_FILE)?.is_some() {
                safefs::remove_at(&dir, LOGIN_BROWSER_FILE)?;
            }
        }
    }
    Ok(())
}

/// When `want` is true copy the image's registration file to `brokers.d/oidc.conf` (dir 0755, file 0644),
/// otherwise remove it. Returns whether anything changed. A missing source is an error and writes nothing.
fn sync_broker_decl(root: &Path, want: bool) -> Result<bool> {
    if want {
        let src_path = Path::new(BROKER_DECL_SRC);
        let src_name = src_path
            .file_name()
            .and_then(|n| n.to_str())
            .context("bad registration source path")?;
        let src_dir = src_path.parent().context("bad registration source path")?;
        let bytes = safefs::open_dir(root, src_dir, false)
            .and_then(|d| safefs::read_at(&d, src_name))
            .with_context(|| format!("cannot read /{BROKER_DECL_SRC}"))?
            .with_context(|| format!("/{BROKER_DECL_SRC} is missing from the image"))?;
        let dir = safefs::open_dir(root, Path::new(BROKER_DECL_DIR), true)?;
        safefs::set_mode(&dir, 0o755)?;
        safefs::write_at(&dir, BROKER_DECL_FILE, &bytes, 0o644)
    } else {
        let dir = match safefs::open_dir(root, Path::new(BROKER_DECL_DIR), false) {
            Ok(d) => d,
            Err(e) if is_not_found(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        if safefs::open_file_at(&dir, BROKER_DECL_FILE)?.is_none() {
            return Ok(false);
        }
        safefs::remove_at(&dir, BROKER_DECL_FILE)?;
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// `agent pam-check`
// ---------------------------------------------------------------------------

/// Where `pam-check` reads the policy: [`POLICY_PATH`], or the hidden `--policy <path>` (only for tests). It changes
/// the path only, never the rules: PAM runs it as root with a fixed argv, and a user running it with arguments gets
/// nothing but an exit code. An unknown or incomplete argument: `None` (the caller denies).
fn policy_path(args: impl Iterator<Item = OsString>) -> Option<PathBuf> {
    let mut policy = PathBuf::from(POLICY_PATH);
    let mut args = args;
    while let Some(a) = args.next() {
        if a.to_str()? != "--policy" {
            return None;
        }
        policy = PathBuf::from(args.next()?);
    }
    Some(policy)
}

/// The policy in force at the real location: `pam-session` and `ephemeral-cleanup` read the same one as `pam-check`
/// (the kiosk list).
pub(crate) fn installed_policy() -> Option<LoginPolicy> {
    read_policy(Path::new(POLICY_PATH))
}

/// The policy file under `paths` (in `var_dir`), read the way `pam-check` reads it. `None` when it cannot be read.
pub(crate) fn policy_at(paths: &SysPaths) -> Option<LoginPolicy> {
    read_policy(&paths.var_dir.join(POLICY_SUBDIR).join(POLICY_FILE))
}

fn read_policy(p: &Path) -> Option<LoginPolicy> {
    serde_json::from_slice(&read_small(p)?).ok()
}

/// Reads a regular file (the last component not followed if it is a link, `O_NONBLOCK` so a FIFO cannot hang it), at
/// most [`MAX_READ`] bytes. Any error, or a longer file: `None`.
fn read_small(p: &Path) -> Option<Vec<u8>> {
    let (parent, name) = (p.parent()?, p.file_name()?.to_str()?);
    let dir = safefs::open_abs_dir(parent, false).ok()?;
    let f = safefs::open_file_at(&dir, name).ok()??;
    let mut buf = Vec::new();
    f.take(MAX_READ + 1).read_to_end(&mut buf).ok()?;
    (buf.len() as u64 <= MAX_READ).then_some(buf)
}

/// Column 3 of `getent passwd -- <user>` (authd's users are found over NSS too). Not found, timed out or an answer that
/// does not fit (column 1 is not this name: `getent passwd 0` finds root by uid): `None`. Empty environment, bounded.
fn lookup_uid(user: &str) -> Option<u32> {
    let mut child = Command::new(GETENT)
        .args(["passwd", "--", user])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + GETENT_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(2)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let mut out = Vec::new();
    child
        .stdout
        .take()?
        .take(MAX_READ)
        .read_to_end(&mut out)
        .ok()?;
    parse_getent(std::str::from_utf8(&out).ok()?, user)
}

/// The first line of `getent passwd`'s output: column 1 must be `user` exactly (`getent passwd 0` finds root's line by
/// uid); column 3 is the uid.
fn parse_getent(out: &str, user: &str) -> Option<u32> {
    let mut fields = out.lines().next()?.split(':');
    if fields.next()? != user {
        return None;
    }
    fields.nth(1)?.parse().ok()
}

/// Looks up the uid only for a valid name (`pam-session` uses it for the login queue).
pub(crate) fn lookup_uid_checked(user: &str) -> Option<u32> {
    if user_name_ok(user) {
        lookup_uid(user)
    } else {
        None
    }
}

fn env_str(name: &str) -> Option<String> {
    std::env::var_os(name)?.into_string().ok()
}

/// pam-session's whole budget is 5 s: the refusal's translation gets one.
const REFUSAL_GETTEXT_TIMEOUT: Duration = Duration::from_secs(1);

/// What a read of the marker means for [`decide`]: a marker that cannot be read fails closed.
fn marker_of(found: &Result<Option<crate::user_layer::Active>>) -> Marker<'_> {
    match found {
        Ok(None) => Marker::Absent,
        Ok(Some(a)) => Marker::Present(a),
        Err(_) => Marker::Unreadable,
    }
}

/// A refusal of pam-session or pam-check (a msgid of `os-system`: a user layer's, or a join's) in the system language,
/// after [`REFUSAL_MARK`].
///
/// The language is the system's (`<root>/etc/locale.conf`; the root process's own `LANG` is not the user's). English
/// when it cannot be translated. Runs `gettext` (bounded by [`REFUSAL_GETTEXT_TIMEOUT`]) for any locale except C, POSIX
/// and an empty one.
pub(crate) fn session_refusal(
    runner: &dyn crate::runner::Runner,
    root: &Path,
    msgid: &str,
) -> String {
    marked(REFUSAL_MARK, runner, root, msgid)
}

/// [`SESSION_PROGRESS`], as [`session_refusal`] but after [`PROGRESS_MARK`].
pub(crate) fn session_progress(runner: &dyn crate::runner::Runner, root: &Path) -> String {
    marked(PROGRESS_MARK, runner, root, SESSION_PROGRESS)
}

fn marked(mark: char, runner: &dyn crate::runner::Runner, root: &Path, msgid: &str) -> String {
    let locale = crate::i18n::system_language(None, root);
    let text = crate::i18n::text_within(runner, locale.as_ref(), msgid, REFUSAL_GETTEXT_TIMEOUT);
    format!("{mark}{text}")
}

/// Denies: the reason goes to stdout (pam_exec's `stdout` hands it to GDM), exit 1. A failed write still denies.
fn deny(msg: &str) -> ExitCode {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{msg}");
    let _ = out.flush();
    ExitCode::FAILURE
}

/// `agent pam-check` (`args` are those after `pam-check`). No logging, no network, no tokio runtime; allowed exits 0,
/// denied prints the reason and exits 1. Every read error counts as "nothing" and falls towards a denial.
pub fn pam_check_main(args: impl Iterator<Item = OsString>) -> ExitCode {
    let Some(path) = policy_path(args) else {
        return deny(DENY_BAD_ARGS);
    };
    let Some(user) = env_str("PAM_USER") else {
        return deny(DENY_BAD_USER);
    };
    let service = env_str("PAM_SERVICE").unwrap_or_default();
    // An invalid name never reaches getent (decide denies it next).
    let uid = if user_name_ok(&user) {
        lookup_uid(&user)
    } else {
        None
    };
    let policy = read_policy(&path);
    let found = crate::user_layer::active_marker(Path::new("/"));
    match decide(&service, policy.as_ref(), &user, uid, marker_of(&found)) {
        Decision::Allow => ExitCode::SUCCESS,
        Decision::Deny(msg @ (DENY_SESSION_BUSY | DENY_SESSION_UNAVAILABLE)) => deny(
            &session_refusal(&crate::runner::RealRunner, Path::new("/"), msg),
        ),
        Decision::Deny(msg) => deny(msg),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::super::tests::{paths, tmp_root};
    use super::super::{steps, SysState};
    use super::*;
    use crate::runner::{FakeRunner, Output};
    use crate::testutil::{descriptor, Fixture, SCHOOL_ID};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const GDM: &str = GUEST_SERVICES[0];
    const RESTART: &str = "systemctl try-restart authd-oidc.service authd.service";
    const ISSUER: &str = "https://sso.school.example";

    /// A joined computer's policy without exam apps.
    fn joined() -> LoginPolicy {
        LoginPolicy {
            from_bundle: true,
            user_layer: true,
            ..free_policy()
        }
    }

    fn with_kiosk() -> LoginPolicy {
        LoginPolicy {
            kiosk_users: vec![KioskUser {
                user: "kiosk-x".into(),
                name: "X".into(),
            }],
            ..joined()
        }
    }

    fn decide(
        service: &str,
        policy: Option<&LoginPolicy>,
        user: &str,
        uid: Option<u32>,
    ) -> Decision {
        super::decide(service, policy, user, uid, Marker::Absent)
    }

    fn on(p: &LoginPolicy, service: &str, user: &str) -> Decision {
        decide(service, Some(p), user, Some(1001))
    }

    // --- decide ---

    #[test]
    fn classify_users() {
        assert_eq!(classify("guest", None), UserClass::Guest);
        assert_eq!(classify("alice", None), UserClass::Local);
        assert_eq!(classify("alice@school.example", None), UserClass::Sso);
        // Linux user names are case sensitive: `Guest` is another local account, not the guest.
        assert_eq!(classify("Guest", None), UserClass::Local);
        // As common-password's split (`pam_succeed_if user !~ *@*`): any @ makes a school account.
        assert_eq!(classify("a@b@c", None), UserClass::Sso);
    }

    /// A free computer: school accounts (they join as they sign in) and the guest; no local account.
    #[test]
    fn free_policy_allows_school_accounts_and_the_guest() {
        let p = free_policy();
        assert!(!p.from_bundle && !p.user_layer);
        assert!(p.kiosk_users.is_empty());
        for svc in GUEST_SERVICES {
            assert_eq!(
                on(&p, svc, "alice@school.example"),
                Decision::Allow,
                "{svc}"
            );
            assert_eq!(on(&p, svc, "guest"), Decision::Allow, "{svc}");
            assert_eq!(on(&p, svc, "alice"), Decision::Deny(DENY_LOCAL), "{svc}");
        }
        assert_eq!(on(&p, "sshd", "alice@school.example"), Decision::Allow);
    }

    /// A joined computer: the same people; which school may sign in is the broker's check (patch 0007).
    #[test]
    fn joined_policy_allows_school_accounts_and_the_guest_only() {
        let p = joined();
        for svc in [GDM, "gdm-authd", "login", "sshd", "su"] {
            assert_eq!(
                on(&p, svc, "alice@school.example"),
                Decision::Allow,
                "{svc}"
            );
            assert_eq!(on(&p, svc, "alice"), Decision::Deny(DENY_LOCAL), "{svc}");
            assert_eq!(on(&p, svc, "itadmin"), Decision::Deny(DENY_LOCAL), "{svc}");
        }
        assert_eq!(on(&p, GDM, "guest"), Decision::Allow);
        assert!(DENY_LOCAL.contains("Local accounts"));
    }

    #[test]
    fn no_policy_denies_people() {
        for user in ["alice", "alice@school.example", "guest"] {
            assert_eq!(
                decide(GDM, None, user, Some(1001)),
                Decision::Deny(DENY_NO_POLICY),
                "{user}"
            );
        }
        // the greeter and system accounts still pass
        assert_eq!(
            decide("gdm-launch-environment", None, "gdm-greeter-3", None),
            Decision::Allow
        );
        assert_eq!(decide("sshd", None, "root", Some(0)), Decision::Allow);
    }

    #[test]
    fn greeter_and_system_users_pass_through() {
        let p = joined();
        assert_eq!(
            decide("gdm-launch-environment", Some(&p), "gdm", Some(120)),
            Decision::Allow
        );
        for uid in [0, 120, 999, 60000, 60578, 60579, 65534] {
            assert!(is_system_uid(uid), "{uid}");
            assert_eq!(
                decide("sshd", Some(&p), "x", Some(uid)),
                Decision::Allow,
                "{uid}"
            );
            assert_eq!(
                decide("sshd", None, "x", Some(uid)),
                Decision::Allow,
                "{uid}"
            );
        }
        for uid in [1000, 1001, 1999, 59999] {
            assert!(!is_system_uid(uid), "{uid}");
        }
        // A name with @ is a school account, judged by the rules whatever its uid.
        for uid in [65534, 60001, 999] {
            assert_eq!(
                decide("sshd", Some(&p), "a@school.example", Some(uid)),
                Decision::Allow,
                "{uid}"
            );
        }
        // An ordinary uid, or none found: the rules.
        assert_eq!(
            decide("sshd", Some(&p), "alice", Some(1001)),
            Decision::Deny(DENY_LOCAL)
        );
        assert_eq!(
            decide("sshd", Some(&p), "alice", None),
            Decision::Deny(DENY_LOCAL)
        );
    }

    #[test]
    fn guest_denied_outside_gdm() {
        for p in [free_policy(), joined()] {
            for svc in [
                "login",
                "sshd",
                "su",
                "su-l",
                "gdm-autologin",
                "gdm-fingerprint",
                "gdm-smartcard",
                "",
            ] {
                assert_eq!(
                    decide(svc, Some(&p), "guest", Some(1999)),
                    Decision::Deny(DENY_GUEST_SERVICE),
                    "{svc}"
                );
            }
            // cron is in the passthrough list but not for the guest (nor at); others pass
            for svc in GUEST_DENIED_SCHEDULERS {
                assert_eq!(
                    decide(svc, Some(&p), "guest", Some(1999)),
                    Decision::Deny(DENY_GUEST_SERVICE),
                    "{svc}"
                );
            }
            assert_eq!(
                decide("cron", Some(&p), "alice", Some(1001)),
                Decision::Allow
            );
            for svc in GUEST_SERVICES {
                assert_eq!(
                    decide(svc, Some(&p), "guest", Some(1999)),
                    Decision::Allow,
                    "{svc}"
                );
            }
        }
    }

    #[test]
    fn passthrough_services_allow() {
        let p = joined();
        for svc in PASSTHROUGH_SERVICES {
            for user in ["alice", "alice@other.example", "guest"] {
                if user == "guest" && GUEST_DENIED_SCHEDULERS.contains(svc) {
                    continue;
                }
                assert_eq!(
                    decide(svc, Some(&p), user, Some(1001)),
                    Decision::Allow,
                    "{svc}"
                );
                assert_eq!(decide(svc, None, user, None), Decision::Allow, "{svc}");
            }
        }
        for svc in ["cron", "systemd-user", "sudo", "sudo-i", "polkit-1"] {
            assert!(PASSTHROUGH_SERVICES.contains(&svc));
        }
    }

    #[test]
    fn bad_user_names_are_denied() {
        for user in ["", "-rf", "a\nb", "a\tb", "a".repeat(257).as_str()] {
            assert_eq!(
                decide(GDM, Some(&joined()), user, Some(1001)),
                Decision::Deny(DENY_BAD_USER),
                "{user:?}"
            );
        }
    }

    // --- the user layer's marker ---

    fn active(uid: u32, state: crate::user_layer::ActiveState) -> crate::user_layer::Active {
        crate::user_layer::Active {
            uid,
            user: "bob".into(),
            user_config: "teacher".into(),
            dir: crate::user_layer::config_dir_name("teacher"),
            caps: crate::user_layer::Caps::new(),
            state,
            opened_at: 1,
            seen: true,
            held: false,
        }
    }

    fn with_marker(
        service: &str,
        p: &LoginPolicy,
        user: &str,
        uid: Option<u32>,
        m: Marker,
    ) -> Decision {
        super::decide(service, Some(p), user, uid, m)
    }

    #[test]
    fn busy_while_active_marker_present() {
        use crate::user_layer::ActiveState::{Closing, Open};
        let p = joined();
        for state in [Open, Closing] {
            let a = active(2000, state);
            for svc in [GDM, "gdm-authd", "login", "sshd", "su"] {
                for (user, uid) in [("alice@school.example", Some(20000)), ("guest", Some(1999))] {
                    if user == "guest" && svc != GDM {
                        continue;
                    }
                    assert_eq!(
                        with_marker(svc, &p, user, uid, Marker::Present(&a)),
                        Decision::Deny(DENY_SESSION_BUSY),
                        "{svc} {user} {state:?}"
                    );
                }
                assert_eq!(
                    with_marker(svc, &p, "alice@school.example", None, Marker::Present(&a)),
                    Decision::Deny(DENY_SESSION_UNAVAILABLE),
                    "{svc} {state:?}"
                );
            }
        }
        assert_eq!(
            with_marker(
                "login",
                &p,
                "alice@school.example",
                Some(20000),
                Marker::Unreadable
            ),
            Decision::Deny(DENY_SESSION_UNAVAILABLE)
        );
        assert!(!DENY_SESSION_BUSY.contains("bob"));
    }

    #[test]
    fn same_uid_allowed_unless_closing() {
        use crate::user_layer::ActiveState::{Closing, Open};
        let p = joined();
        let a = active(20000, Open);
        let me = "alice@school.example";
        assert_eq!(
            with_marker(GDM, &p, me, Some(20000), Marker::Present(&a)),
            Decision::Allow
        );
        let c = active(20000, Closing);
        for svc in [GDM, "login", "su"] {
            assert_eq!(
                with_marker(svc, &p, me, Some(20000), Marker::Present(&c)),
                Decision::Deny(DENY_SESSION_UNAVAILABLE),
                "{svc}"
            );
        }
    }

    #[test]
    fn no_marker_or_passthrough_is_not_busy() {
        let p = joined();
        let a = active(2000, crate::user_layer::ActiveState::Open);
        for svc in PASSTHROUGH_SERVICES {
            assert_eq!(
                with_marker(svc, &p, "alice", Some(1001), Marker::Present(&a)),
                Decision::Allow,
                "{svc}"
            );
        }
        assert_eq!(
            with_marker("su", &p, "root", Some(0), Marker::Present(&a)),
            Decision::Allow
        );
        // a stale marker refuses on a free computer too
        assert_eq!(
            with_marker(
                "login",
                &free_policy(),
                "a@school.example",
                Some(1001),
                Marker::Present(&a)
            ),
            Decision::Deny(DENY_SESSION_BUSY)
        );
    }

    #[test]
    fn marker_reads_map_to_markers() {
        let a = active(2000, crate::user_layer::ActiveState::Open);
        assert!(matches!(marker_of(&Ok(None)), Marker::Absent));
        assert!(matches!(marker_of(&Ok(Some(a.clone()))), Marker::Present(x) if x.uid == 2000));
        assert!(matches!(
            marker_of(&Err(anyhow::anyhow!("unreadable"))),
            Marker::Unreadable
        ));
    }

    #[test]
    fn session_refusals_are_translated_with_the_system_language() {
        let root = tempfile::tempdir().unwrap();
        let r = FakeRunner::new();
        for msg in [DENY_SESSION_BUSY, DENY_SESSION_UNAVAILABLE] {
            let said = session_refusal(&r, root.path(), msg);
            assert_eq!(said, format!("{REFUSAL_MARK}{msg}"));
        }
        assert_eq!(
            session_progress(&r, root.path()),
            format!("{PROGRESS_MARK}{SESSION_PROGRESS}")
        );
        assert!(r.calls().is_empty());
        fs::create_dir_all(root.path().join("etc")).unwrap();
        fs::write(root.path().join("etc/locale.conf"), "LANG=th_TH.UTF-8\n").unwrap();
        r.respond("/usr/bin/env", Output::ok("translated"));
        assert_eq!(
            session_refusal(&r, root.path(), DENY_SESSION_BUSY),
            format!("{REFUSAL_MARK}translated")
        );
        assert!(r.calls()[0].contains("LANGUAGE=th_TH"));
    }

    #[test]
    fn session_refusals_are_agent_msgids() {
        for msg in [
            DENY_SESSION_BUSY,
            DENY_SESSION_UNAVAILABLE,
            DENY_SESSION_NOT_READY,
            SESSION_PROGRESS,
        ] {
            assert!(crate::i18n::AGENT_MSGIDS.contains(&msg), "{msg}");
        }
        assert_ne!(DENY_SESSION_BUSY, DENY_SESSION_UNAVAILABLE);
    }

    // --- locked exam apps (`kiosk-<id>`) ---

    const KIOSK: &str = "kiosk-nwea";
    const KIOSK_UID: Option<u32> = Some(1900);

    fn kiosk_user(user: &str, name: &str) -> KioskUser {
        KioskUser {
            user: user.into(),
            name: name.into(),
        }
    }

    fn kpol() -> LoginPolicy {
        LoginPolicy {
            kiosk_users: vec![kiosk_user(KIOSK, "NWEA MAP")],
            ..joined()
        }
    }

    fn kiosk_decide(service: &str, p: &LoginPolicy, user: &str) -> Decision {
        decide(service, Some(p), user, KIOSK_UID)
    }

    #[test]
    fn classify_kiosk_needs_prefix_and_list() {
        let p = kpol();
        assert_eq!(classify(KIOSK, Some(&p)), UserClass::Kiosk);
        assert_eq!(classify("kiosk-old", Some(&p)), UserClass::Local);
        assert_eq!(classify(KIOSK, None), UserClass::Local);
        for user in [
            "Kiosk-nwea",
            "KIOSK-NWEA",
            "kiosk-nwea ",
            " kiosk-nwea",
            "nwea",
        ] {
            assert_eq!(classify(user, Some(&p)), UserClass::Local, "{user:?}");
        }
        let mut odd = kpol();
        odd.kiosk_users = vec![
            kiosk_user("alice", "x"),
            kiosk_user("kiosk-a@b.example", "x"),
        ];
        assert_eq!(classify("alice", Some(&odd)), UserClass::Local);
        assert_eq!(classify("kiosk-a@b.example", Some(&odd)), UserClass::Sso);
    }

    #[test]
    fn kiosk_allowed_only_via_gdm() {
        let p = kpol();
        for svc in GUEST_SERVICES {
            assert_eq!(kiosk_decide(svc, &p, KIOSK), Decision::Allow, "{svc}");
        }
        for svc in [
            "login",
            "sshd",
            "su",
            "su-l",
            "gdm-autologin",
            "gdm-fingerprint",
            "gdm-smartcard",
            "",
        ] {
            assert_eq!(
                kiosk_decide(svc, &p, KIOSK),
                Decision::Deny(DENY_KIOSK),
                "{svc}"
            );
        }
        assert!(DENY_KIOSK.contains("sign-in screen"));
    }

    #[test]
    fn kiosk_denied_for_cron_and_at() {
        let p = kpol();
        for svc in GUEST_DENIED_SCHEDULERS {
            assert_eq!(
                kiosk_decide(svc, &p, KIOSK),
                Decision::Deny(DENY_KIOSK),
                "{svc}"
            );
            assert_eq!(
                kiosk_decide(svc, &p, "kiosk-old"),
                Decision::Deny(DENY_KIOSK_UNKNOWN),
                "{svc}"
            );
        }
        assert_eq!(kiosk_decide("cron", &p, "alice"), Decision::Allow);
    }

    #[test]
    fn kiosk_not_in_list_denied() {
        for svc in GUEST_SERVICES {
            assert_eq!(
                kiosk_decide(svc, &kpol(), "kiosk-old"),
                Decision::Deny(DENY_KIOSK_UNKNOWN),
                "{svc}"
            );
            // a free computer has no exam apps
            assert_eq!(
                kiosk_decide(svc, &free_policy(), KIOSK),
                Decision::Deny(DENY_KIOSK_UNKNOWN),
                "{svc}"
            );
        }
    }

    /// `kiosk-` is reserved for local names on every computer: an unlisted one is neither a locked app nor a local
    /// account, whatever its uid.
    #[test]
    fn kiosk_prefixed_local_name_denied() {
        let p = kpol();
        for uid in [Some(1001), Some(1950), Some(500), Some(65534), None] {
            for svc in [GDM, "gdm-authd", "login", "sshd"] {
                assert_eq!(
                    decide(svc, Some(&p), "kiosk-x", uid),
                    Decision::Deny(DENY_KIOSK_UNKNOWN),
                    "{svc} {uid:?}"
                );
            }
        }
        assert_eq!(
            decide("sshd", Some(&p), KIOSK, Some(500)),
            Decision::Deny(DENY_KIOSK)
        );
        assert_eq!(
            decide(GDM, None, "kiosk-x", Some(1001)),
            Decision::Deny(DENY_NO_POLICY)
        );
    }

    #[test]
    fn kiosk_prefixed_school_names_are_school_accounts() {
        let sso = "kiosk-it@school.example";
        let mut p = kpol();
        p.kiosk_users.push(kiosk_user(sso, "x"));
        assert_eq!(classify(sso, Some(&p)), UserClass::Sso);
        for svc in [GDM, "gdm-authd", "sshd", "cron"] {
            assert_eq!(
                decide(svc, Some(&p), sso, Some(10001)),
                Decision::Allow,
                "{svc}"
            );
        }
        assert!(!is_reserved_kiosk_name(sso));
        assert!(is_reserved_kiosk_name("kiosk-x"));
    }

    // --- policy from the settings ---

    const KIOSK_APPS: &str = "[device_defaults.apps.kiosk.zz]\nname = \"App zz\"\nurl = \"https://zz.example.org/\"\n\
         [device_defaults.apps.kiosk.nwea]\nname = \"App nwea\"\nurl = \"https://nwea.example.org/\"\n\
         [device_defaults.apps.kiosk.a-1]\nname = \"App a-1\"\nurl = \"https://a1.example.org/\"\n\
         show_on = [\"login_screen\", \"desktop\"]\n\
         [device_defaults.apps.kiosk.inapps]\nname = \"In apps\"\nurl = \"https://apps.example.org/\"\n\
         show_on = [\"apps\"]\n";

    #[test]
    fn policy_lists_the_sign_in_screen_exam_apps() {
        let fx = Fixture::new(KIOSK_APPS);
        let p = policy_from_settings(&fx.device);
        assert_eq!(
            p.kiosk_users,
            vec![
                kiosk_user("kiosk-a-1", "App a-1"),
                kiosk_user("kiosk-nwea", "App nwea"),
                kiosk_user("kiosk-zz", "App zz"),
            ],
            "an app only in apps opens in the person's own session"
        );
        assert!(policy_from_settings(&Fixture::new("").device)
            .kiosk_users
            .is_empty());
    }

    #[test]
    fn a_joined_computers_policy_is_from_the_bundle_with_the_user_layer() {
        let fx = Fixture::new("");
        let p = policy_from_settings(&fx.device);
        assert!(p.from_bundle && p.user_layer);
        assert_eq!(on(&p, GDM, "BOSS@school.example"), Decision::Allow);
    }

    /// The sign-in screen's exam apps are in the policy, sorted by account.
    #[test]
    fn policy_lists_the_exam_apps_of_the_sign_in_screen() {
        let fx = Fixture::new(KIOSK_APPS);
        let p = policy_from_settings(&fx.device);
        assert_eq!(p.kiosk_users.len(), 3);
    }

    /// An agent that wrote fields this one no longer knows (or lacks the new ones) still gives a policy; a `locked` an
    /// older agent wrote does nothing.
    #[test]
    fn policy_file_tolerates_old_and_missing_fields() {
        let p: LoginPolicy = serde_json::from_slice(
            br#"{"methods":["sso"],"allowed_domains":["x"],"locked":true,"it_account":true}"#,
        )
        .unwrap();
        assert!(!p.user_layer && p.kiosk_users.is_empty());
        assert_eq!(
            on(&p, GDM, "alice@school.example"),
            Decision::Allow,
            "an old lock is ignored"
        );
    }

    // --- broker files ---

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    fn broker(root: &Path) -> PathBuf {
        root.join(BROKER_DIR).join(BROKER_FILE)
    }

    fn expected_org(root: &Path) -> PathBuf {
        root.join(ORG_DIR).join(EXPECTED_ORG_FILE)
    }

    fn decl(root: &Path) -> PathBuf {
        root.join(BROKER_DECL_DIR).join(BROKER_DECL_FILE)
    }

    fn policy_file(root: &Path) -> PathBuf {
        paths(root).var_dir.join(POLICY_SUBDIR).join(POLICY_FILE)
    }

    fn card_policy(root: &Path) -> PathBuf {
        paths(root)
            .public_dir
            .join(LOGIN_BROWSER_DIR)
            .join(LOGIN_BROWSER_FILE)
    }

    fn read_policy_in(root: &Path) -> LoginPolicy {
        serde_json::from_slice(&fs::read(policy_file(root)).unwrap()).unwrap()
    }

    fn put_decl_src(root: &Path, text: &str) {
        let p = root.join(BROKER_DECL_SRC);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    fn run_joined(
        root: &Path,
        fx: &Fixture,
        runner: &FakeRunner,
        sys: &mut SysState,
    ) -> Vec<ItemResult> {
        if !root.join(BROKER_DECL_SRC).exists() {
            put_decl_src(root, "[authd]\nname = OIDC\n");
        }
        let p = paths(root);
        if crate::school::load(&p.state_dir).unwrap().is_free() {
            crate::school::test_join(&p.state_dir, root, SCHOOL_ID, "alice");
        }
        let dir = tempfile::tempdir().unwrap();
        run(
            &fx.ctx(dir.path()),
            &mut Env {
                paths: &p,
                runner,
                sys,
            },
        )
    }

    fn run_free_at(
        root: &Path,
        d: &Descriptor,
        runner: &FakeRunner,
        sys: &mut SysState,
    ) -> Vec<ItemResult> {
        if !root.join(BROKER_DECL_SRC).exists() {
            put_decl_src(root, "[authd]\nname = OIDC\n");
        }
        let p = paths(root);
        run_free(
            d,
            &mut Env {
                paths: &p,
                runner,
                sys,
            },
        )
    }

    #[test]
    fn broker_drop_in_carries_the_descriptor() {
        assert_eq!(
            render_broker_conf(&descriptor()),
            "# Generated by agent from the platform descriptor; do not edit.\n\
             [oidc]\n\
             issuer = https://platform.example\n\
             client_id = arbella-os\n"
        );
    }

    #[test]
    fn login_is_a_fast_step_with_a_free_path() {
        let all = steps();
        let s = all.iter().find(|s| s.name == "login").unwrap();
        assert!(s.fast);
        assert!(s.free.is_some());
    }

    /// A free computer: the drop-in and registration from the descriptor, no expected-org file (any school's token
    /// joins), a policy admitting school accounts and the guest.
    #[test]
    fn free_computer_writes_the_broker_and_no_expected_org() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        write_expected_org(root.path(), SCHOOL_ID).unwrap();
        let out = run_free_at(root.path(), &descriptor(), &r, &mut sys);
        assert_eq!(out, vec![ok(ITEM)]);
        assert_eq!(
            fs::read_to_string(broker(root.path())).unwrap(),
            render_broker_conf(&descriptor())
        );
        assert_eq!(mode(&broker(root.path())), 0o600);
        assert_eq!(
            fs::read(decl(root.path())).unwrap(),
            b"[authd]\nname = OIDC\n"
        );
        assert!(
            !expected_org(root.path()).exists(),
            "a free computer has no expected org"
        );
        assert_eq!(read_policy_in(root.path()), free_policy());
        let card: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(card_policy(root.path())).unwrap()).unwrap();
        assert_eq!(card["URLAllowlist"][0], OPEN_CARD_FILTER);
        assert_eq!(r.calls(), vec![RESTART]);
        // Unchanged: no second restart.
        run_free_at(root.path(), &descriptor(), &r, &mut sys);
        assert_eq!(r.calls(), vec![RESTART]);
    }

    /// MemberHasSchoolSettings, the broker's side: a free round on a joined computer whose os-expected-org went
    /// missing writes it again with the school's id; it never reports ok while the broker would see a free computer.
    #[test]
    fn free_round_restores_the_expected_org_of_a_joined_computer() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let p = paths(root.path());
        crate::school::test_join(&p.state_dir, root.path(), SCHOOL_ID, "alice");
        let out = run_free_at(root.path(), &descriptor(), &r, &mut sys);
        assert!(out.iter().all(|i| i.ok), "{out:?}");
        assert_eq!(
            fs::read_to_string(expected_org(root.path()))
                .unwrap()
                .lines()
                .last(),
            Some(SCHOOL_ID)
        );
        // It cannot be written: the round fails.
        fs::remove_file(expected_org(root.path())).unwrap();
        fs::remove_dir_all(expected_org(root.path()).parent().unwrap()).unwrap();
        fs::write(expected_org(root.path()).parent().unwrap(), "x").unwrap();
        let out = run_free_at(root.path(), &descriptor(), &r, &mut sys);
        assert!(out.iter().any(|i| !i.ok), "{out:?}");
    }

    /// LoginStep and ExpectedOrgNamesSelected: a joined round writes os-expected-org for the school selected now, not
    /// for the school whose settings the round applies (a selection made while the round ran is not undone); a round
    /// on a computer whose last school was removed meanwhile removes it. Mutation: "the login step writes the applied
    /// school".
    #[test]
    fn login_step_names_the_selected_school() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let fx = Fixture::new("");
        let p = paths(root.path());
        crate::school::test_join(&p.state_dir, root.path(), SCHOOL_ID, "alice");
        crate::school::test_join(&p.state_dir, root.path(), "school-b", "bob");
        let out = run_joined(root.path(), &fx, &r, &mut sys);
        assert!(out.iter().all(|i| i.ok), "{out:?}");
        let org = fs::read_to_string(expected_org(root.path())).unwrap();
        assert_eq!(org.lines().last(), Some("school-b"));
        // Both schools removed while a round of SCHOOL_ID's settings runs: the computer is free.
        let lock = crate::school::lock(&p.state_dir, crate::school::LOCK_TIMEOUT).unwrap();
        crate::school::remove(&lock, root.path(), SCHOOL_ID).unwrap();
        crate::school::remove(&lock, root.path(), "school-b").unwrap();
        drop(lock);
        let dir = tempfile::tempdir().unwrap();
        run(
            &fx.ctx(dir.path()),
            &mut Env {
                paths: &p,
                runner: &r,
                sys: &mut sys,
            },
        );
        assert!(!expected_org(root.path()).exists());
    }

    /// LoginStep runs under the school lock on a joined computer too: while a join, a selection or a removal holds the
    /// lock (between its two writes), the step waits. Mutation: "the joined login step takes no lock".
    #[test]
    fn login_step_waits_for_the_school_lock_on_a_joined_computer() {
        let root = tmp_root();
        let p = paths(root.path());
        crate::school::test_join(&p.state_dir, root.path(), SCHOOL_ID, "alice");
        let lock = crate::school::lock(&p.state_dir, crate::school::LOCK_TIMEOUT).unwrap();
        let at = root.path().to_path_buf();
        let t = std::thread::spawn(move || {
            let r = FakeRunner::new();
            let mut sys = SysState::default();
            run_joined(&at, &Fixture::new(""), &r, &mut sys)
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            !expected_org(root.path()).exists(),
            "the step waits for the lock"
        );
        drop(lock);
        let out = t.join().unwrap();
        assert!(out.iter().all(|i| i.ok), "{out:?}");
        assert!(expected_org(root.path()).exists());
    }

    /// A round of a school's settings as the worker runs it, whatever became of the school meanwhile.
    fn round(root: &Path, wait: Duration) -> Vec<ItemResult> {
        if !root.join(BROKER_DECL_SRC).exists() {
            put_decl_src(root, "[authd]\nname = OIDC\n");
        }
        let dir = tempfile::tempdir().unwrap();
        run_in(
            &Fixture::new("").ctx(dir.path()),
            &mut Env {
                paths: &paths(root),
                runner: &FakeRunner::new(),
                sys: &mut SysState::default(),
            },
            wait,
        )
    }

    /// The platform's answer about SCHOOL_ID's licence, taken up as the agent does.
    fn answered(root: &Path, l: bundle::wire::Licence) {
        let p = paths(root);
        let schools = crate::school::load(&p.state_dir).unwrap();
        let device = &schools.get(SCHOOL_ID).unwrap().credential.device_id;
        crate::licence::take_answer(&p, device, l, crate::school::LOCK_TIMEOUT).unwrap();
    }

    fn joined_root() -> tempfile::TempDir {
        let root = tmp_root();
        let p = paths(root.path());
        crate::school::test_join(&p.state_dir, root.path(), SCHOOL_ID, "alice");
        root
    }

    /// Licence.tla LogLock: the step goes by the answers. Sign-in and the rest of the policy stay as they are.
    #[test]
    fn login_step_goes_by_the_licence_answers() {
        use bundle::wire::Licence;
        let root = joined_root();
        let wait = crate::school::LOCK_TIMEOUT;
        answered(root.path(), Licence::Ended);
        assert_eq!(round(root.path(), wait), vec![ok(ITEM)]);
        let p = read_policy_in(root.path());
        assert!(!p.from_bundle && p.user_layer);
        assert!(broker(root.path()).exists());
        answered(root.path(), Licence::Ok);
        assert_eq!(round(root.path(), wait), vec![ok(ITEM)]);
        assert!(read_policy_in(root.path()).from_bundle);
    }

    /// Licence.tla LogNoLock: nobody knows what the answers say. The next round puts it right.
    #[test]
    fn login_step_without_the_lock_stops_the_cleanup() {
        let root = joined_root();
        round(root.path(), crate::school::LOCK_TIMEOUT);
        assert!(read_policy_in(root.path()).from_bundle);
        let p = paths(root.path());
        let lock = crate::school::lock(&p.state_dir, crate::school::LOCK_TIMEOUT).unwrap();
        let out = round(root.path(), Duration::from_millis(50));
        assert!(!out[0].ok, "{out:?}");
        let p = read_policy_in(root.path());
        assert!(!p.from_bundle && p.user_layer);
        drop(lock);
        assert_eq!(
            round(root.path(), crate::school::LOCK_TIMEOUT),
            vec![ok(ITEM)]
        );
        assert!(read_policy_in(root.path()).from_bundle);
    }

    /// The expected-org file cannot be written: the policy still goes by the answers.
    #[test]
    fn login_step_without_the_expected_org_goes_by_the_answers() {
        let root = joined_root();
        answered(root.path(), bundle::wire::Licence::Ended);
        fs::create_dir_all(expected_org(root.path()).join("x")).unwrap();
        let out = round(root.path(), crate::school::LOCK_TIMEOUT);
        assert!(!out[0].ok, "{out:?}");
        assert!(!read_policy_in(root.path()).from_bundle);
    }

    /// A free computer whose expected-org file cannot be removed still gets the free policy.
    #[test]
    fn free_round_writes_the_free_policy_also_when_the_expected_org_stays() {
        let root = tmp_root();
        fs::create_dir_all(expected_org(root.path()).join("x")).unwrap();
        let mut sys = SysState::default();
        let out = run_free_at(root.path(), &descriptor(), &FakeRunner::new(), &mut sys);
        assert!(!out[0].ok, "{out:?}");
        assert_eq!(read_policy_in(root.path()), free_policy());
    }

    /// Model: MemberHasSchoolSettings under the race of pam-session's join with a free round of the apply worker. The
    /// round started while the computer was free; the join stored the school and wrote os-expected-org in between: the
    /// round's free login step must not remove it (it re-checks the school under the school lock) nor write the free
    /// policy over the school's.
    #[test]
    fn free_apply_does_not_undo_join() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let p = paths(root.path());
        crate::school::test_join(&p.state_dir, root.path(), SCHOOL_ID, "alice");
        write_expected_org(root.path(), SCHOOL_ID).unwrap();
        let out = run_free_at(root.path(), &descriptor(), &r, &mut sys);
        assert!(out.iter().all(|i| i.ok), "{out:?}");
        assert!(
            expected_org(root.path()).exists(),
            "the join's expected org stays"
        );
        assert!(
            !policy_file(root.path()).exists(),
            "no free policy over a joined computer"
        );
        assert_eq!(r.calls(), Vec::<String>::new(), "nothing restarted");
    }

    /// A joined computer: the same drop-in, and the school's id in the expected-org file; nothing about domains.
    #[test]
    fn joined_computer_writes_the_expected_org() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let fx = Fixture::new("");
        let out = run_joined(root.path(), &fx, &r, &mut sys);
        assert_eq!(out, vec![ok(ITEM)]);
        let b = broker(root.path());
        assert_eq!(
            fs::read_to_string(&b).unwrap(),
            render_broker_conf(&fx.descriptor)
        );
        assert_eq!(mode(&b), 0o600);
        assert_eq!(mode(b.parent().unwrap()), 0o700);
        let org = fs::read_to_string(expected_org(root.path())).unwrap();
        let lines: Vec<&str> = org
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .collect();
        assert_eq!(lines, [SCHOOL_ID]);
        assert_eq!(mode(&expected_org(root.path())), 0o644);
        // only the two files for the broker and the drop-in directory beside broker.conf
        let mut names: Vec<String> = fs::read_dir(root.path().join(ORG_DIR))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        let ids = crate::school::DEVICE_IDS_FILE;
        assert_eq!(names, ["broker.conf.d", ids, EXPECTED_ORG_FILE]);
        let pf = policy_file(root.path());
        assert_eq!(
            read_policy_in(root.path()),
            policy_from_settings(&fx.device)
        );
        assert_eq!(mode(&pf), 0o644);
        assert_eq!(mode(pf.parent().unwrap()), 0o755);
        assert_eq!(mode(&paths(root.path()).var_dir), 0o700);
        assert_eq!(r.calls(), vec![RESTART]);
        // The expected-org file is read at every authentication: joining after a free round needs no restart.
        let fresh = tmp_root();
        let r2 = FakeRunner::new();
        let mut sys2 = SysState::default();
        run_free_at(fresh.path(), &descriptor(), &r2, &mut sys2);
        run_joined(fresh.path(), &fx, &r2, &mut sys2);
        assert_eq!(r2.calls(), vec![RESTART]);
        assert!(expected_org(fresh.path()).exists());
    }

    /// No home is removed while the list of schools cannot be read, whichever round finds out; a round that reads it
    /// again starts the cleanup again.
    #[test]
    fn a_round_that_cannot_read_the_schools_stops_the_cleanup() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let fx = Fixture::new("");
        run_joined(root.path(), &fx, &r, &mut sys);
        let p = paths(root.path());
        let index = p.state_dir.join(crate::school::SCHOOLS_FILE);
        let whole = fs::read(&index).unwrap();
        let cleans = policy_from_settings(&fx.device);
        let stopped = LoginPolicy {
            from_bundle: false,
            ..cleans.clone()
        };
        for bytes in [&b"{not json"[..], b"", &whole[..whole.len() / 2]] {
            for free in [true, false] {
                assert_eq!(read_policy_in(root.path()), cleans);
                fs::write(&index, bytes).unwrap();
                let out = if free {
                    run_free_at(root.path(), &descriptor(), &r, &mut sys)
                } else {
                    let dir = tempfile::tempdir().unwrap();
                    let mut env = Env {
                        paths: &p,
                        runner: &r,
                        sys: &mut sys,
                    };
                    run(&fx.ctx(dir.path()), &mut env)
                };
                assert!(!out[0].ok, "{out:?}");
                assert_eq!(read_policy_in(root.path()), stopped, "free: {free}");
                fs::write(&index, &whole).unwrap();
                run_joined(root.path(), &fx, &r, &mut sys);
            }
        }
    }

    /// A school's round that finds no school (Licence.tla OnOnlyWithASchool), or cannot take the school lock, stops the
    /// cleanup too.
    #[test]
    fn a_round_that_does_not_know_a_school_stops_the_cleanup() {
        let none = serde_json::to_vec(&crate::school::Schools::default()).unwrap();
        for what in ["gone", "no school in it", "no lock"] {
            let root = tmp_root();
            let r = FakeRunner::new();
            let mut sys = SysState::default();
            let fx = Fixture::new("");
            run_joined(root.path(), &fx, &r, &mut sys);
            let cleans = policy_from_settings(&fx.device);
            assert_eq!(read_policy_in(root.path()), cleans);
            let p = paths(root.path());
            let index = p.state_dir.join(crate::school::SCHOOLS_FILE);
            match what {
                "gone" => fs::remove_file(&index).unwrap(),
                "no school in it" => fs::write(&index, &none).unwrap(),
                _ => {
                    let lock = p.state_dir.join("school.lock");
                    fs::remove_file(&lock).unwrap();
                    fs::create_dir(&lock).unwrap();
                }
            }
            let dir = tempfile::tempdir().unwrap();
            let mut env = Env {
                paths: &p,
                runner: &r,
                sys: &mut sys,
            };
            run(&fx.ctx(dir.path()), &mut env);
            let stopped = LoginPolicy {
                from_bundle: false,
                ..cleans
            };
            assert_eq!(read_policy_in(root.path()), stopped, "{what}");
        }
    }

    /// Whoever gets the school lock after a round finds that round's policy written already: a round that saw a school
    /// never starts the cleanup of homes again after the removal of that school has stopped it.
    #[test]
    fn a_rounds_policy_is_written_before_the_school_lock_is_free() {
        use rustix::fs::{flock, FlockOperation};
        let root = tmp_root();
        let r = FakeRunner::new();
        let fx = Fixture::new("");
        run_joined(root.path(), &fx, &r, &mut SysState::default());
        let p = paths(root.path());
        let cleans = policy_from_settings(&fx.device);
        let stopped = LoginPolicy {
            from_bundle: false,
            ..cleans.clone()
        };
        let file = fs::File::open(p.state_dir.join(crate::school::LOCK_FILE)).unwrap();
        let mut met = 0;
        for _ in 0..200 {
            write_policy(&p, &stopped).unwrap();
            std::thread::scope(|s| {
                let round = s.spawn(|| run_joined(root.path(), &fx, &r, &mut SysState::default()));
                while !round.is_finished() {
                    if flock(&file, FlockOperation::NonBlockingLockExclusive).is_ok() {
                        flock(&file, FlockOperation::Unlock).unwrap();
                        std::thread::sleep(std::time::Duration::from_micros(20));
                        continue;
                    }
                    // The round holds it: next in line
                    flock(&file, FlockOperation::LockExclusive).unwrap();
                    let seen = read_policy_in(root.path());
                    flock(&file, FlockOperation::Unlock).unwrap();
                    assert_eq!(seen, cleans);
                    met += 1;
                    break;
                }
            });
            if met == 20 {
                return;
            }
        }
        panic!("the round was met with the lock only {met} times");
    }

    /// Without the expected-org file the broker would take the computer for free: school sign-in goes off instead.
    #[test]
    fn expected_org_write_failure_turns_school_sign_in_off() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let fx = Fixture::new("");
        run_joined(root.path(), &fx, &r, &mut sys);
        // the file's place is taken by a directory: the write fails
        fs::remove_file(expected_org(root.path())).unwrap();
        fs::create_dir(expected_org(root.path())).unwrap();
        fs::write(expected_org(root.path()).join("x"), "").unwrap();
        let out = run_joined(root.path(), &fx, &r, &mut sys);
        assert!(!out[0].ok);
        assert!(
            out[0].detail.as_deref().unwrap().contains("expected-org"),
            "{out:?}"
        );
        assert!(!broker(root.path()).exists());
        assert!(!decl(root.path()).exists());
        assert!(!card_policy(root.path()).exists());
        assert_eq!(r.calls(), vec![RESTART, RESTART]);
        // the policy is still the school's
        assert!(read_policy_in(root.path()).from_bundle);
    }

    #[test]
    fn failed_restart_is_retried_next_run() {
        let root = tmp_root();
        let r = FakeRunner::new();
        r.respond("systemctl", Output::fail(1, "authd does not start"));
        let mut sys = SysState::default();
        let fx = Fixture::new("");
        let out = run_joined(root.path(), &fx, &r, &mut sys);
        assert!(!out[0].ok);
        assert!(sys.broker_restart_pending);
        assert_eq!(run_joined(root.path(), &fx, &r, &mut sys), vec![ok(ITEM)]);
        assert_eq!(r.calls(), vec![RESTART, RESTART]);
        assert!(!sys.broker_restart_pending);
        run_joined(root.path(), &fx, &r, &mut sys);
        assert_eq!(r.calls().len(), 2);
    }

    #[test]
    fn lost_state_restarts_once_more() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let fx = Fixture::new("");
        run_joined(root.path(), &fx, &r, &mut SysState::default());
        let mut lost = SysState {
            load_failed: true,
            ..SysState::default()
        };
        assert_eq!(run_joined(root.path(), &fx, &r, &mut lost), vec![ok(ITEM)]);
        assert_eq!(r.calls(), vec![RESTART, RESTART]);
    }

    #[test]
    fn broker_decl_source_missing_reports() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let p = paths(root.path());
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::new("");
        let out = run(
            &fx.ctx(dir.path()),
            &mut Env {
                paths: &p,
                runner: &r,
                sys: &mut sys,
            },
        );
        assert!(!out[0].ok);
        assert!(
            out[0].detail.as_deref().unwrap().contains("registration"),
            "{out:?}"
        );
        assert!(!decl(root.path()).exists());
    }

    #[test]
    fn write_policy_reports_change() {
        let root = tmp_root();
        let p = paths(root.path());
        assert!(write_policy(&p, &joined()).unwrap());
        assert!(!write_policy(&p, &joined()).unwrap());
        assert!(write_policy(&p, &with_kiosk()).unwrap());
        assert_eq!(policy_at(&p), Some(with_kiosk()));
        assert_eq!(
            Path::new(POLICY_PATH),
            SysPaths::default()
                .var_dir
                .join(POLICY_SUBDIR)
                .join(POLICY_FILE)
        );
    }

    #[test]
    fn broker_dirs_are_write_roots() {
        assert!(super::super::WRITE_ROOTS.contains(&"/etc/authd/brokers.d"));
        assert_eq!(format!("/{BROKER_DECL_DIR}"), "/etc/authd/brokers.d");
        assert!(super::super::WRITE_ROOTS.contains(&"/etc/authd/oidc/broker.conf.d"));
        assert_eq!(format!("/{BROKER_DIR}"), "/etc/authd/oidc/broker.conf.d");
        assert!(super::super::WRITE_ROOTS.contains(&"/etc/authd/oidc"));
        assert_eq!(format!("/{ORG_DIR}"), "/etc/authd/oidc");
    }

    // --- pam-check ---

    #[test]
    fn pam_check_takes_only_the_policy_path() {
        let a = |v: &[&str]| policy_path(v.iter().map(OsString::from));
        assert_eq!(a(&[]), Some(PathBuf::from(POLICY_PATH)));
        assert_eq!(
            a(&["--policy", "/x/p.json"]),
            Some(PathBuf::from("/x/p.json"))
        );
        assert_eq!(a(&["--policy"]), None);
        assert_eq!(a(&["--seed-dir", "/x"]), None);
        assert_eq!(a(&["--state-dir", "/x"]), None);
    }

    #[test]
    fn parse_getent_guards_user() {
        assert_eq!(
            parse_getent("alice:x:1001:1001:Alice:/home/alice:/bin/bash\n", "alice"),
            Some(1001)
        );
        assert_eq!(parse_getent("root:x:0:0:root:/root:/bin/bash\n", "0"), None);
        assert_eq!(
            parse_getent("bob:x:1002:1002::/home/bob:/bin/sh\n", "alice"),
            None
        );
        assert_eq!(parse_getent("alice:x\n", "alice"), None);
        assert_eq!(parse_getent("alice:x:abc:1:::\n", "alice"), None);
        assert_eq!(parse_getent("alice:x:-1:1:::\n", "alice"), None);
        assert_eq!(parse_getent("", "alice"), None);
        assert_eq!(
            parse_getent("bob:x:1002:1:::\nalice:x:1001:1:::\n", "alice"),
            None
        );
        assert_eq!(
            parse_getent(
                "a@school.example:x:10000:10000::/home/a@school.example:/bin/bash",
                "a@school.example"
            ),
            Some(10000)
        );
    }

    // --- the sign-in card ---

    const NO_DEVICE_BLOCKS: Option<&[String]> = Some(&[]);

    #[test]
    fn issuer_filter_pins_scheme_host_and_port() {
        for (issuer, want) in [
            ("https://sso.school.ac.th", "https://.sso.school.ac.th:443"),
            (
                "https://sso.school.ac.th/oidc/v1",
                "https://.sso.school.ac.th:443",
            ),
            ("https://SSO.school.ac.th/", "https://.sso.school.ac.th:443"),
            (
                "https://sso.school.ac.th:443/",
                "https://.sso.school.ac.th:443",
            ),
            ("http://sso.lab", "http://.sso.lab:80"),
            ("https://198.51.100.5/x", "https://198.51.100.5:443"),
            (
                "https://sso.school.ac.th:8443/x",
                "https://.sso.school.ac.th:8443",
            ),
            ("http://sso.lab:8080", "http://.sso.lab:8080"),
            ("https://198.51.100.5:8443/x", "https://198.51.100.5:8443"),
            ("https://[fd00::5]:8443/x", "https://[fd00::5]:8443"),
        ] {
            assert_eq!(issuer_url_filter(issuer).as_deref(), Some(want), "{issuer}");
        }
        for bad in [
            "",
            "sso.school.ac.th",
            "https://",
            "https:///x",
            "https:x",
            "https:\\\\x",
            "https://*",
            "https://*.school.ac.th",
            "https://a@evil.org",
            "https://a:b@evil.org",
            "https://evil.org:port",
            "https://evil.org:99999",
            "https://-evil.org",
            "https://evil..org",
            "https://evil.org.",
            "https://ev_il.org",
            "https://ev%20il.org",
            "ftp://x",
            "file:///etc/passwd",
        ] {
            assert_eq!(issuer_url_filter(bad), None, "{bad}");
        }
    }

    #[test]
    fn issuer_host_is_what_a_host_only_cookie_names() {
        for (issuer, want) in [
            ("https://SSO.school.ac.th/realms/x", "sso.school.ac.th"),
            ("https://sso.school.ac.th:8443/", "sso.school.ac.th"),
            ("http://10.0.0.5:5556", "10.0.0.5"),
        ] {
            assert_eq!(issuer_host(issuer).as_deref(), Some(want), "{issuer}");
        }
        for bad in [
            "",
            "sso.school.ac.th",
            "https://a@evil.org",
            "https://*.school.ac.th",
            "ftp://x",
        ] {
            assert_eq!(issuer_host(bad), None, "{bad}");
        }
    }

    #[test]
    fn open_card_policy_allows_https_only() {
        let text = render_login_browser_policy(ISSUER, NO_DEVICE_BLOCKS).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["URLBlocklist"], serde_json::json!(CARD_BLOCKLIST));
        assert_eq!(
            v["URLAllowlist"],
            serde_json::json!([
                "https://*",
                "https://.sso.school.example:443",
                "127.0.0.1:48123/callback"
            ])
        );
        assert_eq!(v["DefaultSearchProviderEnabled"], false);
        assert_eq!(v["DownloadRestrictions"], 3);
        assert_eq!(v["DeveloperToolsAvailability"], 2);
        assert_eq!(v["AllowFileSelectionDialogs"], false);
        assert_eq!(v["DefaultPopupsSetting"], 2);
        assert_eq!(
            crate::signin_handoff::cookies::card_hosts(&text),
            crate::signin_handoff::cookies::CardHosts::Any
        );
        // a lab issuer on plain http is still reachable
        let text = render_login_browser_policy("http://10.0.0.5:5556", NO_DEVICE_BLOCKS).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["URLAllowlist"][1], "http://10.0.0.5:5556");
        assert_eq!(
            render_login_browser_policy("https://*.x.example", NO_DEVICE_BLOCKS),
            None
        );
    }

    #[test]
    fn open_card_keeps_the_guest_blocklist() {
        let blocks = vec!["facebook.com".to_string(), "tiktok.com".to_string()];
        let text = render_login_browser_policy(ISSUER, Some(&blocks)).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            v["URLBlocklist"],
            serde_json::json!(["*", "chrome://*", "facebook.com", "tiktok.com"])
        );
        assert_eq!(v["URLAllowlist"][0], "https://*");
        // A guest that may open only listed sites: the card reaches only the issuer.
        let text = render_login_browser_policy(ISSUER, None).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["URLBlocklist"], serde_json::json!(CARD_BLOCKLIST));
        assert_eq!(
            v["URLAllowlist"],
            serde_json::json!([
                "https://.sso.school.example:443",
                "127.0.0.1:48123/callback"
            ])
        );
        assert!(matches!(
            crate::signin_handoff::cookies::card_hosts(&text),
            crate::signin_handoff::cookies::CardHosts::Listed(_)
        ));
    }

    /// The card policies `image/tests/card-policy-chrome-test.sh` loads into a real Chrome, each next to a hand-written
    /// `<name>.cases` (`allow <url>` / `block <url>`). The files must equal what this code renders; with
    /// `ARBELLA_OS_UPDATE_FIXTURES=1` the test writes them instead (then read the diff).
    fn card_policy_fixtures() -> Vec<(&'static str, String)> {
        let render = |issuer: &str, blocks: Option<&[String]>| {
            render_login_browser_policy(issuer, blocks).unwrap()
        };
        let blocks = vec!["tiktok.com".to_string(), "example.net/blocked".to_string()];
        vec![
            ("open", render("https://sso.school.ac.th", Some(&blocks))),
            (
                "open-http-issuer",
                render("http://127.0.0.5:5556", NO_DEVICE_BLOCKS),
            ),
            (
                "device-blocks-all",
                render("https://sso.school.ac.th", None),
            ),
        ]
    }

    #[test]
    fn card_policy_gives_the_camera_and_microphone_to_the_issuer_only() {
        let render = |issuer: &str| -> serde_json::Value {
            serde_json::from_str(&render_login_browser_policy(issuer, NO_DEVICE_BLOCKS).unwrap())
                .unwrap()
        };
        let v = render("https://sso.school.ac.th");
        let origin = serde_json::json!(["https://sso.school.ac.th:443"]);
        assert_eq!(v["VideoCaptureAllowed"], false);
        assert_eq!(v["AudioCaptureAllowed"], false);
        assert_eq!(v["VideoCaptureAllowedUrls"], origin);
        assert_eq!(v["AudioCaptureAllowedUrls"], origin);
        assert_eq!(v["AutoplayAllowlist"], origin);
        let v = render("https://sso.school.ac.th:8443/realms/school");
        assert_eq!(
            v["VideoCaptureAllowedUrls"],
            serde_json::json!(["https://sso.school.ac.th:8443"])
        );
        let v = render("http://127.0.0.5:5556");
        for key in [
            "VideoCaptureAllowedUrls",
            "AudioCaptureAllowedUrls",
            "AutoplayAllowlist",
        ] {
            assert!(v.get(key).is_none(), "{key} for an http issuer");
        }
    }

    #[test]
    fn card_policy_fixtures_match_the_code() {
        let dir =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../image/tests/fixtures/card-policy");
        let update = std::env::var_os("ARBELLA_OS_UPDATE_FIXTURES").is_some();
        for (name, text) in card_policy_fixtures() {
            let f = dir.join(format!("{name}.json"));
            let text = format!("{text}\n");
            if update {
                fs::create_dir_all(&dir).unwrap();
                fs::write(&f, &text).unwrap();
            }
            let on_disk = fs::read_to_string(&f).unwrap_or_else(|e| {
                panic!(
                    "{}: {e} (ARBELLA_OS_UPDATE_FIXTURES=1 writes it)",
                    f.display()
                )
            });
            assert_eq!(
                on_disk,
                text,
                "{} is stale (ARBELLA_OS_UPDATE_FIXTURES=1 rewrites it)",
                f.display()
            );
            assert!(
                dir.join(format!("{name}.cases")).exists(),
                "{name}.cases is missing"
            );
            let open = name.starts_with("open");
            assert_eq!(
                crate::signin_handoff::cookies::card_hosts(&text)
                    == crate::signin_handoff::cookies::CardHosts::Any,
                open,
                "{name}"
            );
        }
    }

    #[test]
    fn device_blocks_from_chrome_policy() {
        let t = |text: &str| card_device_blocks(&toml::from_str::<toml::Table>(text).unwrap());
        assert_eq!(t(""), Some(vec![]));
        assert_eq!(
            t("URLBlocklist = \"facebook.com\""),
            Some(vec![]),
            "not a list"
        );
        assert_eq!(
            t("URLBlocklist = [\"facebook.com\", 3, \"\", \"facebook.com\", \"x.th\"]"),
            Some(vec!["facebook.com".to_string(), "x.th".to_string()])
        );
        assert_eq!(t("URLBlocklist = [\"facebook.com\", \"*\"]"), None);
        assert_eq!(t("URLBlocklist = [\" * \"]"), None);
        let many = format!(
            "URLBlocklist = [{}]",
            (0..MAX_CARD_DEVICE_BLOCKS + 5)
                .map(|i| format!("\"h{i}.th\""))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert_eq!(t(&many).unwrap().len(), MAX_CARD_DEVICE_BLOCKS);
    }

    /// The open card takes the guest's own blocklist: the card opens no site the guest could not.
    #[test]
    fn card_blocks_come_from_the_guest_view() {
        let root = tmp_root();
        let fx = Fixture::new(
            "[user_defaults.chrome_policy]\nURLBlocklist = [\"tiktok.com\"]\n\
             [[user_group]]\nid = \"guests\"\nname = \"Guests\"\nmatch = { guest = true }\n\
             [user_group.chrome_policy]\nURLBlocklist = [\"facebook.com\"]\n",
        );
        assert_eq!(
            run_joined(
                root.path(),
                &fx,
                &FakeRunner::new(),
                &mut SysState::default()
            ),
            vec![ok(ITEM)]
        );
        let v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(card_policy(root.path())).unwrap()).unwrap();
        assert_eq!(
            v["URLBlocklist"],
            serde_json::json!(["*", "chrome://*", "facebook.com"])
        );
        assert_eq!(v["URLAllowlist"][0], "https://*");
        assert_eq!(v["URLAllowlist"][1], "https://.platform.example:443");
        // A guest blocked from everything: the card reaches only the issuer.
        let root = tmp_root();
        let fx = Fixture::new("[user_defaults.chrome_policy]\nURLBlocklist = [\"*\"]\n");
        run_joined(
            root.path(),
            &fx,
            &FakeRunner::new(),
            &mut SysState::default(),
        );
        let v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(card_policy(root.path())).unwrap()).unwrap();
        assert_eq!(v["URLAllowlist"][0], "https://.platform.example:443");
    }
}
