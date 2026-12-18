//! Joining a school at sign-in (design §6.2, protocol §4.1): pam-session, before the session of a school account opens
//! on a free computer.
//!
//! The login broker (authd patch 0007) leaves the person's access token in `/run/arbella-os/join/<login name>.json`
//! (`{"org","access_token","expires_at"}`, owner root, 0600, in a root 0700 directory). pam-session reads and deletes
//! it, posts `join` with the computer's credential and its serial and model from DMI, opens the answer's envelope
//! (protocol §5.3 with no current version), checks the settings, stores the school record and the envelope on the
//! encrypted root ([`crate::school::store`]) and only then writes `os-expected-org` and lets the session open
//! (MemberHasSchoolSettings). Any refusal or failure refuses the session with a sentence for the sign-in screen and
//! leaves the computer free: nothing is stored before every check passed.
//!
//! A free computer answered `secret_mismatch` makes a new credential and joins once more (rule 6, MemberCanJoin); a
//! second `secret_mismatch` refuses. A joined computer never joins.
//!
//! Model: `join/spec/Join.tla` (JoinSend, JoinReceive, RenewOnMismatch, OpenSession).

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;

use bundle::package;
use bundle::wire::{self, JoinRequest};
use bundle::{Descriptor, DeviceIdent};
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::client::{refusal_code, Client};
use crate::school::{self, School};
use crate::{credential, safefs};

/// Where the broker leaves the join tokens, under the system root.
pub const JOIN_DIR: &str = "run/arbella-os/join";
/// The whole join, the one retry included, takes at most this long: pam-session holds up the login screen.
pub const JOIN_DEADLINE: Duration = Duration::from_secs(45);
/// A join file is a few hundred bytes; an access token is at most a few KiB.
const MAX_JOIN_FILE: u64 = 64 * 1024;

/// Refusal sentences (msgids of `os-system`, [`crate::i18n::AGENT_MSGIDS`]).
pub const JOIN_NO_SCHOOL: &str =
    "This account does not belong to a school. Sign in with your school account.";
pub const JOIN_SCHOOL_NOT_ENABLED: &str =
    "Your school does not use this system yet. Ask your school's IT team.";
pub const JOIN_NO_SETTINGS: &str =
    "Your school has not published settings for its computers yet. Ask your school's IT team.";
pub const JOIN_SERIAL_HELD: &str =
    "This computer belongs to another school. That school has to remove it first.";
pub const JOIN_EXPIRED: &str = "Your sign-in has expired. Please sign in again.";
pub const JOIN_NETWORK: &str =
    "This computer could not reach your school. Check the network and try again.";
pub const JOIN_FAILED: &str =
    "This computer could not join your school. Try again, or ask your school's IT team.";

/// Why the session is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NoSchool,
    SchoolNotEnabled,
    NoSettings,
    SerialHeld,
    /// The access token was refused (`401`) or had expired.
    Expired,
    /// No answer, `503 unavailable`, or the deadline passed.
    Network,
    /// A joined computer: the person's issuer facts name another school.
    OtherSchool,
    /// Anything else: no usable join file, an envelope or settings that do not check out, a second
    /// `secret_mismatch`, a failure to store.
    Failed,
}

impl Refusal {
    /// The sentence for the sign-in screen (English; translated by the caller).
    pub fn msgid(self) -> &'static str {
        match self {
            Refusal::NoSchool => JOIN_NO_SCHOOL,
            Refusal::SchoolNotEnabled => JOIN_SCHOOL_NOT_ENABLED,
            Refusal::NoSettings => JOIN_NO_SETTINGS,
            Refusal::SerialHeld | Refusal::OtherSchool => JOIN_SERIAL_HELD,
            Refusal::Expired => JOIN_EXPIRED,
            Refusal::Network => JOIN_NETWORK,
            Refusal::Failed => JOIN_FAILED,
        }
    }

    /// The refusal for a refused join call's error code (`None`: no answer).
    fn of_code(code: Option<&str>) -> Refusal {
        match code {
            Some(wire::code::NO_SCHOOL) => Refusal::NoSchool,
            Some(wire::code::SCHOOL_NOT_ENABLED) => Refusal::SchoolNotEnabled,
            Some(wire::code::NO_SETTINGS) => Refusal::NoSettings,
            Some(wire::code::SERIAL_HELD) => Refusal::SerialHeld,
            Some(wire::code::UNAUTHORIZED) => Refusal::Expired,
            None | Some(wire::code::UNAVAILABLE) => Refusal::Network,
            Some(_) => Refusal::Failed,
        }
    }
}

/// How the join went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Joined {
    /// The computer was joined before: nothing was done.
    Before,
    /// It joined now.
    Now(School),
}

/// Where a join reads and writes.
pub struct JoinCtx<'a> {
    /// The system root (`/`): the join directory and `os-expected-org` are under it.
    pub root: &'a Path,
    /// The agent's state directory on the encrypted root.
    pub state_dir: &'a Path,
    /// DMI (`/sys/class/dmi/id`): the serial and the model.
    pub dmi_dir: &'a Path,
    pub descriptor: &'a Descriptor,
    /// The owner the join directory and file must have: root (0) in production, the test's own uid in tests.
    pub owner: u32,
}

/// The broker's join file.
#[derive(Deserialize)]
struct JoinFile {
    org: String,
    access_token: String,
    expires_at: String,
}

/// The person's token for one join.
struct Token {
    org: String,
    access_token: String,
}

/// Joins the computer for `user` (see the module docs). `now` decides whether the token has expired.
pub async fn join(cx: &JoinCtx<'_>, user: &str, now: DateTime<Utc>) -> Result<Joined, Refusal> {
    if let Some(s) =
        school::load(cx.state_dir).map_err(|e| failed("reading the school record", e))?
    {
        discard_token(cx, user);
        return joined_before(cx, user, now, &s);
    }
    let token = take_token(cx, user, now)?;
    let mut cred = {
        let lock = school::lock(cx.state_dir, school::LOCK_TIMEOUT)
            .map_err(|e| failed("taking the school lock", e))?;
        credential::load_or_create(&lock).map_err(|e| failed("the device credential", e))?
    };
    let req = JoinRequest {
        serial: crate::ident::serial_at(cx.dmi_dir),
        model: crate::ident::model_at(cx.dmi_dir),
    };
    let mut renewed = false;
    let answer = loop {
        let client = Client::new(&cx.descriptor.origin, cred.clone());
        match client.join(&token.access_token, &req).await {
            Ok(a) => break a,
            Err(e) => {
                let code = refusal_code(&e);
                if code.as_deref() == Some(wire::code::SECRET_MISMATCH) && !renewed {
                    log::warn!("join: secret_mismatch; making a new device credential and joining once more");
                    let lock = school::lock(cx.state_dir, school::LOCK_TIMEOUT)
                        .map_err(|e| failed("taking the school lock", e))?;
                    cred = credential::renew(&lock)
                        .map_err(|e| failed("renewing the device credential", e))?;
                    renewed = true;
                    continue;
                }
                match code.as_deref() {
                    Some(c) => log::warn!("join refused: {c}"),
                    None => log::warn!("join: no answer from the platform: {e:#}"),
                }
                return Err(Refusal::of_code(code.as_deref()));
            }
        }
    };
    if answer.school_id != token.org {
        log::warn!("join: the answer names another school than the token's org");
        return Err(Refusal::Failed);
    }
    let envelope = answer.package_bytes().map_err(|e| {
        log::warn!("join: {e}");
        Refusal::Failed
    })?;
    let opened = package::open(
        &envelope,
        std::slice::from_ref(&answer.content_key),
        &cx.descriptor.trust(),
        &answer.school_id,
        None,
    )
    .map_err(|e| {
        log::warn!("join: the settings package is refused: {}", e.code());
        Refusal::Failed
    })?;
    let ident = DeviceIdent {
        serial: req.serial.clone(),
        device_id: cred.device_id.clone(),
    };
    crate::apply::load_settings(&opened.contents, &ident).map_err(|e| {
        log::warn!("join: the settings are refused: {e}");
        Refusal::Failed
    })?;
    let lock = school::lock(cx.state_dir, school::LOCK_TIMEOUT)
        .map_err(|e| failed("taking the school lock", e))?;
    if let Some(s) =
        school::load(cx.state_dir).map_err(|e| failed("reading the school record", e))?
    {
        drop(lock);
        return joined_before(cx, user, now, &s);
    }
    // os-expected-org first: a school record without it would leave the broker treating the computer as free (any
    // school's member could sign in). A crash after this write and before the record leaves a free computer that only
    // the school's members can sign in to; the next free round removes the file.
    crate::system::login::write_expected_org(cx.root, &answer.school_id)
        .map_err(|e| failed("writing the expected school", e))?;
    let stored = school::store(
        &lock,
        &answer.school_id,
        &answer.school_name,
        &answer.content_key,
        opened.version,
        &envelope,
    );
    let s = match stored {
        Ok(s) => s,
        Err(e) => {
            if let Err(e) = crate::system::login::remove_expected_org(cx.root) {
                log::warn!("join: removing the expected school again: {e:#}");
            }
            return Err(failed("storing the settings", e));
        }
    };
    log::info!(
        "joined school {} with settings version {}",
        s.school_id,
        s.version
    );
    Ok(Joined::Now(s))
}

/// A joined computer: the session opens unless the person's issuer facts name another school; os-expected-org is
/// written again for the stored school (the broker must never see a joined computer as free).
fn joined_before(
    cx: &JoinCtx<'_>,
    user: &str,
    now: DateTime<Utc>,
    s: &School,
) -> Result<Joined, Refusal> {
    use crate::user_layer::facts::{peek_facts, FactsOutcome};
    if let FactsOutcome::Facts(f) = peek_facts(cx.root, user, now.into()) {
        if f.org != s.school_id {
            log::warn!("join: the person's facts name another school than this computer's");
            return Err(Refusal::OtherSchool);
        }
    }
    crate::system::login::write_expected_org(cx.root, &s.school_id)
        .map_err(|e| failed("writing the expected school", e))?;
    Ok(Joined::Before)
}

fn failed(what: &str, e: anyhow::Error) -> Refusal {
    log::warn!("join: {what}: {e:#}");
    Refusal::Failed
}

/// Reads and deletes the join file of `user`. Refused: a login name that is not a safe file name, no join directory
/// or file, a directory or file that is not owned by [`JoinCtx::owner`] with no group or other access, a symlink or
/// anything but a regular file, a malformed file, an expired token ([`Refusal::Expired`]). The file is deleted
/// whenever it exists (a symlink: the link itself), before any refusal.
fn take_token(cx: &JoinCtx<'_>, user: &str, now: DateTime<Utc>) -> Result<Token, Refusal> {
    if !crate::system::login::user_name_ok(user) || user.contains('/') || user.starts_with('.') {
        log::warn!("join: the login name is not usable as a file name");
        return Err(Refusal::Failed);
    }
    let name = format!("{}.json", user.to_ascii_lowercase());
    let dir = safefs::open_dir(cx.root, Path::new(JOIN_DIR), false)
        .map_err(|e| failed("no join directory", e))?;
    private_to(&dir, cx.owner).map_err(|e| failed("the join directory", e))?;
    let bytes = read_and_delete(&dir, &name, cx.owner).map_err(|e| failed("the join file", e))?;
    let f: JoinFile = serde_json::from_slice(&bytes).map_err(|_| {
        log::warn!("join: the join file is malformed");
        Refusal::Failed
    })?;
    if f.access_token.is_empty() || !wire::is_ident(&f.org) {
        log::warn!("join: the join file has no token or no school");
        return Err(Refusal::Failed);
    }
    let expires = DateTime::parse_from_rfc3339(&f.expires_at).map_err(|_| {
        log::warn!("join: the join file's expiry is not RFC 3339");
        Refusal::Failed
    })?;
    if expires.with_timezone(&Utc) <= now {
        log::warn!("join: the access token has expired");
        return Err(Refusal::Expired);
    }
    Ok(Token {
        org: f.org,
        access_token: f.access_token,
    })
}

/// Deletes the join file the broker left at this sign-in, unread: on a joined computer it is a live access token
/// nobody needs (the entry is unlinked, a symlink is not followed). Nothing to delete is no error.
fn discard_token(cx: &JoinCtx<'_>, user: &str) {
    if !crate::system::login::user_name_ok(user) || user.contains('/') || user.starts_with('.') {
        return;
    }
    let name = format!("{}.json", user.to_ascii_lowercase());
    if let Ok(dir) = safefs::open_dir(cx.root, Path::new(JOIN_DIR), false) {
        let _ = rustix::fs::unlinkat(&dir, name.as_str(), rustix::fs::AtFlags::empty());
    }
}

/// `fd` is owned by `owner` with no group or other access.
fn private_to(fd: impl std::os::fd::AsFd, owner: u32) -> anyhow::Result<()> {
    let st = rustix::fs::fstat(fd).map_err(std::io::Error::from)?;
    let mode = st.st_mode as u32;
    if st.st_uid != owner || mode & 0o077 != 0 {
        anyhow::bail!(
            "owner {}, mode {:o} (expected owner {owner}, no group or other access)",
            st.st_uid,
            mode & 0o7777
        );
    }
    Ok(())
}

/// Opens `name` (`O_NOFOLLOW`), checks it through the open file, reads it and deletes it. Any entry of that name is
/// deleted, also when it cannot be read (a directory is left: unlink fails on it).
fn read_and_delete(dir: &OwnedFd, name: &str, owner: u32) -> anyhow::Result<Vec<u8>> {
    let opened = safefs::open_file_at(dir, name);
    let _ = rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty());
    let f = opened?.ok_or_else(|| anyhow::anyhow!("there is no join file for this login"))?;
    let st = rustix::fs::fstat(&f).map_err(std::io::Error::from)?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
        anyhow::bail!("not a regular file");
    }
    private_to(&f, owner)?;
    let mut buf = Vec::new();
    (&f).take(MAX_JOIN_FILE + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_JOIN_FILE {
        anyhow::bail!("larger than {MAX_JOIN_FILE} bytes");
    }
    Ok(buf)
}

/// pam-session's join for a school account on this computer: `None` when the session may open, else the refusal's
/// sentence (English). Production paths; the descriptor from the image.
pub fn at_sign_in(user: &str) -> Option<&'static str> {
    let root = Path::new("/");
    let descriptor = match crate::apply::load_descriptor(root) {
        Ok(d) => d,
        Err(e) => return Some(failed("the platform descriptor", e).msgid()),
    };
    let cfg = crate::config::AgentConfig::default();
    let cx = JoinCtx {
        root,
        state_dir: &cfg.state_dir,
        dmi_dir: &cfg.dmi_dir,
        descriptor: &descriptor,
        owner: 0,
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return Some(failed("starting the runtime", e.into()).msgid()),
    };
    let r = rt.block_on(async {
        tokio::time::timeout(JOIN_DEADLINE, join(&cx, user, Utc::now()))
            .await
            .unwrap_or_else(|_| {
                log::warn!("join: no answer within {} s", JOIN_DEADLINE.as_secs());
                Err(Refusal::Network)
            })
    });
    match r {
        Ok(_) => None,
        Err(refusal) => Some(refusal.msgid()),
    }
}

#[cfg(test)]
pub(crate) mod tests;
