//! Joining a school, or selecting a held one, at sign-in (design §6.2, §6.3, §6.10, protocol §4.1): pam-session,
//! before the session of a school account opens.
//!
//! The person's school is the `org` of the join file the login broker (authd patch 0007) left for this sign-in in
//! `/run/arbella-os/join/<login name>.json` (`{"org","access_token","expires_at"}`, owner root, 0600, in a root 0700
//! directory; read and deleted here), else the `org` of the person's issuer facts, else the school this computer has on
//! record for them, which must be the selected one (Join.tla SignInNoFacts): the schools may have changed since the card
//! opened, so without facts a sign-in never changes a record and never selects a school; anybody else is refused.
//!
//! - A school the computer holds is selected (Join.tla SignInHeld): the index of schools and `os-expected-org` name
//!   it, the account's school becomes it, and the session opens with its stored settings. No network.
//! - Any other school is joined (SignInJoin): `POST join` with the credential made for that school only (protocol
//!   §3.1; made and stored before the first call, reused by a retried join) and the serial and model from DMI; the
//!   answer's envelope is opened (protocol §5.3 with no current version) and its settings checked; then, under the
//!   school lock, `os-expected-org` names the school (CommitFirst) and the school's record with its credential, key
//!   and envelope is stored, selected and made the account's school (CommitSecond, [`crate::school::commit_join`]).
//!   Only then does the session open (MemberHasSchoolSettings). `secret_mismatch` renews the credential of that
//!   unjoined school and joins once more (rule 5, MemberCanJoin); a second one refuses. A joined school's credential
//!   is never renewed. Any refusal or failure refuses the session with a sentence for the sign-in screen and leaves
//!   the schools as they were.
//!
//! When the sign-in ends, opened or refused, the new person's marker ([`NEW_PERSON`]) goes (EndNew). pam-session wakes
//! the resident agent at every sign-in (`login_queue`); it reads the schools again and applies the selected one.
//!
//! Model: `join/spec/Join.tla` (SignInHeld, SignInNoFacts, SignInJoin, JoinReceive, JoinCommit, RenewOnMismatch,
//! SessionOpen, EndNew).

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;

use bundle::package;
use bundle::settings::DeviceIdent;
use bundle::wire::{self, JoinRequest};
use bundle::Descriptor;
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::client::{refusal_code, Client};
use crate::safefs;
use crate::school::{self, NewSchool, School};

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
pub const JOIN_LICENCE_NEEDED: &str =
    "This computer needs a licence from your school. You can still use it as a guest.";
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
    /// The school has no licence for this computer.
    LicenceNeeded,
    /// The access token was refused (`401`) or had expired.
    Expired,
    /// No answer, `503 unavailable`, or the deadline passed.
    Network,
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
            Refusal::LicenceNeeded => JOIN_LICENCE_NEEDED,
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
            Some(wire::code::LICENCE_NEEDED) => Refusal::LicenceNeeded,
            Some(wire::code::UNAUTHORIZED) => Refusal::Expired,
            None | Some(wire::code::UNAVAILABLE) => Refusal::Network,
            Some(_) => Refusal::Failed,
        }
    }
}

/// The marker of a new person's card on the sign-in screen (design §6.10, plan Task 10 interface item 3), under the
/// system root: the broker admits any school's member while it exists. Volatile (`/run`), so gone at every boot.
pub const NEW_PERSON: &str = "run/arbella-os/new-person";

/// How the sign-in went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Joined {
    /// The person's school was held: it is selected now.
    Held(String),
    /// The computer joined the person's school now; it is selected.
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
    expires_at: DateTime<Utc>,
}

/// Selects or joins the school of `user` (see the module docs). `now` decides whether the token has expired.
pub async fn join(cx: &JoinCtx<'_>, user: &str, now: DateTime<Utc>) -> Result<Joined, Refusal> {
    let token = take_token(cx, user)?;
    let org = match &token {
        Some(t) => Some(t.org.clone()),
        None => facts_org(cx, user, now),
    };
    let Some(org) = org else {
        return select_recorded(cx, user);
    };
    let schools = school::load(cx.state_dir).map_err(|e| failed("reading the schools", e))?;
    if schools.get(&org).is_some() {
        return select_held(cx, user, &org);
    }
    let Some(token) = token else {
        log::warn!("join: the person's school is not held and there is no join file");
        return Err(Refusal::Failed);
    };
    if token.expires_at <= now {
        log::warn!("join: the access token has expired");
        return Err(Refusal::Expired);
    }
    let mut cred = {
        let lock = school::lock(cx.state_dir, school::LOCK_TIMEOUT)
            .map_err(|e| failed("taking the school lock", e))?;
        school::credential_for_join(&lock, &org).map_err(|e| failed("the device credential", e))?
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
                    log::warn!(
                        "join: secret_mismatch; making a new device credential for this school and joining once more"
                    );
                    let lock = school::lock(cx.state_dir, school::LOCK_TIMEOUT)
                        .map_err(|e| failed("taking the school lock", e))?;
                    cred = school::renew_for_join(&lock, &org)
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
    if answer.school_id != org {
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
    let settings = crate::apply::load_settings(&opened.contents, &ident).map_err(|e| {
        log::warn!("join: the settings are refused: {e}");
        Refusal::Failed
    })?;
    let lock = school::lock(cx.state_dir, school::LOCK_TIMEOUT)
        .map_err(|e| failed("taking the school lock", e))?;
    let before = school::load(cx.state_dir).map_err(|e| failed("reading the schools", e))?;
    if before.get(&org).is_some() {
        drop(lock);
        return select_held(cx, user, &org);
    }
    // CommitFirst: os-expected-org names the school before its record exists. A crash between the two writes leaves
    // the file naming a school (never a joined computer that admits every school); the next login step writes it
    // again for the selected school.
    crate::system::login::write_expected_org(cx.root, &org)
        .map_err(|e| failed("writing the expected school", e))?;
    // CommitSecond.
    let stored = school::commit_join(
        &lock,
        cx.root,
        &NewSchool {
            school_id: &org,
            school_name: &answer.school_name,
            credential: &cred,
            key: &answer.content_key,
            version: opened.version,
            envelope: &envelope,
            login: user,
        },
    );
    let s = match stored {
        Ok(s) => s,
        Err(e) => {
            let back = match before.selected() {
                Some(sel) => crate::system::login::write_expected_org(cx.root, &sel.school_id),
                None => crate::system::login::remove_expected_org(cx.root),
            };
            if let Err(e) = back {
                log::warn!("join: writing the expected school back: {e:#}");
            }
            return Err(failed("storing the settings", e));
        }
    };
    let logo = school::logo_of(&opened.contents, &settings.settings);
    if let Err(e) = school::publish_logo(cx.root, &org, logo.as_deref()) {
        log::warn!("join: the school's logo: {e:#}");
    }
    match school::load(cx.state_dir) {
        Ok(after) => school::publish(cx.root, &after),
        Err(e) => log::warn!("join: reading the schools back: {e:#}"),
    }
    drop(lock);
    log::info!(
        "joined school {} with settings version {}",
        s.school_id,
        s.version
    );
    Ok(Joined::Now(s))
}

/// The person's school is held: it becomes the selected one and the account's school, and `os-expected-org` names it
/// (SignInHeld), under the school lock.
fn select_held(cx: &JoinCtx<'_>, user: &str, org: &str) -> Result<Joined, Refusal> {
    let lock = school::lock(cx.state_dir, school::LOCK_TIMEOUT)
        .map_err(|e| failed("taking the school lock", e))?;
    select_locked(cx, &lock, user, org)
}

/// Neither a join file nor facts name the person's school: it is the one on record for them, and only when it is the
/// selected one (SignInNoFacts). Both are read under the school lock, so neither changes before the session's school is
/// written.
fn select_recorded(cx: &JoinCtx<'_>, user: &str) -> Result<Joined, Refusal> {
    let lock = school::lock(cx.state_dir, school::LOCK_TIMEOUT)
        .map_err(|e| failed("taking the school lock", e))?;
    let schools = school::load(cx.state_dir).map_err(|e| failed("reading the schools", e))?;
    match (schools.school_of(user), schools.selected()) {
        (Some(own), Some(selected)) if own.school_id == selected.school_id => {
            select_locked(cx, &lock, user, &own.school_id)
        }
        _ => {
            log::warn!(
                "join: no facts for this sign-in, and the person is not on record in the selected school"
            );
            Err(Refusal::Failed)
        }
    }
}

fn select_locked(
    cx: &JoinCtx<'_>,
    lock: &school::Lock,
    user: &str,
    org: &str,
) -> Result<Joined, Refusal> {
    if !school::select(lock, cx.root, org, Some(user))
        .map_err(|e| failed("selecting the school", e))?
    {
        log::warn!("join: the person's school was removed meanwhile");
        return Err(Refusal::Failed);
    }
    crate::system::login::write_expected_org(cx.root, org)
        .map_err(|e| failed("writing the expected school", e))?;
    Ok(Joined::Held(org.to_string()))
}

/// The `org` of the person's fresh issuer facts (read, not taken: the user layer takes them later).
fn facts_org(cx: &JoinCtx<'_>, user: &str, now: DateTime<Utc>) -> Option<String> {
    use crate::user_layer::facts::{peek_facts, FactsOutcome};
    match peek_facts(cx.root, user, now.into()) {
        FactsOutcome::Facts(f) => Some(f.org),
        _ => None,
    }
}

fn failed(what: &str, e: anyhow::Error) -> Refusal {
    log::warn!("join: {what}: {e:#}");
    Refusal::Failed
}

/// Reads and deletes the join file of `user`; `None` when there is none (no join directory or no file). Refused: a
/// login name that is not a safe file name, a directory or file that is not owned by [`JoinCtx::owner`] with no group
/// or other access, a symlink or anything but a regular file, a malformed file. The file is deleted whenever it exists
/// (a symlink: the link itself), before any refusal. Whether the token has expired is decided where it is used.
fn take_token(cx: &JoinCtx<'_>, user: &str) -> Result<Option<Token>, Refusal> {
    if !crate::system::login::user_name_ok(user) || user.contains('/') || user.starts_with('.') {
        log::warn!("join: the login name is not usable as a file name");
        return Err(Refusal::Failed);
    }
    let name = format!("{}.json", user.to_ascii_lowercase());
    let dir = match safefs::open_dir(cx.root, Path::new(JOIN_DIR), false) {
        Ok(d) => d,
        Err(e) if crate::credential::not_found(&e) => return Ok(None),
        Err(e) => return Err(failed("the join directory", e)),
    };
    private_to(&dir, cx.owner).map_err(|e| failed("the join directory", e))?;
    let Some(bytes) =
        read_and_delete(&dir, &name, cx.owner).map_err(|e| failed("the join file", e))?
    else {
        return Ok(None);
    };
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
    Ok(Some(Token {
        org: f.org,
        access_token: f.access_token,
        expires_at: expires.with_timezone(&Utc),
    }))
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

/// Opens `name` (`O_NOFOLLOW`), checks it through the open file, reads it and deletes it; `None` when there is no
/// entry of that name. Any entry of that name is deleted, also when it cannot be read (a directory is left: unlink
/// fails on it).
fn read_and_delete(dir: &OwnedFd, name: &str, owner: u32) -> anyhow::Result<Option<Vec<u8>>> {
    let opened = safefs::open_file_at(dir, name);
    let _ = rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty());
    let Some(f) = opened? else {
        return Ok(None);
    };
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
    Ok(Some(buf))
}

/// pam-session's sign-in of a school account on this computer: `None` when the session may open, else the refusal's
/// sentence (English). Production paths; the descriptor from the image.
pub fn at_sign_in(user: &str) -> Option<&'static str> {
    sign_in_at(Path::new("/"), user)
}

/// [`at_sign_in`] under `root`. Whatever the outcome, the person's join file (with its access token) and the new
/// person's marker go: nothing of this sign-in stays behind.
fn sign_in_at(root: &Path, user: &str) -> Option<&'static str> {
    let r = sign_in(root, user);
    discard_join_file(root, user);
    end_new_person(root);
    r
}

/// Removes `user`'s join file when the join did not read it (a refusal before it, a timeout). A missing file is no
/// error.
fn discard_join_file(root: &Path, user: &str) {
    if !crate::system::login::user_name_ok(user) || user.contains('/') || user.starts_with('.') {
        return;
    }
    let p = root
        .join(JOIN_DIR)
        .join(format!("{}.json", user.to_ascii_lowercase()));
    if let Err(e) = std::fs::remove_file(p) {
        if e.kind() != std::io::ErrorKind::NotFound {
            log::warn!("removing the join file: {e}");
        }
    }
}

/// The end of a sign-in, opened or refused (EndNew): the new person's marker goes. A missing marker is no error.
pub fn end_new_person(root: &Path) {
    if let Err(e) = std::fs::remove_file(root.join(NEW_PERSON)) {
        if e.kind() != std::io::ErrorKind::NotFound {
            log::warn!("removing the new person's marker: {e}");
        }
    }
}

fn sign_in(root: &Path, user: &str) -> Option<&'static str> {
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
