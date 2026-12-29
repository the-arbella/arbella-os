//! Whether the settings of the computer's school are in force, and `pam-session`'s wait for them (#52).
//!
//! A join (or the choice of another school) stores the school's settings and returns; the agent applies them after it.
//! Until then the login policy and the user layer's index are the last school's, or missing. A person's session opens
//! only once both are the selected school's: [`before_open`] wakes the agent and waits, at most [`WAIT`]. An apply that
//! never succeeds does not close the computer: the guest goes on in the neutral config (everything blocked), and
//! everyone else is told to try again.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::io::Write;
use std::time::{Duration, Instant};

use super::render::{self, Index};
use super::switch::{self, Refusal, LOCK_WAIT};
use super::NEUTRAL_DIR;
use crate::login_queue;
use crate::runner::Runner;
use crate::school::{self, Schools};
use crate::system::login::{self, LoginPolicy, UserClass};
use crate::system::SysPaths;

/// How long a sign-in waits for the settings, after its join.
pub const WAIT: Duration = Duration::from_secs(45);
/// How often it looks.
const POLL: Duration = Duration::from_millis(200);

/// What [`before_open`] needs of the world.
pub struct World<'a> {
    pub paths: &'a SysPaths,
    pub runner: &'a dyn Runner,
    /// The installed login policy, read again at every look.
    pub policy: &'a dyn Fn() -> Option<LoginPolicy>,
    /// Whether the sign-in is still going on: `pam-session` outlives PAM's worker.
    pub wanted: &'a dyn Fn() -> bool,
    pub clock: &'a dyn Fn() -> Instant,
    pub sleep: &'a dyn Fn(Duration),
}

/// What the session opens with: read after the wait.
#[derive(Debug, Clone)]
pub struct Ready {
    pub policy: Option<LoginPolicy>,
    /// [`super::user_layer_on`].
    pub layer_on: bool,
    /// How long the sign-in may still wait for the session marker's lock.
    pub lock_wait: Duration,
}

/// Whether a session may open.
#[derive(Debug, Clone)]
pub enum Outcome {
    Open(Ready),
    Refused(Refusal),
    /// The sign-in is over: nothing may be opened or written for it.
    Cancelled,
}

/// The settings in force are those of the selected school, or, on a computer without one, no school's: `policy` and
/// the index are written by two steps of one apply, so both are asked. What cannot be read is not in force.
pub fn in_force(paths: &SysPaths, policy: Option<&LoginPolicy>) -> bool {
    let (Some(policy), Ok(schools)) = (policy, school::load(&paths.state_dir)) else {
        return false;
    };
    match schools.selected() {
        Some(s) => policy.user_layer && render::index_is_of(paths, &s.school_id),
        None => !policy.user_layer && !super::index_present(paths),
    }
}

/// The index `user` may be switched in from: the selected school's, and for a school account only when that is the
/// school of this sign-in ([`opens_under`]).
pub fn index_in_force(paths: &SysPaths, policy: &LoginPolicy, user: &str) -> Option<Index> {
    let schools = school::load(&paths.state_dir).ok()?;
    let id = &schools.selected()?.school_id;
    if !opens_under(&schools, Some(policy), user) {
        return None;
    }
    render::read_index(&paths.var_dir).filter(|i| i.settings.school.id == *id)
}

/// Whether the selected school's settings are the right ones for `user`. A school account's are its own school's (the
/// join notes it in `schools.json`), not those of a school the computer fell back to when that one was removed, or
/// that somebody else selected meanwhile; without a school there are none for it. Everyone else takes the computer as
/// it is.
fn opens_under(schools: &Schools, policy: Option<&LoginPolicy>, user: &str) -> bool {
    login::classify(user, policy) != UserClass::Sso
        || match (schools.school_of(user), schools.selected()) {
            (Some(own), Some(selected)) => own.school_id == selected.school_id,
            _ => false,
        }
}

/// Waits until the computer's settings are in force for `user` (the guest, a local or a school account; not a locked
/// exam app), telling them on `out`. Another person's open session is not waited for: it is the refusal.
pub fn before_open(w: &World, user: &str, uid: Option<u32>, out: &mut dyn Write) -> Outcome {
    let root = w.paths.root.as_path();
    let start = (w.clock)();
    let mut told = false;
    loop {
        let policy = (w.policy)();
        // Asked after the policy was read: nothing is opened for a sign-in cancelled during the last sleep
        if !(w.wanted)() {
            return Outcome::Cancelled;
        }
        let ready = in_force(w.paths, policy.as_ref());
        let waited = (w.clock)().saturating_duration_since(start);
        let left = WAIT.saturating_sub(waited);
        if !ready {
            if Refusal::from_marker(root, uid) == Refusal::Busy {
                return Outcome::Refused(Refusal::Busy);
            }
            if !left.is_zero() {
                if !told {
                    told = true;
                    let text = login::session_progress(w.runner, root);
                    let _ = writeln!(out, "{text}");
                    let _ = out.flush();
                    login_queue::wake_agent(w.runner);
                }
                (w.sleep)(POLL.min(left));
                continue;
            }
        }
        let layer_on = super::user_layer_on(root, w.paths, policy.as_ref());
        let opens = if ready {
            // Its school may have gone while it waited: that does not come back, so it is told at once
            school::load(&w.paths.state_dir).is_ok_and(|s| opens_under(&s, policy.as_ref(), user))
        } else {
            opens_anyway(w.paths, user, policy.as_ref(), layer_on)
        };
        if !opens {
            eprintln!(
                "agent pam-session: {user}: no school's settings are in force for them after {} s; denied",
                waited.as_secs()
            );
            return Outcome::Refused(Refusal::NotReady);
        }
        return Outcome::Open(Ready {
            policy,
            layer_on,
            lock_wait: left.max(LOCK_WAIT),
        });
    }
}

/// Who gets in although the settings never came into force. A school account never does: its session would not have its
/// school's rules. Without a user layer the others do, as on a free computer. With one only the guest does, in the
/// neutral config; asked before the guest's home is taken, since a refusal after that costs a cleanup.
fn opens_anyway(
    paths: &SysPaths,
    user: &str,
    policy: Option<&LoginPolicy>,
    layer_on: bool,
) -> bool {
    match login::classify(user, policy) {
        UserClass::Sso => false,
        _ if !layer_on => true,
        UserClass::Guest => {
            policy.is_some_and(|p| p.user_layer) && switch::can_switch_to(paths, NEUTRAL_DIR)
        }
        UserClass::Local | UserClass::Kiosk => false,
    }
}

#[cfg(test)]
mod tests;
