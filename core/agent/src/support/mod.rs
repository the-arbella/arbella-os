//! Feedback on the machine (design `docs/specs/2026-12-18-settings-and-binding-design.md` §6.11, protocol §4.7): the
//! local half.
//!
//! - [`host`]: `agent support host`, the root service behind `/run/os-support/support.sock`; checks a ticket from the
//!   Feedback button, decides who sent it ([`identity`]), queues it ([`store`]) and starts the sender ([`kick_sender`]).
//! - [`native_host`]: `agent support native-host`, the kiosk extension's native messaging host, which
//!   forwards to the same socket.
//! - [`send`]: sending a queued ticket and its logs to the platform (`POST support`, then the `PUT`), in
//!   `os-upload.service`: the host queues a `support` item in the upload queue beside the store item.

pub mod host;
pub mod identity;
pub mod native_host;
pub mod send;
pub mod store;

use std::ffi::OsString;
use std::process::ExitCode;

use crate::runner::Runner;

/// The socket the dialogs and the native host connect to (`os-support.socket`).
pub const SOCKET_PATH: &str = "/run/os-support/support.sock";
/// The local queue ([`store::Store`]).
pub const QUEUE_DIR: &str = "/var/lib/arbella-os/support-queue";
/// The longest request line.
pub const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;
/// The largest screenshot (decoded PNG).
pub const MAX_SCREENSHOT_BYTES: usize = 5 * 1024 * 1024;
/// The oneshot unit that sends queued uploads and feedback tickets: [`crate::upload::SERVICE`].
pub const UPLOAD_UNIT: &str = "os-upload.service";
/// After a ticket is queued (its `support` item is in the upload queue): start the sender without waiting for
/// it, through [`crate::upload::kick`]. Best effort: when it fails, the sender's timer and the network hook send the
/// queue later.
pub fn kick_sender(runner: &dyn Runner) {
    crate::upload::kick(runner);
}

/// `agent support host | native-host [what Chrome appends…]` (`args` are the ones after `support`).
pub fn main(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let sub = args.next();
    match sub.as_ref().and_then(|s| s.to_str()) {
        Some("host") if args.next().is_none() => match host::main() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("Error: {e:#}");
                ExitCode::FAILURE
            }
        },
        Some("native-host") => native_host::main(),
        _ => {
            eprintln!("usage: agent support host | native-host");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests;
