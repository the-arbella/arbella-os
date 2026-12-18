//! The log of the PAM entry points. pam_exec runs `agent pam-session` with its stderr joined to the stdout it shows
//! the person (or to /dev/null), so log lines go to the system log socket instead, which journald reads: one
//! datagram `<priority>os-agent[pid]: message` per line (facility auth), found with `journalctl -t os-agent`.

use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;

/// The system log socket (journald's `systemd-journald-dev-log.socket`).
pub const SOCKET: &str = "/dev/log";
/// The syslog identifier of the lines.
pub const IDENT: &str = "os-agent";
const FACILITY_AUTH: u8 = 4;

/// Sends each record to a syslog datagram socket; a line that cannot be sent is dropped (logging never fails a
/// sign-in).
pub struct SyslogLog {
    socket: PathBuf,
}

impl SyslogLog {
    pub fn new(socket: impl Into<PathBuf>) -> SyslogLog {
        SyslogLog {
            socket: socket.into(),
        }
    }
}

/// The datagram of one record.
fn line(level: log::Level, pid: u32, msg: &std::fmt::Arguments<'_>) -> String {
    let severity = match level {
        log::Level::Error => 3,
        log::Level::Warn => 4,
        log::Level::Info => 6,
        log::Level::Debug | log::Level::Trace => 7,
    };
    format!("<{}>{IDENT}[{pid}]: {msg}", FACILITY_AUTH * 8 + severity)
}

impl log::Log for SyslogLog {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= log::max_level()
    }
    fn log(&self, r: &log::Record) {
        if let Ok(s) = UnixDatagram::unbound() {
            let _ = s.send_to(
                line(r.level(), std::process::id(), r.args()).as_bytes(),
                &self.socket,
            );
        }
    }
    fn flush(&self) {}
}

/// Makes [`SOCKET`] the process's log at level info.
pub fn install() {
    let logger: &'static SyslogLog = Box::leak(Box::new(SyslogLog::new(SOCKET)));
    if log::set_logger(logger).is_ok() {
        log::set_max_level(log::LevelFilter::Info);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use log::Log as _;

    #[test]
    fn lines_reach_the_socket_with_priority_and_ident() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_nonblocking(true).unwrap();
        let log = SyslogLog::new(&path);
        log.log(
            &log::Record::builder()
                .level(log::Level::Warn)
                .args(format_args!("join refused: school_not_enabled"))
                .build(),
        );
        let mut buf = [0u8; 512];
        let n = rx.recv(&mut buf).expect("a datagram");
        let got = std::str::from_utf8(&buf[..n]).unwrap();
        let want = format!(
            "<36>os-agent[{}]: join refused: school_not_enabled",
            std::process::id()
        );
        assert_eq!(got, want);
    }
}
