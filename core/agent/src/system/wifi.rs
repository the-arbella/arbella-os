//! Wi-Fi: the computer's `wifi` list (`ctx.device.settings.wifi`) is written as NetworkManager system connections
//! (`/etc/NetworkManager/system-connections/arbella-os-<slug(ssid)>.nmconnection`, root 0600, empty `permissions=` so
//! every user may use them), so the machine connects already at the sign-in screen. Personal Wi-Fi only: a network with a
//! `password` is WPA-PSK, one without is open. The list is the full set of our networks: the ones it does not name are
//! removed. A free computer (no settings) knows none of ours: [`free`] removes them all (the person joins a network on
//! the sign-in screen, which NetworkManager keeps as its own connection).
//!
//! - Only `arbella-os-*.nmconnection` files are ours: connections IT added on the machine (other file names) are left
//!   alone.
//! - The settings parser has already refused invalid and duplicate networks.
//! - Any file change (or an earlier failed `nmcli connection reload`, or an unreadable state) triggers a reload:
//!   NetworkManager does not watch this directory. At boot, `os-agent-local` runs after `NetworkManager.service`, so the
//!   reload reaches it.
//! - When an administrator edits one of our connections on the machine, Ubuntu's NM moves it to
//!   `/etc/netplan/90-NM-<uuid>.yaml` and deletes our file; from then on that UUID follows the netplan copy. Our UUID
//!   derives from the SSID, so the next round deletes that yaml, writes our file back and reloads (NM's reload
//!   regenerates netplan connections): the school's networks follow the settings. Other netplan files (connections IT
//!   added) are left alone.
//! - The password appears only in the 0600 connection file: never in reports, logs, command lines or `SysState`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result};
use bundle::settings::Wifi;
use bundle::{Descriptor, ItemResult};
use sha2::{Digest, Sha256};

use super::text::{keyfile_escape, slug};
use super::{failed, ok, Env, Step};
use crate::apply::{is_not_found, ApplyContext};
use crate::runner::{run_ok, Cmd};
use crate::safefs;

/// The connection directory (relative to the system root).
pub const CONN_DIR: &str = "etc/NetworkManager/system-connections";
/// Our file name prefix and suffix; other files are not ours.
pub const PREFIX: &str = "arbella-os-";
pub const SUFFIX: &str = ".nmconnection";
/// Where Ubuntu's NM writes netplan connections (relative to the system root); a connection it moves there is named
/// `90-NM-<uuid>.yaml`.
pub const NETPLAN_DIR: &str = "etc/netplan";
/// The report item for step-level failures (directory unopenable, removal or reload failed).
pub const ITEM: &str = "wifi";

pub fn step() -> Step {
    Step {
        name: "wifi",
        fast: true,
        run,
        free: Some(free),
    }
}

fn item(ssid: &str) -> String {
    format!("wifi:{ssid}")
}

/// The file name: `arbella-os-<slug(ssid)>.nmconnection`.
pub fn file_name(ssid: &str) -> String {
    format!("{PREFIX}{}{SUFFIX}", slug(ssid))
}

/// The first 16 bytes of `sha256("mastersos-wifi:" + ssid)` with the UUIDv4 version and variant
/// bits set. The same SSID always gets the same UUID.
pub fn uuid(ssid: &str) -> String {
    let d = Sha256::digest(format!("mastersos-wifi:{ssid}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = crate::apply::hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// `id` is for people only: control characters other than `\t`, `\n`, `\r` (such as NUL, `\v`,
/// `\f`, DEL) become `?` — NUL truncates or breaks the whole file, and GLib strips a leading `\v`
/// or `\f` as whitespace. The connection matches on `ssid` (a byte list, verbatim), unaffected.
fn display_id(ssid: &str) -> String {
    ssid.chars()
        .map(|c| match c {
            '\t' | '\n' | '\r' => c,
            c if c.is_control() => '?',
            c => c,
        })
        .collect()
}

/// Renders one connection: (file name, keyfile text). `ssid` is always a byte list (`104;105;`): NetworkManager may read
/// a string value containing `;` as a byte list, and a byte list is unambiguous. Values go through `keyfile_escape`.
pub fn render_keyfile(w: &Wifi) -> (String, String) {
    let mut ssid_bytes = String::new();
    for b in w.ssid.as_bytes() {
        ssid_bytes.push_str(&format!("{b};"));
    }
    let mut t = format!(
        "[connection]\nid={}\nuuid={}\ntype=wifi\nautoconnect=true\npermissions=\n\n\
         [wifi]\nmode=infrastructure\nssid={ssid_bytes}\nhidden={}\n\n",
        keyfile_escape(&display_id(&w.ssid)),
        uuid(&w.ssid),
        w.hidden,
    );
    if let Some(password) = &w.password {
        t.push_str(&format!(
            "[wifi-security]\nkey-mgmt=wpa-psk\npsk={}\n\n",
            keyfile_escape(password)
        ));
    }
    t.push_str("[ipv4]\nmethod=auto\n\n[ipv6]\nmethod=auto\n");
    (file_name(&w.ssid), t)
}

/// The computer's networks; every other `arbella-os-*` connection is removed.
fn run(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
    apply(&env.paths.root, env, &ctx.device.settings.wifi)
}

/// A free computer knows none of our networks.
fn free(_: &Descriptor, env: &mut Env) -> Vec<ItemResult> {
    apply(&env.paths.root, env, &[])
}

fn apply(root: &Path, env: &mut Env, list: &[Wifi]) -> Vec<ItemResult> {
    let mut out = Vec::new();
    // File name -> (report item, text).
    let mut want: BTreeMap<String, (String, String)> = BTreeMap::new();
    // The UUIDs still ours this round.
    let mut uuids = BTreeSet::new();
    for w in list {
        uuids.insert(uuid(&w.ssid));
        let (name, text) = render_keyfile(w);
        want.insert(name, (item(&w.ssid), text));
    }

    let dir = match safefs::open_dir(root, Path::new(CONN_DIR), true) {
        Ok(d) => d,
        Err(e) => {
            out.extend(
                want.values()
                    .map(|(it, _)| failed(it, format!("cannot open /{CONN_DIR}: {e:#}"))),
            );
            return out;
        }
    };

    let mut changed = false;
    for (name, (it, text)) in &want {
        match safefs::write_at(&dir, name, text.as_bytes(), 0o600)
            .with_context(|| format!("writing /{CONN_DIR}/{name}"))
        {
            Ok(c) => {
                changed |= c;
                out.push(ok(it));
            }
            Err(e) => out.push(failed(it, format!("{e:#}"))),
        }
    }

    // Each old file that cannot be removed is reported; the rest are still removed.
    let (removed, errors) = remove_stale(&dir, &want);
    changed |= removed;
    out.extend(errors.into_iter().map(|e| failed(ITEM, e)));
    // Record the `arbella-os-*` files really on disk (including failed writes and removals); if the directory cannot be
    // listed, the record stays as it was.
    match ours_on_disk(&dir) {
        Ok(names) => env.sys.wifi = names,
        Err(e) => out.push(failed(ITEM, format!("{e:#}"))),
    }

    // Our connections NM moved into netplan: reclaim this round's UUIDs and the recorded ones. A UUID leaves the record
    // only once netplan is confirmed not to have its yaml (removed, never there, or no /etc/netplan); when that cannot
    // be confirmed the record is kept whole and the next round tries again.
    let ours: BTreeSet<String> = uuids.union(&env.sys.wifi_uuids).cloned().collect();
    let reclaim = take_back_from_netplan(root, &ours);
    changed |= reclaim.removed;
    out.extend(reclaim.errors.into_iter().map(|e| failed(ITEM, e)));
    env.sys.wifi_uuids = match reclaim.left {
        Some(left) => uuids.union(&left).cloned().collect(),
        None => ours,
    };

    if changed {
        env.sys.wifi_reload_pending = true;
    }
    if env.sys.wifi_reload_pending || env.sys.load_failed {
        match run_ok(env.runner, Cmd::new("nmcli", &["connection", "reload"])) {
            Ok(_) => env.sys.wifi_reload_pending = false,
            Err(e) => out.push(failed(ITEM, format!("{e:#}"))),
        }
    }
    out
}

/// The result of [`take_back_from_netplan`].
struct Reclaim {
    /// At least one was removed.
    removed: bool,
    /// The UUIDs still in netplan (removal failed); `None`: the directory is unreadable, so which
    /// remain is unknown.
    left: Option<BTreeSet<String>>,
    errors: Vec<String>,
}

/// Removes `/etc/netplan/90-NM-<uuid>.yaml` for each of `uuids`, going on past a failure. A
/// missing directory is left missing.
fn take_back_from_netplan(root: &Path, uuids: &BTreeSet<String>) -> Reclaim {
    let unknown = |e: anyhow::Error| Reclaim {
        removed: false,
        left: None,
        errors: vec![format!("{e:#}")],
    };
    let dir = match safefs::open_dir(root, Path::new(NETPLAN_DIR), false) {
        Ok(d) => d,
        Err(e) if is_not_found(&e) => {
            return Reclaim {
                removed: false,
                left: Some(BTreeSet::new()),
                errors: vec![],
            }
        }
        Err(e) => return unknown(e.context(format!("opening /{NETPLAN_DIR}"))),
    };
    let present: BTreeSet<String> = match safefs::list_at(&dir) {
        Ok(v) => v.into_iter().collect(),
        Err(e) => return unknown(e.context(format!("listing /{NETPLAN_DIR}"))),
    };
    let mut r = Reclaim {
        removed: false,
        left: Some(BTreeSet::new()),
        errors: vec![],
    };
    for u in uuids {
        let name = format!("90-NM-{u}.yaml");
        if !present.contains(&name) {
            continue;
        }
        match safefs::remove_at(&dir, &name) {
            Ok(()) => r.removed = true,
            Err(e) => {
                r.errors.push(format!(
                    "{:#}",
                    e.context(format!("removing /{NETPLAN_DIR}/{name}"))
                ));
                if let Some(l) = r.left.as_mut() {
                    l.insert(u.clone());
                }
            }
        }
    }
    r
}

/// Our files in the directory (`arbella-os-*.nmconnection`).
fn ours_on_disk(dir: &std::os::fd::OwnedFd) -> Result<BTreeSet<String>> {
    Ok(safefs::list_at(dir)
        .with_context(|| format!("listing /{CONN_DIR}"))?
        .into_iter()
        .filter(|n| n.starts_with(PREFIX) && n.ends_with(SUFFIX))
        .collect())
}

/// Removes the `arbella-os-*.nmconnection` files not in `want`, going on past a failure. Returns (whether any was
/// removed, errors).
fn remove_stale(
    dir: &std::os::fd::OwnedFd,
    want: &BTreeMap<String, (String, String)>,
) -> (bool, Vec<String>) {
    let names = match ours_on_disk(dir) {
        Ok(n) => n,
        Err(e) => return (false, vec![format!("{e:#}")]),
    };
    let mut removed = false;
    let mut errors = Vec::new();
    for name in names {
        if want.contains_key(&name) {
            continue;
        }
        match safefs::remove_at(dir, &name) {
            Ok(()) => removed = true,
            Err(e) => errors.push(format!(
                "{:#}",
                e.context(format!("removing /{CONN_DIR}/{name}"))
            )),
        }
    }
    (removed, errors)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{paths, tmp_root};
    use super::super::SysState;
    use super::*;
    use crate::runner::{FakeRunner, Output};
    use std::os::unix::fs::PermissionsExt;

    fn w(ssid: &str, password: Option<&str>, hidden: bool) -> Wifi {
        Wifi {
            ssid: ssid.into(),
            password: password.map(Into::into),
            hidden,
        }
    }

    fn run_with(root: &Path, r: &FakeRunner, sys: &mut SysState, list: &[Wifi]) -> Vec<ItemResult> {
        let p = paths(root);
        let mut env = Env {
            paths: &p,
            runner: r,
            sys,
        };
        apply(root, &mut env, list)
    }

    fn conn(root: &Path) -> std::path::PathBuf {
        root.join(CONN_DIR)
    }

    fn names(root: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(conn(root))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    /// Review Focus 1: read back with GLib's KeyFile, id equals the original and the ssid integer
    /// list decodes to the original bytes.

    #[cfg(target_os = "linux")]
    #[test]
    fn ssid_with_quotes_semicolon_and_thai() {
        for ssid in [
            "ห้องเรียน \"A\"; 1",
            "a;b;c",
            " lead\\trail ",
            "123",
            "ห้องสมุด",
        ] {
            let (file, text) = render_keyfile(&w(ssid, Some("secret123"), false));
            assert_eq!(file, file_name(ssid));
            let kf = glib::KeyFile::new();
            kf.load_from_data(&text, glib::KeyFileFlags::NONE).unwrap();
            assert_eq!(kf.string("connection", "id").unwrap().as_str(), ssid);
            let bytes: Vec<u8> = kf
                .integer_list("wifi", "ssid")
                .unwrap()
                .iter()
                .map(|&i| u8::try_from(i).unwrap())
                .collect();
            assert_eq!(bytes, ssid.as_bytes(), "{ssid:?}");
            assert_eq!(kf.string("connection", "type").unwrap().as_str(), "wifi");
            assert_eq!(kf.string("connection", "permissions").unwrap().as_str(), "");
            assert!(!kf.boolean("wifi", "hidden").unwrap());
        }
        let (_, text) = render_keyfile(&w("h", None, true));
        let kf = glib::KeyFile::new();
        kf.load_from_data(&text, glib::KeyFileFlags::NONE).unwrap();
        assert!(kf.boolean("wifi", "hidden").unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn psk_with_backslash_and_spaces_roundtrips() {
        let psk = " a\\b c ";
        let (_, text) = render_keyfile(&w("staff", Some(psk), false));
        let kf = glib::KeyFile::new();
        kf.load_from_data(&text, glib::KeyFileFlags::NONE).unwrap();
        assert_eq!(kf.string("wifi-security", "psk").unwrap().as_str(), psk);
        assert_eq!(
            kf.string("wifi-security", "key-mgmt").unwrap().as_str(),
            "wpa-psk"
        );
    }

    #[test]
    fn open_network_has_no_security_section() {
        let (_, text) = render_keyfile(&w("guest", None, false));
        assert!(!text.contains("[wifi-security]"), "{text}");
        assert!(!text.contains("psk"), "{text}");
        assert!(text.contains("[ipv4]\nmethod=auto\n"));
        assert!(text.contains("[ipv6]\nmethod=auto\n"));
        let (_, text) = render_keyfile(&w("staff", Some("secret123"), false));
        assert!(text.contains("[wifi-security]\nkey-mgmt=wpa-psk\npsk=secret123\n"));
    }

    #[test]
    fn ssid_is_written_as_byte_list() {
        let (_, text) = render_keyfile(&w("a;b", None, true));
        assert!(text.contains("\nssid=97;59;98;\nhidden=true\n"), "{text}");
        assert!(text.contains("\nid=a;b\n"), "{text}");
    }

    #[test]
    fn file_is_0600() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let out = run_with(
            root.path(),
            &r,
            &mut sys,
            &[w("staff", Some("secret123"), false)],
        );
        assert_eq!(out, vec![ok("wifi:staff")]);
        let f = conn(root.path()).join(file_name("staff"));
        let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);
        assert!(file_name("staff").starts_with("arbella-os-"));
        assert_eq!(r.calls(), vec!["nmcli connection reload"]);
        assert_eq!(sys.wifi, BTreeSet::from([file_name("staff")]));
        // Second round, same content: no write, no reload.
        let out = run_with(
            root.path(),
            &r,
            &mut sys,
            &[w("staff", Some("secret123"), false)],
        );
        assert_eq!(out, vec![ok("wifi:staff")]);
        assert_eq!(r.calls().len(), 1, "{:?}", r.calls());
    }

    /// Review Focus 2: connections IT added by hand are left alone.
    #[test]
    fn removes_only_os_connections() {
        let root = tmp_root();
        let d = conn(root.path());
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("Home.nmconnection"), "x").unwrap();
        std::fs::write(d.join("arbella-os-notes.txt"), "x").unwrap();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        run_with(
            root.path(),
            &r,
            &mut sys,
            &[w("a", None, false), w("b", None, false)],
        );
        let mut want = vec![
            "Home.nmconnection".to_string(),
            "arbella-os-notes.txt".to_string(),
            file_name("a"),
            file_name("b"),
        ];
        want.sort();
        assert_eq!(names(root.path()), want);
        // Only a left in the list: b's file is removed, the rest stays, and NM reloads.
        let out = run_with(root.path(), &r, &mut sys, &[w("a", None, false)]);
        assert_eq!(out, vec![ok("wifi:a")]);
        let mut want = vec![
            "Home.nmconnection".to_string(),
            "arbella-os-notes.txt".to_string(),
            file_name("a"),
        ];
        want.sort();
        assert_eq!(names(root.path()), want);
        assert_eq!(r.calls().len(), 2);
        assert_eq!(sys.wifi, BTreeSet::from([file_name("a")]));
        // Empty list: only ours are removed.
        run_with(root.path(), &r, &mut sys, &[]);
        assert_eq!(
            names(root.path()),
            vec![
                "Home.nmconnection".to_string(),
                "arbella-os-notes.txt".to_string()
            ]
        );
        assert!(sys.wifi.is_empty());
    }

    #[test]
    fn psk_never_in_results_or_cmdline() {
        let root = tmp_root();
        let r = FakeRunner::new();
        r.respond("nmcli", Output::fail(1, "Error: boom"));
        let psk = "Sup3rSecretPsk";
        let mut sys = SysState::default();
        let out = run_with(root.path(), &r, &mut sys, &[w("staff", Some(psk), false)]);
        assert!(
            out.iter().any(|i| !i.ok),
            "a failed reload is reported: {out:?}"
        );
        let dump = format!("{out:?}");
        assert!(!dump.contains(psk), "{dump}");
        for (line, stdin) in r.calls().iter().map(|l| (l.clone(), r.stdin_of(l))) {
            assert!(!line.contains(psk), "{line}");
            assert!(stdin.is_none());
        }
        let state = serde_json::to_string(&sys).unwrap();
        assert!(!state.contains(psk), "{state}");
        // It is in the file (its only place).
        let text = std::fs::read_to_string(conn(root.path()).join(file_name("staff"))).unwrap();
        assert!(text.contains(psk));
        // Reload failed: the next round reloads even with unchanged content.
        assert!(sys.wifi_reload_pending);
        run_with(root.path(), &r, &mut sys, &[w("staff", Some(psk), false)]);
        assert_eq!(r.calls().len(), 2);
        assert!(!sys.wifi_reload_pending);
    }

    /// An administrator edited our connection on the machine (nmcli modify, Settings): Ubuntu's NM
    /// moves it to /etc/netplan/90-NM-<uuid>.yaml and deletes our keyfile; from then on that UUID
    /// follows netplan and the machine ignores list changes. Our UUID is fixed: remove that yaml,
    /// write our file back and reload (NM's reload regenerates netplan connections). Other yaml
    /// files stay.
    #[test]
    fn our_connection_moved_to_netplan_is_taken_back() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let np = root.path().join(NETPLAN_DIR);
        let yaml = |ssid: &str| format!("90-NM-{}.yaml", uuid(ssid));
        run_with(
            root.path(),
            &r,
            &mut sys,
            &[w("a", None, false), w("b", None, false)],
        );
        assert_eq!(r.calls().len(), 1);
        // The admin edited a and b: NM deletes our keyfiles and writes netplan; IT's own Home is in netplan too.
        std::fs::create_dir_all(&np).unwrap();
        for s in ["a", "b"] {
            std::fs::remove_file(conn(root.path()).join(file_name(s))).unwrap();
            std::fs::write(np.join(yaml(s)), "network: {}\n").unwrap();
        }
        std::fs::write(
            np.join("90-NM-1c6c25e8-832d-487c-84df-a3c7ac38ea53.yaml"),
            "x",
        )
        .unwrap();
        std::fs::write(np.join("01-netcfg.yaml"), "x").unwrap();
        // Only a left: a is reclaimed (yaml removed, file written back); b was ours and is no longer listed, so its yaml goes too.
        let out = run_with(root.path(), &r, &mut sys, &[w("a", None, false)]);
        assert_eq!(out, vec![ok("wifi:a")]);
        let mut left: Vec<String> = std::fs::read_dir(&np)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(
            left,
            vec![
                "01-netcfg.yaml".to_string(),
                "90-NM-1c6c25e8-832d-487c-84df-a3c7ac38ea53.yaml".to_string()
            ]
        );
        assert_eq!(names(root.path()), vec![file_name("a")]);
        assert_eq!(r.calls().len(), 2, "must reload: {:?}", r.calls());
        assert_eq!(sys.wifi_uuids, BTreeSet::from([uuid("a")]));
        // Only the yaml appeared and our file is still there: reclaimed and reloaded all the same.
        std::fs::write(np.join(yaml("a")), "x").unwrap();
        run_with(root.path(), &r, &mut sys, &[w("a", None, false)]);
        assert!(!np.join(yaml("a")).exists());
        assert_eq!(r.calls().len(), 3);
        // No /etc/netplan: not created, no error.
        let root2 = tmp_root();
        let out = run_with(
            root2.path(),
            &r,
            &mut SysState::default(),
            &[w("a", None, false)],
        );
        assert_eq!(out, vec![ok("wifi:a")]);
        assert!(!root2.path().join(NETPLAN_DIR).exists());
        assert!(super::super::WRITE_ROOTS.contains(&"/etc/netplan"));
    }

    fn yaml(ssid: &str) -> String {
        format!("90-NM-{}.yaml", uuid(ssid))
    }

    /// Review M1 + N3: when one yaml cannot be removed the others still are; the failed UUID stays
    /// recorded and is retried every round until it is gone.
    #[test]
    fn failed_netplan_reclaim_keeps_uuid_until_removed() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let np = root.path().join(NETPLAN_DIR);
        run_with(
            root.path(),
            &r,
            &mut sys,
            &[w("a", None, false), w("b", None, false)],
        );
        std::fs::create_dir_all(&np).unwrap();
        // b's "yaml" is a directory: unlink fails. a's is a plain file. Order does not matter (no stop at the first failure).
        std::fs::create_dir(np.join(yaml("b"))).unwrap();
        std::fs::write(np.join(yaml("a")), "x").unwrap();
        let out = run_with(root.path(), &r, &mut sys, &[w("a", None, false)]);
        assert!(out.contains(&ok("wifi:a")), "{out:?}");
        assert!(
            out.iter().any(|i| i.item == ITEM && !i.ok),
            "a failed removal is reported: {out:?}"
        );
        assert!(!np.join(yaml("a")).exists(), "a is still removed");
        assert_eq!(
            sys.wifi_uuids,
            BTreeSet::from([uuid("a"), uuid("b")]),
            "b is not removed yet and must not be forgotten"
        );
        // Obstacle replaced by a real yaml: the next round removes it and only then forgets b.
        std::fs::remove_dir(np.join(yaml("b"))).unwrap();
        std::fs::write(np.join(yaml("b")), "x").unwrap();
        let out = run_with(root.path(), &r, &mut sys, &[w("a", None, false)]);
        assert_eq!(out, vec![ok("wifi:a")]);
        assert!(!np.join(yaml("b")).exists());
        assert_eq!(sys.wifi_uuids, BTreeSet::from([uuid("a")]));
    }

    /// Review M2: when /etc/netplan is unreadable (here a plain file) nothing can be confirmed gone —
    /// the record takes the union and loses nothing; once readable, only confirmed ones are dropped.
    #[test]
    fn wifi_uuids_are_kept_until_netplan_confirms() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let np = root.path().join(NETPLAN_DIR);
        run_with(
            root.path(),
            &r,
            &mut sys,
            &[w("a", None, false), w("b", None, false)],
        );
        std::fs::create_dir_all(np.parent().unwrap()).unwrap();
        std::fs::write(&np, "not a dir").unwrap();
        let out = run_with(root.path(), &r, &mut sys, &[w("c", None, false)]);
        assert!(out.iter().any(|i| i.item == ITEM && !i.ok), "{out:?}");
        assert_eq!(
            sys.wifi_uuids,
            BTreeSet::from([uuid("a"), uuid("b"), uuid("c")])
        );
        // Same on a machine that lost its record (state unreadable, defaults): this round's are recorded.
        std::fs::remove_file(&np).unwrap();
        std::fs::create_dir(&np).unwrap();
        std::fs::write(np.join(yaml("a")), "x").unwrap();
        run_with(root.path(), &r, &mut sys, &[w("c", None, false)]);
        assert!(!np.join(yaml("a")).exists(), "the recorded a is reclaimed");
        assert_eq!(sys.wifi_uuids, BTreeSet::from([uuid("c")]));
    }

    /// Review M3 + N3: when one old file cannot be removed the later ones still are; `sys.wifi`
    /// records the `arbella-os-*` files really on disk (including the one that stayed).
    #[test]
    fn failed_stale_removal_is_recorded_and_others_continue() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let d = conn(root.path());
        std::fs::create_dir_all(&d).unwrap();
        // First in order and unremovable (a directory); a plain old file after it.
        std::fs::create_dir(d.join("arbella-os-000000000000.nmconnection")).unwrap();
        std::fs::write(d.join("arbella-os-ffffffffffff.nmconnection"), "x").unwrap();
        let out = run_with(
            root.path(),
            &r,
            &mut sys,
            &[w("a", None, false), w("bad", Some("123"), false)],
        );
        assert!(out.contains(&ok("wifi:a")), "{out:?}");
        assert!(out.iter().any(|i| i.item == ITEM && !i.ok), "{out:?}");
        assert!(
            !d.join("arbella-os-ffffffffffff.nmconnection").exists(),
            "later ones are still removed"
        );
        assert_eq!(
            sys.wifi,
            BTreeSet::from([
                "arbella-os-000000000000.nmconnection".to_string(),
                file_name("a"),
            ])
        );
        // The file an invalid entry had from an earlier round is kept and recorded.
        run_with(
            root.path(),
            &r,
            &mut sys,
            &[w("bad", Some("secret123"), false)],
        );
        std::fs::remove_dir(d.join("arbella-os-000000000000.nmconnection")).unwrap();
        run_with(root.path(), &r, &mut sys, &[w("bad", Some("123"), false)]);
        assert_eq!(sys.wifi, BTreeSet::from([file_name("bad")]));
    }

    /// Review N1: control characters in `id` (NUL, \v, \f, ...; \t \n \r are escaped) become `?`;
    /// the `ssid` byte list is verbatim.
    #[test]
    fn control_chars_in_id_are_replaced() {
        let ssid = "\u{0}a\u{b}b\u{c}\u{1f}\u{7f}\tc";
        let (_, text) = render_keyfile(&w(ssid, None, false));
        assert!(text.contains("\nid=?a?b???\\tc\n"), "{text}");
        let bytes: Vec<String> = ssid.bytes().map(|b| format!("{b};")).collect();
        assert!(
            text.contains(&format!("\nssid={}\n", bytes.concat())),
            "{text}"
        );
        assert!(!text.contains('\u{0}') && !text.contains('\u{b}') && !text.contains('\u{c}'));
    }

    #[test]
    fn uuid_is_stable_across_runs() {
        let a = uuid("ห้องเรียน");
        assert_eq!(a, uuid("ห้องเรียน"));
        assert_ne!(a, uuid("ห้องเรียน2"));
        let parts: Vec<&str> = a.split('-').collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            vec![8, 4, 4, 4, 12]
        );
        assert!(parts[2].starts_with('4'), "{a}");
        assert!(matches!(&parts[3][..1], "8" | "9" | "a" | "b"), "{a}");
        // The first 16 bytes of sha256("mastersos-wifi:abc"), bits set.
        let d = Sha256::digest(b"mastersos-wifi:abc");
        let h = crate::apply::hex(&d[..16]);
        let u = uuid("abc").replace('-', "");
        assert_eq!(&u[..12], &h[..12]);
        assert_eq!(&u[13..16], &h[13..16]);
        assert_eq!(&u[18..], &h[18..32]);
        let (_, t1) = render_keyfile(&w("abc", None, false));
        let (_, t2) = render_keyfile(&w("abc", Some("secret123"), true));
        assert!(t1.contains(&format!("uuid={}\n", uuid("abc"))));
        assert!(t2.contains(&format!("uuid={}\n", uuid("abc"))));
    }

    #[test]
    fn the_computers_wifi_setting_is_written() {
        use crate::apply::Applier;
        let root = tmp_root();
        let r = std::sync::Arc::new(FakeRunner::new());
        let a =
            super::super::SystemApplier::with_steps(paths(root.path()), r.clone(), vec![step()]);
        let fx = crate::testutil::Fixture::new(
            "[device_defaults]\nwifi = [{ ssid = \"Staff\", password = \"correct horse\" }, { ssid = \"Open\", hidden = true }]\n",
        );
        let out = super::super::tests::with_ctx(&fx, crate::apply::Phase::Boot, |c| a.apply(c));
        assert_eq!(out.len(), 2, "{out:?}");
        assert!(out.iter().all(|i| i.ok), "{out:?}");
        let staff = std::fs::read_to_string(conn(root.path()).join(file_name("Staff"))).unwrap();
        assert!(
            staff.contains("key-mgmt=wpa-psk\npsk=correct horse\n"),
            "{staff}"
        );
        let open = std::fs::read_to_string(conn(root.path()).join(file_name("Open"))).unwrap();
        assert!(
            !open.contains("[wifi-security]") && open.contains("hidden=true"),
            "{open}"
        );
    }

    #[test]
    fn a_free_computer_knows_none_of_our_networks() {
        use crate::apply::Applier;
        let root = tmp_root();
        let d = conn(root.path());
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("Home.nmconnection"), "x").unwrap();
        let r = std::sync::Arc::new(FakeRunner::new());
        let a =
            super::super::SystemApplier::with_steps(paths(root.path()), r.clone(), vec![step()]);
        let fx =
            crate::testutil::Fixture::new("[device_defaults]\nwifi = [{ ssid = \"Staff\" }]\n");
        super::super::tests::with_ctx(&fx, crate::apply::Phase::Full, |c| a.apply(c));
        assert!(d.join(file_name("Staff")).exists());
        let out = a.apply_free(&crate::testutil::descriptor(), crate::apply::Phase::Boot);
        assert!(out.iter().all(|i| i.ok), "{out:?}");
        assert_eq!(names(root.path()), vec!["Home.nmconnection".to_string()]);
    }

    #[test]
    fn wifi_step_is_fast_and_cleans_a_free_computer() {
        let s = step();
        assert!(s.fast);
        assert!(s.free.is_some());
        assert!(super::super::steps().iter().any(|s| s.name == "wifi"));
        assert!(super::super::WRITE_ROOTS.contains(&"/etc/NetworkManager/system-connections"));
    }
}
