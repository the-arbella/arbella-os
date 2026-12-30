//! Wi-Fi: the computer's `wifi` list (`ctx.device.settings.wifi`) is written as NetworkManager system connections
//! (`/etc/NetworkManager/system-connections/arbella-os-<slug(ssid)>.nmconnection`, root 0600, empty `permissions=` so
//! every user may use them), so the machine connects already at the sign-in screen. Personal Wi-Fi only: a network with a
//! `password` is WPA-PSK, one without is open. The list is the full set of our networks: the ones it does not name are
//! removed. A free computer (no settings) knows none of ours: [`free`] removes them all (the person joins a network on
//! the sign-in screen, which NetworkManager keeps as its own connection).
//!
//! - Only `arbella-os-*.nmconnection` files are ours (that file name is the mark): connections a person or IT added
//!   (other file names) are never changed or removed. A person's connections are also those NM stored through netplan
//!   (keyfiles generated into /run, read only, except ones with our UUID). One private to a user
//!   (`permissions=user:`) only sets the priority floor; it never blocks the school's network.
//! - Ours get `autoconnect-priority` ten below the lowest priority of any other connection (those default to 0), so a
//!   network a person added always wins. A school network whose SSID a person already has is not added (one written
//!   earlier is removed).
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
/// Where `netplan generate` puts the keyfiles of the connections NM stored through netplan (relative to the system
/// root). Read only: the agent never writes or removes anything there.
pub const RUN_CONN_DIR: &str = "run/NetworkManager/system-connections";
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

/// The first 16 bytes of `sha256("arbella-os-wifi:" + ssid)` with the UUIDv4 version and variant
/// bits set. The same SSID always gets the same UUID.
pub fn uuid(ssid: &str) -> String {
    let d = Sha256::digest(format!("arbella-os-wifi:{ssid}").as_bytes());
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
pub fn render_keyfile(w: &Wifi, priority: i32) -> (String, String) {
    let mut ssid_bytes = String::new();
    for b in w.ssid.as_bytes() {
        ssid_bytes.push_str(&format!("{b};"));
    }
    let mut t = format!(
        "[connection]\nid={}\nuuid={}\ntype=wifi\nautoconnect=true\nautoconnect-priority={priority}\npermissions=\n\n\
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

    let dir = match safefs::open_dir(root, Path::new(CONN_DIR), true) {
        Ok(d) => d,
        Err(e) => {
            out.extend(
                list.iter()
                    .map(|w| failed(&item(&w.ssid), format!("cannot open /{CONN_DIR}: {e:#}"))),
            );
            return out;
        }
    };

    // The networks a person added are theirs: their SSIDs are not added again and their priorities set the floor.
    let ours_uuids: BTreeSet<String> = list
        .iter()
        .map(|w| uuid(&w.ssid))
        .chain(env.sys.wifi_uuids.iter().cloned())
        .collect();
    let persons = match persons_networks(&dir, root, &ours_uuids) {
        Ok(p) => p,
        Err(e) => {
            out.push(failed(ITEM, format!("{e:#}")));
            return out;
        }
    };
    let priority = (persons.lowest_priority.min(0) - PRIORITY_GAP).max(MIN_PRIORITY);

    // File name -> (report item, text).
    let mut want: BTreeMap<String, (String, String)> = BTreeMap::new();
    // The UUIDs still ours this round.
    let mut uuids = BTreeSet::new();
    for w in list {
        uuids.insert(uuid(&w.ssid));
        if persons.ssids.contains(w.ssid.as_bytes()) {
            // A person has this network: ours is not added (and one written earlier goes in `remove_stale`).
            out.push(ok(&item(&w.ssid)));
            continue;
        }
        let (name, text) = render_keyfile(w, priority);
        want.insert(name, (item(&w.ssid), text));
    }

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
    let mut left = super::Leftovers::default();
    errors.iter().for_each(|e| left.add(e));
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
    reclaim.errors.iter().for_each(|e| left.add(e));
    out.extend(left.report("wifi:removed"));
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

/// How far below the lowest person's priority the school's connections sit.
const PRIORITY_GAP: i32 = 10;
/// NetworkManager's lowest `autoconnect-priority`.
const MIN_PRIORITY: i32 = -999;

/// What the connections a person added (every connection file that is not ours) say.
struct Persons {
    /// The SSIDs, as bytes.
    ssids: BTreeSet<Vec<u8>>,
    /// The lowest `autoconnect-priority` among them (NetworkManager's default is 0).
    lowest_priority: i32,
}

fn persons_networks(
    dir: &std::os::fd::OwnedFd,
    root: &Path,
    ours: &BTreeSet<String>,
) -> Result<Persons> {
    let mut p = Persons {
        ssids: BTreeSet::new(),
        lowest_priority: 0,
    };
    // The directory the agent writes to: every unprefixed connection is a person's.
    scan_dir(dir, CONN_DIR, &mut p, |name, _| !name.starts_with(PREFIX))?;
    // Connections NM stored through netplan: personal too, unless the UUID is one of ours (an administrator's edit of
    // our connection moved it there). A missing directory is no connection.
    match safefs::open_dir(root, Path::new(RUN_CONN_DIR), false) {
        Ok(run) => scan_dir(&run, RUN_CONN_DIR, &mut p, |_, uuid| !ours.contains(uuid))?,
        Err(e) if is_not_found(&e) => {}
        Err(e) => return Err(e.context(format!("opening /{RUN_CONN_DIR}"))),
    }
    Ok(p)
}

/// Adds the Wi-Fi connections of `dir` that `counts(file name, uuid)` accepts. A user-private connection
/// (`permissions=user:...`) counts for the priority floor only: it must not keep the school's network from the
/// computer. An unreadable file is skipped: it cannot be told apart from a non-Wi-Fi connection.
fn scan_dir(
    dir: &std::os::fd::OwnedFd,
    label: &str,
    p: &mut Persons,
    counts: impl Fn(&str, &str) -> bool,
) -> Result<()> {
    for name in safefs::list_at(dir).with_context(|| format!("listing /{label}"))? {
        if !name.ends_with(SUFFIX) {
            continue;
        }
        let Ok(Some(bytes)) = safefs::read_at(dir, &name) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let mut section = "";
        let (mut ssid, mut uuid, mut private) = (None, String::new(), false);
        let mut priority = 0;
        for line in text.lines() {
            let line = line.trim();
            if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = s;
            } else if let Some((k, v)) = line.split_once('=') {
                let v = v.trim();
                match (section, k.trim()) {
                    ("wifi", "ssid") => ssid = Some(parse_ssid(v)),
                    ("connection", "uuid") => uuid = v.to_string(),
                    ("connection", "permissions") => private = !v.is_empty(),
                    ("connection", "autoconnect-priority") => priority = v.parse().unwrap_or(0),
                    _ => {}
                }
            }
        }
        let Some(ssid) = ssid else { continue };
        if !counts(&name, &uuid) {
            continue;
        }
        if !private {
            p.ssids.insert(ssid);
        }
        p.lowest_priority = p.lowest_priority.min(priority);
    }
    Ok(())
}

/// A keyfile SSID is a plain string or a byte list (`67;97;`).
fn parse_ssid(v: &str) -> Vec<u8> {
    if v.ends_with(';') {
        let bytes: Option<Vec<u8>> = v
            .trim_end_matches(';')
            .split(';')
            .map(|n| n.parse().ok())
            .collect();
        if let Some(b) = bytes {
            return b;
        }
    }
    v.as_bytes().to_vec()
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

    /// Read back with GLib's KeyFile: the id equals the original and the ssid integer list decodes to the original
    /// bytes.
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
            let (file, text) = render_keyfile(&w(ssid, Some("secret123"), false), -10);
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
        let (_, text) = render_keyfile(&w("h", None, true), -10);
        let kf = glib::KeyFile::new();
        kf.load_from_data(&text, glib::KeyFileFlags::NONE).unwrap();
        assert!(kf.boolean("wifi", "hidden").unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn psk_with_backslash_and_spaces_roundtrips() {
        let psk = " a\\b c ";
        let (_, text) = render_keyfile(&w("staff", Some(psk), false), -10);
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
        let (_, text) = render_keyfile(&w("guest", None, false), -10);
        assert!(!text.contains("[wifi-security]"), "{text}");
        assert!(!text.contains("psk"), "{text}");
        assert!(text.contains("[ipv4]\nmethod=auto\n"));
        assert!(text.contains("[ipv6]\nmethod=auto\n"));
        let (_, text) = render_keyfile(&w("staff", Some("secret123"), false), -10);
        assert!(text.contains("[wifi-security]\nkey-mgmt=wpa-psk\npsk=secret123\n"));
    }

    #[test]
    fn ssid_is_written_as_byte_list() {
        let (_, text) = render_keyfile(&w("a;b", None, true), -10);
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
            out.iter().any(|i| i.item == "wifi:removed" && !i.ok),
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
        assert!(
            out.iter().any(|i| i.item == "wifi:removed" && !i.ok),
            "{out:?}"
        );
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
        let out = run_with(root.path(), &r, &mut sys, &[w("a", None, false)]);
        assert!(out.contains(&ok("wifi:a")), "{out:?}");
        // Counted, not named: the name holds the network's, and it may be another school's.
        let left = out.iter().find(|i| i.item == "wifi:removed").unwrap();
        assert!(!left.ok);
        assert!(!format!("{left:?}").contains("arbella-os-"), "{left:?}");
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
        // Once the blocker is gone the next round removes it and the record follows.
        std::fs::remove_dir(d.join("arbella-os-000000000000.nmconnection")).unwrap();
        run_with(root.path(), &r, &mut sys, &[w("a", None, false)]);
        assert_eq!(sys.wifi, BTreeSet::from([file_name("a")]));
    }

    /// Review N1: control characters in `id` (NUL, \v, \f, ...; \t \n \r are escaped) become `?`;
    /// the `ssid` byte list is verbatim.
    #[test]
    fn control_chars_in_id_are_replaced() {
        let ssid = "\u{0}a\u{b}b\u{c}\u{1f}\u{7f}\tc";
        let (_, text) = render_keyfile(&w(ssid, None, false), -10);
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
        // The first 16 bytes of sha256("arbella-os-wifi:abc"), bits set.
        let d = Sha256::digest(b"arbella-os-wifi:abc");
        let h = crate::apply::hex(&d[..16]);
        let u = uuid("abc").replace('-', "");
        assert_eq!(&u[..12], &h[..12]);
        assert_eq!(&u[13..16], &h[13..16]);
        assert_eq!(&u[18..], &h[18..32]);
        let (_, t1) = render_keyfile(&w("abc", None, false), -10);
        let (_, t2) = render_keyfile(&w("abc", Some("secret123"), true), -10);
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
    /// A person's own network, as NetworkManager writes it (a byte-list SSID, or a plain string, with an optional
    /// priority).
    fn person(root: &Path, file: &str, ssid_line: &str, priority: Option<i32>) -> String {
        let d = conn(root);
        std::fs::create_dir_all(&d).unwrap();
        let pr = priority
            .map(|p| format!("autoconnect-priority={p}\n"))
            .unwrap_or_default();
        let text = format!(
            "[connection]\nid=mine\nuuid=11111111-1111-4111-8111-111111111111\ntype=wifi\n{pr}\n[wifi]\nmode=infrastructure\n{ssid_line}\n"
        );
        std::fs::write(d.join(file), &text).unwrap();
        text
    }

    fn read(root: &Path, name: &str) -> String {
        std::fs::read_to_string(conn(root).join(name)).unwrap()
    }

    #[test]
    fn a_persons_network_survives_every_settings_change() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let a = person(root.path(), "Home.nmconnection", "ssid=Home", None);
        let b = person(
            root.path(),
            "Cafe.nmconnection",
            "ssid=67;97;102;101;",
            Some(5),
        );
        run_with(root.path(), &r, &mut sys, &[w("Staff", Some("pw"), false)]);
        run_with(root.path(), &r, &mut sys, &[w("Other", None, false)]);
        run_with(root.path(), &r, &mut sys, &[]);
        assert_eq!(read(root.path(), "Home.nmconnection"), a);
        assert_eq!(read(root.path(), "Cafe.nmconnection"), b);
    }

    #[test]
    fn a_school_connection_is_below_every_person_connection() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        // No person network: below the default priority 0.
        run_with(root.path(), &r, &mut sys, &[w("Staff", None, false)]);
        assert!(
            read(root.path(), &file_name("Staff")).contains("\nautoconnect-priority=-10\n"),
            "{}",
            read(root.path(), &file_name("Staff"))
        );
        // A person network with the default priority 0 and one with a lower explicit priority: below both.
        person(root.path(), "Home.nmconnection", "ssid=Home", None);
        person(root.path(), "Low.nmconnection", "ssid=Low", Some(-30));
        run_with(root.path(), &r, &mut sys, &[w("Staff", None, false)]);
        assert!(
            read(root.path(), &file_name("Staff")).contains("\nautoconnect-priority=-40\n"),
            "{}",
            read(root.path(), &file_name("Staff"))
        );
        // NetworkManager's lowest value is -999.
        person(root.path(), "Floor.nmconnection", "ssid=Floor", Some(-999));
        run_with(root.path(), &r, &mut sys, &[w("Staff", None, false)]);
        assert!(read(root.path(), &file_name("Staff")).contains("\nautoconnect-priority=-999\n"));
    }

    #[test]
    fn a_school_ssid_a_person_already_has_is_not_added() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let home = person(root.path(), "Home.nmconnection", "ssid=Staff", None);
        let cafe = person(
            root.path(),
            "Cafe.nmconnection",
            "ssid=67;97;102;101;",
            None,
        );
        let out = run_with(
            root.path(),
            &r,
            &mut sys,
            &[
                w("Staff", Some("pw"), false),
                w("Cafe", None, false),
                w("Lab", None, false),
            ],
        );
        assert!(out.iter().all(|i| i.ok), "{out:?}");
        assert_eq!(
            names(root.path()),
            vec![
                "Cafe.nmconnection".to_string(),
                "Home.nmconnection".to_string(),
                file_name("Lab"),
            ]
        );
        assert_eq!(read(root.path(), "Home.nmconnection"), home);
        assert_eq!(read(root.path(), "Cafe.nmconnection"), cafe);
        assert!(!read(root.path(), "Home.nmconnection").contains("psk"));
        // A school connection written earlier is removed once a person has the same SSID.
        run_with(root.path(), &r, &mut sys, &[w("Other", None, false)]);
        assert!(conn(root.path()).join(file_name("Other")).exists());
        person(root.path(), "Mine.nmconnection", "ssid=Other", None);
        run_with(root.path(), &r, &mut sys, &[w("Other", None, false)]);
        assert!(!conn(root.path()).join(file_name("Other")).exists());
        assert!(!sys.wifi.contains(&file_name("Other")));
    }

    #[test]
    fn an_unmarked_connection_is_never_changed_or_removed() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        // Same UUID as the school's connection, same file name apart from the mark: still not ours.
        let text = format!(
            "[connection]\nid=Staff\nuuid={}\ntype=wifi\n\n[wifi]\nssid=Staff\n",
            uuid("Staff")
        );
        let d = conn(root.path());
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("Staff.nmconnection"), &text).unwrap();
        std::fs::write(d.join("os-arbella-Staff.nmconnection"), &text).unwrap();
        run_with(root.path(), &r, &mut sys, &[w("Staff", None, false)]);
        run_with(root.path(), &r, &mut sys, &[]);
        assert_eq!(read(root.path(), "Staff.nmconnection"), text);
        assert_eq!(read(root.path(), "os-arbella-Staff.nmconnection"), text);
    }

    #[test]
    fn a_marked_connection_the_school_dropped_is_removed() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        person(root.path(), "Home.nmconnection", "ssid=Home", None);
        run_with(
            root.path(),
            &r,
            &mut sys,
            &[w("A", None, false), w("B", None, false)],
        );
        run_with(root.path(), &r, &mut sys, &[w("A", None, false)]);
        assert_eq!(
            names(root.path()),
            vec!["Home.nmconnection".to_string(), file_name("A")]
        );
    }
    /// A connection netplan generated into /run (a person's network NM stored through netplan).
    fn generated(root: &Path, file: &str, uuid: &str, ssid: &str, priority: Option<i32>) {
        let d = root.join(RUN_CONN_DIR);
        std::fs::create_dir_all(&d).unwrap();
        let pr = priority
            .map(|p| format!("autoconnect-priority={p}\n"))
            .unwrap_or_default();
        std::fs::write(
            d.join(file),
            format!("[connection]\nid=x\nuuid={uuid}\ntype=wifi\n{pr}\n[wifi]\nssid={ssid}\n"),
        )
        .unwrap();
    }

    #[test]
    fn a_network_only_in_run_blocks_the_same_ssid_and_lowers_the_priority() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        generated(
            root.path(),
            "netplan-NM-1.nmconnection",
            "22222222-2222-4222-8222-222222222222",
            "Home",
            Some(-30),
        );
        run_with(
            root.path(),
            &r,
            &mut sys,
            &[w("Home", None, false), w("Staff", None, false)],
        );
        assert_eq!(names(root.path()), vec![file_name("Staff")]);
        assert!(read(root.path(), &file_name("Staff")).contains("\nautoconnect-priority=-40\n"));
        // Nothing is written or removed in /run.
        let run: Vec<_> = std::fs::read_dir(root.path().join(RUN_CONN_DIR))
            .unwrap()
            .collect();
        assert_eq!(run.len(), 1);
    }

    #[test]
    fn our_own_connection_in_run_is_not_a_persons() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        // An admin edit moved our connection to netplan; its generated copy has our UUID.
        generated(
            root.path(),
            "netplan-NM-2.nmconnection",
            &uuid("Staff"),
            "Staff",
            Some(-500),
        );
        run_with(root.path(), &r, &mut sys, &[w("Staff", None, false)]);
        assert!(conn(root.path()).join(file_name("Staff")).exists());
        assert!(read(root.path(), &file_name("Staff")).contains("\nautoconnect-priority=-10\n"));
    }
    #[test]
    fn a_private_connection_does_not_block_the_school_network() {
        let root = tmp_root();
        let r = FakeRunner::new();
        let mut sys = SysState::default();
        let d = conn(root.path());
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("Mine.nmconnection"),
            "[connection]\nid=x\nuuid=33333333-3333-4333-8333-333333333333\ntype=wifi\n\
             autoconnect-priority=-20\npermissions=user:ann:;\n\n[wifi]\nssid=Staff\n",
        )
        .unwrap();
        run_with(root.path(), &r, &mut sys, &[w("Staff", None, false)]);
        assert!(read(root.path(), &file_name("Staff")).contains("\nautoconnect-priority=-30\n"));
    }
}
