use std::collections::BTreeMap;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Value};

use super::host::{Host, Reply};
use super::identity::{identify, Account, Peer, SupportUserKind, SystemWho, Who};
use super::native_host;
use super::store::{ItemState, Store};
use super::*;
use crate::runner::{FakeRunner, Output};

const ME: u32 = 1000;
const OTHER: u32 = 1001;
const GREETER: u32 = 60578;
const KIOSK: u32 = 1900;
const SSO: u32 = 10_042;
const LOGIN1: &str =
    "org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager";

/// Accounts and greeter sessions by uid.
#[derive(Default)]
struct FakeWho {
    accounts: BTreeMap<u32, Account>,
    greeters: Vec<u32>,
    /// The kiosk step's records: id → uid.
    kiosk: BTreeMap<String, u32>,
    /// How many times anyone asked for an account (identify ran).
    lookups: Arc<std::sync::atomic::AtomicUsize>,
}

impl Who for FakeWho {
    fn account(&self, uid: u32) -> Option<Account> {
        self.lookups
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.accounts.get(&uid).cloned()
    }
    fn is_greeter(&self, peer: &Peer) -> bool {
        self.greeters.contains(&peer.uid)
    }
    fn kiosk_uid(&self, id: &str) -> Option<u32> {
        self.kiosk.get(id).copied()
    }
}

fn who() -> FakeWho {
    let acct = |name: &str, authd| Account {
        name: name.into(),
        authd,
    };
    FakeWho {
        accounts: BTreeMap::from([
            (ME, acct("student", false)),
            (OTHER, acct("other", false)),
            (GREETER, acct("gdm-greeter", false)),
            (crate::system::guest::GUEST_UID, acct("guest", false)),
            (KIOSK, acct("kiosk-nwea", false)),
            (SSO, acct("ana@school.example", true)),
        ]),
        greeters: vec![GREETER],
        kiosk: BTreeMap::from([("nwea".to_string(), KIOSK)]),
        lookups: Arc::default(),
    }
}

fn now() -> DateTime<Utc> {
    "2026-11-05T08:30:00Z".parse().unwrap()
}

fn peer(uid: u32) -> Peer {
    Peer {
        uid,
        pid: Some(4242),
    }
}

struct Rig {
    dir: tempfile::TempDir,
    runner: Arc<FakeRunner>,
}

impl Rig {
    fn new() -> Rig {
        let r = Rig {
            dir: tempfile::tempdir().unwrap(),
            runner: Arc::new(FakeRunner::new()),
        };
        std::fs::create_dir_all(r.dir.path().join("state")).unwrap();
        r
    }

    fn queue(&self) -> std::path::PathBuf {
        self.dir.path().join("state/support-queue")
    }

    /// A fresh host over the same directories: what a restarted service sees.
    fn host(&self) -> Host {
        Host {
            store: Store::new(self.queue()),
            upload: crate::upload::queue::Queue::new(&self.dir.path().join("state")),
            root: self.dir.path().to_path_buf(),
            os_release: self.dir.path().join("os-release"),
            who: Box::new(who()),
            runner: self.runner.clone(),
        }
    }

    fn ask(&self, req: Value, uid: u32, at: DateTime<Utc>) -> Value {
        let line = format!("{req}\n");
        reply_value(&self.host().handle(line.as_bytes(), peer(uid), at))
    }
}

fn reply_value(r: &Reply) -> Value {
    serde_json::to_value(r).unwrap()
}

fn submit(text: &str, session: &str) -> Value {
    json!({
        "op": "submit",
        "text": text,
        "session": session,
        "reply_email": null,
        "screenshot_png_b64": null,
    })
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

/// Review focus 4: who sent it comes from the peer credentials only. A request naming a user (or carrying anything
/// else the protocol does not have) is refused as invalid and nothing is queued; the session the dialog claims loses
/// to the one the system derives.
#[test]
fn rejects_client_supplied_identity() {
    let rig = Rig::new();
    for extra in [
        (
            "user",
            json!({"kind": "sso", "name": "teacher@school.example"}),
        ),
        ("name", json!("teacher")),
        ("kind", json!("sso")),
        ("uid", json!(0)),
    ] {
        let mut req = submit("no internet", "desktop");
        req[extra.0] = extra.1;
        assert_eq!(
            rig.ask(req, ME, now()),
            json!({"ok": false, "error": "invalid"}),
            "{}",
            extra.0
        );
    }
    assert_eq!(
        rig.ask(
            json!({"op": "status", "client_id": "x", "uid": 1}),
            ME,
            now()
        ),
        json!({"ok": false, "error": "invalid"})
    );
    assert!(Store::new(rig.queue()).list().unwrap().is_empty());

    // A local user claiming the login screen is still a local user on the desktop.
    let r = rig.ask(submit("no internet", "login"), ME, now());
    assert_eq!(r["ok"], json!(true), "{r}");
    let item = Store::new(rig.queue())
        .get(r["client_id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        item.ticket.login_name, None,
        "a local account is no school member"
    );
    assert_eq!(item.ticket.place, "desktop");
    assert_eq!(item.uid, ME);
    // A kiosk account claiming the desktop is its kiosk app.
    let r = rig.ask(submit("", "desktop"), KIOSK, now());
    let item = Store::new(rig.queue())
        .get(r["client_id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(item.ticket.place, "kiosk:nwea");
    assert_eq!(item.ticket.login_name, None);
}

/// The person a ticket names is the computer's own knowledge of the sender: an SSO account's name, nothing for a
/// local account, the guest, a locked app or the sign-in screen; the address to answer is the sign-in screen's alone.
#[test]
fn the_ticket_names_the_sso_person_and_only_the_sign_in_screen_may_leave_an_address() {
    let rig = Rig::new();
    // Hours apart: the budget of an hour is not what this is about.
    let hr = |h: i64| now() + Duration::hours(h);
    let stored = |r: &Value| {
        Store::new(rig.queue())
            .get(r["client_id"].as_str().unwrap())
            .unwrap()
            .unwrap()
    };
    let r = rig.ask(submit("it flickers", "desktop"), SSO, hr(0));
    let tk = stored(&r).ticket;
    assert_eq!(tk.login_name.as_deref(), Some("ana@school.example"));
    assert_eq!((tk.place.as_str(), tk.reply_email), ("desktop", None));
    let guest = crate::system::guest::GUEST_UID;
    let r = rig.ask(submit("it flickers", "desktop"), guest, hr(2));
    assert_eq!(stored(&r).ticket.login_name, None);

    let mut req = submit("cannot sign in", "login");
    req["reply_email"] = json!("parent@example.com");
    let r = rig.ask(req.clone(), GREETER, hr(4));
    assert_eq!(r["ok"], json!(true), "{r}");
    let tk = stored(&r).ticket;
    assert_eq!(
        (tk.place.as_str(), tk.login_name, tk.reply_email.as_deref()),
        ("login", None, Some("parent@example.com"))
    );
    // Anyone else, a signed-in person above all, names no address: they are known already.
    for uid in [SSO, ME, KIOSK] {
        assert_eq!(
            rig.ask(req.clone(), uid, hr(6)),
            json!({"ok": false, "error": "invalid"}),
            "{uid}"
        );
    }
    // An address the platform would refuse is refused here.
    for bad in ["no-at-sign", "two@@signs", "a b@example.com", ""] {
        let mut req = submit("cannot sign in", "login");
        req["reply_email"] = json!(bad);
        assert_eq!(
            rig.ask(req, GREETER, hr(6)),
            json!({"ok": false, "error": "invalid"}),
            "{bad:?}"
        );
    }
}

/// The computer's own serial, model and system version go with the ticket (the platform's support asks for them).
#[test]
fn the_ticket_carries_the_computers_identity() {
    let rig = Rig::new();
    let dmi = rig.dir.path().join("sys/class/dmi/id");
    std::fs::create_dir_all(&dmi).unwrap();
    std::fs::write(dmi.join("product_serial"), "PF2ABC12\n").unwrap();
    std::fs::write(dmi.join("product_name"), "Latitude 3140\n").unwrap();
    std::fs::write(
        rig.dir.path().join("os-release"),
        "VERSION_ID=\"2027.1.0\"\n",
    )
    .unwrap();
    let r = rig.ask(submit("hello", "desktop"), ME, now());
    let t = Store::new(rig.queue())
        .get(r["client_id"].as_str().unwrap())
        .unwrap()
        .unwrap()
        .ticket;
    assert_eq!(t.serial.as_deref(), Some("PF2ABC12"));
    assert_eq!(t.model.as_deref(), Some("Latitude 3140"));
    assert_eq!(t.os_version.as_deref(), Some("2027.1.0"));
}

#[test]
fn greeter_peer_is_none_guest_uid_is_guest() {
    let w = who();
    let id = identify(&peer(GREETER), &w);
    assert_eq!(id.user.kind, SupportUserKind::None);
    assert_eq!(id.user.name, None);
    assert_eq!(id.session, "login");

    let id = identify(&peer(crate::system::guest::GUEST_UID), &w);
    assert_eq!(id.user.kind, SupportUserKind::Guest);
    assert_eq!(id.user.name.as_deref(), Some("guest"));
    assert_eq!(id.session, "desktop");

    let id = identify(&peer(KIOSK), &w);
    assert_eq!(
        (id.user.kind, id.user.name, id.session.as_str()),
        (SupportUserKind::None, None, "kiosk:nwea")
    );
    let id = identify(&peer(SSO), &w);
    assert_eq!(id.user.kind, SupportUserKind::Sso);
    assert_eq!(id.user.name.as_deref(), Some("ana@school.example"));
    assert_eq!(id.session, "desktop");
    let id = identify(&peer(ME), &w);
    assert_eq!(id.user.kind, SupportUserKind::Local);

    // GDM's own accounts are the login screen even without a greeter session in logind.
    let mut w = who();
    w.greeters.clear();
    assert_eq!(identify(&peer(GREETER), &w).session, "login");
    // A uid in the kiosk range whose name is not kiosk-<id> is not a kiosk app.
    w.accounts.insert(
        KIOSK + 1,
        Account {
            name: "mallory".into(),
            authd: false,
        },
    );
    let id = identify(&peer(KIOSK + 1), &w);
    assert_eq!(
        (id.user.kind, id.session.as_str()),
        (SupportUserKind::Local, "desktop")
    );
    // An account outside the kiosk range named like one is not a kiosk app either.
    w.accounts.insert(
        ME + 5,
        Account {
            name: "kiosk-nwea".into(),
            authd: false,
        },
    );
    assert_eq!(identify(&peer(ME + 5), &w).session, "desktop");
    // A kiosk-<id> account in the range that the kiosk step has no record of, or whose record has another uid, is
    // not a locked app either.
    w.accounts.insert(
        KIOSK + 2,
        Account {
            name: "kiosk-other".into(),
            authd: false,
        },
    );
    assert_eq!(identify(&peer(KIOSK + 2), &w).session, "desktop");
    w.kiosk.insert("other".into(), KIOSK + 3);
    assert_eq!(identify(&peer(KIOSK + 2), &w).session, "desktop");
    w.kiosk.insert("other".into(), KIOSK + 2);
    assert_eq!(identify(&peer(KIOSK + 2), &w).session, "kiosk:other");
    // No passwd entry: local, no name.
    let id = identify(&peer(4321), &w);
    assert_eq!((id.user.kind, id.user.name), (SupportUserKind::Local, None));
}

/// The real lookups: logind's session class (the pid's own session first, then every session of the uid) and authd's
/// NSS module for SSO accounts.
#[test]
fn system_who_reads_logind_and_authd() {
    let root = tempfile::tempdir().unwrap();
    let r = Arc::new(FakeRunner::new());
    let w = SystemWho::new(r.clone(), root.path().to_path_buf());
    let by_pid = |pid: u32| format!("busctl call {LOGIN1} GetSessionByPID u {pid}");
    let session = |id: &str| format!("loginctl show-session {id} -p Class -p User");

    // logind says which session the pid is in; that session is the greeter's and belongs to the peer's uid.
    r.respond(
        &by_pid(77),
        Output::ok("o \"/org/freedesktop/login1/session/c1\"\n"),
    );
    r.respond(&session("c1"), Output::ok("Class=greeter\nUser=60578\n"));
    assert!(w.is_greeter(&Peer {
        uid: GREETER,
        pid: Some(77)
    }));
    // Escaped object path (`_33` is "3").
    r.respond(
        &by_pid(79),
        Output::ok("o \"/org/freedesktop/login1/session/_33\"\n"),
    );
    r.respond(&session("3"), Output::ok("Class=user\nUser=1000\n"));
    assert!(!w.is_greeter(&Peer {
        uid: ME,
        pid: Some(79)
    }));
    assert!(
        !r.calls().iter().any(|c| c.contains("show-user 1000")),
        "the pid's own session decides"
    );

    // Review: a student runs `systemd-run --user --scope -u session-c1.scope …`. Its cgroup path names
    // session-c1.scope (under user@1000.service), but nothing reads the cgroup any more: logind has no session for
    // that pid, and the uid's own sessions are not the greeter's.
    let proc_dir = root.path().join("proc/90");
    std::fs::create_dir_all(&proc_dir).unwrap();
    std::fs::write(
        proc_dir.join("cgroup"),
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/session-c1.scope\n",
    )
    .unwrap();
    r.respond(
        &by_pid(90),
        Output::fail(
            1,
            "Call failed: PID 90 does not belong to any known session",
        ),
    );
    r.respond(
        "loginctl show-user 1000 -p Sessions --value",
        Output::ok("3\n"),
    );
    r.respond(&session("3"), Output::ok("Class=user\nUser=1000\n"));
    assert!(!w.is_greeter(&Peer {
        uid: ME,
        pid: Some(90)
    }));
    // Even when logind names a greeter session for the pid, it counts only if that session is the peer's own uid's.
    r.respond(
        &by_pid(91),
        Output::ok("o \"/org/freedesktop/login1/session/c1\"\n"),
    );
    r.respond(&session("c1"), Output::ok("Class=greeter\nUser=60578\n"));
    r.respond(
        "loginctl show-user 1000 -p Sessions --value",
        Output::ok("c1 3\n"),
    );
    r.respond(&session("c1"), Output::ok("Class=greeter\nUser=60578\n"));
    r.respond(&session("3"), Output::ok("Class=user\nUser=1000\n"));
    assert!(!w.is_greeter(&Peer {
        uid: ME,
        pid: Some(91)
    }));

    // No pid session (the greeter's shell under its user manager): the uid's sessions decide, each checked for the uid.
    r.respond(&by_pid(78), Output::fail(1, "no session"));
    r.respond(
        "loginctl show-user 60579 -p Sessions --value",
        Output::ok("c2 c3\n"),
    );
    r.respond(&session("c2"), Output::ok("Class=user\nUser=60579\n"));
    r.respond(&session("c3"), Output::ok("Class=greeter\nUser=60579\n"));
    assert!(w.is_greeter(&Peer {
        uid: 60579,
        pid: Some(78)
    }));
    // Nothing logind answers is a session id we pass on.
    r.respond(
        &by_pid(4242),
        Output::ok("o \"/org/freedesktop/login1/session/-h\"\n"),
    );
    r.respond(
        "loginctl show-user 1001 -p Sessions --value",
        Output::ok("--help\n"),
    );
    assert!(!w.is_greeter(&peer(OTHER)));
    assert!(!r
        .calls()
        .iter()
        .any(|c| c.contains("--help") || c.contains(" -h")));

    r.respond(
        "getent -s authd passwd 10042",
        Output::ok("ana@school.example:x:10042:10042::/home/ana@school.example:/bin/bash\n"),
    );
    assert_eq!(
        w.account(SSO),
        Some(Account {
            name: "ana@school.example".into(),
            authd: true
        })
    );
    r.respond("getent -s authd passwd 1000", Output::fail(2, ""));
    r.respond(
        "getent passwd 1000",
        Output::ok("student:x:1000:1000::/home/student:/bin/bash\n"),
    );
    assert_eq!(
        w.account(ME),
        Some(Account {
            name: "student".into(),
            authd: false
        })
    );
    // An entry for another uid is not this one.
    r.respond("getent -s authd passwd 1001", Output::fail(2, ""));
    r.respond(
        "getent passwd 1001",
        Output::ok("root:x:0:0::/root:/bin/bash\n"),
    );
    assert_eq!(w.account(OTHER), None);

    // The kiosk step's record in system-state.json; none (no file) is no record.
    assert_eq!(w.kiosk_uid("nwea"), None);
    let var = root.path().join("var/lib/os-system");
    std::fs::create_dir_all(&var).unwrap();
    std::fs::write(
        var.join("system-state.json"),
        json!({"kiosk_accounts": {"nwea": {"uid": KIOSK, "name": "NWEA MAP"}}}).to_string(),
    )
    .unwrap();
    assert_eq!(w.kiosk_uid("nwea"), Some(KIOSK));
    assert_eq!(w.kiosk_uid("other"), None);
}

/// A kiosk app's account as the kiosk step really leaves it: login name `kiosk-<id>`, and a record whose name is the
/// app's display name (the GECOS the cleanup restores), not the login name. 2026-12-11 on a lab VM every kiosk app
/// was refused ("not a kiosk app's account") because the record's name was compared with the login name.
#[test]
fn kiosk_account_is_known_by_its_record_uid_not_its_display_name() {
    let root = tempfile::tempdir().unwrap();
    let r = Arc::new(FakeRunner::new());
    let w = SystemWho::new(r.clone(), root.path().to_path_buf());
    r.respond("getent -s authd passwd 1900", Output::fail(2, ""));
    r.respond(
        "getent passwd 1900",
        Output::ok("kiosk-nwea:x:1900:1900:NWEA MAP:/home/kiosk-nwea:/bin/bash\n"),
    );
    r.respond(
        "loginctl show-user 1900 -p Sessions --value",
        Output::ok("5\n"),
    );
    r.respond(
        "loginctl show-session 5 -p Class -p User",
        Output::ok("Class=user\nUser=1900\n"),
    );
    let var = root.path().join("var/lib/os-system");
    std::fs::create_dir_all(&var).unwrap();
    std::fs::write(
        var.join("system-state.json"),
        json!({"kiosk_accounts": {"nwea": {"uid": KIOSK, "name": "NWEA MAP", "initialized": true}}}).to_string(),
    )
    .unwrap();
    let kiosk = Peer {
        uid: KIOSK,
        pid: None,
    };
    assert_eq!(identify(&kiosk, &w).session, "kiosk:nwea");
}

/// Review focus 5: three per hour per machine, counted on disk, so a restarted service still refuses the fourth.
#[test]
fn rate_limit_survives_restart() {
    let rig = Rig::new();
    for (i, uid) in [ME, OTHER, ME].into_iter().enumerate() {
        let t = now() + Duration::minutes(i as i64);
        let r = rig.ask(submit("", "desktop"), uid, t);
        assert_eq!(r["ok"], json!(true), "{i}: {r}");
    }
    let t = now() + Duration::minutes(10);
    // rig.ask builds a new Host each time: nothing is kept in memory.
    assert_eq!(
        rig.ask(submit("", "desktop"), OTHER, t),
        json!({"ok": false, "error": "rate_limited"})
    );
    assert_eq!(Store::new(rig.queue()).list().unwrap().len(), 3);
    assert_eq!(mode(&rig.queue().join(store::RATE_FILE)), 0o600);
    // An hour after the first one, one slot is free again.
    let t = now() + Duration::minutes(60) + Duration::seconds(1);
    assert_eq!(rig.ask(submit("", "desktop"), OTHER, t)["ok"], json!(true));
    assert_eq!(
        rig.ask(submit("", "desktop"), OTHER, t)["error"],
        json!("rate_limited")
    );
    // A clock set back does not lock the machine out for good: times in the future are dropped.
    let earlier = now() - Duration::days(1);
    assert_eq!(
        rig.ask(submit("", "desktop"), ME, earlier)["ok"],
        json!(true)
    );
}

/// Review focus 1: the request is on disk (0600 in a 0700 directory) before the reply, with its client id, and a
/// restarted service (and later the sender) finds the same item under the same id.
/// One account (the guest, a kiosk app) cannot use the machine's whole budget: two per uid per hour, three per machine.
/// The budget is checked before anything costly: a refused submit never looks anyone up.
#[test]
fn rate_limit_per_uid_inside_machine_budget() {
    let rig = Rig::new();
    let at = |m: i64| now() + Duration::minutes(m);
    let ask = |host: &Host, uid: u32, t| {
        let line = format!("{}\n", submit("", "desktop"));
        reply_value(&host.handle(line.as_bytes(), peer(uid), t))
    };
    let w = who();
    let lookups = w.lookups.clone();
    let mut host = rig.host();
    host.who = Box::new(w);
    let guest = crate::system::guest::GUEST_UID;
    assert_eq!(ask(&host, guest, at(0))["ok"], json!(true));
    assert_eq!(ask(&host, guest, at(1))["ok"], json!(true));
    let n = lookups.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        ask(&host, guest, at(2)),
        json!({"ok": false, "error": "rate_limited"})
    );
    assert_eq!(
        lookups.load(std::sync::atomic::Ordering::SeqCst),
        n,
        "a refused submit must not run identify"
    );
    // Someone else still gets the machine's third.
    assert_eq!(ask(&host, ME, at(3))["ok"], json!(true));
    assert_eq!(ask(&host, OTHER, at(4))["error"], json!("rate_limited"));
    assert_eq!(store::MAX_PER_UID_PER_HOUR, 2);
}

/// The queue holds at most 20 items or 50 MB; a full queue refuses new submits (rate_limited) and keeps every queued
/// one: tickets already made matter more.
#[test]
fn queue_full_refuses_new_and_keeps_old() {
    assert_eq!(store::MAX_QUEUE_ITEMS, 20);
    assert_eq!(store::MAX_QUEUE_BYTES, 50 * 1024 * 1024);
    let rig = Rig::new();
    let line = format!("{}\n", submit("", "desktop"));
    // Hours apart, so only the queue's size is in the way.
    let at = |h: i64| now() + Duration::hours(h);
    let mut host = rig.host();
    host.store = Store::new(rig.queue()).with_limits(2, u64::MAX);
    for h in 0..2 {
        assert_eq!(
            reply_value(&host.handle(line.as_bytes(), peer(ME), at(h)))["ok"],
            json!(true)
        );
    }
    let before = host.store.list().unwrap();
    assert_eq!(
        reply_value(&host.handle(line.as_bytes(), peer(ME), at(5))),
        json!({"ok": false, "error": "rate_limited"})
    );
    assert_eq!(host.store.list().unwrap(), before);
    // Bytes count too (items and screenshots).
    host.store = Store::new(rig.queue()).with_limits(100, 100);
    assert_eq!(
        reply_value(&host.handle(line.as_bytes(), peer(ME), at(6))),
        json!({"ok": false, "error": "rate_limited"})
    );
    // Once the sender is done with one, there is room again.
    host.store = Store::new(rig.queue()).with_limits(2, u64::MAX);
    host.store.remove(before[0].client_id()).unwrap();
    assert_eq!(
        reply_value(&host.handle(line.as_bytes(), peer(ME), at(7)))["ok"],
        json!(true)
    );
}

/// Only a submit may be large (its screenshot); every other op is refused past a few KiB.
#[test]
fn non_submit_ops_are_small() {
    let rig = Rig::new();
    let host = rig.host();
    let padded = |n: usize| {
        format!(
            "{{\"op\":\"new_person\",\"open\":false{}}}\n",
            " ".repeat(n)
        )
    };
    assert_eq!(
        reply_value(&host.handle(padded(10).as_bytes(), peer(GREETER), now())),
        json!({"ok": true})
    );
    assert_eq!(
        reply_value(&host.handle(
            padded(host::SMALL_REQUEST_BYTES).as_bytes(),
            peer(GREETER),
            now()
        )),
        json!({"ok": false, "error": "invalid"})
    );
    // JSON that is not an object is not a request, even when a struct could be read from it.
    assert_eq!(
        reply_value(&host.handle(b"[\"new_person\", false]\n", peer(GREETER), now())),
        json!({"ok": false, "error": "invalid"})
    );
}

#[test]
fn queue_survives_restart_and_reuses_client_id() {
    let rig = Rig::new();
    let png = {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        v.extend_from_slice(&[0u8; 32]);
        v
    };
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &png);
    let mut req = submit("  no sound  ", "desktop");
    req["screenshot_png_b64"] = json!(b64);
    let r = rig.ask(req, ME, now());
    assert_eq!(r["ok"], json!(true), "{r}");
    assert_eq!(r["state"], json!("queued"));
    let id = r["client_id"].as_str().unwrap().to_string();
    assert!(bundle::valid_school_id(&id), "{id}");
    // The sender has its item and was asked to run.
    let upload = crate::upload::queue::Queue::new(&rig.dir.path().join("state"));
    assert!(upload.has(&crate::upload::queue::support_name(&id)));
    assert_eq!(UPLOAD_UNIT, crate::upload::SERVICE);
    assert!(rig
        .runner
        .calls()
        .contains(&"systemctl --no-ask-password start --no-block os-upload.service".to_string()));

    assert_eq!(mode(&rig.queue()), 0o700);
    assert_eq!(mode(&rig.queue().join(format!("{id}.json"))), 0o600);
    assert_eq!(mode(&rig.queue().join(format!("{id}.png"))), 0o600);

    let store = Store::new(rig.queue());
    let items = store.list().unwrap();
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item.client_id(), id);
    assert_eq!(item.ticket.text, "no sound");
    assert!(item.ticket.screenshot);
    assert_eq!(item.created_at, now());
    assert_eq!(item.state, ItemState::Queued);
    assert_eq!(item.number, None);
    assert!(!item.logs_done);
    item.ticket.validate(item.created_at).unwrap();
    assert_eq!(store.screenshot(&id).unwrap().as_deref(), Some(&png[..]));

    // The sender records the ticket; a restarted service answers from disk with the same id.
    let mut sent = item.clone();
    sent.state = ItemState::Sent;
    sent.number = Some("T-1042".into());
    store.update(&sent).unwrap();
    assert_eq!(
        rig.ask(json!({"op": "status", "client_id": id}), ME, now()),
        json!({"ok": true, "state": "sent", "ticket": "T-1042"})
    );
    let again = Store::new(rig.queue()).get(&id).unwrap().unwrap();
    assert_eq!(again.client_id(), id);
    assert_eq!(again.ticket, item.ticket);
    // Removing an item takes its screenshot too.
    store.remove(&id).unwrap();
    assert!(store.list().unwrap().is_empty());
    assert!(!rig.queue().join(format!("{id}.png")).exists());
}

#[test]
fn text_over_1000_chars_invalid() {
    let rig = Rig::new();
    // Characters, not bytes: 1000 two-byte characters are fine, 1001 are not.
    let ok = "é".repeat(1000);
    assert_eq!(
        rig.ask(submit(&ok, "desktop"), ME, now())["ok"],
        json!(true)
    );
    let long = "é".repeat(1001);
    assert_eq!(
        rig.ask(submit(&long, "desktop"), ME, now()),
        json!({"ok": false, "error": "invalid"})
    );
    // Other malformed submits are invalid too.
    for bad in [
        submit("", "office"),
        submit("", "kiosk:"),
        json!({"op": "submit", "session": "desktop"}),
        json!({"op": "submit", "text": 3, "session": "desktop"}),
        json!({"op": "submit", "category": "wifi", "text": "", "session": "desktop"}),
        json!({"op": "submit", "text": "", "session": "desktop", "screenshot_png_b64": "bm90IGEgcG5n"}),
        json!({"op": "submit", "text": "", "session": "desktop", "screenshot_png_b64": "%%%"}),
        json!({"op": "nope"}),
        json!(["submit"]),
    ] {
        assert_eq!(
            rig.ask(bad.clone(), ME, now()),
            json!({"ok": false, "error": "invalid"}),
            "{bad}"
        );
    }
    let host = rig.host();
    for line in [
        &b"not json\n"[..],
        b"",
        b"{\"op\":\"status\",\"client_id\":\"x\"}{}\n",
    ] {
        assert_eq!(
            reply_value(&host.handle(line, peer(ME), now())),
            json!({"ok": false, "error": "invalid"})
        );
    }
    assert_eq!(Store::new(rig.queue()).list().unwrap().len(), 1);
}

#[test]
fn status_only_for_own_uid() {
    let rig = Rig::new();
    let r = rig.ask(submit("", "desktop"), ME, now());
    let id = r["client_id"].as_str().unwrap();
    assert_eq!(
        rig.ask(json!({"op": "status", "client_id": id}), ME, now()),
        json!({"ok": true, "state": "queued"})
    );
    for uid in [OTHER, KIOSK, 0] {
        assert_eq!(
            rig.ask(json!({"op": "status", "client_id": id}), uid, now()),
            json!({"ok": false, "error": "invalid"}),
            "{uid}"
        );
    }
    // Unknown and malformed ids (never a path) are the same answer.
    for bad in [
        "0192f3a4-5b6c-7d8e-9f00-112233445566",
        "../rate",
        "rate",
        "",
    ] {
        assert_eq!(
            rig.ask(json!({"op": "status", "client_id": bad}), ME, now()),
            json!({"ok": false, "error": "invalid"}),
            "{bad}"
        );
    }
}

#[test]
fn native_host_frames_roundtrip() {
    let frame = |v: &Value| {
        let body = v.to_string().into_bytes();
        let mut f = (body.len() as u32).to_le_bytes().to_vec();
        f.extend_from_slice(&body);
        f
    };
    let unframe = |out: &[u8]| -> Value {
        let n = u32::from_le_bytes(out[..4].try_into().unwrap()) as usize;
        assert_eq!(out.len(), 4 + n);
        serde_json::from_slice(&out[4..]).unwrap()
    };
    // Exactly what kiosk-extension/background.js sends for a submit.
    let msg = json!({"op": "submit", "text": "no sound", "session": "kiosk", "reply_email": null, "screenshot_png_b64": null});
    let mut sent = Vec::new();
    let mut out = Vec::new();
    let ok = native_host::run(
        &mut Cursor::new(frame(&msg)),
        &mut out,
        Some("kiosk:nwea"),
        &mut |line: &[u8]| {
            sent.push(line.to_vec());
            Ok(b"{\"ok\":true,\"client_id\":\"c1\",\"state\":\"queued\"}\n".to_vec())
        },
    );
    assert!(ok);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].ends_with(b"\n"));
    assert_eq!(sent[0].iter().filter(|b| **b == b'\n').count(), 1);
    let line: Value = serde_json::from_slice(&sent[0]).unwrap();
    let mut want = msg.clone();
    want["session"] = json!("kiosk:nwea");
    assert_eq!(line, want);
    assert_eq!(
        unframe(&out),
        json!({"ok": true, "client_id": "c1", "state": "queued"})
    );

    // status passes through unchanged.
    {
        let msg = json!({"op": "status", "client_id": "c1"});
        let mut sent = Vec::new();
        let mut out = Vec::new();
        native_host::run(
            &mut Cursor::new(frame(&msg)),
            &mut out,
            Some("kiosk:nwea"),
            &mut |line: &[u8]| {
                sent.push(line.to_vec());
                Ok(b"{\"ok\":true,\"state\":\"queued\"}\n".to_vec())
            },
        );
        assert_eq!(serde_json::from_slice::<Value>(&sent[0]).unwrap(), msg);
        assert_eq!(unframe(&out), json!({"ok": true, "state": "queued"}));
    }

    // No socket, a broken reply, a truncated or oversized frame, a frame that is not an object: one
    // {"ok":false,"error":"unreachable"} or "invalid" frame back, and nothing broken reaches the socket.
    let mut out = Vec::new();
    assert!(!native_host::run(
        &mut Cursor::new(frame(&json!({"op": "status", "client_id": "c1"}))),
        &mut out,
        None,
        &mut |_: &[u8]| Err(anyhow::anyhow!("no socket")),
    ));
    assert_eq!(unframe(&out), json!({"ok": false, "error": "unreachable"}));
    let mut out = Vec::new();
    native_host::run(
        &mut Cursor::new(frame(&json!({"op": "status", "client_id": "c1"}))),
        &mut out,
        None,
        &mut |_: &[u8]| Ok(b"<html>\n".to_vec()),
    );
    assert_eq!(unframe(&out), json!({"ok": false, "error": "unreachable"}));
    let mut huge = ((native_host::MAX_MESSAGE + 1) as u32)
        .to_le_bytes()
        .to_vec();
    huge.extend_from_slice(&[b' '; 16]);
    for input in [
        huge,
        vec![5, 0, 0, 0, b'{'],
        vec![1, 0],
        frame(&json!(["op"])),
        frame(&json!("status")),
    ] {
        let mut out = Vec::new();
        let mut called = false;
        native_host::run(
            &mut Cursor::new(input),
            &mut out,
            Some("kiosk:nwea"),
            &mut |_: &[u8]| {
                called = true;
                Ok(Vec::new())
            },
        );
        assert!(!called);
        assert_eq!(unframe(&out), json!({"ok": false, "error": "invalid"}));
    }
}

/// The socket server: one line in, one line out, the peer's uid from the socket.
#[tokio::test]
async fn host_serves_one_line_per_connection() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let rig = Rig::new();
    let mut w = who();
    let me = rustix::process::getuid().as_raw();
    w.accounts.insert(
        me,
        Account {
            name: "tester".into(),
            authd: false,
        },
    );
    let mut host = rig.host();
    host.who = Box::new(w);
    let sock = rig.dir.path().join("support.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let server = tokio::spawn(host::serve(
        listener,
        Arc::new(host),
        host::ServeOpts {
            idle: std::time::Duration::from_millis(500),
            ..host::ServeOpts::default()
        },
    ));
    let ask = |line: String| {
        let sock = sock.clone();
        async move {
            let mut s = tokio::net::UnixStream::connect(&sock).await.unwrap();
            s.write_all(line.as_bytes()).await.unwrap();
            let mut r = BufReader::new(s);
            let mut out = String::new();
            r.read_line(&mut out).await.unwrap();
            out
        }
    };
    let out = ask(format!("{}\n", submit("", "desktop"))).await;
    assert!(out.ends_with('\n'));
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], json!(true), "{v}");
    let item = Store::new(rig.queue())
        .get(v["client_id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(item.uid, me);
    assert_eq!(item.ticket.place, "desktop");
    let out = ask("{\"op\":\"status\",\"client_id\":\"x\"}\n".into()).await;
    assert_eq!(out, "{\"ok\":false,\"error\":\"invalid\"}\n");
    // Idle for longer than the limit: the server returns (socket activation starts it again).
    tokio::time::timeout(std::time::Duration::from_secs(10), server)
        .await
        .expect("the server should exit when idle")
        .unwrap()
        .unwrap();
}

/// At most `max_open` connections at once: one more is closed at once, without a reply, and the service keeps going.
#[tokio::test]
async fn host_drops_connections_over_the_cap() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rig = Rig::new();
    let mut w = who();
    w.accounts.insert(
        rustix::process::getuid().as_raw(),
        Account {
            name: "tester".into(),
            authd: false,
        },
    );
    let mut host = rig.host();
    host.who = Box::new(w);
    let sock = rig.dir.path().join("support.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let opts = host::ServeOpts {
        idle: std::time::Duration::from_millis(300),
        read_timeout: std::time::Duration::from_secs(2),
        max_open: 2,
        max_large: 1,
    };
    let server = tokio::spawn(host::serve(listener, Arc::new(host), opts));
    // Two clients that never send anything hold both places.
    let mut quiet = Vec::new();
    for _ in 0..2 {
        quiet.push(tokio::net::UnixStream::connect(&sock).await.unwrap());
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut extra = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let _ = extra
        .write_all(b"{\"op\":\"status\",\"client_id\":\"x\"}\n")
        .await;
    let mut got = Vec::new();
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        extra.read_to_end(&mut got),
    )
    .await
    .expect("the extra connection should be closed at once");
    assert!(
        n.is_err() || got.is_empty(),
        "no reply over the cap: {got:?}"
    );
    // The quiet ones run out of time and are told so; then there is room again.
    for mut q in quiet {
        let mut out = String::new();
        q.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "{\"ok\":false,\"error\":\"invalid\"}\n");
    }
    let mut s = tokio::net::UnixStream::connect(&sock).await.unwrap();
    s.write_all(b"{\"op\":\"status\",\"client_id\":\"x\"}\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, "{\"ok\":false,\"error\":\"invalid\"}\n");
    tokio::time::timeout(std::time::Duration::from_secs(10), server)
        .await
        .expect("the server should exit when idle")
        .unwrap()
        .unwrap();
}

const START_ERASE: &str = "systemctl start --no-block os-erase.service";

#[test]
fn erase_is_for_the_login_screen_only() {
    let rig = Rig::new();
    for op in ["erase"] {
        for uid in [ME, KIOSK, SSO] {
            assert_eq!(
                rig.ask(json!({ "op": op }), uid, now()),
                json!({"ok": false, "error": "invalid"}),
                "{op} from {uid}"
            );
        }
    }
    assert!(!rig
        .runner
        .calls()
        .iter()
        .any(|c| c.starts_with(START_ERASE)));
}

#[test]
fn the_login_screen_may_erase() {
    let rig = Rig::new();
    assert_eq!(
        rig.ask(json!({"op": "erase"}), GREETER, now()),
        json!({"ok": true})
    );
    assert_eq!(
        rig.runner
            .calls()
            .iter()
            .filter(|c| c.starts_with(START_ERASE))
            .count(),
        1
    );
}

#[test]
fn an_erase_request_names_no_other_field() {
    let rig = Rig::new();
    assert_eq!(
        rig.ask(json!({"op": "erase", "user": "x"}), GREETER, now()),
        json!({"ok": false, "error": "invalid"})
    );
}

const SCHOOL_A: &str = "00000000-0000-4000-8000-00000000000a";
const SCHOOL_C: &str = "00000000-0000-4000-8000-00000000000c";

/// The public view of a computer joined to school A.
fn joined_a(rig: &Rig) {
    let f = rig.dir.path().join(crate::school::PUBLIC_FILE);
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(
        f,
        json!({"selected": SCHOOL_A, "schools": [{"id": SCHOOL_A, "name": "A", "logo": null}], "people": {}})
            .to_string(),
    )
    .unwrap();
}

fn unit_starts(rig: &Rig, prefix: &str) -> Vec<String> {
    rig.runner
        .calls()
        .into_iter()
        .filter(|c| c.starts_with(&format!("systemctl start {prefix}")))
        .collect()
}

/// The school menu's ops (plan Task 10 interface item 2) answer only the sign-in screen.
#[test]
fn school_ops_are_for_the_login_screen_only() {
    let rig = Rig::new();
    joined_a(&rig);
    for req in [
        json!({"op": "select", "school": SCHOOL_A}),
        json!({"op": "remove", "school": SCHOOL_A, "confirm": "REMOVE"}),
        json!({"op": "new_person", "open": true}),
    ] {
        for uid in [ME, KIOSK, SSO] {
            assert_eq!(
                rig.ask(req.clone(), uid, now()),
                json!({"ok": false, "error": "invalid"}),
                "{req} from {uid}"
            );
        }
    }
    assert!(rig.runner.calls().is_empty(), "{:?}", rig.runner.calls());
    assert!(!rig.dir.path().join(crate::join::NEW_PERSON).exists());
}

/// `select` of a joined school runs the select unit for its key and answers once the unit has finished.
#[test]
fn the_login_screen_selects_a_joined_school() {
    let rig = Rig::new();
    joined_a(&rig);
    assert_eq!(
        rig.ask(json!({"op": "select", "school": SCHOOL_A}), GREETER, now()),
        json!({"ok": true})
    );
    let key = crate::school::school_key(SCHOOL_A);
    assert_eq!(
        unit_starts(&rig, "os-school-select@"),
        [format!("systemctl start os-school-select@{key}.service")]
    );
}

/// Join.tla Select and RemoveFirst need `~newp`: while a new person's card is open (the marker), the agent refuses
/// both (`invalid`, nothing started), whatever the screen shows; once the card is closed they go again.
#[test]
fn select_and_remove_wait_for_the_new_persons_card() {
    let rig = Rig::new();
    joined_a(&rig);
    let marker = rig.dir.path().join(crate::join::NEW_PERSON);
    std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
    std::fs::write(&marker, b"").unwrap();
    let select = json!({"op": "select", "school": SCHOOL_A});
    let remove = json!({"op": "remove", "school": SCHOOL_A, "confirm": "REMOVE"});
    for req in [&select, &remove] {
        assert_eq!(
            rig.ask(req.clone(), GREETER, now()),
            json!({"ok": false, "error": "invalid"}),
            "{req}"
        );
    }
    assert!(rig.runner.calls().is_empty(), "{:?}", rig.runner.calls());
    assert_eq!(
        rig.ask(json!({"op": "new_person", "open": false}), GREETER, now()),
        json!({"ok": true})
    );
    assert_eq!(rig.ask(select, GREETER, now()), json!({"ok": true}));
}

/// Somebody is signed in: `busy` for a select, which starts nothing; the screen says that they have to sign out first.
#[test]
fn select_is_busy_while_somebody_is_signed_in() {
    let rig = Rig::new();
    joined_a(&rig);
    let run = rig.dir.path().join(crate::user_layer::RUN_DIR);
    std::fs::create_dir_all(&run).unwrap();
    let marker = run.join(crate::user_layer::ACTIVE_FILE);
    std::fs::write(&marker, b"{}").unwrap();
    let select = json!({"op": "select", "school": SCHOOL_A});
    assert_eq!(
        rig.ask(select.clone(), GREETER, now()),
        json!({"ok": false, "error": "busy"})
    );
    assert!(unit_starts(&rig, "os-school-select@").is_empty());
    std::fs::remove_file(&marker).unwrap();
    assert_eq!(rig.ask(select, GREETER, now()), json!({"ok": true}));
}

/// A session only logind knows of (an exam app's account has no marker), and a logind that does not answer.
#[test]
fn select_is_busy_while_logind_has_a_person_or_does_not_answer() {
    let rig = Rig::new();
    joined_a(&rig);
    let select = json!({"op": "select", "school": SCHOOL_A});
    let busy = json!({"ok": false, "error": "busy"});
    let exam = r#"[{"uid":1900,"user":"kiosk-nwea"}]"#;
    for answer in [Output::ok(exam), Output::fail(1, "")] {
        rig.runner.respond("loginctl list-users", answer);
        assert_eq!(rig.ask(select.clone(), GREETER, now()), busy);
    }
    assert!(unit_starts(&rig, "os-school-select@").is_empty());
}

/// So is a remove, by the marker or by logind, whose silence counts as somebody signed in.
#[test]
fn remove_is_busy_while_somebody_is_signed_in() {
    let rig = Rig::new();
    joined_a(&rig);
    let remove = json!({"op": "remove", "school": SCHOOL_A, "confirm": "REMOVE"});
    let busy = json!({"ok": false, "error": "busy"});
    let run = rig.dir.path().join(crate::user_layer::RUN_DIR);
    std::fs::create_dir_all(&run).unwrap();
    let marker = run.join(crate::user_layer::ACTIVE_FILE);
    std::fs::write(&marker, b"{}").unwrap();
    assert_eq!(rig.ask(remove.clone(), GREETER, now()), busy);
    std::fs::remove_file(&marker).unwrap();
    let person = r#"[{"uid":60001,"user":"ann@a.example"}]"#;
    for answer in [Output::ok(person), Output::fail(1, "")] {
        rig.runner.respond("loginctl list-users", answer);
        assert_eq!(rig.ask(remove.clone(), GREETER, now()), busy);
    }
    assert!(unit_starts(&rig, "os-school-remove@").is_empty());
    assert_eq!(rig.ask(remove, GREETER, now()), json!({"ok": true}));
}

/// A school not joined, or a request with another field, is `invalid` and starts nothing; a unit that fails is
/// `failed`.
#[test]
fn select_answers_invalid_or_failed() {
    let rig = Rig::new();
    joined_a(&rig);
    for req in [
        json!({"op": "select", "school": SCHOOL_C}),
        json!({"op": "select", "school": SCHOOL_A, "user": "x"}),
        json!({"op": "select"}),
    ] {
        assert_eq!(
            rig.ask(req.clone(), GREETER, now()),
            json!({"ok": false, "error": "invalid"}),
            "{req}"
        );
    }
    assert!(unit_starts(&rig, "os-school-select@").is_empty());
    rig.runner
        .respond("systemctl start os-school-select@", Output::fail(1, ""));
    assert_eq!(
        rig.ask(json!({"op": "select", "school": SCHOOL_A}), GREETER, now()),
        json!({"ok": false, "error": "failed"})
    );
}

/// `remove` needs the typed `REMOVE`; then it runs the remove unit for the school's key and answers once it finished.
#[test]
fn remove_needs_the_typed_confirmation() {
    let rig = Rig::new();
    joined_a(&rig);
    for confirm in ["remove", "", "ERASE"] {
        assert_eq!(
            rig.ask(
                json!({"op": "remove", "school": SCHOOL_A, "confirm": confirm}),
                GREETER,
                now()
            ),
            json!({"ok": false, "error": "invalid"})
        );
    }
    assert!(rig.runner.calls().is_empty());
    assert_eq!(
        rig.ask(
            json!({"op": "remove", "school": SCHOOL_A, "confirm": "REMOVE"}),
            GREETER,
            now()
        ),
        json!({"ok": true})
    );
    let key = crate::school::school_key(SCHOOL_A);
    assert_eq!(
        unit_starts(&rig, "os-school-remove@"),
        [format!("systemctl start os-school-remove@{key}.service")]
    );
}

/// `new_person` open writes the marker (root, 0644, empty) the broker reads as "no expected org"; closed removes it.
#[test]
fn new_person_writes_and_removes_the_marker() {
    let rig = Rig::new();
    let m = rig.dir.path().join(crate::join::NEW_PERSON);
    std::fs::create_dir_all(m.parent().unwrap()).unwrap();
    assert_eq!(
        rig.ask(json!({"op": "new_person", "open": true}), GREETER, now()),
        json!({"ok": true})
    );
    assert_eq!(std::fs::read(&m).unwrap(), b"");
    assert_eq!(mode(&m), 0o644);
    assert_eq!(
        rig.ask(json!({"op": "new_person", "open": false}), GREETER, now()),
        json!({"ok": true})
    );
    assert!(!m.exists());
}

/// `erase_allowed` is gone: every computer may be erased, the screen does not ask.
#[test]
fn erase_allowed_is_gone() {
    let rig = Rig::new();
    assert_eq!(
        rig.ask(json!({"op": "erase_allowed"}), GREETER, now()),
        json!({"ok": false, "error": "invalid"})
    );
}
