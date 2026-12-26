use std::collections::BTreeSet;

use super::*;
use crate::user_layer::{AgeBand, ClassFact, ClassRole, OrgRole};
use crate::BundleError;

const HEAD: &str = r#"format = 1
version = 1
issued_at = "2027-01-05T08:00:00Z"

[school]
id = "00000000-0000-4000-8000-00000000000a"
name = "Test School A"
"#;

fn files() -> BTreeSet<String> {
    [
        "files/logo.png",
        "files/exam.js",
        "files/rules.pdf",
        "files/setup-lab.sh",
        "files/classroom.png",
        "files/cfg.json",
        "files/a.sh",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn text(extra: &str) -> String {
    format!("{HEAD}\n{extra}")
}

fn ok(extra: &str) -> Settings {
    match parse(&text(extra), &files()) {
        Ok(s) => s,
        Err(e) => panic!("{e}\n{extra}"),
    }
}

fn err(extra: &str) -> String {
    match parse(&text(extra), &files()) {
        Ok(_) => panic!("accepted:\n{extra}"),
        Err(e) => e.to_string(),
    }
}

fn err_has(extra: &str, needle: &str) {
    let e = err(extra);
    assert!(e.contains(needle), "{e:?} lacks {needle:?}\n{extra}");
}

const KIOSK_URL: &str = "name = \"Exam\"\nurl = \"https://exam.example.com/\"\n";

fn kiosk(extra: &str) -> String {
    format!("[device_defaults.apps.kiosk.exam]\n{KIOSK_URL}{extra}\n")
}

#[test]
fn minimal_text_parses_clean() {
    let s = parse(HEAD, &BTreeSet::new()).unwrap();
    assert_eq!(s.format, 1);
    assert_eq!(s.school.name, "Test School A");
}

#[test]
fn example_fixture_parses_clean_with_its_files() {
    let t = include_str!("../../testdata/settings-example.toml");
    let s = parse(t, &files()).unwrap();
    assert_eq!(s.version, 12);
    assert_eq!(s.device_group[0].wifi.as_ref().unwrap().len(), 2);
    assert_eq!(s.user_group.len(), 2);
    assert_eq!(s.device[0].serial.as_deref(), Some("PF2ABC12"));
    let kiosk = s.device_defaults.apps.unwrap().kiosk.unwrap();
    assert_eq!(
        kiosk["geometry"].show_on,
        [ShowOn::LoginScreen, ShowOn::Desktop]
    );
    // A file the example names but the package lacks is refused.
    let mut f = files();
    f.remove("files/exam.js");
    assert!(parse(t, &f).is_err());
}

/// What the Arbella platform states today: a real `org_role`, no classes and no organization
/// nodes. The example's teacher group must still match a teacher.
#[test]
fn example_teacher_group_matches_by_org_role() {
    let t = include_str!("../../testdata/settings-example.toml");
    let s = parse(t, &files()).unwrap();
    let with_role = |role| {
        person(
            "t@example.org",
            Some(Facts {
                org_role: Some(role),
                org_nodes: vec![],
                classes: vec![],
                ..facts()
            }),
        )
    };
    let v = user_effective(&s, &with_role(OrgRole::Teacher), None);
    assert_eq!(v.group.as_deref(), Some("teachers"));
    assert_eq!(v.preset, Preset::Full);
    let v = user_effective(&s, &with_role(OrgRole::Student), None);
    assert_eq!(v.group, None);
}

// ---- header ----

#[test]
fn header_values_are_required() {
    for (drop, key) in [
        ("format = 1\n", "format"),
        ("version = 1\n", "version"),
        ("issued_at = \"2027-01-05T08:00:00Z\"\n", "issued_at"),
        ("id = \"00000000-0000-4000-8000-00000000000a\"\n", "id"),
    ] {
        let t = HEAD.replace(drop, "");
        let e = parse(&t, &files()).unwrap_err().to_string();
        assert!(e.contains(key), "{e}");
    }
}

#[test]
fn format_must_be_one() {
    let t = HEAD.replace("format = 1", "format = 2");
    assert!(matches!(
        parse(&t, &files()),
        Err(BundleError::FormatTooNew { found: 2, max: 1 })
    ));
    let t = HEAD.replace("format = 1", "format = 0");
    assert!(matches!(parse(&t, &files()), Err(BundleError::Invalid(_))));
}

#[test]
fn issued_at_must_be_rfc3339() {
    let t = HEAD.replace("2027-01-05T08:00:00Z", "yesterday");
    let e = parse(&t, &files()).unwrap_err().to_string();
    assert!(e.contains("issued_at"), "{e}");
}

// ---- every key accepted ----

#[test]
fn every_computer_key_is_accepted() {
    let s = ok(r#"
[device_defaults]
ubuntu_mirror = "https://archive.example.org/ubuntu"
wifi = [{ ssid = "Open" }, { ssid = "Hidden", hidden = true, password = "12345678" }]
printers = [{ name = "Library", uri = "ipp://printer.example.org/ipp/print" }]
scanners = [{ name = "Office", uri = "https://scan.example.org/eSCL" }]
files = [
  { dest = "/etc/skel/a.pdf", src = "files/rules.pdf" },
  { dest = "/opt/x.bin", url = "https://dl.example.org/x.bin", sha256 = "0000000000000000000000000000000000000000000000000000000000000000" },
]
scripts = [{ path = "files/setup-lab.sh", timeout_secs = 300 }, { path = "files/a.sh" }]
"#);
    let d = s.device_defaults;
    assert_eq!(d.wifi.unwrap().len(), 2);
    assert_eq!(d.files.unwrap().len(), 2);
    assert_eq!(d.scripts.unwrap().len(), 2);
}

#[test]
fn every_school_key_is_accepted() {
    let t = HEAD.to_string()
        + "timezone = \"Asia/Bangkok\"\nlocale = \"th_TH.UTF-8\"\nlogo = \"files/logo.png\"\nupdate_mirror = \"https://m.example.org/os/\"\n";
    let s = parse(&t, &files()).unwrap();
    assert_eq!(s.school.timezone.as_deref(), Some("Asia/Bangkok"));
}

#[test]
fn every_kiosk_key_is_accepted() {
    let s = ok(r#"
[device_defaults.apps.kiosk.web]
name = "Web"
icon = "files/classroom.png"
url = "https://exam.example.com/"
allow = ["example.com", "cdn.example.net"]
platform = "chromeos"
inject = "files/exam.js"
device_attributes = true
managed_config = "files/cfg.json"
show_on = ["login_screen", "desktop", "apps"]
extensions = [{ id = "abcdefghijklmnopabcdefghijklmnop", update_url = "https://exam.example.com/u.xml", config = { a = 1 } }]
chrome_policy = { PrintingEnabled = true }

[device_defaults.apps.kiosk.pwa]
name = "Pwa"
url = "https://p.example.com/"
pwa = true
user_agent = "X/1"

[device_defaults.apps.kiosk.flat]
name = "Flat"
flatpak = "org.example.Geometry"

[device_defaults.apps.kiosk.debapp]
name = "Deb"
deb = { url = "https://dl.example.org/a.deb", sha256 = "0000000000000000000000000000000000000000000000000000000000000000", exec = "/opt/a/bin/a", packages = ["libfoo1"] }
"#);
    let k = s.device_defaults.apps.unwrap().kiosk.unwrap();
    assert_eq!(k.len(), 4);
    assert_eq!(k["flat"].show_on, [ShowOn::LoginScreen]);
}

#[test]
fn every_people_key_is_accepted() {
    let s = ok(r#"
[user_defaults]
preset = "learning"
allow = ["file_manager", "settings", "extensions", "all_apps", "user_apps"]
home = "tidy"
scripts = [{ path = "files/a.sh", timeout_secs = 10 }]
chrome_policy = { URLBlocklist = ["tiktok.com"] }

[user_defaults.apps]
web = [{ name = "Classroom", url = "https://classroom.example.com/", icon = "files/classroom.png" }]
flatpak = ["org.example.Paint"]
deb = { tool = { name = "Tool", url = "https://dl.example.org/t.deb", sha256 = "0000000000000000000000000000000000000000000000000000000000000000", packages = ["libbar2"], exec = "/usr/bin/tool", icon = "https://i.example.org/t.png" } }

[[user_group]]
id = "g"
name = "G"
match = { guest = false, user = ["a"], device_group = ["x"], org_role = ["owner"], class_role = ["teacher"], class = ["c"], org_node = ["n"], age_band = ["18+"], sub = ["s"] }
preset = "full"
home = "keep"
"#);
    assert_eq!(s.user_defaults.allow.unwrap().len(), 5);
}

// ---- §5.4: every removed key is refused ----

fn refused(extra: &str, key: &str) {
    err_has(extra, key);
}

#[test]
fn removed_top_level_and_school_keys_are_refused() {
    for (extra, key) in [
        ("[defaults]\n", "defaults"),
        ("[[config]]\nid = \"a\"\nname = \"a\"\n", "config"),
        ("[[group]]\nid = \"a\"\n", "group"),
        ("[[trust]]\nid = \"a\"\n", "trust"),
        ("[user]\nfallback = \"a\"\n", "user"),
        ("[[assign]]\nuser_config = \"a\"\n", "assign"),
        ("[[user_config]]\nid = \"a\"\n", "user_config"),
        ("[support]\nenabled = true\n", "support"),
        ("[secrets]\n", "secrets"),
    ] {
        refused(extra, key);
    }
    for key in [
        "escrow_recipients = []",
        "allowed_domains = []",
        "admin_users = []",
        "admins = [\"a@b.example\"]",
        "login_methods = []",
        "local_users_admin = true",
        "it_account = {}",
        "logo_sha256 = \"x\"",
        "logo_icon_sha256 = \"x\"",
        "update_channel = \"stable\"",
        "oidc = {}",
        "rp_id = \"x\"",
        "interface = \"full\"",
        "legacy_browser = true",
        "wifi = []",
        "support = { enabled = true }",
    ] {
        let t = HEAD.to_string() + key + "\n";
        let e = parse(&t, &files()).unwrap_err().to_string();
        assert!(e.contains("unknown field"), "{key}: {e}");
    }
}

#[test]
fn removed_computer_keys_are_refused_as_unknown() {
    for (extra, key) in [
        (
            "[device_defaults]\nupdate_channel = \"stable\"\n",
            "update_channel",
        ),
        (
            "[device_defaults]\nchrome_pause_until = 2027-01-12\n",
            "chrome_pause_until",
        ),
        (
            "[[device_group]]\nid = \"g\"\nname = \"g\"\nupdate_channel = \"beta\"\n",
            "update_channel",
        ),
        (
            "[[device_group]]\nid = \"g\"\nname = \"g\"\nchrome_pause_until = 2027-01-12\n",
            "chrome_pause_until",
        ),
        (
            "[[device]]\nserial = \"a\"\nlocked = { message = \"x\" }\n",
            "locked",
        ),
        (
            "[[device]]\nserial = \"a\"\nasset_id = \"A-1\"\n",
            "asset_id",
        ),
        (
            "[[device]]\nserial = \"a\"\nlocation = \"Room\"\n",
            "location",
        ),
    ] {
        let e = err(extra);
        assert!(
            e.contains("unknown field") && e.contains(key),
            "{key}: {e:?}"
        );
    }
}

#[test]
fn administrators_are_refused_as_unknown_keys() {
    let e = err("[[user_group]]\nid = \"g\"\nname = \"g\"\nmatch = { admin = true }\n");
    assert!(e.contains("unknown field") && e.contains("admin"), "{e:?}");
    let t = HEAD.to_string() + "admins = [\"a@b.example\"]\n";
    let e = parse(&t, &files()).unwrap_err().to_string();
    assert!(e.contains("unknown field") && e.contains("admins"), "{e}");
}

#[test]
fn removed_wifi_keys_are_refused() {
    for key in [
        "open = true",
        "wpa3_only = true",
        "eap = \"peap\"",
        "identity = \"x\"",
        "phase2 = \"pap\"",
        "anonymous_identity = \"x\"",
        "server_domain = \"x\"",
        "ca_cert = \"x\"",
        "check_server = false",
        "client_cert = \"x\"",
        "client_key = \"x\"",
        "client_key_password = \"x\"",
        "psk = \"12345678\"",
    ] {
        let e = err(&format!(
            "[device_defaults]\nwifi = [{{ ssid = \"a\", {key} }}]\n"
        ));
        assert!(e.contains("unknown field"), "{key}: {e}");
    }
}

#[test]
fn removed_computer_keys_are_refused() {
    for (extra, why) in [
        ("[device_defaults]\ndownloads = []\n", "downloads"),
        ("[device_defaults]\ndrop = {}\n", "drop"),
        ("[device_defaults]\nchrome = {}\n", "chrome"),
        ("[device_defaults]\nsupport = {}\n", "support"),
        ("[device_defaults]\nchrome_policy = {}\n", "chrome_policy"),
        ("[device_defaults]\nlogin_methods = []\n", "login_methods"),
        ("[device_defaults.apps]\nflatpak = []\n", "flatpak"),
        ("[device_defaults.apps]\nweb = []\n", "web"),
        ("[device_defaults.apps]\ndeb = {}\n", "deb"),
        (
            "[device_defaults.apps]\nubuntu_mirror = \"x\"\n",
            "ubuntu_mirror",
        ),
        (
            "[device_defaults]\nscripts = [{ path = \"files/a.sh\", when = \"login\" }]\n",
            "when",
        ),
        (
            "[[device]]\nserial = \"a\"\nreset = { id = \"x\" }\n",
            "reset",
        ),
        (
            "[[device_group]]\nid = \"a\"\nname = \"a\"\nmode = \"x\"\n",
            "mode",
        ),
    ] {
        let e = err(extra);
        assert!(e.contains("unknown field") && e.contains(why), "{why}: {e}");
    }
}

#[test]
fn removed_kiosk_keys_are_refused() {
    for key in [
        "android = \"x\"",
        "login_screen = true",
        "in_session = true",
        "signed_in = true",
        "exec = \"/usr/bin/x\"",
    ] {
        let e = err(&kiosk(key));
        assert!(e.contains("unknown field"), "{key}: {e}");
    }
    let e = err("[device_defaults.apps.kiosk.d]\nname = \"D\"\ndeb = { url = \"https://a.example.org/a.deb\", sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\", exec = \"/opt/a\", kiosk = true }\n");
    assert!(e.contains("unknown field"), "{e}");
}

#[test]
fn removed_people_keys_are_refused() {
    for (extra, why) in [
        ("[user_defaults]\ndeny = [\"settings\"]\n", "deny"),
        ("[user_defaults]\ndrop = {}\n", "drop"),
        ("[user_defaults]\nscripts = [{ path = \"files/a.sh\", when = \"login\" }]\n", "when"),
        ("[user_defaults.apps.deb.t]\nname = \"T\"\nurl = \"https://a.example.org/t.deb\"\nkiosk = true\n", "kiosk"),
        ("[[user_group]]\nid = \"a\"\nname = \"a\"\nmatch = { kind = [\"sso\"] }\n", "kind"),
        ("[[user_group]]\nid = \"a\"\nname = \"a\"\nuser_config = \"x\"\nmatch = { guest = true }\n", "user_config"),
    ] {
        let e = err(extra);
        assert!(e.contains("unknown field") && e.contains(why), "{why}: {e}");
    }
}

#[test]
fn terminal_is_not_an_allow_value() {
    let e = err("[user_defaults]\nallow = [\"terminal\"]\n");
    assert!(
        e.contains("terminal") && e.contains("unknown variant"),
        "{e}"
    );
}

// ---- rules of §5.3 ----

#[test]
fn files_named_must_be_in_the_package() {
    err_has(
        "[device_defaults]\nscripts = [{ path = \"files/nope.sh\" }]\n",
        "scripts[0].path",
    );
    err_has(
        "[device_defaults]\nfiles = [{ dest = \"/a\", src = \"files/nope\" }]\n",
        "files[0].src",
    );
    err_has(&kiosk("icon = \"files/nope.png\""), "icon");
    err_has(&kiosk("inject = \"files/nope.js\""), "inject");
    err_has("[user_defaults.apps]\nweb = [{ name = \"a\", url = \"https://a.example.org/\", icon = \"files/no.png\" }]\n", "apps.web[0].icon");
    let t = HEAD.to_string() + "logo = \"files/none.png\"\n";
    assert!(parse(&t, &files()).is_err());
}

#[test]
fn files_entries_are_src_or_url_with_sha256() {
    err_has(
        "[device_defaults]\nfiles = [{ dest = \"/a\" }]\n",
        "files[0]",
    );
    err_has("[device_defaults]\nfiles = [{ dest = \"/a\", src = \"files/rules.pdf\", url = \"https://a.example.org/x\" }]\n", "files[0]");
    err_has(
        "[device_defaults]\nfiles = [{ dest = \"/a\", url = \"https://a.example.org/x\" }]\n",
        "files[0]",
    );
    err_has(
        "[device_defaults]\nfiles = [{ dest = \"a\", src = \"files/rules.pdf\" }]\n",
        "files[0].dest",
    );
    err_has(
        "[device_defaults]\nfiles = [{ dest = \"/a\", src = \"rules.pdf\" }]\n",
        "files[0].src",
    );
    err_has("[device_defaults]\nfiles = [{ dest = \"/a\", url = \"https://a.example.org/x\", sha256 = \"ABC\" }]\n", "files[0].sha256");
}

#[test]
fn wifi_shape_and_error_path() {
    let e = err(
        "[[device_group]]\nid = \"g\"\nname = \"g\"\nwifi = [{ ssid = \"a\" }, { ssid = \"\" }]\n",
    );
    assert!(e.contains("device_group[0].wifi[1].ssid:"), "{e}");
    let e = err("[device_defaults]\nwifi = [{ ssid = \"a\", password = \"short-secret\" }, { ssid = \"b\", password = \"x\" }]\n");
    assert!(e.contains("wifi[1].password"), "{e}");
    assert!(!e.contains("\"x\""), "{e}");
    err_has(
        "[device_defaults]\nwifi = [{ ssid = \"a\" }, { ssid = \"a\" }]\n",
        "wifi[1].ssid",
    );
}

#[test]
fn wifi_debug_hides_the_password() {
    let s = ok("[device_defaults]\nwifi = [{ ssid = \"a\", password = \"hunter2hunter2\" }]\n");
    assert!(!format!("{s:?}").contains("hunter2"));
}

#[test]
fn kiosk_needs_exactly_one_of_url_flatpak_deb() {
    err_has(
        "[device_defaults.apps.kiosk.a]\nname = \"A\"\n",
        "exactly one",
    );
    err_has(&kiosk("flatpak = \"org.example.A\""), "exactly one");
    err_has(
        "[device_defaults.apps.kiosk.a]\nname = \"A\"\npwa = true\nflatpak = \"org.example.A\"\n",
        "pwa",
    );
    err_has(
        "[device_defaults.apps.kiosk.a]\nname = \"A\"\nurl = \"http://x.example.com/\"\n",
        "url",
    );
    err_has(
        "[device_defaults.apps.kiosk.a]\nname = \"A\"\nflatpak = \"bad\"\n",
        "flatpak",
    );
    err_has("[device_defaults.apps.kiosk.a]\nname = \"A\"\ndeb = { url = \"https://a.example.org/a.deb\", sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\", exec = \"/bin/sh\" }\n", "deb.exec");
    // sha256 and exec are required for a kiosk deb.
    let e = err("[device_defaults.apps.kiosk.a]\nname = \"A\"\ndeb = { url = \"https://a.example.org/a.deb\" }\n");
    assert!(e.contains("missing field"), "{e}");
}

#[test]
fn kiosk_show_on_rules() {
    err_has(&kiosk("show_on = []"), "show_on");
    err_has(&kiosk("show_on = [\"desktop\"]"), "show_on");
    err_has(&kiosk("show_on = [\"apps\", \"desktop\"]"), "show_on");
    err_has(&kiosk("show_on = [\"nowhere\"]"), "unknown variant");
    ok(&kiosk("show_on = [\"apps\"]"));
    ok(&kiosk(
        "show_on = [\"login_screen\", \"desktop\", \"apps\"]",
    ));
    err_has(
        "[device_defaults.apps.kiosk.a]\nname = \"A\"\nurl = \"https://a.example.com/\"\npwa = true\nshow_on = [\"apps\"]\n",
        "show_on",
    );
    err_has("[device_defaults.apps.kiosk.a]\nname = \"A\"\nflatpak = \"org.example.A\"\nshow_on = [\"apps\"]\n", "show_on");
    let s = ok(&kiosk(""));
    assert_eq!(
        s.device_defaults.apps.unwrap().kiosk.unwrap()["exam"].show_on,
        [ShowOn::LoginScreen]
    );
}

#[test]
fn kiosk_web_only_keys_and_locked_policies() {
    err_has("[device_defaults.apps.kiosk.a]\nname = \"A\"\nflatpak = \"org.example.A\"\nuser_agent = \"x\"\n", "user_agent");
    err_has(&kiosk("platform = \"windows\""), "platform");
    err_has(
        &kiosk("platform = \"chromeos\"\nuser_agent = \"x\""),
        "platform",
    );
    err_has("[device_defaults.apps.kiosk.a]\nname = \"A\"\nurl = \"https://a.example.com/\"\npwa = true\ninject = \"files/exam.js\"\n", "inject");
    err_has(
        &kiosk("managed_config = \"files/exam.js\""),
        "managed_config",
    );
    err_has(
        &kiosk("chrome_policy = { URLBlocklist = [] }"),
        "URLBlocklist",
    );
    err_has(&kiosk("allow = [\"*.example.com\"]"), "allow[0]");
    err_has(
        &kiosk("extensions = [{ id = \"bad\", update_url = \"https://a.example.com/u\" }]"),
        "extensions[0].id",
    );
    err_has(
        &kiosk("device_attributes = true\nplatform = \"chromeos\"\nuser_agent = \"x\""),
        "platform",
    );
}

#[test]
fn kiosk_app_count_and_ids() {
    let mut t = String::new();
    for i in 0..33 {
        t += &format!(
            "[device_defaults.apps.kiosk.a{i}]\nname = \"A\"\nflatpak = \"org.example.A\"\n"
        );
    }
    err_has(&t, "at most 32");
    let t = t.lines().take(32 * 3).collect::<Vec<_>>().join("\n");
    ok(&t);
    err_has(
        "[device_defaults.apps.kiosk.Bad]\nname = \"A\"\nflatpak = \"org.example.A\"\n",
        "app id",
    );
}

#[test]
fn device_entries() {
    err_has("[[device]]\ngroup = \"x\"\n", "serial or device_id");
    err_has(
        "[[device]]\nserial = \"a\"\ngroup = \"nope\"\n",
        "device[0].group",
    );
    ok("[[device_group]]\nid = \"g\"\nname = \"g\"\n[[device]]\ndevice_id = \"d1\"\ngroup = \"g\"\n");
    err_has(
        "[[device]]\nserial = \"a\"\n[[device]]\nserial = \" A \"\n",
        "device[1].serial",
    );
}

#[test]
fn match_is_required_and_not_empty() {
    err_has(
        "[[user_group]]\nid = \"a\"\nname = \"a\"\n",
        "user_group[0].match",
    );
    err_has(
        "[[user_group]]\nid = \"a\"\nname = \"a\"\nmatch = {}\n",
        "user_group[0].match",
    );
    err_has(
        "[[user_group]]\nid = \"a\"\nname = \"a\"\nmatch = { user = [] }\n",
        "user_group[0].match.user",
    );
    err_has("[[user_group]]\nid = \"a\"\nname = \"a\"\nmatch = { guest = true }\n[[user_group]]\nid = \"a\"\nname = \"b\"\nmatch = { guest = false }\n", "user_group[1].id");
}

#[test]
fn school_rules() {
    for (from, to) in [
        (
            "id = \"00000000-0000-4000-8000-00000000000a\"",
            "id = \"nope\"",
        ),
        ("name = \"Test School A\"", "name = \"\""),
    ] {
        assert!(parse(&HEAD.replace(from, to), &files()).is_err(), "{to}");
    }
    let t = HEAD.to_string() + "update_mirror = \"ftp://x\"\n";
    assert!(parse(&t, &files()).is_err());
}

#[test]
fn user_apps_rules() {
    err_has(
        "[user_defaults.apps]\nflatpak = [\"bad\"]\n",
        "apps.flatpak[0]",
    );
    err_has(
        "[user_defaults.apps]\nweb = [{ name = \"a\", url = \"ftp://x\" }]\n",
        "apps.web[0]",
    );
    err_has(
        "[user_defaults]\nchrome_policy = { D = 2027-01-01 }\n",
        "chrome_policy",
    );
    err_has(
        "[user_defaults.apps.deb.deps]\nname = \"a\"\nurl = \"https://a.example.org/a.deb\"\n",
        "reserved",
    );
    err_has(
        "[user_defaults]\nscripts = [{ path = \"files/a.sh\", timeout_secs = 99999 }]\n",
        "timeout_secs",
    );
}

// ---- combination ----

fn group_settings() -> Settings {
    ok(r#"
[device_defaults]
ubuntu_mirror = "https://m.example.org/default"
wifi = [{ ssid = "A" }]
printers = [{ name = "P", uri = "ipp://p.example.org/" }]

[device_defaults.apps.kiosk.exam]
name = "Exam"
url = "https://exam.example.com/"

[[device_group]]
id = "g"
name = "G"
wifi = [{ ssid = "A" }, { ssid = "B" }]
printers = []

[[device_group]]
id = "h"
name = "H"
ubuntu_mirror = "https://m.example.org/h"

[device_group.apps.kiosk.other]
name = "Other"
flatpak = "org.example.O"

[[device]]
serial = "PF2ABC12"
group = "g"

[[device]]
device_id = "dev-9"
group = "h"

[[device]]
serial = "LISTED"
"#)
}

#[test]
fn device_lists_are_replaced_whole_and_absent_is_default() {
    let s = group_settings();
    let v = device_effective(&s, Some(" pf2abc12 "), "x");
    assert_eq!(v.group.as_deref(), Some("g"));
    assert_eq!(v.settings.wifi.len(), 2);
    assert!(
        v.settings.printers.is_empty(),
        "empty list replaces the default"
    );
    assert_eq!(
        v.settings.ubuntu_mirror.as_deref(),
        Some("https://m.example.org/default")
    );
    assert!(v.settings.kiosk.contains_key("exam"));
}

#[test]
fn device_group_replaces_the_kiosk_map_whole() {
    let s = group_settings();
    let v = device_effective(&s, None, "dev-9");
    assert_eq!(v.group.as_deref(), Some("h"));
    assert_eq!(v.settings.kiosk.keys().collect::<Vec<_>>(), ["other"]);
    assert_eq!(
        v.settings.ubuntu_mirror.as_deref(),
        Some("https://m.example.org/h")
    );
    assert_eq!(v.settings.wifi.len(), 1);
}

#[test]
fn unlisted_or_groupless_computer_gets_defaults_only() {
    let s = group_settings();
    for v in [
        device_effective(&s, Some("nobody"), "none"),
        device_effective(&s, Some("listed"), "z"),
    ] {
        assert_eq!(v.group, None);
        assert_eq!(v.settings.wifi.len(), 1);
        assert_eq!(
            v.settings.ubuntu_mirror.as_deref(),
            Some("https://m.example.org/default")
        );
    }
    let bare = ok("");
    assert_eq!(
        device_effective(&bare, None, "x").settings.ubuntu_mirror,
        None
    );
}

fn user_settings() -> Settings {
    ok(r#"
[user_defaults]
preset = "learning"
allow = ["file_manager"]
chrome_policy = { URLBlocklist = ["tiktok.com"], Other = 1 }
[user_defaults.apps]
flatpak = ["org.example.Paint"]
web = [{ name = "W", url = "https://w.example.org/" }]

[[user_group]]
id = "teachers"
name = "Teachers"
match = { class_role = ["teacher", "assistant"] }
preset = "full"
chrome_policy = { URLBlocklist = [] }

[[user_group]]
id = "it"
name = "IT"
match = { user = ["admin@a.example"] }
preset = "full"
home = "keep"
allow = []

[[user_group]]
id = "grade3"
name = "G3"
match = { device_group = ["g3"], age_band = ["under13"] }
apps = { flatpak = [] }

[[user_group]]
id = "guests"
name = "Guests"
match = { guest = true }
preset = "learning"

[[user_group]]
id = "named"
name = "Named"
match = { user = ["Bob@A.example", "carol@a.example"], guest = false }
home = "keep"
"#)
}

fn person(login: &str, facts: Option<Facts>) -> Person {
    Person {
        guest: false,
        login_name: Some(login.into()),
        facts,
    }
}

fn facts() -> Facts {
    Facts {
        sub: "s1".into(),
        org: "o".into(),
        org_role: Some(OrgRole::Student),
        org_nodes: vec!["root".into(), "n1".into()],
        classes: vec![ClassFact {
            id: "c1".into(),
            role: ClassRole::Student,
        }],
        age_band: Some(AgeBand::Under13),
    }
}

fn teacher_facts() -> Facts {
    Facts {
        classes: vec![ClassFact {
            id: "c2".into(),
            role: ClassRole::Teacher,
        }],
        ..facts()
    }
}

#[test]
fn no_match_gives_defaults_alone() {
    let s = user_settings();
    let v = user_effective(&s, &person("zed@a.example", Some(facts())), None);
    assert_eq!(v.group, None);
    assert_eq!(v.preset, Preset::Learning);
    assert_eq!(v.home, HomeMode::Tidy);
    assert_eq!(v.allow, [Allow::FileManager]);
    assert_eq!(v.flatpak, ["org.example.Paint"]);
}

#[test]
fn or_within_a_list_and_group_replaces_values() {
    let s = user_settings();
    let v = user_effective(&s, &person("t@a.example", Some(teacher_facts())), None);
    assert_eq!(v.group.as_deref(), Some("teachers"));
    assert_eq!(v.preset, Preset::Full);
    assert_eq!(v.home, HomeMode::Keep, "home follows the preset");
    assert_eq!(v.web.len(), 1, "absent is the default's");
    assert_eq!(v.allow, [Allow::FileManager]);
}

#[test]
fn chrome_policy_merges_per_policy_name() {
    let s = user_settings();
    let v = user_effective(&s, &person("t@a.example", Some(teacher_facts())), None);
    assert_eq!(v.chrome_policy["URLBlocklist"].as_array().unwrap().len(), 0);
    assert_eq!(v.chrome_policy["Other"].as_integer(), Some(1));
}

#[test]
fn a_person_in_two_groups_gets_the_first_in_file_order() {
    let s = user_settings();
    // admin@a.example is named by "it" and also a teacher: "teachers" comes first in the file.
    let v = user_effective(&s, &person("ADMIN@a.example", Some(teacher_facts())), None);
    assert_eq!(v.group.as_deref(), Some("teachers"));
    let v = user_effective(&s, &person("Admin@A.example", None), None);
    assert_eq!(v.group.as_deref(), Some("it"));
    assert_eq!(v.allow, Vec::<Allow>::new(), "an empty list replaces");
}

#[test]
fn and_across_conditions() {
    let s = user_settings();
    let p = person("kid@a.example", Some(facts()));
    assert_eq!(
        user_effective(&s, &p, Some("g3")).group.as_deref(),
        Some("grade3")
    );
    assert_eq!(user_effective(&s, &p, Some("g4")).group, None);
    assert_eq!(user_effective(&s, &p, None).group, None);
    let v = user_effective(&s, &p, Some("g3"));
    assert!(v.flatpak.is_empty());
}

#[test]
fn fact_conditions_never_match_a_guest_or_missing_facts() {
    let s = user_settings();
    let guest = Person {
        guest: true,
        login_name: None,
        facts: Some(teacher_facts()),
    };
    assert_eq!(
        user_effective(&s, &guest, Some("g3")).group.as_deref(),
        Some("guests")
    );
    assert_eq!(
        user_effective(&s, &person("t@a.example", None), None).group,
        None
    );
    let no_fact_group = ok(
        "[[user_group]]\nid = \"a\"\nname = \"a\"\nmatch = { sub = [\"s1\"] }\npreset = \"full\"\n",
    );
    assert_eq!(user_effective(&no_fact_group, &guest, None).group, None);
    let v = user_effective(&no_fact_group, &person("x@a.example", Some(facts())), None);
    assert_eq!(v.group.as_deref(), Some("a"));
}

#[test]
fn user_condition_ignores_case_and_a_guest_has_no_name() {
    let s = user_settings();
    let v = user_effective(&s, &person("BOB@a.example", None), None);
    assert_eq!(v.group.as_deref(), Some("named"));
    let guest = Person {
        guest: true,
        login_name: None,
        facts: None,
    };
    assert_eq!(
        user_effective(&s, &guest, None).group.as_deref(),
        Some("guests")
    );
}

#[test]
fn user_views_are_the_defaults_then_each_group_the_computer_can_reach() {
    let s = ok(r#"
[user_defaults]
preset = "learning"

[[user_group]]
id = "lab-only"
name = "Lab"
match = { device_group = ["lab"] }
preset = "full"

[[user_group]]
id = "anywhere"
name = "Anywhere"
match = { guest = false }
home = "keep"

[[device_group]]
id = "lab"
name = "Lab"
"#);
    let ids = |dg: Option<&str>| -> Vec<Option<String>> {
        user_views(&s, dg).into_iter().map(|v| v.group).collect()
    };
    assert_eq!(ids(None), [None, Some("anywhere".into())]);
    assert_eq!(ids(Some("other")), [None, Some("anywhere".into())]);
    assert_eq!(
        ids(Some("lab")),
        [None, Some("lab-only".into()), Some("anywhere".into())]
    );
    assert_eq!(user_views(&s, Some("lab"))[1].preset, Preset::Full);
}
