//! What a locked exam app (`apps.kiosk.<id>` of the settings format) means for the computer: how it starts, which hosts
//! its session may open, what the platform extension is given, and the Chrome policy of its session.
//!
//! The settings checker (`bundle::settings`) has already refused every malformed app, so nothing here judges the
//! shape of a value again. The only rules left are those that need what only this computer knows: the exam extension's
//! id (a listed extension must not be it) and the platform extension's id.

use std::collections::BTreeSet;

use bundle::kiosk::{
    self, DeviceValues, ExamExtension, PlatformExtension, ERROR_PAGE, EXAM_PLATFORM_KEY, EXIT_HOST,
    OPTIONAL_DEFAULTS, SUPPORT_HOST,
};
use bundle::settings::{KioskApp, KioskDeb, ShowOn};
use serde_json::{json, Map, Value};

/// How an app starts: a web page or PWA in Chrome, or a local program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How<'a> {
    Web {
        url: &'a str,
        pwa: bool,
    },
    /// A Flatpak id.
    Flatpak(&'a str),
    /// A `.deb` app: its program is known only after the deb-apps round has installed it.
    Deb(&'a KioskDeb),
}

/// How `app` starts. The checker allows exactly one of `url`, `flatpak` and `deb`; anything else is refused here too,
/// so a caller never has to guess.
pub fn launch(app: &KioskApp) -> Result<How<'_>, String> {
    match (&app.url, &app.flatpak, &app.deb) {
        (Some(url), None, None) => Ok(How::Web { url, pwa: app.pwa }),
        (None, Some(f), None) => Ok(How::Flatpak(f)),
        (None, None, Some(d)) => Ok(How::Deb(d)),
        _ => Err("write exactly one of url, flatpak and deb".into()),
    }
}

/// Whether the app starts a login-screen session (a kiosk account `kiosk-<id>`).
pub fn on_login_screen(app: &KioskApp) -> bool {
    app.show_on.contains(&ShowOn::LoginScreen)
}

/// Whether the app is on the desktop (the launcher that ends the session and returns to the sign-in screen).
pub fn on_desktop(app: &KioskApp) -> bool {
    app.show_on.contains(&ShowOn::Desktop)
}

/// Whether the app opens as a window of a signed-in person's own session.
pub fn in_apps(app: &KioskApp) -> bool {
    app.show_on.contains(&ShowOn::Apps)
}

/// Whether `app` has a platform extension and starts at its start page: it writes `platform`, `inject`,
/// `device_attributes = true` or `managed_config`, and so gets `chrome-extension://<platform extension id>` in the
/// allowlist (design docs/specs/2026-11-06-kiosk-platform-inject-design.md §3.3).
pub fn uses_start_page(app: &KioskApp) -> bool {
    app.platform.is_some()
        || app.inject.is_some()
        || app.device_attributes
        || app.managed_config.is_some()
}

/// The normalised host of a web address.
fn url_host(u: &str) -> Result<String, String> {
    kiosk::https_host(u).map_err(|why| format!("url {u:?} {why}"))
}

/// The hosts the session may open (normalised, in written order): `allow`, or the host of `url` when `allow` is empty;
/// none for an app without `url`.
pub fn allow_hosts(app: &KioskApp) -> Result<Vec<String>, String> {
    if app.allow.is_empty() {
        return match &app.url {
            Some(u) => Ok(vec![url_host(u)?]),
            None => Ok(Vec::new()),
        };
    }
    app.allow
        .iter()
        .map(|d| kiosk::host(d).map_err(|why| format!("allow entry {d:?} {why}")))
        .collect()
}

/// A web app's `url` and the hosts its disguise and inject script apply to: `allow`, then the host of `url`, each once.
/// Only for web apps without pwa.
pub fn start_hosts(app: &KioskApp) -> Result<(&str, Vec<String>), String> {
    let url = match launch(app)? {
        How::Web { url, pwa: false } => url,
        _ => {
            return Err(
                "platform, inject, device_attributes and managed_config are only for web apps without pwa"
                    .into(),
            )
        }
    };
    let mut hosts = allow_hosts(app)?;
    hosts.push(url_host(url)?);
    let mut seen = BTreeSet::new();
    hosts.retain(|h| seen.insert(h.clone()));
    Ok((url, hosts))
}

/// The platform extension's configuration (its `config.js`): the app's `url`, the hosts the disguise and the script
/// apply to (the allowlist's), `platform`, whether there is an inject script, and the exam extension's id (where
/// `{cmd:"exit"}` goes).
pub fn platform_config(app: &KioskApp, exam_id: &str) -> Result<Value, String> {
    let (url, hosts) = start_hosts(app)?;
    Ok(json!({
        "v": 1,
        "url": url,
        "hosts": hosts,
        "platform": app.platform,
        "inject": app.inject.is_some(),
        "exam": exam_id,
    }))
}

/// The origin of an app's `url` as `location.origin` prints it: `https://<host>` with the host lowercased, plus
/// `:<port>` unless the port is 443 (the managed values are for this origin only).
pub fn url_origin(u: &str) -> Result<String, String> {
    let host = url_host(u)?;
    let authority = u
        .strip_prefix("https://")
        .unwrap_or("")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let port = match authority.rsplit_once(':') {
        Some((_, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p,
        _ => return Ok(format!("https://{host}")),
    };
    match port.parse::<u16>() {
        Ok(443) => Ok(format!("https://{host}")),
        Ok(n) => Ok(format!("https://{host}:{n}")),
        Err(_) => Err(format!(
            "url {u:?} has port {port} that is not a port number (1-65535)"
        )),
    }
}

/// The `DATA` of the platform extension's `managed.js`: `None` when the app writes none of `platform`,
/// `device_attributes` and `managed_config`. Otherwise `{"v":1,"origin":…,"device_methods":…}` (`origin`:
/// [`url_origin`], the only origin `managed.js` acts on), with `"device"` (the device id, hostname and serial number, `null`
/// where there is none) when `device_attributes = true`, and `"managed"` (`managed`, the checked `managed_config` file) when there is one.
pub fn managed_values(
    app: &KioskApp,
    device: &DeviceValues,
    managed: Option<Map<String, Value>>,
) -> Result<Option<Value>, String> {
    if app.platform.is_none() && !app.device_attributes && app.managed_config.is_none() {
        return Ok(None);
    }
    let mut data = Map::new();
    data.insert("v".into(), json!(1));
    let (url, _) = start_hosts(app)?;
    data.insert("origin".into(), json!(url_origin(url)?));
    data.insert(
        "device_methods".into(),
        json!(app.platform.is_some() || app.device_attributes),
    );
    if app.device_attributes {
        data.insert(
            "device".into(),
            json!({
                "directory_id": device.directory_id,
                "hostname": device.hostname,
                "serial": device.serial,
            }),
        );
    }
    if let Some(m) = managed {
        data.insert("managed".into(), Value::Object(m));
    }
    Ok(Some(Value::Object(data)))
}

/// The extensions an app force-installs besides the exam extension: those with a `config`, by id. A listed extension
/// must not be the exam extension (`ExtensionSettings` is keyed by id: a duplicate would silently override).
fn extension_configs(app: &KioskApp, exam: &ExamExtension) -> Result<Map<String, Value>, String> {
    let mut configs = Map::new();
    for e in &app.extensions {
        if e.id == exam.id {
            return Err(format!(
                "Extension {} is the Arbella OS exam extension: it is always force-installed and need not be listed in extensions",
                e.id
            ));
        }
        if !e.config.is_empty() {
            let c = kiosk::toml_table_to_json(&e.config).map_err(|why| {
                format!(
                    "The config of extension {} cannot be converted to JSON: {why}",
                    e.id
                )
            })?;
            configs.insert(e.id.clone(), Value::Object(c));
        }
    }
    Ok(configs)
}

/// The managed Chrome policy of the app's session (written to `PUBLIC_DIR/<id>/policies/os-kiosk.json`): the default
/// locks, the app's own `chrome_policy` over them (the locked keys are refused by the checker), `ExtensionSettings` and
/// `ExtensionInstallForcelist` (the exam extension and `extensions` are force-installed, everything else blocked),
/// `3rdparty.extensions.<id>` (each extension's `config`) and a PWA's `WebAppInstallForceList`.
///
/// A local program (Flatpak or `.deb`) has one too: the session itself starts no Chrome, but a link inside the program
/// (help, About, the OpenURI portal, `xdg-open`) starts one in the same namespace, and an empty managed directory is a
/// browser with nothing locked. It gets the same default locks, an allowlist of the error page only, no extension (not
/// even the exam extension: there is no web session to exit, and no native messaging host is allowed), and not the
/// app's own `chrome_policy` (it applies to web and PWA apps).
///
/// `platform` is the app's platform extension, for a web app that uses the start page: force-installed beside the exam
/// extension, its start page in the allowlist, and its id in the exam extension's managed storage
/// ([`EXAM_PLATFORM_KEY`]).
pub fn chrome_policy(
    app: &KioskApp,
    exam: &ExamExtension,
    platform: Option<&PlatformExtension>,
) -> Result<Map<String, Value>, String> {
    let how = launch(app)?;
    let mut allow = allow_hosts(app)?;
    let mut configs = extension_configs(app, exam)?;
    if let Some(p) = platform {
        if app.extensions.iter().any(|e| e.id == p.id) {
            return Err(format!(
                "Extension {} is this app's Arbella OS platform extension and need not be listed in extensions",
                p.id
            ));
        }
    }
    let own = kiosk::toml_table_to_json(&app.chrome_policy).map_err(|why| {
        format!("chrome_policy cannot be converted to a Chrome JSON policy: {why}")
    })?;
    let web = match how {
        How::Web { url, pwa } => Some((url, pwa)),
        How::Flatpak(_) | How::Deb(_) => None,
    };

    // Allowed: the `allow` hosts first, then the host of `url`, each once; none for a local program.
    match web {
        Some((url, _)) => allow.push(url_host(url)?),
        None => allow.clear(),
    }
    let mut seen = BTreeSet::new();
    allow.retain(|h| seen.insert(h.clone()));
    let platform = platform.filter(|_| web.is_some());
    if let Some(p) = platform {
        allow.push(format!("chrome-extension://{}", p.id));
        configs.insert(exam.id.clone(), json!({ EXAM_PLATFORM_KEY: p.id }));
    }
    allow.push(ERROR_PAGE.to_string());

    let forced: Vec<(&str, &str)> = match web {
        Some(_) => std::iter::once((exam.id.as_str(), exam.update_url.as_str()))
            .chain(platform.map(|p| (p.id.as_str(), p.update_url.as_str())))
            .chain(
                app.extensions
                    .iter()
                    .map(|e| (e.id.as_str(), e.update_url.as_str())),
            )
            .collect(),
        None => Vec::new(),
    };
    let mut settings = Map::new();
    settings.insert("*".into(), json!({"installation_mode": "blocked"}));
    for (id, update_url) in &forced {
        settings.insert(
            (*id).into(),
            json!({"installation_mode": "force_installed", "update_url": update_url}),
        );
    }
    let forcelist: Vec<String> = forced.iter().map(|(id, u)| format!("{id};{u}")).collect();

    let mut m: Map<String, Value> = [
        ("URLBlocklist", json!(["*"])),
        ("URLAllowlist", json!(allow)),
        ("DeveloperToolsAvailability", json!(2)),
        ("IncognitoModeAvailability", json!(1)),
        ("BrowserGuestModeEnabled", json!(false)),
        ("BrowserAddPersonEnabled", json!(false)),
        ("BrowserSignin", json!(0)),
        ("SyncDisabled", json!(true)),
        ("DownloadRestrictions", json!(3)),
        // An app that is only in the app grid (no login-screen session) is a window of the person's own session: the
        // person's own files may be chosen (rule 5 of docs/specs/2026-12-14-signed-in-kiosk-window-design.md). An app
        // that is also on the login screen shares this one policy file with its kiosk session, which chooses none:
        // the safe side wins.
        (
            "AllowFileSelectionDialogs",
            json!(in_apps(app) && !on_login_screen(app)),
        ),
        ("PasswordManagerEnabled", json!(false)),
        ("AutofillAddressEnabled", json!(false)),
        ("AutofillCreditCardEnabled", json!(false)),
        ("TaskManagerEndProcessEnabled", json!(false)),
        ("ScreenCaptureAllowed", json!(false)),
        ("ExtensionInstallBlocklist", json!(["*"])),
        ("ExtensionInstallForcelist", json!(forcelist)),
        ("ExtensionSettings", json!(settings)),
        ("DefaultBrowserSettingEnabled", json!(false)),
        ("PromotionalTabsEnabled", json!(false)),
        ("BackgroundModeEnabled", json!(false)),
        // An allowlist is only an exception to the blocklist: without the `*` block any system-level host connects.
        ("NativeMessagingBlocklist", json!(["*"])),
        // A local program's session has no exam extension: neither the exit nor the help host is allowed.
        (
            "NativeMessagingAllowlist",
            match web {
                Some(_) => json!([EXIT_HOST, SUPPORT_HOST]),
                None => json!([]),
            },
        ),
        ("NativeMessagingUserLevelHosts", json!(false)),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    // Off by default, an app may turn them on (the same class as PrintingEnabled, not in LOCKED_KEYS): translation is
    // not navigation, the URL blocklist does not stop it; spell check, Lens, generative AI and feedback likewise.
    m.extend(
        OPTIONAL_DEFAULTS
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone())),
    );
    let Some((url, pwa)) = web else {
        return Ok(m);
    };
    if !configs.is_empty() {
        m.insert("3rdparty".into(), json!({ "extensions": configs }));
    }
    if pwa {
        m.insert(
            "WebAppInstallForceList".into(),
            json!([{"url": url, "default_launch_container": "window"}]),
        );
    }
    // The app's unlocked keys (for example PrintingEnabled = true) go over the defaults.
    m.extend(own);
    Ok(m)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use bundle::kiosk::LOCKED_KEYS;

    const EXAM_ID: &str = "abcdefghijklmnopabcdefghijklmnop";
    const EXT_ID: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";
    const HELPER_ID: &str = "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb";

    fn exam() -> ExamExtension {
        ExamExtension {
            id: EXAM_ID.into(),
            update_url: "https://os.example/chrome/updates.xml".into(),
        }
    }

    /// The app `x` of settings whose computer defaults hold `[device_defaults.apps.kiosk.x]` with `body`.
    fn app(body: &str) -> KioskApp {
        let g = crate::testutil::Fixture::with_files(
            &format!("[device_defaults.apps.kiosk.x]\nname = \"X\"\n{body}"),
            &["files/a.js", "files/a.json"],
        );
        g.device.settings.kiosk["x"].clone()
    }

    fn web(extra: &str) -> KioskApp {
        app(&format!("url = \"https://test.mapnwea.org/\"\n{extra}"))
    }

    fn policy(app: &KioskApp) -> Value {
        Value::Object(chrome_policy(app, &exam(), None).unwrap())
    }

    #[test]
    fn default_locks_present_and_every_lock_is_a_locked_key() {
        let p = policy(&web("allow = [\"nwea.org\"]"));
        assert_eq!(p["URLBlocklist"], json!(["*"]));
        assert_eq!(
            p["URLAllowlist"],
            json!(["nwea.org", "test.mapnwea.org", ERROR_PAGE])
        );
        assert_eq!(p["NativeMessagingBlocklist"], json!(["*"]));
        assert_eq!(
            p["NativeMessagingAllowlist"],
            json!([EXIT_HOST, SUPPORT_HOST])
        );
        assert_eq!(p["AllowFileSelectionDialogs"], json!(false));
        assert_eq!(p["PrintingEnabled"], json!(false));
        assert!(p.get("WebAppInstallForceList").is_none());
        // every key the policy sets is either a locked key or one an app may turn on
        let optional: Vec<&str> = OPTIONAL_DEFAULTS.iter().map(|(k, _)| *k).collect();
        for k in p.as_object().unwrap().keys() {
            let known = LOCKED_KEYS.contains(&k.as_str()) || optional.contains(&k.as_str());
            assert!(known, "{k}");
        }
        // the extension keys are locked, so an app cannot override them
        for k in [
            "ExtensionSettings",
            "ExtensionInstallForcelist",
            "WebAppInstallForceList",
            "ExtensionInstallBlocklist",
        ] {
            assert!(LOCKED_KEYS.contains(&k), "{k}");
        }
    }

    #[test]
    fn files_may_be_chosen_only_in_a_window_of_the_persons_session() {
        let apps_only = web("show_on = [\"apps\"]");
        assert_eq!(policy(&apps_only)["AllowFileSelectionDialogs"], json!(true));
        let both = web("show_on = [\"login_screen\", \"apps\"]");
        assert_eq!(policy(&both)["AllowFileSelectionDialogs"], json!(false));
        assert_eq!(policy(&web(""))["AllowFileSelectionDialogs"], json!(false));
    }

    #[test]
    fn extensions_are_forced_and_nothing_else() {
        let a = web(&format!(
            "[[device_defaults.apps.kiosk.x.extensions]]\nid = \"{EXT_ID}\"\n\
             update_url = \"https://vendor.example/updates.xml\"\nconfig = {{ partner_code = \"p\", n = 3 }}"
        ));
        let p = policy(&a);
        let s = &p["ExtensionSettings"];
        assert_eq!(s["*"], json!({"installation_mode": "blocked"}));
        assert_eq!(s[EXAM_ID]["installation_mode"], "force_installed");
        assert_eq!(
            s[EXT_ID]["update_url"],
            "https://vendor.example/updates.xml"
        );
        assert_eq!(s.as_object().unwrap().len(), 3);
        assert_eq!(
            p["ExtensionInstallForcelist"],
            json!([
                format!("{EXAM_ID};https://os.example/chrome/updates.xml"),
                format!("{EXT_ID};https://vendor.example/updates.xml"),
            ])
        );
        assert_eq!(
            p["3rdparty"],
            json!({"extensions": {EXT_ID: {"partner_code": "p", "n": 3}}})
        );
        // the exam extension cannot be listed again
        let dup = web(&format!(
            "[[device_defaults.apps.kiosk.x.extensions]]\nid = \"{EXAM_ID}\"\n\
             update_url = \"https://vendor.example/updates.xml\""
        ));
        assert!(chrome_policy(&dup, &exam(), None).is_err());
    }

    #[test]
    fn pwa_and_own_policy_keys() {
        let p = policy(&app(
            "url = \"https://test.mapnwea.org/\"\npwa = true\nchrome_policy = { PrintingEnabled = true, HomepageLocation = \"https://a.org/\" }",
        ));
        assert_eq!(
            p["WebAppInstallForceList"],
            json!([{"url": "https://test.mapnwea.org/", "default_launch_container": "window"}])
        );
        assert_eq!(p["PrintingEnabled"], json!(true));
        assert_eq!(p["HomepageLocation"], json!("https://a.org/"));
        assert_eq!(p["URLBlocklist"], json!(["*"]));
    }

    #[test]
    fn a_local_program_gets_a_deny_all_policy() {
        let a = app(
            "flatpak = \"org.example.Calc\"\nallow = [\"example.org\"]\n\
             chrome_policy = { PrintingEnabled = true, HomepageLocation = \"https://a.org/\" }",
        );
        let p = chrome_policy(&a, &exam(), None).unwrap();
        assert_eq!(p["URLAllowlist"], json!([ERROR_PAGE]));
        assert_eq!(p["ExtensionInstallForcelist"], json!([]));
        assert_eq!(
            p["ExtensionSettings"],
            json!({"*": {"installation_mode": "blocked"}})
        );
        assert_eq!(p["NativeMessagingAllowlist"], json!([]));
        assert!(!p.contains_key("3rdparty") && !p.contains_key("HomepageLocation"));
        assert_eq!(p["PrintingEnabled"], json!(false));
        let d = app(&format!(
            "deb = {{ url = \"https://d.example/x.deb\", sha256 = \"{}\", exec = \"/opt/x/x\" }}",
            "a".repeat(64)
        ));
        assert_eq!(chrome_policy(&d, &exam(), None).unwrap(), p);
    }

    #[test]
    fn start_page_allowlist_and_platform_extension() {
        let platform = PlatformExtension {
            id: HELPER_ID.into(),
            update_url: "file:///var/lib/os-public/kiosk/x/platform/updates.xml".into(),
        };
        let a = web("platform = \"chromeos\"\ninject = \"files/a.js\"\nallow = [\"nwea.org\"]");
        let p = chrome_policy(&a, &exam(), Some(&platform)).unwrap();
        assert_eq!(
            p["URLAllowlist"],
            json!([
                "nwea.org",
                "test.mapnwea.org",
                format!("chrome-extension://{HELPER_ID}"),
                ERROR_PAGE
            ])
        );
        assert_eq!(
            p["3rdparty"],
            json!({"extensions": {EXAM_ID: {EXAM_PLATFORM_KEY: HELPER_ID}}})
        );
        assert_eq!(
            p["ExtensionInstallForcelist"][1],
            format!("{HELPER_ID};{}", platform.update_url)
        );
        // the app cannot list its own platform extension
        let b = web(&format!(
            "platform = \"chromeos\"\n[[device_defaults.apps.kiosk.x.extensions]]\nid = \"{HELPER_ID}\"\n\
             update_url = \"https://vendor.example/updates.xml\""
        ));
        assert!(chrome_policy(&b, &exam(), Some(&platform)).is_err());
        assert_eq!(
            platform_config(&a, EXAM_ID).unwrap(),
            json!({
                "v": 1, "url": "https://test.mapnwea.org/",
                "hosts": ["nwea.org", "test.mapnwea.org"],
                "platform": "chromeos", "inject": true, "exam": EXAM_ID,
            })
        );
    }

    #[test]
    fn device_attributes_carry_no_asset_id_or_location() {
        let values = DeviceValues {
            directory_id: Some("dev-1".into()),
            hostname: Some("lab-07".into()),
            serial: Some("SN1".into()),
        };
        let data = managed_values(&web("device_attributes = true"), &values, None)
            .unwrap()
            .unwrap();
        let keys: Vec<&String> = data["device"].as_object().unwrap().keys().collect();
        assert_eq!(keys, ["directory_id", "hostname", "serial"]);
    }

    #[test]
    fn managed_values_only_for_the_three_keys() {
        let values = DeviceValues {
            directory_id: Some("dev-1".into()),
            hostname: Some("lab-07".into()),
            serial: None,
        };
        assert_eq!(managed_values(&web(""), &values, None).unwrap(), None);
        assert_eq!(
            managed_values(&web("inject = \"files/a.js\""), &values, None).unwrap(),
            None
        );
        assert_eq!(
            managed_values(&web("platform = \"chromeos\""), &values, None)
                .unwrap()
                .unwrap(),
            json!({"v": 1, "origin": "https://test.mapnwea.org", "device_methods": true})
        );
        assert_eq!(
            managed_values(&web("device_attributes = true"), &values, None)
                .unwrap()
                .unwrap(),
            json!({"v": 1, "origin": "https://test.mapnwea.org", "device_methods": true,
                "device": {"directory_id": "dev-1",
                    "hostname": "lab-07", "serial": null}})
        );
        let mut m = Map::new();
        m.insert("server".into(), json!("https://x.example/"));
        assert_eq!(
            managed_values(
                &web("managed_config = \"files/a.json\""),
                &values,
                Some(m.clone())
            )
            .unwrap()
            .unwrap(),
            json!({"v": 1, "origin": "https://test.mapnwea.org", "device_methods": false,
                "managed": Value::Object(m)})
        );
    }

    #[test]
    fn url_origin_is_what_location_origin_prints() {
        for (url, origin) in [
            ("https://home.testnav.com/", "https://home.testnav.com"),
            ("https://Home.TestNav.COM/A/b", "https://home.testnav.com"),
            ("https://a.org:443/", "https://a.org"),
            ("https://a.org:8443/x", "https://a.org:8443"),
            ("https://a.org?q=1", "https://a.org"),
            ("https://a.org:8443#f", "https://a.org:8443"),
        ] {
            assert_eq!(url_origin(url).unwrap(), origin, "{url}");
        }
        for bad in ["http://a.org/", "https://a.org:65536/", "https://u@a.org/"] {
            assert!(url_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn show_on_places() {
        assert!(on_login_screen(&web("")) && !in_apps(&web("")) && !on_desktop(&web("")));
        let a = web("show_on = [\"login_screen\", \"desktop\"]");
        assert!(on_login_screen(&a) && on_desktop(&a));
        let b = web("show_on = [\"apps\"]");
        assert!(!on_login_screen(&b) && in_apps(&b));
    }
}
