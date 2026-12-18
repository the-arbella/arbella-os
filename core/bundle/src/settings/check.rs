//! Every rule of design §5.3 beyond what the types already say. Each error starts with the key
//! path of the value at fault.

use std::collections::BTreeSet;

use super::rules::{self, LOCKED_KEYS};
use super::{
    DebApp, DeviceSettings, FileEntry, KioskApp, KioskDeb, Match, School, Script, Settings, ShowOn,
    UserApps, UserSettings, MAX_KIOSK_APPS, MAX_SCRIPT_TIMEOUT_SECS,
};

type R = Result<(), String>;

/// `path: message` for a failed value rule.
fn at(path: &str, r: R) -> R {
    r.map_err(|e| format!("{path}: {e}"))
}

fn fail<T>(path: &str, msg: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{path}: {msg}"))
}

/// The package must hold the file a key names.
fn present(files: &BTreeSet<String>, path: &str, member: &str) -> R {
    if files.contains(member) {
        Ok(())
    } else {
        fail(
            path,
            format!("{member:?} is not in the package; add the file or fix the path"),
        )
    }
}

/// An icon: a `files/...` entry present in the package, or an `https://` link.
fn icon(files: &BTreeSet<String>, path: &str, icon: &str) -> R {
    if !rules::icon_shape_ok(icon) {
        return fail(
            path,
            format!("{icon:?} must be a files/... file in the package or an https:// link"),
        );
    }
    if icon.starts_with("files/") {
        present(files, path, icon)?;
    }
    Ok(())
}

pub(super) fn check(s: &Settings, files: &BTreeSet<String>) -> R {
    let issued = chrono::DateTime::parse_from_rfc3339(&s.issued_at)
        .map_err(|_| {
            format!(
                "issued_at: {:?} must be an RFC 3339 time such as 2027-01-05T08:00:00Z",
                s.issued_at
            )
        })?
        .with_timezone(&chrono::Utc)
        .date_naive();
    school(&s.school, files)?;
    device_layer("device_defaults", &s.device_defaults, issued, files)?;
    let mut ids = BTreeSet::new();
    for (i, g) in s.device_group.iter().enumerate() {
        let p = format!("device_group[{i}]");
        at(&format!("{p}.id"), rules::group_id(&g.id))?;
        at(&format!("{p}.name"), rules::display_name(&g.name))?;
        if !ids.insert(g.id.as_str()) {
            return fail(
                &format!("{p}.id"),
                format!("{:?} is used by an earlier group", g.id),
            );
        }
        device_layer(&p, &DeviceSettings::from(g), issued, files)?;
    }
    devices(s)?;
    user_layer("user_defaults", &s.user_defaults, files)?;
    let mut ids = BTreeSet::new();
    for (i, g) in s.user_group.iter().enumerate() {
        let p = format!("user_group[{i}]");
        at(&format!("{p}.id"), rules::group_id(&g.id))?;
        at(&format!("{p}.name"), rules::display_name(&g.name))?;
        if !ids.insert(g.id.as_str()) {
            return fail(
                &format!("{p}.id"),
                format!("{:?} is used by an earlier group", g.id),
            );
        }
        match &g.match_ {
            Some(m) => match_conditions(&format!("{p}.match"), m)?,
            None => {
                return fail(
                    &format!("{p}.match"),
                    "a group needs a match: without one it would hide every group after it",
                )
            }
        }
        let layer = UserSettings {
            preset: g.preset,
            allow: g.allow.clone(),
            apps: g.apps.clone(),
            chrome_policy: g.chrome_policy.clone(),
            scripts: g.scripts.clone(),
            home: g.home,
        };
        user_layer(&p, &layer, files)?;
    }
    Ok(())
}

fn school(s: &School, files: &BTreeSet<String>) -> R {
    at("school.id", rules::school_id(&s.id))?;
    at("school.name", rules::school_name(&s.name))?;
    if s.admins.len() > rules::MAX_ADMINS {
        return fail(
            "school.admins",
            format!(
                "there are {}, at most {} are allowed",
                s.admins.len(),
                rules::MAX_ADMINS
            ),
        );
    }
    for (i, a) in s.admins.iter().enumerate() {
        at(&format!("school.admins[{i}]"), rules::admin_user(a))?;
    }
    if let Some(t) = &s.timezone {
        at("school.timezone", rules::timezone(t))?;
    }
    if let Some(l) = &s.locale {
        at("school.locale", rules::locale(l))?;
    }
    if let Some(l) = &s.logo {
        if !rules::files_member_with_suffix(l, ".png") {
            return fail(
                "school.logo",
                format!("{l:?} must be a files/....png file in the package"),
            );
        }
        present(files, "school.logo", l)?;
    }
    if let Some(u) = &s.update_mirror {
        at(
            "school.update_mirror",
            rules::mirror_url(u, rules::MAX_ENTRY_LEN),
        )?;
    }
    Ok(())
}

fn device_layer(
    p: &str,
    d: &DeviceSettings,
    issued: chrono::NaiveDate,
    files: &BTreeSet<String>,
) -> R {
    if let Some(list) = &d.wifi {
        let mut seen = BTreeSet::new();
        for (i, w) in list.iter().enumerate() {
            at(&format!("{p}.wifi[{i}].ssid"), rules::wifi_ssid(&w.ssid))?;
            if let Some(pw) = &w.password {
                at(&format!("{p}.wifi[{i}].password"), rules::wifi_password(pw))?;
            }
            if !seen.insert(w.ssid.as_str()) {
                return fail(
                    &format!("{p}.wifi[{i}].ssid"),
                    format!(
                        "{:?} appears more than once: keep one entry per name",
                        w.ssid
                    ),
                );
            }
        }
    }
    for (key, list, uri_check, queue) in [
        (
            "printers",
            &d.printers,
            rules::printer_uri as fn(&str) -> R,
            true,
        ),
        ("scanners", &d.scanners, rules::scanner_uri, false),
    ] {
        let Some(list) = list else { continue };
        let mut seen = BTreeSet::new();
        for (i, n) in list.iter().enumerate() {
            at(&format!("{p}.{key}[{i}].name"), rules::device_name(&n.name))?;
            at(&format!("{p}.{key}[{i}].uri"), uri_check(&n.uri))?;
            let k = if queue {
                rules::printer_queue(&n.name).to_ascii_lowercase()
            } else {
                n.name.clone()
            };
            if !seen.insert(k) {
                return fail(&format!("{p}.{key}[{i}].name"), format!("{:?} clashes with an earlier entry (printers compare by queue name, ignoring case)", n.name));
            }
        }
    }
    if let Some(kiosk) = d.apps.as_ref().and_then(|a| a.kiosk.as_ref()) {
        if kiosk.len() > MAX_KIOSK_APPS {
            return fail(
                &format!("{p}.apps.kiosk"),
                format!(
                    "there are {} apps, at most {MAX_KIOSK_APPS} are allowed",
                    kiosk.len()
                ),
            );
        }
        for (id, app) in kiosk {
            kiosk_app(&format!("{p}.apps.kiosk.{id}"), id, app, files)?;
        }
    }
    if let Some(m) = &d.ubuntu_mirror {
        at(&format!("{p}.ubuntu_mirror"), rules::mirror_url(m, 2048))?;
    }
    if let Some(c) = &d.update_channel {
        if !rules::UPDATE_CHANNELS.contains(&c.as_str()) {
            return fail(
                &format!("{p}.update_channel"),
                format!("{c:?} must be one of {}", rules::UPDATE_CHANNELS.join(", ")),
            );
        }
    }
    if let Some(date) = &d.chrome_pause_until {
        at(
            &format!("{p}.chrome_pause_until"),
            rules::chrome_pause(date, issued),
        )?;
    }
    if let Some(list) = &d.files {
        for (i, f) in list.iter().enumerate() {
            file_entry(&format!("{p}.files[{i}]"), f, files)?;
        }
    }
    if let Some(list) = &d.scripts {
        scripts(&format!("{p}.scripts"), list, files)?;
    }
    Ok(())
}

fn file_entry(p: &str, f: &FileEntry, files: &BTreeSet<String>) -> R {
    if !f.dest.starts_with('/') {
        return fail(
            &format!("{p}.dest"),
            format!(
                "{:?} is not an absolute path; write it starting with /",
                f.dest
            ),
        );
    }
    match (&f.src, &f.url, &f.sha256) {
        (Some(src), None, None) => {
            if !rules::files_member(src) {
                return fail(
                    &format!("{p}.src"),
                    format!("{src:?} must be a file under files/"),
                );
            }
            present(files, &format!("{p}.src"), src)
        }
        (None, Some(url), Some(sha)) => {
            if let Err(why) = rules::https_url(url) {
                return fail(&format!("{p}.url"), format!("{url:?} {why}"));
            }
            if !rules::sha256_ok(sha) {
                return fail(&format!("{p}.sha256"), "must be 64 lowercase hex digits");
            }
            Ok(())
        }
        _ => fail(p, "write either src, or url together with sha256"),
    }
}

fn scripts(p: &str, list: &[Script], files: &BTreeSet<String>) -> R {
    for (i, s) in list.iter().enumerate() {
        let sp = format!("{p}[{i}]");
        if !rules::files_member(&s.path) {
            return fail(
                &format!("{sp}.path"),
                format!("{:?} must be a file under files/", s.path),
            );
        }
        present(files, &format!("{sp}.path"), &s.path)?;
        if let Some(t) = s.timeout_secs {
            if !(1..=MAX_SCRIPT_TIMEOUT_SECS).contains(&t) {
                return fail(
                    &format!("{sp}.timeout_secs"),
                    format!("{t} must be 1 to {MAX_SCRIPT_TIMEOUT_SECS}"),
                );
            }
        }
    }
    Ok(())
}

fn devices(s: &Settings) -> R {
    let mut serials = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for (i, d) in s.device.iter().enumerate() {
        let p = format!("device[{i}]");
        let serial = d.serial.as_deref().map(str::trim);
        if serial.is_none_or(str::is_empty) && d.device_id.as_deref().is_none_or(str::is_empty) {
            return fail(&p, "write serial or device_id: the computer must be named");
        }
        if let Some(sn) = serial.filter(|x| !x.is_empty()) {
            if !serials.insert(sn.to_ascii_lowercase()) {
                return fail(&format!("{p}.serial"), format!("{sn:?} is listed twice"));
            }
        }
        if let Some(id) = d.device_id.as_deref().filter(|x| !x.is_empty()) {
            if !ids.insert(id) {
                return fail(&format!("{p}.device_id"), format!("{id:?} is listed twice"));
            }
        }
        if let Some(g) = &d.group {
            if !s.device_group.iter().any(|x| &x.id == g) {
                return fail(
                    &format!("{p}.group"),
                    format!("{g:?} is not a [[device_group]]"),
                );
            }
        }
        if let Some(l) = &d.locked {
            at(
                &format!("{p}.locked.message"),
                rules::lock_message(&l.message),
            )?;
        }
        for (k, v) in [("asset_id", &d.asset_id), ("location", &d.location)] {
            if let Some(v) = v {
                at(&format!("{p}.{k}"), rules::device_annotation(v))?;
            }
        }
    }
    Ok(())
}

fn kiosk_app(p: &str, id: &str, a: &KioskApp, files: &BTreeSet<String>) -> R {
    if !rules::app_id_ok(id) {
        return fail(p, format!("app id {id:?} must start with a lowercase letter, contain only lowercase letters, digits and -, and be at most 24 characters"));
    }
    at(&format!("{p}.name"), rules::app_name(&a.name))?;
    if let Some(i) = &a.icon {
        icon(files, &format!("{p}.icon"), i)?;
    }
    let kinds = usize::from(a.url.is_some())
        + usize::from(a.flatpak.is_some())
        + usize::from(a.deb.is_some());
    if kinds != 1 {
        return fail(p, "write exactly one of url, flatpak and deb");
    }
    if a.pwa && a.url.is_none() {
        return fail(
            &format!("{p}.pwa"),
            "pwa = true is only valid together with url",
        );
    }
    if let Some(u) = &a.url {
        if let Err(why) = rules::https_host(u) {
            return fail(
                &format!("{p}.url"),
                format!("{u:?} {why}; expected something like https://exam.example.com/"),
            );
        }
    }
    if let Some(f) = &a.flatpak {
        at(&format!("{p}.flatpak"), rules::flatpak_id(f))?;
    }
    if let Some(d) = &a.deb {
        kiosk_deb(&format!("{p}.deb"), id, d)?;
    }
    let web = a.url.is_some();
    let web_only = web && !a.pwa;
    if let Some(ua) = &a.user_agent {
        if !web {
            return fail(&format!("{p}.user_agent"), "only for web apps (url)");
        }
        at(&format!("{p}.user_agent"), rules::user_agent(ua))?;
    }
    if let Some(pl) = &a.platform {
        let why = if !web_only {
            Some("only for web apps (url) without pwa = true".to_string())
        } else if pl != rules::PLATFORM_CHROMEOS {
            Some(format!(
                "{pl:?} is not known: the only value is \"{}\"",
                rules::PLATFORM_CHROMEOS
            ))
        } else if a.user_agent.is_some() {
            Some(
                "not together with user_agent: platform = \"chromeos\" already sets the user agent"
                    .to_string(),
            )
        } else {
            None
        };
        if let Some(why) = why {
            return fail(&format!("{p}.platform"), why);
        }
    }
    if let Some(f) = &a.inject {
        if !web_only {
            return fail(
                &format!("{p}.inject"),
                "only for web apps (url) without pwa = true",
            );
        }
        if !rules::files_member_with_suffix(f, ".js") {
            return fail(
                &format!("{p}.inject"),
                format!("{f:?} must be a files/....js file in the package"),
            );
        }
        present(files, &format!("{p}.inject"), f)?;
    }
    if a.device_attributes && !web_only {
        return fail(
            &format!("{p}.device_attributes"),
            "only for web apps (url) without pwa = true",
        );
    }
    if let Some(f) = &a.managed_config {
        if !web_only {
            return fail(
                &format!("{p}.managed_config"),
                "only for web apps (url) without pwa = true",
            );
        }
        if !rules::files_member_with_suffix(f, ".json") {
            return fail(
                &format!("{p}.managed_config"),
                format!("{f:?} must be a files/....json file in the package"),
            );
        }
        present(files, &format!("{p}.managed_config"), f)?;
    }
    show_on(&format!("{p}.show_on"), &a.show_on, web_only)?;
    for (i, h) in a.allow.iter().enumerate() {
        if let Err(why) = rules::host(h) {
            return fail(
                &format!("{p}.allow[{i}]"),
                format!(
                    "{h:?} {why}; write a host name such as \"example.com\" (subdomains included)"
                ),
            );
        }
    }
    let mut seen = BTreeSet::new();
    for (i, e) in a.extensions.iter().enumerate() {
        let ep = format!("{p}.extensions[{i}]");
        if !rules::extension_id_ok(&e.id) {
            return fail(
                &format!("{ep}.id"),
                format!("{:?} must be 32 lowercase letters a-p", e.id),
            );
        }
        if !seen.insert(e.id.as_str()) {
            return fail(
                &format!("{ep}.id"),
                format!("{} is listed more than once", e.id),
            );
        }
        if let Err(why) = rules::https_host(&e.update_url) {
            return fail(
                &format!("{ep}.update_url"),
                format!("{:?} {why}", e.update_url),
            );
        }
        rules::table_to_json(&e.config).map_err(|w| format!("{ep}.config: {w}"))?;
    }
    rules::table_to_json(&a.chrome_policy).map_err(|w| format!("{p}.chrome_policy: {w}"))?;
    let locked: Vec<&str> = a
        .chrome_policy
        .keys()
        .map(String::as_str)
        .filter(|k| LOCKED_KEYS.contains(k))
        .collect();
    if !locked.is_empty() {
        return fail(
            &format!("{p}.chrome_policy"),
            format!(
                "must not set {}: the default locks of a locked app cannot be overridden",
                locked.join(", ")
            ),
        );
    }
    Ok(())
}

fn show_on(p: &str, v: &[ShowOn], web_only: bool) -> R {
    if v.is_empty() {
        return fail(
            p,
            "must not be empty: write login_screen, desktop and/or apps",
        );
    }
    if v.contains(&ShowOn::Desktop) && !v.contains(&ShowOn::LoginScreen) {
        return fail(p, "desktop only together with login_screen: entering the app returns to the sign-in screen");
    }
    if v.contains(&ShowOn::Apps) && !web_only {
        return fail(p, "apps is only for web apps (url) without pwa = true");
    }
    Ok(())
}

fn kiosk_deb(p: &str, id: &str, d: &KioskDeb) -> R {
    if id == rules::RESERVED_DEB_ID {
        return fail(p, format!("app id {id:?} is reserved for the shared dependencies of .deb apps; choose another id"));
    }
    deb_common(p, &d.url, Some(&d.sha256), &d.packages, Some(&d.exec))
}

/// The rules a kiosk `.deb` and a person's `.deb` app share.
fn deb_common(p: &str, url: &str, sha: Option<&str>, packages: &[String], exec: Option<&str>) -> R {
    if let Err(why) = rules::https_url(url) {
        return fail(
            &format!("{p}.url"),
            format!("{url:?} {why}; expected an https:// address of the .deb file"),
        );
    }
    if let Some(h) = sha.filter(|h| !rules::sha256_ok(h)) {
        return fail(
            &format!("{p}.sha256"),
            format!("{h:?} must be 64 lowercase hex digits"),
        );
    }
    if packages.len() > rules::MAX_PACKAGES {
        return fail(
            &format!("{p}.packages"),
            format!(
                "there are {}, at most {} are allowed",
                packages.len(),
                rules::MAX_PACKAGES
            ),
        );
    }
    if let Some(n) = packages.iter().find(|n| !rules::package_name_ok(n)) {
        return fail(
            &format!("{p}.packages"),
            format!("{n:?} must be a Debian package name: lowercase letters, digits, + . -"),
        );
    }
    if let Some(x) = exec.filter(|x| !rules::abs_path_under(x, &["/opt/", "/usr/"])) {
        return fail(&format!("{p}.exec"), format!("{x:?} must be an absolute path under /opt/ or /usr/ without ..; arguments are not allowed"));
    }
    Ok(())
}

fn user_layer(p: &str, u: &UserSettings, files: &BTreeSet<String>) -> R {
    apps(p, &u.apps, files)?;
    rules::table_to_json(&u.chrome_policy).map_err(|w| format!("{p}.chrome_policy: {w}"))?;
    if let Some(list) = &u.scripts {
        scripts(&format!("{p}.scripts"), list, files)?;
    }
    Ok(())
}

fn apps(p: &str, a: &UserApps, files: &BTreeSet<String>) -> R {
    for (i, w) in a.web.iter().flatten().enumerate() {
        let wp = format!("{p}.apps.web[{i}]");
        at(&wp, rules::web_app(&w.name, &w.url))?;
        if let Some(ic) = &w.icon {
            icon(files, &format!("{wp}.icon"), ic)?;
        }
    }
    for (i, f) in a.flatpak.iter().flatten().enumerate() {
        at(&format!("{p}.apps.flatpak[{i}]"), rules::flatpak_id(f))?;
    }
    for (id, d) in a.deb.iter().flatten() {
        deb_app(&format!("{p}.apps.deb.{id}"), id, d, files)?;
    }
    Ok(())
}

fn deb_app(p: &str, id: &str, d: &DebApp, files: &BTreeSet<String>) -> R {
    if !rules::app_id_ok(id) {
        return fail(p, format!("app id {id:?} must start with a lowercase letter, contain only lowercase letters, digits and -, and be at most 24 characters"));
    }
    if id == rules::RESERVED_DEB_ID {
        return fail(p, format!("app id {id:?} is reserved for the shared dependencies of .deb apps; choose another id"));
    }
    at(&format!("{p}.name"), rules::app_name(&d.name))?;
    deb_common(
        p,
        &d.url,
        d.sha256.as_deref(),
        &d.packages,
        d.exec.as_deref(),
    )?;
    if let Some(ic) = &d.icon {
        icon(files, &format!("{p}.icon"), ic)?;
    }
    Ok(())
}

fn match_conditions(p: &str, m: &Match) -> R {
    let written = [
        ("guest", m.guest.is_some()),
        ("admin", m.admin.is_some()),
        ("user", m.user.is_some()),
        ("device_group", m.device_group.is_some()),
        ("org_role", m.org_role.is_some()),
        ("class_role", m.class_role.is_some()),
        ("class", m.class.is_some()),
        ("org_node", m.org_node.is_some()),
        ("age_band", m.age_band.is_some()),
        ("sub", m.sub.is_some()),
    ];
    if !written.iter().any(|(_, w)| *w) {
        return fail(
            p,
            "write at least one condition: an empty match would hide every group after it",
        );
    }
    let empty = [
        ("user", m.user.as_ref().map(Vec::len)),
        ("device_group", m.device_group.as_ref().map(Vec::len)),
        ("org_role", m.org_role.as_ref().map(Vec::len)),
        ("class_role", m.class_role.as_ref().map(Vec::len)),
        ("class", m.class.as_ref().map(Vec::len)),
        ("org_node", m.org_node.as_ref().map(Vec::len)),
        ("age_band", m.age_band.as_ref().map(Vec::len)),
        ("sub", m.sub.as_ref().map(Vec::len)),
    ];
    if let Some((k, _)) = empty.iter().find(|(_, n)| *n == Some(0)) {
        return fail(&format!("{p}.{k}"), "an empty list never matches anyone");
    }
    Ok(())
}
