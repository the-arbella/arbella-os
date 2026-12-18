use super::super::exec_block::tests::{image_root, MountSim};
use super::super::tests::paths;
use super::*;
use crate::testutil::Fixture;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

fn app(name: &str, url: &str, icon: Option<&str>) -> WebApp {
    WebApp {
        name: name.into(),
        url: url.into(),
        icon: icon.map(String::from),
    }
}

fn grp(web: Vec<WebApp>) -> Vec<WebApp> {
    web
}

/// 临时根：镜像里的桩与几个可执行文件（见 `exec_block::tests::image_root`），加上几个 `.desktop`。
fn root() -> tempfile::TempDir {
    let root = image_root();
    let apps = root.path().join("usr/share/applications");
    fs::create_dir_all(&apps).unwrap();
    let entry = |name: &str, extra: &str| {
        fs::write(
            apps.join(name),
            format!("[Desktop Entry]\nType=Application\nName={name}\nExec=x\n{extra}"),
        )
        .unwrap();
    };
    entry("google-chrome.desktop", "");
    entry("org.gnome.Nautilus.desktop", "");
    entry("org.gnome.Terminal.desktop", "");
    entry("org.gnome.Settings.desktop", "");
    entry("org.gnome.Shell.desktop", "NoDisplay=true\n");
    entry("old.desktop", "Hidden=true\n");
    entry(
        "gnome-wifi-panel.desktop",
        "[Desktop Action x]\nName=y\n\n[Desktop Entry]\nNoDisplay=true\n",
    );
    fs::write(apps.join("mimeinfo.cache"), "x").unwrap();
    // 系统 Flatpak：导出目录里是指向 app 目录的链接。
    let fp = root.path().join("var/lib/flatpak");
    let real = fp.join("app/org.gnome.Calculator/export/org.gnome.Calculator.desktop");
    fs::create_dir_all(real.parent().unwrap()).unwrap();
    fs::write(&real, "[Desktop Entry]\nType=Application\nName=Calc\n").unwrap();
    let exp = fp.join("exports/share/applications");
    fs::create_dir_all(&exp).unwrap();
    std::os::unix::fs::symlink(&real, exp.join("org.gnome.Calculator.desktop")).unwrap();
    root
}

struct Run {
    out: Vec<ItemResult>,
}

/// Writes the web apps `g` as the user layer does ([`write_webapps`]). `bundle` is the package directory (the `files/…`
/// icons are read from it).
fn run_step(
    root: &Path,
    r: &dyn crate::runner::Runner,
    sys: &mut SysState,
    g: &[WebApp],
    bundle: &Path,
    phase: Phase,
) -> Run {
    run_step_with(root, r, sys, g, bundle, phase, false)
}

/// Like [`run_step`], with `superseded` set from the start (a newer apply request is pending).
fn run_step_with(
    root: &Path,
    _r: &dyn crate::runner::Runner,
    sys: &mut SysState,
    g: &[WebApp],
    bundle: &Path,
    phase: Phase,
    superseded: bool,
) -> Run {
    let fx = Fixture::new("");
    fx.superseded
        .store(superseded, std::sync::atomic::Ordering::SeqCst);
    let ctx = fx.ctx_in(bundle, phase);
    let p = paths(root);
    let xdg = xdg_dir(&p).unwrap();
    let mut dl = Downloads::new(sys, icon_key(&g));
    let (_, out) = write_webapps(&ctx, g, &xdg, &p.public_dir.join(XDG_SUB), &mut dl).unwrap();
    Run { out }
}

fn xdg(root: &Path) -> PathBuf {
    root.join("var/lib/os-public/xdg")
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = match fs::read_dir(dir) {
        Ok(rd) => rd
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect(),
        Err(_) => vec![],
    };
    v.sort();
    v
}

fn item<'a>(out: &'a [ItemResult], name: &str) -> &'a ItemResult {
    out.iter()
        .find(|r| r.item == name)
        .unwrap_or_else(|| panic!("没有回报项 {name}：{out:?}"))
}

fn launcher(root: &Path, url: &str) -> String {
    fs::read_to_string(xdg(root).join("applications").join(webapp_file(url))).unwrap()
}

fn icon_line(text: &str) -> &str {
    text.lines()
        .find_map(|l| l.strip_prefix("Icon="))
        .expect("没有 Icon=")
}

/// Runs the `desktop` step (the device-wide part) for the settings of `fx`.
fn run_desktop(
    root: &Path,
    r: &dyn crate::runner::Runner,
    sys: &mut SysState,
    fx: &Fixture,
    bundle: &Path,
) -> Vec<ItemResult> {
    let p = paths(root);
    let mut env = Env {
        paths: &p,
        runner: r,
        sys,
    };
    run(&fx.ctx_in(bundle, Phase::Full), &mut env)
}



/// The locked sessions turn on exactly the extensions of the image's session mode (design 2026-11-10): one list, in
/// `image/mkosi.extra/usr/share/gnome-shell/modes/arbella-os.json`, read by gnome-shell; the agent locks the same list.
#[test]
fn locked_extensions_match_session_mode() {
    let mode: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../image/mkosi.extra/usr/share/gnome-shell/modes/arbella-os.json"
    ))
    .unwrap();
    let listed: Vec<&str> = mode["enabledExtensions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(listed, LOCKED_EXTENSIONS);
}

/// Review Focus 1、Ruling 15：用 GLib 读回。
#[cfg(target_os = "linux")]
#[test]
fn webapp_name_and_url_escaping() {
    let name = "ห้องเรียน \"A\"; 1";
    let url = "https://x.th/a?b=1%20c&d=$HOME\\x";
    for (n, u) in [
        (name, url),
        (" leading\tspace\\", "https://x.th/`echo hi` \"q\" 50%"),
    ] {
        let (file, text) = render_webapp(&app(n, u, None), None);
        let stem = file
            .strip_prefix(WEB_PREFIX)
            .and_then(|s| s.strip_suffix(".desktop"))
            .unwrap();
        assert!(
            stem.len() == 12 && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{file}"
        );
        let kf = glib::KeyFile::new();
        kf.load_from_data(&text, glib::KeyFileFlags::NONE).unwrap();
        assert_eq!(kf.string("Desktop Entry", "Name").unwrap().as_str(), n);
        assert_eq!(
            kf.string("Desktop Entry", "Icon").unwrap().as_str(),
            GENERIC_ICON
        );
        let exec = kf
            .string("Desktop Entry", "Exec")
            .unwrap()
            .replace("%%", "%");
        let argv = glib::shell_parse_argv(exec.as_str()).unwrap();
        assert_eq!(argv.len(), 2, "{argv:?}");
        assert_eq!(argv[0].to_str().unwrap(), CHROME_BIN);
        assert_eq!(argv[1].to_str().unwrap(), format!("--app={u}"));
    }
}

#[test]
fn icon_source_rules() {
    let present = BTreeSet::from(["files/a.png".to_string()]);
    assert_eq!(
        icon_source(Some("files/a.png"), &present),
        IconSource::Bundle("files/a.png".into())
    );
    assert_eq!(
        icon_source(Some("files/b.png"), &present),
        IconSource::Generic
    );
    assert_eq!(
        icon_source(Some("https://i.th/x.png"), &present),
        IconSource::Https("https://i.th/x.png".into())
    );
    assert_eq!(
        icon_source(Some("http://i.th/x.png"), &present),
        IconSource::Generic
    );
    assert_eq!(icon_source(None, &present), IconSource::Generic);
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDRfake";

/// 一个 wiremock，`https://<host>/` 改写到它（每个测试用自己的 host）。
async fn icon_server(host: &str) -> wiremock::MockServer {
    let s = wiremock::MockServer::start().await;
    TEST_URL_MAP
        .lock()
        .unwrap()
        .push((format!("https://{host}/"), format!("{}/", s.uri())));
    s
}

/// 在阻塞线程里跑步骤（下载借运行时的 `block_on`，与 agent 的应用任务一样）。
async fn run_blocking(
    root: PathBuf,
    g: Vec<WebApp>,
    sys: SysState,
    phase: Phase,
) -> (Vec<ItemResult>, SysState) {
    run_blocking_with(root, g, sys, phase, false, 0).await
}

async fn run_blocking_with(
    root: PathBuf,
    g: Vec<WebApp>,
    sys: SysState,
    phase: Phase,
    superseded: bool,
    budget_ms: u64,
) -> (Vec<ItemResult>, SysState) {
    tokio::task::spawn_blocking(move || {
        TEST_ICON_BUDGET_MS.with(|c| c.set(budget_ms));
        let r = MountSim::new(&root);
        let mut sys = sys;
        let bundle = tempfile::tempdir().unwrap();
        let out = run_step_with(&root, &r, &mut sys, &g, bundle.path(), phase, superseded).out;
        (out, sys)
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn https_icon_downloaded_only_in_full_phase() {
    use wiremock::matchers::{method, path};
    let s = icon_server("icons-full.test").await;
    // 不带 User-Agent 的请求 Wikimedia 等站点回 403（VM 上实测）：图标下载要带上
    wiremock::Mock::given(method("GET"))
        .and(path("/logo.png"))
        .and(wiremock::matchers::header_regex(
            "user-agent",
            "^agent/[0-9]",
        ))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(PNG))
        .expect(1)
        .mount(&s)
        .await;
    let root = root();
    let rp = root.path().to_path_buf();
    let url = "https://lms.school.th/";
    let icon = "https://icons-full.test/logo.png";
    let g = grp(vec![app("LMS", url, Some(icon))]);

    let (out, sys) = run_blocking(rp.clone(), g.clone(), SysState::default(), Phase::Boot).await;
    let w = item(&out, "webapp:LMS");
    assert!(w.ok, "{w:?}");
    assert!(
        w.detail.as_deref().unwrap().contains("generic icon"),
        "{w:?}"
    );
    assert_eq!(icon_line(&launcher(&rp, url)), GENERIC_ICON);
    assert_eq!(
        s.received_requests().await.unwrap().len(),
        0,
        "开机阶段不下载"
    );

    let (out, sys) = run_blocking(rp.clone(), g.clone(), sys, Phase::Full).await;
    let w = item(&out, "webapp:LMS");
    assert_eq!(w, &ok("webapp:LMS"));
    let name = format!("{WEB_PREFIX}{}.png", slug(icon));
    let cached = xdg(&rp).join("icons").join(&name);
    assert_eq!(fs::read(&cached).unwrap(), PNG);
    assert_eq!(
        fs::metadata(&cached).unwrap().permissions().mode() & 0o7777,
        0o644
    );
    assert_eq!(icon_line(&launcher(&rp, url)), cached.to_str().unwrap());

    // 再跑一轮完整的、再开一次机：都用缓存，不再请求（expect(1) 在 drop 时核对）。
    let (_, sys) = run_blocking(rp.clone(), g.clone(), sys, Phase::Full).await;
    let (out, _) = run_blocking(rp.clone(), g, sys, Phase::Boot).await;
    assert_eq!(item(&out, "webapp:LMS"), &ok("webapp:LMS"));
    assert_eq!(icon_line(&launcher(&rp, url)), cached.to_str().unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_or_non_image_icon_falls_back() {
    use wiremock::matchers::{method, path};
    let s = icon_server("icons-bad.test").await;
    let mut big = PNG.to_vec();
    big.resize(600 * 1024, 0);
    wiremock::Mock::given(method("GET"))
        .and(path("/big.png"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(big))
        .mount(&s)
        .await;
    wiremock::Mock::given(method("GET"))
        .and(path("/page.png"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_string("<!doctype html><html><body><svg></svg></body></html>"),
        )
        .mount(&s)
        .await;
    let root = root();
    let rp = root.path().to_path_buf();
    let g = grp(vec![
            app(
                "Big",
                "https://big.th/",
                Some("https://icons-bad.test/big.png"),
            ),
            app(
                "Page",
                "https://page.th/",
                Some("https://icons-bad.test/page.png"),
            ),
        ],
    );
    let (out, _) = run_blocking(rp.clone(), g, SysState::default(), Phase::Full).await;
    for (n, u, why) in [
        ("Big", "https://big.th/", "512 KiB"),
        ("Page", "https://page.th/", "not PNG or SVG"),
    ] {
        let w = item(&out, &format!("webapp:{n}"));
        assert!(w.ok, "{w:?}");
        let d = w.detail.as_deref().unwrap();
        assert!(d.contains("generic icon") && d.contains(why), "{d}");
        assert_eq!(icon_line(&launcher(&rp, u)), GENERIC_ICON);
    }
    assert!(names(&xdg(&rp).join("icons")).is_empty());
}

#[test]
fn bundle_icon_is_copied_and_missing_one_falls_back() {
    let root = root();
    let bundle = tempfile::tempdir().unwrap();
    fs::create_dir_all(bundle.path().join("files/icons")).unwrap();
    fs::write(
        bundle.path().join("files/icons/a.svg"),
        "<?xml version=\"1.0\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
    )
    .unwrap();
    let g = grp(vec![
            app("A", "https://a.th/", Some("files/icons/a.svg")),
            app("B", "https://b.th/", Some("files/icons/none.png")),
        ],
    );
    let r = MountSim::new(root.path());
    let out = run_step(
        root.path(),
        &r,
        &mut SysState::default(),
        &g,
        bundle.path(),
        Phase::Boot,
    )
    .out;
    assert_eq!(item(&out, "webapp:A"), &ok("webapp:A"));
    let name = format!("{WEB_PREFIX}{}.svg", slug("https://a.th/"));
    let icon = xdg(root.path()).join("icons").join(&name);
    assert!(icon.exists());
    assert_eq!(
        icon_line(&launcher(root.path(), "https://a.th/")),
        icon.to_str().unwrap()
    );
    let b = item(&out, "webapp:B");
    assert!(
        b.ok && b.detail.as_deref().unwrap().contains("generic icon"),
        "{b:?}"
    );
}


/// Visible ids: `system` in /usr/share/applications, `flatpak` in the Flatpak exports.
fn vis(system: &[&str], flatpak: &[&str]) -> VisibleApps {
    VisibleApps {
        system: system.iter().map(|s| s.to_string()).collect(),
        flatpak: flatpak.iter().map(|s| s.to_string()).collect(),
    }
}

#[test]
fn hidden_overrides_keep_chrome_and_webapps() {
    let v = vis(
        &[
            "google-chrome.desktop",
            "org.gnome.Nautilus.desktop",
            "os-web-0123456789ab.desktop",
            "org.gnome.Terminal.desktop",
        ],
        &["org.gnome.Terminal.desktop"],
    );
    assert_eq!(
        hidden_overrides(&v, &["google-chrome.desktop".into()], &[]),
        vec!["org.gnome.Nautilus.desktop", "org.gnome.Terminal.desktop"]
    );
    // A kept Flatpak keeps every launcher it exports (`<app id>.desktop`, `<app id>.<x>.desktop`);
    // another app whose id merely starts the same way does not.
    let v = vis(
        &[],
        &[
            "org.libreoffice.LibreOffice.desktop",
            "org.libreoffice.LibreOffice.writer.desktop",
            "org.libreoffice.LibreOfficeKit.desktop",
        ],
    );
    assert_eq!(
        hidden_overrides(&v, &[], &["org.libreoffice.LibreOffice".into()]),
        vec!["org.libreoffice.LibreOfficeKit.desktop"]
    );

    let root = root();
    let p = paths(root.path());
    let xdg_fd = xdg_dir(&p).unwrap();
    write_overrides_in(
        root.path(),
        &xdg_fd,
        &["google-chrome.desktop".to_string()],
        &[],
    )
    .unwrap();
    write_dbus_overrides(&xdg_fd, DBUS_OVERRIDES).unwrap();
    let apps = xdg(root.path()).join("applications");
    assert_eq!(
        names(&apps),
        vec![
            "org.gnome.Calculator.desktop".to_string(),
            "org.gnome.Nautilus.desktop".into(),
            "org.gnome.Settings.desktop".into(),
            "org.gnome.Terminal.desktop".into(),
        ],
        "Chrome, NoDisplay and already Hidden ones are not overridden; the system Flatpak's is hidden"
    );
    let h = fs::read_to_string(apps.join("org.gnome.Terminal.desktop")).unwrap();
    assert!(h.contains("\nHidden=true\n"), "{h}");
    let services = xdg(root.path()).join("dbus-1/services");
    assert_eq!(names(&services).len(), 3);
    assert_eq!(
        fs::read_to_string(services.join("org.freedesktop.FileManager1.service")).unwrap(),
        "[D-BUS Service]\nName=org.freedesktop.FileManager1\nExec=/bin/false\n"
    );
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&xdg(root.path())), 0o755);
    assert_eq!(mode(&apps), 0o755);
    assert_eq!(mode(&services), 0o755);
    assert_eq!(mode(&apps.join("org.gnome.Terminal.desktop")), 0o644);
    // lifting: the overrides go, the launchers stay
    remove_overrides_in(&xdg_fd).unwrap();
    assert!(names(&apps).is_empty());
    assert!(names(&services).is_empty());
}

#[test]
fn dropped_webapp_is_removed() {
    let root = root();
    let bundle = tempfile::tempdir().unwrap();
    fs::create_dir_all(bundle.path().join("files")).unwrap();
    fs::write(bundle.path().join("files/b.png"), PNG).unwrap();
    let r = MountSim::new(root.path());
    let mut sys = SysState::default();
    let both = vec![
        app("A", "https://a.th/", None),
        app("B", "https://b.th/", Some("files/b.png")),
    ];
    run_step(
        root.path(),
        &r,
        &mut sys,
        &grp(both),
        bundle.path(),
        Phase::Full,
    );
    let icons = xdg(root.path()).join("icons");
    assert_eq!(names(&icons).len(), 1);
    let out = run_step(
        root.path(),
        &r,
        &mut sys,
        &grp(vec![app("A", "https://a.th/", None)]),
        bundle.path(),
        Phase::Full,
    )
    .out;
    assert_eq!(item(&out, "webapp:A"), &ok("webapp:A"));
    assert_eq!(
        names(&xdg(root.path()).join("applications")),
        vec![webapp_file("https://a.th/")]
    );
    assert!(names(&icons).is_empty(), "B's icon is gone too");
}


#[test]
fn sniff_icon_png_svg_only() {
    assert_eq!(sniff_icon(PNG), Some("png"));
    assert_eq!(
        sniff_icon(b"\xef\xbb\xbf  <svg viewBox='0 0 1 1'/>"),
        Some("svg")
    );
    assert_eq!(
        sniff_icon(b"<?xml version='1.0'?><!-- c --><svg/>"),
        Some("svg")
    );
    assert_eq!(sniff_icon(b"<!doctype html><svg/>"), None);
    assert_eq!(sniff_icon(b"GIF89a"), None);
    // 复审 T13 发现 8：根元素必须是 <svg；注释后面是 HTML、只是里面嵌了 <svg 的不算
    assert_eq!(
        sniff_icon(b"<!-- x --><html><body><svg></svg></body></html>"),
        None
    );
    assert_eq!(
        sniff_icon(b"<?xml version='1.0'?><html><svg/></html>"),
        None
    );
    assert_eq!(sniff_icon(b"<svgfoo/>"), None);
    assert_eq!(
        sniff_icon(
            b"<?xml version=\"1.0\"?>\n<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"x.dtd\">\n<!-- a -->\n<svg xmlns='x'>"
        ),
        Some("svg")
    );
    assert_eq!(sniff_icon(b"<svg>"), Some("svg"));
    assert_eq!(sniff_icon(b""), None);
}


/// 复审 T13 发现 6：下载失败的图标地址记下来，网页应用清单不变就不再请求；清单变了再试。
#[tokio::test(flavor = "multi_thread")]
async fn failed_icon_is_not_refetched_until_web_apps_change() {
    use wiremock::matchers::{method, path};
    let s = icon_server("icons-neg.test").await;
    wiremock::Mock::given(method("GET"))
        .and(path("/gone.png"))
        .respond_with(wiremock::ResponseTemplate::new(404))
        .mount(&s)
        .await;
    let root = root();
    let rp = root.path().to_path_buf();
    let a = app(
        "A",
        "https://a.th/",
        Some("https://icons-neg.test/gone.png"),
    );
    let g = grp(vec![a.clone()]);
    let (out, sys) = run_blocking(rp.clone(), g.clone(), SysState::default(), Phase::Full).await;
    assert!(item(&out, "webapp:A")
        .detail
        .as_deref()
        .unwrap()
        .contains("icon download failed"));
    assert_eq!(s.received_requests().await.unwrap().len(), 1);
    let (out, sys) = run_blocking(rp.clone(), g, sys, Phase::Full).await;
    let d = item(&out, "webapp:A").detail.clone().unwrap();
    assert!(
        d.contains("failed last time") && d.contains("generic icon"),
        "{d}"
    );
    assert_eq!(s.received_requests().await.unwrap().len(), 1, "不再请求");
    // 清单变了（多一个网页应用）：再试一次
    let g = grp(vec![a, app("B", "https://b.th/", None)],
    );
    let _ = run_blocking(rp.clone(), g, sys, Phase::Full).await;
    assert_eq!(s.received_requests().await.unwrap().len(), 2);
}

/// 复审 T13 发现 6：一轮里所有图标下载合计有时限；超了的下一轮再下，不再发请求。
#[tokio::test(flavor = "multi_thread")]
async fn icon_downloads_share_one_budget() {
    use wiremock::matchers::{method, path};
    let s = icon_server("icons-slow.test").await;
    for n in ["/1.png", "/2.png"] {
        wiremock::Mock::given(method("GET"))
            .and(path(n))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_bytes(PNG)
                    .set_delay(std::time::Duration::from_secs(3)),
            )
            .mount(&s)
            .await;
    }
    let root = root();
    let g = grp(vec![
            app(
                "One",
                "https://one.th/",
                Some("https://icons-slow.test/1.png"),
            ),
            app(
                "Two",
                "https://two.th/",
                Some("https://icons-slow.test/2.png"),
            ),
        ],
    );
    let (out, _) = run_blocking_with(
        root.path().to_path_buf(),
        g,
        SysState::default(),
        Phase::Full,
        false,
        1500,
    )
    .await;
    assert_eq!(
        s.received_requests().await.unwrap().len(),
        1,
        "第二个不请求"
    );
    let d = item(&out, "webapp:Two").detail.clone().unwrap();
    assert!(
        d.contains("download time for this round is used up") && d.contains("generic icon"),
        "{d}"
    );
    // 第一个被这一轮剩下的时间截断（服务端要 3 秒才回），不是等满 60 秒
    let d1 = item(&out, "webapp:One").detail.clone().unwrap();
    assert!(d1.contains("timed out"), "{d1}");
    assert!(item(&out, "webapp:One").ok && item(&out, "webapp:Two").ok);
}

/// 复审 T13 发现 6：有更新的应用请求时不下载（挂失锁定最多等一个步骤）。
#[tokio::test(flavor = "multi_thread")]
async fn superseded_apply_downloads_nothing() {
    use wiremock::matchers::method;
    let s = icon_server("icons-sup.test").await;
    wiremock::Mock::given(method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(PNG))
        .mount(&s)
        .await;
    let root = root();
    let g = grp(vec![app(
            "A",
            "https://a.th/",
            Some("https://icons-sup.test/a.png"),
        )],
    );
    let (out, _) = run_blocking_with(
        root.path().to_path_buf(),
        g,
        SysState::default(),
        Phase::Full,
        true,
        0,
    )
    .await;
    assert_eq!(s.received_requests().await.unwrap().len(), 0);
    assert!(item(&out, "webapp:A")
        .detail
        .as_deref()
        .unwrap()
        .contains("a newer apply request is pending"));
}

/// 复审 T13 R3：一时的失败（5xx、超时、连不上、时间用完）下一轮完整应用再试；只有 4xx、太大、不是图片才记下。
#[tokio::test(flavor = "multi_thread")]
async fn transient_icon_failures_are_retried() {
    use wiremock::matchers::{method, path};
    let s = icon_server("icons-5xx.test").await;
    wiremock::Mock::given(method("GET"))
        .and(path("/busy.png"))
        .respond_with(wiremock::ResponseTemplate::new(503))
        .mount(&s)
        .await;
    let root = root();
    let rp = root.path().to_path_buf();
    let g = grp(vec![app(
            "A",
            "https://a.th/",
            Some("https://icons-5xx.test/busy.png"),
        )],
    );
    let (_, sys) = run_blocking(rp.clone(), g.clone(), SysState::default(), Phase::Full).await;
    let (_, sys) = run_blocking(rp.clone(), g.clone(), sys, Phase::Full).await;
    assert_eq!(
        s.received_requests().await.unwrap().len(),
        2,
        "503 下一轮再试"
    );
    assert!(sys.icon_failures.urls.is_empty());
    // 被这一轮的时间截断的（超时）同样下一轮再试
    let slow = icon_server("icons-cut.test").await;
    wiremock::Mock::given(method("GET"))
        .and(path("/s.png"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_bytes(PNG)
                .set_delay(std::time::Duration::from_secs(3)),
        )
        .mount(&slow)
        .await;
    let g = grp(vec![app(
            "S",
            "https://s.th/",
            Some("https://icons-cut.test/s.png"),
        )],
    );
    let (_, sys) = run_blocking_with(
        rp.clone(),
        g.clone(),
        SysState::default(),
        Phase::Full,
        false,
        1500,
    )
    .await;
    assert!(sys.icon_failures.urls.is_empty(), "截断不记");
    let (out, _) = run_blocking(rp.clone(), g, sys, Phase::Full).await;
    assert_eq!(slow.received_requests().await.unwrap().len(), 2);
    assert_eq!(item(&out, "webapp:S"), &ok("webapp:S"));
}



/// kiosk 步骤（排在 desktop 之前）写好的启动描述：有它才说明这个应用在这台机器上建好了。
fn kiosk_launch(root: &Path, id: &str) {
    let d = root.join("var/lib/os-public/kiosk").join(id);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("launch.json"), "{}").unwrap();
}






















fn learning_run_with_result(json: Option<&str>) -> Vec<ItemResult> {
    let root = root();
    let r = MountSim::new(root.path());
    let bundle = tempfile::tempdir().unwrap();
    let mut sys = SysState::default();
    let p = paths(root.path());
    if let Some(j) = json {
        fs::create_dir_all(&p.var_dir).unwrap();
        fs::write(p.var_dir.join(super::super::home_tidy::RESULT_FILE), j).unwrap();
    }
    run_desktop(root.path(), &r, &mut sys, &Fixture::new(""), bundle.path())
}

#[test]
fn home_tidy_report_item() {
    let tidied = r#"{"at":1,"moved":3,"skipped":[],"outcome":"tidied"}"#;
    let out = learning_run_with_result(Some(tidied));
    let i = item(&out, "home-tidy");
    assert!(i.ok, "{i:?}");

    for json in [
        r#"{"at":1,"moved":3,"skipped":["io","container-busy"],"outcome":"tidied"}"#,
        r#"{"at":1,"moved":0,"skipped":[],"outcome":"prepare-failed"}"#,
        r#"{"at":1,"moved":0,"skipped":[],"outcome":"not-a-home"}"#,
        "garbage",
    ] {
        let out = learning_run_with_result(Some(json));
        let i = item(&out, "home-tidy");
        assert!(!i.ok, "{json}");
        let d = i.detail.as_deref().unwrap();
        assert!(!d.contains('/'), "{d}");
    }
    let out = learning_run_with_result(Some(
        r#"{"at":1,"moved":3,"skipped":["io","io","container-busy"],"outcome":"tidied"}"#,
    ));
    let d = item(&out, "home-tidy").detail.clone().unwrap();
    assert!(
        d.contains("moved 3") && d.contains("io") && d.contains("container-busy"),
        "{d}"
    );

    let active = r#"{"at":1,"moved":0,"skipped":[],"outcome":"skipped-active"}"#;
    assert!(item(&learning_run_with_result(Some(active)), "home-tidy").ok);

    let out = learning_run_with_result(None);
    assert!(out.iter().all(|r| r.item != "home-tidy"));
}

// ---------------------------------------------------------------------------
// .deb apps (deb-apps design §4.7, §4.1 legacy_browser)
// ---------------------------------------------------------------------------







/// The deb-apps round's public status with the given `(id, state)` apps, and a merged program for the ready ones.
fn deb_public(root: &Path, apps: &[(&str, &str)]) {
    let mut m = serde_json::Map::new();
    for (id, state) in apps {
        let mut a = serde_json::json!({
            "state": state,
            "kiosk": true,
            "desktop": format!("os-app-{id}.desktop"),
        });
        if *state == "ready" {
            let exec = format!("/opt/{id}/bin/{id}");
            let prog = root.join(exec.trim_start_matches('/'));
            fs::create_dir_all(prog.parent().unwrap()).unwrap();
            fs::write(&prog, "#!/bin/sh\n").unwrap();
            a["exec"] = serde_json::json!(exec);
        }
        m.insert(id.to_string(), a);
    }
    let p = root.join("var/lib/os-public/deb-apps.json");
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, serde_json::json!({"v": 1, "apps": m}).to_string()).unwrap();
}

fn kiosk_tables(apps: &[(&str, &str)]) -> String {
    apps.iter()
        .map(|(id, body)| format!("[device_defaults.apps.kiosk.{id}]\n{body}\n"))
        .collect()
}

/// `show_on` with `desktop`: a locked app the kiosk step has made (it has a `launch.json`) and that is listed on the
/// sign-in screen gets `os-kiosk-<id>.desktop` (`kiosk enter <id>`), and it is in [`kiosk_dock`]; an app without
/// `desktop`, or one the kiosk step has not made, gets none. The launcher goes when `desktop` is taken away.
#[test]
fn desktop_writes_launcher_only_for_apps_on_the_desktop() {
    let root = root();
    let r = MountSim::new(root.path());
    let bundle = tempfile::tempdir().unwrap();
    let mut sys = SysState::default();
    let nwea = |show: &str| {
        format!(
            "name = 'NWEA \"MAP\" ห้องสอบ'\nurl = \"https://test.mapnwea.org/\"\nshow_on = {show}"
        )
    };
    let text = |nwea_show: &str, forms_show: &str| {
        kiosk_tables(&[
            ("nwea", &nwea(nwea_show)),
            (
                "forms",
                &format!("name = \"Forms\"\nurl = \"https://docs.google.com/\"\nshow_on = {forms_show}"),
            ),
            (
                "calc",
                "name = \"Calc\"\nflatpak = \"org.example.Calc\"\nshow_on = [\"login_screen\", \"desktop\"]",
            ),
        ])
    };
    kiosk_launch(root.path(), "nwea");
    kiosk_launch(root.path(), "forms");
    // calc has no launch.json: the kiosk step has not made it
    let icon = root.path().join("var/lib/os-public/kiosk/nwea/icon");
    fs::write(&icon, b"\x89PNG\r\n\x1a\n").unwrap();

    let fx = Fixture::new(&text("[\"login_screen\", \"desktop\"]", "[\"login_screen\"]"));
    let out = run_desktop(root.path(), &r, &mut sys, &fx, bundle.path());
    assert_eq!(item(&out, ITEM), &ok(ITEM));
    let apps = xdg(root.path()).join("applications");
    let all = names(&apps);
    let kiosk: Vec<&String> = all.iter().filter(|n| n.starts_with(KIOSK_PREFIX)).collect();
    assert_eq!(kiosk, ["os-kiosk-nwea.desktop"], "{all:?}");
    let text_ = fs::read_to_string(apps.join("os-kiosk-nwea.desktop")).unwrap();
    assert!(text_.starts_with("[Desktop Entry]\n"), "{text_}");
    assert!(
        text_.contains("\nName=NWEA \"MAP\" ห้องสอบ\n"),
        "the name as written (GKeyFile escapes neither quotes nor Thai): {text_}"
    );
    assert!(
        text_.contains("\nExec=/usr/lib/arbella-os/kiosk enter nwea\n"),
        "{text_}"
    );
    assert_eq!(icon_line(&text_), icon.to_str().unwrap());
    assert!(
        !text_.contains("Hidden=") && !text_.contains("NoDisplay="),
        "{text_}"
    );
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&apps.join("os-kiosk-nwea.desktop")), 0o644);
    assert_eq!(kiosk_dock(&paths(root.path())), ["os-kiosk-nwea.desktop"]);

    // `desktop` moves from nwea to forms: nwea's launcher goes; without a cached icon the generic one is used
    let fx = Fixture::new(&text("[\"login_screen\"]", "[\"login_screen\", \"desktop\"]"));
    run_desktop(root.path(), &r, &mut sys, &fx, bundle.path());
    assert!(!apps.join("os-kiosk-nwea.desktop").exists());
    let text_ = fs::read_to_string(apps.join("os-kiosk-forms.desktop")).unwrap();
    assert_eq!(icon_line(&text_), KIOSK_GENERIC_ICON);
    assert_eq!(kiosk_dock(&paths(root.path())), ["os-kiosk-forms.desktop"]);

    // the apps are gone altogether: so are the launchers
    run_desktop(root.path(), &r, &mut sys, &Fixture::new(""), bundle.path());
    assert!(names(&apps).iter().all(|n| !n.starts_with(KIOSK_PREFIX)));

    // hidden_overrides does not cover os-kiosk-* either
    let v = vis(
        &["os-kiosk-nwea.desktop", "org.gnome.Terminal.desktop"],
        &[],
    );
    assert_eq!(
        hidden_overrides(&v, &[], &[]),
        vec!["org.gnome.Terminal.desktop"]
    );
}

/// A `.deb` locked app on the desktop gets its launcher only while it is listed on the sign-in screen (its program is
/// ready); otherwise the launcher would end the session and lead to a sign-in screen without the app.
#[test]
fn deb_app_launcher_follows_readiness() {
    let root = root();
    let r = MountSim::new(root.path());
    let bundle = tempfile::tempdir().unwrap();
    let mut sys = SysState::default();
    let fx = Fixture::new(&kiosk_tables(&[(
        "testnav",
        &format!(
            "name = \"TestNav\"\nshow_on = [\"login_screen\", \"desktop\"]\ndeb = {{ url = \"https://d.example/t.deb\", sha256 = \"{}\", exec = \"/opt/testnav/bin/testnav\" }}",
            "a".repeat(64)
        ),
    )]));
    kiosk_launch(root.path(), "testnav");
    let apps = xdg(root.path()).join("applications");
    deb_public(root.path(), &[("testnav", "installing")]);
    run_desktop(root.path(), &r, &mut sys, &fx, bundle.path());
    assert!(names(&apps).iter().all(|n| !n.starts_with(KIOSK_PREFIX)));
    deb_public(root.path(), &[("testnav", "ready")]);
    run_desktop(root.path(), &r, &mut sys, &fx, bundle.path());
    assert!(apps.join("os-kiosk-testnav.desktop").exists());
}

/// `show_on` with `apps`: the app the kiosk step has made gets `os-kiosk-window-<id>.desktop` (`kiosk window <id>`) in the
/// school accounts' own data dir ([`SCHOOL_XDG_DIR`], which only their sessions read), never in [`XDG_DIR`]; it goes
/// when the app leaves the app grid.
#[test]
fn desktop_writes_window_launcher_for_school_accounts_only() {
    let root = root();
    let r = MountSim::new(root.path());
    let bundle = tempfile::tempdir().unwrap();
    let mut sys = SysState::default();
    let text = |show: &str| {
        kiosk_tables(&[(
            "campus",
            &format!("name = \"Campus\"\nurl = \"https://campus.example.org/\"\nshow_on = {show}"),
        )])
    };
    kiosk_launch(root.path(), "campus");
    let out = run_desktop(
        root.path(),
        &r,
        &mut sys,
        &Fixture::new(&text("[\"apps\"]")),
        bundle.path(),
    );
    assert_eq!(item(&out, ITEM), &ok(ITEM));
    let school = root
        .path()
        .join("var/lib/os-public/school-xdg/applications");
    assert_eq!(names(&school), ["os-kiosk-window-campus.desktop"]);
    let text_ = fs::read_to_string(school.join("os-kiosk-window-campus.desktop")).unwrap();
    assert!(text_.contains("\nName=Campus\n"), "{text_}");
    assert!(
        text_.contains("\nExec=/usr/lib/arbella-os/kiosk window campus\n"),
        "{text_}"
    );
    assert_eq!(icon_line(&text_), KIOSK_GENERIC_ICON);
    let apps = xdg(root.path()).join("applications");
    assert!(
        names(&apps).iter().all(|n| !n.contains("campus")),
        "{:?}",
        names(&apps)
    );
    assert_eq!(SCHOOL_XDG_DIR, "/var/lib/os-public/school-xdg");
    // on the login screen only: no window launcher
    run_desktop(
        root.path(),
        &r,
        &mut sys,
        &Fixture::new(&text("[\"login_screen\"]")),
        bundle.path(),
    );
    assert!(names(&school).is_empty(), "{:?}", names(&school));
}

/// The `kiosk/` directory does not exist at all (the kiosk step has not run or failed): no launcher, no error.
#[test]
fn kiosk_launcher_skipped_without_kiosk_dir() {
    let root = root();
    let r = MountSim::new(root.path());
    let bundle = tempfile::tempdir().unwrap();
    let mut sys = SysState::default();
    let fx = Fixture::new(&kiosk_tables(&[(
        "nwea",
        "name = \"NWEA\"\nurl = \"https://test.mapnwea.org/\"\nshow_on = [\"login_screen\", \"desktop\"]",
    )]));
    assert!(!root.path().join("var/lib/os-public/kiosk").exists());
    let out = run_desktop(root.path(), &r, &mut sys, &fx, bundle.path());
    assert_eq!(item(&out, ITEM), &ok(ITEM));
    let apps = xdg(root.path()).join("applications");
    assert!(names(&apps).iter().all(|n| !n.starts_with(KIOSK_PREFIX)));
}

/// What an older apply left in [`XDG_DIR`] (web app launchers and icons, `Hidden=true` overrides, D-Bus overrides) goes,
/// and the dconf keyfile is the empty one without locks; the compile is left pending for the user-layer step.
#[test]
fn device_step_clears_leftovers_and_writes_an_empty_keyfile() {
    let root = root();
    let r = MountSim::new(root.path());
    let bundle = tempfile::tempdir().unwrap();
    let mut sys = SysState::default();
    let p = paths(root.path());
    let xdg_fd = xdg_dir(&p).unwrap();
    write_webapps(
        &Fixture::new("").ctx(bundle.path()),
        &[app("LMS", "https://lms.th/", None)],
        &xdg_fd,
        &p.public_dir.join(XDG_SUB),
        &mut Downloads::new(&mut SysState::default(), String::new()),
    )
    .unwrap();
    write_overrides_in(root.path(), &xdg_fd, &["google-chrome.desktop".to_string()], &[]).unwrap();
    write_dbus_overrides(&xdg_fd, DBUS_OVERRIDES).unwrap();
    assert!(!names(&xdg(root.path()).join("applications")).is_empty());

    let out = run_desktop(root.path(), &r, &mut sys, &Fixture::new(""), bundle.path());
    assert_eq!(item(&out, ITEM), &ok(ITEM));
    assert!(names(&xdg(root.path()).join("applications")).is_empty());
    assert!(names(&xdg(root.path()).join("icons")).is_empty());
    assert!(names(&xdg(root.path()).join("dbus-1/services")).is_empty());
    let k = fs::read_to_string(root.path().join(DCONF_DIR).join(DCONF_FILE)).unwrap();
    assert_eq!(k, HEADER);
    assert!(!root.path().join(DCONF_LOCKS_DIR).join(DCONF_FILE).exists());
    assert!(sys.dconf_update_pending);
    assert!(
        r.calls().iter().all(|c| c != "dconf update"),
        "the user-layer step runs the round's one dconf update"
    );
}

/// `session_locks`: `full` locks nothing; `learning` locks every key but those an `allow` entry lifts. The terminal's
/// keys belong to no entry.
#[test]
fn session_locks_follow_preset_and_allow() {
    assert!(session_locks(Preset::Full, &[]).is_empty());
    assert!(session_locks(Preset::Full, &[Allow::Settings]).is_empty());
    assert_eq!(session_locks(Preset::Learning, &[]), LOCKED_KEYS);
    let s = session_locks(Preset::Learning, &[Allow::Settings]);
    assert_eq!(s.len(), LOCKED_KEYS.len() - 1);
    assert!(!s.contains(&"/org/gnome/desktop/lockdown/user-administration-disabled"));
    let e = session_locks(Preset::Learning, &[Allow::Extensions]);
    assert_eq!(e.len(), LOCKED_KEYS.len() - 4);
    // entries that lift no dconf key change nothing
    let o = session_locks(
        Preset::Learning,
        &[Allow::FileManager, Allow::AllApps, Allow::UserApps],
    );
    assert_eq!(o, LOCKED_KEYS);
    for locked in [&s, &e, &o] {
        assert!(locked.contains(&"/org/gnome/desktop/lockdown/disable-command-line"));
        assert!(locked.contains(&"/org/gnome/settings-daemon/plugins/media-keys/terminal"));
    }
}

/// A person's `.deb` apps are in the Dash only when the deb-apps round has them ready.
#[test]
fn deb_dock_from_lists_ready_apps_only() {
    let deb = |name: &str| DebApp {
        name: name.into(),
        url: "https://d.example/x.deb".into(),
        sha256: None,
        packages: vec![],
        exec: None,
        icon: None,
    };
    let apps = BTreeMap::from([
        ("a".to_string(), deb("A")),
        ("b".to_string(), deb("B")),
        ("c".to_string(), deb("C")),
    ]);
    let public_app = |state| PublicApp {
        state,
        exec: None,
        kiosk: false,
        desktop: String::new(),
    };
    let public = BTreeMap::from([
        ("a".to_string(), public_app(AppState::Ready)),
        ("b".to_string(), public_app(AppState::Installing)),
        // still merged, no longer in the settings
        ("gone".to_string(), public_app(AppState::Ready)),
    ]);
    assert_eq!(
        deb_dock_from(&apps, &public),
        vec![format!("{DEB_PREFIX}a.desktop")]
    );
}
