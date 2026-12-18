use std::fs;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::Result;
use sha2::{Digest, Sha256};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::runner::{Cmd, FakeRunner, Output, Runner};
use crate::safefs;

const REFRESH: &str = "systemctl reload-or-restart systemd-sysext.service";
const BODY: &[u8] = b"a .deb, more or less";

fn hex256(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn http() -> reqwest::Client {
    reqwest::Client::new()
}

fn open(p: &Path) -> OwnedFd {
    safefs::open_abs_dir(p, false).unwrap()
}

fn names(p: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(p)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

async fn serve(body: &[u8]) -> MockServer {
    let srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/x.deb"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
        .mount(&srv)
        .await;
    srv
}

#[test]
fn refresh_goes_through_pid1() {
    // the agent runs in its own mount namespace (PrivateTmp=yes): merging is left to PID 1's systemd-sysext.service
    assert_eq!(refresh_cmd().line(), REFRESH);
    assert_eq!(MERGE_LOCK, "/run/arbella-os/sysext.lock");
}

#[tokio::test]
async fn download_checks_hash() {
    let srv = serve(BODY).await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = open(tmp.path());
    let url = format!("{}/x.deb", srv.uri());
    let want = hex256(BODY);
    let got = download(
        &http(),
        &url,
        Some(&want),
        1024,
        Duration::from_secs(30),
        &dir,
        "x.deb",
        None,
    )
    .await
    .unwrap();
    let FetchOutcome::Fetched(f) = got else {
        panic!("expected a download")
    };
    assert_eq!(f.sha256, want);
    assert_eq!(fs::read(tmp.path().join("x.deb")).unwrap(), BODY);

    // without an expected hash: still downloaded, the hash is reported
    let FetchOutcome::Fetched(f) = download(
        &http(),
        &url,
        None,
        1024,
        Duration::from_secs(30),
        &dir,
        "y.deb",
        None,
    )
    .await
    .unwrap() else {
        panic!("expected a download")
    };
    assert_eq!(f.sha256, want);

    // a different hash: an error, and nothing is left behind (the earlier good files stay)
    let e = download(
        &http(),
        &url,
        Some(&hex256(b"something else")),
        1024,
        Duration::from_secs(30),
        &dir,
        "z.deb",
        None,
    )
    .await
    .unwrap_err();
    assert!(format!("{e:#}").contains("sha256"), "{e:#}");
    assert_eq!(names(tmp.path()), vec!["x.deb", "y.deb"]);
}

#[tokio::test]
async fn download_rejects_oversize() {
    let srv = serve(BODY).await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = open(tmp.path());
    let e = download(
        &http(),
        &format!("{}/x.deb", srv.uri()),
        None,
        BODY.len() as u64 - 1,
        Duration::from_secs(30),
        &dir,
        "x.deb",
        None,
    )
    .await
    .unwrap_err();
    assert!(format!("{e:#}").contains("size limit"), "{e:#}");
    assert!(names(tmp.path()).is_empty(), "{:?}", names(tmp.path()));
    // exactly at the limit is fine
    assert!(download(
        &http(),
        &format!("{}/x.deb", srv.uri()),
        None,
        BODY.len() as u64,
        Duration::from_secs(30),
        &dir,
        "x.deb",
        None,
    )
    .await
    .is_ok());
}

#[tokio::test]
async fn download_non_success_status_is_an_error() {
    let srv = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = open(tmp.path());
    let e = download(
        &http(),
        &format!("{}/x.deb", srv.uri()),
        None,
        1024,
        Duration::from_secs(30),
        &dir,
        "x.deb",
        None,
    )
    .await
    .unwrap_err();
    assert!(format!("{e:#}").contains("404"), "{e:#}");
    assert!(names(tmp.path()).is_empty());
}

#[tokio::test]
async fn download_304_not_modified() {
    let srv = MockServer::start().await;
    let etag = "\"v1-abc\"";
    let lm = "Tue, 10 Nov 2026 01:02:03 GMT";
    Mock::given(method("GET"))
        .and(path("/x.deb"))
        // raw values: wiremock's header() splits on commas, and an HTTP date has one
        .and(move |r: &wiremock::Request| {
            let h = |k: &str| {
                r.headers
                    .get(k)
                    .and_then(|v| v.to_str().ok())
                    .map(String::from)
            };
            h("If-None-Match").as_deref() == Some(etag)
                && h("If-Modified-Since").as_deref() == Some(lm)
        })
        .respond_with(ResponseTemplate::new(304))
        .with_priority(1)
        .mount(&srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/x.deb"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", etag)
                .insert_header("Last-Modified", lm)
                .set_body_bytes(BODY.to_vec()),
        )
        .mount(&srv)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = open(tmp.path());
    let url = format!("{}/x.deb", srv.uri());
    let FetchOutcome::Fetched(first) = download(
        &http(),
        &url,
        None,
        1024,
        Duration::from_secs(30),
        &dir,
        "x.deb",
        None,
    )
    .await
    .unwrap() else {
        panic!("expected a download")
    };
    assert_eq!(
        first,
        Fetched {
            sha256: hex256(BODY),
            etag: Some(etag.into()),
            last_modified: Some(lm.into()),
        }
    );
    // the same validators back: 304, nothing written
    fs::write(tmp.path().join("x.deb"), b"cached").unwrap();
    let again = download(
        &http(),
        &url,
        None,
        1024,
        Duration::from_secs(30),
        &dir,
        "x.deb",
        Some(&first),
    )
    .await
    .unwrap();
    assert!(matches!(again, FetchOutcome::NotModified), "{again:?}");
    assert_eq!(fs::read(tmp.path().join("x.deb")).unwrap(), b"cached");
    assert_eq!(names(tmp.path()), vec!["x.deb"]);
    // a 304 without having asked conditionally is not success
    let srv2 = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(304))
        .mount(&srv2)
        .await;
    assert!(download(
        &http(),
        &format!("{}/x.deb", srv2.uri()),
        None,
        1024,
        Duration::from_secs(30),
        &dir,
        "w.deb",
        None,
    )
    .await
    .is_err());
}

#[tokio::test]
async fn download_with_calls_hook_only_once_bytes_arrive() {
    let srv = serve(BODY).await;
    Mock::given(method("GET"))
        .and(path("/missing.deb"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&srv)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = open(tmp.path());
    let mut calls = 0;
    assert!(download_with(
        &http(),
        &format!("{}/missing.deb", srv.uri()),
        None,
        1024,
        Duration::from_secs(30),
        &dir,
        "x.deb",
        None,
        &mut || {
            calls += 1;
            Ok(())
        },
    )
    .await
    .is_err());
    assert_eq!(calls, 0, "no bytes received: the hook does not run");
    let mut calls = 0;
    download_with(
        &http(),
        &format!("{}/x.deb", srv.uri()),
        Some(&hex256(BODY)),
        1024,
        Duration::from_secs(30),
        &dir,
        "x.deb",
        None,
        &mut || {
            calls += 1;
            Ok(())
        },
    )
    .await
    .unwrap();
    assert_eq!(calls, 1);
}

/// Wraps FakeRunner: at every refresh, records which entries of the extension directory exist and whether the merge
/// lock is held by someone (it must be: the caller holds it around the refresh).
struct Probe {
    fake: FakeRunner,
    dir: PathBuf,
    seen: Mutex<Vec<(Vec<String>, bool)>>,
}

impl Probe {
    fn new(dir: &Path) -> Probe {
        Probe {
            fake: FakeRunner::new(),
            dir: dir.into(),
            seen: Default::default(),
        }
    }

    fn seen(&self) -> Vec<(Vec<String>, bool)> {
        self.seen.lock().unwrap().clone()
    }
}

impl Runner for Probe {
    fn run(&self, cmd: &Cmd) -> Result<Output> {
        if cmd.line() == REFRESH {
            let held = lock_merge(Duration::ZERO).is_err();
            self.seen.lock().unwrap().push((names(&self.dir), held));
        }
        self.fake.run(cmd)
    }
}

/// `<tmp>/ext` (the extension directory) and `<tmp>/staged` (the staging directory).
fn dirs(tmp: &Path) -> (PathBuf, PathBuf) {
    let (e, s) = (tmp.join("ext"), tmp.join("staged"));
    std::fs::create_dir_all(&e).unwrap();
    std::fs::create_dir_all(&s).unwrap();
    (e, s)
}

fn tree(root: &Path, name: &str, marker: &[u8]) {
    fs::create_dir_all(root.join(name).join("opt/x")).unwrap();
    fs::write(root.join(name).join("opt/x/marker"), marker).unwrap();
}

fn marker(root: &Path, name: &str) -> Vec<u8> {
    fs::read(root.join(name).join("opt/x/marker")).unwrap()
}

#[test]
fn swap_first_install_moves_the_staged_tree_in() {
    let tmp = tempfile::tempdir().unwrap();
    let (e, s) = dirs(tmp.path());
    tree(&s, "app-x", b"new");
    let r = Probe::new(&e);
    swap_in_all(&r, &open(&e), &open(&s), &["app-x"]).unwrap();
    assert_eq!(names(&e), vec!["app-x"]);
    assert!(names(&s).is_empty());
    assert_eq!(marker(&e, "app-x"), b"new");
    assert_eq!(r.seen(), vec![(vec!["app-x".to_string()], true)]);
    assert_eq!(r.fake.calls(), vec![REFRESH]);
}

#[test]
fn swap_first_install_failure_removes_the_staged_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let (e, s) = dirs(tmp.path());
    tree(&s, "app-x", b"new");
    let r = Probe::new(&e);
    r.fake.respond(REFRESH, Output::fail(1, "boom"));
    let err = swap_in_all(&r, &open(&e), &open(&s), &["app-x"]).unwrap_err();
    assert!(format!("{err:#}").contains("systemctl"), "{err:#}");
    // moved back, merged again (succeeds), then the tree is removed
    assert!(names(&e).is_empty() && names(&s).is_empty());
    assert_eq!(
        r.seen(),
        vec![(vec!["app-x".to_string()], true), (Vec::new(), true)]
    );
}

#[test]
fn swap_back_merge_failure_keeps_the_staged_tree_for_the_next_start() {
    let tmp = tempfile::tempdir().unwrap();
    let (e, s) = dirs(tmp.path());
    tree(&s, "app-x", b"new");
    let r = Probe::new(&e);
    r.fake.respond(REFRESH, Output::fail(1, "boom"));
    r.fake.respond(REFRESH, Output::fail(1, "boom again"));
    assert!(swap_in_all(&r, &open(&e), &open(&s), &["app-x"]).is_err());
    // the tree may be half merged: it is not deleted, the next start installs it
    assert!(names(&e).is_empty());
    assert_eq!(names(&s), vec!["app-x"]);
    assert_eq!(r.fake.calls(), vec![REFRESH, REFRESH]);
}

#[test]
fn swap_refuses_to_replace_an_installed_extension() {
    let tmp = tempfile::tempdir().unwrap();
    let (e, s) = dirs(tmp.path());
    tree(&e, "app-x", b"old");
    tree(&s, "app-x", b"new");
    let r = Probe::new(&e);
    let err = swap_in_all(&r, &open(&e), &open(&s), &["app-x"]).unwrap_err();
    assert!(format!("{err:#}").contains("next start"), "{err:#}");
    assert_eq!(marker(&e, "app-x"), b"old");
    assert_eq!(marker(&s, "app-x"), b"new");
    assert!(r.fake.calls().is_empty());
}

#[test]
fn merge_lock_waits_then_times_out() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("sysext.lock");
    let held = lock_file(&p, Duration::ZERO).unwrap();
    let t = std::time::Instant::now();
    let e = lock_file(&p, Duration::from_millis(300)).unwrap_err();
    assert!(t.elapsed() >= Duration::from_millis(300));
    assert!(format!("{e:#}").contains("waiting for the lock"), "{e:#}");
    // released when the holder's fd is dropped, also while someone waits
    let waiter = std::thread::spawn(move || lock_file(&p, Duration::from_secs(10)).map(drop));
    std::thread::sleep(Duration::from_millis(200));
    drop(held);
    waiter.join().unwrap().unwrap();
}

/// Several extensions as one change: one refresh; when it fails every one of them is put back.
#[test]
fn swap_all_is_one_change() {
    let tmp = tempfile::tempdir().unwrap();
    let (e, s) = dirs(tmp.path());
    let all = ["app-deps", "app-x", "app-y"];
    let put = || {
        for n in all {
            tree(&s, n, n.as_bytes());
        }
    };
    put();
    let r = Probe::new(&e);
    r.fake.respond(REFRESH, Output::fail(1, "boom"));
    assert!(swap_in_all(&r, &open(&e), &open(&s), &all).is_err());
    assert!(names(&e).is_empty() && names(&s).is_empty());
    assert_eq!(r.fake.calls(), vec![REFRESH, REFRESH]);

    put();
    swap_in_all(&r, &open(&e), &open(&s), &all).unwrap();
    assert_eq!(names(&e), vec!["app-deps", "app-x", "app-y"]);
    assert_eq!(marker(&e, "app-y"), b"app-y");
    assert_eq!(r.fake.calls().len(), 3, "one refresh for all three");
}

#[test]
fn swap_all_moves_nothing_when_a_name_is_unusable() {
    let tmp = tempfile::tempdir().unwrap();
    let (e, s) = dirs(tmp.path());
    tree(&s, "app-deps", b"new deps");
    tree(&s, "app-x", b"new x");
    let r = Probe::new(&e);
    let all = ["app-deps", "app-x", "app-y"];
    // the last one is not waiting
    assert!(swap_in_all(&r, &open(&e), &open(&s), &all).is_err());
    // the last one's name is a file in the extension directory
    std::fs::write(e.join("app-y"), b"a file").unwrap();
    tree(&s, "app-y", b"new y");
    assert!(swap_in_all(&r, &open(&e), &open(&s), &all).is_err());
    assert_eq!(marker(&s, "app-deps"), b"new deps");
    assert!(!e.join("app-x").exists());
    assert!(r.fake.calls().is_empty(), "{:?}", r.fake.calls());
}
