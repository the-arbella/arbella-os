//! Applying settings: the system-level changes sit behind [`Applier`] (`system::SystemApplier`); this module holds
//! what does not depend on the system: the context every step reads, loading the accepted settings, and placing the
//! package's files and downloads at their destinations.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;

use anyhow::{anyhow, bail, ensure, Context, Result};
use bundle::settings::{device_effective, DeviceIdent, DeviceView, FileEntry, Settings};
use bundle::{Descriptor, ItemResult};
use sha2::{Digest, Sha256};

use crate::deb_apps::build::statvfs_free;
use crate::safefs;

/// Which apply: at boot before GDM (`apply-local`) only the fast steps run; the resident `run` runs all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Boot,
    /// The fast steps, ahead of a full round, when the user layer on disk is not the school's: someone may be waiting
    /// to sign in. Downloads nothing, as at boot; the computer has been up, so nothing is cleaned up after a power cut.
    Quick,
    Full,
}

/// Everything a step reads of a joined computer.
pub struct ApplyContext<'a> {
    /// The accepted settings, whole: the user layer reads `user_defaults` and `user_group` from it.
    pub settings: &'a Settings,
    /// What this computer gets: `device_effective(settings, ident.serial, ident.device_id)`.
    pub device: &'a DeviceView,
    /// The platform descriptor of the image (issuer and client id for the broker drop-in).
    pub descriptor: &'a Descriptor,
    /// This computer's serial number and device id.
    pub ident: &'a DeviceIdent,
    /// The unpacked current package (`<state_dir>/current`): `files/` and `scripts/` live below.
    pub bundle_dir: &'a Path,
    pub phase: Phase,
    /// The apply task got a newer request: the applier looks at it between steps and stops when it is set (the task
    /// starts over from the first step).
    pub superseded: &'a AtomicBool,
    /// The exam quiet started during this round: the applier stops between steps as for `superseded`, and the worker
    /// applies the same (or a newer) request again once the quiet ends.
    pub quiet: &'a AtomicBool,
}

pub trait Applier: Send + Sync {
    fn apply(&self, ctx: &ApplyContext) -> Vec<ItemResult>;

    /// A free computer (not joined, no settings): the agent calls this instead of [`Applier::apply`].
    fn apply_free(&self, _descriptor: &Descriptor, _phase: Phase) -> Vec<ItemResult> {
        vec![]
    }
}

/// Settings of a package, read for this computer.
#[derive(Debug, Clone, PartialEq)]
pub struct Loaded {
    pub settings: Settings,
    pub device: DeviceView,
}

/// Reads the settings of an unpacked package (`manifest.toml` text and the member paths of the archive) and works out
/// what `ident` gets of them.
pub fn load_settings(
    contents: &bundle::Contents,
    ident: &DeviceIdent,
) -> Result<Loaded, bundle::BundleError> {
    let names: BTreeSet<String> = contents.files.keys().cloned().collect();
    let settings = bundle::settings::parse(&contents.manifest_text, &names)?;
    let device = device_effective(&settings, ident.serial.as_deref(), &ident.device_id);
    Ok(Loaded { settings, device })
}

/// Reads the image's platform descriptor, `bundle::DESCRIPTOR_PATH` below `root` (the system root; a temporary
/// directory in tests).
pub fn load_descriptor(root: &Path) -> Result<Descriptor> {
    let path = root.join(bundle::DESCRIPTOR_PATH.trim_start_matches('/'));
    let text = fs::read_to_string(&path)
        .with_context(|| format!("cannot read the platform descriptor {}", path.display()))?;
    Descriptor::parse(&text, crate::luks::image_is_lab(root)).map_err(|e| anyhow!("{e}"))
}

/// For tests: records the calls of each kind.
#[derive(Default)]
pub struct RecordingApplier {
    /// Per `apply`: the device group's id.
    pub calls: Mutex<Vec<Option<String>>>,
    pub phases: Mutex<Vec<Phase>>,
    pub free: Mutex<Vec<Phase>>,
}

impl RecordingApplier {
    pub fn calls(&self) -> Vec<Option<String>> {
        self.calls.lock().expect("lock is not poisoned").clone()
    }

    /// The phase of each `apply`, one to one with `calls()`.
    pub fn phases(&self) -> Vec<Phase> {
        self.phases.lock().expect("lock is not poisoned").clone()
    }

    /// The phase of each `apply_free`.
    pub fn free_calls(&self) -> Vec<Phase> {
        self.free.lock().expect("lock is not poisoned").clone()
    }
}

impl Applier for RecordingApplier {
    fn apply(&self, ctx: &ApplyContext) -> Vec<ItemResult> {
        self.calls
            .lock()
            .expect("lock is not poisoned")
            .push(ctx.device.group.clone());
        self.phases
            .lock()
            .expect("lock is not poisoned")
            .push(ctx.phase);
        vec![]
    }

    fn apply_free(&self, _descriptor: &Descriptor, phase: Phase) -> Vec<ItemResult> {
        self.free.lock().expect("lock is not poisoned").push(phase);
        vec![]
    }
}

/// The system layer changes nothing (tests and development).
pub struct NullApplier;

impl Applier for NullApplier {
    fn apply(&self, _ctx: &ApplyContext) -> Vec<ItemResult> {
        vec![]
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// 经目录 fd 算 `dir/name` 的 sha256。不存在为 `None`；是符号链接或不是普通文件报错。
pub(crate) fn sha256_at(dir: &OwnedFd, name: &str) -> Result<Option<String>> {
    let Some(mut f) = safefs::open_file_at(dir, name)? else {
        return Ok(None);
    };
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match f.read(&mut buf).with_context(|| format!("read {name}"))? {
            0 => return Ok(Some(hex(&h.finalize()))),
            n => h.update(&buf[..n]),
        }
    }
}

pub(crate) fn is_not_found(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Downloads into a file of the target's folder that has no name (`/etc/skel` is copied into new homes at any time) and
/// names it once the sha256 matches.
/// 父目录在拿到成功的响应之后才打开（不存在就建）。
async fn download(
    http: &reqwest::Client,
    url: &str,
    root: &Path,
    parent: &Path,
    name: &str,
    want: &str,
    free: &(dyn Fn(&Path) -> Result<u64> + Sync),
) -> Result<()> {
    let mut resp = http
        .get(url)
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("download request failed")?
        .error_for_status()
        .map_err(reqwest::Error::without_url)
        .context("download refused by the server")?;
    let dir = safefs::open_dir(root, parent, true)?;
    // Root could write on into the space kept for the system (crate::disk_reserve). The length is asked first, so that a file
    // that is too large is not downloaded again at every apply; without one the bytes are counted
    let mut left = free(root)?;
    let fits = |bytes: u64, left: u64| {
        ensure!(bytes <= left, "not enough free disk space for the download");
        Ok(())
    };
    fits(resp.content_length().unwrap_or(0), left)?;
    let mut tmp = safefs::Unnamed::create(&dir, name, 0o644)?;
    let mut h = Sha256::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)
        .context("download interrupted")?
    {
        fits(chunk.len() as u64, left)?;
        left -= chunk.len() as u64;
        h.update(&chunk);
        tmp.file.write_all(&chunk)?;
    }
    let got = hex(&h.finalize());
    if got != want {
        bail!("sha256 mismatch: expected {want}, got {got}");
    }
    tmp.commit()
}

pub(crate) fn result(item: String, r: Result<()>) -> ItemResult {
    match r {
        Ok(()) => ItemResult {
            item,
            ok: true,
            detail: None,
        },
        Err(e) => ItemResult {
            item,
            ok: false,
            detail: Some(format!("{e:#}")),
        },
    }
}

/// Path → the sha256 of what the settings want there. A `src` that is not in the package has none (its copy fails).
pub fn wanted(files: &[FileEntry], bundle_dir: &Path) -> BTreeMap<String, String> {
    let sha = |f: &FileEntry| match &f.src {
        Some(name) => fs::read(bundle_dir.join(name)).map(|b| sha256_hex(&b)).ok(),
        None => f.sha256.clone(),
    };
    files
        .iter()
        .map(|f| (f.dest.clone(), sha(f).unwrap_or_default()))
        .collect()
}

/// Copies the files that come with the package to their places (items `file:<dest>`): what already matches stays, and
/// every write goes through [`safefs`] (no link is followed, a temporary file is renamed).
pub fn copy_files(files: &[FileEntry], bundle_dir: &Path, root: &Path) -> Vec<ItemResult> {
    let copy = |name: &str, dest: &str| -> Result<()> {
        let bytes =
            fs::read(bundle_dir.join(name)).map_err(|_| anyhow!("{name} is not in the bundle"))?;
        let (parent, base) = safefs::split_abs(dest)?;
        let dir = safefs::open_dir(root, &parent, true)?;
        // Untouched only when content, mode (0644) and owner all match; a loosened mode is taken back.
        safefs::write_at(&dir, &base, &bytes, 0o644)?;
        Ok(())
    };
    files
        .iter()
        .filter_map(|f| {
            let name = f.src.as_ref()?;
            Some(result(format!("file:{}", f.dest), copy(name, &f.dest)))
        })
        .collect()
}

/// The item of the download of `dest`.
pub fn download_item(dest: &str) -> String {
    format!("download:{dest}")
}

/// Whether the download `f` is in its place already. An error (a link on the way) before any request is sent.
pub fn is_there(f: &FileEntry, root: &Path) -> Result<bool> {
    let (parent, name) = safefs::split_abs(&f.dest)?;
    match safefs::open_dir(root, &parent, false) {
        Ok(dir) => {
            safefs::remove_tmp(&dir, &name)?;
            Ok(f.sha256.is_some() && sha256_at(&dir, &name)? == f.sha256)
        }
        Err(e) if is_not_found(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Downloads `f` to its place.
pub async fn fetch_file(f: &FileEntry, root: &Path, http: &reqwest::Client) -> Result<()> {
    fetch_within(f, root, http, &statvfs_free).await
}

/// [`fetch_file`] with another view of the free space (tests).
async fn fetch_within(
    f: &FileEntry,
    root: &Path,
    http: &reqwest::Client,
    free: &(dyn Fn(&Path) -> Result<u64> + Sync),
) -> Result<()> {
    let (Some(url), Some(sha256)) = (&f.url, &f.sha256) else {
        // `settings::parse` refuses an entry with neither a `src` nor a `url` and a `sha256`.
        bail!("the entry has neither a src nor a url with a sha256");
    };
    let (parent, name) = safefs::split_abs(&f.dest)?;
    download(http, url, root, &parent, &name, sha256, free).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::placed::Placed;
    use std::os::unix::fs::MetadataExt;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// The file part of a round, as the worker does it, without its interruptions.
    async fn place(
        files: &[FileEntry],
        bundle: &Path,
        root: &Path,
        placed: &mut Placed,
        http: &reqwest::Client,
    ) -> Vec<ItemResult> {
        place_with(files, bundle, root, placed, http, &statvfs_free).await
    }

    async fn place_with(
        files: &[FileEntry],
        bundle: &Path,
        root: &Path,
        placed: &mut Placed,
        http: &reqwest::Client,
        free: &(dyn Fn(&Path) -> Result<u64> + Sync),
    ) -> Vec<ItemResult> {
        let wanted = wanted(files, bundle);
        crate::placed::clear(root, placed, Some("school"), &wanted);
        placed.expect("school", &wanted);
        let mut out = copy_files(files, bundle, root);
        for f in files.iter().filter(|f| f.src.is_none()) {
            let r = match is_there(f, root) {
                Ok(false) => fetch_within(f, root, http, free).await,
                r => r.map(|_| ()),
            };
            out.push(result(download_item(&f.dest), r));
        }
        for r in out.iter().filter(|r| r.ok) {
            placed.done(r.item.split_once(':').unwrap().1, "school");
        }
        out
    }

    /// What is in its place, by the record.
    fn done(p: &Placed) -> Vec<&str> {
        let there = p.files.iter().filter(|(_, e)| e.sha256.is_some());
        there.map(|(d, _)| d.as_str()).collect()
    }

    /// A `files` list: `files` are `(src, dest)`, `downloads` are `(url, sha256, dest)`; the files come first, as
    /// the tests expect their results in that order. Built directly: the settings parser takes only https
    /// addresses, and the downloads here go to a local mock server.
    fn config(files: &[(&str, &str)], downloads: &[(&str, &str, &str)]) -> Vec<FileEntry> {
        let mut out: Vec<FileEntry> = files
            .iter()
            .map(|(src, dest)| FileEntry {
                dest: (*dest).into(),
                src: Some((*src).into()),
                url: None,
                sha256: None,
            })
            .collect();
        out.extend(downloads.iter().map(|(url, sha, dest)| FileEntry {
            dest: (*dest).into(),
            src: None,
            url: Some((*url).into()),
            sha256: Some((*sha).into()),
        }));
        out
    }

    fn bundle_with(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        for (p, b) in files {
            let path = d.path().join(p);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b).unwrap();
        }
        d
    }

    #[tokio::test]
    async fn place_skips_matching_file() {
        let bundle = bundle_with(&[("files/a.txt", b"hello")]);
        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join("etc/arbella-os/a.txt");
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(&dest, b"hello").unwrap();
        fs::set_permissions(&dest, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        let ino = fs::metadata(&dest).unwrap().ino();

        let g = config(&[("files/a.txt", "/etc/arbella-os/a.txt")], &[]);
        let mut st = Placed::default();
        let r = place(
            &g,
            bundle.path(),
            root.path(),
            &mut st,
            &reqwest::Client::new(),
        )
        .await;
        assert_eq!(r.len(), 1);
        assert!(r[0].ok, "{r:?}");
        assert_eq!(
            fs::metadata(&dest).unwrap().ino(),
            ino,
            "内容一致时不应重写"
        );
        assert_eq!(
            st.files["/etc/arbella-os/a.txt"].sha256,
            Some(sha256_hex(b"hello"))
        );

        // 内容不同则替换，且不留临时文件。
        fs::write(&dest, b"old").unwrap();
        let r = place(
            &g,
            bundle.path(),
            root.path(),
            &mut st,
            &reqwest::Client::new(),
        )
        .await;
        assert!(r[0].ok);
        assert_eq!(fs::read(&dest).unwrap(), b"hello");
        assert!(!dest.with_file_name(".a.txt.os-tmp").exists());
    }

    #[tokio::test]
    async fn place_removes_dropped_paths() {
        let bundle = bundle_with(&[("files/a.txt", b"a"), ("files/b.txt", b"b")]);
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("unrelated"), b"x").unwrap();
        let http = reqwest::Client::new();
        let mut st = Placed::default();

        let g1 = config(
            &[("files/a.txt", "/opt/a.txt"), ("files/b.txt", "/opt/b.txt")],
            &[],
        );
        let r = place(&g1, bundle.path(), root.path(), &mut st, &http).await;
        assert!(r.iter().all(|r| r.ok), "{r:?}");
        assert!(root.path().join("opt/b.txt").exists());

        let g2 = config(&[("files/a.txt", "/opt/a.txt")], &[]);
        let r = place(&g2, bundle.path(), root.path(), &mut st, &http).await;
        assert!(r.iter().all(|r| r.ok), "{r:?}");
        assert!(root.path().join("opt/a.txt").exists());
        assert!(!root.path().join("opt/b.txt").exists());
        assert!(root.path().join("unrelated").exists());
        assert_eq!(done(&st), ["/opt/a.txt"]);
    }

    #[tokio::test]
    async fn download_rejects_wrong_sha256() {
        let srv = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"evil".to_vec()))
            .mount(&srv)
            .await;
        let bundle = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let http = reqwest::Client::new();
        let mut st = Placed::default();

        let url = format!("{}/a.deb", srv.uri());
        let g = config(&[], &[(&url, &sha256_hex(b"good"), "/opt/a.deb")]);
        let r = place(&g, bundle.path(), root.path(), &mut st, &http).await;
        assert_eq!(r.len(), 1);
        assert!(!r[0].ok);
        assert!(r[0].detail.as_deref().unwrap().contains("sha256"), "{r:?}");
        assert!(!root.path().join("opt/a.deb").exists());
        assert!(!root.path().join("opt/.a.deb.os-tmp").exists());
        assert!(done(&st).is_empty());

        // 内容对得上就落盘。
        let g = config(&[], &[(&url, &sha256_hex(b"evil"), "/opt/a.deb")]);
        let r = place(&g, bundle.path(), root.path(), &mut st, &http).await;
        assert!(r[0].ok, "{r:?}");
        assert_eq!(fs::read(root.path().join("opt/a.deb")).unwrap(), b"evil");
        // 已经一致：不再下载。
        place(&g, bundle.path(), root.path(), &mut st, &http).await;
        assert_eq!(srv.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn place_refuses_symlinked_destinations() {
        let bundle = bundle_with(&[("files/a.txt", b"new")]);
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("a.txt"), b"keep").unwrap();
        fs::write(outside.path().join("victim"), b"keep").unwrap();
        // 父目录是链接：/opt → outside
        std::os::unix::fs::symlink(outside.path(), root.path().join("opt")).unwrap();
        // 最后一级是链接：/etc/x → outside/victim
        fs::create_dir_all(root.path().join("etc")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("victim"), root.path().join("etc/x"))
            .unwrap();
        let http = reqwest::Client::new();
        let mut st = Placed::default();
        let g = config(
            &[("files/a.txt", "/opt/a.txt"), ("files/a.txt", "/etc/x")],
            &[("http://127.0.0.1:9/never", &sha256_hex(b"z"), "/opt/dl.bin")],
        );
        let r = place(&g, bundle.path(), root.path(), &mut st, &http).await;
        assert_eq!(r.len(), 3);
        for item in &r {
            assert!(!item.ok, "{item:?}");
            assert!(
                item.detail.as_deref().unwrap().contains("symlink"),
                "{item:?}"
            );
        }
        assert_eq!(fs::read(outside.path().join("a.txt")).unwrap(), b"keep");
        assert_eq!(fs::read(outside.path().join("victim")).unwrap(), b"keep");
        assert!(!outside.path().join("dl.bin").exists());
        assert!(fs::symlink_metadata(root.path().join("etc/x"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(done(&st).is_empty());
    }

    /// `/etc/skel` is copied into a new home at any moment: a download shows no name there before it is complete, also
    /// not next to an older version of the file.
    #[tokio::test]
    async fn an_unfinished_download_has_no_name() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for older in [false, true] {
            let srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/big.bin", srv.local_addr().unwrap());
            let (half, at_half) = tokio::sync::oneshot::channel();
            let (go, wait) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let (mut c, _) = srv.accept().await.unwrap();
                let _ = c.read(&mut [0; 4096]).await.unwrap();
                let head = b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\n1234";
                c.write_all(head).await.unwrap();
                half.send(()).unwrap();
                wait.await.unwrap();
                c.write_all(b"5678").await.unwrap();
            });
            let root = tempfile::tempdir().unwrap();
            let skel = root.path().join("etc/skel");
            fs::create_dir_all(&skel).unwrap();
            if older {
                fs::write(skel.join("big.bin"), b"older").unwrap();
                fs::write(skel.join(".big.bin.os-tmp"), b"left by a power cut").unwrap();
            }
            let names = || {
                let d = fs::read_dir(&skel).unwrap();
                let mut n: Vec<_> = d.map(|e| e.unwrap().file_name()).collect();
                n.sort();
                n
            };
            let g = config(
                &[],
                &[(&url, &sha256_hex(b"12345678"), "/etc/skel/big.bin")],
            );
            assert!(!is_there(&g[0], root.path()).unwrap());
            let before = names();
            assert_eq!(before.len(), usize::from(older), "{before:?}");
            let http = reqwest::Client::new();
            let get = fetch_file(&g[0], root.path(), &http);
            let look = async {
                at_half.await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                assert_eq!(names(), before);
                go.send(()).unwrap();
            };
            let (r, ()) = tokio::join!(get, look);
            r.unwrap();
            assert_eq!(names(), ["big.bin"]);
            assert_eq!(fs::read(skel.join("big.bin")).unwrap(), b"12345678");
        }
    }

    /// Root could write on into the space kept for the system (crate::disk_reserve).
    #[tokio::test]
    async fn a_download_stays_within_the_space_people_have() {
        let srv = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"12345678".to_vec()))
            .mount(&srv)
            .await;
        let bundle = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let url = format!("{}/big.bin", srv.uri());
        let g = config(&[], &[(&url, &sha256_hex(b"12345678"), "/opt/big.bin")]);
        for (space, ok) in [(7, false), (8, true)] {
            let r = place_with(
                &g,
                bundle.path(),
                root.path(),
                &mut Placed::default(),
                &reqwest::Client::new(),
                &move |_| Ok(space),
            )
            .await;
            assert_eq!(r[0].ok, ok, "{space}: {r:?}");
            if !ok {
                let detail = r[0].detail.as_deref().unwrap();
                assert!(detail.contains("not enough free disk space"), "{detail}");
                let left: Vec<_> = fs::read_dir(root.path().join("opt")).unwrap().collect();
                assert!(left.is_empty(), "{left:?}");
            }
        }
    }

    #[tokio::test]
    async fn download_errors_do_not_carry_url() {
        let srv = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&srv)
            .await;
        let bundle = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let url = format!("{}/a.deb?token=s3cret", srv.uri());
        let g = config(&[], &[(&url, &sha256_hex(b"x"), "/opt/a.deb")]);
        let r = place(
            &g,
            bundle.path(),
            root.path(),
            &mut Placed::default(),
            &reqwest::Client::new(),
        )
        .await;
        assert!(!r[0].ok);
        let detail = r[0].detail.as_deref().unwrap();
        assert!(
            !detail.contains("s3cret") && !detail.contains("127.0.0.1"),
            "{detail}"
        );

        // 连不上的情况也一样。
        let g = config(
            &[],
            &[(
                "http://127.0.0.1:9/x?token=s3cret",
                &sha256_hex(b"x"),
                "/opt/b.deb",
            )],
        );
        let r = place(
            &g,
            bundle.path(),
            root.path(),
            &mut Placed::default(),
            &reqwest::Client::new(),
        )
        .await;
        assert!(!r[0].ok);
        assert!(!r[0].detail.as_deref().unwrap().contains("s3cret"), "{r:?}");
    }

    #[tokio::test]
    async fn place_restores_mode_and_failed_download_creates_no_dir() {
        use std::os::unix::fs::PermissionsExt;
        let bundle = bundle_with(&[("files/a.txt", b"hello")]);
        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join("etc/a.txt");
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(&dest, b"hello").unwrap();
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o666)).unwrap();
        let g = config(
            &[("files/a.txt", "/etc/a.txt")],
            &[("http://127.0.0.1:9/x", &sha256_hex(b"x"), "/srv/new/x.bin")],
        );
        let r = place(
            &g,
            bundle.path(),
            root.path(),
            &mut Placed::default(),
            &reqwest::Client::new(),
        )
        .await;
        assert!(r[0].ok, "{r:?}");
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o7777,
            0o644,
            "内容一致但权限被放宽：收回 0644"
        );
        assert!(!r[1].ok, "{r:?}");
        assert!(!root.path().join("srv").exists(), "下载失败不留空目录");
    }
}
