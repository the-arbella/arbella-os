use super::*;
use crate::runner::{FakeRunner, Output};
use bundle::settings::DeviceIdent;
use std::collections::BTreeMap;
use std::sync::Mutex as StdMutex;
use tokio::sync::watch;

fn t(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn uids(v: &[Candidate]) -> Vec<u32> {
    v.iter().map(|e| e.uid).collect()
}

/// `getent` knows `names`, and nobody else.
fn passwd(names: &[(&str, u32)]) -> FakeRunner {
    let r = FakeRunner::new();
    for (name, uid) in names {
        r.respond(
            &format!("getent passwd -- {uid}"),
            Output::ok(&format!("{name}:x:{uid}:{uid}::/home/{name}:/bin/bash\n")),
        );
    }
    r
}

fn homes_of(names: &[(&str, u32)]) -> Vec<(String, u32)> {
    names.iter().map(|(n, u)| (n.to_string(), *u)).collect()
}

fn away_since(people: &[(u32, u32)]) -> Record {
    Record {
        days: 100,
        date: None,
        people: people.iter().copied().collect(),
    }
}

#[test]
fn only_sso_users_are_candidates() {
    // The kiosk account's home is a tmpfs that its own cleanup looks after
    let names = [
        ("root", 0),
        ("alice", 1001),
        ("guest", 1999),
        ("kiosk-nwea", 1900),
        ("s1@school.ac.th", 10001),
    ];
    let record = away_since(&names.map(|(_, u)| (u, 1)));
    let (c, _) = candidates(&homes_of(&names), &record, &passwd(&names));
    assert_eq!(uids(&c), vec![10001]);
}

#[test]
fn only_people_who_are_away_are_candidates_longest_first() {
    let names = [
        ("a@school.ac.th", 10001),
        ("b@school.ac.th", 10002),
        ("c@school.ac.th", 10003),
        ("d@school.ac.th", 10004),
        ("e@school.ac.th", 10005),
    ];
    // 10004: 31 counted days, which can be 30 real ones. 10005 has no entry
    let record = away_since(&[(10001, 68), (10002, 3), (10003, 3), (10004, 69)]);
    let (c, _) = candidates(&homes_of(&names), &record, &passwd(&names));
    assert_eq!(uids(&c), vec![10002, 10003, 10001]);
}

#[test]
fn thresholds() {
    let total = 100 * GIB;
    assert!(needs_cleanup(15 * GIB - 1, total));
    assert!(!needs_cleanup(15 * GIB, total));
    // 小盘：10 GiB 的下限更大
    assert!(needs_cleanup(10 * GIB - 1, 20 * GIB));
    assert!(!needs_cleanup(10 * GIB, 20 * GIB));
    // 够了：25% 与 15 GiB 中较大的
    assert!(enough(25 * GIB, total));
    assert!(!enough(25 * GIB - 1, total));
    assert!(
        enough(15 * GIB, 40 * GIB),
        "40 GiB disk: 15 GiB is enough (25% would be only 10 GiB)"
    );
    assert!(!enough(15 * GIB - 1, 40 * GIB));
    // 够了之后一定不再需要清理（小盘也不会每小时再删一个）
    for t in [
        20 * GIB,
        40 * GIB,
        48 * GIB,
        64 * GIB,
        100 * GIB,
        1000 * GIB,
    ] {
        for f in (0..=t).step_by((GIB / 4) as usize) {
            assert!(!(enough(f, t) && needs_cleanup(f, t)), "{t} {f}");
        }
    }
    // 不溢出
    assert!(!needs_cleanup(u64::MAX, u64::MAX));
    assert!(enough(u64::MAX, u64::MAX));
}

#[test]
fn the_system_reserve_does_not_make_a_cleanup_start_earlier() {
    // 100 GiB, 15.5 GiB free of which 1 GiB is the system's (crate::disk_reserve): above the 15 GiB line, as without it
    let mut s = rustix::fs::statvfs("/").unwrap();
    s.f_frsize = 4096;
    s.f_blocks = 100 * GIB / 4096;
    s.f_bfree = (15 * GIB + GIB / 2) / 4096;
    s.f_bavail = s.f_bfree - GIB / 4096;
    let (free, total) = free_and_total(&s);
    assert_eq!((free, total), (15 * GIB + GIB / 2, 100 * GIB));
    assert!(!needs_cleanup(free, total));
}

// ---------------------------------------------------------------------------
// 一轮清理（假的文件系统）
// ---------------------------------------------------------------------------

/// 假的 `/home`：`space` 依次给出序列里的值（用完后一直给最后一个）；记下 `trash:<uid>` 与 `empty` 的顺序。
struct FakeFs {
    spaces: StdMutex<Vec<(u64, u64)>>,
    homes: Vec<(String, u32)>,
    events: StdMutex<Vec<String>>,
    /// 挪不走的 uid。
    refuse: BTreeSet<u32>,
    /// 挪走了但没收好的 uid（`to_trash` 回 `Ok(false)`）。
    unsealed: BTreeSet<u32>,
    /// `empty_trash` 依次给出的结果（用完后给默认值）。
    empties: StdMutex<Vec<Removal>>,
}

impl FakeFs {
    fn new(spaces: &[(u64, u64)], uids: &[u32]) -> Arc<FakeFs> {
        Self::build(spaces, uids, &[], vec![])
    }
    fn build(
        spaces: &[(u64, u64)],
        uids: &[u32],
        refuse: &[u32],
        empties: Vec<Removal>,
    ) -> Arc<FakeFs> {
        let homes = uids
            .iter()
            .map(|u| {
                let name = USERS
                    .iter()
                    .find(|(x, _)| x == u)
                    .map(|(_, n)| n.to_string())
                    .unwrap_or_else(|| format!("user{u}"));
                (name, *u)
            })
            .collect();
        Arc::new(FakeFs {
            spaces: StdMutex::new(spaces.to_vec()),
            homes,
            events: Default::default(),
            refuse: refuse.iter().copied().collect(),
            unsealed: Default::default(),
            empties: StdMutex::new(empties),
        })
    }
    fn removed(&self) -> Vec<u32> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| e.strip_prefix("trash:")?.parse().ok())
            .collect()
    }
    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
}

impl HomeFs for FakeFs {
    fn space(&self) -> Result<(u64, u64)> {
        let mut s = self.spaces.lock().unwrap();
        Ok(if s.len() > 1 { s.remove(0) } else { s[0] })
    }
    fn homes(&self) -> Result<Vec<(String, u32)>> {
        Ok(self.homes.clone())
    }
    fn to_trash(&self, _name: &str, uid: u32) -> Result<bool> {
        if self.refuse.contains(&uid) {
            anyhow::bail!("cannot be moved");
        }
        self.events.lock().unwrap().push(format!("trash:{uid}"));
        Ok(!self.unsealed.contains(&uid))
    }
    fn empty_trash(&self) -> Result<Removal> {
        self.events.lock().unwrap().push("empty".into());
        let mut e = self.empties.lock().unwrap();
        Ok(if e.is_empty() {
            Removal::default()
        } else {
            e.remove(0)
        })
    }
}

const LOW: (u64, u64) = (5 * GIB, 100 * GIB);
const PLENTY: (u64, u64) = (30 * GIB, 100 * GIB);
const STILL_LOW: (u64, u64) = (12 * GIB, 100 * GIB);

/// Three school accounts, a local one and root; a@ has been away longest of the three.
const USERS: &[(u32, &str)] = &[
    (0, "root"),
    (1001, "alice"),
    (10001, "a@school.ac.th"),
    (10002, "b@school.ac.th"),
    (10003, "c@school.ac.th"),
];

const ROOT_ONLY: &str = r#"[{"uid":0,"user":"root","linger":false,"state":"active"}]"#;

fn setup() -> (tempfile::TempDir, SysPaths, Arc<FakeRunner>) {
    setup_with(Output::ok(ROOT_ONLY))
}

fn write_policy(paths: &SysPaths, from_bundle: bool) {
    let policy = LoginPolicy {
        from_bundle,
        ..crate::system::login::free_policy()
    };
    std::fs::write(
        paths.var_dir.join("login/policy.json"),
        serde_json::to_vec(&policy).unwrap(),
    )
    .unwrap();
}

fn write_record(paths: &SysPaths, r: &Record) {
    let p = sign_ins::path_in(paths);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, serde_json::to_vec(r).unwrap()).unwrap();
}

fn read_record(paths: &SysPaths) -> Record {
    serde_json::from_slice(&std::fs::read(sign_ins::path_in(paths)).unwrap()).unwrap()
}

fn sign_in(paths: &SysPaths, uid: u32) {
    sign_ins::record(&sign_ins::path_in(paths), &[uid], sign_ins::LOCK_WAIT).unwrap();
}

fn setup_with(loginctl: Output) -> (tempfile::TempDir, SysPaths, Arc<FakeRunner>) {
    let d = tempfile::tempdir().unwrap();
    let paths = SysPaths {
        root: d.path().into(),
        var_dir: d.path().join("var"),
        public_dir: d.path().join("pub"),
        state_dir: d.path().join("state"),
    };
    std::fs::create_dir_all(paths.var_dir.join("login")).unwrap();
    write_policy(&paths, true);
    // Everyone is away, in the order of USERS
    let people = USERS.iter().zip(10..).map(|((u, _), day)| (*u, day));
    write_record(&paths, &away_since(&people.collect::<Vec<_>>()));
    let r = Arc::new(FakeRunner::new());
    for (uid, name) in USERS {
        r.respond(
            &format!("getent passwd -- {uid}"),
            Output::ok(&format!("{name}:x:{uid}:{uid}::/home/{name}:/bin/bash\n")),
        );
    }
    r.respond("loginctl list-users", loginctl);
    (d, paths, r)
}

/// `user-<uid>.slice` 接下来的 `n` 次都回答 inactive（FakeRunner 没设的命令回退出码 0，会被当成 active）。
fn inactive(r: &FakeRunner, uid: u32, n: usize) {
    for _ in 0..n {
        r.respond(
            &format!("systemctl is-active user-{uid}.slice"),
            Output {
                code: 3,
                stdout: "inactive\n".into(),
                stderr: String::new(),
            },
        );
    }
}

fn cx(runner: Arc<FakeRunner>, paths: SysPaths) -> JobCtx {
    JobCtx {
        ident: DeviceIdent {
            serial: None,
            device_id: "d".into(),
        },
        paths,
        runner,
        current: watch::channel(None).1,
        reapply: Default::default(),
        fetch_error: watch::channel(None).1,
        quiet: watch::channel(None).1,
        clients: tokio::sync::watch::channel(Vec::new()).1,
        descriptor: None,
    }
}

/// The item `homes` of one round.
async fn run_job(fs: Arc<dyn HomeFs>, r: Arc<dyn Runner>, paths: SysPaths) -> ItemResult {
    run_items(fs, r, paths).await.remove(0)
}

/// All items of one round; the first is always `homes`.
async fn run_items(fs: Arc<dyn HomeFs>, r: Arc<dyn Runner>, paths: SysPaths) -> Vec<ItemResult> {
    let job = HomeCleanupJob::with_fs(r, fs);
    assert_eq!(job.name(), "homes");
    assert_eq!(job.every(), Duration::from_secs(3600));
    assert_eq!(job.replaces_items(), Some("homes"));
    let out = job.run(&cx(Arc::new(FakeRunner::new()), paths)).await;
    assert_eq!(out[0].item, ITEM);
    out
}

fn items(v: &[ItemResult]) -> Vec<&str> {
    v.iter().map(|i| i.item.as_str()).collect()
}

#[tokio::test]
async fn stops_when_enough_space() {
    let (_d, paths, r) = setup();
    for u in [10001, 10002, 10003] {
        inactive(&r, u, 2);
    }
    let fs = FakeFs::new(&[LOW, PLENTY], &[0, 1001, 10001, 10002, 10003]);
    let res = run_job(fs.clone(), r, paths).await;
    assert_eq!(
        fs.removed(),
        vec![10001],
        "removing the oldest one is enough"
    );
    assert!(res.ok, "{res:?}");
    assert_eq!(res.item, ITEM);
}

/// 复审 I1：先清上一轮留下的回收目录，再把家目录挪进回收目录，然后才删。
#[tokio::test]
async fn trash_first_then_move_then_delete() {
    let (_d, paths, r) = setup();
    inactive(&r, 10001, 2);
    let fs = FakeFs::new(&[LOW, PLENTY], &[10001]);
    let res = run_job(fs.clone(), r.clone(), paths).await;
    assert!(res.ok, "{res:?}");
    assert_eq!(fs.events(), vec!["empty", "trash:10001", "empty"]);
    // Listed once for the record and again right before the move
    let calls = r.calls();
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.starts_with("loginctl list-users"))
            .count(),
        2,
        "{calls:?}"
    );
}

#[tokio::test]
async fn plenty_of_space_removes_nobody() {
    let (_d, paths, r) = setup();
    let fs = FakeFs::new(&[PLENTY], &[10001]);
    let out = run_items(fs.clone(), r.clone(), paths).await;
    assert!(out[0].ok);
    assert_eq!(items(&out), vec!["homes"]);
    assert!(fs.removed().is_empty());
    assert!(!r.calls().iter().any(|c| c.starts_with("getent")));
}

#[tokio::test]
async fn logged_in_users_are_kept_and_shortage_is_reported() {
    // 10002 登录着（loginctl 里有）；10003 没有会话但 slice 还 active（FakeRunner 默认退出码 0）
    let (_d, paths, r) = setup_with(Output::ok(
        r#"[{"uid":10002,"user":"b@school.ac.th","linger":false,"state":"active"},{"uid":10001,"user":"a@school.ac.th","linger":false,"state":"active"}]"#,
    ));
    let fs = FakeFs::new(&[LOW, STILL_LOW], &[0, 1001, 10001, 10002, 10003]);
    let res = run_job(fs.clone(), r.clone(), paths).await;
    assert!(
        fs.removed().is_empty(),
        "signed-in users and active slices are not removed"
    );
    assert!(!res.ok, "still low on space must report failure: {res:?}");
}

#[tokio::test]
async fn rechecks_slice_before_delete() {
    let (_d, paths, r) = setup();
    r.respond(
        "systemctl is-active user-10001.slice",
        Output::ok("active\n"),
    );
    inactive(&r, 10002, 2);
    inactive(&r, 10003, 2);
    let fs = FakeFs::new(&[LOW, PLENTY], &[10001, 10002, 10003]);
    let res = run_job(fs.clone(), r, paths).await;
    assert_eq!(
        fs.removed(),
        vec![10002],
        "a home just put in use is skipped; the next one is removed"
    );
    assert!(res.ok, "{res:?}");
}

/// 删除前再列一次 loginctl：这时出现了就跳过。
#[tokio::test]
async fn rechecks_sessions_before_delete() {
    let (_d, paths, r) = setup();
    r.respond(
        "loginctl list-users",
        Output::ok(r#"[{"uid":10001,"user":"a@school.ac.th"}]"#),
    );
    for u in [10001, 10002] {
        inactive(&r, u, 2);
    }
    let fs = FakeFs::new(&[LOW, PLENTY], &[10001, 10002]);
    run_job(fs.clone(), r, paths).await;
    assert_eq!(fs.removed(), vec![10002]);
}

#[tokio::test]
async fn unknown_slice_state_counts_as_active() {
    let (_d, paths, r) = setup();
    r.respond(
        "systemctl is-active user-10001.slice",
        Output {
            code: 3,
            stdout: "activating\n".into(),
            stderr: String::new(),
        },
    );
    r.respond(
        "systemctl is-active user-10002.slice",
        Output::fail(1, "Failed to connect to bus"),
    );
    let fs = FakeFs::new(&[LOW, PLENTY], &[10001, 10002]);
    run_job(fs.clone(), r, paths).await;
    assert!(fs.removed().is_empty());
}

#[tokio::test]
async fn loginctl_failure_deletes_nothing() {
    let (_d, paths, r) = setup_with(Output::fail(1, "timeout"));
    for u in [10001, 10002, 10003] {
        inactive(&r, u, 2);
    }
    let fs = FakeFs::new(&[LOW, PLENTY], &[10001, 10002, 10003]);
    let res = run_job(fs.clone(), r, paths).await;
    assert!(fs.removed().is_empty());
    assert!(!res.ok);
}

/// 复审 M8：getent 的第 3 列不是这个 uid、或目录名与用户名不同（复审 M3）：都不删。
#[tokio::test]
async fn mismatched_names_are_never_deleted() {
    let (_d, paths, r) = setup();
    let r2 = Arc::new(FakeRunner::new());
    r2.respond(
        "getent passwd -- 10001",
        Output::ok("a@school.ac.th:x:10009:10009::/home/a@school.ac.th:/bin/bash\n"),
    );
    r2.respond(
        "getent passwd -- 10002",
        Output::ok("other@school.ac.th:x:10002:10002::/home/other@school.ac.th:/bin/bash\n"),
    );
    r2.respond("loginctl list-users", Output::ok("[]"));
    for u in [10001, 10002] {
        inactive(&r2, u, 2);
    }
    drop(r);
    let fs = FakeFs::new(&[LOW, PLENTY], &[10001, 10002]);
    let res = run_job(fs.clone(), r2, paths).await;
    assert!(fs.removed().is_empty(), "{res:?}");
}

/// 复审 M8：挪不走的计一个失败、接着处理下一个；只删了一部分的回报出来。
#[tokio::test]
async fn failures_continue_and_are_counted() {
    let (_d, paths, r) = setup();
    for u in [10001, 10002, 10003] {
        inactive(&r, u, 2);
    }
    let partial = Removal {
        removed: 10,
        mounts: 1,
        ..Default::default()
    };
    let fs = FakeFs::build(
        &[LOW, STILL_LOW, PLENTY],
        &[10001, 10002, 10003],
        &[10001],
        vec![Removal::default(), partial],
    );
    let res = run_job(fs.clone(), r, paths).await;
    assert_eq!(fs.removed(), vec![10002, 10003]);
    assert!(!res.ok);
    let d = res.detail.unwrap();
    assert!(d.contains("home directories removed: 2"), "{d}");
    assert!(d.contains("partly removed: 1 (1 mount"), "{d}");
    assert!(d.contains("failed removals: 1"), "{d}");
}

/// 上一轮留下的回收目录删不干净：空间够也回报出来。
#[tokio::test]
async fn leftover_trash_problems_are_reported() {
    let (_d, paths, r) = setup();
    let fs = FakeFs::build(
        &[PLENTY],
        &[10001],
        &[],
        vec![Removal {
            errors: 2,
            ..Default::default()
        }],
    );
    let res = run_job(fs.clone(), r, paths).await;
    assert!(!res.ok);
    assert!(res.detail.unwrap().contains("still cannot be removed: 2"));
}

#[tokio::test]
async fn report_has_no_names() {
    let (_d, paths, r) = setup();
    for u in [10001, 10002, 10003] {
        inactive(&r, u, 2);
    }
    let fs = FakeFs::new(
        &[LOW, STILL_LOW, STILL_LOW, PLENTY],
        &[0, 1001, 10001, 10002, 10003],
    );
    let res = run_job(fs.clone(), r, paths).await;
    assert_eq!(fs.removed(), vec![10001, 10002, 10003]);
    let detail = res.detail.unwrap_or_default();
    assert!(detail.contains('3'), "{detail}");
    for (uid, name) in USERS {
        assert!(!detail.contains(name), "detail contains the name: {detail}");
        assert!(
            !detail.contains(&uid.to_string()) || *uid == 0,
            "detail contains the uid: {detail}"
        );
    }
    assert!(!detail.contains("school"), "{detail}");
}

#[tokio::test]
async fn unreadable_policy_deletes_nothing() {
    for garbage in [None, Some(&b"{not json"[..])] {
        let (_d, paths, r) = setup();
        for u in [10001, 10002, 10003] {
            inactive(&r, u, 2);
        }
        let p = paths.var_dir.join("login/policy.json");
        match garbage {
            None => std::fs::remove_file(&p).unwrap(),
            Some(b) => std::fs::write(&p, b).unwrap(),
        }
        let fs = FakeFs::new(&[LOW, PLENTY], &[10001, 10002, 10003]);
        let res = run_job(fs.clone(), r, paths).await;
        assert!(fs.removed().is_empty());
        assert!(!res.ok);
        assert_eq!(
            res.detail.as_deref(),
            Some("cannot read the login policy; not cleaning up this round")
        );
    }
}

/// 复审 M2：不是设置包写的策略（这台电脑还没有学校）：一个都不删。
#[tokio::test]
async fn seed_policy_deletes_nothing() {
    let (_d, paths, r) = setup();
    write_policy(&paths, false);
    for u in [10001, 10002] {
        inactive(&r, u, 2);
    }
    let fs = FakeFs::new(&[LOW, PLENTY], &[10001, 10002]);
    let res = run_job(fs.clone(), r, paths).await;
    assert!(fs.removed().is_empty());
    assert!(!res.ok);
    let detail = res.detail.unwrap();
    assert!(detail.contains("the computer has no school"), "{detail}");
    assert!(detail.contains("licence"), "{detail}");
}

/// Whoever has no entry counts from now, also in a round with enough space.
#[tokio::test]
async fn an_owner_without_an_entry_counts_from_now() {
    let (_d, paths, r) = setup();
    let fs = FakeFs::new(&[PLENTY], &[10009, 10001]);
    run_job(fs, r.clone(), paths.clone()).await;
    let people = read_record(&paths).people;
    assert_eq!(people.get(&10009), Some(&100));
    assert_eq!(people.get(&10002), None, "their home is gone");
}

/// 复审 M5：登录记录坏了：改名为 .bad、回报一次（下一轮不再报）。
#[tokio::test]
async fn corrupt_record_is_reported_once() {
    let (_d, paths, r) = setup();
    std::fs::write(sign_ins::path_in(&paths), b"not json").unwrap();
    let job = HomeCleanupJob::with_fs(r.clone(), FakeFs::new(&[PLENTY], &[10001]));
    let c = cx(r, paths.clone());
    let first = job.run(&c).await.remove(0);
    assert!(!first.ok);
    assert!(first.detail.unwrap().contains(sign_ins::SIGN_INS_BAD));
    let second = job.run(&c).await.remove(0);
    assert!(second.ok, "{second:?}");
    assert!(paths
        .var_dir
        .join("homes")
        .join(sign_ins::SIGN_INS_BAD)
        .exists());
}

// ---------------------------------------------------------------------------
// 真的文件系统（回收目录与有界的删除）
// ---------------------------------------------------------------------------

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// tempdir 里的 `home/`，里面一个属于本进程的 `me@school.ac.th`（带内容）。
fn real_home() -> (tempfile::TempDir, PathBuf, RealHomeFs) {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("home");
    std::fs::create_dir_all(home.join("me@school.ac.th/docs/sub")).unwrap();
    std::fs::write(home.join("me@school.ac.th/docs/sub/f"), b"x").unwrap();
    std::fs::write(home.join("me@school.ac.th/.bashrc"), b"x").unwrap();
    let fs = RealHomeFs { dir: home.clone() };
    (d, home, fs)
}

fn trash_entries(home: &Path) -> Vec<PathBuf> {
    match std::fs::read_dir(home.join(trash::TRASH)) {
        Ok(rd) => rd.map(|e| e.unwrap().path()).collect(),
        Err(_) => vec![],
    }
}

/// 复审 I1：先原子地挪进回收目录（0700），挪的时候一样东西都不删；`/home/<名字>` 立即不在了。
#[test]
fn rename_happens_before_any_deletion() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, home, fs) = real_home();
    assert_eq!(
        fs.homes().unwrap(),
        vec![("me@school.ac.th".to_string(), me())]
    );
    fs.to_trash("me@school.ac.th", me()).unwrap();
    assert!(!home.join("me@school.ac.th").exists());
    let t = home.join(trash::TRASH);
    assert_eq!(
        std::fs::metadata(&t).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let moved = trash_entries(&home);
    assert_eq!(moved.len(), 1);
    assert_eq!(
        std::fs::metadata(&moved[0]).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(
        moved[0].join("docs/sub/f").exists(),
        "nothing removed while moving"
    );
    assert!(
        fs.homes().unwrap().is_empty(),
        "the trash directory is nobody's home directory"
    );
    // 删
    let r = fs.empty_trash().unwrap();
    assert_eq!(r.left(), 0, "{r:?}");
    assert!(trash_entries(&home).is_empty());
}

/// 复审 I1：中途崩溃只留下回收目录里的东西；下一轮开头删掉它，不论空间够不够。
#[test]
fn crash_mid_delete_leaves_only_trash_and_next_round_cleans_it() {
    let (_d, home, fs) = real_home();
    fs.to_trash("me@school.ac.th", me()).unwrap();
    // 「删到一半」：删掉一部分
    let moved = trash_entries(&home).remove(0);
    std::fs::remove_file(moved.join("docs/sub/f")).unwrap();
    let names: Vec<_> = std::fs::read_dir(&home)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        names,
        vec![std::ffi::OsString::from(trash::TRASH)],
        "only the trash directory is left"
    );
    // 下一轮
    let (_d2, paths, r) = setup();
    let res = cleanup(&fs, r.as_ref(), &paths, &Utc::now, &Default::default());
    assert!(trash_entries(&home).is_empty(), "{res:?}");
}

/// 复审 I2：2000 层深的链也删得干净；显式栈不超过 MAX_DEPTH（同时打开的 fd 有上限）。
#[test]
fn deep_chain_is_removed_with_bounded_depth() {
    use rustix::fs::{mkdirat, openat, Mode, OFlags};
    let (_d, home, fs) = real_home();
    let top = home.join("me@school.ac.th");
    let mut cur = openat(
        rustix::fs::CWD,
        &top,
        OFlags::RDONLY | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .unwrap();
    for _ in 0..2000 {
        mkdirat(&cur, "d", Mode::from_raw_mode(0o755)).unwrap();
        cur = openat(&cur, "d", OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
    }
    rustix::fs::openat(
        &cur,
        "leaf",
        OFlags::CREATE | OFlags::WRONLY,
        Mode::from_raw_mode(0o644),
    )
    .unwrap();
    drop(cur);
    fs.to_trash("me@school.ac.th", me()).unwrap();
    let r = fs.empty_trash().unwrap();
    assert_eq!(r.left(), 0, "{r:?}");
    // 同时打开的目录（每层一个 fd 加一个读目录的流）不超过 32 层，远低于 1024 的默认软上限
    assert!(r.max_depth <= 32, "{r:?}");
    assert!(r.flattened >= 2000 / 32, "{r:?}");
    assert!(r.removed >= 2001, "{r:?}");
    assert!(trash_entries(&home).is_empty());
}

/// 链接只删链接本身；链接指向的东西不动。顶层的链接不算家目录。
#[test]
fn links_are_never_followed() {
    use std::os::unix::fs::symlink;
    let (d, home, fs) = real_home();
    let outside = d.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep"), b"x").unwrap();
    symlink(&outside, home.join("me@school.ac.th/docs/link")).unwrap();
    symlink(&outside, home.join("toplink@school.ac.th")).unwrap();
    assert_eq!(
        fs.homes().unwrap().len(),
        1,
        "a top-level link is not a home directory"
    );
    assert!(fs.to_trash("toplink@school.ac.th", me()).is_err());
    fs.to_trash("me@school.ac.th", me()).unwrap();
    assert_eq!(fs.empty_trash().unwrap().left(), 0);
    assert!(
        outside.join("keep").exists(),
        "the link target is untouched"
    );
    assert!(home.join("toplink@school.ac.th").exists());
}

/// 属主不是这个 uid 的不挪。
#[test]
fn other_owner_is_refused() {
    let (_d, home, fs) = real_home();
    assert!(fs.to_trash("me@school.ac.th", me() + 1).is_err());
    assert!(home.join("me@school.ac.th/docs/sub/f").exists());
}

/// 复审 I2：单个项出错跳过、计数，别的照删；那个目录留在回收目录里。
#[test]
fn errors_are_skipped_and_counted() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, home, fs) = real_home();
    let locked = home.join("me@school.ac.th/locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::write(locked.join("x"), b"x").unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    fs.to_trash("me@school.ac.th", me()).unwrap();
    let moved = trash_entries(&home).remove(0);
    let r = fs.empty_trash().unwrap();
    let root = rustix::process::geteuid().is_root();
    if !root {
        assert!(r.errors >= 1, "{r:?}");
        assert!(!moved.join("docs").exists(), "the others are still removed");
        assert!(!moved.join(".bashrc").exists());
        std::fs::set_permissions(moved.join("locked"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        // 下一轮删干净
        assert_eq!(fs.empty_trash().unwrap().left(), 0);
    }
    assert!(trash_entries(&home).is_empty());
}

/// 复审 M1：跨了挂载（这里假装 `/home` 在别的设备上）的目录整棵留着、不进去删，计为挂载。
#[test]
fn other_mounts_are_left_alone() {
    let (_d, home, fs) = real_home();
    fs.to_trash("me@school.ac.th", me()).unwrap();
    let h = safefs::open_abs_dir(&home, false).unwrap();
    let t = trash::open_trash(&h, false).unwrap().unwrap();
    let r = trash::empty_trash(&t, &trash::Boundary::foreign_for_test(&h));
    assert_eq!(r.mounts, 1, "{r:?}");
    assert_eq!(r.removed, 0);
    let moved = trash_entries(&home).remove(0);
    assert!(moved.join("docs/sub/f").exists());
}

/// 回收目录不可信（不是 0700、是链接）：拒绝，什么都不动。
#[test]
fn untrusted_trash_is_refused() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let (d, home, fs) = real_home();
    let t = home.join(trash::TRASH);
    std::fs::create_dir(&t).unwrap();
    std::fs::set_permissions(&t, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(t.join("x"), b"x").unwrap();
    assert!(fs.empty_trash().is_err());
    assert!(fs.to_trash("me@school.ac.th", me()).is_err());
    assert!(t.join("x").exists());
    assert!(home.join("me@school.ac.th").exists());
    std::fs::remove_dir_all(&t).unwrap();
    symlink(d.path(), &t).unwrap();
    assert!(fs.empty_trash().is_err());
    assert!(fs.to_trash("me@school.ac.th", me()).is_err());
    assert!(home.join("me@school.ac.th").exists());
}

// ---------------------------------------------------------------------------
// 修复轮 2（复审 N1–N3）
// ---------------------------------------------------------------------------

/// Takes a step of the test's when a command that starts with `at` runs, then answers like `inner`.
struct During<F> {
    inner: Arc<FakeRunner>,
    at: &'static str,
    step: F,
}

impl<F: Fn() + Send + Sync> Runner for During<F> {
    fn run(&self, cmd: &Cmd) -> Result<Output> {
        if cmd.line().starts_with(self.at) {
            (self.step)();
        }
        self.inner.run(cmd)
    }
}

/// `pam-session` has started: neither loginctl nor the slice shows the person yet. The slice of 10001 is the last thing
/// looked at before the lock.
#[tokio::test]
async fn a_sign_in_after_the_last_look_is_seen_under_the_lock() {
    for by_marker in [false, true] {
        let (_d, paths, r) = setup();
        for u in [10001, 10002] {
            inactive(&r, u, 1);
        }
        let p = paths.clone();
        let during = During {
            inner: r,
            at: "systemctl is-active user-10001.slice",
            step: move || match by_marker {
                true => crate::login_queue::put(&p.root, 10001).unwrap(),
                false => sign_in(&p, 10001),
            },
        };
        let fs = FakeFs::new(&[LOW, PLENTY], &[10001, 10002]);
        run_job(fs.clone(), Arc::new(during), paths).await;
        assert_eq!(fs.removed(), vec![10002], "by_marker: {by_marker}");
    }
}

#[tokio::test]
async fn an_unreadable_login_queue_removes_nobody() {
    let (_d, paths, r) = setup();
    inactive(&r, 10001, 1);
    std::fs::create_dir_all(paths.root.join("run/arbella-os")).unwrap();
    std::fs::write(paths.root.join("run/arbella-os/login-queue"), b"").unwrap();
    let fs = FakeFs::new(&[LOW, PLENTY], &[10001]);
    run_job(fs.clone(), r, paths).await;
    assert!(fs.removed().is_empty());
}

/// The school's policy goes while the first home is being removed: the second one stays.
#[tokio::test]
async fn a_round_stops_when_the_policy_of_the_school_goes() {
    let (_d, paths, r) = setup();
    for u in [10001, 10002] {
        inactive(&r, u, 1);
    }
    let p = paths.clone();
    let during = During {
        inner: r,
        at: "systemctl is-active user-10002.slice",
        step: move || write_policy(&p, false),
    };
    let fs = FakeFs::new(&[LOW, STILL_LOW], &[10001, 10002]);
    let out = run_items(fs.clone(), Arc::new(during), paths).await;
    assert_eq!(fs.removed(), vec![10001]);
    assert_eq!(items(&out), vec!["homes"], "{out:?}");
    assert!(!out[0].ok);
}

/// A laptop that is on for less than an hour at a time: the first round comes before the network, and with it the time.
#[tokio::test]
async fn without_the_time_the_next_round_comes_soon() {
    let (_d, paths, r) = setup();
    r.respond("timedatectl show", Output::ok("no\n"));
    r.respond("timedatectl show", Output::ok("yes\n"));
    let job = HomeCleanupJob::with_fs(r, FakeFs::new(&[PLENTY], &[10001]));
    let cx = cx(Arc::new(FakeRunner::new()), paths.clone());
    job.run(&cx).await;
    assert_eq!(read_record(&paths).days, 100);
    assert_eq!(job.every(), Duration::from_secs(300));
    job.run(&cx).await;
    assert_eq!(read_record(&paths).days, 101);
    assert_eq!(job.every(), Duration::from_secs(3600));
}

/// The rule (owner, 2026-12-30): whoever signed in in the last 30 days keeps their files, however low the disk is.
#[tokio::test]
async fn nobody_goes_within_thirty_days() {
    let (_d, paths, r) = setup();
    write_record(&paths, &away_since(&[(10001, 69), (10002, 68)]));
    for u in [10001, 10002] {
        inactive(&r, u, 1);
    }
    let fs = FakeFs::new(&[LOW, LOW], &[10001, 10002]);
    run_job(fs.clone(), r, paths).await;
    assert_eq!(fs.removed(), vec![10002]);
}

#[tokio::test]
async fn a_round_counts_the_day_and_renews_whoever_is_signed_in() {
    let (_d, paths, r) = setup_with(Output::ok(
        r#"[{"uid":10002,"user":"b@school.ac.th","linger":false,"state":"active"},{"uid":10005,"user":"x","linger":false,"state":"active"}]"#,
    ));
    r.respond("timedatectl show", Output::ok("yes\n"));
    let fs = FakeFs::new(&[PLENTY], &[10001, 10002]);
    let out = cleanup(
        fs.as_ref(),
        r.as_ref(),
        &paths,
        &|| t("2026-12-30T10:00:00Z"),
        &Default::default(),
    );
    assert!(out[0].ok, "{out:?}");
    assert_eq!(
        read_record(&paths),
        Record {
            days: 101,
            date: Some("2026-12-30".parse().unwrap()),
            // 10005 has neither a home nor an entry
            people: BTreeMap::from([(10001, 12), (10002, 101)]),
        }
    );
}

/// The school has stopped the cleanup, or its policy cannot be read: no day is counted, nobody gets an entry, and
/// whoever is signed in stays on record. Else somebody signed in all the while would be days away at the next count.
#[tokio::test]
async fn a_stopped_round_only_renews_whoever_is_signed_in() {
    const B_AND_X: &str = r#"[{"uid":10002,"user":"b@school.ac.th","linger":false,"state":"active"},{"uid":10005,"user":"x","linger":false,"state":"active"}]"#;
    for readable in [true, false] {
        for space in [LOW, PLENTY] {
            let (_d, paths, r) = setup_with(Output::ok(B_AND_X));
            write_policy(&paths, false);
            if !readable {
                std::fs::remove_file(paths.var_dir.join("login/policy.json")).unwrap();
            }
            r.respond("timedatectl show", Output::ok("yes\n"));
            inactive(&r, 10001, 1);
            let mut want = read_record(&paths);
            want.people.insert(10002, want.days);
            let fs = FakeFs::new(&[space], &[10001, 10002, 10009]);
            let out = run_items(fs.clone(), r, paths.clone()).await;
            assert_eq!(read_record(&paths), want);
            assert!(fs.removed().is_empty());
            assert_eq!(out[0].ok, space == PLENTY, "{out:?}");
        }
    }
}

/// Days on which nobody is removed for these reasons are not counted either: the first round afterwards would remove
/// everyone at once.
#[tokio::test]
async fn without_a_policy_or_the_sessions_the_record_is_left_alone() {
    for policy in [false, true] {
        for space in [LOW, PLENTY] {
            let sessions = if policy {
                Output::fail(1, "timeout")
            } else {
                // Somebody without an entry
                Output::ok(r#"[{"uid":1500,"user":"x","linger":false,"state":"active"}]"#)
            };
            let (_d, paths, r) = setup_with(sessions);
            write_policy(&paths, policy);
            r.respond("timedatectl show", Output::ok("yes\n"));
            inactive(&r, 10001, 1);
            let before = std::fs::read(sign_ins::path_in(&paths)).unwrap();
            let fs = FakeFs::new(&[space], &[10001, 10009]);
            let out = run_items(fs.clone(), r, paths.clone()).await;
            assert_eq!(std::fs::read(sign_ins::path_in(&paths)).unwrap(), before);
            assert!(fs.removed().is_empty());
            assert_eq!(items(&out), vec!["homes"]);
            assert_eq!(out[0].ok, space == PLENTY, "{out:?}");
        }
    }
}

#[tokio::test]
async fn a_record_that_cannot_be_used_is_reported_and_removes_nobody() {
    for space in [LOW, PLENTY] {
        let (_d, paths, r) = setup();
        inactive(&r, 10001, 1);
        let dir = paths.var_dir.join("homes");
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, b"").unwrap();
        let fs = FakeFs::new(&[space], &[10001]);
        let out = run_items(fs.clone(), r, paths).await;
        assert!(fs.removed().is_empty());
        assert_eq!(items(&out), vec!["homes"]);
        assert!(!out[0].ok);
        let d = out[0].detail.as_ref().unwrap();
        assert!(d.contains("sign-in record cannot be"), "{d}");
    }
}

#[tokio::test]
async fn a_disk_full_of_recent_files_is_its_own_item() {
    let (_d, paths, r) = setup();
    write_record(&paths, &away_since(&[(10001, 100), (10002, 12)]));
    inactive(&r, 10002, 1);
    let fs = FakeFs::new(&[LOW, STILL_LOW], &[10001, 10002]);
    let out = run_items(fs.clone(), r.clone(), paths.clone()).await;
    assert_eq!(fs.removed(), vec![10002]);
    assert_eq!(items(&out), vec!["homes", "homes:full"]);
    assert!(!out[1].ok);
    let d = out[1].detail.as_ref().unwrap();
    assert!(!d.contains("1000") && !d.contains('@'), "{d}");
    // Gone as soon as there is space
    let out = run_items(FakeFs::new(&[PLENTY], &[10001]), r, paths).await;
    assert_eq!(items(&out), vec!["homes"]);
}

/// Then it is not true that nobody's files may be removed, or not known.
#[tokio::test]
async fn a_round_with_errors_does_not_say_full() {
    let left = Removal {
        errors: 1,
        ..Default::default()
    };
    for (refuse, empties) in [
        (vec![10001], vec![]),
        (vec![], vec![Removal::default(), left]),
        (vec![], vec![left, left]),
    ] {
        let (_d, paths, r) = setup();
        inactive(&r, 10001, 1);
        let fs = FakeFs::build(&[LOW], &[10001], &refuse, empties);
        let out = run_items(fs, r, paths).await;
        assert_eq!(items(&out), vec!["homes"], "{out:?}");
        assert!(!out[0].ok);
    }
    // The sessions cannot be listed any more right before the move
    let (_d, paths, r) = setup();
    r.respond("loginctl list-users", Output::fail(1, "timeout"));
    let out = run_items(FakeFs::new(&[LOW], &[10001]), r, paths).await;
    assert_eq!(items(&out), vec!["homes"], "{out:?}");
    // Whose home it is, whether they are here, whether they are signing in
    for unknown in ["getent", "systemctl", "queue"] {
        let (_d, paths, r) = setup();
        let r2 = FakeRunner::new();
        r2.respond("loginctl list-users", Output::ok(ROOT_ONLY));
        match unknown {
            "getent" => r2.respond("getent passwd -- 10001", Output::fail(1, "timeout")),
            _ => r2.respond(
                "getent passwd -- 10001",
                r.run(&Cmd::new("getent", &["passwd", "--", "10001"]))
                    .unwrap(),
            ),
        }
        match unknown {
            "systemctl" => r2.respond(
                "systemctl is-active user-10001.slice",
                Output::fail(1, "Failed to connect to bus"),
            ),
            _ => inactive(&r2, 10001, 1),
        }
        if unknown == "queue" {
            std::fs::create_dir_all(paths.root.join("run/arbella-os")).unwrap();
            std::fs::write(paths.root.join("run/arbella-os/login-queue"), b"").unwrap();
        }
        let fs = FakeFs::new(&[LOW], &[10001]);
        let out = run_items(fs.clone(), Arc::new(r2), paths).await;
        assert!(fs.removed().is_empty());
        assert_eq!(items(&out), vec!["homes"], "{unknown}: {out:?}");
    }
}

/// 复审 N2：上一轮留下、删不掉的那一处，不算到之后每个家目录头上。
#[tokio::test]
async fn stale_leftover_is_not_recounted_per_home() {
    let (_d, paths, r) = setup();
    for u in [10001, 10002] {
        inactive(&r, u, 2);
    }
    let stale = Removal {
        mounts: 1,
        ..Default::default()
    };
    let fs = FakeFs::build(
        &[LOW, STILL_LOW, PLENTY],
        &[10001, 10002],
        &[],
        vec![stale, stale, stale],
    );
    let res = run_job(fs.clone(), r, paths).await;
    assert_eq!(fs.removed(), vec![10001, 10002]);
    let d = res.detail.unwrap();
    assert!(!d.contains("partly removed"), "{d}");
    assert!(d.contains("still cannot be removed: 1"), "{d}");
}

/// 复审 N3：挪走了但没收好：照样删、算空间、看够不够（不去动下一个人），记一个错误。
#[tokio::test]
async fn moved_but_unsealed_still_counts_and_stops() {
    let (_d, paths, r) = setup();
    for u in [10001, 10002] {
        inactive(&r, u, 2);
    }
    let fs = Arc::new(FakeFs {
        unsealed: BTreeSet::from([10001]),
        ..Arc::into_inner(FakeFs::new(&[LOW, PLENTY], &[10001, 10002])).unwrap()
    });
    let res = run_job(fs.clone(), r, paths).await;
    assert_eq!(
        fs.removed(),
        vec![10001],
        "stops once there is enough; the next one is untouched"
    );
    assert_eq!(fs.events(), vec!["empty", "trash:10001", "empty"]);
    let d = res.detail.unwrap();
    assert!(d.contains("home directories removed: 1"), "{d}");
    assert!(d.contains("failed removals: 1"), "{d}");
}

/// 复审 N1：取走登录队列的那一步返回时，登录记录已经在盘上（主循环之后才叫醒后台任务）。
#[test]
fn drain_and_record_writes_before_returning() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let q = d.path().join("queue");
    std::fs::create_dir(&q).unwrap();
    std::fs::set_permissions(&q, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(q.join("10001"), b"").unwrap();
    let p = d.path().join("var/homes/sign-ins.json");
    std::fs::create_dir_all(d.path().join("var")).unwrap();
    assert_eq!(drain_and_record(&q, &p), vec![10001]);
    let r: Record = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    assert_eq!(r.people, BTreeMap::from([(10001, 0)]));
    assert!(std::fs::read_dir(&q).unwrap().next().is_none());
}

fn queue_with(d: &Path, uids: &[u32]) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let q = d.join("run/arbella-os/login-queue");
    std::fs::create_dir_all(&q).unwrap();
    std::fs::set_permissions(&q, std::fs::Permissions::from_mode(0o700)).unwrap();
    for u in uids {
        std::fs::write(q.join(u.to_string()), b"").unwrap();
    }
    q
}

/// 复审 R1：记录写进去的时候记号还在（清理那一轮先看队列再看记录：两处之一一定看得到刚登录的人）；写完才删记号。
#[test]
fn record_is_written_before_the_queue_marker_goes() {
    let (_d, paths, _r) = setup();
    let q = queue_with(&paths.root, &[10001]);
    let uids = crate::login_queue::drain_with(&q, |uids| {
        assert_eq!(uids, &[10001]);
        assert!(
            queued(&paths).unwrap().contains(&10001),
            "the marker is still there while the record is written"
        );
        sign_in(&paths, uids[0]);
        assert!(
            queued(&paths).unwrap().contains(&10001),
            "after the record is written and before the marker is removed: both are visible"
        );
        true
    });
    assert_eq!(uids, vec![10001]);
    assert!(
        queued(&paths).unwrap().is_empty(),
        "the marker is removed after writing"
    );
    assert_eq!(read_record(&paths).people.get(&10001), Some(&100));
}

/// 复审 R1：记录写不进去时队列里的记号留着（这个人仍算正在用），uid 照样交给登录脚本。
#[test]
fn failed_record_keeps_the_queue_marker() {
    let (_d, paths, _r) = setup();
    let q = queue_with(&paths.root, &[10001]);
    // homes/ 是个普通文件：记录写不进去
    let bad_var = paths.root.join("badvar");
    std::fs::create_dir_all(&bad_var).unwrap();
    std::fs::write(bad_var.join("homes"), b"x").unwrap();
    let p = bad_var.join("homes/sign-ins.json");
    assert_eq!(drain_and_record(&q, &p), vec![10001]);
    assert!(
        queued(&paths).unwrap().contains(&10001),
        "the marker is kept"
    );
    // 第二次（例如下次叫醒）写得进去：这回删掉
    let good = sign_ins::path_in(&paths);
    assert_eq!(drain_and_record(&q, &good), vec![10001]);
    assert!(queued(&paths).unwrap().is_empty());
}

/// `to_trash_entry` moves a file, a directory and a symlink alike (the link itself, never its target), seals the
/// moved directory and file to 0700, and leaves a hard-linked file's permissions alone (the other link is still the
/// student's).
#[test]
fn to_trash_entry_moves_file_dir_and_link() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let (d, home, _fs) = real_home();
    let me_dir = home.join("me@school.ac.th");
    let outside = d.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep"), b"k").unwrap();
    std::fs::set_permissions(outside.join("keep"), std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(me_dir.join(".profile"), b"p").unwrap();
    std::fs::create_dir_all(me_dir.join(".mozilla/x")).unwrap();
    symlink(outside.join("keep"), me_dir.join(".link")).unwrap();
    std::fs::write(me_dir.join("shared"), b"s").unwrap();
    std::fs::set_permissions(
        me_dir.join("shared"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    std::fs::hard_link(me_dir.join("shared"), me_dir.join(".hard")).unwrap();

    let root = crate::safefs::open_dir(&home, Path::new(""), false).unwrap();
    let dir = crate::safefs::open_child_dir(&root, "me@school.ac.th")
        .unwrap()
        .unwrap();
    let t = trash::open_trash(&root, true).unwrap().unwrap();
    assert!(trash::to_trash_entry(&dir, &t, ".profile").unwrap());
    assert!(trash::to_trash_entry(&dir, &t, ".mozilla").unwrap());
    assert!(trash::to_trash_entry(&dir, &t, ".link").unwrap());
    assert!(
        !trash::to_trash_entry(&dir, &t, ".hard").unwrap(),
        "a hard-linked file is moved but not sealed"
    );
    for n in [".profile", ".mozilla", ".link", ".hard"] {
        assert!(std::fs::symlink_metadata(me_dir.join(n)).is_err(), "{n}");
    }
    assert_eq!(trash_entries(&home).len(), 4);
    for p in trash_entries(&home) {
        let m = std::fs::symlink_metadata(&p).unwrap();
        if m.is_dir() || (m.is_file() && m.len() == 1 && std::fs::read(&p).unwrap() == b"p") {
            assert_eq!(m.permissions().mode() & 0o777, 0o700);
        }
    }
    assert_eq!(std::fs::read(outside.join("keep")).unwrap(), b"k");
    let keep_mode = std::fs::metadata(outside.join("keep"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(keep_mode & 0o777, 0o644, "the link target is untouched");
    let shared = std::fs::metadata(me_dir.join("shared"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(
        shared & 0o777,
        0o644,
        "the other hard link keeps its permissions"
    );
    // Missing and malformed names are errors; nothing else moves.
    assert!(trash::to_trash_entry(&dir, &t, ".gone").is_err());
    for bad in ["", ".", "..", "a/b"] {
        assert!(trash::to_trash_entry(&dir, &t, bad).is_err(), "{bad:?}");
    }
    assert!(me_dir.join("shared").exists());
}
