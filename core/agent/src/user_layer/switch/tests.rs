use super::*;
use crate::apply::Phase;
use crate::runner::FakeRunner;
use crate::system::tests::{paths, tmp_root};
use crate::system::{Env, SysState};
use crate::testutil::Fixture;
use crate::user_layer::render::{read_index, Index, DCONF_DB_DIR};
use crate::user_layer::{config_dir_name, read_active, FACTS_DIR};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

const ADMIN: &str = "it@school.ac.th";
const STUDENT: &str = "s1@school.ac.th";
const TEACHER: &str = "t9@school.ac.th";
const OTHER_SCHOOL: &str = "00000000-0000-4000-8000-00000000000b";
const LOCAL_UID: u32 = 1500;

/// The groups added to [`render::tests::EXAMPLE`] here: classroom teachers by the facts, and the guest.
const MORE_GROUPS: &str = r#"
[[user_group]]
id = "classroom"
name = "Classroom teachers"
match = { class_role = ["teacher", "assistant"] }
preset = "full"
home = "keep"

[[user_group]]
id = "guests"
name = "Guests"
match = { guest = true }
chrome_policy = { URLBlocklist = ["*"] }
"#;

/// The settings of these tests: the views `defaults`, `g:teacher` (the person [`ADMIN`]), `g:classroom` (by facts) and `g:guests`.
pub(crate) fn fixture() -> Fixture {
    Fixture::new(&format!("{}{MORE_GROUPS}", render::tests::EXAMPLE))
}

/// A system root (with the exec-block stub and targets) where the `user-layer` step rendered [`fixture`] (its four
/// views and neutral) and, nobody being signed in, switched neutral in; with a stand-in compiled database for each
/// view (the step's `dconf update` is a fake here), neutral's switched in again.
pub(crate) fn rendered() -> (tempfile::TempDir, SysPaths, Index) {
    let root = tmp_root();
    crate::system::exec_block::tests::put_image(root.path());
    let p = render_with(root.path(), &fixture());
    crate::school::test_join(&p.state_dir, root.path(), crate::testutil::SCHOOL_ID, ADMIN);
    for person in [STUDENT, TEACHER] {
        select(&p, crate::testutil::SCHOOL_ID, Some(person));
    }
    let index = read_index(&p.var_dir).unwrap();
    for d in index
        .views
        .values()
        .map(|r| r.dir.clone())
        .chain([NEUTRAL_DIR.to_string()])
    {
        let db = render::compiled_db(&p.root, &p.var_dir, &d);
        fs::write(&db, format!("db of {d}")).unwrap();
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
    }
    switch_to(&p.root, &p.public_dir, &p.var_dir, &index.neutral, None).unwrap();
    (root, p, index)
}

/// Selects a joined school, as the sign-in of `person` or, without one, from the menu.
pub(crate) fn select(p: &SysPaths, school: &str, person: Option<&str>) {
    let lock = crate::school::lock(&p.state_dir, Duration::from_secs(1)).unwrap();
    assert!(crate::school::select(&lock, &p.root, school, person).unwrap());
}

/// Runs the `user-layer` step with the settings of `fx`.
fn render_with(root: &Path, fx: &Fixture) -> SysPaths {
    let bundle = tempfile::tempdir().unwrap();
    let ctx = fx.ctx_in(bundle.path(), Phase::Full);
    let p = paths(root);
    let r = render::tests::CompileRunner::default();
    let mut sys = SysState::default();
    let mut env = Env {
        paths: &p,
        runner: &r,
        sys: &mut sys,
    };
    let out = (render::step().run)(&ctx, &mut env);
    assert!(out.iter().all(|i| i.ok), "{out:?}");
    p
}

/// The login policy of a joined computer with [`fixture`]'s settings.
pub(crate) fn policy() -> LoginPolicy {
    let fx = fixture();
    let p = login::policy_from_settings(&fx.device);
    assert!(p.user_layer);
    p
}

/// The config dir of the view with key `key`.
fn dir_of(key: &str) -> String {
    config_dir_name(key)
}

fn managed(p: &SysPaths) -> PathBuf {
    p.root
        .join(chrome_policy::POLICY_DIR)
        .join(chrome_policy::POLICY_FILE)
}

fn chrome_of(p: &SysPaths, d: &str) -> PathBuf {
    p.var_dir.join(STATE_SUB).join(d).join(CHROME_FILE)
}

fn session_db(p: &SysPaths) -> PathBuf {
    p.root.join(DCONF_DB_DIR).join(SESSION_DB)
}

fn link(p: &SysPaths) -> Option<String> {
    fs::read_link(p.public_dir.join(SESSION_LINK))
        .ok()
        .map(|t| t.to_string_lossy().into_owned())
}

fn mode(path: PathBuf) -> u32 {
    fs::metadata(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .permissions()
        .mode()
        & 0o7777
}

fn rendered_of(index: &Index, id: &str) -> Rendered {
    index.views[id].clone()
}

/// What a session that got `d` sees through the switched files.
pub(crate) fn assert_switched_to(p: &SysPaths, d: &str) {
    assert_eq!(
        fs::read(managed(p)).unwrap(),
        fs::read(chrome_of(p, d)).unwrap(),
        "Chrome policy of {d}"
    );
    assert_eq!(
        fs::read_to_string(session_db(p)).unwrap(),
        format!("db of {d}")
    );
    assert_eq!(mode(session_db(p)), 0o644);
    assert_eq!(
        fs::read_to_string(p.root.join("etc/dconf/profile/user")).unwrap(),
        "user-db:user\nsystem-db:os-session\nsystem-db:arbella-os\n"
    );
    assert_eq!(link(p).as_deref(), Some(format!("user-layer/{d}").as_str()));
    assert_eq!(mode(p.public_dir.join("user-layer").join(d)), 0o755);
    // The session mode the image reads is reached through the link; neutral is nobody's session
    assert!(p.public_dir.join("session/session-mode").is_file());
    if d == NEUTRAL_DIR {
        assert_eq!(session_uid(p), None);
    }
    // No temporary file or staging copy is left behind
    assert!(!p.root.join(DCONF_DB_DIR).join(SESSION_DB_TMP).exists());
    assert!(!p.public_dir.join(SESSION_LINK_TMP).exists());
    assert!(!p
        .root
        .join(POLICIES_DIR)
        .join(STAGING_SUB)
        .join(format!("{d}.json"))
        .exists());
}

/// The uid published next to the session's mode (R23).
pub(crate) fn session_uid(p: &SysPaths) -> Option<String> {
    fs::read_to_string(p.public_dir.join("session/uid")).ok()
}

fn facts_file(p: &SysPaths, user: &str, body: &str) -> PathBuf {
    let dir = p.root.join(FACTS_DIR);
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let f = dir.join(format!("{user}.json"));
    fs::write(&f, body).unwrap();
    f
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A teacher's facts, in the shape the broker's patch 0007 writes.
fn teacher_facts(user: &str) -> String {
    format!(
        r#"{{"version":1,"user":"{user}","granted_at":{},"facts":{{"sub":"s-1","org":"0193a0c2-0000-7000-8000-0000000000aa","org_role":"student","org_nodes":[],"classes":[{{"id":"0193a0c2-0000-7000-8000-0000000000c1","role":"teacher"}}],"age_band":"18+"}}}}"#,
        now_secs()
    )
}

fn open(p: &SysPaths, pol: &LoginPolicy, user: &str, uid: u32) -> OpenOutcome {
    on_open(p, pol, user, uid, times(SystemTime::now()))
}

fn times(entered: SystemTime) -> OpenTimes<'static> {
    OpenTimes {
        entered,
        lock_wait: LOCK_WAIT,
        wanted: &|| true,
    }
}

/// An open at the time `at`.
fn open_at(p: &SysPaths, user: &str, uid: u32, at: SystemTime) -> OpenOutcome {
    on_open_at(p, &policy(), user, uid, times(at), &|| at)
}

fn switched(user_config: &str, out: &OpenOutcome) {
    match out {
        OpenOutcome::Switched {
            user_config: got, ..
        } => assert_eq!(got, user_config, "{out:?}"),
        other => panic!("not switched: {other:?}"),
    }
}

/// All files of the tree under `dir` (paths relative to it), symlinks included.
fn tree(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let path = e.path();
            out.push(path.strip_prefix(dir).unwrap().display().to_string());
            if e.file_type().unwrap().is_dir() {
                todo.push(path);
            }
        }
    }
    out.sort();
    out
}

#[test]
fn switch_renames_all_three_in_order() {
    let (_root, p, index) = rendered();
    let teacher = rendered_of(&index, "g:teacher");
    let primary = rendered_of(&index, "defaults");
    switch_to(&p.root, &p.public_dir, &p.var_dir, &index.neutral, None).unwrap();
    assert_switched_to(&p, NEUTRAL_DIR);
    switch_to(
        &p.root,
        &p.public_dir,
        &p.var_dir,
        &teacher,
        Some(LOCAL_UID),
    )
    .unwrap();
    assert_switched_to(&p, &teacher.dir);
    assert_eq!(session_uid(&p).as_deref(), Some("1500\n"));
    assert_eq!(mode(p.public_dir.join("session/uid")), 0o644);
    // A neutral switch never leaves a uid there, even when one is passed
    switch_to(
        &p.root,
        &p.public_dir,
        &p.var_dir,
        &index.neutral,
        Some(LOCAL_UID),
    )
    .unwrap();
    assert_switched_to(&p, NEUTRAL_DIR);
    switch_to(
        &p.root,
        &p.public_dir,
        &p.var_dir,
        &teacher,
        Some(LOCAL_UID),
    )
    .unwrap();
    // Moving on closes the previous config's directory again; neutral stays open
    switch_to(
        &p.root,
        &p.public_dir,
        &p.var_dir,
        &primary,
        Some(LOCAL_UID),
    )
    .unwrap();
    assert_switched_to(&p, &primary.dir);
    assert_eq!(
        mode(p.public_dir.join("user-layer").join(&teacher.dir)),
        0o700
    );
    switch_to(&p.root, &p.public_dir, &p.var_dir, &index.neutral, None).unwrap();
    assert_eq!(
        mode(p.public_dir.join("user-layer").join(&primary.dir)),
        0o700
    );
    assert_eq!(
        mode(p.public_dir.join("user-layer").join(NEUTRAL_DIR)),
        0o755
    );

    // Order: Chrome policy, then dconf, then the link. Without teacher's database only the Chrome move happens.
    fs::remove_file(render::compiled_db(&p.root, &p.var_dir, &teacher.dir)).unwrap();
    let e = switch_to(
        &p.root,
        &p.public_dir,
        &p.var_dir,
        &teacher,
        Some(LOCAL_UID),
    )
    .unwrap_err();
    assert!(format!("{e:#}").contains("dconf"), "{e:#}");
    assert_eq!(
        fs::read(managed(&p)).unwrap(),
        fs::read(chrome_of(&p, &teacher.dir)).unwrap()
    );
    assert_eq!(fs::read_to_string(session_db(&p)).unwrap(), "db of neutral");
    assert_eq!(link(&p).as_deref(), Some("user-layer/neutral"));
    // Without primary's Chrome policy nothing moves at all
    let before = fs::read(managed(&p)).unwrap();
    fs::remove_file(chrome_of(&p, &primary.dir)).unwrap();
    let e = switch_to(
        &p.root,
        &p.public_dir,
        &p.var_dir,
        &primary,
        Some(LOCAL_UID),
    )
    .unwrap_err();
    assert!(format!("{e:#}").contains("Chrome"), "{e:#}");
    assert_eq!(fs::read(managed(&p)).unwrap(), before);
    assert_eq!(fs::read_to_string(session_db(&p)).unwrap(), "db of neutral");
    assert_eq!(link(&p).as_deref(), Some("user-layer/neutral"));
    // A name that is not a config directory is refused before anything is touched
    let bad = Rendered {
        dir: "../etc".into(),
        ..index.neutral.clone()
    };
    assert!(switch_to(&p.root, &p.public_dir, &p.var_dir, &bad, None).is_err());
    assert_eq!(fs::read(managed(&p)).unwrap(), before);
    // `switch_to` takes no runner: the switch spawns no command by construction.
}

#[test]
fn a_school_admin_gets_the_admin_group() {
    let (_root, p, index) = rendered();
    let out = open(&p, &policy(), ADMIN, LOCAL_UID);
    switched("g:teacher", &out);
    assert_switched_to(&p, &dir_of("g:teacher"));
    assert_eq!(session_uid(&p).as_deref(), Some("1500\n"));
    let a = read_active(&p.root).unwrap();
    assert_eq!(a.uid, LOCAL_UID);
    assert_eq!(a.user, ADMIN);
    assert_eq!(a.user_config, "g:teacher");
    assert_eq!(a.dir, dir_of("g:teacher"));
    assert_eq!(a.caps, index.views["g:teacher"].caps);
    assert_eq!(a.state, ActiveState::Open);
    assert!(!a.seen);
    assert!(a.opened_at + 60 > now_secs());
    assert_eq!(mode(p.root.join(RUN_DIR).join(ACTIVE_FILE)), 0o600);
    assert_eq!(mode(p.root.join(RUN_DIR)), 0o700);
    if let OpenOutcome::Switched { home, .. } = out {
        assert_eq!(home, index.views["g:teacher"].home);
    }
    // the name is compared ignoring case
    fs::remove_file(p.root.join(RUN_DIR).join(ACTIVE_FILE)).unwrap();
    switched(
        "g:teacher",
        &open(&p, &policy(), "IT@School.ac.th", LOCAL_UID),
    );
}

#[test]
fn person_of_is_a_guest_or_a_named_person() {
    let pol = policy();
    let facts = None;
    assert_eq!(
        person_of(&pol, "guest", facts.clone()),
        Person {
            guest: true,
            login_name: None,
            facts: None
        }
    );
    let p = person_of(&pol, STUDENT, facts);
    assert_eq!(
        (p.guest, p.login_name.as_deref(), p.facts),
        (false, Some(STUDENT), None)
    );
}

#[test]
fn a_person_without_facts_gets_the_defaults() {
    let (_root, p, _) = rendered();
    let out = open(&p, &policy(), STUDENT, 20000);
    switched("defaults", &out);
    assert_switched_to(&p, &dir_of("defaults"));
}

/// Owner ruling (design §5): missing facts only disable the fact conditions; the admin condition still applies.
#[test]
fn an_admin_without_facts_gets_the_admin_group() {
    let (_root, p, _) = rendered();
    switched("g:teacher", &open(&p, &policy(), ADMIN, 20000));
}

#[test]
fn facts_match_fact_groups_and_are_consumed() {
    let (_root, p, _) = rendered();
    let f = facts_file(&p, STUDENT, &teacher_facts(STUDENT));
    switched("g:classroom", &open(&p, &policy(), STUDENT, 20000));
    assert!(!f.exists());
}

#[test]
fn stale_or_error_facts_give_the_defaults() {
    let (_root, p, _) = rendered();
    let pol = policy();
    let old = teacher_facts(STUDENT).replace(
        &format!("\"granted_at\":{}", now_secs()),
        &format!("\"granted_at\":{}", now_secs() - 600),
    );
    for body in [
        old,
        format!(
            r#"{{"version":1,"user":"{STUDENT}","granted_at":{},"error":"userinfo failed"}}"#,
            now_secs()
        ),
    ] {
        fs::remove_file(p.root.join(RUN_DIR).join(ACTIVE_FILE)).ok();
        let f = facts_file(&p, STUDENT, &body);
        switched("defaults", &open(&p, &pol, STUDENT, 20000));
        assert!(!f.exists());
    }
}

/// A view that cannot be switched in refuses the sign-in (no fallback), back on neutral.
#[test]
fn a_broken_view_refuses() {
    let (_root, p, _) = rendered();
    // A login before left the teacher view in place
    switch_to(
        &p.root,
        &p.public_dir,
        &p.var_dir,
        &read_index(&p.var_dir).unwrap().views["g:teacher"],
        Some(2000),
    )
    .unwrap();
    fs::remove_file(chrome_of(&p, &dir_of("g:teacher"))).unwrap();
    assert_eq!(
        open(&p, &policy(), ADMIN, 20000),
        OpenOutcome::Refused(Refusal::Unavailable)
    );
    assert!(read_active(&p.root).is_none());
    // R12: back to neutral, never the half-switched or the previous view
    assert_switched_to(&p, NEUTRAL_DIR);
    // the defaults view broken too: a person of no group is refused as well
    fs::remove_file(render::compiled_db(
        &p.root,
        &p.var_dir,
        &dir_of("defaults"),
    ))
    .unwrap();
    assert_eq!(
        open(&p, &policy(), STUDENT, 20000),
        OpenOutcome::Refused(Refusal::Unavailable)
    );
    assert_switched_to(&p, NEUTRAL_DIR);
}

#[test]
fn a_missing_index_refuses() {
    let (_root, p, _) = rendered();
    fs::remove_file(p.var_dir.join(STATE_SUB).join(render::INDEX_FILE)).unwrap();
    assert_eq!(
        open(&p, &policy(), STUDENT, 20000),
        OpenOutcome::Refused(Refusal::NotReady)
    );
    assert!(read_active(&p.root).is_none());
    assert_eq!(link(&p).as_deref(), Some("user-layer/neutral"));
}

/// The index kept from the last school, and then a new school joined: nobody gets a view of the last one, not even with
/// a session of theirs already open.
#[test]
fn another_schools_index_is_no_index() {
    let (root, p, _) = rendered();
    switched("defaults", &open(&p, &policy(), STUDENT, 20000));
    crate::school::test_join(
        &p.state_dir,
        root.path(),
        "00000000-0000-4000-8000-00000000000b",
        "a@b.example",
    );
    assert_eq!(
        open(&p, &policy(), STUDENT, 20000),
        OpenOutcome::Refused(Refusal::NotReady)
    );
    fs::remove_file(p.root.join(RUN_DIR).join(ACTIVE_FILE)).unwrap();
    for (user, uid) in [(STUDENT, 20000), ("itadmin", LOCAL_UID), ("guest", 1999)] {
        assert_eq!(
            open(&p, &policy(), user, uid),
            OpenOutcome::Refused(Refusal::NotReady)
        );
        assert!(read_active(&p.root).is_none());
    }
    assert_switched_to(&p, NEUTRAL_DIR);
}

/// The selected school's views are not those of a member of another school, whatever was selected or removed between
/// their join and this moment. Someone without a school of their own takes the computer as it is.
#[test]
fn a_school_account_gets_no_other_schools_view() {
    let (root, p, _) = rendered();
    crate::school::test_join(&p.state_dir, root.path(), OTHER_SCHOOL, STUDENT);
    select(&p, crate::testutil::SCHOOL_ID, None);
    assert_eq!(
        open(&p, &policy(), STUDENT, 20000),
        OpenOutcome::Refused(Refusal::NotReady)
    );
    assert!(read_active(&p.root).is_none());
    assert_switched_to(&p, NEUTRAL_DIR);
    switched("defaults", &open(&p, &policy(), "itadmin", LOCAL_UID));
}

/// Removes the school through `r`; whether it was removed.
fn remove_school(p: &SysPaths, r: &dyn Runner) -> bool {
    let key = crate::school::school_key(crate::testutil::SCHOOL_ID);
    crate::school_cmd::remove(p, &key, r).is_ok()
}

fn with_home(p: &SysPaths) -> PathBuf {
    let home = p.root.join("home").join(STUDENT);
    fs::create_dir_all(&home).unwrap();
    home
}

/// logind's answer, and right after it the student's session opens.
struct OpensAfterLogind<'a>(&'a SysPaths, FakeRunner);

impl Runner for OpensAfterLogind<'_> {
    fn run(&self, cmd: &crate::runner::Cmd) -> Result<crate::runner::Output> {
        let out = self.1.run(cmd);
        if cmd.program == "loginctl" && read_active(&self.0.root).is_none() {
            switched("defaults", &open(self.0, &policy(), STUDENT, 20000));
        }
        out
    }
}

/// The session opens between the two questions of a removal, logind's and the marker's: the school and the home stay.
#[test]
fn a_session_opened_after_logind_answered_keeps_its_school() {
    let (_root, p, _) = rendered();
    let home = with_home(&p);
    assert!(!remove_school(&p, &OpensAfterLogind(&p, FakeRunner::new())));
    assert!(home.exists());
    assert!(crate::school::load(&p.state_dir)
        .unwrap()
        .selected()
        .is_some());
}

/// A sign-in that has passed its join and the removal of its school at the same moment: one of them is refused, and a
/// session that opened has its school. The home stays either way.
#[test]
fn a_sign_in_and_the_removal_of_its_school_never_both_succeed() {
    for i in 0..40u64 {
        let (_root, p, _) = rendered();
        let home = with_home(&p);
        let start = std::sync::Barrier::new(2);
        let (opened, removed) = std::thread::scope(|s| {
            let sign_in = s.spawn(|| {
                start.wait();
                std::thread::sleep(Duration::from_micros(50 * i));
                matches!(
                    open(&p, &policy(), STUDENT, 20000),
                    OpenOutcome::Switched { .. }
                )
            });
            start.wait();
            let removed = remove_school(&p, &FakeRunner::new());
            (sign_in.join().unwrap(), removed)
        });
        assert_ne!(opened, removed, "round {i}");
        assert!(home.exists(), "round {i}");
        let school = crate::school::load(&p.state_dir).unwrap();
        assert_eq!(school.selected().is_some(), opened, "round {i}");
        assert_eq!(read_active(&p.root).is_some(), opened, "round {i}");
    }
}

/// The sign-in ends while it waits for the lock: it finds out before it switches anything in, and leaves no marker that
/// would keep the next person out.
#[test]
fn a_sign_in_cancelled_at_the_lock_opens_nothing() {
    let (_root, p, _) = rendered();
    // still wanted until the lock is taken, cancelled by then
    let t = OpenTimes {
        wanted: &|| lock_active(&p.root, Duration::ZERO).is_ok(),
        ..times(SystemTime::now())
    };
    for (user, uid) in [(STUDENT, 20000), ("guest", 1999)] {
        assert_eq!(on_open(&p, &policy(), user, uid, t), OpenOutcome::Cancelled);
        assert!(read_active(&p.root).is_none());
        assert_switched_to(&p, NEUTRAL_DIR);
    }
}

/// The guest's own view cannot be switched in: refused. The neutral config is not the school's guest view: it holds none
/// of its web filter.
#[test]
fn a_guest_whose_view_is_broken_is_refused() {
    let (_root, p, _) = rendered();
    fs::remove_file(chrome_of(&p, &dir_of("g:guests"))).unwrap();
    assert_eq!(
        open(&p, &policy(), "guest", 1999),
        OpenOutcome::Refused(Refusal::Unavailable)
    );
    assert!(read_active(&p.root).is_none());
    assert_switched_to(&p, NEUTRAL_DIR);
}

/// No index of the selected school: the guest is refused like everyone else.
#[test]
fn a_guest_without_an_index_is_refused() {
    let (_root, p, _) = rendered();
    fs::remove_file(p.var_dir.join(STATE_SUB).join(render::INDEX_FILE)).unwrap();
    assert_eq!(
        open(&p, &policy(), "guest", 1999),
        OpenOutcome::Refused(Refusal::NotReady)
    );
    assert!(read_active(&p.root).is_none());
    assert_switched_to(&p, NEUTRAL_DIR);
}

/// The facts were handed over when the sign-in began: a join and a wait longer than their age limit do not lose them.
#[test]
fn facts_age_from_the_start_of_the_sign_in() {
    let (_root, p, _) = rendered();
    let user = TEACHER;
    facts_file(&p, user, &teacher_facts(user));
    let entered = SystemTime::now();
    let opened = entered + crate::user_layer::FACTS_MAX_AGE * 2;
    switched(
        "g:classroom",
        &on_open_at(&p, &policy(), user, 20000, times(entered), &|| opened),
    );
    // the grace of the agent's watch starts when the session opens, not when the sign-in began
    assert_eq!(
        read_active(&p.root).unwrap().opened_at,
        opened.duration_since(UNIX_EPOCH).unwrap().as_secs()
    );
}

#[test]
fn other_uid_active_refuses() {
    let (_root, p, index) = rendered();
    let other = Active {
        uid: 2000,
        user: "bob".into(),
        user_config: "g:teacher".into(),
        dir: dir_of("g:teacher"),
        caps: index.views["g:teacher"].caps.clone(),
        state: ActiveState::Open,
        opened_at: 1,
        seen: true,
        held: false,
    };
    write_active(&p.root, &other).unwrap();
    assert_eq!(
        open(&p, &policy(), STUDENT, 20000),
        OpenOutcome::Refused(Refusal::Busy)
    );
    // Nothing of the other session was touched
    assert_eq!(read_active(&p.root).unwrap(), other);
    assert_switched_to(&p, NEUTRAL_DIR);
    // The same person again (a second session while theirs is open) keeps the first session's config: nothing is
    // resolved or switched again under the first session
    assert_eq!(
        open(&p, &policy(), "bob", 2000),
        OpenOutcome::Switched {
            user_config: "g:teacher".into(),
            home: index.views["g:teacher"].home,
        }
    );
    // ... and restarts the grace of the agent's watch
    let again = read_active(&p.root).unwrap();
    assert!(again.opened_at > 1, "{again:?}");
    assert_eq!(
        again,
        Active {
            opened_at: again.opened_at,
            seen: false,
            held: false,
            ..other.clone()
        }
    );
    // the marker's config is switched in again (final review FR-M4): what the marker says is what the session gets
    assert_switched_to(&p, &dir_of("g:teacher"));
    // A session being closed refuses every uid, its own too
    let mut closing = read_active(&p.root).unwrap();
    closing.state = ActiveState::Closing;
    write_active(&p.root, &closing).unwrap();
    assert_eq!(
        open(&p, &policy(), "bob", 2000),
        OpenOutcome::Refused(Refusal::Unavailable)
    );
    assert_eq!(
        open(&p, &policy(), STUDENT, 20000),
        OpenOutcome::Refused(Refusal::Busy)
    );
    assert_eq!(read_active(&p.root).unwrap(), closing);
    // An unreadable marker refuses too
    fs::write(p.root.join(RUN_DIR).join(ACTIVE_FILE), "{").unwrap();
    assert_eq!(
        open(&p, &policy(), STUDENT, 20000),
        OpenOutcome::Refused(Refusal::Unavailable)
    );
}

#[test]
fn a_policy_without_the_user_layer_switches_nothing() {
    let (root, p, _) = rendered();
    let mut pol = policy();
    pol.user_layer = false;
    let f = facts_file(&p, STUDENT, &teacher_facts(STUDENT));
    let before = tree(root.path());
    assert_eq!(open(&p, &pol, STUDENT, 20000), OpenOutcome::NotUserLayer);
    assert_eq!(tree(root.path()), before);
    assert!(f.exists());
}

#[test]
fn close_marks_closing_and_signals() {
    let (_root, p, _) = rendered();
    switched("defaults", &open(&p, &policy(), STUDENT, 20000));
    let r = FakeRunner::new();
    on_close(&p.root, 20000, &r);
    let a = read_active(&p.root).unwrap();
    assert_eq!(a.state, ActiveState::Closing);
    assert_eq!(a.user_config, "defaults");
    assert_eq!(mode(p.root.join(RUN_DIR).join(ACTIVE_FILE)), 0o600);
    assert_eq!(
        r.calls(),
        ["systemctl --no-ask-password kill -s USR1 --kill-whom=main os-agent.service"]
    );
    // Another uid's close leaves the marker alone (and still only wakes the agent)
    let mut open_again = a.clone();
    open_again.state = ActiveState::Open;
    write_active(&p.root, &open_again).unwrap();
    let r = FakeRunner::new();
    on_close(&p.root, 20001, &r);
    assert_eq!(read_active(&p.root).unwrap(), open_again);
    assert_eq!(r.calls().len(), 1);
    // No marker: nothing to mark, never a failure
    fs::remove_file(p.root.join(RUN_DIR).join(ACTIVE_FILE)).unwrap();
    on_close(&p.root, 20000, &FakeRunner::new());
    assert!(read_active(&p.root).is_none());
}

#[test]
fn the_guest_gets_the_guest_group() {
    let (_root, p, _) = rendered();
    // even a school administrator's name does not make the guest one, and no facts are asked for
    let f = facts_file(&p, "guest", &teacher_facts("guest"));
    switched("g:guests", &open(&p, &policy(), "guest", 1999));
    let a = read_active(&p.root).unwrap();
    assert_eq!((a.uid, a.user.as_str()), (1999, "guest"));
    assert_eq!(session_uid(&p).as_deref(), Some("1999\n"));
    assert!(f.exists());
}

#[test]
fn opened_at_is_the_login_time() {
    let (_root, p, _) = rendered();
    let at = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    open_at(&p, STUDENT, 20000, at);
    assert_eq!(read_active(&p.root).unwrap().opened_at, 1_800_000_000);
}

/// A re-login of the same person while their marker is open (their first session may have vanished without a
/// close_session) restarts the watch's grace: `opened_at` is the new login and `seen` is cleared, so the agent does not
/// revert the new login before pam_systemd registers it (R9).
#[test]
fn same_person_again_restarts_the_grace() {
    let (_root, p, _) = rendered();
    let t0 = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    open_at(&p, STUDENT, 20000, t0);
    let mut first = read_active(&p.root).unwrap();
    first.seen = true;
    write_active(&p.root, &first).unwrap();
    let later = t0 + Duration::from_secs(600);
    switched(&first.user_config, &open_at(&p, STUDENT, 20000, later));
    let again = read_active(&p.root).unwrap();
    assert_eq!(again.opened_at, 1_800_000_600);
    assert!(!again.seen);
    assert_eq!(
        again,
        Active {
            opened_at: 1_800_000_600,
            seen: false,
            held: false,
            ..first
        }
    );
}

/// A second open of the same person after a real switch returns the marker's view and leaves every switched file as
/// the first open left it, even when the groups would now choose something else.
#[test]
fn same_person_again_keeps_the_first_sessions_view() {
    let (_root, p, index) = rendered();
    // the administrator, first without the facts of a classroom teacher
    switched("g:teacher", &open(&p, &policy(), ADMIN, 20000));
    let first = read_active(&p.root).unwrap();
    // the facts would now choose nothing else, but make teacher's files differ: the first session's view stays
    facts_file(&p, ADMIN, &teacher_facts(ADMIN));
    let before = tree(&p.root);
    let managed_before = fs::read(managed(&p)).unwrap();
    assert_eq!(
        open(&p, &policy(), ADMIN, 20000),
        OpenOutcome::Switched {
            user_config: "g:teacher".into(),
            home: index.views["g:teacher"].home,
        }
    );
    let again = read_active(&p.root).unwrap();
    assert!(again.opened_at >= first.opened_at);
    assert_eq!(
        again,
        Active {
            opened_at: again.opened_at,
            ..first
        }
    );
    assert_eq!(fs::read(managed(&p)).unwrap(), managed_before);
    assert_switched_to(&p, &dir_of("g:teacher"));
    assert_eq!(tree(&p.root).len(), before.len());
}

/// Opens are serialized on `active.lock` (root 0600): while another open, close or revert holds it, an open waits at
/// most the given time and then refuses, touching nothing; a close still wakes the agent.
#[test]
fn a_held_lock_refuses_the_open() {
    let (_root, p, _) = rendered();
    let held = lock_active(&p.root, Duration::ZERO).unwrap();
    assert_eq!(mode(p.root.join(RUN_DIR).join(LOCK_FILE)), 0o600);
    assert_eq!(mode(p.root.join(RUN_DIR)), 0o700);
    // flock is per open file description: a second open of the file in this process conflicts like another process
    let started = std::time::Instant::now();
    assert!(lock_active(&p.root, Duration::from_millis(200)).is_err());
    assert!(started.elapsed() >= Duration::from_millis(200));
    assert!(started.elapsed() < LOCK_WAIT);
    assert_eq!(
        open(&p, &policy(), STUDENT, 20000),
        OpenOutcome::Refused(Refusal::Unavailable)
    );
    assert!(read_active(&p.root).is_none());
    assert_switched_to(&p, NEUTRAL_DIR);
    let r = FakeRunner::new();
    on_close(&p.root, 20000, &r);
    assert_eq!(r.calls().len(), 1);
    drop(held);
    switched("defaults", &open(&p, &policy(), STUDENT, 20000));
    // The open released it
    drop(lock_active(&p.root, Duration::ZERO).unwrap());
}

/// Two opens of different people at the same time: exactly one gets the session, the other is refused.
#[test]
fn concurrent_opens_switch_once() {
    let (_root, p, _) = rendered();
    let outs: Vec<OpenOutcome> = std::thread::scope(|s| {
        let a = s.spawn(|| open(&p, &policy(), STUDENT, 20000));
        let b = s.spawn(|| open(&p, &policy(), ADMIN, 20001));
        vec![a.join().unwrap(), b.join().unwrap()]
    });
    // the loser waits for the lock and then finds the winner's marker: another person, busy
    let busy = OpenOutcome::Refused(Refusal::Busy);
    let refused = outs.iter().filter(|o| **o == busy).count();
    assert_eq!(refused, 1, "{outs:?}");
    let a = read_active(&p.root).unwrap();
    let winner = if outs[0] == busy { 20001 } else { 20000 };
    assert_eq!(a.uid, winner);
    assert_switched_to(&p, &a.dir);
}

/// The replaced session database is invalidated the way `dconf update` does it (8 zero bytes at its start), so that a
/// dconf client that still has it mapped reopens the new one; the new one is untouched.
#[test]
fn switch_invalidates_the_old_session_db() {
    use std::io::Read;
    let (_root, p, index) = rendered();
    // A client holding the current database (neutral's) open
    let mut held = fs::File::open(session_db(&p)).unwrap();
    switch_to(
        &p.root,
        &p.public_dir,
        &p.var_dir,
        &rendered_of(&index, "g:teacher"),
        Some(LOCAL_UID),
    )
    .unwrap();
    let mut old = Vec::new();
    held.read_to_end(&mut old).unwrap();
    assert_eq!(&old[..8], &[0u8; 8]);
    assert_eq!(&old[8..], &b"db of neutral"[8..]);
    assert_switched_to(&p, &dir_of("g:teacher"));
    // A replaced database still linked elsewhere is not an orphan: left alone
    let other = p.root.join("etc/dconf/db/elsewhere");
    fs::hard_link(session_db(&p), &other).unwrap();
    let mut linked = fs::File::open(session_db(&p)).unwrap();
    switch_to(&p.root, &p.public_dir, &p.var_dir, &index.neutral, None).unwrap();
    let mut kept = Vec::new();
    linked.read_to_end(&mut kept).unwrap();
    assert_eq!(kept, fs::read(&other).unwrap());
    assert_eq!(kept, format!("db of {}", dir_of("g:teacher")).into_bytes());
    fs::remove_file(&other).unwrap();
    // No database before (first switch): nothing to invalidate
    fs::remove_file(session_db(&p)).unwrap();
    switch_to(&p.root, &p.public_dir, &p.var_dir, &index.neutral, None).unwrap();
    assert_switched_to(&p, NEUTRAL_DIR);
}

/// The managed policy directory is read whole by Chrome: after any switch it holds only `arbella-os.json`; the staging
/// copies stay beside it in `.os-staging/`.
#[test]
fn card_policy_dir_has_no_staging_files() {
    let (_root, p, index) = rendered();
    let teacher = rendered_of(&index, "g:teacher");
    for r in [&teacher, &index.neutral] {
        switch_to(&p.root, &p.public_dir, &p.var_dir, r, None).unwrap();
        let managed = p.root.join(crate::system::chrome_policy::POLICY_DIR);
        let mut names: Vec<String> = fs::read_dir(&managed)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["arbella-os.json"], "{}", r.dir);
    }
    assert!(p
        .root
        .join(crate::system::chrome_policy::POLICY_DIR)
        .parent()
        .unwrap()
        .join(".os-staging")
        .is_dir());
}

/// The same person again while their marker is open, after a revert that was only half done (neutral switched in, the
/// marker still theirs): the marker's config is switched in again, so the session runs on the files the marker and the
/// report name.
#[test]
fn same_person_again_switches_the_markers_config_in_again() {
    let (_root, p, index) = rendered();
    switched("defaults", &open(&p, &policy(), STUDENT, 20000));
    let first = read_active(&p.root).unwrap();
    switch_to(&p.root, &p.public_dir, &p.var_dir, &index.neutral, None).unwrap();
    assert_switched_to(&p, NEUTRAL_DIR);
    switched("defaults", &open(&p, &policy(), STUDENT, 20000));
    assert_switched_to(&p, &dir_of("defaults"));
    assert_eq!(session_uid(&p).as_deref(), Some("20000\n"));
    assert_eq!(read_active(&p.root).unwrap().user_config, first.user_config);
}

/// A second sign-in that is refused leaves the first session, which is still open, on its files: neutral would take the
/// school's web filter from it.
#[test]
fn a_refused_second_sign_in_leaves_the_open_session_alone() {
    let (_root, p, _) = rendered();
    switched("g:teacher", &open(&p, &policy(), ADMIN, 20000));
    let first = read_active(&p.root).unwrap();
    // its config cannot be switched in again
    let chrome = chrome_of(&p, &dir_of("g:teacher"));
    let policy_before = fs::read(managed(&p)).unwrap();
    fs::rename(&chrome, chrome.with_extension("away")).unwrap();
    assert_eq!(
        open(&p, &policy(), ADMIN, 20000),
        OpenOutcome::Refused(Refusal::Unavailable)
    );
    assert_eq!(fs::read(managed(&p)).unwrap(), policy_before);
    fs::rename(chrome.with_extension("away"), &chrome).unwrap();
    assert_switched_to(&p, &dir_of("g:teacher"));
    // no index in force
    fs::remove_file(p.var_dir.join(STATE_SUB).join(render::INDEX_FILE)).unwrap();
    assert_eq!(
        open(&p, &policy(), ADMIN, 20000),
        OpenOutcome::Refused(Refusal::NotReady)
    );
    assert_switched_to(&p, &dir_of("g:teacher"));
    assert_eq!(session_uid(&p).as_deref(), Some("20000\n"));
    assert_eq!(read_active(&p.root).unwrap(), first);
}

/// The marker of [`STUDENT`]'s open session after its view was removed.
fn held_marker() -> Active {
    Active {
        uid: 20000,
        user: STUDENT.into(),
        user_config: "g:gone".into(),
        dir: NEUTRAL_DIR.into(),
        caps: crate::user_layer::Caps::new(),
        state: ActiveState::Open,
        opened_at: 1,
        seen: true,
        held: true,
    }
}

/// What the reapply leaves of [`STUDENT`]'s open session when its view was removed (`render::removed`): the marker held
/// on neutral, neutral's database and link, and the Chrome policy of the removed view.
fn held_session(p: &SysPaths, index: &Index) -> (Active, Vec<u8>) {
    switch_to(&p.root, &p.public_dir, &p.var_dir, &index.neutral, None).unwrap();
    let policy = br#"{"URLBlocklist":["removed.example"]}"#.to_vec();
    fs::write(managed(p), &policy).unwrap();
    let held = held_marker();
    write_active(&p.root, &held).unwrap();
    (held, policy)
}

/// Neutral's database and session link, whatever the Chrome policy.
fn assert_neutral_but_chrome(p: &SysPaths) {
    assert_eq!(fs::read_to_string(session_db(p)).unwrap(), "db of neutral");
    assert_eq!(link(p).as_deref(), Some("user-layer/neutral"));
    assert_eq!(session_uid(p), None);
}

/// The next sign-in of a person whose view was removed picks their view anew, also while the marker of the session that
/// lost it is still there: never neutral, which has no web filter.
#[test]
fn a_held_person_signs_in_to_a_newly_picked_view() {
    let (_root, p, index) = rendered();
    held_session(&p, &index);
    let out = open(&p, &policy(), STUDENT, 20000);
    switched("defaults", &out);
    assert_switched_to(&p, &dir_of("defaults"));
    assert_eq!(session_uid(&p).as_deref(), Some("20000\n"));
    let a = read_active(&p.root).unwrap();
    assert_eq!(
        a,
        Active {
            uid: 20000,
            user: STUDENT.into(),
            user_config: "defaults".into(),
            dir: dir_of("defaults"),
            caps: index.views["defaults"].caps.clone(),
            state: ActiveState::Open,
            opened_at: a.opened_at,
            seen: false,
            held: false,
        }
    );
    assert!(a.opened_at > 1);
}

/// A held person's sign-in that is refused before anything is switched in: the session that is still open keeps its web
/// filter.
#[test]
fn a_held_persons_refused_sign_in_keeps_the_web_filter() {
    let (_root, p, index) = rendered();
    let (held, filter) = held_session(&p, &index);
    fs::remove_file(chrome_of(&p, &dir_of("defaults"))).unwrap();
    assert_eq!(
        open(&p, &policy(), STUDENT, 20000),
        OpenOutcome::Refused(Refusal::Unavailable)
    );
    assert_eq!(fs::read(managed(&p)).unwrap(), filter);
    assert_neutral_but_chrome(&p);
    fs::remove_file(p.var_dir.join(STATE_SUB).join(render::INDEX_FILE)).unwrap();
    assert_eq!(
        open(&p, &policy(), STUDENT, 20000),
        OpenOutcome::Refused(Refusal::NotReady)
    );
    assert_eq!(fs::read(managed(&p)).unwrap(), filter);
    assert_neutral_but_chrome(&p);
    assert_eq!(read_active(&p.root).unwrap(), held);
}

/// A held person's sign-in that fails after its view was switched in goes back to neutral's session files, with a web
/// filter of the school all the same.
#[test]
fn a_held_persons_failed_marker_write_keeps_a_web_filter() {
    let (_root, p, index) = rendered();
    let (held, _) = held_session(&p, &index);
    fs::create_dir_all(p.root.join(RUN_DIR).join(".active.json.os-tmp/x")).unwrap();
    assert_eq!(
        open(&p, &policy(), STUDENT, 20000),
        OpenOutcome::Refused(Refusal::Unavailable)
    );
    assert_neutral_but_chrome(&p);
    assert_eq!(
        fs::read(managed(&p)).unwrap(),
        fs::read(chrome_of(&p, &dir_of("defaults"))).unwrap()
    );
    assert_eq!(read_active(&p.root).unwrap(), held);
}

/// The lost view came back while the session was open: the reapply switched it in again and the marker, still held, names
/// it. A refused sign-in, also one that got as far as switching another view in, leaves the session on that view.
#[test]
fn a_held_session_whose_view_came_back_keeps_it_when_a_sign_in_is_refused() {
    let (_root, p, index) = rendered();
    let teacher = rendered_of(&index, "g:teacher");
    switch_to(&p.root, &p.public_dir, &p.var_dir, &teacher, Some(20000)).unwrap();
    let held = Active {
        user_config: "g:teacher".into(),
        dir: teacher.dir.clone(),
        ..held_marker()
    };
    write_active(&p.root, &held).unwrap();
    let assert_on_teacher = || {
        assert_eq!(
            fs::read_to_string(session_db(&p)).unwrap(),
            format!("db of {}", teacher.dir)
        );
        assert_eq!(link(&p), Some(format!("user-layer/{}", teacher.dir)));
        assert_eq!(session_uid(&p).as_deref(), Some("20000\n"));
        assert_eq!(read_active(&p.root).unwrap(), held);
    };
    // the view picked now is switched in, and then the marker cannot be written
    let blocker = p.root.join(RUN_DIR).join(".active.json.os-tmp");
    fs::create_dir_all(blocker.join("x")).unwrap();
    assert_eq!(
        open(&p, &policy(), STUDENT, 20000),
        OpenOutcome::Refused(Refusal::Unavailable)
    );
    assert_on_teacher();
    fs::remove_dir_all(&blocker).unwrap();
    // the view picked now cannot be switched in
    fs::remove_file(chrome_of(&p, &dir_of("defaults"))).unwrap();
    assert_eq!(
        open(&p, &policy(), STUDENT, 20000),
        OpenOutcome::Refused(Refusal::Unavailable)
    );
    assert_on_teacher();
}
