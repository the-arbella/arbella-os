//! The index of schools, named after the join model's actions and properties (`join/spec/Join.tla`).

use super::*;

const A: &str = "00000000-0000-4000-8000-00000000000a";
const B: &str = "00000000-0000-4000-8000-00000000000b";

struct Dirs {
    _t: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
}

fn dirs() -> Dirs {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    let state = t.path().join("state");
    std::fs::create_dir_all(&root).unwrap();
    Dirs { _t: t, root, state }
}

fn key(n: u32) -> ContentKey {
    ContentKey {
        number: n,
        key: [n as u8; 32],
    }
}

fn join(d: &Dirs, id: &str, login: &str) -> School {
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    let cred = credential_for_join(&lock, id).unwrap();
    commit_join(
        &lock,
        &d.root,
        &NewSchool {
            school_id: id,
            school_name: &format!("School {id}"),
            credential: &cred,
            key: &key(1),
            version: 3,
            envelope: format!("envelope of {id} v3").as_bytes(),
            login,
        },
    )
    .unwrap()
}

fn public(d: &Dirs) -> Option<PublicSchools> {
    std::fs::read(d.root.join(PUBLIC_FILE))
        .ok()
        .map(|b| serde_json::from_slice(&b).unwrap())
}

#[test]
fn free_computer_has_no_schools() {
    let d = dirs();
    let s = load(&d.state).unwrap();
    assert!(s.is_free());
    assert!(s.selected().is_none());
    assert_eq!(ticket_credential(&d.state, Some("alice")).unwrap(), None);
}

#[test]
fn commit_second_records_the_school_last_in_join_order_and_selects_it() {
    let d = dirs();
    let a = join(&d, A, "Alice");
    let b = join(&d, B, "bob");
    let s = load(&d.state).unwrap();
    let ids: Vec<_> = s.joined().iter().map(|x| x.school_id.as_str()).collect();
    assert_eq!(ids, [A, B]);
    assert_eq!(s.selected().unwrap().school_id, B);
    assert_eq!(s.first().unwrap().school_id, A);
    assert_eq!(s.school_of("alice").unwrap().school_id, A);
    assert_eq!(s.school_of("BOB").unwrap().school_id, B);
    assert_ne!(
        a.credential, b.credential,
        "each school has its own credential"
    );
    assert_eq!(
        envelope(&d.state, &a).unwrap(),
        format!("envelope of {A} v3").as_bytes()
    );
    assert_eq!(
        envelope(&d.state, &b).unwrap(),
        format!("envelope of {B} v3").as_bytes()
    );
}

#[test]
fn a_joined_school_never_joins_again() {
    let d = dirs();
    let a = join(&d, A, "alice");
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    assert!(credential_for_join(&lock, A).is_err());
    let again = commit_join(
        &lock,
        &d.root,
        &NewSchool {
            school_id: A,
            school_name: "A",
            credential: &a.credential,
            key: &key(1),
            version: 9,
            envelope: b"x",
            login: "alice",
        },
    );
    assert!(again.is_err());
    assert_eq!(load(&d.state).unwrap().get(A).unwrap().version, 3);
}

#[test]
fn a_retried_join_reuses_the_credential_made_for_its_school() {
    let d = dirs();
    join(&d, A, "alice");
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    let first = credential_for_join(&lock, B).unwrap();
    assert_eq!(credential_for_join(&lock, B).unwrap(), first);
    assert_ne!(first, load(&d.state).unwrap().get(A).unwrap().credential);
}

#[test]
fn renewal_only_for_an_unjoined_school() {
    let d = dirs();
    let a = join(&d, A, "alice");
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    assert!(renew_for_join(&lock, A).is_err());
    assert_eq!(
        load(&d.state).unwrap().get(A).unwrap().credential,
        a.credential
    );
    let old = credential_for_join(&lock, B).unwrap();
    let new = renew_for_join(&lock, B).unwrap();
    assert_ne!(old, new);
    assert_eq!(credential_for_join(&lock, B).unwrap(), new);
    assert_eq!(
        load(&d.state).unwrap().get(A).unwrap().credential,
        a.credential
    );
}

#[test]
fn commit_refuses_a_credential_not_stored_for_its_school() {
    let d = dirs();
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    credential_for_join(&lock, A).unwrap();
    let other = DeviceCred::fresh().unwrap();
    let r = commit_join(
        &lock,
        &d.root,
        &NewSchool {
            school_id: A,
            school_name: "A",
            credential: &other,
            key: &key(1),
            version: 1,
            envelope: b"x",
            login: "alice",
        },
    );
    assert!(r.is_err());
    assert!(load(&d.state).unwrap().is_free());
}

#[test]
fn version_never_decreases_per_school() {
    let d = dirs();
    join(&d, A, "alice");
    join(&d, B, "bob");
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    assert!(store_version(&lock, A, &key(1), 2, b"older").is_err());
    let a = store_version(&lock, A, &key(2), 7, b"A v7")
        .unwrap()
        .unwrap();
    assert_eq!(a.version, 7);
    assert_eq!(a.keys.iter().map(|k| k.number).collect::<Vec<_>>(), [1, 2]);
    assert!(store_version(&lock, A, &key(2), 6, b"A v6").is_err());
    let s = load(&d.state).unwrap();
    assert_eq!(s.get(A).unwrap().version, 7);
    assert_eq!(envelope(&d.state, s.get(A).unwrap()).unwrap(), b"A v7");
    // The other school's version and package are its own.
    assert_eq!(s.get(B).unwrap().version, 3);
    assert_eq!(s.get(B).unwrap().keys, [key(1)]);
    assert_eq!(
        envelope(&d.state, s.get(B).unwrap()).unwrap(),
        format!("envelope of {B} v3").as_bytes()
    );
}

#[test]
fn package_of_its_school_two_schools_same_version_and_bytes_keep_their_own_files() {
    let d = dirs();
    join(&d, A, "alice");
    join(&d, B, "bob");
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    store_version(&lock, A, &key(1), 5, b"same").unwrap();
    store_version(&lock, B, &key(1), 5, b"same").unwrap();
    store_version(&lock, A, &key(1), 6, b"A6").unwrap();
    let s = load(&d.state).unwrap();
    assert_eq!(envelope(&d.state, s.get(B).unwrap()).unwrap(), b"same");
    assert_eq!(envelope(&d.state, s.get(A).unwrap()).unwrap(), b"A6");
    let files = std::fs::read_dir(d.state.join(PACKAGES)).unwrap().count();
    assert_eq!(files, 2, "each school keeps only its accepted envelope");
}

#[test]
fn removed_learns_no_new_key_a_fetch_accepted_after_removal_stores_nothing() {
    let d = dirs();
    join(&d, A, "alice");
    join(&d, B, "bob");
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    remove(&lock, &d.root, A).unwrap().unwrap();
    assert_eq!(store_version(&lock, A, &key(2), 9, b"late").unwrap(), None);
    let s = load(&d.state).unwrap();
    assert!(s.get(A).is_none());
    let files: Vec<_> = std::fs::read_dir(d.state.join(PACKAGES))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        files.iter().all(|f| !f.starts_with(&school_key(A))),
        "{files:?}"
    );
}

#[test]
fn school_keeps_its_own_removal_of_one_leaves_the_other() {
    let d = dirs();
    join(&d, A, "alice");
    let b = join(&d, B, "bob");
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    let removed = remove(&lock, &d.root, A).unwrap().unwrap();
    assert_eq!(removed.people, ["alice"]);
    let s = load(&d.state).unwrap();
    assert_eq!(s.get(B).unwrap(), &b);
    assert_eq!(
        envelope(&d.state, &b).unwrap(),
        format!("envelope of {B} v3").as_bytes()
    );
    assert!(s.school_of("alice").is_none());
    assert_eq!(s.school_of("bob").unwrap().school_id, B);
}

#[test]
fn selected_is_joined_removal_falls_to_the_earliest_joined_school_left() {
    let d = dirs();
    join(&d, A, "alice");
    join(&d, B, "bob");
    join(&d, "school-c", "carol");
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    assert!(select(&lock, &d.root, "school-c", None).unwrap());
    remove(&lock, &d.root, "school-c").unwrap().unwrap();
    assert_eq!(load(&d.state).unwrap().selected().unwrap().school_id, A);
    // Removing a school that is not selected keeps the selection.
    assert!(select(&lock, &d.root, B, None).unwrap());
    remove(&lock, &d.root, A).unwrap().unwrap();
    assert_eq!(load(&d.state).unwrap().selected().unwrap().school_id, B);
    remove(&lock, &d.root, B).unwrap().unwrap();
    let s = load(&d.state).unwrap();
    assert!(s.is_free() && s.selected().is_none());
    assert_eq!(remove(&lock, &d.root, B).unwrap(), None);
}

#[test]
fn select_only_a_joined_school_and_mark_the_person() {
    let d = dirs();
    join(&d, A, "alice");
    join(&d, B, "bob");
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    assert!(!select(&lock, &d.root, "not-joined", Some("alice")).unwrap());
    assert_eq!(load(&d.state).unwrap().selected().unwrap().school_id, B);
    assert!(select(&lock, &d.root, A, Some("Bob")).unwrap());
    let s = load(&d.state).unwrap();
    assert_eq!(s.selected().unwrap().school_id, A);
    assert_eq!(s.school_of("bob").unwrap().school_id, A);
}

#[test]
fn ticket_credential_is_the_persons_school_else_the_selected() {
    let d = dirs();
    let a = join(&d, A, "alice");
    let b = join(&d, B, "bob");
    assert_eq!(
        ticket_credential(&d.state, Some("Alice")).unwrap(),
        Some(a.credential.clone())
    );
    assert_eq!(
        ticket_credential(&d.state, Some("nobody")).unwrap(),
        Some(b.credential.clone())
    );
    assert_eq!(
        ticket_credential(&d.state, None).unwrap(),
        Some(b.credential)
    );
}

#[test]
fn the_public_view_follows_every_change_and_goes_when_free() {
    let d = dirs();
    join(&d, A, "alice");
    let v = public(&d).unwrap();
    assert_eq!(v.selected, A);
    assert_eq!(v.schools.len(), 1);
    assert_eq!(v.schools[0].logo, None);
    publish_logo(&d.root, B, Some(b"png")).unwrap();
    join(&d, B, "bob");
    let v = public(&d).unwrap();
    assert_eq!(v.selected, B);
    let ids: Vec<_> = v.schools.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, [A, B]);
    assert_eq!(v.schools[0].name, format!("School {A}"));
    assert_eq!(
        v.schools[1].logo.as_deref(),
        Some(format!("/{PUBLIC_LOGOS}/{}.png", school_key(B)).as_str())
    );
    assert_eq!(v.people.get("alice").map(String::as_str), Some(A));
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(d.root.join(PUBLIC_FILE))
            .unwrap()
            .permissions(),
    );
    assert_eq!(mode & 0o777, 0o644);
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    select(&lock, &d.root, A, None).unwrap();
    assert_eq!(public(&d).unwrap().selected, A);
    remove(&lock, &d.root, B).unwrap();
    assert!(!d
        .root
        .join(PUBLIC_LOGOS)
        .join(format!("{}.png", school_key(B)))
        .exists());
    assert_eq!(public(&d).unwrap().schools.len(), 1);
    remove(&lock, &d.root, A).unwrap();
    assert!(public(&d).is_none());
}

#[test]
fn the_index_is_private() {
    let d = dirs();
    join(&d, A, "alice");
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(d.state.join(SCHOOLS_FILE))
            .unwrap()
            .permissions(),
    );
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn an_index_that_breaks_its_rules_is_refused() {
    let d = dirs();
    join(&d, A, "alice");
    let p = d.state.join(SCHOOLS_FILE);
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    v["selected"] = serde_json::json!("not-joined");
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(load(&d.state).is_err());
}

fn device_ids(d: &Dirs) -> Option<Vec<(String, String)>> {
    let p = d
        .root
        .join(crate::system::login::ORG_DIR)
        .join(DEVICE_IDS_FILE);
    let text = std::fs::read_to_string(&p).ok()?;
    let mode =
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&p).unwrap().permissions());
    assert_eq!(mode & 0o7777, 0o600);
    let lines = text.lines().filter(|l| !l.starts_with('#'));
    Some(
        lines
            .map(|l| l.split_once(' ').unwrap())
            .map(|(school, device)| (school.to_string(), device.to_string()))
            .collect(),
    )
}

/// The broker reads its own file: the index holds secrets.
#[test]
fn the_device_ids_follow_every_change_and_go_when_free() {
    let d = dirs();
    let a = join(&d, A, "alice").credential;
    let line = |id: &str, c: &DeviceCred| (id.to_string(), c.device_id.clone());
    assert_eq!(device_ids(&d), Some(vec![line(A, &a)]));
    let b = join(&d, B, "bob").credential;
    assert_eq!(device_ids(&d), Some(vec![line(A, &a), line(B, &b)]));
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    remove(&lock, &d.root, A).unwrap();
    assert_eq!(device_ids(&d), Some(vec![line(B, &b)]));
    remove(&lock, &d.root, B).unwrap();
    assert_eq!(device_ids(&d), None);
}

/// The sign-in screen's view cannot be written: the ids of a removed school must not stay behind for that.
#[test]
fn the_device_ids_do_not_wait_for_the_public_view() {
    let d = dirs();
    let public = d.root.join(PUBLIC_FILE);
    std::fs::create_dir_all(public.parent().unwrap().parent().unwrap()).unwrap();
    std::fs::write(public.parent().unwrap(), "in the way").unwrap();
    join(&d, A, "alice");
    assert_eq!(device_ids(&d).map(|v| v.len()), Some(1));
    let lock = lock(&d.state, LOCK_TIMEOUT).unwrap();
    remove(&lock, &d.root, A).unwrap();
    assert_eq!(device_ids(&d), None);
}
