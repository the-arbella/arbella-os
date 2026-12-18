//! Fetching settings on a joined computer, against the stand-in platform and, for answers a correct platform never
//! gives, a wiremock platform. Each test names the model property (`join/spec/Join.tla`) it pins.

use std::collections::BTreeSet;
use std::sync::Mutex;

use bundle::package::{self, ContentKey};
use bundle::settings::DeviceIdent;
use bundle::vectors::{v2_platform_signer, v2_settings_text};
use bundle::Contents;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::join::tests::{Computer, Platform, SCHOOL_A, SCHOOL_B};

const USER: &str = "alice@a.example";

async fn joined(p: &Platform, serial: &str, school: &str) -> (Computer, School) {
    let pc = Computer::new(&p.base, serial);
    pc.hand_over(USER, school, &p.token(USER, Some(school)).await);
    let s = pc.joins(USER).await;
    (pc, s)
}

fn client_of(pc: &Computer, origin: &str) -> Client {
    Client::new(origin, pc.schools().selected().unwrap().credential.clone())
}

fn ident_of(pc: &Computer) -> DeviceIdent {
    DeviceIdent {
        serial: None,
        device_id: pc.device_id(),
    }
}

/// What the caller keeps: the envelopes it refused.
#[derive(Default)]
struct Refused(Mutex<BTreeSet<String>>);

impl Refused {
    fn knows(&self, sha: &str) -> bool {
        self.0.lock().unwrap().contains(sha)
    }
    fn note(&self, f: &Fetched) {
        if let Fetched::Refused { sha256, .. } = f {
            self.0.lock().unwrap().insert(sha256.clone());
        }
    }
}

async fn fetch_now(pc: &Computer, client: &Client, refused: &Refused) -> anyhow::Result<Fetched> {
    let school = pc.schools().selected().unwrap().clone();
    let f = fetch(
        client,
        &pc.root(),
        &pc.state(),
        &pc.descriptor,
        &school,
        &ident_of(pc),
        |s| refused.knows(s),
    )
    .await?;
    refused.note(&f);
    Ok(f)
}

/// An envelope of `school`'s settings at `version`, sealed with `key`.
fn envelope(school: &str, version: u64, key: &ContentKey) -> Vec<u8> {
    let contents = Contents {
        manifest_text: v2_settings_text(school, version, false),
        files: Default::default(),
    };
    package::seal(
        &package::sign_package(&contents, &v2_platform_signer(1)).unwrap(),
        key,
        [9; 12],
    )
}

/// A platform whose `GET settings` always answers `env` as `version`, and whose `GET key` answers `key`.
async fn serving(env: Vec<u8>, version: u64, key: &ContentKey) -> MockServer {
    let s = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/device/v2/settings"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-arbella-version", version.to_string().as_str())
                .insert_header("cache-control", "no-store")
                .set_body_bytes(env),
        )
        .mount(&s)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/device/v2/key"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("cache-control", "no-store")
                .set_body_json(key),
        )
        .mount(&s)
        .await;
    s
}

// VersionNeverDecreases (2), across restarts: the floor is the version stored on the encrypted root, read afresh by a
// restarted agent; an older envelope is refused as rollback and changes nothing, the same version is accepted and
// changes nothing, a newer one is stored. Mutations: "Opens version" (the floor is ignored), "RecordedVersion" (the
// version is kept only in memory).
#[tokio::test]
async fn version_never_decreases_across_restart() {
    let p = Platform::start().await;
    let (pc, s1) = joined(&p, "S1", SCHOOL_A).await;
    let v1_env = school::envelope(&pc.state(), &s1).unwrap();
    let client = client_of(&pc, &p.base);
    let refused = Refused::default();
    assert!(matches!(
        fetch_now(&pc, &client, &refused).await.unwrap(),
        Fetched::Nothing
    ));
    assert_eq!(p.publish(SCHOOL_A, "").await, 2);
    let Fetched::Accepted { school, opened } = fetch_now(&pc, &client, &refused).await.unwrap()
    else {
        panic!("v2 accepted")
    };
    assert_eq!((school.version, opened.version), (2, 2));
    // A restart: nothing in memory; the record on disk says 2.
    drop(client);
    assert_eq!(pc.schools().selected().unwrap().version, 2);
    // A platform (or an attacker in its place) serves the old v1 envelope.
    let old = serving(v1_env, 1, &s1.keys[0]).await;
    let f = fetch_now(&pc, &client_of(&pc, &old.uri()), &refused)
        .await
        .unwrap();
    assert!(
        matches!(
            f,
            Fetched::Refused {
                code: "rollback",
                ..
            }
        ),
        "{f:?}"
    );
    assert_eq!(pc.schools().selected().unwrap().version, 2);
    let after = old.received_requests().await.unwrap();
    assert_eq!(
        after[0].url.query(),
        Some("after=2"),
        "the floor is asked for"
    );
    // The same version again: nothing changes.
    let v2_env = school::envelope(&pc.state(), &school).unwrap();
    let same = serving(v2_env, 2, &school.keys[0]).await;
    assert!(matches!(
        fetch_now(&pc, &client_of(&pc, &same.uri()), &refused)
            .await
            .unwrap(),
        Fetched::Nothing
    ));
    assert_eq!(pc.schools().selected().unwrap().version, 2);
}

// Contract 1 of the interface with the sign-in screen: an accepted version's logo reaches the public view at once.
#[tokio::test]
async fn an_accepted_version_publishes_its_logo() {
    use base64::Engine;
    let p = Platform::start().await;
    let (pc, _) = joined(&p, "S1", SCHOOL_A).await;
    let png = b"\x89PNG new logo".to_vec();
    p.admin(
        "publish",
        serde_json::json!({"school_id": SCHOOL_A,
            "settings_text": "[school]\nname = \"x\"\nlogo = \"files/logo.png\"\n",
            "files": {"files/logo.png": base64::engine::general_purpose::STANDARD.encode(&png)}}),
    )
    .await;
    let f = fetch_now(&pc, &client_of(&pc, &p.base), &Refused::default())
        .await
        .unwrap();
    assert!(matches!(f, Fetched::Accepted { .. }), "{f:?}");
    let file = format!("{}.png", school::school_key(SCHOOL_A));
    let logo = pc.root().join(school::PUBLIC_LOGOS).join(&file);
    assert_eq!(std::fs::read(logo).unwrap(), png);
    let view: school::PublicSchools =
        serde_json::from_slice(&std::fs::read(pc.root().join(school::PUBLIC_FILE)).unwrap())
            .unwrap();
    assert_eq!(
        view.schools[0].logo.as_deref(),
        Some(format!("/{}/{file}", school::PUBLIC_LOGOS).as_str())
    );
}

// RemovedLearnsNoNewKey (3) and EscrowsThenBinds' sibling KeyAnswer: an envelope under a key number the computer does
// not hold makes it ask `GET key` once; when the answer is not that number the envelope is dropped, reported
// key_unavailable, and the same envelope is not asked about again. Mutation: "KeyAnswer" (the agent loops on GET key
// or accepts any key number).
#[tokio::test]
async fn missing_key_asked_once_then_reported() {
    let p = Platform::start().await;
    let (pc, s1) = joined(&p, "S1", SCHOOL_A).await;
    let k3 = ContentKey {
        number: 3,
        key: [3; 32],
    };
    let k2 = ContentKey {
        number: 2,
        key: [2; 32],
    };
    let srv = serving(envelope(SCHOOL_A, 5, &k3), 5, &k2).await;
    let client = client_of(&pc, &srv.uri());
    let refused = Refused::default();
    let f = fetch_now(&pc, &client, &refused).await.unwrap();
    assert!(
        matches!(
            f,
            Fetched::Refused {
                code: "key_unavailable",
                ..
            }
        ),
        "{f:?}"
    );
    let keys = |reqs: &[wiremock::Request]| {
        reqs.iter()
            .filter(|r| r.url.path() == "/api/device/v2/key")
            .count()
    };
    assert_eq!(keys(&srv.received_requests().await.unwrap()), 1);
    // The same envelope again: not looked at, no second GET key.
    let f = fetch_now(&pc, &client, &refused).await.unwrap();
    assert!(matches!(f, Fetched::RefusedBefore), "{f:?}");
    assert_eq!(keys(&srv.received_requests().await.unwrap()), 1);
    // Nothing stored changed: the computer keeps key 1 and version 1.
    let now = pc.schools().selected().unwrap().clone();
    assert_eq!(now, s1);
}

// RemovedLearnsNoNewKey (3): a computer the school removed is answered 401; it keeps its settings, its key and its
// school (it stays joined, os-expected-org stays), and learns no new key.
#[tokio::test]
async fn removed_computer_keeps_settings_on_401() {
    let p = Platform::start().await;
    let (pc, s1) = joined(&p, "S1", SCHOOL_A).await;
    p.remove(&pc.device_id()).await;
    p.publish(SCHOOL_A, "").await;
    let client = client_of(&pc, &p.base);
    let e = fetch_now(&pc, &client, &Refused::default())
        .await
        .unwrap_err();
    assert!(e.is::<crate::client::Unauthorized>(), "{e:#}");
    assert!(
        client.key().await.is_err(),
        "no new key for a removed computer"
    );
    assert_eq!(pc.schools().selected().unwrap(), &s1);
    assert!(open_stored(&pc.state(), &pc.descriptor, &s1).is_ok());
    assert_eq!(pc.expected_org().as_deref().map(str::trim), Some(SCHOOL_A));
}

// PackageOfItsSchool and SchoolKeepsItsOwn: a computer in A and B fetches each school with that school's credential;
// an envelope of B handed to A's fetch (the store may hand any envelope) is refused, and each school's version moves
// on its own. Mutation: "a fetch stores the envelope for the selected school".
#[tokio::test]
async fn package_of_its_school() {
    let p = Platform::start().await;
    let (pc, a) = joined(&p, "S1", SCHOOL_A).await;
    let bob = "bob@b.example";
    pc.hand_over(bob, SCHOOL_B, &p.token(bob, Some(SCHOOL_B)).await);
    let b = pc.joins(bob).await;
    assert_eq!(p.publish(SCHOOL_A, "").await, 2);
    let refused = Refused::default();
    let fetch_of = |s: &School| {
        let s = s.clone();
        let pc = &pc;
        let refused = &refused;
        let origin = p.base.clone();
        async move {
            let f = fetch(
                &Client::new(&origin, s.credential.clone()),
                &pc.root(),
                &pc.state(),
                &pc.descriptor,
                &s,
                &ident_of(pc),
                |x| refused.knows(x),
            )
            .await
            .unwrap();
            refused.note(&f);
            f
        }
    };
    let f = fetch_of(&b).await;
    assert!(matches!(f, Fetched::Nothing), "B has nothing new: {f:?}");
    let f = fetch_of(&a).await;
    let Fetched::Accepted { school, .. } = f else {
        panic!("A v2: {f:?}")
    };
    assert_eq!((school.school_id.as_str(), school.version), (SCHOOL_A, 2));
    let s = pc.schools();
    assert_eq!(s.get(SCHOOL_B).unwrap(), &b, "B is untouched");
    assert_eq!(s.get(SCHOOL_A).unwrap().version, 2);
    // B's envelope (v1, B's key) served to A's fetch at version 3: A's keys do not open it, or it names B.
    let b_env = school::envelope(&pc.state(), &b).unwrap();
    let srv = serving(b_env, 3, &b.keys[0]).await;
    let a_now = s.get(SCHOOL_A).unwrap().clone();
    let f = fetch(
        &Client::new(&srv.uri(), a_now.credential.clone()),
        &pc.root(),
        &pc.state(),
        &pc.descriptor,
        &a_now,
        &ident_of(&pc),
        |_| false,
    )
    .await
    .unwrap();
    assert!(matches!(f, Fetched::Refused { .. }), "{f:?}");
    assert_eq!(pc.schools().get(SCHOOL_A).unwrap().version, 2);
}

// End to end against the stand-in (MemberHasSchoolSettings, RemovedLearnsNoNewKey): A joins
// with a token from /standin/tokens and fetches a newer publish; the school removes another computer, the key
// rotates, and this one gets the new key through GET key and applies the re-sealed version; a second computer with
// the same serial, a member of B, joins B: the platform keeps no serial lock.
#[tokio::test]
async fn end_to_end_against_the_standin() {
    let p = Platform::start().await;
    let (a, _) = joined(&p, "SERIAL-1", SCHOOL_A).await;
    let (other, _) = joined(&p, "SERIAL-2", SCHOOL_A).await;
    let client = client_of(&a, &p.base);
    let refused = Refused::default();
    assert_eq!(p.publish(SCHOOL_A, "").await, 2);
    let Fetched::Accepted { school, .. } = fetch_now(&a, &client, &refused).await.unwrap() else {
        panic!("v2")
    };
    assert_eq!((school.version, school.keys.last().unwrap().number), (2, 1));

    // Removing the other computer rotates the key and re-seals version 2; then version 3 is published.
    p.remove(&other.device_id()).await;
    assert_eq!(p.publish(SCHOOL_A, "").await, 3);
    let Fetched::Accepted { school, opened } = fetch_now(&a, &client, &refused).await.unwrap()
    else {
        panic!("v3 under the new key")
    };
    assert_eq!((school.version, school.keys.last().unwrap().number), (3, 2));
    assert!(crate::apply::load_settings(&opened.contents, &ident_of(&a)).is_ok());
    // A restart opens the stored envelope with the stored key, without the network.
    assert_eq!(
        open_stored(&a.state(), &a.descriptor, &school)
            .unwrap()
            .version,
        3
    );

    // Another computer with A's serial, signed into by a member of B.
    let b = Computer::new(&p.base, "SERIAL-1");
    let bob = "bob@b.example";
    b.hand_over(bob, SCHOOL_B, &p.token(bob, Some(SCHOOL_B)).await);
    let s = b.joins(bob).await;
    assert_eq!(s.school_id, SCHOOL_B);
}
