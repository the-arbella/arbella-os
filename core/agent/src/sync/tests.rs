//! Fetching settings on a joined computer, against the stand-in platform and, for answers a correct platform never
//! gives, a wiremock platform. Each test names the model property (`join/spec/Join.tla`) it pins.

use std::collections::BTreeSet;
use std::sync::Mutex;

use bundle::package::{self, ContentKey};
use bundle::vectors::{v2_platform_signer, v2_settings_text};
use bundle::{Contents, DeviceIdent};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::join::tests::{Computer, Platform, SCHOOL_A, SCHOOL_B};
use crate::join::Joined;

const USER: &str = "alice@a.example";

async fn joined(p: &Platform, serial: &str, school: &str) -> (Computer, School) {
    let pc = Computer::new(&p.base, serial);
    pc.hand_over(USER, school, &p.token(USER, Some(school)).await);
    let Ok(Joined::Now(s)) = pc.join_as(USER).await else {
        panic!("joins")
    };
    (pc, s)
}

fn client_of(pc: &Computer, origin: &str) -> Client {
    Client::new(
        origin,
        crate::credential::load(&pc.state()).unwrap().unwrap(),
    )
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
    let school = school::load(&pc.state()).unwrap().unwrap();
    let f = fetch(
        client,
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
    assert_eq!(school::load(&pc.state()).unwrap().unwrap().version, 2);
    // A platform (or an attacker in its place) serves the old v1 envelope.
    let old = serving(v1_env, 1, &s1.key).await;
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
    assert_eq!(school::load(&pc.state()).unwrap().unwrap().version, 2);
    let after = old.received_requests().await.unwrap();
    assert_eq!(
        after[0].url.query(),
        Some("after=2"),
        "the floor is asked for"
    );
    // The same version again: nothing changes.
    let v2_env = school::envelope(&pc.state(), &school).unwrap();
    let same = serving(v2_env, 2, &school.key).await;
    assert!(matches!(
        fetch_now(&pc, &client_of(&pc, &same.uri()), &refused)
            .await
            .unwrap(),
        Fetched::Nothing
    ));
    assert_eq!(school::load(&pc.state()).unwrap().unwrap().version, 2);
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
    let now = school::load(&pc.state()).unwrap().unwrap();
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
    assert_eq!(school::load(&pc.state()).unwrap().unwrap(), s1);
    assert!(open_stored(&pc.state(), &pc.descriptor, &s1).is_ok());
    assert_eq!(pc.expected_org().as_deref().map(str::trim), Some(SCHOOL_A));
}

// End to end against the stand-in (MemberHasSchoolSettings, RemovedLearnsNoNewKey, SerialHeldByOneSchool): A joins
// with a token from /standin/tokens and fetches a newer publish; the school removes another computer, the key
// rotates, and this one gets the new key through GET key and applies the re-sealed version; a second computer with
// the same serial, a member of B, is refused serial_held; after the first is removed the second joins B.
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
    assert_eq!((school.version, school.key.number), (2, 1));

    // Removing the other computer rotates the key and re-seals version 2; then version 3 is published.
    p.remove(&other.device_id()).await;
    assert_eq!(p.publish(SCHOOL_A, "").await, 3);
    let Fetched::Accepted { school, opened } = fetch_now(&a, &client, &refused).await.unwrap()
    else {
        panic!("v3 under the new key")
    };
    assert_eq!((school.version, school.key.number), (3, 2));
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
    assert_eq!(b.join_as(bob).await, Err(crate::join::Refusal::SerialHeld));
    b.assert_free("serial held");
    // A's school removes it; then B's member joins the second computer to B.
    p.remove(&a.device_id()).await;
    b.hand_over(bob, SCHOOL_B, &p.token(bob, Some(SCHOOL_B)).await);
    let Ok(Joined::Now(s)) = b.join_as(bob).await else {
        panic!("joins B")
    };
    assert_eq!(s.school_id, SCHOOL_B);
}
