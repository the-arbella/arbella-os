//! The stand-in platform against `docs/protocol.md` §3-§5 and §7, over a real listener.
//! One test per rule.

use std::collections::BTreeMap;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bundle::package::{self, ContentKey};
use bundle::vectors::v2_platform_signer;
use bundle::wire::{self, code, JoinAnswer};
use reqwest::{Client, Response, StatusCode};
use serde_json::{json, Value};
use standin::Config;
use tokio::net::TcpListener;

const SCHOOL_A: &str = "00000000-0000-4000-8000-00000000000a";
const SCHOOL_B: &str = "00000000-0000-4000-8000-00000000000b";
const ADMIN: &str = "admin-token-for-tests";
const RECIPIENT: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
const LUKS: &str = "0193a0c2-0000-7000-8000-000000000001";

struct Env {
    base: String,
    http: Client,
}

fn config(state: Option<std::path::PathBuf>) -> Config {
    Config {
        platform_seed: [1; 32],
        admin_token: ADMIN.into(),
        state_file: state,
        escrow_recipient: Some(RECIPIENT.into()),
    }
}

async fn start_with(state: Option<std::path::PathBuf>) -> Env {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(standin::serve(l, config(state)));
    Env {
        base,
        http: Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    }
}

async fn start() -> Env {
    start_with(None).await
}

#[derive(Clone)]
struct Cred {
    id: String,
    secret: String,
}

fn cred() -> Cred {
    let mut raw = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw).unwrap();
    Cred {
        id: uuid::Uuid::new_v4().to_string(),
        secret: URL_SAFE_NO_PAD.encode(raw),
    }
}

impl Env {
    fn url(&self, p: &str) -> String {
        format!("{}{}{p}", self.base, wire::DEVICE_PREFIX)
    }

    async fn admin(&self, path: &str, body: Value) -> Response {
        self.http
            .post(format!("{}/standin/{path}", self.base))
            .bearer_auth(ADMIN)
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    async fn admin_get(&self, path: &str) -> Value {
        self.http
            .get(format!("{}/standin/{path}", self.base))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn school(&self, id: &str, name: &str, enabled: bool) {
        let r = self
            .admin(
                "schools",
                json!({"id": id, "name": name, "enabled": enabled}),
            )
            .await;
        assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    }

    async fn publish(&self, id: &str, files: &[(&str, &[u8])]) -> u64 {
        let files: BTreeMap<String, String> = files
            .iter()
            .map(|(p, b)| (p.to_string(), STANDARD.encode(b)))
            .collect();
        let r = self
            .admin(
                "publish",
                json!({"school_id": id, "settings_text": "[school]\nname = \"S\"\n", "files": files}),
            )
            .await;
        assert_eq!(r.status(), 200);
        r.json::<Value>().await.unwrap()["version"]
            .as_u64()
            .unwrap()
    }

    async fn token(&self, login: &str, org: Option<&str>) -> String {
        let r = self
            .admin("tokens", json!({"login_name": login, "org": org}))
            .await;
        assert_eq!(r.status(), 200);
        r.json::<Value>().await.unwrap()["access_token"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// An enabled school with one published version.
    async fn ready(&self, id: &str) {
        self.school(id, "Test School", true).await;
        self.publish(id, &[]).await;
    }

    async fn join(&self, token: &str, c: &Cred, serial: Option<&str>) -> Response {
        self.http
            .post(self.url("join"))
            .bearer_auth(token)
            .header(wire::HEADER_DEVICE, &c.id)
            .header(wire::HEADER_DEVICE_SECRET, &c.secret)
            .json(&json!({"serial": serial, "model": "Test Model"}))
            .send()
            .await
            .unwrap()
    }

    async fn joined(&self, org: &str, c: &Cred, serial: Option<&str>) -> JoinAnswer {
        let t = self.token("pat@a.example", Some(org)).await;
        let r = self.join(&t, c, serial).await;
        assert_eq!(r.status(), 200);
        r.json().await.unwrap()
    }

    fn get(&self, p: &str, c: &Cred) -> reqwest::RequestBuilder {
        self.http
            .get(self.url(p))
            .header(wire::HEADER_DEVICE, &c.id)
            .header(wire::HEADER_DEVICE_SECRET, &c.secret)
    }

    fn post(&self, p: &str, c: &Cred) -> reqwest::RequestBuilder {
        self.http
            .post(self.url(p))
            .header(wire::HEADER_DEVICE, &c.id)
            .header(wire::HEADER_DEVICE_SECRET, &c.secret)
    }

    async fn remove(&self, c: &Cred) {
        let r = self.admin("remove", json!({"device_id": c.id})).await;
        assert_eq!(r.status(), 204);
    }
}

async fn error_code(r: Response) -> (StatusCode, String) {
    let status = r.status();
    assert_eq!(
        r.headers()["cache-control"],
        "no-store",
        "every response is no-store"
    );
    let b: wire::ErrorBody = r.json().await.expect("the JSON error envelope");
    (status, b.error.code)
}

fn trust() -> Vec<bundle::TrustKey> {
    vec![v2_platform_signer(1).trust_key()]
}

#[tokio::test]
async fn join_success_returns_a_package_the_computer_opens() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    let t = e.token("pat@a.example", Some(SCHOOL_A)).await;
    let r = e.join(&t, &c, Some("PF2ABC12")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let a: JoinAnswer = r.json().await.unwrap();
    assert_eq!(a.school_id, SCHOOL_A);
    assert_eq!(a.school_name, "Test School");
    assert_eq!(a.content_key.number, 1);
    assert_eq!(a.version, 1);
    let opened = package::open(
        &a.package_bytes().unwrap(),
        std::slice::from_ref(&a.content_key),
        &trust(),
        SCHOOL_A,
        None,
    )
    .unwrap();
    assert_eq!(opened.version, 1);
}

#[tokio::test]
async fn publish_stamps_the_header_and_counts_versions() {
    let e = start().await;
    e.school(SCHOOL_A, "A", true).await;
    assert_eq!(e.publish(SCHOOL_A, &[]).await, 1);
    assert_eq!(e.publish(SCHOOL_A, &[("files/logo.png", b"png")]).await, 2);
    let a = e.joined(SCHOOL_A, &cred(), None).await;
    assert_eq!(a.version, 2);
    let o = package::open(
        &a.package_bytes().unwrap(),
        &[a.content_key],
        &trust(),
        SCHOOL_A,
        None,
    )
    .unwrap();
    let t: toml_edit::DocumentMut = o.contents.manifest_text.parse().unwrap();
    assert_eq!(t["format"].as_integer(), Some(1));
    assert_eq!(t["version"].as_integer(), Some(2));
    assert_eq!(t["school"]["id"].as_str(), Some(SCHOOL_A));
    assert_eq!(t["school"]["name"].as_str(), Some("S"));
    assert!(t["issued_at"].as_str().is_some());
    assert_eq!(o.contents.files["files/logo.png"], b"png");
}

#[tokio::test]
async fn publish_refuses_bad_input() {
    let e = start().await;
    e.school(SCHOOL_A, "A", true).await;
    for body in [
        json!({"school_id": SCHOOL_B, "settings_text": "", "files": {}}),
        json!({"school_id": SCHOOL_A, "settings_text": "not = [toml", "files": {}}),
        json!({"school_id": SCHOOL_A, "settings_text": "", "files": {"files/x": "!!"}}),
        json!({"school_id": SCHOOL_A, "settings_text": "", "files": {"other/x": "AAAA"}}),
    ] {
        assert_eq!(
            e.admin("publish", body.clone()).await.status(),
            400,
            "{body}"
        );
    }
}

#[tokio::test]
async fn serial_held_by_another_school() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    e.ready(SCHOOL_B).await;
    e.joined(SCHOOL_A, &cred(), Some("SER1")).await;
    let t = e.token("bo@b.example", Some(SCHOOL_B)).await;
    let r = e.join(&t, &cred(), Some("SER1")).await;
    let (s, c) = error_code(r).await;
    assert_eq!((s.as_u16(), c.as_str()), (403, code::SERIAL_HELD));
    // The same school may register the serial again (a reinstall).
    e.joined(SCHOOL_A, &cred(), Some("SER1")).await;
}

#[tokio::test]
async fn serial_answer_does_not_name_the_other_school() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    e.ready(SCHOOL_B).await;
    e.joined(SCHOOL_A, &cred(), Some("SER1")).await;
    let t = e.token("bo@b.example", Some(SCHOOL_B)).await;
    let text = e
        .join(&t, &cred(), Some("SER1"))
        .await
        .text()
        .await
        .unwrap();
    assert!(!text.contains(SCHOOL_A) && !text.contains("Test School"));
}

#[tokio::test]
async fn removal_releases_the_serial() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    e.ready(SCHOOL_B).await;
    let a = cred();
    e.joined(SCHOOL_A, &a, Some("SER1")).await;
    e.remove(&a).await;
    let b = e.joined(SCHOOL_B, &cred(), Some("SER1")).await;
    assert_eq!(b.school_id, SCHOOL_B);
}

#[tokio::test]
async fn null_serial_joins_without_lock() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    e.ready(SCHOOL_B).await;
    e.joined(SCHOOL_A, &cred(), None).await;
    // A second computer without a serial, of another school, is not held by the first.
    e.joined(SCHOOL_B, &cred(), None).await;
    e.joined(SCHOOL_A, &cred(), None).await;
}

#[tokio::test]
async fn retried_join_with_the_same_credential_answers_again() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    let t = e.token("pat@a.example", Some(SCHOOL_A)).await;
    let first: JoinAnswer = e.join(&t, &c, Some("S1")).await.json().await.unwrap();
    let r = e.join(&t, &c, Some("S1")).await;
    assert_eq!(r.status(), 200);
    let again: JoinAnswer = r.json().await.unwrap();
    assert_eq!(again.school_id, first.school_id);
    assert_eq!(again.version, first.version);
    assert_eq!(again.content_key, first.content_key);
    assert_eq!(e.admin_get("devices").await.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn secret_mismatch() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    e.ready(SCHOOL_B).await;
    let c = cred();
    e.joined(SCHOOL_A, &c, None).await;
    let t = e.token("pat@a.example", Some(SCHOOL_A)).await;
    let other_secret = Cred {
        id: c.id.clone(),
        secret: cred().secret,
    };
    let (s, k) = error_code(e.join(&t, &other_secret, None).await).await;
    assert_eq!((s.as_u16(), k.as_str()), (403, code::SECRET_MISMATCH));
    // The same secret under another school is a mismatch too.
    let tb = e.token("bo@b.example", Some(SCHOOL_B)).await;
    let (s, k) = error_code(e.join(&tb, &c, None).await).await;
    assert_eq!((s.as_u16(), k.as_str()), (403, code::SECRET_MISMATCH));
}

#[tokio::test]
async fn no_school() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    for org in [None, Some(SCHOOL_B)] {
        let t = e.token("pat@x.example", org).await;
        let (s, k) = error_code(e.join(&t, &cred(), None).await).await;
        assert_eq!((s.as_u16(), k.as_str()), (403, code::NO_SCHOOL), "{org:?}");
    }
}

#[tokio::test]
async fn school_not_enabled() {
    let e = start().await;
    e.school(SCHOOL_A, "A", false).await;
    e.publish(SCHOOL_A, &[]).await;
    let t = e.token("pat@a.example", Some(SCHOOL_A)).await;
    let (s, k) = error_code(e.join(&t, &cred(), None).await).await;
    assert_eq!((s.as_u16(), k.as_str()), (403, code::SCHOOL_NOT_ENABLED));
}

#[tokio::test]
async fn no_settings() {
    let e = start().await;
    e.school(SCHOOL_A, "A", true).await;
    let t = e.token("pat@a.example", Some(SCHOOL_A)).await;
    let (s, k) = error_code(e.join(&t, &cred(), None).await).await;
    assert_eq!((s.as_u16(), k.as_str()), (409, code::NO_SETTINGS));
}

#[tokio::test]
async fn join_rule_order_first_failure_wins() {
    let e = start().await;
    // Not enabled and no settings: not enabled comes first (rule 3 before 4).
    e.school(SCHOOL_A, "A", false).await;
    let t = e.token("pat@a.example", Some(SCHOOL_A)).await;
    assert_eq!(
        error_code(e.join(&t, &cred(), None).await).await.1,
        code::SCHOOL_NOT_ENABLED
    );
    // Serial held comes before secret mismatch (rule 5 before 6).
    e.ready(SCHOOL_B).await;
    let held = cred();
    let tb = e.token("bo@b.example", Some(SCHOOL_B)).await;
    assert_eq!(e.join(&tb, &held, Some("S9")).await.status(), 200);
    e.ready("00000000-0000-4000-8000-0000000000c1").await;
    let tc = e
        .token("c@c.example", Some("00000000-0000-4000-8000-0000000000c1"))
        .await;
    let bad = Cred {
        id: held.id.clone(),
        secret: cred().secret,
    };
    assert_eq!(
        error_code(e.join(&tc, &bad, Some("S9")).await).await.1,
        code::SERIAL_HELD
    );
}

#[tokio::test]
async fn invalid_token_401() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    let r = e.join("not-a-token", &c, None).await;
    assert_eq!(
        error_code(r).await,
        (StatusCode::UNAUTHORIZED, code::UNAUTHORIZED.into())
    );
    // No Authorization header at all.
    let r = e
        .http
        .post(e.url("join"))
        .header(wire::HEADER_DEVICE, &c.id)
        .header(wire::HEADER_DEVICE_SECRET, &c.secret)
        .json(&json!({"serial": null, "model": null}))
        .send()
        .await
        .unwrap();
    assert_eq!(error_code(r).await.0, 401);
    // An expired token.
    let r = e
        .admin(
            "tokens",
            json!({"login_name": "a@a.example", "org": SCHOOL_A, "ttl_secs": 0}),
        )
        .await;
    let t = r.json::<Value>().await.unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(error_code(e.join(&t, &c, None).await).await.0, 401);
    assert!(e.admin_get("devices").await.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn join_malformed_requests_are_400() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let t = e.token("pat@a.example", Some(SCHOOL_A)).await;
    let c = cred();
    let send = |c: &Cred, body: Value| {
        let (e, t) = (&e, t.clone());
        let (id, secret) = (c.id.clone(), c.secret.clone());
        async move {
            e.http
                .post(e.url("join"))
                .bearer_auth(t)
                .header(wire::HEADER_DEVICE, id)
                .header(wire::HEADER_DEVICE_SECRET, secret)
                .json(&body)
                .send()
                .await
                .unwrap()
        }
    };
    // Unknown request fields are refused.
    let r = send(&c, json!({"serial": null, "model": null, "extra": 1})).await;
    assert_eq!(
        error_code(r).await,
        (StatusCode::BAD_REQUEST, code::INVALID.into())
    );
    // Bad serial; bad device id; bad secret.
    assert_eq!(
        send(&c, json!({"serial": "", "model": null}))
            .await
            .status(),
        400
    );
    let long = "x".repeat(129);
    assert_eq!(
        send(&c, json!({"serial": long, "model": null}))
            .await
            .status(),
        400
    );
    let bad_id = Cred {
        id: "x".repeat(129),
        secret: c.secret.clone(),
    };
    assert_eq!(
        send(&bad_id, json!({"serial": null, "model": null}))
            .await
            .status(),
        400
    );
    let bad_secret = Cred {
        id: c.id.clone(),
        secret: "short".into(),
    };
    assert_eq!(
        send(&bad_secret, json!({"serial": null, "model": null}))
            .await
            .status(),
        400
    );
    // Not JSON at all.
    let r = e
        .http
        .post(e.url("join"))
        .bearer_auth(&t)
        .header(wire::HEADER_DEVICE, &c.id)
        .header(wire::HEADER_DEVICE_SECRET, &c.secret)
        .body("nope")
        .send()
        .await
        .unwrap();
    assert_eq!(error_code(r).await.1, code::INVALID);
    assert!(e.admin_get("devices").await.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn settings_after() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    let a = e.joined(SCHOOL_A, &c, None).await;
    let r = e.get("settings?after=1", &c).send().await.unwrap();
    assert_eq!(r.status(), 204);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let r = e.get("settings?after=7", &c).send().await.unwrap();
    assert_eq!(r.status(), 204);
    e.publish(SCHOOL_A, &[]).await;
    let r = e.get("settings?after=1", &c).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-arbella-version"], "2");
    assert_eq!(r.headers()["content-type"], "application/octet-stream");
    assert_eq!(r.headers()["cache-control"], "no-store");
    let body = r.bytes().await.unwrap();
    let o = package::open(
        &body,
        std::slice::from_ref(&a.content_key),
        &trust(),
        SCHOOL_A,
        Some(1),
    )
    .unwrap();
    assert_eq!(o.version, 2);
    let r = e.get("settings?after=0", &c).send().await.unwrap();
    assert_eq!(r.headers()["x-arbella-version"], "2");
    let r = e.get("settings?after=x", &c).send().await.unwrap();
    assert_eq!(error_code(r).await.1, code::INVALID);
}

#[tokio::test]
async fn key_after_rotation_and_the_reseal() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let (stays, leaves) = (cred(), cred());
    let first = e.joined(SCHOOL_A, &stays, None).await;
    e.joined(SCHOOL_A, &leaves, None).await;
    let k: ContentKey = e
        .get("key", &stays)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(k, first.content_key);
    e.remove(&leaves).await;
    let r = e.get("key", &stays).send().await.unwrap();
    assert_eq!(r.headers()["cache-control"], "no-store");
    let k2: ContentKey = r.json().await.unwrap();
    assert_eq!(k2.number, 2);
    assert_ne!(k2.key, first.content_key.key);
    // The latest version, same number, is sealed again with the new key only.
    let r = e.get("settings?after=0", &stays).send().await.unwrap();
    assert_eq!(r.headers()["x-arbella-version"], "1");
    let env = r.bytes().await.unwrap();
    assert_eq!(package::key_number(&env).unwrap(), 2);
    assert!(package::open(&env, std::slice::from_ref(&k2), &trust(), SCHOOL_A, None).is_ok());
    let old = package::open(
        &env,
        std::slice::from_ref(&first.content_key),
        &trust(),
        SCHOOL_A,
        None,
    );
    assert_eq!(old.unwrap_err().code(), "key_unavailable");
    // A computer joining now gets key 2 and a package under it.
    let late = e.joined(SCHOOL_A, &cred(), None).await;
    assert_eq!(late.content_key, k2);
    assert_eq!(
        package::key_number(&late.package_bytes().unwrap()).unwrap(),
        2
    );
}

#[tokio::test]
async fn removal_rotates_only_its_own_school() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    e.ready(SCHOOL_B).await;
    let a = cred();
    e.joined(SCHOOL_A, &a, None).await;
    let b = cred();
    e.joined(SCHOOL_B, &b, None).await;
    e.remove(&a).await;
    let k: ContentKey = e.get("key", &b).send().await.unwrap().json().await.unwrap();
    assert_eq!(k.number, 1);
}

#[tokio::test]
async fn removed_and_unknown_credentials_get_401() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    e.joined(SCHOOL_A, &c, Some("S1")).await;
    let status_body = json!({"device_id": c.id, "agent_version": "0.2.0", "locked": false, "stale": false, "results": []});
    let escrow_body = json!({"luks_uuid": LUKS, "recipient": RECIPIENT, "recovery_key_age": "x"});
    // Before removal the credential works.
    assert_eq!(e.get("key", &c).send().await.unwrap().status(), 200);
    e.remove(&c).await;
    for r in [
        e.get("settings?after=0", &c).send().await.unwrap(),
        e.get("key", &c).send().await.unwrap(),
        e.post("status", &c)
            .json(&status_body)
            .send()
            .await
            .unwrap(),
        e.post("escrow", &c)
            .json(&escrow_body)
            .send()
            .await
            .unwrap(),
    ] {
        assert_eq!(
            error_code(r).await,
            (StatusCode::UNAUTHORIZED, code::UNAUTHORIZED.into())
        );
    }
    // A removed device id cannot register again.
    let t = e.token("pat@a.example", Some(SCHOOL_A)).await;
    assert_eq!(
        error_code(e.join(&t, &c, Some("S1")).await).await.1,
        code::SECRET_MISMATCH
    );

    // Never registered, wrong secret, missing headers.
    let live = cred();
    e.joined(SCHOOL_A, &live, None).await;
    let wrong = Cred {
        id: live.id.clone(),
        secret: cred().secret,
    };
    for r in [
        e.get("key", &cred()).send().await.unwrap(),
        e.get("key", &wrong).send().await.unwrap(),
        e.http.get(e.url("key")).send().await.unwrap(),
        e.http
            .get(e.url("key"))
            .header(wire::HEADER_DEVICE, &live.id)
            .send()
            .await
            .unwrap(),
    ] {
        assert_eq!(r.status(), 401);
        assert_eq!(error_code(r).await.1, code::UNAUTHORIZED);
    }
}

fn sealed_key(n: u32) -> String {
    bundle::seal(&format!("test-recovery-key-{n}"), &[RECIPIENT.to_string()]).unwrap()
}

fn escrow_body(uuid: &str, age: &str) -> Value {
    json!({"luks_uuid": uuid, "recipient": RECIPIENT, "recovery_key_age": age})
}

#[tokio::test]
async fn escrow_stored_idempotent_and_listed() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    e.joined(SCHOOL_A, &c, None).await;
    let age = sealed_key(1);
    let r = e
        .post("escrow", &c)
        .json(&escrow_body(LUKS, &age))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let r = e
        .post("escrow", &c)
        .json(&escrow_body(LUKS, &age))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    let list = e.admin_get("escrows").await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["device_id"], c.id.as_str());
    assert_eq!(list[0]["luks_uuid"], LUKS);
}

#[tokio::test]
async fn escrow_validates() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    e.joined(SCHOOL_A, &c, None).await;
    let age = sealed_key(1);
    let other = "age1lggyhqrw2nlhcxprm67z43rta597azn8gknawjehu9d9dl0jq3yqqvfafg";
    for body in [
        escrow_body(
            LUKS,
            "cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv",
        ),
        escrow_body("0193A0C2-0000-7000-8000-000000000001", &age),
        escrow_body("nope", &age),
        json!({"luks_uuid": LUKS, "recipient": other, "recovery_key_age": age}),
        json!({"luks_uuid": LUKS, "recipient": RECIPIENT, "recovery_key_age": age, "extra": 1}),
        json!({"luks_uuid": LUKS}),
    ] {
        let r = e.post("escrow", &c).json(&body).send().await.unwrap();
        assert_eq!(r.status(), 400, "{body}");
        assert_eq!(error_code(r).await.1, code::INVALID);
    }
    assert!(e.admin_get("escrows").await.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn escrow_body_limit_4_kib() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    e.joined(SCHOOL_A, &c, None).await;
    let big = "x".repeat(5 * 1024);
    let r = e
        .post("escrow", &c)
        .json(&escrow_body(LUKS, &big))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
    assert_eq!(error_code(r).await.1, code::TOO_LARGE);
}

#[tokio::test]
async fn escrow_caps_at_20_per_30_days() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    e.joined(SCHOOL_A, &c, None).await;
    let first = sealed_key(0);
    for i in 0..20 {
        let age = if i == 0 { first.clone() } else { sealed_key(i) };
        let r = e
            .post("escrow", &c)
            .json(&escrow_body(LUKS, &age))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 204, "{i}");
    }
    let r = e
        .post("escrow", &c)
        .json(&escrow_body(LUKS, &sealed_key(99)))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 429);
    assert!(r.headers().contains_key("retry-after"));
    assert_eq!(error_code(r).await.1, code::TOO_MANY);
    // A repeat of a stored one is still 204; another device has its own count.
    let r = e
        .post("escrow", &c)
        .json(&escrow_body(LUKS, &first))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    let d = cred();
    e.joined(SCHOOL_A, &d, None).await;
    let r = e
        .post("escrow", &d)
        .json(&escrow_body(LUKS, &sealed_key(99)))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    assert_eq!(e.admin_get("escrows").await.as_array().unwrap().len(), 21);
}

fn status_body(device_id: &str) -> Value {
    json!({
        "device_id": device_id, "serial": null, "model": null, "os_version": "2027.1.0",
        "agent_version": "0.2.0", "settings_version": 1, "device_group": null, "locked": false,
        "last_fetch_ok": null, "stale": false, "os_pending_version": null, "quiet_since": null,
        "user_group": null,
        "results": [{"item": "wifi", "ok": true, "detail": null}]
    })
}

#[tokio::test]
async fn status_accepted_and_unknown_fields_ignored() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    e.joined(SCHOOL_A, &c, None).await;
    let mut body = status_body(&c.id);
    body["future_field"] = json!({"a": 1});
    let r = e.post("status", &c).json(&body).send().await.unwrap();
    assert_eq!(r.status(), 204);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let devices = e.admin_get("devices").await;
    assert_eq!(devices[0]["status"]["os_version"], "2027.1.0");
}

#[tokio::test]
async fn status_checks_device_header_limit_and_results() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    e.joined(SCHOOL_A, &c, None).await;
    // The header must equal the body's device_id.
    let r = e
        .post("status", &c)
        .json(&status_body("someone-else"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        (r.status().as_u16(), error_code(r).await.1.as_str()),
        (400, code::INVALID)
    );
    // 64 KiB limit.
    let mut big = status_body(&c.id);
    big["results"] = json!([{"item": "x", "ok": true, "detail": "d".repeat(70 * 1024)}]);
    let r = e.post("status", &c).json(&big).send().await.unwrap();
    assert_eq!(r.status(), 413);
    assert_eq!(error_code(r).await.1, code::TOO_LARGE);
    // Results beyond 200 are dropped; details are cut at 2048 bytes on a UTF-8 boundary.
    let mut many = status_body(&c.id);
    let results: Vec<Value> = (0..250)
        .map(|i| {
            let detail = if i == 0 {
                "€".repeat(1000)
            } else {
                "d".into()
            };
            json!({"item": format!("i{i}"), "ok": true, "detail": detail})
        })
        .collect();
    many["results"] = json!(results);
    let r = e.post("status", &c).json(&many).send().await.unwrap();
    assert_eq!(r.status(), 204);
    let devices = e.admin_get("devices").await;
    let stored = devices[0]["status"]["results"].as_array().unwrap();
    assert_eq!(stored.len(), 200);
    let detail = stored[0]["detail"].as_str().unwrap();
    assert_eq!(detail.len(), 2046, "cut at a character boundary below 2048");
    // Malformed.
    let r = e.post("status", &c).body("{").send().await.unwrap();
    assert_eq!(error_code(r).await.1, code::INVALID);
}

#[tokio::test]
async fn every_error_is_the_envelope_with_no_store() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    e.joined(SCHOOL_A, &c, None).await;
    // Unknown route and wrong method.
    let r = e.get("inbox?after=0", &c).send().await.unwrap();
    assert_eq!(
        error_code(r).await,
        (StatusCode::NOT_FOUND, code::NOT_AVAILABLE.into())
    );
    let r = e.http.get(e.url("join")).send().await.unwrap();
    assert_eq!(error_code(r).await.0, 405);
    // Admin errors too.
    let r = e
        .http
        .get(format!("{}/standin/devices", e.base))
        .send()
        .await
        .unwrap();
    assert_eq!(error_code(r).await.0, 401);
}

#[tokio::test]
async fn admin_api_needs_the_bearer_token() {
    let e = start().await;
    for r in [
        e.http
            .post(format!("{}/standin/schools", e.base))
            .json(&json!({"id": SCHOOL_A, "name": "A", "enabled": true}))
            .send()
            .await
            .unwrap(),
        e.http
            .get(format!("{}/standin/escrows", e.base))
            .bearer_auth("wrong")
            .send()
            .await
            .unwrap(),
    ] {
        assert_eq!(r.status(), 401);
    }
    assert_eq!(
        e.admin("remove", json!({"device_id": "nobody"}))
            .await
            .status(),
        404
    );
}

#[tokio::test]
async fn state_file_survives_a_restart_and_holds_no_secret() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("state.json");
    let e = start_with(Some(file.clone())).await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    let a = e.joined(SCHOOL_A, &c, Some("S1")).await;
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(
        !text.contains(&c.secret),
        "the device secret is never stored"
    );

    let e2 = start_with(Some(file)).await;
    let k: ContentKey = e2
        .get("key", &c)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(k, a.content_key);
    assert_eq!(
        e2.get("settings?after=0", &c)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let wrong = Cred {
        id: c.id.clone(),
        secret: cred().secret,
    };
    assert_eq!(e2.get("key", &wrong).send().await.unwrap().status(), 401);
}

#[tokio::test]
async fn devices_listing_never_shows_a_secret() {
    let e = start().await;
    e.ready(SCHOOL_A).await;
    let c = cred();
    e.joined(SCHOOL_A, &c, Some("S1")).await;
    let list = e.admin_get("devices").await;
    assert_eq!(list[0]["device_id"], c.id.as_str());
    assert_eq!(list[0]["school_id"], SCHOOL_A);
    assert_eq!(list[0]["serial"], "S1");
    assert_eq!(list[0]["removed"], false);
    assert!(!list.to_string().contains(&c.secret));
    e.remove(&c).await;
    assert_eq!(e.admin_get("devices").await[0]["removed"], true);
}
