//! The join at sign-in against the in-process stand-in platform (`core/standin`) and, for answers a correct platform
//! never gives, a wiremock platform. Each test names the model property (`join/spec/Join.tla`) it pins.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bundle::package::{self, ContentKey};
use bundle::vectors::{v2_content_key, v2_platform_signer, v2_settings_text};
use bundle::{Contents, Descriptor};
use chrono::{Duration as TimeDelta, Utc};
use serde_json::json;
use tokio::net::TcpListener;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::system::login::{EXPECTED_ORG_FILE, ORG_DIR};

pub(crate) const SCHOOL_A: &str = "00000000-0000-4000-8000-00000000000a";
pub(crate) const SCHOOL_B: &str = "00000000-0000-4000-8000-00000000000b";
const SCHOOL_OFF: &str = "00000000-0000-4000-8000-0000000000c0";
const SCHOOL_EMPTY: &str = "00000000-0000-4000-8000-0000000000d0";
pub(crate) const ADMIN: &str = "admin-token-for-tests";
pub(crate) const RECIPIENT: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
const USER: &str = "alice@a.example";

pub(crate) fn descriptor_text(base: &str, signer_seed: u8) -> String {
    let key = v2_platform_signer(signer_seed).trust_key().public_key;
    format!(
        "origin = \"{base}\"\nissuer = \"{base}\"\nclient_id = \"arbella-os\"\n\
         settings_keys = [\"{key}\"]\nescrow_recipient = \"{RECIPIENT}\"\n"
    )
}

pub(crate) fn descriptor_for(base: &str, signer_seed: u8) -> Descriptor {
    Descriptor::parse(&descriptor_text(base, signer_seed), true).unwrap()
}

/// The stand-in platform: schools A and B enabled with settings, one enabled without settings, one not enabled.
pub(crate) struct Platform {
    pub base: String,
}

/// Prints the agent's log lines in the test output (shown for a failing test) and keeps the agent's own lines of the
/// test's thread for [`take_lines`] (a `#[tokio::test]` runs the join and the stand-in on its thread).
struct TestLog;

thread_local! {
    static LINES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl log::Log for TestLog {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, r: &log::Record) {
        println!("[{}] {}", r.level(), r.args());
        if r.target().starts_with("agent") {
            LINES.with(|l| l.borrow_mut().push(r.args().to_string()));
        }
    }
    fn flush(&self) {}
}

/// The agent's log lines of this thread since the last call.
fn take_lines() -> Vec<String> {
    LINES.with(|l| std::mem::take(&mut *l.borrow_mut()))
}

impl Platform {
    pub(crate) async fn start() -> Platform {
        if log::set_logger(&TestLog).is_ok() {
            log::set_max_level(log::LevelFilter::Info);
        }
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(standin::serve(
            l,
            standin::Config {
                platform_seed: [1; 32],
                admin_token: ADMIN.into(),
                state_file: None,
                escrow_recipient: Some(RECIPIENT.into()),
            },
        ));
        let p = Platform { base };
        for (id, enabled) in [
            (SCHOOL_A, true),
            (SCHOOL_B, true),
            (SCHOOL_OFF, false),
            (SCHOOL_EMPTY, true),
        ] {
            p.admin(
                "schools",
                json!({"id": id, "name": format!("School {id}"), "enabled": enabled}),
            )
            .await;
        }
        p.publish(SCHOOL_A, "").await;
        p.publish(SCHOOL_B, "").await;
        p
    }

    pub(crate) async fn admin(&self, route: &str, body: serde_json::Value) -> serde_json::Value {
        let r = reqwest::Client::new()
            .post(format!("{}/standin/{route}", self.base))
            .bearer_auth(ADMIN)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{route}: {}", r.status());
        r.json().await.unwrap_or(serde_json::Value::Null)
    }

    /// What the platform answers about `school`'s licence from now on (the school is made when missing).
    pub(crate) async fn licence(&self, school: &str, licence: &str) {
        self.admin(
            "schools",
            json!({"id": school, "name": format!("School {school}"), "enabled": true, "licence": licence}),
        )
        .await;
    }

    /// Publishes settings for `school` (the stand-in stamps the header); returns the version.
    pub(crate) async fn publish(&self, school: &str, rest: &str) -> u64 {
        let v = self
            .admin(
                "publish",
                json!({"school_id": school, "settings_text": format!("[school]\nname = \"x\"\n{rest}"), "files": {}}),
            )
            .await;
        v["version"].as_u64().unwrap()
    }

    /// An access token for `login` in `org` (none: a person without a school).
    pub(crate) async fn token(&self, login: &str, org: Option<&str>) -> String {
        let v = self
            .admin("tokens", json!({"login_name": login, "org": org}))
            .await;
        v["access_token"].as_str().unwrap().to_string()
    }

    pub(crate) async fn devices(&self) -> Vec<serde_json::Value> {
        let r = reqwest::Client::new()
            .get(format!("{}/standin/devices", self.base))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        r.json().await.unwrap()
    }

    pub(crate) async fn escrows(&self) -> Vec<serde_json::Value> {
        let r = reqwest::Client::new()
            .get(format!("{}/standin/escrows", self.base))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        r.json().await.unwrap()
    }

    pub(crate) async fn remove(&self, device_id: &str) {
        self.admin("remove", json!({"device_id": device_id})).await;
    }
}

/// One computer: a system root, a state directory and DMI under a temporary directory.
pub(crate) struct Computer {
    pub tmp: tempfile::TempDir,
    pub descriptor: Descriptor,
    root: PathBuf,
    state: PathBuf,
    dmi: PathBuf,
}

impl Computer {
    pub(crate) fn new(origin: &str, serial: &str) -> Computer {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let c = Computer {
            state: root.join("var/lib/arbella-os"),
            dmi: tmp.path().join("dmi"),
            root,
            tmp,
            descriptor: descriptor_for(origin, 1),
        };
        std::fs::create_dir_all(c.dmi()).unwrap();
        // The image has /var/lib; the agent makes its own state directory below it.
        std::fs::create_dir_all(c.state().parent().unwrap()).unwrap();
        std::fs::write(c.dmi().join("product_serial"), format!("{serial}\n")).unwrap();
        std::fs::write(c.dmi().join("product_name"), "Test Laptop 14\n").unwrap();
        let join = c.root().join(JOIN_DIR);
        std::fs::create_dir_all(&join).unwrap();
        std::fs::set_permissions(&join, std::fs::Permissions::from_mode(0o700)).unwrap();
        c
    }

    pub(crate) fn root(&self) -> PathBuf {
        self.root.clone()
    }

    /// Puts the descriptor naming `origin` into the image, as a lab image (its origin may be plain http).
    pub(crate) fn install_descriptor(&self, origin: &str) {
        let at = self
            .root()
            .join(bundle::DESCRIPTOR_PATH.trim_start_matches('/'));
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, descriptor_text(origin, 1)).unwrap();
        let profile = self
            .root()
            .join(crate::luks::IMAGE_PROFILE.trim_start_matches('/'));
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        std::fs::write(profile, "lab\n").unwrap();
    }
    pub(crate) fn state(&self) -> PathBuf {
        self.state.clone()
    }
    pub(crate) fn dmi(&self) -> PathBuf {
        self.dmi.clone()
    }
    pub(crate) fn join_file(&self, user: &str) -> PathBuf {
        self.root().join(JOIN_DIR).join(format!("{user}.json"))
    }

    /// What the broker leaves after a grant: the token, the school and the expiry, 0600.
    pub(crate) fn hand_over(&self, user: &str, org: &str, token: &str) {
        self.hand_over_expiring(user, org, token, Utc::now() + TimeDelta::hours(1));
    }

    fn hand_over_expiring(&self, user: &str, org: &str, token: &str, at: chrono::DateTime<Utc>) {
        let p = self.join_file(user);
        std::fs::write(
            &p,
            json!({"org": org, "access_token": token, "expires_at": at.to_rfc3339()}).to_string(),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    pub(crate) fn ctx(&self) -> JoinCtx<'_> {
        self.ctx_owner(rustix::process::geteuid().as_raw())
    }

    fn ctx_owner(&self, owner: u32) -> JoinCtx<'_> {
        JoinCtx {
            root: &self.root,
            state_dir: &self.state,
            dmi_dir: &self.dmi,
            descriptor: &self.descriptor,
            owner,
        }
    }

    pub(crate) async fn join_as(&self, user: &str) -> Result<Joined, Refusal> {
        join(&self.ctx(), user, Utc::now()).await
    }

    /// Joins and returns the stored school; panics with the refusal otherwise.
    pub(crate) fn joins(&self, user: &str) -> impl std::future::Future<Output = School> + '_ {
        let user = user.to_string();
        async move {
            match self.join_as(&user).await {
                Ok(Joined::Now(s)) => s,
                other => panic!("{user} does not join: {other:?}"),
            }
        }
    }

    /// The school os-expected-org names (its last line; a comment comes before it).
    pub(crate) fn expected_org(&self) -> Option<String> {
        std::fs::read_to_string(self.root().join(ORG_DIR).join(EXPECTED_ORG_FILE))
            .ok()
            .map(|t| t.lines().last().unwrap_or("").to_string())
    }

    /// The device id of the selected school's credential.
    pub(crate) fn device_id(&self) -> String {
        self.schools()
            .selected()
            .unwrap()
            .credential
            .device_id
            .clone()
    }

    /// The credential of the joined school `id`.
    pub(crate) fn cred(&self, id: &str) -> crate::credential::DeviceCred {
        self.schools().get(id).unwrap().credential.clone()
    }

    pub(crate) fn schools(&self) -> school::Schools {
        school::load(&self.state()).unwrap()
    }

    /// The id of the selected school.
    pub(crate) fn selected(&self) -> Option<String> {
        self.schools().selected().map(|s| s.school_id.clone())
    }

    /// Every device secret in the index of schools (joined and pending).
    fn secrets(&self) -> Vec<String> {
        let Ok(b) = std::fs::read(self.state().join(school::SCHOOLS_FILE)) else {
            return vec![];
        };
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let mut out = vec![];
        for s in v["joined"].as_array().unwrap() {
            out.push(s["credential"]["secret"].as_str().unwrap().to_string());
        }
        for c in v["pending"].as_object().unwrap().values() {
            out.push(c["secret"].as_str().unwrap().to_string());
        }
        out
    }

    /// The join's answer was lost: the school's record is gone, its credential is the one made for its next join, and
    /// os-expected-org names the school selected without it (none: free). Only the test reaches into the index.
    pub(crate) fn forget_join(&self, id: &str) {
        let p = self.state().join(school::SCHOOLS_FILE);
        let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        let joined = v["joined"].as_array_mut().unwrap();
        let at = joined.iter().position(|s| s["school_id"] == id).unwrap();
        let rec = joined.remove(at);
        let next = joined.first().map(|s| s["school_id"].clone());
        v["pending"][id] = rec["credential"].clone();
        v["selected"] = next.clone().unwrap_or(serde_json::Value::Null);
        v["people"].as_object_mut().unwrap().retain(|_, s| s != id);
        std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
        let _ = match next {
            Some(n) => {
                crate::system::login::write_expected_org(&self.root(), n.as_str().unwrap()).unwrap()
            }
            None => crate::system::login::remove_expected_org(&self.root()).unwrap(),
        };
    }

    /// Nothing of a school is stored and the broker is not told of one: the computer is free.
    #[track_caller]
    pub(crate) fn assert_free(&self, why: &str) {
        assert!(self.schools().is_free(), "{why}: no school record");
        let pkgs = self.state().join(school::PACKAGES);
        assert!(
            std::fs::read_dir(&pkgs).map_or(true, |mut d| d.next().is_none()),
            "{why}: no stored envelope"
        );
        assert_eq!(self.expected_org(), None, "{why}: no os-expected-org");
    }
}

/// A platform that answers every join with `answer` (status 200) or with an error.
async fn fake_platform(status: u16, body: serde_json::Value) -> MockServer {
    let s = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/device/v2/join"))
        .respond_with(
            ResponseTemplate::new(status)
                .insert_header("cache-control", "no-store")
                .set_body_json(body),
        )
        .mount(&s)
        .await;
    s
}

/// A join answer whose envelope holds `settings_school`'s settings signed by `signer_seed` and sealed with `seal_key`,
/// naming `answer_school` and handing out `answer_key`.
fn crafted_answer(
    answer_school: &str,
    settings_school: &str,
    signer_seed: u8,
    seal_key: &ContentKey,
    answer_key: &ContentKey,
) -> serde_json::Value {
    let contents = Contents {
        manifest_text: v2_settings_text(settings_school, 1, false),
        files: Default::default(),
    };
    let archive = package::sign_package(&contents, &v2_platform_signer(signer_seed)).unwrap();
    let envelope = package::seal(&archive, seal_key, [7; 12]);
    json!({
        "school_id": answer_school,
        "school_name": "School A",
        "content_key": answer_key,
        "version": 1,
        "package": STANDARD.encode(envelope),
    })
}

fn other_key(number: u32) -> ContentKey {
    ContentKey {
        number,
        key: [0x5a; 32],
    }
}

// MemberHasSchoolSettings and MemberCanJoin's refusals: every refusal of the platform, every envelope that does not
// check out, and no answer, refuse the session and leave the computer free (nothing stored, no os-expected-org), with
// the sentence of that refusal. Mutations: "pam-session does not fail closed", "opening a package does not verify the
// signature or the school".
#[tokio::test]
async fn join_refusals_leave_computer_free() {
    let p = Platform::start().await;
    // Another computer of school A holds serial S-HELD.
    let holder = Computer::new(&p.base, "S-HELD");
    holder.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    holder.joins(USER).await;

    const SCHOOL_ENDED: &str = "00000000-0000-4000-8000-0000000000ee";
    p.licence(SCHOOL_ENDED, "ended").await;
    p.publish(SCHOOL_ENDED, "").await;

    struct Case {
        name: &'static str,
        org: &'static str,
        token: String,
        serial: &'static str,
        want: Refusal,
    }
    let cases = vec![
        Case {
            name: "no_school",
            org: SCHOOL_A,
            token: p.token("nobody@x.example", None).await,
            serial: "S1",
            want: Refusal::NoSchool,
        },
        Case {
            name: "school_not_enabled",
            org: SCHOOL_OFF,
            token: p.token(USER, Some(SCHOOL_OFF)).await,
            serial: "S2",
            want: Refusal::SchoolNotEnabled,
        },
        Case {
            name: "no_settings",
            org: SCHOOL_EMPTY,
            token: p.token(USER, Some(SCHOOL_EMPTY)).await,
            serial: "S3",
            want: Refusal::NoSettings,
        },
        Case {
            name: "licence_needed",
            org: SCHOOL_ENDED,
            token: p.token(USER, Some(SCHOOL_ENDED)).await,
            serial: "S7",
            want: Refusal::LicenceNeeded,
        },
        Case {
            name: "unauthorized",
            org: SCHOOL_A,
            token: "st-not-a-token".into(),
            serial: "S4",
            want: Refusal::Expired,
        },
    ];
    for c in cases {
        let pc = Computer::new(&p.base, c.serial);
        pc.hand_over(USER, c.org, &c.token);
        assert_eq!(pc.join_as(USER).await, Err(c.want), "{}", c.name);
        assert!(
            !pc.join_file(USER).exists(),
            "{}: the join file is used once",
            c.name
        );
        pc.assert_free(c.name);
    }

    // Envelopes that do not check out (a correct platform never sends them).
    let k1 = v2_content_key(1);
    let packages = [
        (
            "signature_invalid",
            crafted_answer(SCHOOL_A, SCHOOL_A, 2, &k1, &k1),
        ),
        (
            "school_mismatch",
            crafted_answer(SCHOOL_A, SCHOOL_B, 1, &k1, &k1),
        ),
        (
            "decrypt_failed",
            crafted_answer(SCHOOL_A, SCHOOL_A, 1, &k1, &other_key(1)),
        ),
        (
            "answer names another school than the token",
            crafted_answer(SCHOOL_B, SCHOOL_B, 1, &k1, &k1),
        ),
    ];
    for (name, answer) in packages {
        let s = fake_platform(200, answer).await;
        let pc = Computer::new(&s.uri(), "S5");
        pc.hand_over(USER, SCHOOL_A, "tok");
        assert_eq!(pc.join_as(USER).await, Err(Refusal::Failed), "{name}");
        pc.assert_free(name);
    }

    // No answer at all.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let pc = Computer::new(&closed, "S6");
    pc.hand_over(USER, SCHOOL_A, "tok");
    assert_eq!(pc.join_as(USER).await, Err(Refusal::Network));
    pc.assert_free("network");

    // Each refusal has its own sentence, and each is a msgid of os-system.
    for r in [
        Refusal::NoSchool,
        Refusal::SchoolNotEnabled,
        Refusal::NoSettings,
        Refusal::LicenceNeeded,
        Refusal::Expired,
        Refusal::Network,
        Refusal::Failed,
    ] {
        assert!(
            crate::i18n::AGENT_MSGIDS.contains(&r.msgid()),
            "{r:?} is translated"
        );
    }
}

// MemberHasSchoolSettings: when the join returns (and pam-session lets the session open) the school's settings, the
// key that opens them and the version are stored on the encrypted root, and only then is os-expected-org written.
#[tokio::test]
async fn session_opens_only_after_settings_stored() {
    let p = Platform::start().await;
    let pc = Computer::new(&p.base, "S1");
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    let s = pc.joins(USER).await;
    let stored = pc.schools().selected().expect("the school record").clone();
    assert_eq!(stored, s);
    assert_eq!(stored.school_id, SCHOOL_A);
    assert_eq!(stored.version, 1);
    let env = school::envelope(&pc.state(), &stored).unwrap();
    let opened = package::open(
        &env,
        &stored.keys,
        &pc.descriptor.trust(),
        SCHOOL_A,
        Some(stored.version),
    )
    .unwrap();
    assert_eq!(opened.version, 1);
    assert_eq!(
        pc.expected_org().as_deref().map(str::trim),
        Some(SCHOOL_A),
        "the broker now admits only school A"
    );
    let devices = p.devices().await;
    let me = devices
        .iter()
        .find(|d| d["device_id"] == pc.device_id())
        .expect("registered");
    assert_eq!(me["school_id"], SCHOOL_A);
    assert_eq!(me["serial"], "S1");
    assert_eq!(me["model"], "Test Laptop 14");

    // A held school does not join again.
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    assert_eq!(pc.join_as(USER).await, Ok(Joined::Held(SCHOOL_A.into())));
    assert_eq!(p.devices().await.len(), devices.len());
}

// MemberCanJoin (7a): a join whose answer was lost (nothing stored) is retried with the same credential and the
// platform gives the same answer (rule 6), not a second registration.
#[tokio::test]
async fn retried_join_is_idempotent() {
    let p = Platform::start().await;
    let pc = Computer::new(&p.base, "S1");
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    pc.joins(USER).await;
    let id = pc.device_id();
    // The answer is lost: the computer stored nothing.
    pc.forget_join(SCHOOL_A);
    std::fs::remove_dir_all(pc.state().join(school::PACKAGES)).unwrap();
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    pc.joins(USER).await;
    assert_eq!(pc.device_id(), id, "the same credential");
    assert_eq!(p.devices().await.len(), 1, "registered once");
}

// MemberCanJoin (7a), rule 6: a free computer whose credential was removed from a school (its erase lost the record
// but not the credential, or the school removed it) is answered secret_mismatch, makes a new credential and joins
// once more. Mutation: "the agent does not renew on secret_mismatch".
#[tokio::test]
async fn free_computer_renews_credential_on_secret_mismatch_once() {
    let p = Platform::start().await;
    let pc = Computer::new(&p.base, "S1");
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    pc.joins(USER).await;
    let old = pc.device_id();
    p.remove(&old).await;
    // The computer is free again, with its old credential for school A.
    pc.forget_join(SCHOOL_A);
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    pc.joins(USER).await;
    let new = pc.device_id();
    assert_ne!(new, old, "a new credential");
    assert!(p
        .devices()
        .await
        .iter()
        .any(|d| d["device_id"] == new.as_str() && d["removed"] == false));

    // A second secret_mismatch after the renewal refuses: one renewal per join.
    let s = fake_platform(
        403,
        json!({"error": {"code": "secret_mismatch", "message": "x"}}),
    )
    .await;
    let pc = Computer::new(&s.uri(), "S2");
    pc.hand_over(USER, SCHOOL_A, "tok");
    assert_eq!(pc.join_as(USER).await, Err(Refusal::Failed));
    let calls = s.received_requests().await.unwrap();
    assert_eq!(calls.len(), 2, "the join and one more after the renewal");
    let ids: Vec<_> = calls
        .iter()
        .map(|r| r.headers.get("x-arbella-device").unwrap().clone())
        .collect();
    assert_ne!(ids[0], ids[1], "the second join carries the new credential");
    pc.assert_free("second secret_mismatch");
}

// SerialHeldByOneSchool and MemberCanJoin: a computer without a serial (none, or a vendor placeholder) joins with
// serial null and takes no serial lock: two such computers join different schools.
#[tokio::test]
async fn null_serial_joins() {
    let p = Platform::start().await;
    let a = Computer::new(&p.base, "To Be Filled By O.E.M.");
    a.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    a.joins(USER).await;
    let b = Computer::new(&p.base, "x");
    std::fs::remove_file(b.dmi().join("product_serial")).unwrap();
    b.hand_over(
        "bob@b.example",
        SCHOOL_B,
        &p.token("bob@b.example", Some(SCHOOL_B)).await,
    );
    b.joins("bob@b.example").await;
    for d in p.devices().await {
        assert_eq!(d["serial"], serde_json::Value::Null, "{d}");
    }
}

// MemberHasSchoolSettings (the token pam-session joins with is the broker's, for this login, now): a join file of the
// wrong owner or mode, a symlink, a missing or expired one is refused, and any join file of that name is gone after.
#[tokio::test]
async fn join_token_file_checks() {
    let p = Platform::start().await;
    let me = rustix::process::geteuid().as_raw();
    let token = p.token(USER, Some(SCHOOL_A)).await;

    // Not owned by the expected owner (root in production).
    let pc = Computer::new(&p.base, "S1");
    pc.hand_over(USER, SCHOOL_A, &token);
    assert_eq!(
        join(&pc.ctx_owner(me + 1), USER, Utc::now()).await,
        Err(Refusal::Failed),
        "wrong owner"
    );
    pc.assert_free("wrong owner");

    // Readable by others.
    let pc = Computer::new(&p.base, "S1");
    pc.hand_over(USER, SCHOOL_A, &token);
    std::fs::set_permissions(pc.join_file(USER), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(pc.join_as(USER).await, Err(Refusal::Failed), "mode 0644");
    assert!(!pc.join_file(USER).exists());
    pc.assert_free("mode 0644");

    // A join directory others can enter.
    let pc = Computer::new(&p.base, "S1");
    pc.hand_over(USER, SCHOOL_A, &token);
    std::fs::set_permissions(
        pc.root().join(JOIN_DIR),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert_eq!(pc.join_as(USER).await, Err(Refusal::Failed), "dir 0755");
    pc.assert_free("dir 0755");

    // A symlink to a good file elsewhere.
    let pc = Computer::new(&p.base, "S1");
    pc.hand_over("other@a.example", SCHOOL_A, &token);
    std::os::unix::fs::symlink(pc.join_file("other@a.example"), pc.join_file(USER)).unwrap();
    assert_eq!(pc.join_as(USER).await, Err(Refusal::Failed), "symlink");
    assert!(
        std::fs::symlink_metadata(pc.join_file(USER)).is_err(),
        "the link is removed"
    );
    assert!(
        pc.join_file("other@a.example").exists(),
        "what it pointed to is not"
    );
    pc.assert_free("symlink");

    // Expired.
    let pc = Computer::new(&p.base, "S1");
    pc.hand_over_expiring(USER, SCHOOL_A, &token, Utc::now() - TimeDelta::seconds(1));
    assert_eq!(pc.join_as(USER).await, Err(Refusal::Expired), "expired");
    assert!(!pc.join_file(USER).exists());
    pc.assert_free("expired");

    // None: the broker could not hand the token over (pam-session fails closed).
    let pc = Computer::new(&p.base, "S1");
    assert_eq!(pc.join_as(USER).await, Err(Refusal::Failed), "missing");
    pc.assert_free("missing");

    // A login name that is not a file name.
    let pc = Computer::new(&p.base, "S1");
    assert_eq!(
        pc.join_as("../x@a.example").await,
        Err(Refusal::Failed),
        "path"
    );
    assert_eq!(p.devices().await.len(), 0, "no call reached the platform");
}

// EraseWins (6): the device credential, the content key and the envelope live only in the agent's state directory,
// which is on the encrypted root (`/var/lib/arbella-os`), private to root; nothing of them is written under `/run`,
// `/etc` or anywhere a factory reset (which wipes the encrypted root) would leave behind. Mutation: "the credential
// is kept on a partition the reset does not wipe" (the old seed partition, `/var/lib/os-seed`).
#[tokio::test]
async fn credential_and_keys_live_on_the_encrypted_root() {
    let state = crate::config::AgentConfig::default().state_dir;
    assert_eq!(state, PathBuf::from("/var/lib/arbella-os"));
    let p = Platform::start().await;
    let pc = Computer::new(&p.base, "S1");
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    let s = pc.joins(USER).await;
    let cred = pc.cred(SCHOOL_A);
    let env = school::envelope(&pc.state(), &s).unwrap();
    let key_b64 = serde_json::to_value(&s.keys[0]).unwrap()["key"]
        .as_str()
        .unwrap()
        .to_string();
    let secrets: [&[u8]; 3] = [cred.secret.as_bytes(), key_b64.as_bytes(), &env[..64]];
    let mut holders = Vec::new();
    for e in walkdir(pc.tmp.path()) {
        let bytes = std::fs::read(&e).unwrap();
        if secrets
            .iter()
            .any(|s| bytes.windows(s.len()).any(|w| w == *s))
        {
            let mode = std::fs::metadata(&e).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{} is private", e.display());
            holders.push(e);
        }
    }
    assert!(!holders.is_empty());
    for h in &holders {
        assert!(
            h.starts_with(pc.state()),
            "{} is outside the state directory",
            h.display()
        );
    }
    assert!(!pc.root().join("var/lib/os-seed").exists());
}

fn walkdir(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let t = e.file_type().unwrap();
        if t.is_dir() {
            out.extend(walkdir(&e.path()));
        } else if t.is_file() {
            out.push(e.path());
        }
    }
    out
}

/// What the broker leaves for pam-session's user layer after a grant: the issuer facts of `user` naming `org`.
fn put_facts(pc: &Computer, user: &str, org: &str) {
    let d = pc.root().join(crate::user_layer::FACTS_DIR);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    let p = d.join(format!("{user}.json"));
    std::fs::write(
        &p,
        json!({"version": 1, "user": user, "granted_at": Utc::now().timestamp(),
               "facts": {"sub": "s1", "org": org}})
        .to_string(),
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

// MemberHasSchoolSettings, the broker's side: whenever a school record exists, os-expected-org exists and names its
// school. The join writes os-expected-org before it stores the record: when that write fails nothing is stored and
// the session is refused; when storing fails os-expected-org is removed again (the computer stays free).
#[tokio::test]
async fn joined_computer_is_never_free_to_the_broker() {
    let p = Platform::start().await;
    // os-expected-org cannot be written.
    let pc = Computer::new(&p.base, "S1");
    std::fs::create_dir_all(pc.root().join("etc")).unwrap();
    std::fs::write(pc.root().join("etc/authd"), "not a directory").unwrap();
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    assert_eq!(pc.join_as(USER).await, Err(Refusal::Failed));
    assert!(pc.schools().is_free(), "nothing stored");

    // The record cannot be stored.
    let pc = Computer::new(&p.base, "S2");
    std::fs::create_dir_all(pc.state()).unwrap();
    std::fs::write(pc.state().join(school::PACKAGES), "not a directory").unwrap();
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    assert_eq!(pc.join_as(USER).await, Err(Refusal::Failed));
    assert!(pc.schools().is_free());
    assert_eq!(pc.expected_org(), None, "os-expected-org is rolled back");

    // A joined computer whose os-expected-org went missing writes it again at the next sign-in.
    let pc = Computer::new(&p.base, "S3");
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    pc.joins(USER).await;
    std::fs::remove_file(pc.root().join(ORG_DIR).join(EXPECTED_ORG_FILE)).unwrap();
    assert_eq!(pc.join_as(USER).await, Ok(Joined::Held(SCHOOL_A.into())));
    assert_eq!(pc.expected_org().as_deref().map(str::trim), Some(SCHOOL_A));
}

// SignInHeld and SessionInSelected: a sign-in whose school the computer holds selects that school (the index, the
// account's school and os-expected-org name it) and opens without the network; the join file's token is deleted
// unused. The school is the join file's org, else the person's facts' org, else (a known person's card) the selected
// one. Mutation: "SignInHeld does not select".
#[tokio::test]
async fn sign_in_held_selects_that_school() {
    let p = Platform::start().await;
    let pc = Computer::new(&p.base, "S1");
    let bob = "bob@b.example";
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    pc.joins(USER).await;
    pc.hand_over(bob, SCHOOL_B, &p.token(bob, Some(SCHOOL_B)).await);
    pc.joins(bob).await;
    assert_eq!(pc.selected().as_deref(), Some(SCHOOL_B));
    let devices = p.devices().await.len();

    // The join file names A.
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    assert_eq!(pc.join_as(USER).await, Ok(Joined::Held(SCHOOL_A.into())));
    assert!(!pc.join_file(USER).exists(), "the token is gone");
    assert_eq!(pc.selected().as_deref(), Some(SCHOOL_A));
    assert_eq!(pc.expected_org().as_deref(), Some(SCHOOL_A));
    assert_eq!(pc.schools().school_of(USER).unwrap().school_id, SCHOOL_A);

    // No join file: the facts name B.
    put_facts(&pc, bob, SCHOOL_B);
    assert_eq!(pc.join_as(bob).await, Ok(Joined::Held(SCHOOL_B.into())));
    assert_eq!(pc.selected().as_deref(), Some(SCHOOL_B));
    assert_eq!(pc.expected_org().as_deref(), Some(SCHOOL_B));
    assert!(
        pc.root()
            .join(crate::user_layer::FACTS_DIR)
            .join(format!("{bob}.json"))
            .exists(),
        "the facts stay for the user layer"
    );

    assert_eq!(p.devices().await.len(), devices, "no join call");
}

// What the broker leaves of the person's facts when it has none to give: no file, or one that says why.
#[derive(Debug, Clone, Copy)]
enum NoFacts {
    Missing,
    Failed,
}

const NO_FACTS: [NoFacts; 2] = [NoFacts::Missing, NoFacts::Failed];

fn no_facts(pc: &Computer, user: &str, how: NoFacts) {
    put_facts(pc, user, SCHOOL_A);
    let file = pc
        .root()
        .join(crate::user_layer::FACTS_DIR)
        .join(format!("{user}.json"));
    match how {
        NoFacts::Missing => std::fs::remove_file(&file),
        NoFacts::Failed => std::fs::write(
            &file,
            json!({"version": 1, "user": user, "granted_at": Utc::now().timestamp(),
                   "error": "the userinfo request failed"})
            .to_string(),
        ),
    }
    .unwrap();
}

const BOB: &str = "bob@b.example";

// USER is recorded in A, BOB in B; B is selected.
async fn two_schools(p: &Platform) -> Computer {
    let pc = Computer::new(&p.base, "S1");
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    pc.joins(USER).await;
    pc.hand_over(BOB, SCHOOL_B, &p.token(BOB, Some(SCHOOL_B)).await);
    pc.joins(BOB).await;
    pc
}

// Without the person's facts their school is the one this computer has on record for them, and it must be the selected
// one: the person signs in, and nothing else of the schools changes.
#[tokio::test]
async fn without_facts_a_person_of_the_selected_school_signs_in() {
    let p = Platform::start().await;
    let pc = Computer::new(&p.base, "S1");
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    pc.joins(USER).await;
    for how in NO_FACTS {
        no_facts(&pc, USER, how);
        assert_eq!(
            pc.join_as(USER).await,
            Ok(Joined::Held(SCHOOL_A.into())),
            "the only school, {how:?}"
        );
    }

    let pc = two_schools(&p).await;
    let before = pc.schools();
    for how in NO_FACTS {
        no_facts(&pc, BOB, how);
        assert_eq!(
            pc.join_as(BOB).await,
            Ok(Joined::Held(SCHOOL_B.into())),
            "one of two schools, {how:?}"
        );
        assert_eq!(pc.schools(), before);
    }
}

// Without facts a sign-in never changes the school on a person's record and never selects a school.
#[tokio::test]
async fn without_facts_the_record_and_the_selection_stay() {
    let p = Platform::start().await;
    let pc = two_schools(&p).await;
    let before = pc.schools();
    for how in NO_FACTS {
        no_facts(&pc, USER, how);
        let joined = pc.join_as(USER).await;
        assert_eq!(pc.schools(), before, "{how:?}");
        assert_eq!(pc.expected_org().as_deref(), Some(SCHOOL_B), "{how:?}");
        assert_eq!(joined, Err(Refusal::Failed), "{how:?}");
    }
}

fn remove_school_a(lock: &school::Lock, pc: &Computer) -> anyhow::Result<bool> {
    let r = crate::runner::FakeRunner::new();
    let keep = crate::removal::Homes::Keep;
    crate::removal::remove_locally(lock, &pc.root(), SCHOOL_A, keep, &r)
}

// Without facts a person this computer has no record of is refused, and none is made: somebody it never saw, and
// somebody whose school was removed while their card was open.
#[tokio::test]
async fn without_facts_a_person_without_a_record_is_refused() {
    let p = Platform::start().await;
    let pc = two_schools(&p).await;
    let lock = school::lock(&pc.state(), school::LOCK_TIMEOUT).unwrap();
    assert!(remove_school_a(&lock, &pc).unwrap());
    drop(lock);
    let before = pc.schools();
    for user in ["carol@b.example", USER] {
        for how in NO_FACTS {
            no_facts(&pc, user, how);
            let joined = pc.join_as(user).await;
            assert_eq!(pc.schools(), before, "{user}, {how:?}");
            assert_eq!(joined, Err(Refusal::Failed), "{user}, {how:?}");
        }
    }
}

// Facts that name a school the computer no longer holds do not open another one's session.
#[tokio::test]
async fn facts_of_a_removed_school_are_refused() {
    let p = Platform::start().await;
    let pc = two_schools(&p).await;
    let lock = school::lock(&pc.state(), school::LOCK_TIMEOUT).unwrap();
    assert!(remove_school_a(&lock, &pc).unwrap());
    drop(lock);
    let before = pc.schools();
    put_facts(&pc, USER, SCHOOL_A);
    assert_eq!(pc.join_as(USER).await, Err(Refusal::Failed));
    assert_eq!(pc.schools(), before);
}

// SignInJoin, CommitSecond and SchoolKeepsItsOwn: a sign-in of a school the computer does not hold joins it with a new
// credential for that school only; the first school's credential, key and package stay; the new school is last in
// join order, selected, named by os-expected-org and the account's school. Mutation: "one credential for all
// schools".
#[tokio::test]
async fn sign_in_joins_a_second_school_with_its_own_credential() {
    let p = Platform::start().await;
    let pc = Computer::new(&p.base, "S1");
    let bob = "bob@b.example";
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    let a = pc.joins(USER).await;
    pc.hand_over(bob, SCHOOL_B, &p.token(bob, Some(SCHOOL_B)).await);
    let b = pc.joins(bob).await;
    assert_ne!(a.credential.device_id, b.credential.device_id);
    let s = pc.schools();
    assert_eq!(s.get(SCHOOL_A).unwrap(), &a, "A is as it was");
    let ids: Vec<_> = s.joined().iter().map(|x| x.school_id.as_str()).collect();
    assert_eq!(ids, [SCHOOL_A, SCHOOL_B]);
    assert_eq!(pc.selected().as_deref(), Some(SCHOOL_B));
    assert_eq!(pc.expected_org().as_deref(), Some(SCHOOL_B));
    assert_eq!(s.school_of(bob).unwrap().school_id, SCHOOL_B);
    assert_eq!(s.school_of(USER).unwrap().school_id, SCHOOL_A);
    let env = school::envelope(&pc.state(), &a).unwrap();
    package::open(&env, &a.keys, &pc.descriptor.trust(), SCHOOL_A, None).unwrap();
    let devices = p.devices().await;
    for (id, cred) in [(SCHOOL_A, &a.credential), (SCHOOL_B, &b.credential)] {
        let d = devices
            .iter()
            .find(|d| d["device_id"] == cred.device_id.as_str())
            .unwrap();
        assert_eq!(d["school_id"], id);
        assert_eq!(d["serial"], "S1");
    }
    // The public view lists both, in join order.
    let v: school::PublicSchools =
        serde_json::from_slice(&std::fs::read(pc.root().join(school::PUBLIC_FILE)).unwrap())
            .unwrap();
    assert_eq!(v.selected, SCHOOL_B);
    assert_eq!(v.schools.len(), 2);
}

// CommitFirst before CommitSecond, ExpectedOrgNeverFree: on a computer that holds A, a join of B whose os-expected-org
// cannot be written stores nothing of B; one whose record cannot be stored writes os-expected-org back for A. Either
// way A stays selected. Mutation: "CommitSecond before CommitFirst".
#[tokio::test]
async fn commit_first_then_second_on_a_joined_computer() {
    let p = Platform::start().await;
    let bob = "bob@b.example";

    let pc = Computer::new(&p.base, "S1");
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    pc.joins(USER).await;
    let org = pc.root().join(ORG_DIR).join(EXPECTED_ORG_FILE);
    std::fs::remove_file(&org).unwrap();
    std::fs::create_dir(&org).unwrap();
    pc.hand_over(bob, SCHOOL_B, &p.token(bob, Some(SCHOOL_B)).await);
    assert_eq!(pc.join_as(bob).await, Err(Refusal::Failed));
    assert!(pc.schools().get(SCHOOL_B).is_none(), "nothing of B stored");
    assert_eq!(pc.selected().as_deref(), Some(SCHOOL_A));

    let pc = Computer::new(&p.base, "S2");
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    pc.joins(USER).await;
    std::fs::remove_dir_all(pc.state().join(school::PACKAGES)).unwrap();
    std::fs::write(pc.state().join(school::PACKAGES), "not a directory").unwrap();
    pc.hand_over(bob, SCHOOL_B, &p.token(bob, Some(SCHOOL_B)).await);
    assert_eq!(pc.join_as(bob).await, Err(Refusal::Failed));
    assert!(pc.schools().get(SCHOOL_B).is_none());
    assert_eq!(pc.selected().as_deref(), Some(SCHOOL_A));
    assert_eq!(
        pc.expected_org().as_deref(),
        Some(SCHOOL_A),
        "os-expected-org names the selected school again"
    );
}

// RenewOnMismatch, only for a school not joined: secret_mismatch on the join of B renews B's credential; A's is never
// renewed (a held school is selected without any call). Mutation: "renewal replaces a joined school's credential".
#[tokio::test]
async fn renewal_only_for_an_unjoined_school() {
    let p = Platform::start().await;
    let mut pc = Computer::new(&p.base, "S1");
    pc.hand_over(USER, SCHOOL_A, &p.token(USER, Some(SCHOOL_A)).await);
    pc.joins(USER).await;
    let a = pc.cred(SCHOOL_A);
    let s = fake_platform(
        403,
        json!({"error": {"code": "secret_mismatch", "message": "x"}}),
    )
    .await;
    pc.descriptor = descriptor_for(&s.uri(), 1);
    let bob = "bob@b.example";
    pc.hand_over(bob, SCHOOL_B, "tok");
    assert_eq!(pc.join_as(bob).await, Err(Refusal::Failed));
    let calls = s.received_requests().await.unwrap();
    let ids: Vec<_> = calls
        .iter()
        .map(|r| {
            r.headers
                .get("x-arbella-device")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1], "B's credential renewed");
    assert!(!ids.contains(&a.device_id), "A's credential is not B's");
    assert_eq!(pc.cred(SCHOOL_A), a, "A's credential stays");
    pc.hand_over(USER, SCHOOL_A, "tok");
    assert_eq!(pc.join_as(USER).await, Ok(Joined::Held(SCHOOL_A.into())));
    assert_eq!(
        s.received_requests().await.unwrap().len(),
        2,
        "no call for a held school"
    );
    assert_eq!(pc.cred(SCHOOL_A), a);
}

// EndNew: the end of a sign-in removes the new person's marker; none is no error.
#[test]
fn end_new_person_removes_the_marker() {
    let t = tempfile::tempdir().unwrap();
    let m = t.path().join(NEW_PERSON);
    std::fs::create_dir_all(m.parent().unwrap()).unwrap();
    std::fs::write(&m, "").unwrap();
    end_new_person(t.path());
    assert!(!m.exists());
    end_new_person(t.path());
}

// EndNew: whatever the sign-in's outcome, its token and the new person's marker go. Here the image's descriptor is
// missing, so the sign-in is refused before the join reads anything; the broker wrote the join file all the same.
#[test]
fn a_refused_sign_in_leaves_no_token_behind() {
    let pc = Computer::new("http://127.0.0.1:9", "S-TOKEN");
    pc.hand_over(USER, SCHOOL_A, "access-token");
    let m = pc.root().join(NEW_PERSON);
    std::fs::create_dir_all(m.parent().unwrap()).unwrap();
    std::fs::write(&m, "").unwrap();
    assert!(sign_in_at(&pc.root(), USER).is_some());
    assert!(!pc.join_file(USER).exists(), "the token is gone");
    assert!(!m.exists());
}

// pam-session's outcome is in the journal (the lab reads it there): the refusal's code, no answer, the renewal on
// secret_mismatch and the joined school; never the access token or the device secret.
#[tokio::test]
async fn join_outcomes_are_logged_without_secrets() {
    let p = Platform::start().await;
    take_lines();
    let mut secrets = vec![];
    /// Notes the computer's device secret and checks that a line has `want`.
    fn joined(
        secrets: &mut Vec<String>,
        pc: &Computer,
        lines: Vec<String>,
        want: &str,
    ) -> Vec<String> {
        secrets.extend(pc.secrets());
        assert!(
            lines.iter().any(|l| l.contains(want)),
            "a line with {want:?} in {lines:?}"
        );
        lines
    }
    let mut all = vec![];

    let pc = Computer::new(&p.base, "S1");
    let token = p.token(USER, Some(SCHOOL_A)).await;
    secrets.push(token.clone());
    pc.hand_over(USER, SCHOOL_A, &token);
    pc.joins(USER).await;
    all.extend(joined(
        &mut secrets,
        &pc,
        take_lines(),
        &format!("joined school {SCHOOL_A}"),
    ));

    let carol = "carol@off.example";
    let token = p.token(carol, Some(SCHOOL_OFF)).await;
    secrets.push(token.clone());
    let pc = Computer::new(&p.base, "S2");
    pc.hand_over(carol, SCHOOL_OFF, &token);
    assert_eq!(pc.join_as(carol).await, Err(Refusal::SchoolNotEnabled));
    all.extend(joined(
        &mut secrets,
        &pc,
        take_lines(),
        "join refused: school_not_enabled",
    ));

    let pc = Computer::new("http://127.0.0.1:9", "S3");
    pc.hand_over(USER, SCHOOL_A, "token-to-nowhere-5e1f");
    secrets.push("token-to-nowhere-5e1f".into());
    assert_eq!(pc.join_as(USER).await, Err(Refusal::Network));
    all.extend(joined(
        &mut secrets,
        &pc,
        take_lines(),
        "join: no answer from the platform",
    ));

    let s = fake_platform(
        403,
        json!({"error": {"code": "secret_mismatch", "message": "x"}}),
    )
    .await;
    let pc = Computer::new(&s.uri(), "S4");
    pc.hand_over(USER, SCHOOL_A, "token-mismatch-77c2");
    secrets.push("token-mismatch-77c2".into());
    assert_eq!(pc.join_as(USER).await, Err(Refusal::Failed));
    let lines = joined(
        &mut secrets,
        &pc,
        take_lines(),
        "making a new device credential",
    );
    assert!(lines
        .iter()
        .any(|l| l.contains("join refused: secret_mismatch")));
    all.extend(lines);

    for secret in &secrets {
        for l in &all {
            assert!(!l.contains(secret.as_str()), "a secret in {l:?}");
        }
    }
}
