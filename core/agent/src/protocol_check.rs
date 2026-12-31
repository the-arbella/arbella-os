//! `protocol-check`: the conformance run of protocol v2 (`docs/protocol.md` §8). It drives a
//! platform through join, a second school with the same serial, fetch, status, escrow, and the removal of a computer
//! with its key rotation, and reports each step as JSON ([`CheckReport`]).
//!
//! The platform is not ours to administer, so two operator commands do what only the platform's
//! side can: `--token-cmd` prints an access token for a person (`member-a` or `member-b`)
//! and `--remove-cmd` removes a computer from its school. Each runs as
//! `sh -c "<CMD> \"$@\"" sh ARG`: the argument is appended to the command line.
//!
//! The run writes only under DIR: `DIR/state/last-run.json` (0600 in a 0700 folder) names the
//! serial and the device ids of the run, never a secret, so an operator can clean up what the
//! run registered. Every run uses fresh credentials and a fresh serial. Neither a token, a
//! device secret nor a content key appears in the report. `http://` is allowed only to
//! `127.0.0.1`, `::1`, `localhost` or a name under `.localhost`; any other `http://` refuses
//! every step locally and sends nothing.

use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bundle::package::{self, ContentKey};
use bundle::wire::{
    self, JoinAnswer, JoinRequest, Status, StatusAnswer, SupportAnswer, SupportLogs, SupportRequest,
};
use bundle::{Descriptor, ItemResult, TrustKey};
use reqwest::{Client, Method};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

/// The version of the report's shape.
pub const PROTOCOL_CHECK: u32 = 2;
const CMD_TIMEOUT: Duration = Duration::from_secs(60);
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_TOKEN_BYTES: usize = 4096;
const STATE: &str = "state";
const RECORD_FILE: &str = "last-run.json";

use crate::client::{self, Auth, Reply};
use crate::credential::DeviceCred;
use crate::safefs;

/// What `agent protocol-check` was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckInput {
    /// The platform's origin (`--platform`).
    pub platform: String,
    /// The descriptor file the platform's trust comes from (`--descriptor`).
    pub descriptor: PathBuf,
    /// Prints an access token for `member-a` or `member-b` (`--token-cmd`).
    pub token_cmd: String,
    /// Removes the computer with the device id it is given (`--remove-cmd`).
    pub remove_cmd: String,
    /// Where the run keeps its record (`DIR`).
    pub dir: PathBuf,
}

/// One JSON report: every step, in order. `detail` is for people; it never holds a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub protocol_check: u32,
    pub agent_version: String,
    pub platform: String,
    /// Every step is ok.
    pub ok: bool,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub step: String,
    pub ok: bool,
    pub detail: String,
}

/// `server_url` is `http://` to a loopback host (`bundle::descriptor::is_loopback_host`).
fn is_lab(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| {
        u.scheme() == "http"
            && u.host_str()
                .is_some_and(bundle::descriptor::is_loopback_host)
    })
}

fn is_https(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| u.scheme() == "https")
}

/// The computer's credential (the agent's own type, [`crate::credential::DeviceCred`]).
type Cred = DeviceCred;

/// A fresh credential for each computer of the run.
fn fresh_cred() -> Cred {
    DeviceCred::fresh().expect("system randomness")
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).expect("system randomness");
    b
}

/// The checks of an answer this run makes (the answer itself is [`client::Reply`]).
trait Expect {
    fn expect(&self, status: u16) -> Result<(), String>;
    fn expect_error(&self, status: u16, code: &str) -> Result<(), String>;
    fn doc<T: serde::de::DeserializeOwned>(&self) -> Result<T, String>;
}

impl Expect for Reply {
    fn expect(&self, status: u16) -> Result<(), String> {
        if self.status != status {
            return Err(format!(
                "expected {status}, got {} {}",
                self.status,
                self.code().unwrap_or_default()
            ));
        }
        if !self.no_store {
            return Err("the answer lacks Cache-Control: no-store".into());
        }
        Ok(())
    }

    /// An error answer: the status, the envelope's code and `no-store`.
    fn expect_error(&self, status: u16, code: &str) -> Result<(), String> {
        let got = self.code();
        if self.status != status || got.as_deref() != Some(code) {
            return Err(format!(
                "expected {status} {code}, got {} {}",
                self.status,
                got.unwrap_or_else(|| "(no JSON error envelope)".into())
            ));
        }
        if !self.no_store {
            return Err("the error lacks Cache-Control: no-store".into());
        }
        Ok(())
    }

    fn doc<T: serde::de::DeserializeOwned>(&self) -> Result<T, String> {
        serde_json::from_slice(&self.body)
            .map_err(|_| "the answer is not the documented JSON".into())
    }
}

/// What the answer to a status report says. Any 2xx is a success (§4.4), as for the agent's own report; only a whole 200
/// says something of the licence.
fn status_said(r: &Reply) -> Result<String, String> {
    if !(200..300).contains(&r.status) {
        return Err(format!(
            "expected 2xx, got {} {}",
            r.status,
            r.code().unwrap_or_default()
        ));
    }
    r.expect(r.status)?;
    Ok(match r.doc::<StatusAnswer>() {
        Ok(a) if r.status == 200 => format!("200, licence {:?}", a.licence),
        _ => format!("{}, nothing of the licence", r.status),
    })
}

struct Run {
    client: Client,
    base: String,
    token_cmd: String,
    remove_cmd: String,
    trust: Vec<TrustKey>,
    recipient: String,
    serial: String,
    /// The ids of every computer the run registered (never the secrets).
    device_ids: Vec<String>,
    steps: Vec<Step>,
    /// Every secret handed out, removed from any text the report would carry.
    secrets: Vec<String>,
    // What earlier steps learned.
    a: Option<Joined>,
}

/// A computer that joined: its credential and what the answer said.
struct Joined {
    cred: Cred,
    school_id: String,
    key: ContentKey,
    version: u64,
}

impl Run {
    fn record(&mut self, name: &str, r: Result<String, String>) {
        let (ok, mut detail) = match r {
            Ok(d) => (true, d),
            Err(d) => (false, d),
        };
        for s in self.secrets.iter().filter(|s| !s.is_empty()) {
            detail = detail.replace(s.as_str(), "<redacted>");
        }
        self.steps.push(Step {
            step: name.into(),
            ok,
            detail,
        });
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        auth: Auth<'_>,
        body: Option<Vec<u8>>,
    ) -> Result<Reply, String> {
        client::call(
            &self.client,
            &self.base,
            method,
            path,
            auth,
            body,
            bundle::package::MAX_ENVELOPE_BYTES * 2,
        )
        .await
        .map_err(|e| format!("{e:#}"))
    }

    /// Runs an operator command with `arg` appended; stdout is its answer.
    async fn operator(&self, cmd: &str, arg: &str) -> Result<String, String> {
        let mut c = tokio::process::Command::new("sh");
        c.arg("-c")
            .arg(format!("{cmd} \"$@\""))
            .arg("sh")
            .arg(arg)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true);
        let out = tokio::time::timeout(CMD_TIMEOUT, c.output())
            .await
            .map_err(|_| format!("the command for {arg} ran longer than 60 s"))?
            .map_err(|e| format!("the command for {arg} did not start: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "the command for {arg} failed ({})",
                out.status
                    .code()
                    .map_or("killed by a signal".to_string(), |c| format!("exit {c}"))
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    /// An access token for a kind of person.
    async fn token(&mut self, who: &str) -> Result<String, String> {
        let t = self.operator(&self.token_cmd.clone(), who).await?;
        if t.is_empty() || t.len() > MAX_TOKEN_BYTES || !t.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!(
                "the token command for {who} printed no usable token (printable ASCII, 1-{MAX_TOKEN_BYTES} bytes)"
            ));
        }
        self.secrets.push(t.clone());
        Ok(t)
    }

    fn track(&mut self, c: &Cred) {
        self.secrets.push(c.secret.clone());
        self.device_ids.push(c.device_id.clone());
    }

    /// §5.3 steps 1-6 with the keys given; the error is the refusal code of §5.4.
    fn open(
        &self,
        envelope: &[u8],
        keys: &[ContentKey],
        school: &str,
    ) -> Result<package::Opened, String> {
        package::open(envelope, keys, &self.trust, school, None).map_err(|e| e.code().to_string())
    }

    /// `POST join` and the checks every successful answer must pass: the package opens with the
    /// returned key and the descriptor's trust, and its version is the answer's.
    async fn join(
        &mut self,
        who: &str,
        c: &Cred,
        serial: Option<&str>,
    ) -> Result<JoinAnswer, String> {
        let token = self.token(who).await?;
        let body = serde_json::to_vec(&JoinRequest {
            serial: serial.map(String::from),
            model: Some("protocol-check".into()),
        })
        .expect("serializes");
        let r = self
            .call(Method::POST, "join", Auth::Join(&token, c), Some(body))
            .await?;
        r.expect(200)?;
        let a: JoinAnswer = r.doc()?;
        self.secrets.push(URL_SAFE_NO_PAD.encode(a.content_key.key));
        let env = a.package_bytes()?;
        let opened = self
            .open(&env, std::slice::from_ref(&a.content_key), &a.school_id)
            .map_err(|code| format!("the package does not open: {code}"))?;
        if opened.version != a.version {
            return Err(format!(
                "the answer says version {} but the package is version {}",
                a.version, opened.version
            ));
        }
        Ok(a)
    }

    async fn steps(&mut self) {
        let serial = self.serial.clone();
        // join as a member of school A.
        let cred_a = fresh_cred();
        self.track(&cred_a);
        let joined = self.join("member-a", &cred_a, Some(&serial)).await;
        let a = match joined {
            Ok(a) => {
                let d = format!(
                    "school {} version {} key {}",
                    a.school_id, a.version, a.content_key.number
                );
                self.record("join", Ok(d));
                Joined {
                    cred: cred_a,
                    school_id: a.school_id,
                    key: a.content_key,
                    version: a.version,
                }
            }
            Err(e) => {
                self.record("join", Err(e));
                self.record(
                    "remaining",
                    Err("no further step can run without a first join".into()),
                );
                return;
            }
        };
        self.a = Some(a);

        let r = self.rejoin().await;
        self.record("retried_join", r);

        let cb = fresh_cred();
        self.track(&cb);
        let r = self.second_school_same_serial(&cb).await;
        self.record("second_school_same_serial", r);

        let r = self.second_computer().await;
        let second = match r {
            Ok((c, d)) => {
                self.record("second_computer", Ok(d));
                Some(c)
            }
            Err(e) => {
                self.record("second_computer", Err(e));
                None
            }
        };

        let r = self.fetch_settings().await;
        self.record("settings", r);
        let r = self.settings_current().await;
        self.record("settings_current", r);
        let r = self.fetch_key().await;
        self.record("key", r);
        let r = self.send_status().await;
        self.record("status", r);
        let r = self.escrow().await;
        self.record("escrow", r);
        let r = self.support_signed_in().await;
        self.record("support", r);
        let r = self.support_refused_credential().await;
        self.record("support_credential_refused", r);
        let r = self.support_invalid_requests().await;
        self.record("support_invalid_requests", r);

        let r = self.remove().await;
        self.record("removal", r);
        let r = self.removed_refused().await;
        self.record("removed_credential_refused", r);
        match second {
            Some(c) => {
                let r = self.rotation(&c).await;
                self.record("key_rotated", r);
            }
            None => self.record(
                "key_rotated",
                Err("skipped: the second computer did not join".into()),
            ),
        }
        // Last: it uses up this address's budget of tickets without credential for an hour.
        let r = self.support_without_credential().await;
        self.record("support_without_credential", r);
    }

    fn a(&self) -> Result<&Joined, String> {
        self.a.as_ref().ok_or_else(|| "no first join".to_string())
    }

    async fn rejoin(&mut self) -> Result<String, String> {
        let (cred, school, version, key) = {
            let a = self.a()?;
            (
                a.cred.clone(),
                a.school_id.clone(),
                a.version,
                a.key.clone(),
            )
        };
        let serial = self.serial.clone();
        let again = self.join("member-a", &cred, Some(&serial)).await?;
        if again.school_id != school || again.version != version || again.content_key != key {
            return Err("the retried join answered differently".into());
        }
        Ok("the same answer again".into())
    }

    /// A second computer of school A without a serial: it can read the school's keys after the
    /// first one is removed.
    async fn second_computer(&mut self) -> Result<(Cred, String), String> {
        let c = fresh_cred();
        self.track(&c);
        let school = self.a()?.school_id.clone();
        let a = self.join("member-a", &c, None).await?;
        if a.school_id != school {
            return Err("a member of the same school joined another school".into());
        }
        Ok((c, "joined without a serial".into()))
    }

    async fn fetch_settings(&mut self) -> Result<String, String> {
        let (cred, school, version, key) = {
            let a = self.a()?;
            (
                a.cred.clone(),
                a.school_id.clone(),
                a.version,
                a.key.clone(),
            )
        };
        let r = self
            .call(Method::GET, "settings?after=0", Auth::Device(&cred), None)
            .await?;
        r.expect(200)?;
        if r.version != Some(version) {
            return Err(format!(
                "X-Arbella-Version is {:?}, the latest is {version}",
                r.version
            ));
        }
        let o = self
            .open(&r.body, std::slice::from_ref(&key), &school)
            .map_err(|code| format!("the package does not open: {code}"))?;
        if o.version != version {
            return Err("the package's version differs from X-Arbella-Version".into());
        }
        Ok(format!("version {version}"))
    }

    async fn settings_current(&mut self) -> Result<String, String> {
        let (cred, version) = {
            let a = self.a()?;
            (a.cred.clone(), a.version)
        };
        let r = self
            .call(
                Method::GET,
                &format!("settings?after={version}"),
                Auth::Device(&cred),
                None,
            )
            .await?;
        r.expect(204)?;
        Ok(format!("204 at after={version}"))
    }

    async fn fetch_key(&mut self) -> Result<String, String> {
        let (cred, key) = {
            let a = self.a()?;
            (a.cred.clone(), a.key.clone())
        };
        let r = self
            .call(Method::GET, "key", Auth::Device(&cred), None)
            .await?;
        r.expect(200)?;
        let k: ContentKey = r.doc()?;
        if k != key {
            return Err("the current key differs from the join answer's".into());
        }
        Ok(format!("key {}", k.number))
    }

    async fn send_status(&mut self) -> Result<String, String> {
        let (cred, version) = {
            let a = self.a()?;
            (a.cred.clone(), a.version)
        };
        let s = Status {
            device_id: cred.device_id.clone(),
            serial: Some(self.serial.clone()),
            model: Some("protocol-check".into()),
            os_version: Some("protocol-check".into()),
            chrome_version: None,
            agent_version: env!("CARGO_PKG_VERSION").into(),
            settings_version: Some(version),
            device_group: None,
            last_fetch_ok: None,
            stale: false,
            os_pending_version: None,
            quiet_since: None,
            user_group: None,
            results: vec![ItemResult {
                item: "settings".into(),
                ok: true,
                detail: None,
            }],
        };
        let body = serde_json::to_vec(&s).expect("serializes");
        let r = self
            .call(Method::POST, "status", Auth::Device(&cred), Some(body))
            .await?;
        status_said(&r)
    }

    async fn escrow(&mut self) -> Result<String, String> {
        let cred = self.a()?.cred.clone();
        let sealed = bundle::seal(
            &throwaway_recovery_key(),
            std::slice::from_ref(&self.recipient),
        )
        .map_err(|_| "the descriptor's escrow recipient cannot be sealed to".to_string())?;
        let body = serde_json::to_vec(&serde_json::json!({
            "luks_uuid": uuid::Uuid::new_v4().to_string(),
            "recipient": self.recipient,
            "recovery_key_age": sealed,
        }))
        .expect("serializes");
        for round in ["stored", "again"] {
            let r = self
                .call(
                    Method::POST,
                    "escrow",
                    Auth::Device(&cred),
                    Some(body.clone()),
                )
                .await?;
            r.expect(204)
                .map_err(|e| format!("escrow ({round}): {e}"))?;
        }
        Ok("204, and 204 again for the same key".into())
    }

    /// A support request with fresh logs (`data`) and a fresh client id.
    fn support_request(
        &self,
        login_name: Option<&str>,
        reply_email: Option<&str>,
        data: &[u8],
    ) -> SupportRequest {
        let sha256 = ring::digest::digest(&ring::digest::SHA256, data)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        SupportRequest {
            client_id: uuid::Uuid::new_v4().to_string(),
            created_at: chrono::Utc::now().to_rfc3339(),
            place: "desktop".into(),
            text: "protocol-check: feedback conformance run".into(),
            login_name: login_name.map(String::from),
            reply_email: reply_email.map(String::from),
            serial: Some(self.serial.clone()),
            model: Some("protocol-check".into()),
            os_version: Some("protocol-check".into()),
            logs: SupportLogs {
                bytes: data.len() as u64,
                sha256,
            },
        }
    }

    async fn post_support(&self, auth: Auth<'_>, req: &SupportRequest) -> Result<Reply, String> {
        let body = serde_json::to_vec(req).expect("serializes");
        self.call(Method::POST, "support", auth, Some(body)).await
    }

    /// The `PUT` of `data` to the URL the platform gave: exactly the headers given, https (or
    /// loopback http for a lab platform) only.
    async fn put_logs(
        &self,
        upload: &bundle::diag::PresignedUpload,
        data: &[u8],
    ) -> Result<(), String> {
        if !upload.method.eq_ignore_ascii_case("PUT")
            || !(is_https(&upload.url) || is_lab(&upload.url))
        {
            return Err("the upload is not a PUT to an https:// URL".into());
        }
        let mut rb = self.client.put(&upload.url).body(data.to_vec());
        for (k, v) in &upload.headers {
            rb = rb.header(k, v);
        }
        let r = rb
            .send()
            .await
            .map_err(|e| format!("the PUT got no answer: {}", e.without_url()))?;
        if !r.status().is_success() {
            return Err(format!("the PUT answered {}", r.status().as_u16()));
        }
        Ok(())
    }

    /// §4.7 with the credential of the first computer: `201` with a URL for the logs, the `PUT`,
    /// and the same ticket again for the same `client_id`.
    async fn support_signed_in(&mut self) -> Result<String, String> {
        let cred = self.a()?.cred.clone();
        let data = random::<64>();
        let req = self.support_request(Some("protocol-check"), None, &data);
        let r = self.post_support(Auth::Device(&cred), &req).await?;
        r.expect(201)?;
        let a: SupportAnswer = r.doc()?;
        let upload = a
            .upload
            .as_ref()
            .ok_or("a new ticket's answer has no upload")?;
        self.put_logs(upload, &data).await?;
        let r = self.post_support(Auth::Device(&cred), &req).await?;
        r.expect(200)?;
        let again: SupportAnswer = r.doc()?;
        if again.ticket != a.ticket {
            return Err("the same client_id got another ticket".into());
        }
        Ok(format!(
            "ticket {}, logs put, the same ticket again",
            a.ticket
        ))
    }

    /// Rule 1: credential headers that are not valid are `401`.
    async fn support_refused_credential(&mut self) -> Result<String, String> {
        let stranger = fresh_cred();
        self.secrets.push(stranger.secret.clone());
        let req = self.support_request(None, None, b"protocol-check");
        let r = self.post_support(Auth::Device(&stranger), &req).await?;
        r.expect_error(401, wire::code::UNAUTHORIZED)?;
        Ok("401 unauthorized".into())
    }

    /// Rule 2: `login_name` with `reply_email`, `login_name` without credential headers, and logs
    /// of no bytes are `400`.
    async fn support_invalid_requests(&mut self) -> Result<String, String> {
        let cred = self.a()?.cred.clone();
        let both = self.support_request(Some("protocol-check"), Some("a@b.example"), b"x");
        let r = self.post_support(Auth::Device(&cred), &both).await?;
        r.expect_error(400, wire::code::INVALID)
            .map_err(|e| format!("login_name and reply_email both: {e}"))?;
        let anonymous = self.support_request(Some("protocol-check"), None, b"x");
        let r = self.post_support(Auth::None, &anonymous).await?;
        r.expect_error(400, wire::code::INVALID)
            .map_err(|e| format!("login_name without credential headers: {e}"))?;
        let mut empty = self.support_request(None, None, b"x");
        empty.logs.bytes = 0;
        let r = self.post_support(Auth::Device(&cred), &empty).await?;
        r.expect_error(400, wire::code::INVALID)
            .map_err(|e| format!("logs of 0 bytes: {e}"))?;
        Ok("400 invalid three times".into())
    }

    /// A free computer's tickets (rule 5 with no school) and rule 3: new tickets go on until the
    /// platform answers `429 too_many`, which it must within four. An address that has used up its
    /// hour already (an earlier run) is `429` at once, which is the same rule.
    async fn support_without_credential(&mut self) -> Result<String, String> {
        let mut first: Option<(SupportRequest, String)> = None;
        for created in 0..4 {
            let req = self.support_request(None, Some("reply@protocol-check.example"), b"free");
            let r = self.post_support(Auth::None, &req).await?;
            if r.status == 429 {
                r.expect_error(429, wire::code::TOO_MANY)?;
                if let Some((req, ticket)) = first {
                    let r = self.post_support(Auth::None, &req).await?;
                    r.expect(200)
                        .map_err(|e| format!("a stored ticket again after the limit: {e}"))?;
                    if r.doc::<SupportAnswer>()?.ticket != ticket {
                        return Err("the same client_id got another ticket".into());
                    }
                }
                return Ok(format!("{created} tickets, then 429 too_many"));
            }
            r.expect(201)?;
            if first.is_none() {
                let ticket = r.doc::<SupportAnswer>()?.ticket;
                first = Some((req, ticket));
            }
        }
        Err("four new tickets without credential in a row: no 429 too_many".into())
    }

    async fn remove(&mut self) -> Result<String, String> {
        let id = self.a()?.cred.device_id.clone();
        self.operator(&self.remove_cmd.clone(), &id).await?;
        Ok("the removal command succeeded".into())
    }

    async fn removed_refused(&mut self) -> Result<String, String> {
        let cred = self.a()?.cred.clone();
        for path in ["settings?after=0", "key"] {
            let r = self
                .call(Method::GET, path, Auth::Device(&cred), None)
                .await?;
            r.expect_error(401, wire::code::UNAUTHORIZED)
                .map_err(|e| format!("GET {path} with the removed credential: {e}"))?;
        }
        Ok("401 on settings and key".into())
    }

    /// After the removal the school's key is a newer one, and the latest version is sealed
    /// again under it, no longer readable with the old key.
    async fn rotation(&mut self, second: &Cred) -> Result<String, String> {
        let (school, version, old) = {
            let a = self.a()?;
            (a.school_id.clone(), a.version, a.key.clone())
        };
        let r = self
            .call(Method::GET, "key", Auth::Device(second), None)
            .await?;
        r.expect(200)?;
        let new: ContentKey = r.doc()?;
        self.secrets.push(URL_SAFE_NO_PAD.encode(new.key));
        if new.number <= old.number || new.key == old.key {
            return Err(format!(
                "the key did not rotate (still number {})",
                new.number
            ));
        }
        let r = self
            .call(Method::GET, "settings?after=0", Auth::Device(second), None)
            .await?;
        r.expect(200)?;
        let n = package::key_number(&r.body).map_err(|e| e.code().to_string())?;
        if n != new.number {
            return Err(format!(
                "the latest version is sealed with key {n}, not the current {}",
                new.number
            ));
        }
        if self
            .open(&r.body, std::slice::from_ref(&old), &school)
            .is_ok()
        {
            return Err("the re-sealed version still opens with the old key".into());
        }
        let o = self
            .open(&r.body, std::slice::from_ref(&new), &school)
            .map_err(|code| format!("the re-sealed version does not open: {code}"))?;
        if o.version != version {
            return Err("re-sealing changed the version number".into());
        }
        Ok(format!(
            "key {} -> {}, version {version} kept",
            old.number, new.number
        ))
    }

    /// A member of school B joins with a new credential and the serial school A's computer
    /// already used: B gets its own package, and A's credential still works.
    async fn second_school_same_serial(&mut self, c: &Cred) -> Result<String, String> {
        let (school_a, old, cred_a) = {
            let a = self.a()?;
            (a.school_id.clone(), a.key.clone(), a.cred.clone())
        };
        let serial = self.serial.clone();
        let b = self.join("member-b", c, Some(&serial)).await?;
        if b.school_id == school_a {
            return Err("member-b and member-a belong to the same school".into());
        }
        if b.content_key.key == old.key {
            return Err("school B was given school A's content key".into());
        }
        let env = b.package_bytes()?;
        // A's keys, the one it had and the one after rotation, open nothing of B.
        let a_keys = [old];
        if self.open(&env, &a_keys, &b.school_id).is_ok() {
            return Err("school B's package opens with school A's key".into());
        }
        let r = self
            .call(Method::GET, "settings?after=0", Auth::Device(&cred_a), None)
            .await?;
        r.expect(200)
            .map_err(|e| format!("school A's credential after B joined: {e}"))?;
        Ok(format!(
            "school {} version {} key {}",
            b.school_id, b.version, b.content_key.number
        ))
    }
}

/// A throwaway recovery key: 8 groups of 8 random modhex characters.
fn throwaway_recovery_key() -> String {
    const MODHEX: &[u8] = b"cbdefghijklnrtuv";
    let raw = random::<64>();
    let chars: Vec<char> = raw
        .iter()
        .map(|b| MODHEX[usize::from(b & 0x0f)] as char)
        .collect();
    chars
        .chunks(8)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// An existing directory of the run is used only when it belongs to the process's effective uid
/// and no group or other user can write to it: files another user could have planted there
/// (an `identity.json`, a `fetch-token`) would be trusted. Read bits are fine (tightened to 0700).
fn private_enough(uid: u32, mode: u32, euid: u32, what: &str) -> Result<()> {
    if uid != euid {
        anyhow::bail!("{what} is owned by another user (uid {uid}); use a directory of your own");
    }
    if mode & 0o022 != 0 {
        anyhow::bail!(
            "{what} is writable by group or others (mode {:o}): files in it may come from another user; use a new DIR",
            mode & 0o7777
        );
    }
    Ok(())
}

/// [`private_enough`] for an open directory.
fn check_private(fd: &OwnedFd, what: &str) -> Result<()> {
    let st = rustix::fs::fstat(fd).map_err(|e| anyhow::anyhow!("checking {what} failed: {e}"))?;
    private_enough(
        st.st_uid,
        st.st_mode,
        rustix::process::geteuid().as_raw(),
        what,
    )
}

fn set_private(fd: &OwnedFd, what: &str) -> Result<()> {
    rustix::fs::fchmod(fd, rustix::fs::Mode::from_raw_mode(0o700))
        .map_err(|e| anyhow::anyhow!("setting the mode of {what} failed: {e}"))
}

/// The path of an open directory through its fd (Linux): opening it resolves to that very
/// directory, whatever was renamed or swapped since.
fn fd_path(fd: &OwnedFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// Opens DIR exactly once (`O_DIRECTORY|O_NOFOLLOW`: a symlink is refused); a missing DIR is
/// created 0700 first (its parent must exist). It must be ours and hold nothing but an earlier
/// run's `seed-partition/` and `state/` directories, and no group or other may write to it
/// ([`private_enough`]); anything else is refused untouched. It is not tightened here: the
/// caller checks the existing subdirectories first, so a refusal changes no mode.
fn open_run_dir(dir: &Path) -> Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        anyhow::bail!("DIR must be a directory below another");
    };
    let parent = rustix::fs::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| anyhow::anyhow!("opening the parent of DIR failed: {e}"))?;
    let name = Path::new(name);
    let fd = match safefs::open_dir_at(&parent, name, false) {
        Ok(fd) => fd,
        Err(e) if crate::apply::is_not_found(&e) => {
            rustix::fs::mkdirat(&parent, name, Mode::from_raw_mode(0o700))
                .map_err(|e| anyhow::anyhow!("creating DIR failed: {e}"))?;
            safefs::open_dir_at(&parent, name, false).map_err(|e| e.context("opening DIR"))?
        }
        Err(e) => return Err(e.context("opening DIR")),
    };
    check_private(&fd, "DIR")?;
    for entry in std::fs::read_dir(fd_path(&fd))? {
        let entry = entry?;
        let name = entry.file_name();
        // `file_type` does not follow a symlink.
        if !(name == STATE && entry.file_type()?.is_dir()) {
            anyhow::bail!(
                "DIR holds {name:?}, not only an earlier run's {STATE}/ directory; use an empty or new DIR"
            );
        }
    }
    Ok(fd)
}

/// Opens DIR and its `state/` directory, checks what exists ([`private_enough`]) before any
/// change, then tightens DIR to 0700 and opens or creates `state/` relative to the DIR fd with
/// `O_NOFOLLOW` (a symlink is refused), 0700. Returns DIR and state.
fn open_run_dirs(dir: &Path) -> Result<(OwnedFd, OwnedFd)> {
    let dir_fd = open_run_dir(dir)?;
    let existing = safefs::open_child_dir(&dir_fd, STATE)?;
    if let Some(fd) = &existing {
        check_private(fd, STATE)?;
    }
    set_private(&dir_fd, "DIR")?;
    let state = match existing {
        Some(fd) => fd,
        // Created now inside our DIR: tightened below.
        None => safefs::open_dir_at(&dir_fd, Path::new(STATE), true)?,
    };
    set_private(&state, STATE)?;
    Ok((dir_fd, state))
}

/// The record of the run, written through the state fd: the serial and the ids of the computers
/// it registered, never a secret.
fn write_record(state: &OwnedFd, serial: &str, ids: &[&str]) -> Result<()> {
    let text = serde_json::json!({"serial": serial, "device_ids": ids}).to_string();
    safefs::write_at(state, RECORD_FILE, text.as_bytes(), 0o600)?;
    Ok(())
}

fn report(platform: &str, steps: Vec<Step>) -> CheckReport {
    CheckReport {
        protocol_check: PROTOCOL_CHECK,
        agent_version: env!("CARGO_PKG_VERSION").into(),
        platform: platform.into(),
        ok: !steps.is_empty() && steps.iter().all(|s| s.ok),
        steps,
    }
}

fn early(platform: &str, step: &str, detail: impl Into<String>) -> CheckReport {
    report(
        platform,
        vec![Step {
            step: step.into(),
            ok: false,
            detail: detail.into(),
        }],
    )
}

/// Runs the steps in order and reports each one. Never panics on a platform's answer.
pub async fn run_check(input: &CheckInput) -> CheckReport {
    let platform = input.platform.trim_end_matches('/').to_string();
    // Secrets travel in every step: TLS, or http to loopback (§2). Nothing is sent otherwise.
    let lab = is_lab(&platform);
    if !lab && !is_https(&platform) {
        return early(
            &platform,
            "transport",
            "the platform must be https:// (http:// only to 127.0.0.1, ::1, localhost or *.localhost); nothing was sent",
        );
    }
    let text = match std::fs::read_to_string(&input.descriptor) {
        Ok(t) => t,
        Err(e) => {
            return early(
                &platform,
                "descriptor",
                format!("cannot read it: {}", e.kind()),
            )
        }
    };
    let d = match Descriptor::parse(&text, lab) {
        Ok(d) => d,
        Err(e) => return early(&platform, "descriptor", e.to_string()),
    };
    // The one client constructor for calls that carry secrets: no redirect is followed.
    let client = crate::fetch::no_redirect_client(None, CALL_TIMEOUT);
    let serial = format!("protocol-check-{}", uuid::Uuid::new_v4());
    let mut run = Run {
        client,
        base: platform.clone(),
        token_cmd: input.token_cmd.clone(),
        remove_cmd: input.remove_cmd.clone(),
        trust: d.trust(),
        recipient: d.escrow_recipient.clone(),
        serial: serial.clone(),
        device_ids: Vec::new(),
        steps: Vec::new(),
        secrets: Vec::new(),
        a: None,
    };
    // DIR is opened once, before anything is sent; every later write goes through its fds.
    let (_dir_fd, state_fd) = match open_run_dirs(&input.dir) {
        Ok(fds) => fds,
        Err(e) => return early(&platform, "record", format!("DIR is refused: {e:#}")),
    };
    if let Err(e) = write_record(&state_fd, &serial, &[]) {
        return early(
            &platform,
            "record",
            format!("cannot write under DIR: {e:#}"),
        );
    }
    run.steps().await;
    let ids: Vec<&str> = run.device_ids.iter().map(String::as_str).collect();
    if let Err(e) = write_record(&state_fd, &serial, &ids) {
        run.record("record", Err(format!("cannot write under DIR: {e:#}")));
    }
    report(&platform, run.steps)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// §4.4: any 2xx is a success, whatever its body; only a whole 200 says something of the licence.
    #[test]
    fn any_2xx_answer_to_a_status_report_passes() {
        let said = |status: u16, body: &str| {
            status_said(&Reply {
                status,
                no_store: true,
                version: None,
                body: body.into(),
            })
        };
        assert_eq!(said(200, r#"{"licence":"ok"}"#).unwrap(), "200, licence Ok");
        for (status, body) in [
            (200, "{}"),
            (200, ""),
            (202, r#"{"licence":"ended"}"#),
            (204, ""),
        ] {
            let want = format!("{status}, nothing of the licence");
            assert_eq!(said(status, body), Ok(want), "{status} {body}");
        }
        for status in [302, 404, 500] {
            assert!(said(status, "").is_err(), "{status}");
        }
    }

    #[test]
    fn lab_is_plain_http_to_a_loopback_host() {
        for u in [
            "http://127.0.0.1:8301",
            "http://[::1]:8301",
            "http://localhost:8301",
            "http://console.os.localhost:8301/",
        ] {
            assert!(is_lab(u), "{u}");
        }
        for u in [
            "https://console.os.localhost",
            "http://localhost.example:8301",
            "http://203.0.113.7:9",
        ] {
            assert!(!is_lab(u), "{u}");
        }
    }

    /// A DIR owned by someone else is refused whoever runs the check (the integration test that
    /// chowns a DIR needs root); so is one group or others may write to. Read bits are fine.
    #[test]
    fn only_a_private_directory_of_our_own_is_used() {
        for m in [0o700, 0o755, 0o750, 0o40755] {
            assert!(private_enough(1000, m, 1000, "DIR").is_ok(), "{m:o}");
        }
        assert!(private_enough(0, 0o700, 0, "DIR").is_ok());
        let e = private_enough(65534, 0o700, 1000, "DIR")
            .unwrap_err()
            .to_string();
        assert!(e.contains("another user"), "{e}");
        assert!(private_enough(1000, 0o700, 0, "state").is_err());
        for m in [0o720, 0o702, 0o775, 0o757, 0o777, 0o41777] {
            let e = private_enough(1000, m, 1000, "state")
                .unwrap_err()
                .to_string();
            assert!(e.contains("writable"), "{m:o}: {e}");
        }
    }
}
