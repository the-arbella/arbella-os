//! The device API client of protocol v2 (`docs/protocol.md` §3-§4): the one module that talks to the platform, used by
//! the agent and by `protocol-check` alike.
//!
//! Every call goes to `<origin>/api/device/v2/<route>` with the device credential headers (§3.1); a join also carries
//! the person's access token. The origin comes from the image's descriptor, whose parser already refuses anything but
//! `https://` (and loopback `http://` on lab images), so no call checks the scheme again. No call follows a redirect:
//! a 307/308 would send the device secret, a token or a recovery key on to the `Location`.
//!
//! Errors: `401` is [`Unauthorized`], `404 not_available` is [`NotAvailable`], any other non-success answer is
//! [`ServerRefused`] with the sanitised error code; a request without an answer is a plain error. No error carries the
//! URL, a body, a token or a secret.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use bundle::diag::{DiagUploadRequest, DiagUploadResponse, ErrorAction, PresignedUpload};
use bundle::package::{ContentKey, MAX_ENVELOPE_BYTES};
use bundle::wire::{
    self, EscrowRequest, JoinAnswer, JoinRequest, Licence, Status, StatusAnswer, SupportAnswer,
    SupportRequest, HEADER_DEVICE, HEADER_DEVICE_SECRET, HEADER_VERSION,
};
use bundle::{InboxPage, InboxResult, PushTokenRequest, PushTokenResponse};
use reqwest::{Method, StatusCode};

pub use crate::credential::DeviceCred;
use crate::fetch::{
    api_failure, diag_put_with, net_error, no_redirect_client, parse_error_body, read_capped,
    refused, valid_diag_id, valid_ticket, CONNECT_TIMEOUT, DIAG_PUT_TIMEOUT, MAX_DIAG_BODY_BYTES,
};
pub use crate::fetch::{
    CompleteOutcome, DiagUploadError, InboxSeqUnknown, NotAvailable, ResultAck, ServerRefused,
    Unauthorized, NOT_AVAILABLE_RETRY,
};

/// Total timeout of the small calls (join, key, status, escrow, the add-ons).
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// An envelope is up to [`MAX_ENVELOPE_BYTES`] (about 20 MiB) and a doorbell sends every computer of a school at once
/// over a shared link: its download may take this long in all.
pub const ENVELOPE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Cap of a JSON answer (join answers carry an envelope in base64).
const MAX_JSON_BYTES: usize = MAX_ENVELOPE_BYTES / 3 * 4 + 64 * 1024;
/// The answer to a status report is a few bytes.
const MAX_STATUS_ANSWER_BYTES: usize = 64 * 1024;

/// What a call answered, as it came.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    /// The answer carries `Cache-Control: no-store` (§3).
    pub no_store: bool,
    /// `X-Arbella-Version` (§4.2).
    pub version: Option<u64>,
    pub body: Vec<u8>,
}

impl Reply {
    /// The error envelope's `code`, sanitised.
    pub fn code(&self) -> Option<String> {
        parse_error_body(&self.body).map(|b| b.code)
    }

    /// The typed error of a non-success answer (see the module docs).
    pub fn error(&self) -> anyhow::Error {
        if self.status == 401 {
            return anyhow::Error::new(Unauthorized);
        }
        refused(self.status, parse_error_body(&self.body))
    }

    /// The body as JSON of `T`.
    pub fn json<T: serde::de::DeserializeOwned>(&self, what: &str) -> Result<T> {
        serde_json::from_slice(&self.body)
            .map_err(|_| anyhow!("{what} is not valid JSON of the expected shape"))
    }
}

/// The credentials a call carries.
#[derive(Clone, Copy)]
pub enum Auth<'a> {
    Device(&'a DeviceCred),
    /// A join: the person's access token and the computer's credential.
    Join(&'a str, &'a DeviceCred),
    /// No credential headers: a free computer's `POST support` (§4.7).
    None,
}

/// One call: `method` on `<origin>/api/device/v2/<path>` with `auth` and a JSON `body`, answers read up to `cap`
/// bytes. `protocol-check` uses it directly for the answers the typed calls would not show (status codes, headers).
pub async fn call(
    http: &reqwest::Client,
    origin: &str,
    method: Method,
    path: &str,
    auth: Auth<'_>,
    body: Option<Vec<u8>>,
    cap: usize,
) -> Result<Reply> {
    let (head, resp) = open(http, origin, method, path, auth, body).await?;
    let body = read_capped(resp, cap)
        .await
        .map_err(|why| anyhow!("{path}: {why}"))?;
    Ok(Reply { body, ..head })
}

/// Sends the call: the answer's head as a [`Reply`] without its body, and the body still to be read.
async fn open(
    http: &reqwest::Client,
    origin: &str,
    method: Method,
    path: &str,
    auth: Auth<'_>,
    body: Option<Vec<u8>>,
) -> Result<(Reply, reqwest::Response)> {
    let url = format!(
        "{}{}{path}",
        origin.trim_end_matches('/'),
        wire::DEVICE_PREFIX
    );
    let mut rb = http.request(method, url);
    let cred = match auth {
        Auth::Device(c) => Some(c),
        Auth::Join(token, c) => {
            rb = rb.bearer_auth(token);
            Some(c)
        }
        Auth::None => None,
    };
    if let Some(cred) = cred {
        rb = rb
            .header(HEADER_DEVICE, &cred.device_id)
            .header(HEADER_DEVICE_SECRET, &cred.secret);
    }
    if let Some(b) = body {
        rb = rb.header("content-type", "application/json").body(b);
    }
    let resp = rb
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("no answer to {path}"))?;
    let status = resp.status().as_u16();
    let no_store = resp
        .headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|d| d.trim() == "no-store"));
    let version = resp
        .headers()
        .get(HEADER_VERSION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok());
    let head = Reply {
        status,
        no_store,
        version,
        body: Vec::new(),
    };
    Ok((head, resp))
}

/// The device API of one platform with this computer's credential.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    envelope_http: reqwest::Client,
    upload_http: reqwest::Client,
    origin: String,
    cred: DeviceCred,
}

/// The envelope of `GET settings` (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// `X-Arbella-Version`: the version the platform says the envelope holds (the archive decides).
    pub version: u64,
    pub bytes: Vec<u8>,
}

impl Client {
    /// `origin` is the descriptor's (§2).
    pub fn new(origin: &str, cred: DeviceCred) -> Client {
        Client {
            http: no_redirect_client(Some(CONNECT_TIMEOUT), CALL_TIMEOUT),
            envelope_http: no_redirect_client(Some(CONNECT_TIMEOUT), ENVELOPE_TIMEOUT),
            upload_http: no_redirect_client(None, DIAG_PUT_TIMEOUT),
            origin: origin.trim_end_matches('/').to_string(),
            cred,
        }
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn cred(&self) -> &DeviceCred {
        &self.cred
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        auth: Auth<'_>,
        body: Option<Vec<u8>>,
    ) -> Result<Reply> {
        call(
            &self.http,
            &self.origin,
            method,
            path,
            auth,
            body,
            MAX_JSON_BYTES,
        )
        .await
    }

    fn json_body<T: serde::Serialize>(v: &T) -> Result<Vec<u8>> {
        serde_json::to_vec(v).context("encoding the request")
    }

    /// `POST join` (§4.1) with the person's `token`.
    pub async fn join(&self, token: &str, req: &JoinRequest) -> Result<JoinAnswer> {
        let r = self
            .send(
                Method::POST,
                "join",
                Auth::Join(token, &self.cred),
                Some(Self::json_body(req)?),
            )
            .await?;
        if r.status != 200 {
            return Err(r.error());
        }
        r.json("the join answer")
    }

    /// `GET settings?after=N` (§4.2): `None` for `204`.
    pub async fn settings(&self, after: u64) -> Result<Option<Envelope>> {
        let path = format!("settings?after={after}");
        let r = call(
            &self.envelope_http,
            &self.origin,
            Method::GET,
            &path,
            Auth::Device(&self.cred),
            None,
            MAX_ENVELOPE_BYTES,
        )
        .await?;
        match r.status {
            204 => Ok(None),
            200 => {
                let version = r
                    .version
                    .context("the settings answer has no X-Arbella-Version")?;
                Ok(Some(Envelope {
                    version,
                    bytes: r.body,
                }))
            }
            _ => Err(r.error()),
        }
    }

    /// `GET key` (§4.3): the school's current content key.
    pub async fn key(&self) -> Result<ContentKey> {
        let r = self
            .send(Method::GET, "key", Auth::Device(&self.cred), None)
            .await?;
        if r.status != 200 {
            return Err(r.error());
        }
        r.json("the key answer")
    }

    /// `POST status` (§4.4): what the platform says of the licence. `None`: the report was taken, and the answer (`204`,
    /// or a `200` that is not whole or not understood) says nothing about it.
    pub async fn status(&self, s: &Status) -> Result<Option<Licence>> {
        if s.device_id != self.cred.device_id {
            bail!("refused (local): the status names another device");
        }
        let (head, resp) = open(
            &self.http,
            &self.origin,
            Method::POST,
            "status",
            Auth::Device(&self.cred),
            Some(Self::json_body(s)?),
        )
        .await?;
        let body = read_capped(resp, MAX_STATUS_ANSWER_BYTES).await;
        if !(200..300).contains(&head.status) {
            let body = body.unwrap_or_default();
            return Err(Reply { body, ..head }.error());
        }
        if head.status != 200 {
            return Ok(None);
        }
        let answer = body
            .ok()
            .and_then(|b| serde_json::from_slice::<StatusAnswer>(&b).ok());
        Ok(answer.map(|a| a.licence))
    }

    /// `POST escrow` (§4.5): `204` once the platform stored the key durably.
    pub async fn escrow(&self, req: &EscrowRequest) -> Result<()> {
        req.validate()
            .map_err(|e| anyhow!("refused (local): {e}"))?;
        let r = self
            .send(
                Method::POST,
                "escrow",
                Auth::Device(&self.cred),
                Some(Self::json_body(req)?),
            )
            .await?;
        if r.status != 204 {
            return Err(r.error());
        }
        Ok(())
    }

    /// `POST push-token` (§4.6): the MQTT grant. The body keeps its shape (the credential in it as well).
    pub async fn push_token(&self) -> Result<PushTokenResponse> {
        let req = PushTokenRequest {
            device_id: self.cred.device_id.clone(),
            secret: self.cred.secret.clone(),
        };
        let r = self
            .send(
                Method::POST,
                "push-token",
                Auth::Device(&self.cred),
                Some(Self::json_body(&req)?),
            )
            .await?;
        if r.status != 200 {
            return Err(r.error());
        }
        r.json("the push-token answer")
    }

    /// `GET inbox?after=N` (§4.6).
    pub async fn inbox(&self, after: u64) -> Result<InboxPage> {
        let r = self
            .send(
                Method::GET,
                &format!("inbox?after={after}"),
                Auth::Device(&self.cred),
                None,
            )
            .await?;
        if r.status != 200 {
            return Err(r.error());
        }
        r.json("the inbox answer")
    }

    /// `POST inbox/{seq}/result` (§4.6): 2xx [`ResultAck::Recorded`], `409` [`ResultAck::Refused`], `404` (other than
    /// `not_available`) the error [`InboxSeqUnknown`].
    pub async fn inbox_result(&self, seq: u64, res: &InboxResult) -> Result<ResultAck> {
        let r = self
            .send(
                Method::POST,
                &format!("inbox/{seq}/result"),
                Auth::Device(&self.cred),
                Some(Self::json_body(res)?),
            )
            .await?;
        match r.status {
            s if (200..300).contains(&s) => Ok(ResultAck::Recorded),
            409 => Ok(ResultAck::Refused),
            404 if r.code().as_deref() != Some(crate::fetch::NOT_AVAILABLE) => {
                Err(anyhow::Error::new(InboxSeqUnknown))
            }
            _ => Err(r.error()),
        }
    }

    /// Step 1 of the diagnostics upload, `POST diagnostics` (§4.6): `200`/`201` → [`DiagUploadResponse`].
    pub async fn diag_upload_url(
        &self,
        req: &DiagUploadRequest,
    ) -> std::result::Result<DiagUploadResponse, DiagUploadError> {
        const STEP: &str = "POST diagnostics";
        if let Err(e) = req.validate() {
            return Err(DiagUploadError::new(
                ErrorAction::Drop,
                format!("{STEP}: invalid request: {e}"),
            ));
        }
        let resp = self
            .device_request(Method::POST, "diagnostics")
            .json(req)
            .send()
            .await
            .map_err(|e| net_error(STEP, e))?;
        let status = resp.status();
        if !(status == StatusCode::OK || status == StatusCode::CREATED) {
            return Err(api_failure(STEP, resp).await);
        }
        let body = read_capped(resp, MAX_DIAG_BODY_BYTES)
            .await
            .map_err(|why| DiagUploadError::new(ErrorAction::Backoff, format!("{STEP}: {why}")))?;
        let a: DiagUploadResponse = serde_json::from_slice(&body).map_err(|_| {
            DiagUploadError::new(
                ErrorAction::Backoff,
                format!("{STEP}: the answer is not valid JSON of the expected shape"),
            )
        })?;
        if !valid_diag_id(&a.id) {
            return Err(DiagUploadError::new(
                ErrorAction::Backoff,
                format!("{STEP}: the answer's id is not a plain identifier"),
            ));
        }
        if !a.complete && a.upload.is_none() {
            return Err(DiagUploadError::new(
                ErrorAction::Backoff,
                format!("{STEP}: the answer has neither complete nor upload"),
            ));
        }
        Ok(a)
    }

    /// Step 2, the presigned `PUT` of `file` to storage (not the platform: no credential goes with it). `http://` is
    /// allowed only when the platform itself is reached over `http://` (a lab image's loopback platform).
    pub async fn diag_put(
        &self,
        u: &PresignedUpload,
        file: &Path,
    ) -> std::result::Result<u16, DiagUploadError> {
        let lab = self.origin.starts_with("http://");
        diag_put_with(&self.upload_http, u, file, lab).await
    }

    /// Step 3, `POST diagnostics/{id}/complete`: 2xx [`CompleteOutcome::Done`]; an answer to restart on
    /// [`CompleteOutcome::Rejected`].
    pub async fn diag_complete(
        &self,
        id: &str,
    ) -> std::result::Result<CompleteOutcome, DiagUploadError> {
        const STEP: &str = "complete";
        if !valid_diag_id(id) {
            return Err(DiagUploadError::new(
                ErrorAction::Drop,
                format!("{STEP}: the id is not a plain identifier"),
            ));
        }
        let resp = self
            .device_request(Method::POST, &format!("diagnostics/{id}/complete"))
            .send()
            .await
            .map_err(|e| net_error(STEP, e))?;
        if resp.status().is_success() {
            return Ok(CompleteOutcome::Done);
        }
        let e = api_failure(STEP, resp).await;
        if e.action == ErrorAction::Restart {
            log::info!("diagnostics {e}; starting again");
            return Ok(CompleteOutcome::Rejected);
        }
        Err(e)
    }

    /// A request with the device headers, for the add-ons that read their answers themselves.
    fn device_request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(
                method,
                format!("{}{}{path}", self.origin, wire::DEVICE_PREFIX),
            )
            .header(HEADER_DEVICE, &self.cred.device_id)
            .header(HEADER_DEVICE_SECRET, &self.cred.secret)
    }
}

/// `POST support` and the `PUT` of a ticket's logs (§4.7): the only calls a computer without a school
/// makes, so no credential is held here; the caller gives the one the ticket goes with, or none.
#[derive(Clone)]
pub struct SupportClient {
    http: reqwest::Client,
    upload_http: reqwest::Client,
    origin: String,
}

impl SupportClient {
    /// `origin` is the descriptor's (§2).
    pub fn new(origin: &str) -> SupportClient {
        SupportClient {
            http: no_redirect_client(Some(CONNECT_TIMEOUT), CALL_TIMEOUT),
            upload_http: no_redirect_client(None, DIAG_PUT_TIMEOUT),
            origin: origin.trim_end_matches('/').to_string(),
        }
    }

    /// `POST support`: `200`/`201` → [`SupportAnswer`]. Any other answer is a [`DiagUploadError`] with its
    /// `status` (the caller decides by §4.7's rules, not by `action`); a request that does not validate is one
    /// without a status.
    pub async fn post(
        &self,
        cred: Option<&DeviceCred>,
        req: &SupportRequest,
    ) -> std::result::Result<SupportAnswer, DiagUploadError> {
        const STEP: &str = "POST support";
        if let Err(e) = req.validate() {
            return Err(DiagUploadError::new(
                ErrorAction::Drop,
                format!("{STEP}: invalid request: {e}"),
            ));
        }
        let mut rb = self
            .http
            .post(format!("{}{}support", self.origin, wire::DEVICE_PREFIX))
            .json(req);
        if let Some(c) = cred {
            rb = rb
                .header(HEADER_DEVICE, &c.device_id)
                .header(HEADER_DEVICE_SECRET, &c.secret);
        }
        let resp = rb.send().await.map_err(|e| net_error(STEP, e))?;
        let status = resp.status();
        if !(status == StatusCode::OK || status == StatusCode::CREATED) {
            return Err(api_failure(STEP, resp).await);
        }
        let body = read_capped(resp, MAX_DIAG_BODY_BYTES)
            .await
            .map_err(|why| DiagUploadError::new(ErrorAction::Backoff, format!("{STEP}: {why}")))?;
        let a: SupportAnswer = serde_json::from_slice(&body).map_err(|_| {
            DiagUploadError::new(
                ErrorAction::Backoff,
                format!("{STEP}: the answer is not valid JSON of the expected shape"),
            )
        })?;
        if !valid_ticket(&a.ticket) {
            return Err(DiagUploadError::new(
                ErrorAction::Backoff,
                format!("{STEP}: the answer's ticket is not a plain identifier"),
            ));
        }
        Ok(a)
    }

    /// The `PUT` of the logs `file` to the URL the answer gave (no credential goes with it). `http://` is allowed only
    /// when the platform itself is reached over `http://` (a lab image's loopback platform). An error carries the
    /// answer's `status`.
    pub async fn put(
        &self,
        u: &PresignedUpload,
        file: &Path,
    ) -> std::result::Result<u16, DiagUploadError> {
        diag_put_with(
            &self.upload_http,
            u,
            file,
            self.origin.starts_with("http://"),
        )
        .await
    }
}

/// The error code of a refused call: the sanitised code of [`ServerRefused`], `unauthorized` for [`Unauthorized`];
/// `None` for a call that got no answer.
pub fn refusal_code(e: &anyhow::Error) -> Option<String> {
    if e.downcast_ref::<Unauthorized>().is_some() {
        return Some(wire::code::UNAUTHORIZED.to_string());
    }
    if e.downcast_ref::<NotAvailable>().is_some() {
        return Some(wire::code::NOT_AVAILABLE.to_string());
    }
    e.downcast_ref::<ServerRefused>()
        .and_then(|r| r.code.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn cred() -> DeviceCred {
        DeviceCred::fresh().unwrap()
    }

    fn report(c: &DeviceCred) -> Status {
        serde_json::from_value(serde_json::json!({
            "device_id": c.device_id, "agent_version": "0", "stale": false, "results": []
        }))
        .unwrap()
    }

    async fn answered(t: ResponseTemplate) -> Result<Option<Licence>> {
        let srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/device/v2/status"))
            .respond_with(t)
            .mount(&srv)
            .await;
        let c = cred();
        Client::new(&srv.uri(), c.clone()).status(&report(&c)).await
    }

    fn with(status: u16, body: &str) -> ResponseTemplate {
        ResponseTemplate::new(status).set_body_string(body)
    }

    #[tokio::test]
    async fn status_reads_the_licence_from_a_200() {
        let ok = answered(with(200, r#"{"licence":"ok"}"#)).await.unwrap();
        assert_eq!(ok, Some(Licence::Ok));
        let ended = answered(with(200, r#"{"licence":"ended","later":[1]}"#))
            .await
            .unwrap();
        assert_eq!(ended, Some(Licence::Ended));
    }

    /// The report was taken: whatever else the answer holds is no failure, and no answer about the licence.
    #[tokio::test]
    async fn status_takes_any_other_success_as_no_answer() {
        let long = format!(r#"{{"licence":"ended","x":"{}"}}"#, "x".repeat(65 * 1024));
        for (name, t) in [
            ("204", ResponseTemplate::new(204)),
            ("another 2xx", with(202, r#"{"licence":"ended"}"#)),
            ("empty", with(200, "")),
            ("not JSON", with(200, "ended")),
            ("unknown value", with(200, r#"{"licence":"soon"}"#)),
            ("too large", with(200, &long)),
        ] {
            assert_eq!(answered(t).await.unwrap(), None, "{name}");
        }
    }

    #[tokio::test]
    async fn status_takes_a_cut_off_200_as_no_answer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = Vec::new();
            // The whole request first, or closing the socket resets it
            while !buf.ends_with(b"}") {
                assert!(s.read_buf(&mut buf).await.unwrap() > 0);
            }
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{\"licence\":\"ended\"}")
                .await
                .unwrap();
        });
        let c = cred();
        let got = Client::new(&origin, c.clone()).status(&report(&c)).await;
        assert_eq!(got.unwrap(), None);
    }

    #[tokio::test]
    async fn status_refusals_stay_errors() {
        let e = answered(with(500, &"x".repeat(65 * 1024)))
            .await
            .unwrap_err();
        assert_eq!(e.downcast_ref::<ServerRefused>().unwrap().status, 500);
        let body = r#"{"error":{"code":"unauthorized","message":"m"}}"#;
        let e = answered(with(401, body)).await.unwrap_err();
        assert!(e.downcast_ref::<Unauthorized>().is_some());
        let e = answered(with(503, r#"{"licence":"ended"}"#)).await;
        assert!(e.is_err());
    }
}
