//! The agent's HTTP helpers shared by the device API ([`crate::client`]) and the downloads: the clients (built only
//! here, Ruling 27 m6: following redirects only through [`http_client`] with [`no_downgrade_redirects`], device
//! calls through [`no_redirect_client`]), the §6 error envelope ([`parse_error_body`]) and the errors the callers
//! tell apart, and the presigned diagnostics `PUT`.

use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use bundle::diag::{error_action, ApiError, ErrorAction, PresignedUpload};
use reqwest::{Client, StatusCode};

/// The cap of a refusal's body read, and of the server message carried into an error (characters).
const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;
const MAX_ERROR_MESSAGE_CHARS: usize = 300;
/// Connecting to the server gives up after this long.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Total timeout of the presigned diagnostics `PUT`: up to 50 MiB over a slow school link. S3
/// checks the URL's expiry when the request starts, so a long transfer is fine.
pub const DIAG_PUT_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Cap of a `POST /api/device/v1/diagnostics` answer (a URL and a few headers: well under 8 KiB).
pub(crate) const MAX_DIAG_BODY_BYTES: usize = 64 * 1024;
/// The longest `Retry-After` honoured; longer values are clamped to this.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(24 * 3600);

/// 构造跟随重定向的 HTTP 客户端的参数。
#[derive(Debug, Clone, Copy)]
pub struct HttpOpts {
    pub connect: Duration,
    /// 两次读之间最长的间隔（大文件下载用它，不用总超时）。
    pub read: Option<Duration>,
    /// 整个请求的总超时。
    pub total: Option<Duration>,
}

/// agent 跟随重定向的 HTTP 客户端（拉包、心跳、回报，设置包里的文件下载，Chrome 的 apt 源），
/// 一律带 [`no_downgrade_redirects`]。用系统 CA。
pub fn http_client(o: HttpOpts) -> Client {
    let mut b = Client::builder()
        .connect_timeout(o.connect)
        .redirect(no_downgrade_redirects());
    if let Some(r) = o.read {
        b = b.read_timeout(r);
    }
    if let Some(t) = o.total {
        b = b.timeout(t);
    }
    b.build()
        .expect("building the HTTP client failed (the TLS backend could not initialize)")
}

/// 托管与换领令牌用的客户端：不跟随任何重定向（307/308 会带着恢复密钥、托管凭据重发到 Location）。
/// `connect`: a separate connect timeout; `None` leaves only `total`.
pub fn no_redirect_client(connect: Option<Duration>, total: Duration) -> Client {
    let mut b = Client::builder()
        .timeout(total)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(c) = connect {
        b = b.connect_timeout(c);
    }
    b.build()
        .expect("building the HTTP client failed (the TLS backend could not initialize)")
}

/// 机器侧接口回了 401：当前令牌被拒（主循环据此换用别的来源的令牌）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unauthorized;

impl std::fmt::Display for Unauthorized {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the server returned 401 Unauthorized (fetch token rejected)")
    }
}

impl std::error::Error for Unauthorized {}

/// An inbox result call got 404: the server has no such message for this machine (never, or
/// purged after its retention).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboxSeqUnknown;

impl std::fmt::Display for InboxSeqUnknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("server has no such inbox message (404)")
    }
}

impl std::error::Error for InboxSeqUnknown {}

/// How the server took an inbox result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultAck {
    /// 2xx: recorded.
    Recorded,
    /// 409: not recorded, the message is already final there (finished, expired, cancelled).
    /// Fine for `done` / `failed`; for `running` it means "do not start".
    Refused,
}

/// A failed step of the diagnostics upload. `action` is what the caller does next, always from
/// [`error_action`] for cloud answers (Ruling P5); `retry_after` is the answer's `Retry-After`
/// with [`ErrorAction::RetryAfter`]. `detail` names the step and the status or code, never the
/// presigned URL (its query string is the upload grant), the device secret or a token.
/// `Display` is `upload: <detail>`, ready for an inbox ack detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagUploadError {
    pub action: ErrorAction,
    pub retry_after: Option<Duration>,
    pub detail: String,
    /// The HTTP status of the answer; `None` for an error that is not an answer (no connection, a
    /// local check).
    pub status: Option<u16>,
}

impl DiagUploadError {
    pub fn new(action: ErrorAction, detail: impl Into<String>) -> Self {
        DiagUploadError {
            action,
            retry_after: None,
            detail: detail.into(),
            status: None,
        }
    }

    fn answered(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }
}

impl std::fmt::Display for DiagUploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "upload: {}", self.detail)
    }
}

impl std::error::Error for DiagUploadError {}

/// How the cloud took `POST /api/device/v1/diagnostics/{id}/complete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompleteOutcome {
    /// 2xx: size and SHA-256 matched; the archive has arrived.
    Done,
    /// The object did not match and was deleted (`409 upload_mismatch`, or any answer that
    /// [`error_action`] says to restart on): start again from `POST /api/device/v1/diagnostics`.
    Rejected,
}

/// How long the agent waits after a 404 `not_available` (push grant, inbox) before asking
/// again; each wait is [`crate::backoff::jittered`] (factor 0.8-1.2).
pub const NOT_AVAILABLE_RETRY: Duration = Duration::from_secs(6 * 3600);

/// A ticket is shown to the student ("Ticket #1042"): letters, digits, `-` and `_`, at most 32.
pub(crate) fn valid_ticket(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 32
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The presigned `PUT` of `file` ([`Fetcher::diag_put`]). Returns the 2xx status.
///
/// Sends exactly `u.headers` (values verbatim; names are case-insensitive in HTTP): no
/// `Content-MD5`, no `Content-Type`, no auth or device headers. The body streams from the file,
/// whose length must equal the signed `Content-Length`. Only `PUT`, only https (`lab` images may
/// use http). Errors never carry the URL or S3's error body (it can echo the canonical request,
/// query string included): only the status and S3's `<Code>`. S3 `403` "Request has expired" is
/// [`ErrorAction::Restart`]; S3 `RequestTimeout` (the body came in too slowly: a slow link, not
/// a bad request) is [`ErrorAction::Backoff`]; other S3 answers go through [`error_action`] by
/// status alone.
pub(crate) async fn diag_put_with(
    client: &Client,
    u: &PresignedUpload,
    file: &Path,
    lab: bool,
) -> std::result::Result<u16, DiagUploadError> {
    const STEP: &str = "PUT";
    let bad = |a, why: &str| DiagUploadError::new(a, format!("{STEP}: {why}"));
    if !u.method.eq_ignore_ascii_case("PUT") {
        return Err(bad(ErrorAction::Backoff, "the presigned method is not PUT"));
    }
    let url = reqwest::Url::parse(&u.url)
        .map_err(|_| bad(ErrorAction::Backoff, "the presigned URL is not a valid URL"))?;
    match url.scheme() {
        "https" => {}
        "http" if lab => {}
        _ => {
            return Err(bad(
                ErrorAction::Drop,
                "the presigned URL is not https:// (only lab images allow http)",
            ))
        }
    }
    let mut headers = reqwest::header::HeaderMap::new();
    for (k, v) in &u.headers {
        let name = reqwest::header::HeaderName::from_bytes(k.as_bytes())
            .map_err(|_| bad(ErrorAction::Backoff, "a presigned header name is invalid"))?;
        let value = reqwest::header::HeaderValue::from_str(v)
            .map_err(|_| bad(ErrorAction::Backoff, "a presigned header value is invalid"))?;
        headers.insert(name, value);
    }
    let signed_len = headers
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .ok_or_else(|| {
            bad(
                ErrorAction::Backoff,
                "the presigned headers have no valid Content-Length",
            )
        })?;
    let f = tokio::fs::File::open(file).await.map_err(|e| {
        bad(
            ErrorAction::Drop,
            &format!("opening the archive failed: {e}"),
        )
    })?;
    let len = f
        .metadata()
        .await
        .map_err(|e| {
            bad(
                ErrorAction::Drop,
                &format!("reading the archive failed: {e}"),
            )
        })?
        .len();
    if len != signed_len {
        return Err(bad(
            ErrorAction::Drop,
            &format!("the archive is {len} bytes, the signed Content-Length is {signed_len}"),
        ));
    }
    // A body of unknown length with an explicit Content-Length header: hyper sends exactly that
    // many bytes, without chunked encoding.
    let resp = client
        .put(url)
        .headers(headers)
        .body(reqwest::Body::from(f))
        .send()
        .await
        .map_err(|e| net_error(STEP, e))?;
    let status = resp.status();
    if status.is_success() {
        return Ok(status.as_u16());
    }
    let body = read_capped(resp, MAX_ERROR_BODY_BYTES)
        .await
        .unwrap_or_default();
    let body = String::from_utf8_lossy(&body);
    let code = s3_error_code(&body);
    let action = if status == StatusCode::FORBIDDEN && body.contains("Request has expired") {
        ErrorAction::Restart
    } else if code.as_deref() == Some("RequestTimeout") {
        ErrorAction::Backoff
    } else {
        error_action(status.as_u16(), None)
    };
    let detail = match code {
        Some(c) => format!("{STEP}: S3 answered {} {c}", status.as_u16()),
        None => format!("{STEP}: S3 answered {}", status.as_u16()),
    };
    Err(DiagUploadError::new(action, detail).answered(status.as_u16()))
}

/// S3's `<Code>` from an XML error body, if it is a plain word (the only part of the body that
/// goes into an error).
fn s3_error_code(body: &str) -> Option<String> {
    let start = body.find("<Code>")? + "<Code>".len();
    let end = start + body[start..].find("</Code>")?;
    let c = &body[start..end];
    (!c.is_empty() && c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| c.to_string())
}

/// An upload id goes into a URL path: letters, digits, `-` and `_` only, at most 128.
pub(crate) fn valid_diag_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A request that got no answer: [`ErrorAction::Backoff`]; the text has no URL.
pub(crate) fn net_error(step: &str, e: reqwest::Error) -> DiagUploadError {
    let e = e.without_url();
    let mut text = e.to_string();
    let mut src = std::error::Error::source(&e);
    while let Some(s) = src {
        text.push_str(": ");
        text.push_str(&s.to_string());
        src = s.source();
    }
    DiagUploadError::new(
        ErrorAction::Backoff,
        format!("{step}: request failed: {text}"),
    )
}

/// A non-2xx cloud answer: the action from [`error_action`] with the parsed [`ApiError`], and
/// `Retry-After` for [`ErrorAction::RetryAfter`]. Only the status and the code (a plain word)
/// go into the detail, never the server's message.
pub(crate) async fn api_failure(step: &str, resp: reqwest::Response) -> DiagUploadError {
    let status = resp.status().as_u16();
    let retry_after = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| Duration::from_secs(s).min(MAX_RETRY_AFTER));
    let body = read_error_body(resp).await;
    if is_not_available(status, &body) {
        return DiagUploadError::new(
            ErrorAction::Backoff,
            format!("{step}: not available on this server"),
        )
        .answered(status);
    }
    let parsed = body.map(|b| ApiError {
        code: b.code,
        message: Some(b.message),
    });
    if parsed.as_ref().is_some_and(|p| p.is_machine_bug()) {
        log::error!("diagnostics upload, {step}: the server says this machine's request is malformed ({status})");
    }
    let action = error_action(status, parsed.as_ref());
    let code = parsed.as_ref().map(|p| p.code.as_str());
    let detail = match code {
        Some(c) => format!("{step}: the server answered {status} {c}"),
        None => format!("{step}: the server answered {status}"),
    };
    DiagUploadError {
        action,
        retry_after: retry_after.filter(|_| action == ErrorAction::RetryAfter),
        detail,
        status: Some(status),
    }
}

/// Reads a body of at most `cap` bytes.
pub(crate) async fn read_capped(
    mut resp: reqwest::Response,
    cap: usize,
) -> std::result::Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > cap {
                    return Err("the answer exceeds the size cap".into());
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(body),
            Err(e) => return Err(format!("reading the answer failed: {}", e.without_url())),
        }
    }
}

/// 重定向的次数上限：已跟随 `MAX_REDIRECTS - 1` 次之后再遇到重定向就停（比 reqwest 默认的 10 次少一次）。
const MAX_REDIRECTS: usize = 10;

/// 按 [`redirect_allowed`] 跟随重定向的策略；agent 所有跟随重定向的 HTTP 客户端都用它
/// （拉包、心跳、回报，设置包里的文件下载，Chrome 的 apt 源）。
pub fn no_downgrade_redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|a| {
        if redirect_allowed(a.previous(), a.url()) {
            a.follow()
        } else {
            a.error("redirect refused (downgrade from https, or too many redirects)")
        }
    })
}

/// 拉包、心跳、回报的重定向策略：一旦走过 https，就只许跳到 https（不降级到明文、带着 `fetch_token`
/// 与设置包），最多 [`MAX_REDIRECTS`] 次。托管请求根本不跟随重定向（[`Fetcher::escrow`]）。
pub fn redirect_allowed(previous: &[reqwest::Url], next: &reqwest::Url) -> bool {
    if previous.len() >= MAX_REDIRECTS {
        return false;
    }
    let was_https = previous.iter().any(|u| u.scheme() == "https");
    match next.scheme() {
        "https" => true,
        "http" => !was_https,
        _ => false,
    }
}

/// The error code of a 404 that means "this server does not offer the route yet".
pub const NOT_AVAILABLE: &str = "not_available";

/// A server error body `{"error":{"code","message","details"?}}`, sanitised: `code` matches
/// `[A-Za-z0-9_-]{1,64}`, `message` has no control characters and at most
/// [`MAX_ERROR_MESSAGE_CHARS`] characters (it may be empty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}

/// Reads an error body. Only the nested JSON shape counts (unknown fields such as `details` are
/// ignored); an invalid `code`, HTML, text or any other JSON is `None`, so no body text other than
/// a sanitised `message` ever reaches an error string.
pub fn parse_error_body(body: &[u8]) -> Option<ErrorBody> {
    use serde::Deserialize;
    #[derive(Deserialize)]
    struct Inner {
        code: String,
        #[serde(default, deserialize_with = "lenient_message")]
        message: String,
    }
    // Decisions depend only on `code`: a missing, null or non-string message is "".
    fn lenient_message<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        Ok(match serde_json::Value::deserialize(d)? {
            serde_json::Value::String(s) => s,
            _ => String::new(),
        })
    }
    #[derive(Deserialize)]
    struct Wire {
        error: Inner,
    }
    let Wire { error } = serde_json::from_slice(body).ok()?;
    if !valid_code(&error.code) {
        return None;
    }
    let message = error
        .message
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_ERROR_MESSAGE_CHARS)
        .collect();
    Some(ErrorBody {
        code: error.code,
        message,
    })
}

fn valid_code(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 64
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The single place that decides "not available": status 404 and the code [`NOT_AVAILABLE`].
fn is_not_available(status: u16, body: &Option<ErrorBody>) -> bool {
    status == 404 && body.as_ref().is_some_and(|b| b.code == NOT_AVAILABLE)
}

/// The server answered 404 `not_available`: it does not offer this route yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAvailable;

impl std::fmt::Display for NotAvailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the server does not offer this yet (404 not_available)")
    }
}

impl std::error::Error for NotAvailable {}

/// A non-success answer that is not one of the typed errors; `code` is the sanitised JSON code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerRefused {
    pub status: u16,
    pub code: Option<String>,
}

impl std::fmt::Display for ServerRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the server answered {}", self.status)?;
        match &self.code {
            Some(c) => write!(f, " {c}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for ServerRefused {}

/// Reads at most [`MAX_ERROR_BODY_BYTES`] of an answer and parses it as an error body. A body over
/// the cap (or one that cannot be read) is treated as no body.
pub(crate) async fn read_error_body(resp: reqwest::Response) -> Option<ErrorBody> {
    let body = read_capped(resp, MAX_ERROR_BODY_BYTES).await.ok()?;
    parse_error_body(&body)
}

/// The one reading of a non-success answer on the device routes (push grant, inbox, ...):
/// 404 `not_available` is [`NotAvailable`], anything else [`ServerRefused`] with the sanitised
/// code.
pub(crate) fn refused(status: u16, body: Option<ErrorBody>) -> anyhow::Error {
    if is_not_available(status, &body) {
        return anyhow::Error::new(NotAvailable);
    }
    anyhow::Error::new(ServerRefused {
        status,
        code: body.map(|b| b.code),
    })
}
