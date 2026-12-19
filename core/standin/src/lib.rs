//! A stand-in platform for the device protocol v2 (`docs/protocol.md` §3-§5, §7): the whole
//! device API in memory, optionally kept in a JSON file. It exists so the agent's conformance run
//! (`agent protocol-check`) and the lab have a platform to talk to. It is not shipped.
//!
//! Beside the protocol it has a test administration API under `/standin/` (bearer admin token):
//! create a school, publish settings, issue an access token for a person, remove a computer, list
//! computers and escrows. That API is not part of the protocol.

mod admin;
mod device;
mod state;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bundle::package::platform_key_id;
use bundle::wire::{code, ErrorBody};
use bundle::Ed25519Signer;
use ring::rand::{SecureRandom, SystemRandom};

use crate::state::State;

pub use device::PREFIX;

/// How the stand-in starts.
pub struct Config {
    /// Seed of the platform's settings key (test-only keys: `bundle::vectors::v2_platform_signer`
    /// uses `[n; 32]`).
    pub platform_seed: [u8; 32],
    /// The bearer token of the `/standin/` API.
    pub admin_token: String,
    /// Where to keep the state between runs; none keeps it in memory only.
    pub state_file: Option<PathBuf>,
    /// The descriptor's escrow recipient. When set, an escrow naming another recipient is refused.
    pub escrow_recipient: Option<String>,
}

/// The platform's settings signer: its id is [`platform_key_id`] of its public key.
pub fn platform_signer(seed: &[u8; 32]) -> Ed25519Signer {
    let tmp = Ed25519Signer::from_seed("tmp", seed);
    let public = base64::engine::general_purpose::STANDARD
        .decode(tmp.trust_key().public_key)
        .expect("own key");
    Ed25519Signer::from_seed(&platform_key_id(&public), seed)
}

pub(crate) struct Inner {
    pub signer: Ed25519Signer,
    pub admin_token: String,
    pub escrow_recipient: Option<String>,
    state_file: Option<PathBuf>,
    state: Mutex<State>,
}

#[derive(Clone)]
pub(crate) struct App(pub Arc<Inner>);

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).expect("system randomness");
    b
}

pub(crate) fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// An error answer: the JSON envelope of §3.
#[derive(Debug)]
pub(crate) struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retry_after: Option<u64>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> ApiError {
        ApiError {
            status,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub fn invalid(message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::BAD_REQUEST, code::INVALID, message)
    }

    pub fn unauthorized() -> ApiError {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            code::UNAUTHORIZED,
            "Sign in again.",
        )
    }

    pub fn too_large() -> ApiError {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            code::TOO_LARGE,
            "The request is too large.",
        )
    }

    pub fn unavailable(message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::SERVICE_UNAVAILABLE, code::UNAVAILABLE, message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut r = (
            self.status,
            axum::Json(ErrorBody::new(self.code, &self.message)),
        )
            .into_response();
        if let Some(s) = self.retry_after {
            r.headers_mut().insert(header::RETRY_AFTER, s.into());
        }
        r
    }
}

impl App {
    pub fn new(config: Config) -> Result<App, String> {
        let state = match &config.state_file {
            Some(p) if p.exists() => {
                let text = std::fs::read_to_string(p).map_err(|e| format!("state file: {e}"))?;
                serde_json::from_str(&text).map_err(|e| format!("state file: {e}"))?
            }
            _ => State {
                server_key: URL_SAFE_NO_PAD.encode(random::<32>()),
                ..State::default()
            },
        };
        let app = App(Arc::new(Inner {
            signer: platform_signer(&config.platform_seed),
            admin_token: config.admin_token,
            escrow_recipient: config.escrow_recipient,
            state_file: config.state_file,
            state: Mutex::new(state),
        }));
        app.0
            .persist(&app.0.state.lock().expect("state lock"))
            .map_err(|e| e.message)?;
        Ok(app)
    }

    /// Runs `f` on the state and writes the state file when `f` succeeds. `f` must change nothing
    /// when it fails.
    pub fn write<T>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let mut s = self.0.state.lock().expect("state lock");
        let out = f(&mut s)?;
        self.0.persist(&s)?;
        Ok(out)
    }

    pub fn read<T>(&self, f: impl FnOnce(&State) -> Result<T, ApiError>) -> Result<T, ApiError> {
        f(&self.0.state.lock().expect("state lock"))
    }
}

impl Inner {
    fn persist(&self, s: &State) -> Result<(), ApiError> {
        let Some(p) = &self.state_file else {
            return Ok(());
        };
        let text = serde_json::to_vec_pretty(s).expect("state serializes");
        // The file holds content keys and credential HMACs: a fresh private temporary file next
        // to it (never an existing or foreign one), then a rename.
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default();
        let tmp = p.with_file_name(format!(
            ".{name}.{}.tmp",
            URL_SAFE_NO_PAD.encode(random::<8>())
        ));
        let write = || -> std::io::Result<()> {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&text)?;
            f.sync_all()?;
            std::fs::rename(&tmp, p)
        };
        write().map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            ApiError::unavailable(format!("state file: {e}"))
        })
    }
}

async fn no_route() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        code::NOT_AVAILABLE,
        "This is not offered.",
    )
}

async fn wrong_method() -> ApiError {
    ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        code::INVALID,
        "Wrong method.",
    )
}

async fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The router: device API under [`PREFIX`], administration under `/standin/`.
pub fn router(config: Config) -> Result<Router, String> {
    let app = App::new(config)?;
    let d = |p: &str| format!("{PREFIX}{p}");
    Ok(Router::new()
        .route(&d("join"), post(device::join))
        .route(&d("settings"), get(device::settings))
        .route(&d("key"), get(device::key))
        .route(&d("status"), post(device::status))
        .route(&d("escrow"), post(device::escrow))
        .route(&d("support"), post(device::support))
        .route("/standin/upload/{ticket}", put(device::upload))
        .route("/standin/schools", post(admin::create_school))
        .route("/standin/publish", post(admin::publish))
        .route("/standin/tokens", post(admin::issue_token))
        .route("/standin/remove", post(admin::remove))
        .route("/standin/devices", get(admin::devices))
        .route("/standin/escrows", get(admin::escrows))
        .route("/standin/tickets", get(admin::tickets))
        .fallback(no_route)
        .method_not_allowed_fallback(wrong_method)
        .layer(axum::middleware::map_response(no_store))
        .with_state(app))
}

/// Serves the stand-in on `listener` until the task is dropped.
pub async fn serve(listener: tokio::net::TcpListener, config: Config) -> std::io::Result<()> {
    let r = router(config).map_err(std::io::Error::other)?;
    axum::serve(
        listener,
        r.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
}
