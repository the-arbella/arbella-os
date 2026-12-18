//! The device API of protocol v2 §3-§4.

use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bundle::wire::{
    self, code, EscrowRequest, JoinAnswer, JoinRequest, Status, DETAIL_MAX, ESCROW_MAX_BYTES,
    HEADER_DEVICE, HEADER_DEVICE_SECRET, HEADER_VERSION, RESULTS_MAX, STATUS_MAX_BYTES,
};
use ring::hmac;
use sha2::{Digest, Sha256};

use crate::state::{Device, Escrow, School, State as Data};
use crate::{now, ApiError, App};

/// The device API's path prefix.
pub const PREFIX: &str = wire::DEVICE_PREFIX;

const JOIN_MAX_BYTES: usize = 64 * 1024;
const ESCROW_PER_WINDOW: usize = 20;
const ESCROW_WINDOW_SECS: i64 = 30 * 24 * 3600;

fn server_key(s: &Data) -> hmac::Key {
    let raw = URL_SAFE_NO_PAD
        .decode(&s.server_key)
        .expect("the server key is b64url");
    hmac::Key::new(hmac::HMAC_SHA256, &raw)
}

fn tag(s: &Data, secret: &str) -> String {
    URL_SAFE_NO_PAD.encode(hmac::sign(&server_key(s), secret.as_bytes()).as_ref())
}

fn secret_matches(s: &Data, d: &Device, secret: &str) -> bool {
    URL_SAFE_NO_PAD
        .decode(&d.secret_hmac)
        .is_ok_and(|t| hmac::verify(&server_key(s), secret.as_bytes(), &t).is_ok())
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name)?.to_str().ok()
}

fn bearer(h: &HeaderMap) -> Option<&str> {
    header_str(h, "authorization")?.strip_prefix("Bearer ")
}

/// The device credential of a request (§3.1), checked: registered, not removed, secret matches.
/// Returns the computer's record.
fn authenticate<'a>(s: &'a Data, h: &HeaderMap) -> Result<&'a Device, ApiError> {
    let id = header_str(h, HEADER_DEVICE).ok_or_else(ApiError::unauthorized)?;
    let secret = header_str(h, HEADER_DEVICE_SECRET).ok_or_else(ApiError::unauthorized)?;
    let d = s.devices.get(id).ok_or_else(ApiError::unauthorized)?;
    if d.removed || !secret_matches(s, d, secret) {
        return Err(ApiError::unauthorized());
    }
    Ok(d)
}

pub(crate) async fn read_body(body: Body, limit: usize) -> Result<Vec<u8>, ApiError> {
    to_bytes(body, limit)
        .await
        .map(|b| b.to_vec())
        .map_err(|_| ApiError::too_large())
}

fn school_of<'a>(s: &'a Data, d: &Device) -> &'a School {
    s.schools
        .get(&d.school_id)
        .expect("a computer's school exists")
}

fn answer(school: &School) -> JoinAnswer {
    let latest = school.latest.as_ref().expect("checked by the caller");
    JoinAnswer {
        school_id: school.id.clone(),
        school_name: school.name.clone(),
        content_key: school.current_key().clone(),
        version: latest.version,
        package: latest.envelope.clone(),
    }
}

fn refuse(status: StatusCode, code: &'static str, message: &str) -> ApiError {
    ApiError::new(status, code, message)
}

/// `POST join` (§4.1), rules in order.
pub(crate) async fn join(State(app): State<App>, req: Request) -> Result<Response, ApiError> {
    let (parts, body) = req.into_parts();
    let bytes = read_body(body, JOIN_MAX_BYTES).await?;
    let h = &parts.headers;
    let t = now();
    let answer = app.write(|s| {
        // 1. The access token.
        let person = bearer(h)
            .and_then(|t0| s.tokens.get(t0))
            .filter(|p| p.expires_at > t)
            .ok_or_else(ApiError::unauthorized)?;
        let (login_name, org) = (person.login_name.clone(), person.org.clone());
        // The request itself.
        let id = header_str(h, HEADER_DEVICE)
            .filter(|v| wire::is_ident(v))
            .ok_or_else(|| ApiError::invalid("X-Arbella-Device is missing or malformed"))?;
        let secret = header_str(h, HEADER_DEVICE_SECRET)
            .filter(|v| wire::is_device_secret(v))
            .ok_or_else(|| ApiError::invalid("X-Arbella-Device-Secret is missing or malformed"))?;
        let req: JoinRequest = serde_json::from_slice(&bytes)
            .map_err(|_| ApiError::invalid("the body is not a join request"))?;
        req.validate().map_err(ApiError::invalid)?;
        // 2. The school the token names.
        let school = org
            .as_deref()
            .and_then(|o| s.schools.get(o))
            .ok_or_else(|| refuse(StatusCode::FORBIDDEN, code::NO_SCHOOL, "No school."))?;
        // 3.
        if !school.enabled {
            return Err(refuse(
                StatusCode::FORBIDDEN,
                code::SCHOOL_NOT_ENABLED,
                "This school does not use Arbella OS.",
            ));
        }
        // 4.
        if school.latest.is_none() {
            return Err(refuse(
                StatusCode::CONFLICT,
                code::NO_SETTINGS,
                "The school has no settings yet.",
            ));
        }
        // 5. The serial lock: another school's computer, not removed, holds it.
        if let Some(serial) = &req.serial {
            let held = s.devices.values().any(|d| {
                !d.removed && d.serial.as_ref() == Some(serial) && d.school_id != school.id
            });
            if held {
                return Err(refuse(
                    StatusCode::FORBIDDEN,
                    code::SERIAL_HELD,
                    "This computer belongs to another school.",
                ));
            }
        }
        // 6. A retried join.
        if let Some(d) = s.devices.get(id) {
            if d.removed || d.school_id != school.id || !secret_matches(s, d, secret) {
                return Err(refuse(
                    StatusCode::FORBIDDEN,
                    code::SECRET_MISMATCH,
                    "This device id is already registered.",
                ));
            }
            return Ok(answer(school));
        }
        // 7. Register.
        let out = answer(school);
        let school_id = school.id.clone();
        let device = Device {
            device_id: id.to_string(),
            secret_hmac: tag(s, secret),
            school_id,
            serial: req.serial,
            model: req.model,
            login_name,
            joined_at: t,
            removed: false,
            status: None,
        };
        s.devices.insert(device.device_id.clone(), device);
        Ok(out)
    })?;
    Ok(Json(answer).into_response())
}

/// `GET settings?after=N` (§4.2).
pub(crate) async fn settings(State(app): State<App>, req: Request) -> Result<Response, ApiError> {
    let after = req
        .uri()
        .query()
        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("after=")))
        .map(|v| v.parse::<u64>())
        .transpose()
        .map_err(|_| ApiError::invalid("after must be a version number"))?
        .unwrap_or(0);
    app.read(|s| {
        let d = authenticate(s, req.headers())?;
        let latest = school_of(s, d)
            .latest
            .as_ref()
            .expect("joined schools have settings");
        if latest.version <= after {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        let bytes = STANDARD.decode(&latest.envelope).expect("own envelope");
        let mut r = bytes.into_response();
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        r.headers_mut()
            .insert(HEADER_VERSION, latest.version.into());
        Ok(r)
    })
}

/// `GET key` (§4.3).
pub(crate) async fn key(State(app): State<App>, req: Request) -> Result<Response, ApiError> {
    app.read(|s| {
        let d = authenticate(s, req.headers())?;
        Ok(Json(school_of(s, d).current_key().clone()).into_response())
    })
}

fn truncate(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
}

/// `POST status` (§4.4).
pub(crate) async fn status(State(app): State<App>, req: Request) -> Result<Response, ApiError> {
    let (parts, body) = req.into_parts();
    app.read(|s| authenticate(s, &parts.headers).map(|_| ()))?;
    let bytes = read_body(body, STATUS_MAX_BYTES).await?;
    // Unknown fields are ignored here: `Status` does not deny them.
    let mut st: Status = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::invalid("the body is not a status report"))?;
    let device_id = header_str(&parts.headers, HEADER_DEVICE).unwrap_or_default();
    if st.device_id != device_id {
        return Err(ApiError::invalid("device_id must equal X-Arbella-Device"));
    }
    let ids = [&st.serial, &st.model, &st.os_version]
        .into_iter()
        .flatten()
        .chain([&st.device_id, &st.agent_version]);
    if ids.into_iter().any(|v| !wire::is_ident(v)) {
        return Err(ApiError::invalid("an identifier is malformed"));
    }
    st.results.truncate(RESULTS_MAX);
    for r in &mut st.results {
        if !wire::is_ident(&r.item) {
            return Err(ApiError::invalid("a result item is malformed"));
        }
        if let Some(d) = &mut r.detail {
            truncate(d, DETAIL_MAX);
        }
    }
    app.write(|s| {
        // The device may have been removed while the body was read.
        authenticate(s, &parts.headers)?;
        s.devices.get_mut(device_id).expect("authenticated").status = Some(st);
        Ok(())
    })?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST escrow` (§4.5).
pub(crate) async fn escrow(State(app): State<App>, req: Request) -> Result<Response, ApiError> {
    let (parts, body) = req.into_parts();
    app.read(|s| authenticate(s, &parts.headers).map(|_| ()))?;
    let bytes = read_body(body, ESCROW_MAX_BYTES).await?;
    let r: EscrowRequest = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::invalid("the body is not an escrow request"))?;
    r.validate().map_err(ApiError::invalid)?;
    if app
        .0
        .escrow_recipient
        .as_ref()
        .is_some_and(|x| *x != r.recipient)
    {
        return Err(ApiError::invalid(
            "recipient is not this platform's escrow recipient",
        ));
    }
    let sha256: String = Sha256::digest(r.recovery_key_age.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let t = now();
    app.write(|s| {
        let device_id = authenticate(s, &parts.headers)?.device_id.clone();
        let mine = || s.escrows.iter().filter(|e| e.device_id == device_id);
        if mine().any(|e| e.luks_uuid == r.luks_uuid && e.sha256 == sha256) {
            return Ok(());
        }
        let recent: Vec<i64> = mine()
            .map(|e| e.created_at)
            .filter(|c| *c > t - ESCROW_WINDOW_SECS)
            .collect();
        if recent.len() >= ESCROW_PER_WINDOW {
            let oldest = recent.iter().min().copied().unwrap_or(t);
            let mut e = ApiError::new(StatusCode::TOO_MANY_REQUESTS, code::TOO_MANY, "Too many.");
            e.retry_after = Some((oldest + ESCROW_WINDOW_SECS - t).max(1) as u64);
            return Err(e);
        }
        s.escrows.push(Escrow {
            device_id,
            luks_uuid: r.luks_uuid.clone(),
            recipient: r.recipient.clone(),
            sha256,
            recovery_key_age: r.recovery_key_age.clone(),
            created_at: t,
        });
        Ok(())
    })?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
