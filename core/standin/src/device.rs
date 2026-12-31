//! The device API of protocol v2 §3-§4.

use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bundle::diag::PresignedUpload;
use bundle::wire::{
    self, code, EscrowRequest, JoinAnswer, JoinRequest, Licence, Status, StatusAnswer,
    SupportAnswer, SupportRequest, DETAIL_MAX, ESCROW_MAX_BYTES, HEADER_DEVICE,
    HEADER_DEVICE_SECRET, HEADER_VERSION, RESULTS_MAX, STATUS_MAX_BYTES, SUPPORT_LOGS_MAX_BYTES,
};
use ring::hmac;
use sha2::{Digest, Sha256};

use crate::state::{Device, Escrow, School, State as Data, Ticket};
use crate::{now, ApiError, App};

/// The device API's path prefix.
pub const PREFIX: &str = wire::DEVICE_PREFIX;

const JOIN_MAX_BYTES: usize = 64 * 1024;
const ESCROW_PER_WINDOW: usize = 20;
const ESCROW_WINDOW_SECS: i64 = 30 * 24 * 3600;
const SUPPORT_MAX_BYTES: usize = 16 * 1024;
/// Rule 3: more than this many new tickets in the window, from one address, without credential.
const SUPPORT_FREE_PER_WINDOW: usize = 3;
const SUPPORT_WINDOW_SECS: i64 = 3600;
/// How long a logs URL works (§4.7: the computer judges by `expires_in`).
const UPLOAD_URL_SECS: u64 = 900;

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
        // 5. A retried join.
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
        // 6. Without a memory of erased computers, every new credential of an ended school is refused.
        if school.licence == Some(Licence::Ended) {
            return Err(refuse(
                StatusCode::FORBIDDEN,
                code::LICENCE_NEEDED,
                "This computer has no valid licence.",
            ));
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
    let licence = app.write(|s| {
        // The device may have been removed while the body was read.
        let licence = school_of(s, authenticate(s, &parts.headers)?).licence;
        s.devices.get_mut(device_id).expect("authenticated").status = Some(st);
        Ok(licence)
    })?;
    // Any 2xx is a success (§4.4).
    Ok(match licence {
        Some(licence) => Json(StatusAnswer { licence }).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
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

fn upload_signature(s: &Data, ticket: &str, exp: i64) -> String {
    tag(s, &format!("upload.{ticket}.{exp}"))
}

/// The `PUT` the computer sends the logs to: this stand-in's own route, signed and expiring.
fn presign(s: &Data, host: &str, ticket: &Ticket, t: i64) -> PresignedUpload {
    let exp = t + UPLOAD_URL_SECS as i64;
    let sig = upload_signature(s, &ticket.ticket, exp);
    PresignedUpload {
        method: "PUT".into(),
        url: format!(
            "http://{host}/standin/upload/{}?exp={exp}&sig={sig}",
            ticket.ticket
        ),
        headers: [(
            "Content-Length".to_string(),
            ticket.request.logs.bytes.to_string(),
        )]
        .into(),
        expires_at: chrono::DateTime::from_timestamp(exp, 0).expect("a time"),
        expires_in: UPLOAD_URL_SECS,
    }
}

/// `POST support` (§4.7), rules in order. The credential is absent only when both headers are missing or
/// empty; otherwise it must be valid.
pub(crate) async fn support(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    req: Request,
) -> Result<Response, ApiError> {
    let (parts, body) = req.into_parts();
    let h = &parts.headers;
    let given = |name: &str| h.get(name).is_some_and(|v| !v.as_bytes().is_empty());
    let with_credential = given(HEADER_DEVICE) || given(HEADER_DEVICE_SECRET);
    // 1. A credential that is not valid.
    if with_credential {
        app.read(|s| authenticate(s, h).map(|_| ()))?;
    }
    // 2. The body and its limits (an over-long body is `invalid` too, not `too_large`).
    let bytes = read_body(body, SUPPORT_MAX_BYTES)
        .await
        .map_err(|_| ApiError::invalid("the body is over 16 KiB"))?;
    let r: SupportRequest = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::invalid("the body is not a support request"))?;
    r.validate().map_err(ApiError::invalid)?;
    if r.login_name.is_some() && !with_credential {
        return Err(ApiError::invalid("login_name needs the credential headers"));
    }
    let host = header_str(h, "host").unwrap_or("localhost").to_string();
    let source = peer.ip().to_string();
    let t = now();
    let (status, answer) = app.write(|s| {
        // The credential again, under the lock: it may have been removed meanwhile.
        let device = if with_credential {
            Some(authenticate(s, h)?.clone())
        } else {
            None
        };
        let device_id = device.as_ref().map(|d| d.device_id.clone());
        // 4. The same ticket again (rule 3 counts only new ones, so this comes first).
        if let Some(i) = s
            .tickets
            .iter()
            .position(|k| k.device_id == device_id && k.request.client_id == r.client_id)
        {
            let k = &s.tickets[i];
            let upload = (!k.logs_received).then(|| presign(s, &host, k, t));
            return Ok((
                StatusCode::OK,
                SupportAnswer {
                    ticket: k.ticket.clone(),
                    upload,
                },
            ));
        }
        // 3. Without credential: at most three new tickets an hour per address.
        if device.is_none() {
            let recent: Vec<i64> = s
                .tickets
                .iter()
                .filter(|k| {
                    k.device_id.is_none()
                        && k.source == source
                        && k.created_at > t - SUPPORT_WINDOW_SECS
                })
                .map(|k| k.created_at)
                .collect();
            if recent.len() >= SUPPORT_FREE_PER_WINDOW {
                let oldest = recent.iter().min().copied().unwrap_or(t);
                let mut e = ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    code::TOO_MANY,
                    "Too many help requests from this address.",
                );
                e.retry_after = Some((oldest + SUPPORT_WINDOW_SECS - t).max(1) as u64);
                return Err(e);
            }
        }
        // 5. Store it: the person is the school's member with that login name, if there is one.
        let school_id = device.as_ref().map(|d| d.school_id.clone());
        let person = r.login_name.as_ref().filter(|n| {
            s.tokens
                .values()
                .any(|p| &p.login_name == *n && p.org.is_some() && p.org == school_id)
        });
        let ticket = Ticket {
            ticket: format!("T-{}", 1001 + s.tickets.len()),
            device_id,
            school_id,
            person: person.cloned(),
            request: r.clone(),
            source: source.clone(),
            created_at: t,
            logs_received: false,
        };
        let upload = Some(presign(s, &host, &ticket, t));
        let answer = SupportAnswer {
            ticket: ticket.ticket.clone(),
            upload,
        };
        s.tickets.push(ticket);
        Ok((StatusCode::CREATED, answer))
    })?;
    Ok((status, Json(answer)).into_response())
}

#[derive(serde::Deserialize)]
pub(crate) struct UploadQuery {
    exp: i64,
    sig: String,
}

/// The `PUT` of a ticket's logs (not part of the protocol: the URL `POST support` hands out).
/// `403` when the signature does not hold or the URL has expired, `400` when the bytes are not
/// the ones the ticket announced.
pub(crate) async fn upload(
    State(app): State<App>,
    Path(ticket): Path<String>,
    Query(q): Query<UploadQuery>,
    body: Body,
) -> Result<Response, ApiError> {
    let denied = || {
        ApiError::new(
            StatusCode::FORBIDDEN,
            code::UNAUTHORIZED,
            "The URL is not valid.",
        )
    };
    let want = app.read(|s| {
        if q.sig != upload_signature(s, &ticket, q.exp) || q.exp <= now() {
            return Err(denied());
        }
        let k = s
            .tickets
            .iter()
            .find(|k| k.ticket == ticket)
            .ok_or_else(denied)?;
        Ok(k.request.logs.clone())
    })?;
    let data = read_body(body, SUPPORT_LOGS_MAX_BYTES as usize + 1).await?;
    let sha256: String = Sha256::digest(&data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if data.len() as u64 != want.bytes || sha256 != want.sha256 {
        return Err(ApiError::invalid("the bytes are not the announced logs"));
    }
    app.write(|s| {
        if let Some(k) = s.tickets.iter_mut().find(|k| k.ticket == ticket) {
            k.logs_received = true;
        }
        Ok(())
    })?;
    Ok(StatusCode::OK.into_response())
}
