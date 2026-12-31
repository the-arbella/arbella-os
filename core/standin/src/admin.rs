//! The test administration API under `/standin/` (not part of the protocol).

use std::collections::BTreeMap;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bundle::package::{self, ContentKey};
use bundle::wire::{self, code, Licence};
use bundle::Contents;
use serde::Deserialize;
use serde_json::json;
use toml_edit::{value, DocumentMut, Item, Table};

use crate::device::read_body;
use crate::state::{Latest, Person, School, State as Data};
use crate::{now, random, ApiError, App};

const ADMIN_MAX_BYTES: usize = 64 * 1024 * 1024;

fn authorize(app: &App, h: &HeaderMap) -> Result<(), ApiError> {
    let given = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    // Equal strings have equal MACs; the tags are compared in constant time.
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, app.0.admin_token.as_bytes());
    let want = ring::hmac::sign(&key, app.0.admin_token.as_bytes());
    ring::hmac::verify(&key, given.as_bytes(), want.as_ref()).map_err(|_| ApiError::unauthorized())
}

/// The admin check, then the JSON body.
async fn admin_body<T: serde::de::DeserializeOwned>(
    app: &App,
    req: Request,
) -> Result<T, ApiError> {
    let (parts, body) = req.into_parts();
    authorize(app, &parts.headers)?;
    let bytes = read_body(body, ADMIN_MAX_BYTES).await?;
    serde_json::from_slice(&bytes).map_err(|e| ApiError::invalid(format!("bad request: {e}")))
}

fn new_key(number: u32) -> ContentKey {
    ContentKey {
        number,
        key: random::<32>(),
    }
}

/// A fresh envelope of the archive under `key`.
fn seal(archive_b64: &str, key: &ContentKey) -> String {
    let archive = STANDARD.decode(archive_b64).expect("own archive");
    STANDARD.encode(package::seal(&archive, key, random::<12>()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateSchool {
    id: String,
    name: String,
    enabled: bool,
    #[serde(default)]
    licence: Option<Licence>,
}

/// Creates a school with content key 1, or updates the name, the enabled flag and the licence of an existing
/// one. Nothing is published (so `no_settings` can be reached; protocol §7.1 publishes version 1
/// when a school is enabled, which a test platform does in a separate call).
pub(crate) async fn create_school(
    State(app): State<App>,
    req: Request,
) -> Result<Response, ApiError> {
    let b: CreateSchool = admin_body(&app, req).await?;
    if !wire::is_ident(&b.id) || b.name.is_empty() {
        return Err(ApiError::invalid("id and name are required"));
    }
    app.write(|s| {
        let school = s.schools.entry(b.id.clone()).or_insert_with(|| School {
            id: b.id.clone(),
            name: b.name.clone(),
            enabled: b.enabled,
            keys: vec![new_key(1)],
            latest: None,
            licence: None,
        });
        school.name = b.name.clone();
        school.enabled = b.enabled;
        school.licence = b.licence;
        Ok(())
    })?;
    Ok(Json(json!({"id": b.id, "name": b.name, "enabled": b.enabled})).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publish {
    school_id: String,
    settings_text: String,
    #[serde(default)]
    files: BTreeMap<String, String>,
}

/// Writes `format`, `version`, `issued_at` and `[school] id` into the text (§5.1).
fn stamp(text: &str, school_id: &str, version: u64) -> Result<String, ApiError> {
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e| ApiError::invalid(format!("settings_text is not TOML: {e}")))?;
    doc["format"] = value(package::SETTINGS_FORMAT);
    doc["version"] = value(version as i64);
    doc["issued_at"] = value(chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string());
    if !doc.contains_key("school") {
        doc["school"] = Item::Table(Table::new());
    }
    doc["school"]["id"] = value(school_id);
    Ok(doc.to_string())
}

/// Stamps, signs and seals a new version of a school's settings.
pub(crate) async fn publish(State(app): State<App>, req: Request) -> Result<Response, ApiError> {
    let b: Publish = admin_body(&app, req).await?;
    let mut files = BTreeMap::new();
    for (path, data) in &b.files {
        if !(path.starts_with("files/") || path.starts_with("scripts/")) {
            return Err(ApiError::invalid(
                "file paths start with files/ or scripts/",
            ));
        }
        let bytes = STANDARD
            .decode(data)
            .map_err(|_| ApiError::invalid("file contents are standard base64"))?;
        files.insert(path.clone(), bytes);
    }
    let version = app.write(|s| {
        let school = s
            .schools
            .get_mut(&b.school_id)
            .ok_or_else(|| ApiError::invalid("no such school"))?;
        let version = school.latest.as_ref().map_or(0, |l| l.version) + 1;
        let contents = Contents {
            manifest_text: stamp(&b.settings_text, &school.id, version)?,
            files,
        };
        let archive = package::sign_package(&contents, &app.0.signer)
            .map_err(|e| ApiError::invalid(format!("not a valid package: {e}")))?;
        bundle::read_archive(&archive)
            .map_err(|e| ApiError::invalid(format!("not a valid package: {e}")))?;
        let archive = STANDARD.encode(archive);
        let envelope = seal(&archive, school.current_key());
        school.latest = Some(Latest {
            version,
            archive,
            envelope,
        });
        Ok(version)
    })?;
    Ok(Json(json!({"version": version})).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueToken {
    login_name: String,
    org: Option<String>,
    #[serde(default)]
    ttl_secs: Option<i64>,
}

/// An opaque access token for a person; `org` is the school the sign-in names, none for a person
/// without a school.
pub(crate) async fn issue_token(
    State(app): State<App>,
    req: Request,
) -> Result<Response, ApiError> {
    let b: IssueToken = admin_body(&app, req).await?;
    let expires_at = now() + b.ttl_secs.unwrap_or(3600);
    let token = format!("st-{}", URL_SAFE_NO_PAD.encode(random::<32>()));
    app.write(|s| {
        s.tokens.insert(
            token.clone(),
            Person {
                login_name: b.login_name.clone(),
                org: b.org.clone(),
                expires_at,
            },
        );
        Ok(())
    })?;
    Ok(Json(json!({"access_token": token, "expires_at": expires_at})).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Remove {
    device_id: String,
}

/// Removes a computer from its school (§7.3): its credential stops working, its serial is
/// released, the school's content key rotates and the latest version is sealed again.
pub(crate) async fn remove(State(app): State<App>, req: Request) -> Result<Response, ApiError> {
    let b: Remove = admin_body(&app, req).await?;
    app.write(|s: &mut Data| {
        let d = s.devices.get_mut(&b.device_id).ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                code::NOT_AVAILABLE,
                "No such computer.",
            )
        })?;
        if d.removed {
            return Ok(());
        }
        d.removed = true;
        let school = s
            .schools
            .get_mut(&d.school_id)
            .expect("a computer's school exists");
        let key = new_key(school.current_key().number + 1);
        if let Some(l) = &mut school.latest {
            l.envelope = seal(&l.archive, &key);
        }
        school.keys.push(key);
        Ok(())
    })?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub(crate) async fn devices(State(app): State<App>, req: Request) -> Result<Response, ApiError> {
    authorize(&app, req.headers())?;
    app.read(|s| {
        let list: Vec<_> = s
            .devices
            .values()
            .map(|d| {
                json!({
                    "device_id": d.device_id, "school_id": d.school_id, "serial": d.serial,
                    "model": d.model, "login_name": d.login_name, "joined_at": d.joined_at,
                    "removed": d.removed, "status": d.status,
                })
            })
            .collect();
        Ok(Json(list).into_response())
    })
}

pub(crate) async fn escrows(State(app): State<App>, req: Request) -> Result<Response, ApiError> {
    authorize(&app, req.headers())?;
    app.read(|s| {
        let list: Vec<_> = s
            .escrows
            .iter()
            .map(|e| {
                json!({
                    "device_id": e.device_id, "luks_uuid": e.luks_uuid, "recipient": e.recipient,
                    "sha256": e.sha256, "recovery_key_age": e.recovery_key_age,
                    "created_at": e.created_at,
                })
            })
            .collect();
        Ok(Json(list).into_response())
    })
}

pub(crate) async fn tickets(State(app): State<App>, req: Request) -> Result<Response, ApiError> {
    authorize(&app, req.headers())?;
    app.read(|s| {
        let list: Vec<_> = s
            .tickets
            .iter()
            .map(|k| {
                json!({
                    "ticket": k.ticket, "device_id": k.device_id, "school_id": k.school_id,
                    "person": k.person, "request": k.request, "source": k.source,
                    "created_at": k.created_at, "logs_received": k.logs_received,
                })
            })
            .collect();
        Ok(Json(list).into_response())
    })
}
