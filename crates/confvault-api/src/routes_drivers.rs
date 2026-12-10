//! Drivers: list, view, create / customize, revert, validate and test.
//!
//! Saved drivers live in the database and replace a built-in or file driver
//! of the same name; deleting one reverts to that. Every API replica and
//! worker reloads them within seconds.

use crate::AppState;
use crate::auth::Principal;
use crate::error::{ApiError, ApiResult, ErrorBody};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use confvault_core::{Credentials, Driver, DriverEntry};
use confvault_transport::fetch::{Target, fetch};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_drivers))
        .routes(routes!(get_driver, save_driver, delete_driver))
        .routes(routes!(validate_driver))
        .routes(routes!(test_driver))
}

#[derive(Serialize, ToSchema)]
struct DriverInfo {
    name: String,
    description: String,
    /// `builtin`, `file` (drivers directory) or `database` (saved here).
    origin: &'static str,
    /// Origin of the definition this one replaces, if it replaces one.
    overrides: Option<&'static str>,
    /// What it fetches: commands, `file PATH` (SCP) and `GET /path` (HTTP).
    commands: Vec<String>,
    /// Active devices using this driver.
    devices: i64,
    updated_at: Option<DateTime<Utc>>,
    updated_by: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct DriverDetail {
    #[serde(flatten)]
    info: DriverInfo,
    yaml: String,
    /// The replaced definition's YAML, to compare or revert to.
    original_yaml: Option<String>,
}

async fn info(s: &AppState, e: &DriverEntry) -> ApiResult<DriverInfo> {
    let usage: HashMap<String, i64> = s.store.driver_usage().await?.into_iter().collect();
    let stored = s.store.list_stored_drivers().await?;
    Ok(info_with(e, &usage, &stored))
}

/// What a driver fetches, in order.
fn steps(d: &confvault_core::Driver) -> Vec<String> {
    let mut v: Vec<String> = d.commands.iter().map(|c| c.cmd.clone()).collect();
    v.extend(d.files.iter().map(|f| format!("file {f}")));
    if let Some(h) = &d.http {
        v.extend(
            h.requests
                .iter()
                .map(|r| format!("{} {}", r.method, r.path)),
        );
    }
    if let Some(n) = &d.netconf {
        v.extend(
            n.rpcs
                .iter()
                .map(|r| format!("netconf {}", confvault_core::driver::rpc_name(r))),
        );
    }
    v
}

fn info_with(
    e: &DriverEntry,
    usage: &HashMap<String, i64>,
    stored: &[confvault_store::StoredDriver],
) -> DriverInfo {
    let d = &e.driver;
    let row = stored.iter().find(|r| r.name == d.name);
    DriverInfo {
        name: d.name.clone(),
        description: d.description.clone(),
        origin: e.origin.as_str(),
        overrides: e.overrides.as_ref().map(|o| o.origin.as_str()),
        commands: steps(d),
        devices: usage.get(&d.name).copied().unwrap_or(0),
        updated_at: row.map(|r| r.updated_at),
        updated_by: row.and_then(|r| r.updated_by.clone()),
    }
}

/// List drivers: built-in, from the drivers folder and saved in the
/// database, with where each comes from.
///
/// Permission: `drivers:read`.
#[utoipa::path(get, path = "/drivers", tag = "drivers", responses((status = 200, body = Vec<DriverInfo>)))]
async fn list_drivers(State(s): State<AppState>, p: Principal) -> ApiResult<Json<Vec<DriverInfo>>> {
    p.require("drivers:read")?;
    let usage: HashMap<String, i64> = s.store.driver_usage().await?.into_iter().collect();
    let stored = s.store.list_stored_drivers().await?;
    let cur = s.drivers.current();
    Ok(Json(
        cur.entries()
            .map(|e| info_with(e, &usage, &stored))
            .collect(),
    ))
}

async fn detail(s: &AppState, name: &str) -> ApiResult<DriverDetail> {
    let cur = s.drivers.current();
    let e = cur
        .entry(name)
        .ok_or_else(|| ApiError::not_found(format!("driver {name:?} not found")))?;
    Ok(DriverDetail {
        info: info(s, e).await?,
        yaml: e.yaml.to_string(),
        original_yaml: e.overrides.as_ref().map(|o| o.yaml.to_string()),
    })
}

/// One driver's YAML source and where it comes from.
///
/// Permission: `drivers:read`.
#[utoipa::path(get, path = "/drivers/{name}", tag = "drivers", responses((status = 200, body = DriverDetail), (status = 404, body = ErrorBody)))]
async fn get_driver(
    State(s): State<AppState>,
    p: Principal,
    Path(name): Path<String>,
) -> ApiResult<Json<DriverDetail>> {
    p.require("drivers:read")?;
    Ok(Json(detail(&s, &name).await?))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct DriverBody {
    /// The driver definition (YAML).
    yaml: String,
}

const MAX_YAML: usize = 256 * 1024;

fn compile(yaml: &str) -> Result<Driver, String> {
    if yaml.len() > MAX_YAML {
        return Err(format!("a driver may be at most {} KiB", MAX_YAML / 1024));
    }
    Driver::from_yaml(yaml, "draft").map_err(|e| e.to_string())
}

/// Create a driver, or save a customized copy of an existing one.
///
/// Permission: `drivers:write`.
#[utoipa::path(put, path = "/drivers/{name}", tag = "drivers", request_body = DriverBody,
    responses((status = 200, body = DriverDetail), (status = 400, body = ErrorBody)))]
async fn save_driver(
    State(s): State<AppState>,
    p: Principal,
    Path(name): Path<String>,
    Json(b): Json<DriverBody>,
) -> ApiResult<Json<DriverDetail>> {
    p.require("drivers:write")?;
    let d = compile(&b.yaml).map_err(ApiError::bad_request)?;
    if d.name == "new" {
        return Err(ApiError::bad_request(
            "\"new\" is reserved; choose another name",
        ));
    }
    if d.name != name {
        return Err(ApiError::bad_request(format!(
            "the YAML names the driver {:?}; save it as {:?} or change the name",
            d.name, d.name
        )));
    }
    let existed = s.drivers.current().entry(&name).map(|e| e.origin);
    s.store
        .save_driver(&name, &b.yaml, Some(&p.username))
        .await?;
    crate::refresh_drivers(&s.store, &s.drivers).await?;
    s.store
        .audit(&p.audit(
            "driver.save",
            Some(name.clone()),
            Some(serde_json::json!({ "replaced": existed.map(|o| o.as_str()) })),
        ))
        .await?;
    Ok(Json(detail(&s, &name).await?))
}

/// Delete a saved driver. A customized built-in or file driver reverts to the
/// original; a driver that only exists here cannot be deleted while devices
/// use it.
///
/// Permission: `drivers:write`.
#[utoipa::path(delete, path = "/drivers/{name}", tag = "drivers",
    responses((status = 204), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn delete_driver(
    State(s): State<AppState>,
    p: Principal,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    p.require("drivers:write")?;
    let cur = s.drivers.current();
    let Some(e) = cur.entry(&name) else {
        return Err(ApiError::not_found(format!("driver {name:?} not found")));
    };
    if e.origin != confvault_core::DriverOrigin::Database {
        return Err(ApiError::bad_request(format!(
            "{name:?} is a {} driver; only drivers saved here can be deleted",
            e.origin.as_str()
        )));
    }
    if e.overrides.is_none() {
        let used = s
            .store
            .driver_usage()
            .await?
            .into_iter()
            .find(|(n, _)| *n == name)
            .map_or(0, |(_, c)| c);
        if used > 0 {
            return Err(ApiError::conflict(format!(
                "{used} device(s) use {name:?}; move them to another driver first"
            )));
        }
    }
    s.store.delete_driver(&name).await?;
    crate::refresh_drivers(&s.store, &s.drivers).await?;
    s.store
        .audit(&p.audit("driver.delete", Some(name), None))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
struct Validation {
    ok: bool,
    error: Option<String>,
    name: Option<String>,
    commands: Vec<String>,
}

/// Check a driver definition without saving it.
///
/// Permission: `drivers:read`.
#[utoipa::path(post, path = "/drivers/validate", tag = "drivers", request_body = DriverBody,
    responses((status = 200, body = Validation)))]
async fn validate_driver(p: Principal, Json(b): Json<DriverBody>) -> ApiResult<Json<Validation>> {
    p.require("drivers:read")?;
    Ok(Json(match compile(&b.yaml) {
        Ok(d) => Validation {
            ok: true,
            error: None,
            name: Some(d.name.clone()),
            commands: steps(&d),
        },
        Err(e) => Validation {
            ok: false,
            error: Some(e),
            name: None,
            commands: vec![],
        },
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct TestBody {
    yaml: String,
    /// The device to run the draft against.
    hostname: String,
}

#[derive(Serialize, ToSchema)]
struct TestResult {
    ok: bool,
    /// The snapshot the draft produced (after cleanup and secret rules).
    output: Option<String>,
    error: Option<String>,
    took_ms: u64,
    /// Lines of `output` that still look like secrets (positions only).
    secret_warnings: Vec<confvault_store::SecretWarning>,
}

/// Run a draft driver once against a device and return what it captured.
/// Nothing is stored and the device's backup state is not changed.
///
/// Permission: `drivers:write`, and `devices:backup` in the device's group.
#[utoipa::path(post, path = "/drivers/test", tag = "drivers", request_body = TestBody,
    responses((status = 200, body = TestResult), (status = 400, body = ErrorBody)))]
async fn test_driver(
    State(s): State<AppState>,
    p: Principal,
    Json(b): Json<TestBody>,
) -> ApiResult<Json<TestResult>> {
    p.require("drivers:write")?;
    let driver = compile(&b.yaml).map_err(ApiError::bad_request)?;
    let job = s.store.device_with_credentials(&b.hostname).await?;
    let d = &job.device;
    p.require_in_group("devices:backup", &d.device_group, &d.hostname)?;
    s.store
        .audit(&p.audit(
            "driver.test",
            Some(driver.name.clone()),
            Some(serde_json::json!({ "hostname": d.hostname })),
        ))
        .await?;

    // The set that worked last time, else the device's own.
    let login = &job.logins[0];
    let creds = Credentials {
        username: login.username.clone(),
        password: login.password.clone(),
        enable_password: login.enable_password.clone(),
    };
    let pool = confvault_transport::jump::JumpPool::new();
    let jump = job.jump.as_ref().map(crate::jump_spec);
    let target = Target {
        host: &d.host,
        port: d.port.and_then(|p| u16::try_from(p).ok()),
        transport: &d.transport,
        // Only a pinned key is trusted; a test never pins a new one.
        trusted_host_key: d.host_key.as_deref(),
        private_key: login.private_key.as_deref(),
        via: jump.as_ref().map(|j| (&pool, j)),
    };
    let mask = s.store.secret_policy().await?.mask;
    let started = Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(90),
        fetch(&target, &driver, &creds, Duration::from_secs(20), mask),
    )
    .await
    .unwrap_or_else(|_| Err(anyhow::anyhow!("gave up after 90 s")));
    let took_ms = started.elapsed().as_millis() as u64;
    Ok(Json(match res {
        Ok(f) => TestResult {
            ok: true,
            secret_warnings: if mask {
                confvault_core::secrets::find_unmasked(&f.snapshot)
                    .into_iter()
                    .map(|w| confvault_store::SecretWarning {
                        line: i32::try_from(w.line).unwrap_or(i32::MAX),
                        kind: w.kind,
                    })
                    .collect()
            } else {
                vec![]
            },
            output: Some(f.snapshot),
            error: None,
            took_ms,
        },
        Err(e) => TestResult {
            ok: false,
            output: None,
            error: Some(format!("{e:#}")),
            took_ms,
            secret_warnings: vec![],
        },
    }))
}
