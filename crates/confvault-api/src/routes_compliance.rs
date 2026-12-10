//! Compliance rules and results.

use crate::AppState;
use crate::auth::Principal;
use crate::error::{ApiError, ApiResult, ErrorBody};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use confvault_store::{ComplianceResult, ComplianceRule, RuleInput};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_rules, create_rule))
        .routes(routes!(get_rule, update_rule, delete_rule))
        .routes(routes!(rule_results))
        .routes(routes!(device_results))
}

#[derive(Serialize, ToSchema)]
struct RuleList {
    rules: Vec<ComplianceRule>,
    /// Devices failing at least one rule, in the caller's groups.
    noncompliant_devices: i64,
}

/// Compliance rules, with how many devices pass and fail each.
///
/// Permission: `configs:read`; counts cover only groups where it is granted.
#[utoipa::path(get, path = "/compliance/rules", tag = "compliance",
    responses((status = 200, body = RuleList)))]
async fn list_rules(State(s): State<AppState>, p: Principal) -> ApiResult<Json<RuleList>> {
    p.require("configs:read")?;
    let groups = p.groups_for("configs:read");
    Ok(Json(RuleList {
        rules: s.store.compliance_rules(groups.as_deref()).await?,
        noncompliant_devices: s.store.noncompliant_devices(groups.as_deref()).await?,
    }))
}

/// One rule.
///
/// Permission: `configs:read`.
#[utoipa::path(get, path = "/compliance/rules/{id}", tag = "compliance",
    responses((status = 200, body = ComplianceRule), (status = 404, body = ErrorBody)))]
async fn get_rule(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<Json<ComplianceRule>> {
    p.require("configs:read")?;
    let groups = p.groups_for("configs:read");
    s.store
        .compliance_rules(groups.as_deref())
        .await?
        .into_iter()
        .find(|r| r.id == id)
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("compliance rule {id} not found")))
}

/// Add a rule. Workers check every device against it within a few minutes.
///
/// Permission: `settings:write`.
#[utoipa::path(post, path = "/compliance/rules", tag = "compliance", request_body = RuleInput,
    responses((status = 201, body = ComplianceRule), (status = 400, body = ErrorBody),
              (status = 409, body = ErrorBody)))]
async fn create_rule(
    State(s): State<AppState>,
    p: Principal,
    Json(r): Json<RuleInput>,
) -> ApiResult<(StatusCode, Json<ComplianceRule>)> {
    p.require("settings:write")?;
    let id = s.store.save_compliance_rule(None, &r, &p.username).await?;
    let rule = s.store.compliance_rule(id).await?;
    s.store
        .audit(&p.audit(
            "compliance_rule.create",
            Some(rule.name.clone()),
            Some(serde_json::json!({ "kind": rule.kind, "pattern": rule.pattern, "groups": rule.groups })),
        ))
        .await?;
    Ok((StatusCode::CREATED, Json(rule)))
}

/// Replace a rule. Its results start over.
///
/// Permission: `settings:write`.
#[utoipa::path(put, path = "/compliance/rules/{id}", tag = "compliance", request_body = RuleInput,
    responses((status = 200, body = ComplianceRule), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn update_rule(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
    Json(r): Json<RuleInput>,
) -> ApiResult<Json<ComplianceRule>> {
    p.require("settings:write")?;
    let before = s.store.compliance_rule(id).await?;
    s.store
        .save_compliance_rule(Some(id), &r, &p.username)
        .await?;
    let rule = s.store.compliance_rule(id).await?;
    s.store
        .audit(&p.audit(
            "compliance_rule.update",
            Some(rule.name.clone()),
            Some(serde_json::json!({
                "before": { "name": before.name, "kind": before.kind, "pattern": before.pattern,
                            "groups": before.groups, "enabled": before.enabled },
                "after": { "name": rule.name, "kind": rule.kind, "pattern": rule.pattern,
                           "groups": rule.groups, "enabled": rule.enabled },
            })),
        ))
        .await?;
    Ok(Json(rule))
}

/// Delete a rule and its results.
///
/// Permission: `settings:write`.
#[utoipa::path(delete, path = "/compliance/rules/{id}", tag = "compliance",
    responses((status = 204), (status = 404, body = ErrorBody)))]
async fn delete_rule(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    p.require("settings:write")?;
    let rule = s.store.compliance_rule(id).await?;
    s.store.delete_compliance_rule(id).await?;
    s.store
        .audit(&p.audit(
            "compliance_rule.delete",
            Some(rule.name.clone()),
            Some(serde_json::json!({ "kind": rule.kind, "pattern": rule.pattern })),
        ))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, IntoParams)]
struct ResultParams {
    /// `true`: only failing devices.
    #[serde(default)]
    failing: bool,
    /// At most this many (1 to 1000, default 200).
    limit: Option<i64>,
}

/// A rule's results, failing devices first, with the line found.
///
/// Permission: `configs:read`; only devices in groups where it is granted.
#[utoipa::path(get, path = "/compliance/rules/{id}/results", tag = "compliance",
    params(ResultParams),
    responses((status = 200, body = Vec<ComplianceResult>), (status = 404, body = ErrorBody)))]
async fn rule_results(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
    Query(q): Query<ResultParams>,
) -> ApiResult<Json<Vec<ComplianceResult>>> {
    p.require("configs:read")?;
    s.store.compliance_rule(id).await?;
    let groups = p.groups_for("configs:read");
    Ok(Json(
        s.store
            .compliance_results(
                Some(id),
                None,
                groups.as_deref(),
                q.failing,
                q.limit.unwrap_or(200).clamp(1, 1000),
            )
            .await?,
    ))
}

/// A device's results, failing rules first.
///
/// Permission: `configs:read` in the device's group.
#[utoipa::path(get, path = "/devices/{hostname}/compliance", tag = "compliance",
    responses((status = 200, body = Vec<ComplianceResult>), (status = 404, body = ErrorBody)))]
async fn device_results(
    State(s): State<AppState>,
    p: Principal,
    Path(hostname): Path<String>,
) -> ApiResult<Json<Vec<ComplianceResult>>> {
    let d = s.store.device(&hostname).await?;
    p.require_in_group("configs:read", &d.device_group, &hostname)?;
    Ok(Json(
        s.store
            .compliance_results(None, Some(&hostname), None, false, 1000)
            .await?,
    ))
}
