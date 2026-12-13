//! Credentials, drivers, users, roles, SSO mappings, API keys, audit log.

use crate::AppState;
use crate::auth::{
    API_KEY_PREFIX, PERMISSIONS, Principal, is_permission, password, random_token, sha256,
};
use crate::error::{ApiError, ApiResult, ErrorBody};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use confvault_store::{
    ApiKeyInfo, AuditQuery, AuditRecord, CredentialInfo, Role, SsoGroupMapping, User, UserPatch,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_credentials))
        .routes(routes!(set_credential, delete_credential))
        .routes(routes!(list_permissions))
        .routes(routes!(list_roles, create_role))
        .routes(routes!(update_role, delete_role))
        .routes(routes!(list_users, create_user))
        .routes(routes!(get_user, update_user, delete_user))
        .routes(routes!(get_sso_mappings, set_sso_mappings))
        .routes(routes!(list_api_keys, create_api_key))
        .routes(routes!(revoke_api_key))
        .routes(routes!(list_audit))
}

pub async fn ready(axum::extract::State(s): axum::extract::State<AppState>) -> impl IntoResponse {
    match sqlx_ping(&s).await {
        true => (StatusCode::OK, "ready"),
        false => (StatusCode::SERVICE_UNAVAILABLE, "database unavailable"),
    }
}

async fn sqlx_ping(s: &AppState) -> bool {
    s.store.count_users().await.is_ok()
}

// ---------- credentials ----------

/// List credential sets: names and usernames. Passwords are never returned.
///
/// Permission: `credentials:read`.
#[utoipa::path(get, path = "/credentials", tag = "credentials", responses((status = 200, body = Vec<CredentialInfo>)))]
async fn list_credentials(
    State(s): State<AppState>,
    p: Principal,
) -> ApiResult<Json<Vec<CredentialInfo>>> {
    p.require("credentials:read")?;
    Ok(Json(s.store.list_credentials().await?))
}

#[derive(Deserialize, ToSchema)]
struct CredentialInput {
    username: String,
    /// May be empty when `private_key` is given.
    #[serde(default)]
    password: String,
    enable_password: Option<String>,
    /// Unencrypted SSH private key (OpenSSH or PEM), tried before the
    /// password. Leave it out for none.
    private_key: Option<String>,
    /// The set to try when this one's login is refused (at most 3 sets
    /// per backup). Leave it out or empty for none.
    fallback: Option<String>,
}

/// Create or replace a credential set. Secrets are write-only; the public
/// half of a private key is returned by the list so it can be installed.
///
/// Permission: `credentials:write`.
#[utoipa::path(put, path = "/credentials/{name}", tag = "credentials", request_body = CredentialInput,
    responses((status = 204), (status = 400, body = ErrorBody)))]
async fn set_credential(
    State(s): State<AppState>,
    p: Principal,
    Path(name): Path<String>,
    Json(c): Json<CredentialInput>,
) -> ApiResult<StatusCode> {
    p.require("credentials:write")?;
    let private_key = c
        .private_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty());
    if name.is_empty() || c.username.is_empty() || (c.password.is_empty() && private_key.is_none())
    {
        return Err(ApiError::bad_request(
            "name, username and a password or private key are required",
        ));
    }
    let fallback = c.fallback.as_deref().filter(|f| !f.is_empty());
    if let Some(f) = fallback {
        s.store.check_credential_fallback(&name, f).await?;
    }
    let public_key = private_key
        .map(confvault_transport::ssh::public_key_of)
        .transpose()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    s.store
        .upsert_credential_with_key(
            &name,
            &c.username,
            &c.password,
            c.enable_password.as_deref().filter(|e| !e.is_empty()),
            private_key.zip(public_key.as_deref()),
        )
        .await?;
    s.store.set_credential_fallback(&name, fallback).await?;
    s.store
        .audit(&p.audit(
            "credential.set",
            Some(name),
            Some(serde_json::json!({"username": c.username, "ssh_key": public_key.is_some(), "fallback": fallback})),
        ))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Delete a credential set; devices using it fall back to `default`.
///
/// Permission: `credentials:write`.
#[utoipa::path(delete, path = "/credentials/{name}", tag = "credentials", responses((status = 204), (status = 404, body = ErrorBody)))]
async fn delete_credential(
    State(s): State<AppState>,
    p: Principal,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    p.require("credentials:write")?;
    s.store.delete_credential(&name).await?;
    s.store
        .audit(&p.audit("credential.delete", Some(name), None))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- permissions ----------

#[derive(Serialize, ToSchema)]
struct PermissionDto {
    name: &'static str,
    description: &'static str,
    /// Whether a role's device-group limit applies to this permission.
    group_scoped: bool,
}

/// Every permission that can be put in a role.
///
/// Permission: any signed-in user.
#[utoipa::path(get, path = "/permissions", tag = "admin", responses((status = 200, body = Vec<PermissionDto>)))]
async fn list_permissions(_p: Principal) -> Json<Vec<PermissionDto>> {
    Json(
        PERMISSIONS
            .iter()
            .map(|i| PermissionDto {
                name: i.name,
                description: i.description,
                group_scoped: i.group_scoped,
            })
            .collect(),
    )
}

// ---------- roles ----------

/// List roles, built-in and custom, with their permissions and device
/// groups.
///
/// Permission: `users:manage`.
#[utoipa::path(get, path = "/roles", tag = "admin", responses((status = 200, body = Vec<Role>)))]
async fn list_roles(State(s): State<AppState>, p: Principal) -> ApiResult<Json<Vec<Role>>> {
    p.require("users:manage")?;
    Ok(Json(s.store.list_roles().await?))
}

#[derive(Deserialize, ToSchema)]
struct RoleInput {
    name: String,
    #[serde(default)]
    description: String,
    permissions: Vec<String>,
    /// Limit to these device groups; empty or omitted = all groups.
    #[serde(default)]
    device_groups: Vec<String>,
}

fn check_role(r: &RoleInput) -> ApiResult<()> {
    if r.name.trim().is_empty() {
        return Err(ApiError::bad_request("role name is required"));
    }
    if let Some(bad) = r.permissions.iter().find(|p| !is_permission(p)) {
        return Err(ApiError::bad_request(format!("unknown permission {bad:?}")));
    }
    Ok(())
}

/// Create a custom role from permissions (see `GET /permissions`),
/// optionally limited to device groups.
///
/// Permission: `users:manage`.
#[utoipa::path(post, path = "/roles", tag = "admin", request_body = RoleInput,
    responses((status = 201, body = Role), (status = 409, body = ErrorBody)))]
async fn create_role(
    State(s): State<AppState>,
    p: Principal,
    Json(r): Json<RoleInput>,
) -> ApiResult<(StatusCode, Json<Role>)> {
    p.require("users:manage")?;
    check_role(&r)?;
    let role = s
        .store
        .create_role(
            r.name.trim(),
            &r.description,
            &r.permissions,
            &r.device_groups,
        )
        .await?;
    s.store.audit(&p.audit("role.create", Some(role.name.clone()), Some(serde_json::json!({"permissions": role.permissions, "device_groups": role.device_groups})))).await?;
    Ok((StatusCode::CREATED, Json(role)))
}

/// Change a custom role (built-in roles are read-only).
///
/// Permission: `users:manage`.
#[utoipa::path(put, path = "/roles/{id}", tag = "admin", request_body = RoleInput,
    responses((status = 200, body = Role), (status = 404, body = ErrorBody)))]
async fn update_role(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
    Json(r): Json<RoleInput>,
) -> ApiResult<Json<Role>> {
    p.require("users:manage")?;
    check_role(&r)?;
    if s.store.role(id).await?.builtin {
        return Err(ApiError::conflict("built-in roles are read-only"));
    }
    if !r.permissions.iter().any(|x| x == "users:manage") {
        guard_last_admin_role(&s, id).await?;
    }
    let role = s
        .store
        .update_role(
            id,
            r.name.trim(),
            &r.description,
            &r.permissions,
            &r.device_groups,
        )
        .await?;
    s.store.audit(&p.audit("role.update", Some(role.name.clone()), Some(serde_json::json!({"permissions": role.permissions, "device_groups": role.device_groups})))).await?;
    Ok(Json(role))
}

/// Delete a custom role. Built-in roles can't be deleted.
///
/// Permission: `users:manage`.
#[utoipa::path(delete, path = "/roles/{id}", tag = "admin", responses((status = 204), (status = 404, body = ErrorBody)))]
async fn delete_role(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    p.require("users:manage")?;
    let role = s.store.role(id).await?;
    guard_last_admin_role(&s, id).await?;
    s.store.delete_role(id).await?;
    s.store
        .audit(&p.audit("role.delete", Some(role.name), None))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Refuse removing `users:manage` from a role (by edit or delete) when no
/// enabled user would keep it through another role.
async fn guard_last_admin_role(s: &AppState, role_id: i64) -> ApiResult<()> {
    let role = s.store.role(role_id).await?;
    if role.builtin {
        return Err(ApiError::conflict(format!(
            "built-in role {:?} is read-only",
            role.name
        )));
    }
    if role.permissions.iter().any(|x| x == "users:manage")
        && s.store.count_admins_without_role(role_id).await? == 0
    {
        return Err(ApiError::conflict(
            "this role is the only way any enabled user can manage users; give someone another admin role first",
        ));
    }
    Ok(())
}

// ---------- users ----------

/// List users with their roles and whether they sign in locally or with
/// SSO.
///
/// Permission: `users:manage`.
#[utoipa::path(get, path = "/users", tag = "admin", responses((status = 200, body = Vec<User>)))]
async fn list_users(State(s): State<AppState>, p: Principal) -> ApiResult<Json<Vec<User>>> {
    p.require("users:manage")?;
    Ok(Json(s.store.list_users().await?))
}

#[derive(Deserialize, ToSchema)]
struct NewUser {
    username: String,
    #[serde(default)]
    display_name: String,
    email: Option<String>,
    /// Initial password (SSO users are created automatically at first
    /// login instead).
    password: String,
    /// Role names.
    #[serde(default)]
    roles: Vec<String>,
}

async fn hash_password(pw: String) -> ApiResult<String> {
    password::check_policy(&pw).map_err(ApiError::bad_request)?;
    tokio::task::spawn_blocking(move || password::hash(&pw))
        .await
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
}

/// Create a local user with a password and roles.
///
/// Permission: `users:manage`.
#[utoipa::path(post, path = "/users", tag = "admin", request_body = NewUser,
    responses((status = 201, body = User), (status = 400, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn create_user(
    State(s): State<AppState>,
    p: Principal,
    Json(u): Json<NewUser>,
) -> ApiResult<(StatusCode, Json<User>)> {
    p.require("users:manage")?;
    let username = u.username.trim();
    if username.is_empty() || username.len() > 128 {
        return Err(ApiError::bad_request("username must be 1-128 characters"));
    }
    let role_ids = s.store.role_ids_by_name(&u.roles).await?;
    let hash = Some(hash_password(u.password).await?);
    let id = s
        .store
        .create_user(
            username,
            &u.display_name,
            u.email.as_deref(),
            hash.as_deref(),
        )
        .await?;
    s.store.set_user_roles(id, &role_ids).await?;
    s.store
        .audit(&p.audit(
            "user.create",
            Some(username.to_string()),
            Some(serde_json::json!({"roles": u.roles})),
        ))
        .await?;
    Ok((StatusCode::CREATED, Json(s.store.user(id).await?)))
}

/// One user, with roles and sign-in details.
///
/// Permission: `users:manage`.
#[utoipa::path(get, path = "/users/{id}", tag = "admin", responses((status = 200, body = User), (status = 404, body = ErrorBody)))]
async fn get_user(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<Json<User>> {
    p.require("users:manage")?;
    Ok(Json(s.store.user(id).await?))
}

#[derive(Deserialize, ToSchema)]
struct UserUpdate {
    display_name: Option<String>,
    #[serde(default, with = "double_option")]
    #[schema(value_type = Option<String>)]
    email: Option<Option<String>>,
    enabled: Option<bool>,
    /// Set a new password (signs the user out everywhere).
    password: Option<String>,
    /// Replace admin-assigned roles (role names). SSO-granted roles are
    /// managed by group mappings.
    roles: Option<Vec<String>>,
}

pub(crate) mod double_option {
    use serde::{Deserialize, Deserializer};
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Option<String>>, D::Error> {
        Ok(Some(Option::deserialize(d)?))
    }
}

/// Refuse a change that would leave no enabled user able to manage users.
async fn keep_an_admin(s: &AppState, target: i64, loses_admin: bool) -> ApiResult<()> {
    if loses_admin && s.store.count_other_admins(target).await? == 0 {
        return Err(ApiError::conflict(
            "this is the last administrator; add another one first",
        ));
    }
    Ok(())
}

/// Change a user's display name, roles, password or enabled state. Only the
/// fields sent are changed. Disabling a user ends their sessions.
///
/// Permission: `users:manage`.
#[utoipa::path(patch, path = "/users/{id}", tag = "admin", request_body = UserUpdate,
    responses((status = 200, body = User), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn update_user(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
    Json(u): Json<UserUpdate>,
) -> ApiResult<Json<User>> {
    p.require("users:manage")?;
    let user = s.store.user(id).await?;
    let role_ids = match &u.roles {
        Some(r) => Some(s.store.role_ids_by_name(r).await?),
        None => None,
    };
    let loses_admin = u.enabled == Some(false)
        || match &u.roles {
            Some(new_roles) => {
                let roles = s.store.list_roles().await?;
                let manages = |names: &[String]| {
                    roles.iter().any(|r| {
                        names.contains(&r.name) && r.permissions.iter().any(|p| p == "users:manage")
                    })
                };
                manages(&user.roles) && !manages(new_roles) && !manages(&user.sso_roles)
            }
            None => false,
        };
    keep_an_admin(&s, id, loses_admin).await?;
    let password_hash = match u.password {
        Some(pw) => Some(Some(hash_password(pw).await?)),
        None => None,
    };
    let password_changed = password_hash.is_some();
    s.store
        .update_user(
            id,
            &UserPatch {
                display_name: u.display_name,
                email: u.email,
                enabled: u.enabled,
                password_hash,
            },
        )
        .await?;
    if let Some(ids) = &role_ids {
        s.store.set_user_roles(id, ids).await?;
    }
    s.store
        .audit(&p.audit(
            "user.update",
            Some(user.username),
            Some(serde_json::json!({"enabled": u.enabled, "roles": u.roles, "password_changed": password_changed})),
        ))
        .await?;
    Ok(Json(s.store.user(id).await?))
}

/// Delete a user. The last administrator can't be deleted.
///
/// Permission: `users:manage`.
#[utoipa::path(delete, path = "/users/{id}", tag = "admin", responses((status = 204), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn delete_user(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    p.require("users:manage")?;
    let user = s.store.user(id).await?;
    if id == p.user_id {
        return Err(ApiError::conflict("you cannot delete your own account"));
    }
    keep_an_admin(&s, id, true).await?;
    s.store.delete_user(id).await?;
    s.store
        .audit(&p.audit("user.delete", Some(user.username), None))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- SSO group mappings ----------

/// How groups from the identity provider map to Confvault roles.
///
/// Permission: `users:manage`.
#[utoipa::path(get, path = "/sso/group-mappings", tag = "admin", responses((status = 200, body = Vec<SsoGroupMapping>)))]
async fn get_sso_mappings(
    State(s): State<AppState>,
    p: Principal,
) -> ApiResult<Json<Vec<SsoGroupMapping>>> {
    p.require("users:manage")?;
    Ok(Json(s.store.sso_mappings().await?))
}

#[derive(Deserialize, ToSchema)]
struct MappingInput {
    /// Group name as sent by the identity provider.
    group_name: String,
    /// Role name.
    role: String,
}

/// Replace all mappings. Applied to each user at their next SSO login.
///
/// Permission: `users:manage`.
#[utoipa::path(put, path = "/sso/group-mappings", tag = "admin", request_body = Vec<MappingInput>,
    responses((status = 200, body = Vec<SsoGroupMapping>), (status = 404, body = ErrorBody)))]
async fn set_sso_mappings(
    State(s): State<AppState>,
    p: Principal,
    Json(m): Json<Vec<MappingInput>>,
) -> ApiResult<Json<Vec<SsoGroupMapping>>> {
    p.require("users:manage")?;
    let mut pairs = Vec::with_capacity(m.len());
    for item in &m {
        if item.group_name.is_empty() {
            return Err(ApiError::bad_request("group_name must not be empty"));
        }
        let id = s
            .store
            .role_ids_by_name(std::slice::from_ref(&item.role))
            .await?[0];
        pairs.push((item.group_name.clone(), id));
    }
    s.store.replace_sso_mappings(&pairs).await?;
    let saved = s.store.sso_mappings().await?;
    s.store.audit(&p.audit("sso.mappings_update", None, Some(serde_json::json!({"mappings": saved.iter().map(|x| format!("{} -> {}", x.group_name, x.role)).collect::<Vec<_>>()})))).await?;
    Ok(Json(saved))
}

// ---------- API keys ----------

#[derive(Deserialize, IntoParams)]
struct KeyListParams {
    /// List every user's keys (requires users:manage).
    #[serde(default)]
    all: bool,
}

/// List every user's API keys (names, permissions, last use). Key values
/// are never returned.
///
/// Permission: `users:manage`.
#[utoipa::path(get, path = "/api-keys", tag = "admin", params(KeyListParams), responses((status = 200, body = Vec<ApiKeyInfo>)))]
async fn list_api_keys(
    State(s): State<AppState>,
    p: Principal,
    Query(q): Query<KeyListParams>,
) -> ApiResult<Json<Vec<ApiKeyInfo>>> {
    let owner = if q.all {
        p.require("users:manage")?;
        None
    } else {
        Some(p.user_id)
    };
    Ok(Json(s.store.list_api_keys(owner).await?))
}

#[derive(Deserialize, ToSchema)]
struct NewApiKey {
    name: String,
    /// Narrow the key to these permissions; omit for everything you can do.
    permissions: Option<Vec<String>>,
    /// Days until expiry; omit for no expiry.
    expires_in_days: Option<i64>,
    /// Bind the key to this client certificate (PEM; any intermediates
    /// after it): the key is then accepted only over a connection that
    /// presents it. Needs built-in HTTPS with a client CA.
    client_certificate: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct CreatedApiKey {
    id: i64,
    /// The key. Shown only once: store it now.
    token: String,
    expires_at: Option<DateTime<Utc>>,
}

/// Create an API key for yourself.
///
/// Permission: any signed-in user. The key gets at most the creator's own permissions.
#[utoipa::path(post, path = "/api-keys", tag = "admin", request_body = NewApiKey,
    responses((status = 201, body = CreatedApiKey), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody)))]
async fn create_api_key(
    State(s): State<AppState>,
    p: Principal,
    Json(k): Json<NewApiKey>,
) -> ApiResult<(StatusCode, Json<CreatedApiKey>)> {
    if p.api_key_id.is_some() {
        return Err(ApiError::forbidden("API keys cannot create other API keys"));
    }
    if k.name.trim().is_empty() {
        return Err(ApiError::bad_request("name is required"));
    }
    if let Some(perms) = &k.permissions
        && let Some(bad) = perms.iter().find(|x| !p.has(x))
    {
        return Err(ApiError::forbidden(format!(
            "you do not have {bad:?}, so the key cannot have it"
        )));
    }
    let expires_at = match k.expires_in_days {
        Some(d) if !(1..=3650).contains(&d) => {
            return Err(ApiError::bad_request("expires_in_days must be 1-3650"));
        }
        Some(d) => Some(Utc::now() + chrono::Duration::days(d)),
        None => None,
    };
    let binding = match k.client_certificate.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(pem) => {
            let verifier = s.cfg.client_cert_verifier.as_deref().ok_or_else(|| {
                ApiError::bad_request(
                    "this server does not ask for client certificates: \
                     set CONFVAULT_TLS_CLIENT_CA with built-in HTTPS",
                )
            })?;
            Some(crate::tls::client_cert_binding(pem, verifier).map_err(ApiError::bad_request)?)
        }
    };
    let token = format!("{API_KEY_PREFIX}{}", random_token());
    let prefix: String = token.chars().take(API_KEY_PREFIX.len() + 6).collect();
    let id = s
        .store
        .create_api_key(&confvault_store::NewApiKey {
            user_id: p.user_id,
            name: k.name.trim(),
            prefix: &prefix,
            token_hash: &sha256(&token),
            permissions: k.permissions.as_deref(),
            expires_at,
            client_cert: binding.as_ref(),
        })
        .await?;
    s.store
        .audit(&p.audit(
            "api_key.create",
            Some(format!("#{id} {}", k.name.trim())),
            Some(serde_json::json!({
                "permissions": k.permissions,
                "expires_at": expires_at,
                "client_cert_sha256": binding.as_ref().map(|b| &b.sha256),
                "client_cert_subject": binding.as_ref().map(|b| &b.subject),
            })),
        ))
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedApiKey {
            id,
            token,
            expires_at,
        }),
    ))
}

/// Revoke one of your keys (any key with users:manage).
///
/// Permission: any signed-in user for their own keys; `users:manage` for anyone's.
#[utoipa::path(delete, path = "/api-keys/{id}", tag = "admin", responses((status = 204), (status = 404, body = ErrorBody)))]
async fn revoke_api_key(
    State(s): State<AppState>,
    p: Principal,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let owner = if p.has("users:manage") {
        None
    } else {
        Some(p.user_id)
    };
    let name = s.store.revoke_api_key(id, owner).await?;
    s.store
        .audit(&p.audit("api_key.revoke", Some(format!("#{id} {name}")), None))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- audit ----------

#[derive(Deserialize, IntoParams)]
struct AuditParams {
    /// Return entries older than this id (for paging).
    before_id: Option<i64>,
    actor: Option<String>,
    /// e.g. `device.` or `auth.login`.
    action: Option<String>,
    target: Option<String>,
    #[param(default = 100, maximum = 1000)]
    limit: Option<i64>,
}

/// The audit log, newest first: who changed what, and when. Filter by
/// action, actor or time.
///
/// Permission: `audit:read`.
#[utoipa::path(get, path = "/audit", tag = "system", params(AuditParams), responses((status = 200, body = Vec<AuditRecord>)))]
async fn list_audit(
    State(s): State<AppState>,
    p: Principal,
    Query(q): Query<AuditParams>,
) -> ApiResult<Json<Vec<AuditRecord>>> {
    p.require("audit:read")?;
    Ok(Json(
        s.store
            .list_audit(&AuditQuery {
                before_id: q.before_id,
                actor: q.actor,
                action_prefix: q.action,
                target: q.target,
                limit: q.limit.unwrap_or(100),
            })
            .await?,
    ))
}
