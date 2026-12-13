//! Users, roles, SSO group mappings, sessions, API keys and OIDC login state.
//! Pure data access: policy (who may do what) lives in the API crate.

use crate::{Result, Store, StoreError};
use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct Role {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub permissions: Vec<String>,
    /// Device groups this role is limited to; empty = all groups.
    pub device_groups: Vec<String>,
    /// Built-in roles cannot be changed or deleted.
    pub builtin: bool,
}

#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    /// `local` (password) or `oidc` (single sign-on).
    pub auth_source: String,
    pub enabled: bool,
    pub has_password: bool,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
    /// Role names: assigned by an admin.
    pub roles: Vec<String>,
    /// Role names: granted through SSO group mappings.
    pub sso_roles: Vec<String>,
}

/// What login needs to know about a user.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LoginUser {
    pub id: i64,
    pub username: String,
    pub enabled: bool,
    pub password_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct SsoGroupMapping {
    pub group_name: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct ApiKeyInfo {
    pub id: i64,
    pub user_id: i64,
    pub username: String,
    pub name: String,
    /// First characters of the key, to recognise it.
    pub prefix: String,
    /// `null` = everything the owner can do.
    pub permissions: Option<Vec<String>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// The key works only with this client certificate (SHA-256, hex).
    pub client_cert_sha256: Option<String>,
    pub client_cert_subject: Option<String>,
    pub client_cert_not_after: Option<DateTime<Utc>>,
}

/// A new API key; the token itself is never stored, only its hash.
#[derive(Debug, Clone)]
pub struct NewApiKey<'a> {
    pub user_id: i64,
    pub name: &'a str,
    pub prefix: &'a str,
    pub token_hash: &'a [u8],
    pub permissions: Option<&'a [String]>,
    pub expires_at: Option<DateTime<Utc>>,
    pub client_cert: Option<&'a ClientCertBinding>,
}

/// The client certificate an API key is bound to.
#[derive(Debug, Clone)]
pub struct ClientCertBinding {
    pub sha256: String,
    pub subject: String,
    pub not_after: Option<DateTime<Utc>>,
}

/// The owner and scope of a valid (unrevoked, unexpired) key or session.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Credential {
    pub user_id: i64,
    pub username: String,
    /// API key id (None for sessions).
    pub key_id: Option<i64>,
    pub key_permissions: Option<Vec<String>>,
    pub last_seen_at: DateTime<Utc>,
    /// SHA-256 of the client certificate the key is bound to (lowercase hex).
    #[sqlx(default)]
    pub client_cert_sha256: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UserPatch {
    pub display_name: Option<String>,
    pub email: Option<Option<String>>,
    pub enabled: Option<bool>,
    pub password_hash: Option<Option<String>>,
}

const USER_SELECT: &str = "SELECT u.id, u.username, u.display_name, u.email, u.auth_source, u.enabled,
        u.password_hash IS NOT NULL AS has_password, u.created_at, u.last_login_at,
        COALESCE(array_agg(r.name ORDER BY r.name) FILTER (WHERE r.id IS NOT NULL AND NOT ur.from_sso), '{}') AS roles,
        COALESCE(array_agg(r.name ORDER BY r.name) FILTER (WHERE r.id IS NOT NULL AND ur.from_sso), '{}') AS sso_roles
    FROM users u
    LEFT JOIN user_roles ur ON ur.user_id = u.id
    LEFT JOIN roles r ON r.id = ur.role_id";

/// Map a unique-constraint violation to a readable conflict.
pub(crate) fn conflict(what: impl Into<String>) -> impl FnOnce(sqlx::Error) -> StoreError {
    let what = what.into();
    move |e| match &e {
        sqlx::Error::Database(d) if d.code().as_deref() == Some("23505") => {
            StoreError::Conflict(what)
        }
        _ => StoreError::Db(e),
    }
}

impl Store {
    // ---------- roles ----------

    pub async fn list_roles(&self) -> Result<Vec<Role>> {
        Ok(sqlx::query_as("SELECT id, name, description, permissions, device_groups, builtin FROM roles ORDER BY builtin DESC, name")
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn role(&self, id: i64) -> Result<Role> {
        sqlx::query_as("SELECT id, name, description, permissions, device_groups, builtin FROM roles WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("role {id}")))
    }

    pub async fn role_ids_by_name(&self, names: &[String]) -> Result<Vec<i64>> {
        let rows: Vec<(i64, String)> =
            sqlx::query_as("SELECT id, name FROM roles WHERE name = ANY($1)")
                .bind(names)
                .fetch_all(&self.pool)
                .await?;
        if let Some(missing) = names.iter().find(|n| !rows.iter().any(|(_, r)| r == *n)) {
            return Err(StoreError::NotFound(format!("role {missing:?}")));
        }
        Ok(rows.into_iter().map(|(id, _)| id).collect())
    }

    pub async fn create_role(
        &self,
        name: &str,
        description: &str,
        permissions: &[String],
        groups: &[String],
    ) -> Result<Role> {
        sqlx::query_as(
            "INSERT INTO roles (name, description, permissions, device_groups) VALUES ($1, $2, $3, $4)
             RETURNING id, name, description, permissions, device_groups, builtin",
        )
        .bind(name)
        .bind(description)
        .bind(permissions)
        .bind(groups)
        .fetch_one(&self.pool)
        .await
        .map_err(conflict(format!("role {name:?} already exists")))
    }

    /// Update a custom role. Built-in roles are refused.
    pub async fn update_role(
        &self,
        id: i64,
        name: &str,
        description: &str,
        permissions: &[String],
        groups: &[String],
    ) -> Result<Role> {
        sqlx::query_as(
            "UPDATE roles SET name = $2, description = $3, permissions = $4, device_groups = $5, updated_at = now()
             WHERE id = $1 AND NOT builtin
             RETURNING id, name, description, permissions, device_groups, builtin",
        )
        .bind(id)
        .bind(name)
        .bind(description)
        .bind(permissions)
        .bind(groups)
        .fetch_optional(&self.pool)
        .await
        .map_err(conflict(format!("role {name:?} already exists")))?
        .ok_or_else(|| StoreError::NotFound(format!("custom role {id}")))
    }

    pub async fn delete_role(&self, id: i64) -> Result<()> {
        let n = sqlx::query("DELETE FROM roles WHERE id = $1 AND NOT builtin")
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("custom role {id}")));
        }
        Ok(())
    }

    /// Every role a user holds (admin-assigned and SSO-granted).
    pub async fn user_roles(&self, user_id: i64) -> Result<Vec<Role>> {
        Ok(sqlx::query_as(
            "SELECT DISTINCT r.id, r.name, r.description, r.permissions, r.device_groups, r.builtin
             FROM roles r JOIN user_roles ur ON ur.role_id = r.id WHERE ur.user_id = $1",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?)
    }

    // ---------- users ----------

    pub async fn list_users(&self) -> Result<Vec<User>> {
        let sql = format!("{USER_SELECT} GROUP BY u.id ORDER BY u.username");
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn user(&self, id: i64) -> Result<User> {
        let sql = format!("{USER_SELECT} WHERE u.id = $1 GROUP BY u.id");
        sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("user {id}")))
    }

    pub async fn user_id_by_name(&self, username: &str) -> Result<i64> {
        sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
            .bind(username)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("user {username:?}")))
    }

    pub async fn login_user(&self, username: &str) -> Result<Option<LoginUser>> {
        Ok(sqlx::query_as(
            "SELECT id, username, enabled, password_hash FROM users WHERE username = $1",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn count_users(&self) -> Result<i64> {
        Ok(sqlx::query_scalar("SELECT count(*) FROM users")
            .fetch_one(&self.pool)
            .await?)
    }

    pub async fn create_user(
        &self,
        username: &str,
        display_name: &str,
        email: Option<&str>,
        password_hash: Option<&str>,
    ) -> Result<i64> {
        sqlx::query_scalar(
            "INSERT INTO users (username, display_name, email, password_hash) VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(username)
        .bind(display_name)
        .bind(email)
        .bind(password_hash)
        .fetch_one(&self.pool)
        .await
        .map_err(conflict(format!("user {username:?} already exists")))
    }

    pub async fn update_user(&self, id: i64, p: &UserPatch) -> Result<()> {
        let n = sqlx::query(
            "UPDATE users SET
                display_name = COALESCE($2, display_name),
                email = CASE WHEN $3 THEN $4 ELSE email END,
                enabled = COALESCE($5, enabled),
                password_hash = CASE WHEN $6 THEN $7 ELSE password_hash END,
                updated_at = now()
             WHERE id = $1",
        )
        .bind(id)
        .bind(&p.display_name)
        .bind(p.email.is_some())
        .bind(p.email.clone().flatten())
        .bind(p.enabled)
        .bind(p.password_hash.is_some())
        .bind(p.password_hash.clone().flatten())
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("user {id}")));
        }
        if p.enabled == Some(false) || p.password_hash.is_some() {
            self.delete_user_sessions(id).await?;
        }
        Ok(())
    }

    pub async fn delete_user(&self, id: i64) -> Result<()> {
        let n = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("user {id}")));
        }
        Ok(())
    }

    /// Replace the admin-assigned roles of a user (SSO-granted ones stay).
    pub async fn set_user_roles(&self, user_id: i64, role_ids: &[i64]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM user_roles WHERE user_id = $1 AND NOT from_sso")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO user_roles (user_id, role_id, from_sso) SELECT $1, unnest($2::bigint[]), false
             ON CONFLICT (user_id, role_id) DO UPDATE SET from_sso = false",
        )
        .bind(user_id)
        .bind(role_ids)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Enabled users holding `users:manage` with no group limit, other than
    /// `except`. Used to refuse removing the last administrator.
    pub async fn count_other_admins(&self, except: i64) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(DISTINCT u.id) FROM users u
             JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id
             WHERE u.enabled AND u.id <> $1 AND 'users:manage' = ANY(r.permissions)",
        )
        .bind(except)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Enabled users holding `users:manage` through some role other than
    /// `role_id`. Used to refuse role changes that would lock everyone out.
    pub async fn count_admins_without_role(&self, role_id: i64) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(DISTINCT u.id) FROM users u
             JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id
             WHERE u.enabled AND r.id <> $1 AND 'users:manage' = ANY(r.permissions)",
        )
        .bind(role_id)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn record_login(&self, user_id: i64) -> Result<()> {
        sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Find or create the user for an SSO identity, refresh their profile
    /// and re-sync SSO-granted roles from their IdP groups. Returns
    /// `(user_id, enabled)`.
    pub async fn sso_login(
        &self,
        subject: &str,
        username: &str,
        display_name: &str,
        email: Option<&str>,
        groups: &[String],
        name_suffix: &str,
    ) -> Result<(i64, bool)> {
        let mut tx = self.pool.begin().await?;
        let existing: Option<(i64, bool)> = sqlx::query_as(
            "UPDATE users SET display_name = $2, email = $3, last_login_at = now(), updated_at = now()
             WHERE oidc_subject = $1 RETURNING id, enabled",
        )
        .bind(subject)
        .bind(display_name)
        .bind(email)
        .fetch_optional(&mut *tx)
        .await?;
        let (id, enabled) = match existing {
            Some(row) => row,
            None => {
                // Never link to an existing local account by name or email:
                // that would let an IdP user take over a local admin.
                // A taken name gets `@<name_suffix>` (the provider), then a
                // number: users of different providers may share a name.
                let candidates: Vec<String> = std::iter::once(username.to_string())
                    .chain(std::iter::once(format!("{username}@{name_suffix}")))
                    .chain((2..=20).map(|n| format!("{username}@{name_suffix}-{n}")))
                    .collect();
                let name: Option<String> = sqlx::query_scalar(
                    "SELECT c FROM unnest($1::text[]) WITH ORDINALITY AS t(c, i)
                     WHERE NOT EXISTS (SELECT 1 FROM users WHERE username = c)
                     ORDER BY i LIMIT 1",
                )
                .bind(&candidates)
                .fetch_optional(&mut *tx)
                .await?;
                let name = name.ok_or_else(|| {
                    StoreError::Conflict(format!("user name {username:?} is taken"))
                })?;
                sqlx::query_as(
                    "INSERT INTO users (username, display_name, email, auth_source, oidc_subject, last_login_at)
                     VALUES ($1, $2, $3, 'oidc', $4, now()) RETURNING id, enabled",
                )
                .bind(&name)
                .bind(display_name)
                .bind(email)
                .bind(subject)
                .fetch_one(&mut *tx)
                .await
                .map_err(conflict(format!("user {name:?} already exists")))?
            }
        };
        sqlx::query("DELETE FROM user_roles WHERE user_id = $1 AND from_sso")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO user_roles (user_id, role_id, from_sso)
             SELECT DISTINCT $1, role_id, true FROM sso_group_mappings WHERE group_name = ANY($2)
             ON CONFLICT (user_id, role_id) DO NOTHING",
        )
        .bind(id)
        .bind(groups)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((id, enabled))
    }

    // ---------- SSO group mappings ----------

    pub async fn sso_mappings(&self) -> Result<Vec<SsoGroupMapping>> {
        Ok(sqlx::query_as(
            "SELECT m.group_name, r.name AS role FROM sso_group_mappings m JOIN roles r ON r.id = m.role_id
             ORDER BY m.group_name, r.name",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn replace_sso_mappings(&self, mappings: &[(String, i64)]) -> Result<()> {
        let (groups, roles): (Vec<String>, Vec<i64>) = mappings.iter().cloned().unzip();
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM sso_group_mappings")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO sso_group_mappings (group_name, role_id)
             SELECT * FROM unnest($1::text[], $2::bigint[]) ON CONFLICT DO NOTHING",
        )
        .bind(groups)
        .bind(roles)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // ---------- sessions ----------

    pub async fn create_session(
        &self,
        user_id: i64,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE expires_at < now()")
            .execute(&self.pool)
            .await?;
        sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at, ip, user_agent) VALUES ($1, $2, $3, $4, $5)")
            .bind(token_hash)
            .bind(user_id)
            .bind(expires_at)
            .bind(ip)
            .bind(user_agent)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The enabled user behind a live session.
    pub async fn session_credential(&self, token_hash: &[u8]) -> Result<Option<Credential>> {
        Ok(sqlx::query_as(
            "SELECT u.id AS user_id, u.username, NULL::bigint AS key_id, NULL::text[] AS key_permissions, s.last_seen_at
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = $1 AND s.expires_at > now() AND u.enabled",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn touch_session(&self, token_hash: &[u8]) -> Result<()> {
        sqlx::query("UPDATE sessions SET last_seen_at = now() WHERE token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_session(&self, token_hash: &[u8]) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_user_sessions(&self, user_id: i64) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ---------- API keys ----------

    pub async fn create_api_key(&self, k: &NewApiKey<'_>) -> Result<i64> {
        let client_cert = k.client_cert;
        Ok(sqlx::query_scalar(
            "INSERT INTO api_keys (user_id, name, prefix, token_hash, permissions, expires_at,
                                   client_cert_sha256, client_cert_subject, client_cert_not_after)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
        )
        .bind(k.user_id)
        .bind(k.name)
        .bind(k.prefix)
        .bind(k.token_hash)
        .bind(k.permissions)
        .bind(k.expires_at)
        .bind(client_cert.map(|c| &c.sha256))
        .bind(client_cert.map(|c| &c.subject))
        .bind(client_cert.and_then(|c| c.not_after))
        .fetch_one(&self.pool)
        .await?)
    }

    /// The enabled owner and scope of a valid API key.
    pub async fn api_key_credential(&self, token_hash: &[u8]) -> Result<Option<Credential>> {
        Ok(sqlx::query_as(
            "SELECT u.id AS user_id, u.username, k.id AS key_id, k.permissions AS key_permissions,
                    COALESCE(k.last_used_at, '1970-01-01'::timestamptz) AS last_seen_at,
                    k.client_cert_sha256
             FROM api_keys k JOIN users u ON u.id = k.user_id
             WHERE k.token_hash = $1 AND k.revoked_at IS NULL
               AND (k.expires_at IS NULL OR k.expires_at > now()) AND u.enabled",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn touch_api_key(&self, id: i64) -> Result<()> {
        sqlx::query("UPDATE api_keys SET last_used_at = now() WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Keys of one user, or of everyone when `user_id` is None.
    pub async fn list_api_keys(&self, user_id: Option<i64>) -> Result<Vec<ApiKeyInfo>> {
        Ok(sqlx::query_as(
            "SELECT k.id, k.user_id, u.username, k.name, k.prefix, k.permissions, k.expires_at,
                    k.last_used_at, k.created_at, k.revoked_at,
                    k.client_cert_sha256, k.client_cert_subject, k.client_cert_not_after
             FROM api_keys k JOIN users u ON u.id = k.user_id
             WHERE $1::bigint IS NULL OR k.user_id = $1
             ORDER BY k.created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Revoke a key; restricted to `owner` when given. Returns the key name.
    pub async fn revoke_api_key(&self, id: i64, owner: Option<i64>) -> Result<String> {
        sqlx::query_scalar(
            "UPDATE api_keys SET revoked_at = now()
             WHERE id = $1 AND revoked_at IS NULL AND ($2::bigint IS NULL OR user_id = $2)
             RETURNING name",
        )
        .bind(id)
        .bind(owner)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("active API key {id}")))
    }

    // ---------- OIDC login state ----------

    pub async fn save_oidc_state(
        &self,
        state: &str,
        nonce: &str,
        pkce_verifier: &str,
        return_to: Option<&str>,
        provider: &str,
    ) -> Result<()> {
        sqlx::query("DELETE FROM oidc_states WHERE created_at < now() - interval '10 minutes'")
            .execute(&self.pool)
            .await?;
        sqlx::query(
            "INSERT INTO oidc_states (state, nonce, pkce_verifier, return_to, provider)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(state)
        .bind(nonce)
        .bind(pkce_verifier)
        .bind(return_to)
        .bind(provider)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Consume a login state (single use, valid for 10 minutes).
    /// Returns `(nonce, pkce_verifier, return_to, provider)`.
    pub async fn take_oidc_state(
        &self,
        state: &str,
    ) -> Result<Option<(String, String, Option<String>, String)>> {
        Ok(sqlx::query_as(
            "DELETE FROM oidc_states WHERE state = $1 AND created_at > now() - interval '10 minutes'
             RETURNING nonce, pkce_verifier, return_to, provider",
        )
        .bind(state)
        .fetch_optional(&self.pool)
        .await?)
    }
}
