//! Append-only audit log.

use crate::{Result, Store};
use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

#[derive(Debug, Clone, Default)]
pub struct AuditEntry {
    pub actor_user_id: Option<i64>,
    pub actor: String,
    /// `user`, `api_key`, `system` or `anonymous`.
    pub actor_type: &'static str,
    pub action: String,
    pub target: Option<String>,
    pub success: bool,
    pub details: Option<serde_json::Value>,
    pub ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct AuditRecord {
    pub id: i64,
    pub at: DateTime<Utc>,
    pub actor: String,
    pub actor_type: String,
    pub action: String,
    pub target: Option<String>,
    pub success: bool,
    #[schema(value_type = Option<Object>)]
    pub details: Option<serde_json::Value>,
    pub ip: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    pub before_id: Option<i64>,
    pub actor: Option<String>,
    pub action_prefix: Option<String>,
    pub target: Option<String>,
    pub limit: i64,
}

impl Store {
    pub async fn audit(&self, e: &AuditEntry) -> Result<()> {
        sqlx::query(
            "INSERT INTO audit_log (actor_user_id, actor, actor_type, action, target, success, details, ip)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(e.actor_user_id)
        .bind(&e.actor)
        .bind(e.actor_type)
        .bind(&e.action)
        .bind(&e.target)
        .bind(e.success)
        .bind(&e.details)
        .bind(&e.ip)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Newest first, paged by `before_id`.
    pub async fn list_audit(&self, q: &AuditQuery) -> Result<Vec<AuditRecord>> {
        Ok(sqlx::query_as(
            "SELECT id, at, actor, actor_type, action, target, success, details, ip FROM audit_log
             WHERE ($1::bigint IS NULL OR id < $1)
               AND ($2::text IS NULL OR actor = $2)
               AND ($3::text IS NULL OR action LIKE $3 || '%')
               AND ($4::text IS NULL OR target = $4)
             ORDER BY id DESC LIMIT $5",
        )
        .bind(q.before_id)
        .bind(&q.actor)
        .bind(&q.action_prefix)
        .bind(&q.target)
        .bind(q.limit.clamp(1, 1000))
        .fetch_all(&self.pool)
        .await?)
    }

    /// Failed password logins since `since`, for throttling: for `username`
    /// from `ip`, from `ip` for any user, and for `username` from anywhere.
    /// An unknown address counts as one address.
    pub async fn login_failures_since(
        &self,
        username: &str,
        ip: Option<&str>,
        since: DateTime<Utc>,
    ) -> Result<LoginFailures> {
        // Three counts, each answered from an index on failed logins:
        // (target, at) and (ip, at). "ip IS NULL" for an unknown address,
        // as "ip = NULL" would match nothing.
        const BOTH: &str = "SELECT
            (SELECT count(*) FROM audit_log WHERE action = 'auth.login' AND NOT success
                AND target = $1 AND ip = $2 AND at > $3),
            (SELECT count(*) FROM audit_log WHERE action = 'auth.login' AND NOT success
                AND ip = $2 AND at > $3),
            (SELECT count(*) FROM audit_log WHERE action = 'auth.login' AND NOT success
                AND target = $1 AND at > $3)";
        const NO_IP: &str = "SELECT
            (SELECT count(*) FROM audit_log WHERE action = 'auth.login' AND NOT success
                AND target = $1 AND ip IS NULL AND $2::text IS NULL AND at > $3),
            (SELECT count(*) FROM audit_log WHERE action = 'auth.login' AND NOT success
                AND ip IS NULL AND at > $3),
            (SELECT count(*) FROM audit_log WHERE action = 'auth.login' AND NOT success
                AND target = $1 AND at > $3)";
        let (pair, from_ip, user): (i64, i64, i64) =
            sqlx::query_as(if ip.is_some() { BOTH } else { NO_IP })
                .bind(username)
                .bind(ip)
                .bind(since)
                .fetch_one(&self.pool)
                .await?;
        Ok(LoginFailures {
            pair,
            from_ip,
            user,
        })
    }
}

/// Counts of recent failed logins (see [`Store::login_failures_since`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginFailures {
    /// This username from this address.
    pub pair: i64,
    /// Any username from this address.
    pub from_ip: i64,
    /// This username from any address.
    pub user: i64,
}
