//! Notifications: channels (email, Slack, Teams, webhook), the events
//! backups produce, and what was delivered.
//!
//! Events are written in the same transaction as the backup result they
//! describe, and only when some enabled channel would send them. A
//! dispatcher reads them in order; each channel keeps its own cursor.

use crate::{Result, SessionLock, Store, StoreError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

pub const EVENT_KINDS: [&str; 5] = [
    "config_changed",
    "backup_failed",
    "backup_recovered",
    "secret_unmasked",
    "compliance_failed",
];
const LOCK_ID: i64 = 0x636f_6e66_6e6f_7431;
const MAX_ERROR: usize = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Email,
    Slack,
    Teams,
    Webhook,
}

impl ChannelKind {
    fn as_str(self) -> &'static str {
        match self {
            ChannelKind::Email => "email",
            ChannelKind::Slack => "slack",
            ChannelKind::Teams => "teams",
            ChannelKind::Webhook => "webhook",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "email" => ChannelKind::Email,
            "slack" => ChannelKind::Slack,
            "teams" => ChannelKind::Teams,
            "webhook" => ChannelKind::Webhook,
            other => return Err(StoreError::Corrupt(format!("channel kind {other:?}"))),
        })
    }
}

/// How to reach the mail server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SmtpSecurity {
    /// Plain connection upgraded with STARTTLS (usually port 587).
    #[default]
    Starttls,
    /// TLS from the start (usually port 465).
    Tls,
    /// No encryption: only for a relay on a trusted network.
    None,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EmailSettings {
    pub smtp_host: String,
    /// Default: 587 for STARTTLS, 465 for TLS, 25 without.
    #[serde(default)]
    pub smtp_port: Option<u16>,
    #[serde(default)]
    pub security: SmtpSecurity,
    #[serde(default)]
    pub username: Option<String>,
    pub from: String,
    pub to: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    email: Option<EmailSettings>,
    /// `https://host/…` of the webhook URL, to show without the secret part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    url_hint: Option<String>,
}

/// The secret parts of a channel, decrypted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSecret {
    /// Webhook URL (Slack and Teams URLs carry their own credential).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Signs generic webhook requests (HMAC-SHA256).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_password: Option<String>,
}

/// A channel as shown (no secrets).
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct Channel {
    pub id: i64,
    pub name: String,
    pub kind: ChannelKind,
    pub enabled: bool,
    /// `config_changed`, `backup_failed`, `backup_recovered`,
    /// `secret_unmasked`, `compliance_failed`.
    pub events: Vec<String>,
    /// Only devices in these groups; empty: all.
    pub groups: Vec<String>,
    /// Alert once a device has failed this many times in a row.
    pub failures_before_alert: i32,
    pub email: Option<EmailSettings>,
    /// Where the webhook goes, without its secret path.
    pub url_hint: Option<String>,
    pub has_signing_secret: bool,
    pub has_smtp_password: bool,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub last_error_at: Option<DateTime<Utc>>,
    /// Set while deliveries fail: the next attempt.
    pub retry_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub updated_by: Option<String>,
    #[serde(skip)]
    pub cursor: i64,
    #[serde(skip)]
    pub attempts: i32,
}

#[derive(sqlx::FromRow)]
struct ChannelRow {
    id: i64,
    name: String,
    kind: String,
    enabled: bool,
    settings: sqlx::types::Json<StoredSettings>,
    secret: Option<Vec<u8>>,
    events: Vec<String>,
    groups: Vec<String>,
    failures_before_alert: i32,
    cursor: i64,
    attempts: i32,
    retry_at: Option<DateTime<Utc>>,
    last_success_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    last_error_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    updated_by: Option<String>,
}

const CHANNEL_COLUMNS: &str = "id, name, kind, enabled, settings, secret, events, groups,
    failures_before_alert, cursor, attempts, retry_at, last_success_at, last_error,
    last_error_at, created_at, updated_at, updated_by";

/// Create or change a channel. Omitted secrets are kept; empty ones removed.
#[derive(Debug, Clone, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChannelInput {
    pub name: String,
    pub kind: ChannelKind,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub events: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default = "one")]
    pub failures_before_alert: i32,
    /// Required for email channels.
    #[serde(default)]
    pub email: Option<EmailSettings>,
    /// Webhook URL (Slack, Teams, webhook).
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub signing_secret: Option<String>,
    #[serde(default)]
    pub smtp_password: Option<String>,
}

fn yes() -> bool {
    true
}
fn one() -> i32 {
    1
}

/// A recorded event.
#[derive(Debug, Clone, Serialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct NotificationEvent {
    pub id: i64,
    pub kind: String,
    pub hostname: String,
    pub device_group: String,
    pub failures: Option<i32>,
    pub error: Option<String>,
    pub seq: Option<i32>,
    pub lines_added: Option<i32>,
    pub lines_removed: Option<i32>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct Delivery {
    pub at: DateTime<Utc>,
    /// Events in the message (0 for a test).
    pub events: i32,
    pub test: bool,
    /// `None`: delivered.
    pub error: Option<String>,
}

/// An event to record (see `emit`).
#[derive(Default)]
pub(crate) struct Emit<'a> {
    pub kind: &'a str,
    pub hostname: &'a str,
    pub group: &'a str,
    pub failures: Option<i32>,
    pub error: Option<&'a str>,
    pub seq: Option<i32>,
    pub lines: Option<(i32, i32)>,
}

/// Record an event, if any enabled channel would send it: a failure only at
/// a channel's threshold (one alert per outage), a recovery only after one.
pub(crate) async fn emit(conn: &mut PgConnection, e: Emit<'_>) -> Result<()> {
    sqlx::query(
        "INSERT INTO notification_events
            (kind, hostname, device_group, failures, error, seq, lines_added, lines_removed)
         SELECT $1, $2, $3, $4, $5, $6, $7, $8
         WHERE EXISTS (
            SELECT 1 FROM notification_channels c
            WHERE c.enabled AND $1 = ANY (c.events)
              AND (cardinality(c.groups) = 0 OR $3 = ANY (c.groups))
              AND ($1 <> 'backup_failed' OR c.failures_before_alert = $4)
              AND ($1 <> 'backup_recovered' OR c.failures_before_alert <= $4))",
    )
    .bind(e.kind)
    .bind(e.hostname)
    .bind(e.group)
    .bind(e.failures)
    .bind(e.error.map(|m| truncate(m, MAX_ERROR)))
    .bind(e.seq)
    .bind(e.lines.map(|l| l.0))
    .bind(e.lines.map(|l| l.1))
    .execute(conn)
    .await?;
    Ok(())
}

fn truncate(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

/// `https://host/…`: enough to recognise a URL without revealing it.
fn url_hint(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once('@').map(|(_, h)| h).unwrap_or(host);
    Some(format!("{scheme}://{host}/…"))
}

fn valid_email(a: &str) -> bool {
    let a = a.trim();
    a.len() <= 254
        && !a.contains(['<', '>', ',', ';', ' ', '\n', '\r'])
        && a.split_once('@')
            .is_some_and(|(l, d)| !l.is_empty() && d.contains('.') && !d.starts_with('.'))
}

impl ChannelInput {
    fn validate(&mut self, existing: Option<&ChannelSecret>) -> std::result::Result<(), String> {
        self.name = self.name.trim().to_string();
        if self.name.is_empty() || self.name.len() > 100 {
            return Err("name must be 1 to 100 characters".into());
        }
        self.events.sort();
        self.events.dedup();
        if self.events.is_empty() {
            return Err("choose at least one event".into());
        }
        if let Some(e) = self
            .events
            .iter()
            .find(|e| !EVENT_KINDS.contains(&e.as_str()))
        {
            return Err(format!("unknown event {e:?}"));
        }
        self.groups = self
            .groups
            .iter()
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty())
            .collect();
        self.groups.sort();
        self.groups.dedup();
        if !(1..=1000).contains(&self.failures_before_alert) {
            return Err("failures_before_alert must be between 1 and 1000".into());
        }
        let blank = |v: &Option<String>| {
            v.as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
        };
        match self.kind {
            ChannelKind::Email => {
                let e = self
                    .email
                    .as_mut()
                    .ok_or("an email channel needs email settings")?;
                e.smtp_host = e.smtp_host.trim().to_string();
                if e.smtp_host.is_empty() || e.smtp_host.contains(['/', ' ', '@']) {
                    return Err("smtp_host must be a host name or address".into());
                }
                if e.smtp_port == Some(0) {
                    return Err("smtp_port must be between 1 and 65535".into());
                }
                e.username = blank(&e.username);
                if !valid_email(&e.from) {
                    return Err(format!("{:?} is not an email address", e.from));
                }
                e.from = e.from.trim().to_string();
                e.to =
                    e.to.iter()
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty())
                        .collect();
                if e.to.is_empty() || e.to.len() > 50 {
                    return Err("add 1 to 50 recipients".into());
                }
                if let Some(bad) = e.to.iter().find(|t| !valid_email(t)) {
                    return Err(format!("{bad:?} is not an email address"));
                }
                if self.url.is_some() || self.signing_secret.is_some() {
                    return Err("an email channel has no URL".into());
                }
            }
            kind => {
                if self.email.is_some() || self.smtp_password.is_some() {
                    return Err("only email channels have mail settings".into());
                }
                let url = blank(&self.url).or_else(|| existing.and_then(|s| s.url.clone()));
                let Some(url) = url else {
                    return Err("a URL is required".into());
                };
                let https = url.starts_with("https://");
                if !(https || (kind == ChannelKind::Webhook && url.starts_with("http://")))
                    || url.chars().any(|c| c.is_whitespace() || c.is_control())
                    || url_hint(&url).is_none_or(|h| h.len() <= "https:///…".len())
                {
                    return Err(match kind {
                        ChannelKind::Webhook => "the URL must start with https:// or http://",
                        _ => "the URL must start with https://",
                    }
                    .into());
                }
                if kind != ChannelKind::Webhook && self.signing_secret.is_some() {
                    return Err("only generic webhooks are signed".into());
                }
            }
        }
        Ok(())
    }
}

impl Store {
    fn channel_from_row(&self, r: ChannelRow) -> Result<Channel> {
        let secret = self.open_secret(r.secret.as_deref())?;
        Ok(Channel {
            id: r.id,
            name: r.name,
            kind: ChannelKind::parse(&r.kind)?,
            enabled: r.enabled,
            events: r.events,
            groups: r.groups,
            failures_before_alert: r.failures_before_alert,
            email: r.settings.0.email,
            url_hint: r.settings.0.url_hint,
            has_signing_secret: secret.signing_secret.is_some(),
            has_smtp_password: secret.smtp_password.is_some(),
            last_success_at: r.last_success_at,
            last_error: r.last_error,
            last_error_at: r.last_error_at,
            retry_at: r.retry_at,
            created_at: r.created_at,
            updated_at: r.updated_at,
            updated_by: r.updated_by,
            cursor: r.cursor,
            attempts: r.attempts,
        })
    }

    fn open_secret(&self, data: Option<&[u8]>) -> Result<ChannelSecret> {
        match data {
            None => Ok(ChannelSecret::default()),
            Some(d) => {
                let json = self.crypto()?.decrypt(d)?;
                serde_json::from_str(&json)
                    .map_err(|e| StoreError::Corrupt(format!("channel secret: {e}")))
            }
        }
    }

    fn seal_secret(&self, s: &ChannelSecret) -> Result<Option<Vec<u8>>> {
        if *s == ChannelSecret::default() {
            return Ok(None);
        }
        let json = serde_json::to_string(s).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        Ok(Some(self.crypto()?.encrypt(&json)))
    }

    pub async fn channels(&self) -> Result<Vec<Channel>> {
        let rows: Vec<ChannelRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {CHANNEL_COLUMNS} FROM notification_channels ORDER BY name"
        )))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(|r| self.channel_from_row(r)).collect()
    }

    pub async fn channel(&self, id: i64) -> Result<Channel> {
        Ok(self.channel_with_secret(id).await?.0)
    }

    pub async fn channel_with_secret(&self, id: i64) -> Result<(Channel, ChannelSecret)> {
        let row: Option<ChannelRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {CHANNEL_COLUMNS} FROM notification_channels WHERE id = $1"
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        let row = row.ok_or_else(|| StoreError::NotFound(format!("notification channel {id}")))?;
        let secret = self.open_secret(row.secret.as_deref())?;
        Ok((self.channel_from_row(row)?, secret))
    }

    /// Merge `input`'s secrets into `old` (omitted: kept; empty: removed).
    fn merged_secret(input: &ChannelInput, old: ChannelSecret) -> ChannelSecret {
        let pick = |new: &Option<String>, old: Option<String>| match new.as_deref().map(str::trim) {
            None => old,
            Some("") => None,
            Some(v) => Some(v.to_string()),
        };
        ChannelSecret {
            url: pick(&input.url, old.url),
            signing_secret: pick(&input.signing_secret, old.signing_secret),
            smtp_password: pick(&input.smtp_password, old.smtp_password),
        }
    }

    /// A new channel sends only events from now on.
    pub async fn create_channel(
        &self,
        mut input: ChannelInput,
        by: Option<&str>,
    ) -> Result<Channel> {
        input.validate(None).map_err(StoreError::Conflict)?;
        let secret = Self::merged_secret(&input, ChannelSecret::default());
        self.save_channel(None, input, secret, by).await
    }

    pub async fn update_channel(
        &self,
        id: i64,
        mut input: ChannelInput,
        by: Option<&str>,
    ) -> Result<Channel> {
        let (old, old_secret) = self.channel_with_secret(id).await?;
        // A channel changing kind starts without the old kind's secrets.
        let old_secret = if old.kind == input.kind {
            old_secret
        } else {
            ChannelSecret::default()
        };
        input
            .validate(Some(&old_secret))
            .map_err(StoreError::Conflict)?;
        let secret = Self::merged_secret(&input, old_secret);
        self.save_channel(Some(id), input, secret, by).await
    }

    async fn save_channel(
        &self,
        id: Option<i64>,
        input: ChannelInput,
        secret: ChannelSecret,
        by: Option<&str>,
    ) -> Result<Channel> {
        let settings = StoredSettings {
            email: input.email.clone(),
            url_hint: secret.url.as_deref().and_then(url_hint),
        };
        let sealed = self.seal_secret(&secret)?;
        let result = match id {
            None => {
                sqlx::query_scalar::<_, i64>(
                    "INSERT INTO notification_channels
                        (name, kind, enabled, settings, secret, events, groups, failures_before_alert,
                         cursor, updated_by)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                         (SELECT COALESCE(max(id), 0) FROM notification_events), $9)
                     RETURNING id",
                )
                .bind(&input.name)
                .bind(input.kind.as_str())
                .bind(input.enabled)
                .bind(sqlx::types::Json(&settings))
                .bind(sealed)
                .bind(&input.events)
                .bind(&input.groups)
                .bind(input.failures_before_alert)
                .bind(by)
                .fetch_one(&self.pool)
                .await
            }
            Some(id) => {
                // Turning a channel back on starts from now, not with a backlog.
                sqlx::query_scalar::<_, i64>(
                    "UPDATE notification_channels SET name = $2, kind = $3, enabled = $4,
                        settings = $5, secret = $6, events = $7, groups = $8,
                        failures_before_alert = $9, updated_by = $10, updated_at = now(),
                        cursor = CASE WHEN enabled THEN cursor
                                 ELSE (SELECT COALESCE(max(id), 0) FROM notification_events) END,
                        retry_at = NULL, attempts = 0
                     WHERE id = $1 RETURNING id",
                )
                .bind(id)
                .bind(&input.name)
                .bind(input.kind.as_str())
                .bind(input.enabled)
                .bind(sqlx::types::Json(&settings))
                .bind(sealed)
                .bind(&input.events)
                .bind(&input.groups)
                .bind(input.failures_before_alert)
                .bind(by)
                .fetch_optional(&self.pool)
                .await
                .and_then(|r| r.ok_or(sqlx::Error::RowNotFound))
            }
        };
        let id = match result {
            Ok(id) => id,
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("23505") => {
                return Err(StoreError::Conflict(format!(
                    "a channel named {:?} already exists",
                    input.name
                )));
            }
            Err(sqlx::Error::RowNotFound) => {
                return Err(StoreError::NotFound(format!(
                    "notification channel {}",
                    id.unwrap_or(0)
                )));
            }
            Err(e) => return Err(e.into()),
        };
        self.channel(id).await
    }

    pub async fn delete_channel(&self, id: i64) -> Result<()> {
        let n = sqlx::query("DELETE FROM notification_channels WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("notification channel {id}")));
        }
        Ok(())
    }

    pub async fn deliveries(&self, channel: i64, limit: i64) -> Result<Vec<Delivery>> {
        Ok(sqlx::query_as(
            "SELECT at, events, test, error FROM notification_deliveries
             WHERE channel_id = $1 ORDER BY at DESC, id DESC LIMIT $2",
        )
        .bind(channel)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn record_test_delivery(&self, channel: i64, error: Option<&str>) -> Result<()> {
        sqlx::query("INSERT INTO notification_deliveries (channel_id, events, test, error) VALUES ($1, 0, true, $2)")
            .bind(channel)
            .bind(error.map(|e| truncate(e, MAX_ERROR)))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ---- dispatcher ----

    /// `None` when another process is sending notifications.
    pub async fn try_lock_notifications(&self) -> Result<Option<SessionLock>> {
        self.try_session_lock(LOCK_ID).await
    }

    /// Enabled channels not waiting to retry, with their secrets.
    pub async fn channels_due(&self) -> Result<Vec<(Channel, ChannelSecret)>> {
        let rows: Vec<ChannelRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {CHANNEL_COLUMNS} FROM notification_channels
             WHERE enabled AND (retry_at IS NULL OR retry_at <= now()) ORDER BY id"
        )))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                let secret = self.open_secret(r.secret.as_deref())?;
                Ok((self.channel_from_row(r)?, secret))
            })
            .collect()
    }

    pub async fn events_after(&self, cursor: i64, limit: i64) -> Result<Vec<NotificationEvent>> {
        Ok(sqlx::query_as(
            "SELECT id, kind, hostname, device_group, failures, error, seq, lines_added,
                    lines_removed, created_at
             FROM notification_events WHERE id > $1 ORDER BY id LIMIT $2",
        )
        .bind(cursor)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Events up to `cursor` dealt with; `sent` of them delivered (0: none
    /// matched, nothing sent).
    pub async fn channel_advanced(&self, id: i64, cursor: i64, sent: i32) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE notification_channels SET cursor = GREATEST(cursor, $2), attempts = 0, retry_at = NULL,
                last_success_at = CASE WHEN $3 > 0 THEN now() ELSE last_success_at END
             WHERE id = $1",
        )
        .bind(id)
        .bind(cursor)
        .bind(sent)
        .execute(&mut *tx)
        .await?;
        if sent > 0 {
            sqlx::query("INSERT INTO notification_deliveries (channel_id, events) VALUES ($1, $2)")
                .bind(id)
                .bind(sent)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// A delivery failed: try again at `retry_at`. `skip_to` gives up on
    /// events up to there (too old to be worth sending).
    pub async fn channel_failed(
        &self,
        id: i64,
        error: &str,
        events: i32,
        retry_at: DateTime<Utc>,
        skip_to: Option<i64>,
    ) -> Result<()> {
        let error = truncate(error, MAX_ERROR);
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE notification_channels SET attempts = attempts + 1, retry_at = $3,
                last_error = $2, last_error_at = now(),
                cursor = GREATEST(cursor, COALESCE($4, cursor))
             WHERE id = $1",
        )
        .bind(id)
        .bind(&error)
        .bind(retry_at)
        .bind(skip_to)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO notification_deliveries (channel_id, events, error) VALUES ($1, $2, $3)",
        )
        .bind(id)
        .bind(events)
        .bind(&error)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Forget events every enabled channel has dealt with (and any older
    /// than three days), and deliveries older than 30 days.
    pub async fn prune_notifications(&self) -> Result<()> {
        sqlx::query(
            "DELETE FROM notification_events
             WHERE id <= COALESCE((SELECT min(cursor) FROM notification_channels WHERE enabled),
                                  (SELECT max(id) FROM notification_events))
                OR created_at < now() - interval '3 days'",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query("DELETE FROM notification_deliveries WHERE at < now() - interval '30 days'")
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(kind: ChannelKind) -> ChannelInput {
        ChannelInput {
            name: "ops".into(),
            kind,
            enabled: true,
            events: vec!["backup_failed".into()],
            groups: vec![],
            failures_before_alert: 1,
            email: None,
            url: Some("https://hooks.slack.com/services/T/B/x".into()),
            signing_secret: None,
            smtp_password: None,
        }
    }

    #[test]
    fn validates_channels() {
        let mut i = input(ChannelKind::Slack);
        i.validate(None).unwrap();
        i.url = Some("http://hooks.slack.com/x".into());
        assert!(i.validate(None).is_err(), "slack needs https");
        let mut i = input(ChannelKind::Webhook);
        i.url = Some("http://10.0.0.5:8080/hook".into());
        i.validate(None).unwrap();
        i.url = Some("https://".into());
        assert!(i.validate(None).is_err());
        let mut i = input(ChannelKind::Teams);
        i.url = None;
        assert!(i.validate(None).is_err(), "URL required");
        let kept = ChannelSecret {
            url: Some("https://x.example/a".into()),
            ..Default::default()
        };
        i.validate(Some(&kept)).unwrap();
        let mut i = input(ChannelKind::Slack);
        i.events = vec!["nope".into()];
        assert!(i.validate(None).is_err());

        let mut e = input(ChannelKind::Email);
        e.url = None;
        assert!(e.validate(None).is_err(), "needs mail settings");
        e.email = Some(EmailSettings {
            smtp_host: "smtp.example.com".into(),
            from: "confvault@example.com".into(),
            to: vec!["noc@example.com".into(), " ".into()],
            ..Default::default()
        });
        e.validate(None).unwrap();
        assert_eq!(e.email.as_ref().unwrap().to, ["noc@example.com"]);
        e.email.as_mut().unwrap().to = vec!["a@b.com, c@d.com".into()];
        assert!(e.validate(None).is_err());
    }

    #[test]
    fn hints_hide_secrets() {
        assert_eq!(
            url_hint("https://hooks.slack.com/services/T0/B0/secret").as_deref(),
            Some("https://hooks.slack.com/…")
        );
        assert_eq!(
            url_hint("https://u:p@h.example/x?y").as_deref(),
            Some("https://h.example/…")
        );
    }
}
