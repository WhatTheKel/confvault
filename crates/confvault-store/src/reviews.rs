//! Reviewing configuration changes, and expected changes (change windows).

use crate::{Result, Store, StoreError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A stored change (a version after a device's first) and its review.
#[derive(Debug, Serialize, utoipa::ToSchema, sqlx::FromRow)]
pub struct ConfigChange {
    pub hostname: String,
    pub device_group: String,
    pub seq: i32,
    pub lines_added: i32,
    pub lines_removed: i32,
    pub created_at: DateTime<Utc>,
    pub reviewed_at: Option<DateTime<Utc>>,
    pub reviewed_by: Option<String>,
    pub review_note: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ChangeFilter {
    /// `None` = every group.
    pub allowed_groups: Option<Vec<String>>,
    pub group: Option<String>,
    /// `Some(false)`: only changes still to review.
    pub reviewed: Option<bool>,
    pub limit: i64,
}

/// Which changes to mark reviewed. Only changes not reviewed yet change.
#[derive(Debug, Clone, Default)]
pub struct ReviewSelection {
    /// Groups the caller may review in (`None` = every group).
    pub allowed_groups: Option<Vec<String>>,
    /// Particular changes: `(hostname, seq)`.
    pub items: Option<Vec<(String, i32)>>,
    /// Every change of this device.
    pub hostname: Option<String>,
    /// Every change in this group.
    pub group: Option<String>,
}

/// A period in which changes are expected (maintenance), for some groups
/// or devices.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema, sqlx::FromRow)]
pub struct ChangeWindow {
    pub id: i64,
    /// `null` = every group.
    pub groups: Option<Vec<String>>,
    /// `null` = every device of those groups.
    pub hostnames: Option<Vec<String>>,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub note: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewChangeWindow {
    #[serde(default)]
    pub groups: Option<Vec<String>>,
    #[serde(default)]
    pub hostnames: Option<Vec<String>>,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    /// Why, e.g. a change ticket. Becomes the review note of its changes.
    pub note: String,
}

/// How long ended windows stay listed.
const WINDOWS_SHOWN_DAYS: i32 = 30;

impl Store {
    /// Changes, newest first: at most `limit`, and whether there are more.
    pub async fn changes(&self, f: &ChangeFilter) -> Result<(Vec<ConfigChange>, bool)> {
        let mut rows: Vec<ConfigChange> = sqlx::query_as(
            "SELECT d.hostname, d.device_group, v.seq, v.lines_added, v.lines_removed, v.created_at,
                    v.reviewed_at, v.reviewed_by, v.review_note
             FROM config_versions v JOIN devices d ON d.id = v.device_id
             WHERE v.seq > 1
               AND ($1::text[] IS NULL OR d.device_group = ANY($1))
               AND ($2::text IS NULL OR d.device_group = $2)
               AND ($3::bool IS NULL OR (v.reviewed_at IS NOT NULL) = $3)
             ORDER BY v.created_at DESC, v.id DESC LIMIT $4",
        )
        .bind(&f.allowed_groups)
        .bind(&f.group)
        .bind(f.reviewed)
        .bind(f.limit + 1)
        .fetch_all(&self.pool)
        .await?;
        let more = rows.len() as i64 > f.limit;
        rows.truncate(f.limit as usize);
        Ok((rows, more))
    }

    /// Changes still to review in `groups` (`None` = all).
    pub async fn unreviewed_count(&self, groups: Option<&[String]>) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM config_versions v JOIN devices d ON d.id = v.device_id
             WHERE v.reviewed_at IS NULL AND ($1::text[] IS NULL OR d.device_group = ANY($1))",
        )
        .bind(groups)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Mark the selected changes reviewed by `by`. Returns how many.
    pub async fn review_changes(
        &self,
        sel: &ReviewSelection,
        by: &str,
        note: Option<&str>,
    ) -> Result<u64> {
        let (hosts, seqs): (Option<Vec<String>>, Option<Vec<i32>>) = match &sel.items {
            Some(items) => (
                Some(items.iter().map(|i| i.0.clone()).collect()),
                Some(items.iter().map(|i| i.1).collect()),
            ),
            None => (None, None),
        };
        if sel.allowed_groups.as_ref().is_some_and(Vec::is_empty) {
            return Ok(0);
        }
        Ok(sqlx::query(
            "UPDATE config_versions v SET reviewed_at = now(), reviewed_by = $1, review_note = $2
             FROM devices d
             WHERE d.id = v.device_id AND v.reviewed_at IS NULL
               AND ($3::text[] IS NULL OR d.device_group = ANY($3))
               AND ($4::text IS NULL OR d.hostname = $4)
               AND ($5::text IS NULL OR d.device_group = $5)
               AND ($6::text[] IS NULL OR (d.hostname, v.seq) IN (
                    SELECT * FROM unnest($6::text[], $7::int[])))",
        )
        .bind(by)
        .bind(note.filter(|n| !n.trim().is_empty()))
        .bind(&sel.allowed_groups)
        .bind(&sel.hostname)
        .bind(&sel.group)
        .bind(&hosts)
        .bind(&seqs)
        .execute(&self.pool)
        .await?
        .rows_affected())
    }

    /// Windows not ended more than 30 days ago, latest first.
    pub async fn change_windows(&self) -> Result<Vec<ChangeWindow>> {
        Ok(sqlx::query_as(
            "SELECT id, groups, hostnames, starts_at, ends_at, note, created_by, created_at
             FROM change_windows WHERE ends_at > now() - make_interval(days => $1)
             ORDER BY starts_at DESC, id DESC",
        )
        .bind(WINDOWS_SHOWN_DAYS)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn change_window(&self, id: i64) -> Result<ChangeWindow> {
        sqlx::query_as(
            "SELECT id, groups, hostnames, starts_at, ends_at, note, created_by, created_at
             FROM change_windows WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("change window {id}")))
    }

    pub async fn create_change_window(
        &self,
        w: &NewChangeWindow,
        by: &str,
    ) -> Result<ChangeWindow> {
        let note = w.note.trim();
        if note.is_empty() || note.len() > 500 {
            return Err(StoreError::Invalid(
                "a note of 1 to 500 characters is required".into(),
            ));
        }
        if w.ends_at <= w.starts_at {
            return Err(StoreError::Invalid(
                "the window must end after it starts".into(),
            ));
        }
        if w.ends_at <= Utc::now() {
            return Err(StoreError::Invalid("the window has already ended".into()));
        }
        if w.ends_at - w.starts_at > chrono::Duration::days(31) {
            return Err(StoreError::Invalid(
                "a window can last at most 31 days".into(),
            ));
        }
        let clean = |v: &Option<Vec<String>>| {
            v.as_ref()
                .map(|v| {
                    v.iter()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                })
                .filter(|v| !v.is_empty())
        };
        Ok(sqlx::query_as(
            "INSERT INTO change_windows (groups, hostnames, starts_at, ends_at, note, created_by)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING id, groups, hostnames, starts_at, ends_at, note, created_by, created_at",
        )
        .bind(clean(&w.groups))
        .bind(clean(&w.hostnames))
        .bind(w.starts_at)
        .bind(w.ends_at)
        .bind(note)
        .bind(by)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Delete a window. Changes it already marked stay reviewed.
    pub async fn delete_change_window(&self, id: i64) -> Result<()> {
        let n = sqlx::query("DELETE FROM change_windows WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("change window {id}")));
        }
        Ok(())
    }
}

/// The open window covering a device, if any: its note and creator.
pub(crate) async fn expected(
    tx: &mut sqlx::PgConnection,
    hostname: &str,
    group: &str,
) -> Result<Option<(String, String)>> {
    Ok(sqlx::query_as(
        "SELECT note, created_by FROM change_windows
         WHERE starts_at <= now() AND ends_at > now()
           AND (groups IS NULL OR $2 = ANY(groups))
           AND (hostnames IS NULL OR $1 = ANY(hostnames))
         ORDER BY starts_at, id LIMIT 1",
    )
    .bind(hostname)
    .bind(group)
    .fetch_optional(tx)
    .await?)
}
