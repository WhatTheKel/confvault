//! Inventory sources and applying their device lists to the inventory.

use crate::auth::conflict;
use crate::{Result, Store, StoreError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;
use utoipa::ToSchema;

#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct Source {
    pub id: i64,
    pub name: String,
    /// `netbox`, `librenms`, `csv`, `yaml` or `mysql`.
    pub kind: String,
    /// Kind-specific settings (URL, filters, field mappings). Never secret.
    #[schema(value_type = std::collections::HashMap<String, serde_json::Value>)]
    pub config: serde_json::Value,
    pub has_secret: bool,
    pub has_webhook_secret: bool,
    /// A worker is syncing it right now.
    pub syncing: bool,
    pub enabled: bool,
    pub interval_secs: i32,
    pub max_retire_percent: i32,
    pub next_sync_at: DateTime<Utc>,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    #[schema(value_type = Option<SyncReport>)]
    pub last_report: Option<sqlx::types::Json<SyncReport>>,
    /// Active (not retired) devices from this source.
    pub device_count: i64,
}

const SOURCE_SELECT: &str = "SELECT s.id, s.name, s.kind, s.config, s.secret_enc IS NOT NULL AS has_secret,
        s.webhook_secret_enc IS NOT NULL AS has_webhook_secret,
        (s.lease_until IS NOT NULL AND s.lease_until > now()) AS syncing, s.enabled, s.interval_secs, s.max_retire_percent,
        s.next_sync_at, s.last_sync_at, s.last_status, s.last_error, s.last_report,
        (SELECT count(*) FROM devices d WHERE d.source_id = s.id AND d.retired_at IS NULL) AS device_count
    FROM inventory_sources s";

/// Settings for creating or updating a source.
#[derive(Debug, Clone)]
pub struct SourceInput {
    pub name: String,
    pub kind: String,
    pub config: serde_json::Value,
    /// `None` keeps the current secret; `Some(None)` clears it.
    pub secret: Option<Option<String>>,
    pub webhook_secret: Option<Option<String>>,
    pub enabled: bool,
    pub interval_secs: i32,
    pub max_retire_percent: i32,
}

/// A device as described by a source, ready to apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceDevice {
    pub hostname: String,
    pub host: String,
    pub port: Option<i32>,
    pub transport: String,
    pub driver: String,
    pub device_group: String,
    pub credential: Option<String>,
    /// The device's id in the source.
    pub source_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct Skipped {
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Change {
    pub hostname: String,
    /// `added`, `updated`, `restored` or `retired`.
    pub change: String,
}

/// What a sync did (or, for a preview, would do).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct SyncReport {
    pub dry_run: bool,
    /// Devices returned by the source.
    pub fetched: usize,
    pub added: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub restored: usize,
    pub retired: usize,
    pub skipped: usize,
    /// First changes (capped at 500).
    pub changes: Vec<Change>,
    /// First skipped devices with the reason (capped at 500).
    pub skipped_items: Vec<Skipped>,
    /// Platforms/OS values with no driver mapping, and how many devices use each.
    pub unmapped_platforms: BTreeMap<String, usize>,
    pub duration_ms: u64,
    /// Every skipped name (uncapped, not stored): these devices keep their
    /// last settings instead of being retired.
    #[serde(skip)]
    pub skipped_names: HashSet<String>,
}

const REPORT_CAP: usize = 500;

impl SyncReport {
    pub fn skip(&mut self, name: impl Into<String>, reason: impl Into<String>) {
        let name = name.into();
        self.skipped += 1;
        self.skipped_names.insert(name.clone());
        if self.skipped_items.len() < REPORT_CAP {
            self.skipped_items.push(Skipped {
                name,
                reason: reason.into(),
            });
        }
    }
    fn change(&mut self, hostname: &str, change: &str) {
        if self.changes.len() < REPORT_CAP {
            self.changes.push(Change {
                hostname: hostname.into(),
                change: change.into(),
            });
        }
    }
}

#[derive(sqlx::FromRow)]
struct Existing {
    id: i64,
    hostname: String,
    host: String,
    port: Option<i32>,
    transport: String,
    driver: String,
    device_group: String,
    credential: Option<String>,
    source_id: Option<i64>,
    source_ref: Option<String>,
    retired_at: Option<DateTime<Utc>>,
}

impl Store {
    pub async fn list_sources(&self) -> Result<Vec<Source>> {
        let sql = format!("{SOURCE_SELECT} ORDER BY s.name");
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn source(&self, id: i64) -> Result<Source> {
        let sql = format!("{SOURCE_SELECT} WHERE s.id = $1");
        sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("source {id}")))
    }

    pub async fn source_id_by_name(&self, name: &str) -> Result<i64> {
        sqlx::query_scalar("SELECT id FROM inventory_sources WHERE name = $1")
            .bind(name)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("source {name:?}")))
    }

    fn enc(&self, v: &Option<Option<String>>) -> Result<(bool, Option<Vec<u8>>)> {
        Ok(match v {
            None => (false, None),
            Some(None) => (true, None),
            Some(Some(s)) => (true, Some(self.crypto()?.encrypt(s))),
        })
    }

    pub async fn create_source(&self, s: &SourceInput) -> Result<Source> {
        let (_, secret) = self.enc(&s.secret)?;
        let (_, hook) = self.enc(&s.webhook_secret)?;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO inventory_sources (name, kind, config, secret_enc, webhook_secret_enc, enabled, interval_secs, max_retire_percent)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
        )
        .bind(&s.name)
        .bind(&s.kind)
        .bind(&s.config)
        .bind(secret)
        .bind(hook)
        .bind(s.enabled)
        .bind(s.interval_secs)
        .bind(s.max_retire_percent)
        .fetch_one(&self.pool)
        .await
        .map_err(conflict(format!("source {:?} already exists", s.name)))?;
        self.source(id).await
    }

    pub async fn update_source(&self, id: i64, s: &SourceInput) -> Result<Source> {
        let (set_secret, secret) = self.enc(&s.secret)?;
        let (set_hook, hook) = self.enc(&s.webhook_secret)?;
        let n = sqlx::query(
            "UPDATE inventory_sources SET name = $2, kind = $3, config = $4,
                secret_enc = CASE WHEN $5 THEN $6 ELSE secret_enc END,
                webhook_secret_enc = CASE WHEN $7 THEN $8 ELSE webhook_secret_enc END,
                enabled = $9, interval_secs = $10, max_retire_percent = $11, updated_at = now()
             WHERE id = $1",
        )
        .bind(id)
        .bind(&s.name)
        .bind(&s.kind)
        .bind(&s.config)
        .bind(set_secret)
        .bind(secret)
        .bind(set_hook)
        .bind(hook)
        .bind(s.enabled)
        .bind(s.interval_secs)
        .bind(s.max_retire_percent)
        .execute(&self.pool)
        .await
        .map_err(conflict(format!("source {:?} already exists", s.name)))?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("source {id}")));
        }
        self.source(id).await
    }

    /// Delete a source. Its devices become ordinary, locally managed
    /// devices (history kept); retired ones stay retired.
    pub async fn delete_source(&self, id: i64) -> Result<u64> {
        let mut tx = self.pool.begin().await?;
        let detached = sqlx::query(
            "UPDATE devices SET source_id = NULL, source_ref = NULL, source = 'local', updated_at = now() WHERE source_id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let n = sqlx::query("DELETE FROM inventory_sources WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("source {id}")));
        }
        tx.commit().await?;
        Ok(detached)
    }

    /// Decrypted `(secret, webhook_secret)`.
    pub async fn source_secrets(&self, id: i64) -> Result<(Option<String>, Option<String>)> {
        let (s, w): (Option<Vec<u8>>, Option<Vec<u8>>) = sqlx::query_as(
            "SELECT secret_enc, webhook_secret_enc FROM inventory_sources WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("source {id}")))?;
        let dec = |v: Option<Vec<u8>>| -> Result<Option<String>> {
            v.map(|b| self.crypto()?.decrypt(&b).map_err(StoreError::from))
                .transpose()
        };
        Ok((dec(s)?, dec(w)?))
    }

    /// Sync no later than `delay` from now (repeated calls don't postpone it).
    pub async fn schedule_source_sync(&self, id: i64, delay: Duration) -> Result<()> {
        let n = sqlx::query(
            "UPDATE inventory_sources SET next_sync_at = LEAST(next_sync_at, now() + make_interval(secs => $2))
             WHERE id = $1",
        )
        .bind(id)
        .bind(delay.as_secs_f64())
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("source {id}")));
        }
        Ok(())
    }

    /// Claim one due source for syncing (same lease scheme as devices).
    pub async fn claim_due_source(&self, worker: &str, lease: Duration) -> Result<Option<Source>> {
        let id: Option<i64> = sqlx::query_scalar(
            // next_sync_at is parked in the future while syncing, so a request
            // arriving meanwhile (LEAST) survives finish_source_sync.
            "UPDATE inventory_sources SET leased_by = $1, lease_until = now() + make_interval(secs => $2),
                next_sync_at = now() + interval '100 years'
             WHERE id = (
                SELECT id FROM inventory_sources
                WHERE enabled AND (lease_until IS NULL OR lease_until < now())
                  AND (next_sync_at <= now() OR lease_until IS NOT NULL)
                ORDER BY next_sync_at LIMIT 1 FOR UPDATE SKIP LOCKED)
             RETURNING id",
        )
        .bind(worker)
        .bind(lease.as_secs_f64())
        .fetch_optional(&self.pool)
        .await?;
        match id {
            Some(id) => Ok(Some(self.source(id).await?)),
            None => Ok(None),
        }
    }

    /// Claim one source now, whether due or not (manual sync). Returns false
    /// if another worker holds it.
    pub async fn claim_source(&self, id: i64, worker: &str, lease: Duration) -> Result<bool> {
        let r = sqlx::query(
            "UPDATE inventory_sources SET leased_by = $2, lease_until = now() + make_interval(secs => $3),
                next_sync_at = now() + interval '100 years'
             WHERE id = $1 AND (lease_until IS NULL OR lease_until < now())",
        )
        .bind(id)
        .bind(worker)
        .bind(lease.as_secs_f64())
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn finish_source_sync(
        &self,
        id: i64,
        worker: &str,
        result: std::result::Result<&SyncReport, &str>,
        next_sync_at: DateTime<Utc>,
    ) -> Result<()> {
        let (status, error, report) = match result {
            Ok(r) => ("ok", None, Some(sqlx::types::Json(r.clone()))),
            Err(e) => ("failed", Some(e.to_string()), None),
        };
        sqlx::query(
            "UPDATE inventory_sources SET leased_by = NULL, lease_until = NULL, next_sync_at = LEAST(next_sync_at, $3),
                last_sync_at = now(), last_status = $4, last_error = $5,
                last_report = COALESCE($6, last_report)
             WHERE id = $1 AND leased_by = $2",
        )
        .bind(id)
        .bind(worker)
        .bind(next_sync_at)
        .bind(status)
        .bind(error)
        .bind(report)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Make the inventory match `devices` for this source: add new devices,
    /// update changed ones, restore returning ones and retire missing ones.
    /// Devices owned by another source or managed locally are never touched.
    /// With `dry_run` nothing is written. `report` may already hold items
    /// skipped while fetching.
    pub async fn apply_source_devices(
        &self,
        source: &Source,
        devices: &[SourceDevice],
        dry_run: bool,
        mut report: SyncReport,
    ) -> Result<SyncReport> {
        report.dry_run = dry_run;
        report.fetched = devices.len() + report.skipped;

        let existing: Vec<Existing> = sqlx::query_as(
            "SELECT d.id, d.hostname, d.host, d.port, d.transport, d.driver, d.device_group, c.name AS credential,
                    d.source_id, d.source_ref, d.retired_at
             FROM devices d LEFT JOIN credentials c ON c.id = d.credential_id
             WHERE d.source_id = $1 OR d.hostname = ANY($2)",
        )
        .bind(source.id)
        .bind(devices.iter().map(|d| d.hostname.clone()).collect::<Vec<_>>())
        .fetch_all(&self.pool)
        .await?;
        let by_name: HashMap<&str, &Existing> =
            existing.iter().map(|e| (e.hostname.as_str(), e)).collect();
        let credentials: HashMap<String, i64> =
            sqlx::query_as::<_, (String, i64)>("SELECT name, id FROM credentials")
                .fetch_all(&self.pool)
                .await?
                .into_iter()
                .collect();

        let mut write: Vec<&SourceDevice> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for d in devices {
            if !seen.insert(&d.hostname) {
                report.skip(&d.hostname, "duplicate hostname in the source");
                continue;
            }
            if let Some(c) = &d.credential
                && !credentials.contains_key(c)
            {
                report.skip(&d.hostname, format!("credential set {c:?} does not exist"));
                continue;
            }
            match by_name.get(d.hostname.as_str()) {
                Some(e) if e.source_id != Some(source.id) => {
                    let owner = if e.source_id.is_some() {
                        "another inventory source"
                    } else {
                        "a locally managed device"
                    };
                    report.skip(&d.hostname, format!("hostname already used by {owner}"));
                }
                Some(e) => {
                    let same = e.host == d.host
                        && e.port == d.port
                        && e.transport == d.transport
                        && e.driver == d.driver
                        && e.device_group == d.device_group
                        && e.credential == d.credential
                        && e.source_ref.as_deref() == Some(d.source_ref.as_str());
                    if e.retired_at.is_some() {
                        report.restored += 1;
                        report.change(&d.hostname, "restored");
                        write.push(d);
                    } else if same {
                        report.unchanged += 1;
                    } else {
                        report.updated += 1;
                        report.change(&d.hostname, "updated");
                        write.push(d);
                    }
                }
                None => {
                    report.added += 1;
                    report.change(&d.hostname, "added");
                    write.push(d);
                }
            }
        }

        // Devices the source still lists, including ones skipped this time
        // (no address, unmapped platform...): those keep their last settings.
        let incoming: HashSet<&str> = devices
            .iter()
            .map(|d| d.hostname.as_str())
            .chain(report.skipped_names.iter().map(String::as_str))
            .collect();
        let active: Vec<&Existing> = existing
            .iter()
            .filter(|e| e.source_id == Some(source.id) && e.retired_at.is_none())
            .collect();
        let retire: Vec<&Existing> = active
            .iter()
            .copied()
            .filter(|e| !incoming.contains(e.hostname.as_str()))
            .collect();

        // Safety brake: an empty or drastically shrunken list usually means a
        // broken filter or source, not that the network vanished.
        if !retire.is_empty() {
            if devices.is_empty() {
                return Err(StoreError::Conflict(format!(
                    "the source returned no usable devices; refusing to retire all {} of its devices",
                    active.len()
                )));
            }
            if retire.len() * 100 > active.len() * source.max_retire_percent as usize {
                return Err(StoreError::Conflict(format!(
                    "sync would retire {} of {} devices (limit {}%); check the source's filters or raise max_retire_percent",
                    retire.len(),
                    active.len(),
                    source.max_retire_percent
                )));
            }
        }
        for e in &retire {
            report.retired += 1;
            report.change(&e.hostname, "retired");
        }
        if dry_run {
            return Ok(report);
        }

        let mut tx = self.pool.begin().await?;
        if !write.is_empty() {
            let col =
                |f: fn(&SourceDevice) -> String| write.iter().map(|d| f(d)).collect::<Vec<_>>();
            sqlx::query(
                "INSERT INTO devices (hostname, host, port, transport, driver, device_group, credential_id, source, source_id, source_ref, retired_at)
                 SELECT u.hostname, u.host, u.port, u.transport, u.driver, u.grp, u.cred, $9, $10, u.ref, NULL
                 FROM unnest($1::text[], $2::text[], $3::int[], $4::text[], $5::text[], $6::text[], $7::bigint[], $8::text[])
                      AS u(hostname, host, port, transport, driver, grp, cred, ref)
                 ON CONFLICT (hostname) DO UPDATE SET host = EXCLUDED.host, port = EXCLUDED.port,
                    transport = EXCLUDED.transport, driver = EXCLUDED.driver, device_group = EXCLUDED.device_group,
                    credential_id = EXCLUDED.credential_id, source = EXCLUDED.source, source_ref = EXCLUDED.source_ref,
                    retired_at = NULL, updated_at = now()
                 WHERE devices.source_id = $10",
            )
            .bind(col(|d| d.hostname.clone()))
            .bind(col(|d| d.host.clone()))
            .bind(write.iter().map(|d| d.port).collect::<Vec<_>>())
            .bind(col(|d| d.transport.clone()))
            .bind(col(|d| d.driver.clone()))
            .bind(col(|d| d.device_group.clone()))
            .bind(write.iter().map(|d| d.credential.as_ref().map(|c| credentials[c])).collect::<Vec<_>>())
            .bind(col(|d| d.source_ref.clone()))
            .bind(format!("{}:{}", source.kind, source.name))
            .bind(source.id)
            .execute(&mut *tx)
            .await?;
        }
        if !retire.is_empty() {
            sqlx::query(
                "UPDATE devices SET retired_at = now(), updated_at = now() WHERE id = ANY($1)",
            )
            .bind(retire.iter().map(|e| e.id).collect::<Vec<_>>())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NewDevice, testing};

    fn sd(name: &str, host: &str) -> SourceDevice {
        SourceDevice {
            hostname: name.into(),
            host: host.into(),
            port: None,
            transport: "ssh".into(),
            driver: "cisco_ios".into(),
            device_group: "site-a".into(),
            credential: None,
            source_ref: format!("ref-{name}"),
        }
    }

    async fn source(s: &Store) -> Source {
        s.create_source(&SourceInput {
            name: "nb".into(),
            kind: "netbox".into(),
            config: serde_json::json!({"url": "http://x"}),
            secret: Some(Some("token".into())),
            webhook_secret: None,
            enabled: true,
            interval_secs: 900,
            max_retire_percent: 50,
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn sync_adds_updates_retires_restores_and_protects() {
        let Some(s) = testing::store().await else {
            return;
        };
        let src = source(&s).await;
        assert!(src.has_secret);
        assert_eq!(
            s.source_secrets(src.id).await.unwrap().0.as_deref(),
            Some("token")
        );
        // A locally managed device with a clashing name must not be taken over.
        s.upsert_device(&NewDevice {
            hostname: "local-1".into(),
            host: "10.9.9.9".into(),
            port: None,
            transport: "ssh".into(),
            driver: "cisco_ios".into(),
            device_group: "default".into(),
            credential: None,
            source: "local".into(),
        })
        .await
        .unwrap();

        let four: Vec<_> = (1..=4)
            .map(|i| sd(&format!("sw{i}"), &format!("10.0.0.{i}")))
            .collect();
        let mut with_clash = four.clone();
        with_clash.push(sd("local-1", "10.1.1.1"));

        let preview = s
            .apply_source_devices(&src, &with_clash, true, SyncReport::default())
            .await
            .unwrap();
        assert_eq!((preview.added, preview.skipped), (4, 1));
        assert_eq!(
            s.list_devices().await.unwrap().len(),
            1,
            "dry run writes nothing"
        );

        let r = s
            .apply_source_devices(&src, &with_clash, false, SyncReport::default())
            .await
            .unwrap();
        assert_eq!((r.added, r.skipped, r.fetched), (4, 1, 5));
        assert_eq!(
            s.device("local-1").await.unwrap().host,
            "10.9.9.9",
            "local device untouched"
        );
        let d = s.device("sw1").await.unwrap();
        assert_eq!(
            (d.source.as_str(), d.source_id, d.source_ref.as_deref()),
            ("netbox:nb", Some(src.id), Some("ref-sw1"))
        );

        // One changed, one removed (25% <= 50%).
        let mut next = four.clone();
        next[0].host = "10.0.0.99".into();
        next.pop();
        let r = s
            .apply_source_devices(&src, &next, false, SyncReport::default())
            .await
            .unwrap();
        assert_eq!((r.updated, r.unchanged, r.retired), (1, 2, 1));
        assert!(s.device("sw4").await.unwrap().retired_at.is_some());
        assert!(
            s.claim_due("w", 100, Duration::from_secs(60))
                .await
                .unwrap()
                .iter()
                .all(|j| j.device.hostname != "sw4"),
            "retired devices are not backed up"
        );

        // Comes back: restored.
        let r = s
            .apply_source_devices(&src, &four, false, SyncReport::default())
            .await
            .unwrap();
        assert_eq!(r.restored, 1);
        assert!(s.device("sw4").await.unwrap().retired_at.is_none());

        // Listed but skipped this time (e.g. lost its IP): kept, not retired.
        let mut skipped = SyncReport::default();
        skipped.skip("sw2", "no address to connect to");
        let without: Vec<_> = four
            .iter()
            .filter(|d| d.hostname != "sw2")
            .cloned()
            .collect();
        let r = s
            .apply_source_devices(&src, &without, false, skipped)
            .await
            .unwrap();
        assert_eq!(r.retired, 0);
        assert!(s.device("sw2").await.unwrap().retired_at.is_none());

        // Safety brakes.
        let err = s
            .apply_source_devices(&src, &[], false, SyncReport::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no usable devices"), "{err}");
        let err = s
            .apply_source_devices(&src, &four[..1], false, SyncReport::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("would retire 3 of 4"), "{err}");

        // Deleting the source keeps the devices as local ones.
        assert_eq!(s.delete_source(src.id).await.unwrap(), 4);
        let d = s.device("sw2").await.unwrap();
        assert_eq!((d.source.as_str(), d.source_id), ("local", None));
    }

    #[tokio::test]
    async fn source_claims_are_exclusive_and_schedule_debounces() {
        let Some(s) = testing::store().await else {
            return;
        };
        let src = source(&s).await;
        let lease = Duration::from_secs(60);
        assert!(s.claim_due_source("w1", lease).await.unwrap().is_some());
        assert!(s.claim_due_source("w2", lease).await.unwrap().is_none());
        s.finish_source_sync(
            src.id,
            "w1",
            Err("boom"),
            Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .unwrap();
        let after = s.source(src.id).await.unwrap();
        assert!(after.next_sync_at < Utc::now() + chrono::Duration::minutes(61));
        // A request arriving during a sync survives its end.
        s.schedule_source_sync(src.id, Duration::ZERO)
            .await
            .unwrap();
        let claimed = s.claim_due_source("w1", lease).await.unwrap().unwrap();
        s.schedule_source_sync(claimed.id, Duration::from_secs(10))
            .await
            .unwrap();
        s.finish_source_sync(
            src.id,
            "w1",
            Err("x"),
            Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .unwrap();
        let after = s.source(src.id).await.unwrap();
        assert!(
            after.next_sync_at < Utc::now() + chrono::Duration::seconds(15),
            "webhook kept"
        );
        assert_eq!(
            (after.last_status.as_deref(), after.last_error.as_deref()),
            (Some("failed"), Some("x"))
        );
        s.schedule_source_sync(src.id, Duration::from_secs(5))
            .await
            .unwrap();
        let t1 = s.source(src.id).await.unwrap().next_sync_at;
        s.schedule_source_sync(src.id, Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(
            s.source(src.id).await.unwrap().next_sync_at,
            t1,
            "a later request does not postpone"
        );

        // A manual sync waits for a worker's lease, and vice versa.
        s.schedule_source_sync(src.id, Duration::ZERO)
            .await
            .unwrap();
        assert!(s.claim_due_source("w1", lease).await.unwrap().is_some());
        assert!(!s.claim_source(src.id, "cli", lease).await.unwrap());
        s.finish_source_sync(src.id, "w1", Err("y"), Utc::now())
            .await
            .unwrap();
        assert!(s.claim_source(src.id, "cli", lease).await.unwrap());
        assert!(s.claim_due_source("w2", lease).await.unwrap().is_none());
    }
}
