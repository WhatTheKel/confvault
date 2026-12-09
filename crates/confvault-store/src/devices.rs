//! Inventory, credentials and the backup job queue.

use crate::{Result, Store, StoreError};
use chrono::{DateTime, Utc};
use std::time::Duration;

#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema, sqlx::FromRow)]
pub struct Device {
    pub id: i64,
    pub hostname: String,
    pub host: String,
    pub port: Option<i32>,
    pub transport: String,
    pub driver: String,
    pub device_group: String,
    pub credential: Option<String>,
    pub enabled: bool,
    pub source: String,
    pub interval_secs: Option<i32>,
    pub next_run_at: DateTime<Utc>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub last_duration_ms: Option<i32>,
    pub consecutive_failures: i32,
    pub host_key: Option<String>,
    /// Inventory source managing this device (`None` = managed locally).
    pub source_id: Option<i64>,
    /// The device's id in its source.
    pub source_ref: Option<String>,
    /// Set when the device disappeared from its source: no more backups.
    pub retired_at: Option<DateTime<Utc>>,
    /// Lines of the latest backup that still look like secrets.
    #[schema(value_type = Option<Vec<crate::SecretWarning>>)]
    pub secret_warnings: Option<sqlx::types::Json<Vec<crate::SecretWarning>>>,
}

const DEVICE_COLUMNS: &str = "d.id, d.hostname, d.host, d.port, d.transport, d.driver, d.device_group,
    c.name AS credential, d.enabled, d.source, d.interval_secs, d.next_run_at, d.last_attempt_at,
    d.last_success_at, d.last_status, d.last_error, d.last_duration_ms, d.consecutive_failures, d.host_key,
    d.source_id, d.source_ref, d.retired_at, d.secret_warnings";

/// Filters for [`Store::list_devices_page`].
#[derive(Debug, Clone, Default)]
pub struct DeviceFilter {
    /// Only these groups (`None` = all groups).
    pub allowed_groups: Option<Vec<String>>,
    /// Substring of hostname or address.
    pub search: Option<String>,
    pub group: Option<String>,
    /// `ok`, `failed`, `never`, `disabled`, `retired` or `secrets`
    /// (possible unmasked secrets).
    pub status: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone)]
pub struct NewDevice {
    pub hostname: String,
    pub host: String,
    pub port: Option<i32>,
    pub transport: String,
    pub driver: String,
    pub device_group: String,
    /// Credential set name; `None` falls back to the set named `default`.
    pub credential: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema, sqlx::FromRow)]
pub struct CredentialInfo {
    pub name: String,
    pub username: String,
    pub has_enable_password: bool,
}

/// A claimed backup job with decrypted credentials.
pub struct Job {
    pub device: Device,
    pub username: String,
    pub password: String,
    pub enable_password: Option<String>,
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job")
            .field("device", &self.device.hostname)
            .finish_non_exhaustive()
    }
}

#[derive(sqlx::FromRow)]
struct JobRow {
    #[sqlx(flatten)]
    device: Device,
    username: Option<String>,
    password_enc: Option<Vec<u8>>,
    enable_password_enc: Option<Vec<u8>>,
}

/// Devices that should be backed up now and nobody is backing up.
const DUE: &str = "enabled AND retired_at IS NULL AND next_run_at <= now() \
    AND (lease_until IS NULL OR lease_until < now())";
/// Serializes claims while any group has a concurrency limit.
const CLAIM_LOCK: i64 = 0x636f_6e66_636c_6169;

impl Store {
    // ---------- credentials ----------

    pub async fn upsert_credential(
        &self,
        name: &str,
        username: &str,
        password: &str,
        enable_password: Option<&str>,
    ) -> Result<()> {
        let c = self.crypto()?;
        sqlx::query(
            "INSERT INTO credentials (name, username, password_enc, enable_password_enc)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (name) DO UPDATE SET username = EXCLUDED.username,
                password_enc = EXCLUDED.password_enc, enable_password_enc = EXCLUDED.enable_password_enc,
                updated_at = now()",
        )
        .bind(name)
        .bind(username)
        .bind(c.encrypt(password))
        .bind(enable_password.map(|p| c.encrypt(p)))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_credentials(&self) -> Result<Vec<CredentialInfo>> {
        Ok(sqlx::query_as(
            "SELECT name, username, enable_password_enc IS NOT NULL AS has_enable_password
             FROM credentials ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    // ---------- devices ----------

    /// Insert or update by hostname. Scheduling state and history are kept.
    async fn credential_id(&self, name: Option<&str>) -> Result<Option<i64>> {
        let Some(name) = name else { return Ok(None) };
        Ok(Some(
            sqlx::query_scalar("SELECT id FROM credentials WHERE name = $1")
                .bind(name)
                .fetch_optional(&self.pool)
                .await?
                .ok_or_else(|| StoreError::NotFound(format!("credential {name:?}")))?,
        ))
    }

    pub async fn upsert_device(&self, d: &NewDevice) -> Result<i64> {
        let cred_id = self.credential_id(d.credential.as_deref()).await?;
        // Devices owned by an inventory source are only changed by its sync.
        sqlx::query_scalar(
            "INSERT INTO devices (hostname, host, port, transport, driver, device_group, credential_id, source)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (hostname) DO UPDATE SET host = EXCLUDED.host, port = EXCLUDED.port,
                transport = EXCLUDED.transport, driver = EXCLUDED.driver,
                device_group = EXCLUDED.device_group, credential_id = EXCLUDED.credential_id,
                source = EXCLUDED.source, retired_at = NULL, updated_at = now()
             WHERE devices.source_id IS NULL
             RETURNING id",
        )
        .bind(&d.hostname)
        .bind(&d.host)
        .bind(d.port)
        .bind(&d.transport)
        .bind(&d.driver)
        .bind(&d.device_group)
        .bind(cred_id)
        .bind(&d.source)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| {
            StoreError::Conflict(format!(
                "device {:?} is managed by an inventory source; change it there",
                d.hostname
            ))
        })
    }

    /// Add a new device; `Conflict` if the hostname is taken.
    pub async fn insert_device(&self, d: &NewDevice) -> Result<i64> {
        let cred_id = self.credential_id(d.credential.as_deref()).await?;
        sqlx::query_scalar(
            "INSERT INTO devices (hostname, host, port, transport, driver, device_group, credential_id, source)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (hostname) DO NOTHING RETURNING id",
        )
        .bind(&d.hostname)
        .bind(&d.host)
        .bind(d.port)
        .bind(&d.transport)
        .bind(&d.driver)
        .bind(&d.device_group)
        .bind(cred_id)
        .bind(&d.source)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| StoreError::Conflict(format!("device {:?} already exists", d.hostname)))
    }

    pub async fn list_devices(&self) -> Result<Vec<Device>> {
        let sql = format!(
            "SELECT {DEVICE_COLUMNS} FROM devices d LEFT JOIN credentials c ON c.id = d.credential_id
             ORDER BY d.hostname"
        );
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .fetch_all(&self.pool)
            .await?)
    }

    /// One page of devices matching `f`, plus the total match count.
    pub async fn list_devices_page(&self, f: &DeviceFilter) -> Result<(Vec<Device>, i64)> {
        let sql = format!(
            "SELECT {DEVICE_COLUMNS}, count(*) OVER () AS total
             FROM devices d LEFT JOIN credentials c ON c.id = d.credential_id
             WHERE ($1::text[] IS NULL OR d.device_group = ANY($1))
               AND ($2::text IS NULL OR d.hostname ILIKE '%' || $2 || '%' OR d.host ILIKE '%' || $2 || '%')
               AND ($3::text IS NULL OR d.device_group = $3)
               AND (($4::text IS NULL OR $4 <> 'retired') = (d.retired_at IS NULL))
               AND ($4::text IS NULL OR $4 = 'retired' OR ($4 = 'never' AND d.last_status IS NULL)
                    OR ($4 = 'disabled' AND NOT d.enabled)
                    OR ($4 = 'secrets' AND d.secret_warnings IS NOT NULL) OR d.last_status = $4)
             ORDER BY d.hostname LIMIT $5 OFFSET $6"
        );
        #[derive(sqlx::FromRow)]
        struct Row {
            #[sqlx(flatten)]
            device: Device,
            total: i64,
        }
        let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(&f.allowed_groups)
            .bind(&f.search)
            .bind(&f.group)
            .bind(&f.status)
            .bind(f.limit.clamp(1, 1000))
            .bind(f.offset.max(0))
            .fetch_all(&self.pool)
            .await?;
        let total = rows.first().map_or(0, |r| r.total);
        Ok((rows.into_iter().map(|r| r.device).collect(), total))
    }

    pub async fn delete_device(&self, hostname: &str) -> Result<()> {
        self.update_one("DELETE FROM devices WHERE hostname = $1", hostname)
            .await
    }

    /// Delete a credential set. Devices using it fall back to `default`.
    pub async fn delete_credential(&self, name: &str) -> Result<()> {
        let n = sqlx::query("DELETE FROM credentials WHERE name = $1")
            .bind(name)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("credential {name:?}")));
        }
        Ok(())
    }

    pub async fn device(&self, hostname: &str) -> Result<Device> {
        let sql = format!(
            "SELECT {DEVICE_COLUMNS} FROM devices d LEFT JOIN credentials c ON c.id = d.credential_id
             WHERE d.hostname = $1"
        );
        sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(hostname)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("device {hostname:?}")))
    }

    /// Schedule a device for immediate backup. A paused device is refused
    /// rather than silently left alone (workers skip paused devices).
    pub async fn trigger(&self, hostname: &str) -> Result<()> {
        let enabled: Option<bool> = sqlx::query_scalar(
            "UPDATE devices SET next_run_at = CASE WHEN enabled THEN now() ELSE next_run_at END
             WHERE hostname = $1 RETURNING enabled",
        )
        .bind(hostname)
        .fetch_optional(&self.pool)
        .await?;
        match enabled {
            None => Err(StoreError::NotFound(format!("device {hostname:?}"))),
            Some(false) => Err(StoreError::Conflict(format!(
                "device {hostname:?} is paused; resume it to back it up"
            ))),
            Some(true) => Ok(()),
        }
    }

    /// Forget the trusted SSH host key, e.g. after replacing a device.
    pub async fn reset_host_key(&self, hostname: &str) -> Result<()> {
        self.update_one(
            "UPDATE devices SET host_key = NULL, updated_at = now() WHERE hostname = $1",
            hostname,
        )
        .await
    }

    pub async fn set_enabled(&self, hostname: &str, enabled: bool) -> Result<()> {
        let n =
            sqlx::query("UPDATE devices SET enabled = $2, updated_at = now() WHERE hostname = $1")
                .bind(hostname)
                .bind(enabled)
                .execute(&self.pool)
                .await?
                .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("device {hostname:?}")));
        }
        Ok(())
    }

    async fn update_one(&self, sql: &'static str, hostname: &str) -> Result<()> {
        let n = sqlx::query(sql)
            .bind(hostname)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("device {hostname:?}")));
        }
        Ok(())
    }

    // ---------- job queue ----------

    /// Claim up to `limit` due devices for `worker`, leasing them for
    /// `lease`. Workers never block each other (`SKIP LOCKED`), and a lease
    /// left behind by a crashed worker is reclaimed once it expires.
    pub async fn claim_due(&self, worker: &str, limit: i64, lease: Duration) -> Result<Vec<Job>> {
        let mut tx = self.pool.begin().await?;
        let limited: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM device_groups)")
            .fetch_one(&mut *tx)
            .await?;
        let due = if limited {
            // Group limits count running devices, so claims must not
            // overlap: one claim at a time, each seeing the ones before it
            // (the next statement takes a fresh snapshot after the lock).
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(CLAIM_LOCK)
                .execute(&mut *tx)
                .await?;
            format!(
                "SELECT id FROM devices WHERE id IN (
                    SELECT id FROM (
                        (SELECT id, next_run_at FROM devices
                         WHERE {DUE} AND device_group NOT IN (SELECT name FROM device_groups)
                         ORDER BY next_run_at LIMIT $1)
                        UNION ALL
                        SELECT x.id, x.next_run_at FROM device_groups g CROSS JOIN LATERAL (
                            SELECT id, next_run_at FROM devices
                            WHERE device_group = g.name AND {DUE}
                            ORDER BY next_run_at
                            LIMIT greatest(0, g.max_concurrent - (
                                SELECT count(*) FROM devices r WHERE r.device_group = g.name
                                  AND r.leased_by IS NOT NULL AND r.lease_until > now()))
                        ) x
                    ) c ORDER BY next_run_at LIMIT $1)
                 FOR UPDATE SKIP LOCKED"
            )
        } else {
            format!(
                "SELECT id FROM devices WHERE {DUE} ORDER BY next_run_at LIMIT $1 FOR UPDATE SKIP LOCKED"
            )
        };
        let sql = format!(
            "WITH due AS ({due}), claimed AS (
                UPDATE devices d SET leased_by = $2, lease_until = now() + make_interval(secs => $3)
                FROM due WHERE d.id = due.id
                RETURNING d.*
            )
            SELECT {DEVICE_COLUMNS}, c.username, c.password_enc, c.enable_password_enc
            FROM claimed d
            LEFT JOIN credentials c
              ON c.id = COALESCE(d.credential_id, (SELECT id FROM credentials WHERE name = 'default'))"
        );
        let rows: Vec<JobRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(limit)
            .bind(worker)
            .bind(lease.as_secs_f64())
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;

        let mut jobs = Vec::with_capacity(rows.len());
        for r in rows {
            let (Some(username), Some(pw)) = (r.username, r.password_enc) else {
                // No credentials: report it as a failed backup rather than
                // silently skipping the device.
                self.finish_failure(
                    r.device.id,
                    worker,
                    "no credentials: assign a credential set or create one named 'default'",
                    Duration::ZERO,
                    Utc::now() + chrono::Duration::hours(1),
                )
                .await?;
                continue;
            };
            let c = self.crypto()?;
            let secrets = c
                .decrypt(&pw)
                .and_then(|p| Ok((p, r.enable_password_enc.map(|e| c.decrypt(&e)).transpose()?)));
            let Ok((password, enable_password)) = secrets else {
                // Wrong master key or corrupted secret: fail this device
                // visibly instead of failing (and stalling) the whole batch.
                self.finish_failure(
                    r.device.id,
                    worker,
                    "cannot decrypt the device credentials: wrong CONFVAULT_MASTER_KEY?",
                    Duration::ZERO,
                    Utc::now() + chrono::Duration::hours(1),
                )
                .await?;
                continue;
            };
            jobs.push(Job {
                password,
                enable_password,
                username,
                device: r.device,
            });
        }
        Ok(jobs)
    }

    /// A device with its decrypted credentials, without claiming it (used to
    /// test a driver against a real device; nothing is recorded).
    pub async fn device_with_credentials(&self, hostname: &str) -> Result<Job> {
        let sql = format!(
            "SELECT {DEVICE_COLUMNS}, c.username, c.password_enc, c.enable_password_enc
            FROM devices d
            LEFT JOIN credentials c
              ON c.id = COALESCE(d.credential_id, (SELECT id FROM credentials WHERE name = 'default'))
            WHERE d.hostname = $1"
        );
        let r: JobRow = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(hostname)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("device {hostname:?}")))?;
        let (Some(username), Some(pw)) = (r.username, r.password_enc) else {
            return Err(StoreError::Conflict(
                "the device has no credentials: assign a credential set or create one named 'default'".into(),
            ));
        };
        let c = self.crypto()?;
        Ok(Job {
            password: c.decrypt(&pw)?,
            enable_password: r.enable_password_enc.map(|e| c.decrypt(&e)).transpose()?,
            username,
            device: r.device,
        })
    }

    /// Record a failed attempt and release the lease. Returns false if the
    /// lease was lost to another worker (the result is then discarded).
    pub async fn finish_failure(
        &self,
        device_id: i64,
        worker: &str,
        error: &str,
        took: Duration,
        next_run_at: DateTime<Utc>,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let row: Option<(i32, String, String)> = sqlx::query_as(
            "UPDATE devices SET leased_by = NULL, lease_until = NULL, next_run_at = $3,
                last_attempt_at = now(), last_status = 'failed', last_error = $4,
                last_duration_ms = $5, consecutive_failures = consecutive_failures + 1
             WHERE id = $1 AND leased_by = $2
             RETURNING consecutive_failures, hostname, device_group",
        )
        .bind(device_id)
        .bind(worker)
        .bind(next_run_at)
        .bind(error)
        .bind(took.as_millis().min(i32::MAX as u128) as i32)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((failures, hostname, group)) = row else {
            return Ok(false);
        };
        crate::notify::emit(
            &mut tx,
            crate::notify::Emit {
                kind: "backup_failed",
                hostname: &hostname,
                group: &group,
                failures: Some(failures),
                error: Some(error),
                ..Default::default()
            },
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;

    fn dev(name: &str) -> NewDevice {
        NewDevice {
            hostname: name.into(),
            host: "192.0.2.1".into(),
            port: None,
            transport: "ssh".into(),
            driver: "cisco_ios".into(),
            device_group: "default".into(),
            credential: None,
            source: "local".into(),
        }
    }

    #[tokio::test]
    async fn claim_is_exclusive_and_uses_default_credential() {
        let Some(s) = testing::store().await else {
            return;
        };
        s.upsert_credential("default", "admin", "pw", Some("en"))
            .await
            .unwrap();
        for i in 0..10 {
            s.upsert_device(&dev(&format!("sw{i}"))).await.unwrap();
        }
        let lease = Duration::from_secs(60);
        let (a, b) = tokio::join!(s.claim_due("w1", 7, lease), s.claim_due("w2", 7, lease));
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!(a.len() + b.len(), 10, "every device claimed exactly once");
        let mut names: Vec<_> = a
            .iter()
            .chain(&b)
            .map(|j| j.device.hostname.clone())
            .collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 10);
        assert_eq!(a[0].password, "pw");
        assert_eq!(a[0].enable_password.as_deref(), Some("en"));
        assert!(
            s.claim_due("w3", 10, lease).await.unwrap().is_empty(),
            "leased devices are not re-claimed"
        );
    }

    #[tokio::test]
    async fn expired_lease_is_reclaimed_and_stale_worker_cannot_finish() {
        let Some(s) = testing::store().await else {
            return;
        };
        s.upsert_credential("default", "admin", "pw", None)
            .await
            .unwrap();
        let id = s.upsert_device(&dev("sw1")).await.unwrap();
        assert_eq!(s.claim_due("w1", 1, Duration::ZERO).await.unwrap().len(), 1);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            s.claim_due("w2", 1, Duration::from_secs(60))
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            !s.finish_failure(id, "w1", "x", Duration::ZERO, Utc::now())
                .await
                .unwrap()
        );
        assert!(
            s.finish_failure(id, "w2", "x", Duration::ZERO, Utc::now())
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn undecryptable_credentials_fail_only_that_device() {
        let Some(s) = testing::store().await else {
            return;
        };
        s.upsert_credential("default", "admin", "pw", None)
            .await
            .unwrap();
        let other = s
            .clone()
            .with_crypto(crate::Crypto::from_base64(&crate::Crypto::generate_key()).unwrap());
        other
            .upsert_credential("bad", "admin", "pw", None)
            .await
            .unwrap();
        s.upsert_device(&dev("good")).await.unwrap();
        s.upsert_device(&NewDevice {
            credential: Some("bad".into()),
            ..dev("bad")
        })
        .await
        .unwrap();
        let jobs = s
            .claim_due("w1", 10, Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(
            jobs.iter()
                .map(|j| j.device.hostname.as_str())
                .collect::<Vec<_>>(),
            ["good"]
        );
        let d = s.device("bad").await.unwrap();
        assert_eq!(d.last_status.as_deref(), Some("failed"));
        assert!(d.last_error.unwrap().contains("decrypt"));
    }

    #[tokio::test]
    async fn device_without_credentials_is_marked_failed() {
        let Some(s) = testing::store().await else {
            return;
        };
        s.upsert_device(&dev("sw1")).await.unwrap();
        assert!(
            s.claim_due("w1", 10, Duration::from_secs(60))
                .await
                .unwrap()
                .is_empty()
        );
        let d = s.device("sw1").await.unwrap();
        assert_eq!(d.last_status.as_deref(), Some("failed"));
        assert!(d.last_error.unwrap().contains("no credentials"));
    }
}
