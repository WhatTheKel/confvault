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
    /// The device's own jump host; `null` = its group's, if any.
    pub jump_host: Option<String>,
    /// The credential set the last successful backup logged in with.
    pub last_credential: Option<String>,
    /// `ssh` or `telnet`: what the last successful backup used.
    pub last_transport: Option<String>,
}

const DEVICE_COLUMNS: &str = "d.id, d.hostname, d.host, d.port, d.transport, d.driver, d.device_group,
    c.name AS credential, d.enabled, d.source, d.interval_secs, d.next_run_at, d.last_attempt_at,
    d.last_success_at, d.last_status, d.last_error, d.last_duration_ms, d.consecutive_failures, d.host_key,
    d.source_id, d.source_ref, d.retired_at, d.secret_warnings,
    (SELECT name FROM jump_hosts WHERE id = d.jump_host_id) AS jump_host,
    (SELECT name FROM credentials WHERE id = d.last_credential_id) AS last_credential, d.last_transport";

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
    /// Public half of the set's SSH key, for `authorized_keys`; `null` = no key.
    pub public_key: Option<String>,
    /// The set to try next when this one's login is refused.
    pub fallback: Option<String>,
}

/// How many credential sets one backup may try: the device's own and the
/// fallbacks it leads to. Each refused login can count towards a lockout.
pub const MAX_LOGINS: usize = 3;

/// A claimed backup job with decrypted credentials.
pub struct Job {
    pub device: Device,
    /// Credential sets to try, in order, until one is not refused: the one
    /// that worked last time first, then the device's set and its
    /// fallbacks. Never empty.
    pub logins: Vec<DeviceLogin>,
    /// The jump host to go through (the device's own, else its group's).
    pub jump: Option<JumpLogin>,
}

/// A credential set with its secrets decrypted.
#[derive(Clone)]
pub struct DeviceLogin {
    pub credential_id: i64,
    pub credential: String,
    pub username: String,
    pub password: String,
    pub enable_password: Option<String>,
    pub private_key: Option<String>,
}

impl std::fmt::Debug for DeviceLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceLogin")
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

/// A jump host with its decrypted credentials.
#[derive(Clone)]
pub struct JumpLogin {
    pub id: i64,
    pub name: String,
    pub host: String,
    pub port: Option<i32>,
    pub username: String,
    pub password: String,
    pub private_key: Option<String>,
    pub host_key: Option<String>,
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
    #[sqlx(flatten)]
    login: LoginRow,
    last_credential_id: Option<i64>,
    jump_id: Option<i64>,
    jump_name: Option<String>,
    jump_address: Option<String>,
    jump_port: Option<i32>,
    jump_host_key: Option<String>,
    jump_username: Option<String>,
    jump_password_enc: Option<Vec<u8>>,
    jump_private_key_enc: Option<Vec<u8>>,
}

/// Columns and joins that complete a [`JobRow`] from a devices row `d`.
/// A credential row, encrypted.
#[derive(sqlx::FromRow)]
struct LoginRow {
    credential_id: Option<i64>,
    credential_name: Option<String>,
    username: Option<String>,
    password_enc: Option<Vec<u8>>,
    enable_password_enc: Option<Vec<u8>>,
    private_key_enc: Option<Vec<u8>>,
}

const UNDECRYPTABLE: &str = "cannot decrypt the device credentials: wrong CONFVAULT_MASTER_KEY?";

impl LoginRow {
    fn decrypt(self, c: &crate::Crypto) -> std::result::Result<Option<DeviceLogin>, &'static str> {
        let (Some(credential_id), Some(username), Some(pw)) =
            (self.credential_id, self.username, self.password_enc)
        else {
            return Ok(None);
        };
        let dec = |b: Option<Vec<u8>>| b.map(|b| c.decrypt(&b)).transpose();
        Ok(Some(DeviceLogin {
            credential_id,
            credential: self.credential_name.unwrap_or_default(),
            username,
            password: c.decrypt(&pw).map_err(|_| UNDECRYPTABLE)?,
            enable_password: dec(self.enable_password_enc).map_err(|_| UNDECRYPTABLE)?,
            private_key: dec(self.private_key_enc).map_err(|_| UNDECRYPTABLE)?,
        }))
    }
}

const JOB_COLUMNS: &str = "c.id AS credential_id, c.name AS credential_name,
    c.username, c.password_enc, c.enable_password_enc, c.private_key_enc, d.last_credential_id,
    j.id AS jump_id, j.name AS jump_name, j.host AS jump_address, j.port AS jump_port,
    j.host_key AS jump_host_key, jc.username AS jump_username,
    jc.password_enc AS jump_password_enc, jc.private_key_enc AS jump_private_key_enc";
const JOB_JOINS: &str = "LEFT JOIN credentials c
      ON c.id = COALESCE(d.credential_id, (SELECT id FROM credentials WHERE name = 'default'))
    LEFT JOIN jump_hosts j ON j.id = COALESCE(d.jump_host_id,
      (SELECT g.jump_host_id FROM device_groups g WHERE g.name = d.device_group))
    LEFT JOIN credentials jc ON jc.id = j.credential_id";

impl JobRow {
    /// Decrypt into a job; `Err` carries the reason for the device's status.
    /// `fallbacks` are the sets the device's set leads to, in order.
    fn into_job(
        self,
        c: &crate::Crypto,
        fallbacks: Vec<LoginRow>,
    ) -> std::result::Result<Job, &'static str> {
        let Some(first) = self.login.decrypt(c)? else {
            return Err("no credentials: assign a credential set or create one named 'default'");
        };
        let mut logins = vec![first];
        for f in fallbacks {
            logins.extend(f.decrypt(c)?);
        }
        logins.truncate(MAX_LOGINS);
        // What worked last time goes first: a device moved to new
        // credentials does not get a refused login on every backup.
        if let Some(i) = logins
            .iter()
            .position(|l| Some(l.credential_id) == self.last_credential_id)
        {
            logins[..=i].rotate_right(1);
        }
        let dec = |b: Option<Vec<u8>>| b.map(|b| c.decrypt(&b)).transpose();
        let jump = match (self.jump_id, self.jump_username, self.jump_password_enc) {
            (Some(id), Some(username), Some(pw)) => Some(JumpLogin {
                id,
                name: self.jump_name.unwrap_or_default(),
                host: self.jump_address.unwrap_or_default(),
                port: self.jump_port,
                username,
                password: c.decrypt(&pw).map_err(|_| UNDECRYPTABLE)?,
                private_key: dec(self.jump_private_key_enc).map_err(|_| UNDECRYPTABLE)?,
                host_key: self.jump_host_key,
            }),
            _ => None,
        };
        Ok(Job {
            logins,
            jump,
            device: self.device,
        })
    }
}

/// Devices that should be backed up now and nobody is backing up.
const DUE: &str = "enabled AND retired_at IS NULL AND next_run_at <= now() \
    AND (lease_until IS NULL OR lease_until < now())";
/// Serializes claims while any group has a concurrency limit.
const CLAIM_LOCK: i64 = 0x636f_6e66_636c_6169;

impl Store {
    // ---------- credentials ----------

    /// Create or replace a credential set without an SSH key.
    pub async fn upsert_credential(
        &self,
        name: &str,
        username: &str,
        password: &str,
        enable_password: Option<&str>,
    ) -> Result<()> {
        self.upsert_credential_with_key(name, username, password, enable_password, None)
            .await
    }

    /// Create or replace a credential set. `key` is `(private, public)`:
    /// the private key is encrypted, the public one kept for display.
    pub async fn upsert_credential_with_key(
        &self,
        name: &str,
        username: &str,
        password: &str,
        enable_password: Option<&str>,
        key: Option<(&str, &str)>,
    ) -> Result<()> {
        let c = self.crypto()?;
        sqlx::query(
            "INSERT INTO credentials (name, username, password_enc, enable_password_enc, private_key_enc, public_key)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (name) DO UPDATE SET username = EXCLUDED.username,
                password_enc = EXCLUDED.password_enc, enable_password_enc = EXCLUDED.enable_password_enc,
                private_key_enc = EXCLUDED.private_key_enc, public_key = EXCLUDED.public_key,
                updated_at = now()",
        )
        .bind(name)
        .bind(username)
        .bind(c.encrypt(password))
        .bind(enable_password.map(|p| c.encrypt(p)))
        .bind(key.map(|(private, _)| c.encrypt(private)))
        .bind(key.map(|(_, public)| public))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The sets `credential_id` falls back to, in order, at most
    /// [`MAX_LOGINS`] - 1 and each once.
    async fn fallbacks(&self, credential_id: Option<i64>) -> Result<Vec<LoginRow>> {
        let Some(id) = credential_id else {
            return Ok(Vec::new());
        };
        Ok(sqlx::query_as(
            "WITH RECURSIVE chain (id, depth, seen) AS (
                SELECT fallback_id, 1, ARRAY[id] FROM credentials
                WHERE id = $1 AND fallback_id IS NOT NULL
              UNION ALL
                SELECT c.fallback_id, ch.depth + 1, ch.seen || ch.id
                FROM chain ch JOIN credentials c ON c.id = ch.id
                WHERE c.fallback_id IS NOT NULL AND ch.depth < $2
                  AND NOT c.fallback_id = ANY (ch.seen || ch.id))
             SELECT c.id AS credential_id, c.name AS credential_name, c.username, c.password_enc,
                c.enable_password_enc, c.private_key_enc
             FROM chain ch JOIN credentials c ON c.id = ch.id
             WHERE NOT ch.id = ANY (ch.seen)
             ORDER BY ch.depth",
        )
        .bind(id)
        .bind(MAX_LOGINS as i32 - 1)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Whether `name` may fall back to `fallback`: it must exist and not
    /// lead back to `name`. `name` need not exist yet.
    pub async fn check_credential_fallback(&self, name: &str, fallback: &str) -> Result<()> {
        if name == fallback {
            return Err(StoreError::Invalid(
                "a credential set cannot fall back to itself".into(),
            ));
        }
        let f = self
            .credential_id(Some(fallback))
            .await
            .map_err(|_| StoreError::Invalid(format!("no credential set named {fallback:?}")))?
            .expect("a name was given");
        let loops: bool = sqlx::query_scalar(
            "WITH RECURSIVE chain (id, depth) AS (
                SELECT $1::bigint, 1
              UNION ALL
                SELECT c.fallback_id, ch.depth + 1 FROM chain ch JOIN credentials c ON c.id = ch.id
                WHERE c.fallback_id IS NOT NULL AND ch.depth < 100)
             SELECT EXISTS (SELECT 1 FROM chain ch JOIN credentials c ON c.id = ch.id WHERE c.name = $2)",
        )
        .bind(f)
        .bind(name)
        .fetch_one(&self.pool)
        .await?;
        if loops {
            return Err(StoreError::Invalid(format!(
                "{name:?} cannot fall back to {fallback:?}: that leads back to {name:?}"
            )));
        }
        Ok(())
    }

    /// Set (or with `None` clear) the set to try when `name`'s login is
    /// refused. Check it first with [`Store::check_credential_fallback`].
    pub async fn set_credential_fallback(&self, name: &str, fallback: Option<&str>) -> Result<()> {
        let fallback_id = self.credential_id(fallback).await?;
        sqlx::query("UPDATE credentials SET fallback_id = $2, updated_at = now() WHERE name = $1")
            .bind(name)
            .bind(fallback_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Remember how the last successful backup logged in.
    pub async fn record_device_login(
        &self,
        device_id: i64,
        credential_id: i64,
        transport: &str,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE devices SET last_credential_id = $2, last_transport = $3
             WHERE id = $1 AND (last_credential_id IS DISTINCT FROM $2 OR last_transport IS DISTINCT FROM $3)",
        )
        .bind(device_id)
        .bind(credential_id)
        .bind(transport)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_credentials(&self) -> Result<Vec<CredentialInfo>> {
        Ok(sqlx::query_as(
            "SELECT c.name, c.username, c.enable_password_enc IS NOT NULL AS has_enable_password,
                c.public_key, f.name AS fallback
             FROM credentials c LEFT JOIN credentials f ON f.id = c.fallback_id ORDER BY c.name",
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
        let jumps: Vec<String> = sqlx::query_scalar(
            "SELECT j.name FROM jump_hosts j JOIN credentials c ON c.id = j.credential_id
             WHERE c.name = $1 ORDER BY j.name",
        )
        .bind(name)
        .fetch_all(&self.pool)
        .await?;
        if !jumps.is_empty() {
            return Err(StoreError::Conflict(format!(
                "credential set {name:?} is used by jump host {}; change that first",
                jumps.join(", ")
            )));
        }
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
        let limited: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM device_groups WHERE max_concurrent IS NOT NULL)",
        )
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
                         WHERE {DUE} AND device_group NOT IN
                             (SELECT name FROM device_groups WHERE max_concurrent IS NOT NULL)
                         ORDER BY next_run_at LIMIT $1)
                        UNION ALL
                        SELECT x.id, x.next_run_at FROM device_groups g CROSS JOIN LATERAL (
                            SELECT id, next_run_at FROM devices
                            WHERE device_group = g.name AND {DUE}
                            ORDER BY next_run_at
                            LIMIT greatest(0, g.max_concurrent - (
                                SELECT count(*) FROM devices r WHERE r.device_group = g.name
                                  AND r.leased_by IS NOT NULL AND r.lease_until > now()))
                        ) x WHERE g.max_concurrent IS NOT NULL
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
            SELECT {DEVICE_COLUMNS}, {JOB_COLUMNS}
            FROM claimed d {JOB_JOINS}"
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
            let id = r.device.id;
            let fallbacks = self.fallbacks(r.login.credential_id).await?;
            match r.into_job(self.crypto()?, fallbacks) {
                Ok(job) => jobs.push(job),
                // No or undecryptable credentials: fail this device visibly
                // instead of skipping it or stalling the whole batch.
                Err(reason) => {
                    self.finish_failure(
                        id,
                        worker,
                        reason,
                        Duration::ZERO,
                        Utc::now() + chrono::Duration::hours(1),
                    )
                    .await?;
                }
            }
        }
        Ok(jobs)
    }

    /// A device with its decrypted credentials, without claiming it (used to
    /// test a driver against a real device; nothing is recorded).
    pub async fn device_with_credentials(&self, hostname: &str) -> Result<Job> {
        let sql = format!(
            "SELECT {DEVICE_COLUMNS}, {JOB_COLUMNS} FROM devices d {JOB_JOINS} WHERE d.hostname = $1"
        );
        let r: JobRow = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(hostname)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("device {hostname:?}")))?;
        let fallbacks = self.fallbacks(r.login.credential_id).await?;
        r.into_job(self.crypto()?, fallbacks)
            .map_err(|e| StoreError::Conflict(e.into()))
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
            "UPDATE devices SET leased_by = NULL, lease_until = NULL,
                next_run_at = LEAST($3, COALESCE(run_again_at, 'infinity')), run_again_at = NULL,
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
        assert_eq!(a[0].logins[0].password, "pw");
        assert_eq!(a[0].logins[0].enable_password.as_deref(), Some("en"));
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
