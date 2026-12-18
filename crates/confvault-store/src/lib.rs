//! PostgreSQL storage for Confvault: inventory, encrypted credentials, the
//! backup job queue, and deduplicated configuration history.

mod audit;
mod auth;
mod compliance;
pub mod crypto;
mod devices;
mod drivers;
mod gitexport;
mod groups;
mod import;
mod jump_hosts;
mod metrics;
mod notify;
mod overview;
mod retention;
mod reviews;
mod search;
mod secrets;
mod sources;
mod syslog;
mod versions;

pub use audit::{AuditEntry, AuditQuery, AuditRecord, LoginFailures};
pub use auth::{
    ApiKeyInfo, ClientCertBinding, Credential, LoginUser, NewApiKey, Role, SsoGroupMapping, User,
    UserPatch,
};
pub use compliance::{ComplianceResult, ComplianceRule, RuleInput, RuleKind};
pub use crypto::{Crypto, CryptoError};
pub use devices::{
    CredentialInfo, Device, DeviceFilter, DeviceLogin, Job, JumpLogin, MAX_LOGINS, NewDevice,
};
pub use drivers::StoredDriver;
pub use gitexport::{
    ExportVersion, GitExportConfig, GitExportStatus, GitSecrets, RemoteKind, remote_kind,
};
pub use groups::DeviceGroup;
pub use import::ImportOutcome;
pub use jump_hosts::JumpHost;
pub use metrics::GroupMetrics;
pub use notify::{
    Channel, ChannelInput, ChannelKind, ChannelSecret, Delivery, EVENT_KINDS, EmailSettings,
    NotificationEvent, SmtpSecurity,
};
pub use overview::{GroupCount, Overview, RecentChange, RecentFailure, StatusCounts};
pub use retention::{PruneReport, RetentionPolicy};
pub use reviews::{ChangeFilter, ChangeWindow, ConfigChange, NewChangeWindow, ReviewSelection};
pub use search::{MatchLine, SearchHit, SearchPage, SearchQuery, Segment};
pub use secrets::{ScrubReport, SecretPolicy, SecretWarning, warning_summary};
pub use sources::{Change, Skipped, Source, SourceDevice, SourceInput, SyncReport};
pub use syslog::SyslogTriggers;
pub use versions::{SaveOutcome, Version, unified_diff};

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("migration: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("CONFVAULT_MASTER_KEY is required for this operation")]
    NoMasterKey,
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    /// The request itself is wrong (e.g. an invalid search pattern).
    #[error("{0}")]
    Invalid(String),
    #[error("stored config is corrupted: {0}")]
    Corrupt(String),
}

impl StoreError {
    /// The database could not be reached (worth retrying at startup).
    pub fn is_unreachable(&self) -> bool {
        match self {
            StoreError::Db(sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut) => true,
            // 57P03 "the database system is starting up"; 57P01 admin shutdown.
            StoreError::Db(sqlx::Error::Database(e)) => {
                matches!(e.code().as_deref(), Some("57P03" | "57P01"))
            }
            _ => false,
        }
    }
}

pub type Result<T, E = StoreError> = std::result::Result<T, E>;

#[derive(Clone)]
pub struct Store {
    pool: PgPool,
    crypto: Option<Crypto>,
}

impl Store {
    /// Connect and apply pending migrations. Safe to call from many
    /// processes at once: migrations take a Postgres advisory lock.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Store> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .connect(url)
            .await?;
        let migrator = sqlx::migrate!();
        let applied = |pool: PgPool| async move {
            // Missing on a brand-new database.
            sqlx::query_scalar::<_, i64>("SELECT version FROM _sqlx_migrations WHERE success")
                .fetch_all(&pool)
                .await
                .unwrap_or_default()
        };
        let before = applied(pool.clone()).await;
        migrator.run(&pool).await?;
        let new: Vec<String> = migrator
            .iter()
            .filter(|m| !before.contains(&m.version))
            .map(|m| format!("{:04} {}", m.version, m.description))
            .collect();
        if !new.is_empty() {
            tracing::info!(
                "database schema updated ({} migration(s)): {}",
                new.len(),
                new.join(", ")
            );
        }
        Ok(Store { pool, crypto: None })
    }

    /// Connect without applying migrations, for commands that only read
    /// (such as listing drivers): they must not change the schema under
    /// running workers.
    pub async fn connect_without_migrating(url: &str) -> Result<Store> {
        let pool = PgPoolOptions::new().max_connections(1).connect(url).await?;
        Ok(Store { pool, crypto: None })
    }

    pub fn with_crypto(mut self, crypto: Crypto) -> Store {
        self.crypto = Some(crypto);
        self
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    fn crypto(&self) -> Result<&Crypto> {
        self.crypto.as_ref().ok_or(StoreError::NoMasterKey)
    }

    /// A PostgreSQL advisory lock held until the returned guard is dropped;
    /// `None` when another session holds it.
    pub(crate) async fn try_session_lock(&self, id: i64) -> Result<Option<SessionLock>> {
        let mut conn = self.pool.acquire().await?;
        // Closing (not returning) the connection releases the lock, even if
        // the holder is cancelled.
        conn.close_on_drop();
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(id)
            .fetch_one(&mut *conn)
            .await?;
        Ok(locked.then_some(SessionLock(conn)))
    }
}

/// Held while doing work only one process may do at a time.
pub struct SessionLock(#[allow(dead_code)] sqlx::pool::PoolConnection<sqlx::Postgres>);

/// Test helper: a fresh, migrated database per test, or `None` when
/// `DATABASE_URL` is not set (tests then skip).
#[doc(hidden)]
pub mod testing {
    use super::*;
    use sqlx::AssertSqlSafe;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    static N: AtomicU32 = AtomicU32::new(0);
    static SWEPT: AtomicBool = AtomicBool::new(false);

    /// Drops test databases left by earlier runs. Each is named
    /// `confvault_test_{pid}_{n}_{micros}`; only those over an hour old are
    /// dropped, so a test run going on at the same time is left alone.
    async fn sweep(admin: &PgPool) {
        let cutoff = chrono::Utc::now().timestamp_micros() - 3_600_000_000;
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT datname FROM pg_database WHERE datname LIKE 'confvault\\_test\\_%'",
        )
        .fetch_all(admin)
        .await
        .unwrap_or_default();
        for name in names {
            let old = name
                .rsplit('_')
                .next()
                .and_then(|t| t.parse::<i64>().ok())
                .is_some_and(|t| t < cutoff);
            if old {
                let _ = sqlx::query(AssertSqlSafe(format!(
                    "DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"
                )))
                .execute(admin)
                .await;
            }
        }
    }

    pub async fn store() -> Option<Store> {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL not set; skipping database test");
            return None;
        };
        let admin = PgPool::connect(&url).await.expect("connect DATABASE_URL");
        if !SWEPT.swap(true, Ordering::Relaxed) {
            sweep(&admin).await;
        }
        let name = format!(
            "confvault_test_{}_{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed),
            chrono::Utc::now().timestamp_micros()
        );
        sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&admin)
            .await
            .unwrap();
        let (base, _) = url
            .rsplit_once('/')
            .expect("DATABASE_URL must end with /dbname");
        let store = Store::connect(&format!("{base}/{name}"), 5).await.unwrap();
        Some(store.with_crypto(Crypto::from_base64(&Crypto::generate_key()).unwrap()))
    }

    /// A local Cisco IOS device in group `default`.
    pub fn device(hostname: &str) -> NewDevice {
        NewDevice {
            hostname: hostname.into(),
            host: "192.0.2.1".into(),
            port: None,
            transport: "ssh".into(),
            driver: "cisco_ios".into(),
            device_group: "default".into(),
            credential: None,
            source: "local".into(),
        }
    }
}
