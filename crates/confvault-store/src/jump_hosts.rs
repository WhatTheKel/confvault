//! Jump hosts (SSH bastions) and which devices and groups use them.

use crate::{Result, Store, StoreError};
use chrono::{DateTime, Utc};

#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema, sqlx::FromRow)]
pub struct JumpHost {
    pub name: String,
    /// Address to connect to.
    pub host: String,
    /// SSH port; `null` = 22.
    pub port: Option<i32>,
    /// Credential set used to log in to the jump host.
    pub credential: String,
    /// Pinned SSH host key; `null` until the first connection.
    pub host_key: Option<String>,
    /// Devices that name this jump host themselves.
    pub devices: i64,
    /// Device groups that use it by default.
    pub groups: Vec<String>,
    pub updated_at: DateTime<Utc>,
}

impl Store {
    pub async fn list_jump_hosts(&self) -> Result<Vec<JumpHost>> {
        Ok(sqlx::query_as(
            "SELECT j.name, j.host, j.port, c.name AS credential, j.host_key, j.updated_at,
                    (SELECT count(*) FROM devices d WHERE d.jump_host_id = j.id) AS devices,
                    ARRAY(SELECT g.name FROM device_groups g WHERE g.jump_host_id = j.id ORDER BY g.name) AS groups
             FROM jump_hosts j JOIN credentials c ON c.id = j.credential_id
             ORDER BY j.name",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn jump_host(&self, name: &str) -> Result<JumpHost> {
        self.list_jump_hosts()
            .await?
            .into_iter()
            .find(|j| j.name == name)
            .ok_or_else(|| StoreError::NotFound(format!("jump host {name:?}")))
    }

    /// Create or change a jump host. A new address or port forgets the
    /// pinned host key, since it is likely another machine.
    pub async fn upsert_jump_host(
        &self,
        name: &str,
        host: &str,
        port: Option<i32>,
        credential: &str,
    ) -> Result<()> {
        let cred: i64 = sqlx::query_scalar("SELECT id FROM credentials WHERE name = $1")
            .bind(credential)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("credential set {credential:?}")))?;
        sqlx::query(
            "INSERT INTO jump_hosts (name, host, port, credential_id) VALUES ($1, $2, $3, $4)
             ON CONFLICT (name) DO UPDATE SET host = EXCLUDED.host, port = EXCLUDED.port,
                credential_id = EXCLUDED.credential_id, updated_at = now(),
                host_key = CASE WHEN (jump_hosts.host, jump_hosts.port) IS NOT DISTINCT FROM
                                     (EXCLUDED.host, EXCLUDED.port)
                           THEN jump_hosts.host_key END",
        )
        .bind(name)
        .bind(host)
        .bind(port)
        .bind(cred)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Delete a jump host; refused while devices or groups use it.
    pub async fn delete_jump_host(&self, name: &str) -> Result<()> {
        let j = self.jump_host(name).await?;
        if j.devices > 0 || !j.groups.is_empty() {
            let mut users = vec![];
            if j.devices > 0 {
                users.push(format!("{} device(s)", j.devices));
            }
            if !j.groups.is_empty() {
                users.push(format!("group(s) {}", j.groups.join(", ")));
            }
            return Err(StoreError::Conflict(format!(
                "jump host {name:?} is used by {}; change those first",
                users.join(" and ")
            )));
        }
        sqlx::query("DELETE FROM jump_hosts WHERE name = $1")
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Forget the pinned host key: the next connection pins a new one.
    pub async fn reset_jump_host_key(&self, name: &str) -> Result<()> {
        let n = sqlx::query(
            "UPDATE jump_hosts SET host_key = NULL, updated_at = now() WHERE name = $1",
        )
        .bind(name)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("jump host {name:?}")));
        }
        Ok(())
    }

    /// Pin a jump host's key on first use (no-op once one is pinned).
    pub async fn pin_jump_host_key(&self, id: i64, key: &str) -> Result<()> {
        sqlx::query("UPDATE jump_hosts SET host_key = $2 WHERE id = $1 AND host_key IS NULL")
            .bind(id)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn jump_host_id(&self, name: Option<&str>) -> Result<Option<i64>> {
        let Some(name) = name else { return Ok(None) };
        Ok(Some(
            sqlx::query_scalar("SELECT id FROM jump_hosts WHERE name = $1")
                .bind(name)
                .fetch_optional(&self.pool)
                .await?
                .ok_or_else(|| StoreError::NotFound(format!("jump host {name:?}")))?,
        ))
    }

    /// Set (or with `None`, clear) the jump host a device itself names.
    pub async fn set_device_jump_host(&self, hostname: &str, jump: Option<&str>) -> Result<()> {
        let id = self.jump_host_id(jump).await?;
        let n = sqlx::query(
            "UPDATE devices SET jump_host_id = $2, updated_at = now() WHERE hostname = $1",
        )
        .bind(hostname)
        .bind(id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("device {hostname:?}")));
        }
        Ok(())
    }

    /// Set (or with `None`, clear) a group's default jump host.
    pub async fn set_group_jump_host(
        &self,
        group: &str,
        jump: Option<&str>,
        by: Option<&str>,
    ) -> Result<()> {
        let id = self.jump_host_id(jump).await?;
        sqlx::query(
            "INSERT INTO device_groups (name, jump_host_id, updated_by) VALUES ($1, $2, $3)
             ON CONFLICT (name) DO UPDATE SET jump_host_id = $2, updated_by = $3, updated_at = now()",
        )
        .bind(group)
        .bind(id)
        .bind(by)
        .execute(&self.pool)
        .await?;
        self.drop_empty_group_rows().await
    }

    /// A group row only exists to hold a setting.
    pub(crate) async fn drop_empty_group_rows(&self) -> Result<()> {
        sqlx::query(
            "DELETE FROM device_groups WHERE max_concurrent IS NULL AND jump_host_id IS NULL",
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
