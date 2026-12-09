//! Drivers stored in the database (created or customized in the GUI / API).

use crate::{Result, Store};
use chrono::{DateTime, Utc};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDriver {
    pub name: String,
    pub yaml: String,
    pub updated_at: DateTime<Utc>,
    pub updated_by: Option<String>,
}

impl Store {
    pub async fn list_stored_drivers(&self) -> Result<Vec<StoredDriver>> {
        let rows: Vec<(String, String, DateTime<Utc>, Option<String>)> =
            sqlx::query_as("SELECT name, yaml, updated_at, updated_by FROM drivers ORDER BY name")
                .fetch_all(&self.pool)
                .await?;
        Ok(rows
            .into_iter()
            .map(|(name, yaml, updated_at, updated_by)| StoredDriver {
                name,
                yaml,
                updated_at,
                updated_by,
            })
            .collect())
    }

    /// Insert or replace. The caller has validated `yaml` and its name.
    pub async fn save_driver(&self, name: &str, yaml: &str, by: Option<&str>) -> Result<()> {
        sqlx::query(
            "INSERT INTO drivers (name, yaml, updated_by) VALUES ($1, $2, $3)
             ON CONFLICT (name) DO UPDATE
             SET yaml = EXCLUDED.yaml, updated_by = EXCLUDED.updated_by, updated_at = now()",
        )
        .bind(name)
        .bind(yaml)
        .bind(by)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Returns whether a stored driver was deleted.
    pub async fn delete_driver(&self, name: &str) -> Result<bool> {
        let r = sqlx::query("DELETE FROM drivers WHERE name = $1")
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() > 0)
    }

    /// How many devices use each driver name.
    pub async fn driver_usage(&self) -> Result<Vec<(String, i64)>> {
        Ok(sqlx::query_as(
            "SELECT driver, count(*) FROM devices WHERE retired_at IS NULL GROUP BY driver",
        )
        .fetch_all(&self.pool)
        .await?)
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn save_replace_delete() {
        let Some(s) = crate::testing::store().await else {
            return;
        };
        s.save_driver("x", "a", Some("me")).await.unwrap();
        s.save_driver("x", "b", None).await.unwrap();
        let all = s.list_stored_drivers().await.unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(
            (all[0].yaml.as_str(), all[0].updated_by.as_deref()),
            ("b", None)
        );
        assert!(s.delete_driver("x").await.unwrap());
        assert!(!s.delete_driver("x").await.unwrap());
    }
}
