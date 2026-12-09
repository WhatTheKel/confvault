//! Storage for Git export: its settings, encrypted push credentials, status,
//! and the versions still to be exported.
//!
//! The Git repository itself only caches what is here; what it has already
//! exported is recorded in its own commits, not in the database.

use crate::{Result, SessionLock, Store, StoreError};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::time::Duration;

const CONFIG_KEY: &str = "git_export";
const SECRETS_KEY: &str = "git_export_secrets";
const STATUS_KEY: &str = "git_export_status";
/// Arbitrary constant: one exporter at a time across all API replicas.
const LOCK_ID: i64 = 0x636f_6e66_6769_7431;

/// What to export and where to push it. Credentials are kept separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitExportConfig {
    pub enabled: bool,
    /// Where to push, e.g. `git@gitlab.example.com:netops/configs.git` or
    /// `https://github.com/example/configs.git`. Empty: local repository only.
    #[serde(default)]
    pub remote_url: Option<String>,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default = "default_author")]
    pub author_name: String,
    #[serde(default = "default_email")]
    pub author_email: String,
    /// User name for an HTTPS token (some servers ignore it).
    #[serde(default)]
    pub https_username: Option<String>,
}

fn default_branch() -> String {
    "main".into()
}
fn default_author() -> String {
    "Confvault".into()
}
fn default_email() -> String {
    "confvault@localhost".into()
}

impl Default for GitExportConfig {
    fn default() -> Self {
        GitExportConfig {
            enabled: false,
            remote_url: None,
            branch: default_branch(),
            author_name: default_author(),
            author_email: default_email(),
            https_username: None,
        }
    }
}

/// Which kind of remote a URL is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteKind {
    Ssh,
    Https,
}

/// `ssh://…`, `user@host:path` or `https://…`; nothing that could run a
/// command or read local files.
pub fn remote_kind(url: &str) -> std::result::Result<RemoteKind, String> {
    let bad = || Err("use an ssh://, user@host:path or https:// remote URL".to_string());
    if url.starts_with('-') || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return bad();
    }
    if let Some(rest) = url.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority
            .rsplit_once('@')
            .is_some_and(|(user, _)| user.contains(':'))
        {
            return Err("put the password or token in the token field, not in the URL".into());
        }
        return if rest.is_empty() {
            bad()
        } else {
            Ok(RemoteKind::Https)
        };
    }
    if url.starts_with("ssh://") {
        return Ok(RemoteKind::Ssh);
    }
    // scp-like: user@host:path (no scheme, a colon before any slash).
    match url.split_once(':') {
        Some((host, path))
            if !host.is_empty()
                && !path.is_empty()
                && !host.contains('/')
                && !url.contains("://") =>
        {
            Ok(RemoteKind::Ssh)
        }
        _ => bad(),
    }
}

impl GitExportConfig {
    pub fn validate(&mut self) -> std::result::Result<(), String> {
        self.remote_url = self
            .remote_url
            .take()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty());
        if let Some(u) = &self.remote_url {
            remote_kind(u)?;
        }
        let b = self.branch.trim();
        if b.is_empty()
            || b.len() > 100
            || b.starts_with(['-', '/', '.'])
            || b.ends_with(['/', '.'])
            || b.ends_with(".lock")
            || b.contains("..")
            || b.contains("//")
            || b.contains("@{")
            || b.chars().any(|c| c.is_control() || " ~^:?*[\\".contains(c))
        {
            return Err(format!("{:?} is not a valid branch name", self.branch));
        }
        self.branch = b.to_string();
        let one_line = |s: &str, what: &str| {
            if s.trim().is_empty() || s.len() > 200 || s.contains(['<', '>', '\n', '\r', '\0']) {
                Err(format!("{what} must be one line without < or >"))
            } else {
                Ok(())
            }
        };
        one_line(&self.author_name, "author_name")?;
        one_line(&self.author_email, "author_email")?;
        if let Some(u) = &self.https_username
            && (u.contains([':', '\n', '\r', '\0']) || u.len() > 200)
        {
            return Err("https_username cannot contain ':' or line breaks".into());
        }
        self.https_username = self.https_username.take().filter(|u| !u.trim().is_empty());
        Ok(())
    }
}

/// The push credentials, decrypted.
#[derive(Debug, Clone, Default)]
pub struct GitSecrets {
    /// OpenSSH private key (a deploy key Confvault generated).
    pub ssh_private_key: Option<String>,
    pub ssh_public_key: Option<String>,
    /// Token (or password) for an HTTPS remote.
    pub https_token: Option<String>,
    /// Host keys the remote presented the first time (trust on first use).
    pub known_hosts: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredSecrets {
    ssh_private_key: Option<String>,
    ssh_public_key: Option<String>,
    https_token: Option<String>,
    known_hosts: Option<String>,
}

/// How the exporter is doing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GitExportStatus {
    /// Set while an export is running.
    pub running_since: Option<DateTime<Utc>>,
    pub last_run: Option<DateTime<Utc>>,
    /// When the last run finished without an error.
    pub last_success: Option<DateTime<Utc>>,
    /// Commit at the tip of the branch after the last run.
    pub head: Option<String>,
    /// Config versions committed by the last run.
    pub committed: i64,
    /// Config versions committed in total (as recorded in the branch).
    pub exported_through: Option<i64>,
    /// Whether the last run pushed (`false` without a remote).
    pub pushed: bool,
    pub error: Option<String>,
}

/// A config version to commit.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ExportVersion {
    pub id: i64,
    pub hostname: String,
    pub device_group: String,
    pub seq: i32,
    pub lines_added: i32,
    pub lines_removed: i32,
    pub created_at: DateTime<Utc>,
    content: Vec<u8>,
}

impl ExportVersion {
    pub fn content(&self) -> Result<String> {
        crate::versions::decompress(&self.content)
    }
}

impl Store {
    pub async fn git_export_config(&self) -> Result<GitExportConfig> {
        Ok(self.setting(CONFIG_KEY).await?.unwrap_or_default())
    }

    /// Validates and saves; a changed remote forgets the previous remote's
    /// host keys.
    pub async fn set_git_export_config(
        &self,
        mut c: GitExportConfig,
        by: Option<&str>,
    ) -> Result<GitExportConfig> {
        c.validate().map_err(StoreError::Conflict)?;
        let old = self.git_export_config().await?;
        if old.remote_url != c.remote_url {
            self.forget_git_host_keys(by).await?;
        }
        self.put_setting(CONFIG_KEY, &c, by).await?;
        Ok(c)
    }

    pub async fn git_secrets(&self) -> Result<GitSecrets> {
        let s: StoredSecrets = self.setting(SECRETS_KEY).await?.unwrap_or_default();
        let open = |v: Option<String>| -> Result<Option<String>> {
            v.map(|b| {
                let raw = B64
                    .decode(b)
                    .map_err(|e| StoreError::Corrupt(format!("git secret: {e}")))?;
                Ok(self.crypto()?.decrypt(&raw)?)
            })
            .transpose()
        };
        Ok(GitSecrets {
            ssh_private_key: open(s.ssh_private_key)?,
            ssh_public_key: s.ssh_public_key,
            https_token: open(s.https_token)?,
            known_hosts: s.known_hosts,
        })
    }

    /// Change some fields of the stored secrets in one statement, so
    /// concurrent changes to other fields are not lost.
    async fn patch_secrets(&self, patch: serde_json::Value, by: Option<&str>) -> Result<()> {
        sqlx::query(
            "INSERT INTO settings (key, value, updated_by) VALUES ($1, $2, $3)
             ON CONFLICT (key) DO UPDATE
             SET value = settings.value || $2, updated_by = $3, updated_at = now()",
        )
        .bind(SECRETS_KEY)
        .bind(patch)
        .bind(by)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Replace the SSH deploy key (and forget the remote's host keys, so a
    /// changed server can be accepted again).
    pub async fn set_git_ssh_key(
        &self,
        private: &str,
        public: &str,
        by: Option<&str>,
    ) -> Result<()> {
        let private = B64.encode(self.crypto()?.encrypt(private));
        self.patch_secrets(
            serde_json::json!({
                "ssh_private_key": private,
                "ssh_public_key": public.trim(),
                "known_hosts": null,
            }),
            by,
        )
        .await
    }

    /// `None` removes the token.
    pub async fn set_git_https_token(&self, token: Option<&str>, by: Option<&str>) -> Result<()> {
        let token = match token {
            Some(t) => Some(B64.encode(self.crypto()?.encrypt(t))),
            None => None,
        };
        self.patch_secrets(serde_json::json!({ "https_token": token }), by)
            .await
    }

    /// Trust whatever host key the SSH remote presents next.
    pub async fn forget_git_host_keys(&self, by: Option<&str>) -> Result<()> {
        self.patch_secrets(serde_json::json!({ "known_hosts": null }), by)
            .await
    }

    /// Record the host keys an export learned, unless they were changed
    /// (reset, new deploy key, new remote) while it ran: `started_with` is
    /// what the export began with.
    pub async fn set_git_known_hosts(
        &self,
        started_with: Option<&str>,
        learned: &str,
    ) -> Result<()> {
        let learned = Some(learned).filter(|k| !k.trim().is_empty());
        if learned == started_with {
            return Ok(());
        }
        sqlx::query(
            "UPDATE settings SET value = value || jsonb_build_object('known_hosts', $2::text),
                    updated_at = now()
             WHERE key = $1 AND (value ->> 'known_hosts') IS NOT DISTINCT FROM $3",
        )
        .bind(SECRETS_KEY)
        .bind(learned)
        .bind(started_with)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn git_export_status(&self) -> Result<GitExportStatus> {
        Ok(self.setting(STATUS_KEY).await?.unwrap_or_default())
    }

    pub async fn set_git_export_status(&self, s: &GitExportStatus) -> Result<()> {
        self.put_setting(STATUS_KEY, s, None).await
    }

    /// `None` when another process is exporting.
    pub async fn try_lock_git_export(&self) -> Result<Option<SessionLock>> {
        self.try_session_lock(LOCK_ID).await
    }

    /// Up to `limit` versions with ids above `after`, oldest first.
    ///
    /// Only versions at least `settle` old: ids are handed out before a
    /// transaction commits, so a newer id can become visible before an older
    /// one. Waiting until saves have surely committed means none is skipped.
    pub async fn versions_to_export(
        &self,
        after: i64,
        settle: Duration,
        limit: i64,
    ) -> Result<Vec<ExportVersion>> {
        Ok(sqlx::query_as(
            "SELECT v.id, d.hostname, d.device_group, v.seq, v.lines_added, v.lines_removed,
                    v.created_at, b.content
             FROM config_versions v
             JOIN devices d ON d.id = v.device_id
             JOIN config_blobs b ON b.hash = v.blob_hash
             WHERE v.id > $1 AND v.created_at < now() - make_interval(secs => $2)
             ORDER BY v.id LIMIT $3",
        )
        .bind(after)
        .bind(settle.as_secs_f64())
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Hostname and group of every device not retired.
    pub async fn active_device_groups(&self) -> Result<Vec<(String, String)>> {
        Ok(
            sqlx::query_as("SELECT hostname, device_group FROM devices WHERE retired_at IS NULL")
                .fetch_all(&self.pool)
                .await?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_urls() {
        for ok in [
            "git@gitlab.example.com:netops/configs.git",
            "ssh://git@host:2222/x.git",
            "https://github.com/a/b.git",
            "https://user@git.example.com/x.git",
        ] {
            assert!(remote_kind(ok).is_ok(), "{ok}");
        }
        for bad in [
            "file:///etc",
            "/srv/repo.git",
            "ext::sh -c touch% /tmp/x",
            "-oProxyCommand=x:y",
            "http://plain.example/x.git",
            "host:",
            "git@host:a b",
            "https://user:secret@git.example.com/x.git",
        ] {
            assert!(remote_kind(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn validation() {
        let mut c = GitExportConfig {
            remote_url: Some("  ".into()),
            ..Default::default()
        };
        c.validate().unwrap();
        assert_eq!(c.remote_url, None);
        for b in ["", "-x", "a..b", "a b", "x.lock", "a/"] {
            let mut c = GitExportConfig {
                branch: b.into(),
                ..Default::default()
            };
            assert!(c.validate().is_err(), "{b:?}");
        }
        let mut c = GitExportConfig {
            author_email: "a>b".into(),
            ..Default::default()
        };
        assert!(c.validate().is_err());
    }
}
