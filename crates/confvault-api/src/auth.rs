//! Authentication (sessions, API keys) and authorization (permissions).

use crate::AppState;
use crate::error::{ApiError, ApiResult};
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{Method, header};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use confvault_store::{AuditEntry, Credential, Role};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use utoipa::ToSchema;

pub const SESSION_COOKIE: &str = "confvault_session";
/// Browsers must send this header on state-changing requests made with a
/// session cookie. Cross-site pages cannot set it without a CORS preflight,
/// which Confvault never allows, so this blocks CSRF.
pub const CSRF_HEADER: &str = "x-confvault-csrf";
pub const API_KEY_PREFIX: &str = "cvk_";

/// A permission and whether device-group limits on a role apply to it.
pub struct PermissionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub group_scoped: bool,
}

pub const PERMISSIONS: &[PermissionInfo] = &[
    PermissionInfo {
        name: "devices:read",
        description: "List and view devices",
        group_scoped: true,
    },
    PermissionInfo {
        name: "devices:write",
        description: "Add, edit, import and delete devices",
        group_scoped: true,
    },
    PermissionInfo {
        name: "devices:backup",
        description: "Trigger backups now",
        group_scoped: true,
    },
    PermissionInfo {
        name: "configs:read",
        description: "View stored configs and diffs",
        group_scoped: true,
    },
    PermissionInfo {
        name: "sources:read",
        description: "View inventory sources and sync reports",
        group_scoped: false,
    },
    PermissionInfo {
        name: "sources:write",
        description: "Add, edit, delete and sync inventory sources",
        group_scoped: false,
    },
    PermissionInfo {
        name: "credentials:read",
        description: "List credential sets (never secrets)",
        group_scoped: false,
    },
    PermissionInfo {
        name: "credentials:write",
        description: "Create, change and delete credential sets",
        group_scoped: false,
    },
    PermissionInfo {
        name: "drivers:read",
        description: "List and view drivers",
        group_scoped: false,
    },
    PermissionInfo {
        name: "drivers:write",
        description: "Create, customize and test drivers (the commands sent to every device)",
        group_scoped: false,
    },
    PermissionInfo {
        name: "users:manage",
        description: "Manage users, roles, SSO mappings and all API keys",
        group_scoped: false,
    },
    PermissionInfo {
        name: "changes:review",
        description: "Mark configuration changes reviewed and plan change windows",
        group_scoped: true,
    },
    PermissionInfo {
        name: "settings:write",
        description: "Change system settings: the retention policy (and prune now), device-group concurrency limits, Git export, notification channels, syslog triggers and compliance rules",
        group_scoped: false,
    },
    PermissionInfo {
        name: "metrics:read",
        description: "Scrape fleet-wide Prometheus metrics at /metrics",
        group_scoped: false,
    },
    PermissionInfo {
        name: "audit:read",
        description: "Read the audit log",
        group_scoped: false,
    },
];

pub fn is_permission(p: &str) -> bool {
    PERMISSIONS.iter().any(|i| i.name == p)
}

fn group_scoped(p: &str) -> bool {
    PERMISSIONS.iter().any(|i| i.name == p && i.group_scoped)
}

/// One role's contribution to a principal's rights.
#[derive(Debug, Clone)]
struct Grant {
    perms: BTreeSet<String>,
    /// Empty = all groups.
    groups: Vec<String>,
}

/// The authenticated caller of a request.
#[derive(Debug, Clone)]
pub struct Principal {
    pub user_id: i64,
    pub username: String,
    pub api_key_id: Option<i64>,
    pub ip: Option<String>,
    grants: Vec<Grant>,
}

/// What the caller may do, as returned by `GET /auth/me`.
#[derive(Debug, Serialize, ToSchema)]
pub struct Rights {
    pub permissions: Vec<String>,
    /// For group-scoped permissions: the groups allowed, or `null` for all.
    pub groups: std::collections::BTreeMap<String, Option<Vec<String>>>,
}

impl Principal {
    pub fn from_roles(
        user_id: i64,
        username: String,
        api_key: Option<(i64, Option<Vec<String>>)>,
        roles: &[Role],
    ) -> Self {
        let key_perms = api_key.as_ref().and_then(|(_, p)| p.clone());
        let grants = roles
            .iter()
            .map(|r| Grant {
                perms: r
                    .permissions
                    .iter()
                    .filter(|p| key_perms.as_ref().is_none_or(|k| k.contains(p)))
                    .cloned()
                    .collect(),
                groups: r.device_groups.clone(),
            })
            .collect();
        Principal {
            user_id,
            username,
            api_key_id: api_key.map(|(id, _)| id),
            ip: None,
            grants,
        }
    }

    /// Has `perm` for at least one device group (or globally).
    pub fn has(&self, perm: &str) -> bool {
        self.grants.iter().any(|g| g.perms.contains(perm))
    }

    pub fn require(&self, perm: &str) -> ApiResult<()> {
        if self.has(perm) {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!("missing permission {perm}")))
        }
    }

    /// Groups in which `perm` is granted; `None` = every group.
    pub fn groups_for(&self, perm: &str) -> Option<Vec<String>> {
        if !group_scoped(perm) {
            return if self.has(perm) { None } else { Some(vec![]) };
        }
        let mut groups = BTreeSet::new();
        for g in self.grants.iter().filter(|g| g.perms.contains(perm)) {
            if g.groups.is_empty() {
                return None;
            }
            groups.extend(g.groups.iter().cloned());
        }
        Some(groups.into_iter().collect())
    }

    pub fn can_in_group(&self, perm: &str, group: &str) -> bool {
        self.groups_for(perm)
            .is_none_or(|gs| gs.iter().any(|g| g == group))
    }

    /// Require `perm` for a device in `group`. Devices the caller cannot read
    /// are reported as missing rather than forbidden, so their existence is
    /// not revealed.
    pub fn require_in_group(&self, perm: &str, group: &str, hostname: &str) -> ApiResult<()> {
        if self.can_in_group(perm, group) {
            Ok(())
        } else if self.can_in_group("devices:read", group) {
            Err(ApiError::forbidden(format!(
                "missing permission {perm} for group {group:?}"
            )))
        } else {
            Err(ApiError::not_found(format!(
                "device {hostname:?} not found"
            )))
        }
    }

    pub fn rights(&self) -> Rights {
        let permissions: BTreeSet<String> = self
            .grants
            .iter()
            .flat_map(|g| g.perms.iter().cloned())
            .collect();
        let groups = permissions
            .iter()
            .filter(|p| group_scoped(p))
            .map(|p| (p.clone(), self.groups_for(p)))
            .collect();
        Rights {
            permissions: permissions.into_iter().collect(),
            groups,
        }
    }

    /// An audit entry attributed to this caller.
    pub fn audit(
        &self,
        action: &str,
        target: impl Into<Option<String>>,
        details: Option<serde_json::Value>,
    ) -> AuditEntry {
        AuditEntry {
            actor_user_id: Some(self.user_id),
            actor: match self.api_key_id {
                Some(k) => format!("{} (API key #{k})", self.username),
                None => self.username.clone(),
            },
            actor_type: if self.api_key_id.is_some() {
                "api_key"
            } else {
                "user"
            },
            action: action.into(),
            target: target.into(),
            success: true,
            details,
            ip: self.ip.clone(),
        }
    }
}

pub fn sha256(data: &str) -> Vec<u8> {
    Sha256::digest(data.as_bytes()).to_vec()
}

/// A new random secret token (256 bits, URL-safe).
pub fn random_token() -> String {
    B64URL.encode(rand::random::<[u8; 32]>())
}

/// Client address, honouring `X-Forwarded-For` only behind a trusted proxy.
pub fn client_ip(parts: &Parts, trust_proxy: bool) -> Option<String> {
    if trust_proxy
        && let Some(ip) = parts
            .headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            // The last entry is the one added by our (trusted) proxy;
            // earlier ones come from the client and can be forged.
            .and_then(|v| v.rsplit(',').next())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    {
        return Some(ip);
    }
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string())
}

pub fn session_cookie(state: &AppState, token: String) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE, token))
        .http_only(true)
        .secure(state.cfg.secure_cookies())
        .same_site(SameSite::Lax)
        .path("/")
        .max_age(time_duration(state.cfg.session_ttl))
        .build()
}

pub fn removal_cookie(state: &AppState) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE, ""))
        .http_only(true)
        .secure(state.cfg.secure_cookies())
        .path("/")
        .build()
}

fn time_duration(d: std::time::Duration) -> cookie::time::Duration {
    cookie::time::Duration::seconds(d.as_secs() as i64)
}

impl FromRequestParts<AppState> for Principal {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let ip = client_ip(parts, state.cfg.trust_proxy);
        let bearer = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim);

        let cred: Credential = if let Some(token) = bearer {
            if !token.starts_with(API_KEY_PREFIX) {
                return Err(ApiError::unauthorized());
            }
            let cred = state
                .store
                .api_key_credential(&sha256(token))
                .await?
                .ok_or_else(ApiError::unauthorized)?;
            // A key bound to a client certificate needs that certificate on
            // this connection (verified by TLS against the client CA).
            if let Some(bound) = &cred.client_cert_sha256 {
                let presented = parts
                    .extensions
                    .get::<crate::tls::TlsInfo>()
                    .and_then(|t| t.client_cert_sha256.as_deref());
                if presented != Some(bound.as_str()) {
                    return Err(ApiError::unauthorized_because(
                        "this API key is only accepted with its client certificate",
                    ));
                }
            }
            if let Some(id) = cred.key_id
                && chrono::Utc::now() - cred.last_seen_at > chrono::Duration::seconds(60)
            {
                state.store.touch_api_key(id).await?;
            }
            cred
        } else {
            let jar = CookieJar::from_headers(&parts.headers);
            let token = jar
                .get(SESSION_COOKIE)
                .map(|c| c.value().to_string())
                .ok_or_else(ApiError::unauthorized)?;
            if !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS)
                && !parts.headers.contains_key(CSRF_HEADER)
            {
                return Err(ApiError::forbidden(format!("missing {CSRF_HEADER} header")));
            }
            let hash = sha256(&token);
            let cred = state
                .store
                .session_credential(&hash)
                .await?
                .ok_or_else(ApiError::unauthorized)?;
            if chrono::Utc::now() - cred.last_seen_at > chrono::Duration::seconds(60) {
                state.store.touch_session(&hash).await?;
            }
            cred
        };

        let roles = state.store.user_roles(cred.user_id).await?;
        let key = cred.key_id.map(|id| (id, cred.key_permissions.clone()));
        let mut p = Principal::from_roles(cred.user_id, cred.username, key, &roles);
        p.ip = ip;
        Ok(p)
    }
}

pub mod password {
    use argon2::Argon2;
    use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};

    pub const MIN_LEN: usize = 12;

    pub fn check_policy(pw: &str) -> Result<(), String> {
        if pw.chars().count() < MIN_LEN {
            return Err(format!("password must be at least {MIN_LEN} characters"));
        }
        Ok(())
    }

    /// Argon2id hash in PHC format. CPU-heavy: call from a blocking task.
    pub fn hash(pw: &str) -> String {
        Argon2::default()
            .hash_password(pw.as_bytes())
            .expect("argon2 hashing")
            .to_string()
    }

    pub fn verify(pw: &str, phc: &str) -> bool {
        PasswordHash::new(phc)
            .is_ok_and(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
    }

    /// Verify against a fixed dummy hash, so unknown usernames take as long
    /// as wrong passwords.
    pub fn burn_time(pw: &str) {
        static DUMMY: std::sync::LazyLock<String> =
            std::sync::LazyLock::new(|| hash("dummy-password-for-timing"));
        let _ = verify(pw, &DUMMY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role(perms: &[&str], groups: &[&str]) -> Role {
        Role {
            id: 0,
            name: "r".into(),
            description: String::new(),
            permissions: perms.iter().map(|s| s.to_string()).collect(),
            device_groups: groups.iter().map(|s| s.to_string()).collect(),
            builtin: false,
        }
    }

    #[test]
    fn group_scoping_and_api_key_narrowing() {
        let roles = [
            role(&["devices:read", "devices:backup"], &["branch-a"]),
            role(&["devices:read"], &["branch-b"]),
        ];
        let p = Principal::from_roles(1, "u".into(), None, &roles);
        assert_eq!(
            p.groups_for("devices:read"),
            Some(vec!["branch-a".into(), "branch-b".into()])
        );
        assert!(p.can_in_group("devices:backup", "branch-a"));
        assert!(!p.can_in_group("devices:backup", "branch-b"));
        assert!(
            p.require_in_group("devices:backup", "branch-b", "x")
                .unwrap_err()
                .status
                == 403
        );
        assert!(
            p.require_in_group("devices:read", "core", "x")
                .unwrap_err()
                .status
                == 404
        );

        let k = Principal::from_roles(
            1,
            "u".into(),
            Some((9, Some(vec!["devices:read".into()]))),
            &roles,
        );
        assert!(!k.has("devices:backup"), "key narrowed to devices:read");
        assert!(k.has("devices:read"));

        let admin = Principal::from_roles(
            1,
            "a".into(),
            None,
            &[role(&["devices:read", "users:manage"], &[])],
        );
        assert_eq!(admin.groups_for("devices:read"), None);
        assert!(admin.can_in_group("devices:read", "anything"));
    }

    #[test]
    fn password_hash_roundtrip() {
        let h = password::hash("correct horse battery");
        assert!(h.starts_with("$argon2id$"));
        assert!(password::verify("correct horse battery", &h));
        assert!(!password::verify("wrong", &h));
        assert!(password::check_policy("short").is_err());
    }
}
