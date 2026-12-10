//! `GET /metrics`: fleet-wide figures in the Prometheus text format.
//!
//! Read from the database, so every API replica serves the same numbers.
//! Labels are device groups only, never devices, to keep cardinality low.

use crate::AppState;
use crate::auth::Principal;
use crate::error::ApiResult;
use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
use confvault_store::GroupMetrics;
use std::fmt::Write;

pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Escape a label value (backslash, double quote, newline).
pub fn label(v: &str) -> String {
    v.replace('\\', r"\\")
        .replace('"', r#"\""#)
        .replace('\n', r"\n")
}

/// Write `# HELP` and `# TYPE` lines.
pub fn head(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}

pub async fn handler(State(s): State<AppState>, p: Principal) -> ApiResult<impl IntoResponse> {
    p.require("metrics:read")?;
    let groups = s.store.group_metrics().await?;
    let mut out = String::with_capacity(256 + groups.len() * 600);

    head(
        &mut out,
        "confvault_devices",
        "gauge",
        "Active devices by device group and backup status (ok, failed, never, disabled).",
    );
    for g in &groups {
        let n = label(&g.name);
        for (status, v) in [
            ("ok", g.ok),
            ("failed", g.failed),
            ("never", g.never),
            ("disabled", g.disabled),
        ] {
            let _ = writeln!(
                out,
                "confvault_devices{{group=\"{n}\",status=\"{status}\"}} {v}"
            );
        }
    }
    type Gauge = (&'static str, &'static str, fn(&GroupMetrics) -> Option<f64>);
    let simple: [Gauge; 5] = [
        (
            "confvault_backups_running",
            "Devices being backed up now.",
            |g| Some(g.running as f64),
        ),
        (
            "confvault_backups_due",
            "Enabled devices whose backup is due and not yet picked up by a worker. A number that keeps growing means the workers cannot keep up.",
            |g| Some(g.due as f64),
        ),
        (
            "confvault_oldest_backup_age_seconds",
            "Seconds since the oldest last good backup of an enabled device in the group (never backed up: since it was added). Absent when the group has no enabled device.",
            |g| g.oldest_success_age_s,
        ),
        (
            "confvault_secret_warnings",
            "Devices whose newest backup has lines that look like unmasked secrets.",
            |g| Some(g.secret_warnings as f64),
        ),
        (
            "confvault_config_changes_last_hour",
            "Configuration changes stored in the last hour (first backups of a device not counted).",
            |g| Some(g.changes_1h as f64),
        ),
    ];
    for (name, help, get) in simple {
        head(&mut out, name, "gauge", help);
        for g in &groups {
            if let Some(v) = get(g) {
                let _ = writeln!(out, "{name}{{group=\"{}\"}} {v}", label(&g.name));
            }
        }
    }
    Ok(([(header::CONTENT_TYPE, CONTENT_TYPE)], out))
}

#[cfg(test)]
mod tests {
    #[test]
    fn escapes_labels() {
        assert_eq!(super::label("a\"b\\c\nd"), r#"a\"b\\c\nd"#);
    }
}
