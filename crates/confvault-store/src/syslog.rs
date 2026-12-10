//! Backups triggered by syslog messages that report a configuration change.

use crate::{Result, Store, StoreError};
use serde::{Deserialize, Serialize};

const KEY: &str = "syslog_triggers";

/// Which syslog messages mean "the configuration changed", and how soon to
/// back up after one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SyslogTriggers {
    /// Regular expressions; a message matching any of them triggers a
    /// backup of the device that sent it.
    pub patterns: Vec<String>,
    /// Wait this long after a message, so that a burst of changes gives
    /// one backup.
    #[serde(default = "default_delay")]
    pub delay_secs: i32,
    /// At most one triggered backup per device in this time (syslog over
    /// UDP is easy to fake).
    #[serde(default = "default_gap")]
    pub min_gap_secs: i32,
}

fn default_delay() -> i32 {
    30
}

fn default_gap() -> i32 {
    300
}

impl Default for SyslogTriggers {
    fn default() -> Self {
        Self {
            patterns: vec![
                // Cisco IOS, IOS XE; Arista EOS.
                r"%SYS-5-CONFIG_I\b".into(),
                // Cisco NX-OS.
                r"VSHD_SYSLOG_CONFIG_I\b".into(),
                // Cisco IOS XR.
                r"%MGBL-CONFIG-6-DB_COMMIT\b".into(),
                // Juniper Junos.
                r"\bUI_COMMIT_COMPLETED\b".into(),
                // MikroTik RouterOS: "... changed by admin".
                r"\b(?:changed|added|removed) by \S+".into(),
            ],
            delay_secs: default_delay(),
            min_gap_secs: default_gap(),
        }
    }
}

impl SyslogTriggers {
    pub fn validate(&self) -> std::result::Result<regex::RegexSet, String> {
        if self.patterns.len() > 100 {
            return Err("at most 100 patterns".into());
        }
        if let Some(p) = self
            .patterns
            .iter()
            .find(|p| p.trim().is_empty() || p.len() > 500)
        {
            return Err(format!(
                "pattern {p:?} is empty or longer than 500 characters"
            ));
        }
        if !(0..=3600).contains(&self.delay_secs) {
            return Err("delay_secs must be between 0 and 3600".into());
        }
        if !(0..=86_400).contains(&self.min_gap_secs) {
            return Err("min_gap_secs must be between 0 and 86400".into());
        }
        regex::RegexSetBuilder::new(&self.patterns)
            .size_limit(16 << 20)
            .build()
            .map_err(|e| format!("invalid pattern: {e}"))
    }
}

impl Store {
    pub async fn syslog_triggers(&self) -> Result<SyslogTriggers> {
        Ok(self.setting(KEY).await?.unwrap_or_default())
    }

    pub async fn set_syslog_triggers(&self, t: &SyslogTriggers, by: Option<&str>) -> Result<()> {
        t.validate().map_err(StoreError::Invalid)?;
        self.put_setting(KEY, t, by).await
    }

    /// A change was reported by `address` (the sender), whose message named
    /// `hostname`: back the device up after the delay, unless it had a
    /// backup attempt within the minimum gap (then at the end of the gap).
    /// A device being backed up runs again when that backup is done.
    /// The address decides when a device has it as its host; the hostname
    /// (full, or the first label of a device's full name) only otherwise.
    /// Returns the devices scheduled.
    pub async fn trigger_from_syslog(
        &self,
        address: &str,
        hostname: Option<&str>,
        t: &SyslogTriggers,
    ) -> Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "UPDATE devices SET
                next_run_at = CASE WHEN lease_until > now() THEN next_run_at
                    ELSE LEAST(next_run_at, GREATEST(
                        now() + make_interval(secs => $3),
                        COALESCE(last_attempt_at, '-infinity') + make_interval(secs => $4)))
                    END,
                -- Being backed up now: that backup may have read the
                -- configuration before the change. Run again once it is
                -- done, after the gap (counted from now).
                run_again_at = CASE WHEN lease_until > now()
                    THEN LEAST(COALESCE(run_again_at, 'infinity'),
                               now() + make_interval(secs => GREATEST($3, $4)))
                    ELSE run_again_at END
             WHERE enabled AND retired_at IS NULL
               AND (host = $1 OR (
                    $2::text IS NOT NULL
                    AND NOT EXISTS (SELECT 1 FROM devices WHERE host = $1)
                    AND (lower(hostname) = lower($2)
                         OR (strpos($2, '.') = 0 AND split_part(lower(hostname), '.', 1) = lower($2)))))
             RETURNING hostname",
        )
        .bind(address)
        .bind(hostname)
        .bind(f64::from(t.delay_secs))
        .bind(f64::from(t.min_gap_secs))
        .fetch_all(&self.pool)
        .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_change_messages_only() {
        let set = SyslogTriggers::default().validate().unwrap();
        for (msg, hit) in [
            (
                "<189>34: *Mar  1 10:00:00: %SYS-5-CONFIG_I: Configured from console by admin on vty0",
                true,
            ),
            (
                "<189>Mar  1 10:00:00 sw1 Ebra: %SYS-5-CONFIG_I: Configured from console by admin",
                true,
            ),
            (
                "<189>2024 Mar 1 10:00:00 n9k %VSHD-5-VSHD_SYSLOG_CONFIG_I: Configured from vty by admin",
                true,
            ),
            (
                "<189>RP/0/RSP0/CPU0:Mar 1 10:00:00 : config[65811]: %MGBL-CONFIG-6-DB_COMMIT : Configuration committed by user 'admin'",
                true,
            ),
            (
                "<189>Mar  1 10:00:00 mx1 mgd[123]: UI_COMMIT_COMPLETED: commit complete",
                true,
            ),
            (
                "<30>Mar  1 10:00:00 rb1 system,info address added by admin",
                true,
            ),
            (
                "<189>34: %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to up",
                false,
            ),
            (
                "<189>Mar  1 10:00:00 mx1 mgd[123]: UI_COMMIT: User 'admin' requested 'commit'",
                false,
            ),
            ("<189>%SYS-5-CONFIG_E: Enter configuration mode", false),
        ] {
            assert_eq!(set.is_match(msg), hit, "{msg}");
        }
        let bad = SyslogTriggers {
            patterns: vec!["(".into()],
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }
}
