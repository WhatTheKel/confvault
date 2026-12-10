//! Compliance rules: patterns a device's newest configuration must, or must
//! not, contain. Workers check devices in the background (see
//! [`Store::sync_compliance_all`]).

use crate::{Result, Store, StoreError};
use chrono::{DateTime, Utc};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

const LOCK_ID: i64 = 0x636f_6e66_636f_6d70;
const MAX_RULES: i64 = 500;
const MAX_PATTERN: usize = 2_000;
/// Longest stored matching line.
const MAX_LINE: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// Passes when some line matches.
    MustContain,
    /// Fails when some line matches.
    MustNotContain,
}

impl RuleKind {
    fn as_str(self) -> &'static str {
        match self {
            RuleKind::MustContain => "must_contain",
            RuleKind::MustNotContain => "must_not_contain",
        }
    }

    fn parse(s: &str) -> Result<RuleKind> {
        match s {
            "must_contain" => Ok(RuleKind::MustContain),
            "must_not_contain" => Ok(RuleKind::MustNotContain),
            other => Err(StoreError::Corrupt(format!(
                "compliance rule kind {other:?}"
            ))),
        }
    }
}

/// A rule, with how many devices it is checked on now.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ComplianceRule {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub kind: RuleKind,
    /// A regular expression, matched against each line (`^` and `$` are
    /// line ends; add `(?i)` to ignore case).
    pub pattern: String,
    /// `null` = every group.
    pub groups: Option<Vec<String>>,
    pub enabled: bool,
    pub updated_at: DateTime<Utc>,
    pub updated_by: Option<String>,
    /// Devices failing it (in the caller's groups).
    pub failing: i64,
    /// Devices passing it (in the caller's groups).
    pub passing: i64,
}

#[derive(Debug, Clone, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub kind: RuleKind,
    pub pattern: String,
    #[serde(default)]
    pub groups: Option<Vec<String>>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

/// A device's result for one rule.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema, sqlx::FromRow)]
pub struct ComplianceResult {
    pub hostname: String,
    pub device_group: String,
    pub rule_id: i64,
    pub rule_name: String,
    pub passed: bool,
    /// The version checked.
    pub seq: i32,
    /// The first matching line, if any (for a failing "must not contain"
    /// rule, the offending line), and its number.
    pub line_no: Option<i32>,
    pub line: Option<String>,
    /// Since when it has been passing or failing.
    pub since: DateTime<Utc>,
}

/// Compile a rule's pattern the way checks use it.
pub fn compile(pattern: &str) -> std::result::Result<Regex, String> {
    if pattern.trim().is_empty() {
        return Err("the pattern is empty".into());
    }
    if pattern.len() > MAX_PATTERN {
        return Err(format!(
            "the pattern is longer than {MAX_PATTERN} characters"
        ));
    }
    RegexBuilder::new(pattern)
        .multi_line(true)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| format!("invalid regular expression: {e}"))
}

/// Check `text` against a rule: passed, and the first matching line.
pub fn check(kind: RuleKind, re: &Regex, text: &str) -> (bool, Option<(i32, String)>) {
    let found = re.find(text).map(|m| {
        let start = text[..m.start()].rfind('\n').map_or(0, |i| i + 1);
        let end = text[m.start()..]
            .find('\n')
            .map_or(text.len(), |i| m.start() + i);
        let line_no = text[..start].matches('\n').count() as i32 + 1;
        let line: String = text[start..end].trim_end().chars().take(MAX_LINE).collect();
        (line_no, line)
    });
    let passed = match kind {
        RuleKind::MustContain => found.is_some(),
        RuleKind::MustNotContain => found.is_none(),
    };
    (passed, found)
}

fn validate(r: &RuleInput) -> Result<(String, Option<Vec<String>>)> {
    let name = r.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(StoreError::Invalid(
            "a name of 1 to 100 characters is required".into(),
        ));
    }
    if r.description.chars().count() > 1000 {
        return Err(StoreError::Invalid(
            "the description can be at most 1000 characters".into(),
        ));
    }
    compile(&r.pattern).map_err(StoreError::Invalid)?;
    let groups = r
        .groups
        .as_ref()
        .map(|g| {
            g.iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|g| !g.is_empty());
    Ok((name.to_string(), groups))
}

#[derive(sqlx::FromRow)]
struct RuleRow {
    id: i64,
    name: String,
    description: String,
    kind: String,
    pattern: String,
    groups: Option<Vec<String>>,
    enabled: bool,
    updated_at: DateTime<Utc>,
    updated_by: Option<String>,
    failing: i64,
    passing: i64,
}

impl TryFrom<RuleRow> for ComplianceRule {
    type Error = StoreError;
    fn try_from(r: RuleRow) -> Result<Self> {
        Ok(ComplianceRule {
            id: r.id,
            name: r.name,
            description: r.description,
            kind: RuleKind::parse(&r.kind)?,
            pattern: r.pattern,
            groups: r.groups,
            enabled: r.enabled,
            updated_at: r.updated_at,
            updated_by: r.updated_by,
            failing: r.failing,
            passing: r.passing,
        })
    }
}

impl Store {
    /// Every rule, by name, with result counts in `groups` (`None` = all).
    pub async fn compliance_rules(&self, groups: Option<&[String]>) -> Result<Vec<ComplianceRule>> {
        let rows: Vec<RuleRow> = sqlx::query_as(
            "SELECT r.id, r.name, r.description, r.kind, r.pattern, r.groups, r.enabled,
                    r.updated_at, r.updated_by,
                    count(*) FILTER (WHERE NOT c.passed) AS failing,
                    count(*) FILTER (WHERE c.passed) AS passing
             FROM compliance_rules r
             LEFT JOIN (compliance_results c JOIN devices d ON d.id = c.device_id
                        AND d.retired_at IS NULL
                        AND ($1::text[] IS NULL OR d.device_group = ANY($1)))
                ON c.rule_id = r.id
             GROUP BY r.id ORDER BY lower(r.name)",
        )
        .bind(groups)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    pub async fn compliance_rule(&self, id: i64) -> Result<ComplianceRule> {
        self.compliance_rules(None)
            .await?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| StoreError::NotFound(format!("compliance rule {id}")))
    }

    /// Create a rule (`id` = `None`) or replace one.
    pub async fn save_compliance_rule(
        &self,
        id: Option<i64>,
        r: &RuleInput,
        by: &str,
    ) -> Result<i64> {
        let (name, groups) = validate(r)?;
        let mut tx = self.pool.begin().await?;
        // Serializes rule changes, and moves the revision with each one.
        sqlx::query("UPDATE compliance_state SET rev = rev + 1")
            .execute(&mut *tx)
            .await?;
        let name_taken = |e: sqlx::Error| match &e {
            sqlx::Error::Database(d) if d.constraint() == Some("compliance_rules_name_key") => {
                StoreError::Conflict(format!("a rule named {name:?} already exists"))
            }
            _ => e.into(),
        };
        let saved: i64 = match id {
            None => {
                let n: i64 = sqlx::query_scalar("SELECT count(*) FROM compliance_rules")
                    .fetch_one(&mut *tx)
                    .await?;
                if n >= MAX_RULES {
                    return Err(StoreError::Invalid(format!("at most {MAX_RULES} rules")));
                }
                sqlx::query_scalar(
                    "INSERT INTO compliance_rules (name, description, kind, pattern, groups, enabled, updated_by)
                     VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
                )
                .bind(&name)
                .bind(r.description.trim())
                .bind(r.kind.as_str())
                .bind(&r.pattern)
                .bind(&groups)
                .bind(r.enabled)
                .bind(by)
                .fetch_one(&mut *tx)
                .await
                .map_err(name_taken)?
            }
            Some(id) => sqlx::query_scalar(
                "UPDATE compliance_rules SET name = $2, description = $3, kind = $4, pattern = $5,
                    groups = $6, enabled = $7, updated_by = $8, updated_at = now()
                 WHERE id = $1 RETURNING id",
            )
            .bind(id)
            .bind(&name)
            .bind(r.description.trim())
            .bind(r.kind.as_str())
            .bind(&r.pattern)
            .bind(&groups)
            .bind(r.enabled)
            .bind(by)
            .fetch_optional(&mut *tx)
            .await
            .map_err(name_taken)?
            .ok_or_else(|| StoreError::NotFound(format!("compliance rule {id}")))?,
        };
        if let Some(id) = id {
            // An edited rule starts over: its old results no longer apply.
            sqlx::query("DELETE FROM compliance_results WHERE rule_id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(saved)
    }

    pub async fn delete_compliance_rule(&self, id: i64) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE compliance_state SET rev = rev + 1")
            .execute(&mut *tx)
            .await?;
        let n = sqlx::query("DELETE FROM compliance_rules WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound(format!("compliance rule {id}")));
        }
        tx.commit().await?;
        Ok(())
    }

    /// Results, failing first: of one rule, or of one device, in `groups`.
    pub async fn compliance_results(
        &self,
        rule_id: Option<i64>,
        hostname: Option<&str>,
        groups: Option<&[String]>,
        failing_only: bool,
        limit: i64,
    ) -> Result<Vec<ComplianceResult>> {
        Ok(sqlx::query_as(
            "SELECT d.hostname, d.device_group, r.id AS rule_id, r.name AS rule_name, c.passed,
                    c.seq, c.line_no, c.line, c.since
             FROM compliance_results c
             JOIN devices d ON d.id = c.device_id AND d.retired_at IS NULL
             JOIN compliance_rules r ON r.id = c.rule_id
             WHERE ($1::bigint IS NULL OR c.rule_id = $1)
               AND ($2::text IS NULL OR d.hostname = $2)
               AND ($3::text[] IS NULL OR d.device_group = ANY($3))
               AND (NOT $4 OR NOT c.passed)
             ORDER BY c.passed, c.since DESC, d.hostname, lower(r.name)
             LIMIT $5",
        )
        .bind(rule_id)
        .bind(hostname)
        .bind(groups)
        .bind(failing_only)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Devices failing at least one rule, in `groups`.
    pub async fn noncompliant_devices(&self, groups: Option<&[String]>) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(DISTINCT c.device_id) FROM compliance_results c
             JOIN devices d ON d.id = c.device_id AND d.retired_at IS NULL
             WHERE NOT c.passed AND ($1::text[] IS NULL OR d.device_group = ANY($1))",
        )
        .bind(groups)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Check devices unless another process is doing it (`None`).
    pub async fn sync_compliance_all(&self) -> Result<Option<usize>> {
        let Some(_lock) = self.try_session_lock(LOCK_ID).await? else {
            return Ok(None);
        };
        self.sync_compliance().await.map(Some)
    }

    /// Check every device whose newest version, group or rules changed
    /// since its last check, in one pass by device id. Returns how many were
    /// checked. A device that starts failing a rule it passed raises a
    /// `compliance_failed` notification.
    pub async fn sync_compliance(&self) -> Result<usize> {
        const PAGE: i64 = 500;
        #[derive(sqlx::FromRow)]
        struct Rule {
            rev: i64,
            id: Option<i64>,
            name: Option<String>,
            kind: Option<String>,
            pattern: Option<String>,
            groups: Option<Vec<String>>,
        }
        // One statement: the rules and their revision are from one moment.
        let rows: Vec<Rule> = sqlx::query_as(
            "SELECT s.rev, r.id, r.name, r.kind, r.pattern, r.groups
             FROM compliance_state s
             LEFT JOIN compliance_rules r ON r.enabled",
        )
        .fetch_all(&self.pool)
        .await?;
        let rev = rows.first().map_or(0, |r| r.rev);
        let mut rules = Vec::new();
        for r in rows {
            let (Some(id), Some(name), Some(kind), Some(pattern)) =
                (r.id, r.name, r.kind, r.pattern)
            else {
                continue;
            };
            match compile(&pattern) {
                Ok(re) => rules.push((id, name, RuleKind::parse(&kind)?, re, r.groups)),
                // Saved rules are checked when saved; this would take a
                // newer regex engine refusing an old pattern.
                Err(e) => tracing::warn!(rule = %name, "compliance rule skipped: {e}"),
            }
        }

        if rules.is_empty() {
            // Nothing to check against: only clear what is left.
            sqlx::query("DELETE FROM compliance_results")
                .execute(&self.pool)
                .await?;
            return Ok(0);
        }

        #[derive(sqlx::FromRow)]
        struct Stale {
            id: i64,
            hostname: String,
            device_group: String,
            seq: i32,
            content: Vec<u8>,
        }
        let (mut after, mut checked) = (0i64, 0usize);
        loop {
            let last: Option<i64> = sqlx::query_scalar(
                "SELECT max(id) FROM (SELECT id FROM devices WHERE id > $1 ORDER BY id LIMIT $2) p",
            )
            .bind(after)
            .bind(PAGE)
            .fetch_one(&self.pool)
            .await?;
            let Some(last) = last else {
                return Ok(checked);
            };
            let stale: Vec<Stale> = sqlx::query_as(
                "SELECT d.id, d.hostname, d.device_group, v.seq, b.content
                 FROM devices d
                 CROSS JOIN LATERAL (
                    SELECT seq, blob_hash FROM config_versions
                    WHERE device_id = d.id ORDER BY seq DESC LIMIT 1) v
                 JOIN config_blobs b ON b.hash = v.blob_hash
                 WHERE d.id > $1 AND d.id <= $2 AND d.retired_at IS NULL
                   AND (d.compliance_seq IS DISTINCT FROM v.seq
                        OR d.compliance_rev IS DISTINCT FROM $3
                        OR d.compliance_group IS DISTINCT FROM d.device_group)",
            )
            .bind(after)
            .bind(last)
            .bind(rev)
            .fetch_all(&self.pool)
            .await?;
            for d in stale {
                let text = match crate::versions::decompress(&d.content) {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::warn!(device = %d.hostname, seq = d.seq,
                            "compliance: cannot read the stored version: {e}");
                        continue;
                    }
                };
                let mut tx = self.pool.begin().await?;
                // Whether each rule passed before (missing: first check).
                let before: std::collections::HashMap<i64, bool> = sqlx::query_as::<_, (i64, bool)>(
                    "SELECT rule_id, passed FROM compliance_results WHERE device_id = $1 FOR UPDATE",
                )
                .bind(d.id)
                .fetch_all(&mut *tx)
                .await?
                .into_iter()
                .collect();
                let (mut ids, mut passes, mut line_nos, mut lines) =
                    (Vec::new(), Vec::new(), Vec::new(), Vec::new());
                for (id, name, kind, re, groups) in &rules {
                    if groups
                        .as_ref()
                        .is_some_and(|g| !g.contains(&d.device_group))
                    {
                        continue;
                    }
                    let (passed, found) = check(*kind, re, &text);
                    let (line_no, line) = found.unzip();
                    if !passed && before.get(id) == Some(&true) {
                        let detail = match &line {
                            Some(l) => format!("{name}: {l}"),
                            None => format!("{name}: no matching line"),
                        };
                        crate::notify::emit(
                            &mut tx,
                            crate::notify::Emit {
                                kind: "compliance_failed",
                                hostname: &d.hostname,
                                group: &d.device_group,
                                seq: Some(d.seq),
                                error: Some(&detail),
                                ..Default::default()
                            },
                        )
                        .await?;
                    }
                    ids.push(*id);
                    passes.push(passed);
                    line_nos.push(line_no);
                    lines.push(line);
                }
                sqlx::query(
                    "INSERT INTO compliance_results (device_id, rule_id, passed, seq, line_no, line)
                     SELECT $1, r.id, r.passed, $2, r.line_no, r.line
                     FROM unnest($3::bigint[], $4::bool[], $5::int[], $6::text[])
                          AS r(id, passed, line_no, line)
                     -- A rule deleted during this pass is skipped.
                     JOIN compliance_rules cr ON cr.id = r.id
                     ON CONFLICT (device_id, rule_id) DO UPDATE SET passed = EXCLUDED.passed,
                        seq = EXCLUDED.seq, line_no = EXCLUDED.line_no, line = EXCLUDED.line,
                        checked_at = now(),
                        since = CASE WHEN compliance_results.passed = EXCLUDED.passed
                                     THEN compliance_results.since ELSE now() END",
                )
                .bind(d.id)
                .bind(d.seq)
                .bind(&ids)
                .bind(&passes)
                .bind(&line_nos)
                .bind(&lines)
                .execute(&mut *tx)
                .await?;
                // Rules that no longer apply (disabled, other group).
                sqlx::query(
                    "DELETE FROM compliance_results WHERE device_id = $1 AND rule_id <> ALL($2)",
                )
                .bind(d.id)
                .bind(&ids)
                .execute(&mut *tx)
                .await?;
                sqlx::query(
                    "UPDATE devices SET compliance_seq = $2, compliance_rev = $3, compliance_group = $4
                     WHERE id = $1",
                )
                .bind(d.id)
                .bind(d.seq)
                .bind(rev)
                .bind(&d.device_group)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                checked += 1;
            }
            after = last;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_lines() {
        let cfg = "hostname r1\nip http server\naaa new-model\n";
        let re = compile("^ip http server").unwrap();
        assert_eq!(
            check(RuleKind::MustNotContain, &re, cfg),
            (false, Some((2, "ip http server".into())))
        );
        let re = compile("^aaa new-model$").unwrap();
        assert_eq!(
            check(RuleKind::MustContain, &re, cfg),
            (true, Some((3, "aaa new-model".into())))
        );
        let re = compile("(?i)^NTP SERVER").unwrap();
        assert_eq!(check(RuleKind::MustContain, &re, cfg), (false, None));
        assert!(compile("(").is_err());
        assert!(compile(" ").is_err());
    }
}
