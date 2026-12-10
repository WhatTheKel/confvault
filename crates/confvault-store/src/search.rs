//! Search inside configurations: the newest version of every device.
//!
//! `config_search` holds each device's newest configuration as plain text
//! under a trigram index. PostgreSQL narrows the devices down; the matching
//! lines are then found here, so the results show exactly what matched.

use crate::{Result, Store, StoreError};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

/// Most matching lines returned per device (the count covers all).
const LINES_PER_DEVICE: usize = 20;
/// Longest line returned; longer ones are cut around the first match.
const MAX_LINE: usize = 300;

/// Keeps the background sync to one process at a time.
const SEARCH_LOCK: i64 = 0x636f_6e66_7365_6172;

/// Record `text` as the device's newest version (within its save).
pub(crate) async fn put(
    tx: &mut Transaction<'_, Postgres>,
    device_id: i64,
    seq: i32,
    hash: &[u8],
    text: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO config_search (device_id, seq, blob_hash, created_at, content)
         VALUES ($1, $2, $3, now(), $4)
         ON CONFLICT (device_id) DO UPDATE SET seq = EXCLUDED.seq, blob_hash = EXCLUDED.blob_hash,
            created_at = EXCLUDED.created_at, content = EXCLUDED.content
         WHERE config_search.seq <= EXCLUDED.seq",
    )
    .bind(device_id)
    .bind(seq)
    .bind(hash)
    .bind(searchable(text).as_ref())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// PostgreSQL text cannot hold NUL bytes; device output sometimes does.
fn searchable(text: &str) -> std::borrow::Cow<'_, str> {
    if text.contains('\0') {
        text.replace('\0', "").into()
    } else {
        text.into()
    }
}

#[derive(Debug, Clone)]
pub struct SearchQuery {
    pub text: String,
    /// Treat `text` as a regular expression (case-insensitive, per line).
    pub regex: bool,
    /// Only these groups (`None` = all).
    pub allowed_groups: Option<Vec<String>>,
    pub group: Option<String>,
    /// Most devices returned (1-200).
    pub limit: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SearchPage {
    pub devices: Vec<SearchHit>,
    /// More devices matched than were returned: narrow the search.
    pub more: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SearchHit {
    pub hostname: String,
    pub device_group: String,
    /// The version searched (the device's newest).
    pub seq: i32,
    pub created_at: DateTime<Utc>,
    /// Lines that matched, in all.
    pub match_count: usize,
    /// The first matching lines.
    pub lines: Vec<MatchLine>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MatchLine {
    /// 1-based line number in the version.
    pub line: usize,
    /// The line in pieces; `hit` pieces are what matched.
    pub segments: Vec<Segment>,
}

#[derive(Debug, Serialize, ToSchema, PartialEq, Eq)]
pub struct Segment {
    pub text: String,
    pub hit: bool,
}

/// Finds matches in one line, as byte ranges.
enum Matcher {
    Plain(String),
    Regex(regex::Regex),
}

impl Matcher {
    fn new(q: &SearchQuery) -> Result<Matcher> {
        if q.regex {
            regex::RegexBuilder::new(&q.text)
                .case_insensitive(true)
                .size_limit(1 << 20)
                .build()
                .map(Matcher::Regex)
                .map_err(|e| StoreError::Invalid(format!("invalid regular expression: {e}")))
        } else {
            Ok(Matcher::Plain(q.text.to_lowercase()))
        }
    }

    fn ranges(&self, line: &str) -> Vec<(usize, usize)> {
        match self {
            Matcher::Regex(r) => r
                .find_iter(line)
                .filter(|m| !m.is_empty())
                .map(|m| (m.start(), m.end()))
                .collect(),
            Matcher::Plain(needle) => {
                // Lowercasing can change byte lengths (rarely); compare
                // char by char so ranges stay valid in the original line.
                let chars: Vec<(usize, char)> = line.char_indices().collect();
                let needle: Vec<char> = needle.chars().collect();
                let mut out = vec![];
                let mut i = 0;
                while i + needle.len() <= chars.len() {
                    let hit = needle
                        .iter()
                        .zip(&chars[i..])
                        .all(|(n, (_, c))| c.to_lowercase().eq(n.to_lowercase()));
                    if hit {
                        let end = chars.get(i + needle.len()).map_or(line.len(), |(b, _)| *b);
                        out.push((chars[i].0, end));
                        i += needle.len();
                    } else {
                        i += 1;
                    }
                }
                out
            }
        }
    }
}

/// Split `line` into plain and matching pieces, cut to about `MAX_LINE`
/// characters around the first match.
fn segments(line: &str, ranges: &[(usize, usize)]) -> Vec<Segment> {
    let (mut from, mut to) = (0, line.len());
    if line.chars().count() > MAX_LINE {
        let first = ranges.first().map_or(0, |r| r.0);
        from = line[..first]
            .char_indices()
            .rev()
            .nth(MAX_LINE / 4)
            .map_or(0, |(b, _)| b);
        to = line[from..]
            .char_indices()
            .nth(MAX_LINE)
            .map_or(line.len(), |(b, _)| from + b);
    }
    let mut out: Vec<Segment> = vec![];
    let push = |text: &str, hit: bool, out: &mut Vec<Segment>| {
        if !text.is_empty() {
            out.push(Segment {
                text: text.to_string(),
                hit,
            });
        }
    };
    if from > 0 {
        push("…", false, &mut out);
    }
    let mut at = from;
    for &(s, e) in ranges {
        let (s, e) = (s.max(at), e.min(to));
        if s >= e {
            continue;
        }
        push(&line[at..s], false, &mut out);
        push(&line[s..e], true, &mut out);
        at = e;
    }
    push(&line[at..to], false, &mut out);
    if to < line.len() {
        push("…", false, &mut out);
    }
    out
}

/// The pattern for PostgreSQL, which takes only one leading options group
/// (`(?n)` is added): a leading `(?i)`, `(?m)` or `(?im)` changes nothing
/// here (case is ignored and matching is per line already), so drop it.
fn pg_pattern(pattern: &str) -> &str {
    if let Some(rest) = pattern.strip_prefix("(?")
        && let Some(end) = rest.find(')')
        && end > 0
        && rest[..end].chars().all(|c| c == 'i' || c == 'm')
    {
        return &rest[end + 1..];
    }
    pattern
}

/// `LIKE` pattern matching `text` anywhere.
fn like_pattern(text: &str) -> String {
    let mut p = String::with_capacity(text.len() + 2);
    p.push('%');
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            p.push('\\');
        }
        p.push(c);
    }
    p.push('%');
    p
}

#[derive(sqlx::FromRow)]
struct Candidate {
    hostname: String,
    device_group: String,
    seq: i32,
    created_at: DateTime<Utc>,
    content: String,
}

impl Store {
    /// Devices whose newest configuration matches `q`: the first `limit`
    /// found (not the first by name), sorted by hostname.
    pub async fn search_configs(&self, q: &SearchQuery) -> Result<SearchPage> {
        let text = q.text.trim();
        if text.contains('\n') {
            return Err(StoreError::Invalid("search for one line at a time".into()));
        }
        if !q.regex && text.chars().count() < 3 {
            return Err(StoreError::Invalid(
                "type at least 3 characters to search".into(),
            ));
        }
        let q = SearchQuery {
            text: text.to_string(),
            ..q.clone()
        };
        let matcher = Matcher::new(&q)?;
        let limit = q.limit.clamp(1, 200);
        let (cond, pattern) = if q.regex {
            // (?n): ^ and $ match at line breaks, like the per-line match here.
            ("s.content ~* $1", format!("(?n){}", pg_pattern(&q.text)))
        } else {
            ("s.content ILIKE $1", like_pattern(&q.text))
        };

        let mut tx = self.pool.begin().await?;
        // A search must not tie up the database, whatever is typed.
        sqlx::query("SET LOCAL statement_timeout = '15s'")
            .execute(&mut *tx)
            .await?;
        let sql = format!(
            "SELECT d.hostname, d.device_group, s.seq, s.created_at, s.content
             FROM config_search s JOIN devices d ON d.id = s.device_id
             WHERE {cond} AND d.retired_at IS NULL
               AND ($2::text[] IS NULL OR d.device_group = ANY($2))
               AND ($3::text IS NULL OR d.device_group = $3)
             LIMIT $4"
        );
        let rows: Vec<Candidate> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(&pattern)
            .bind(&q.allowed_groups)
            .bind(&q.group)
            .bind(limit + 1)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| match &e {
                sqlx::Error::Database(d) if d.code().as_deref() == Some("57014") => {
                    StoreError::Invalid("the search took too long; make it more specific".into())
                }
                // Valid for Rust but not for PostgreSQL's regex dialect.
                sqlx::Error::Database(d) if d.code().as_deref() == Some("2201B") => {
                    StoreError::Invalid(format!("invalid regular expression: {}", d.message()))
                }
                _ => e.into(),
            })?;
        tx.commit().await?;

        // No ORDER BY above: sorting would make PostgreSQL read every match
        // before keeping a page (seconds for a common term at 50,000
        // devices); unsorted it stops at the page. The page is sorted here.
        let more = rows.len() as i64 > limit;
        let mut rows = rows;
        rows.truncate(limit as usize);
        rows.sort_by(|a, b| a.hostname.cmp(&b.hostname));
        let devices = rows
            .into_iter()
            .filter_map(|r| {
                let mut lines = vec![];
                let mut count = 0;
                for (i, line) in r.content.lines().enumerate() {
                    let ranges = matcher.ranges(line);
                    if ranges.is_empty() {
                        continue;
                    }
                    count += 1;
                    if lines.len() < LINES_PER_DEVICE {
                        lines.push(MatchLine {
                            line: i + 1,
                            segments: segments(line, &ranges),
                        });
                    }
                }
                (count > 0).then_some(SearchHit {
                    hostname: r.hostname,
                    device_group: r.device_group,
                    seq: r.seq,
                    created_at: r.created_at,
                    match_count: count,
                    lines,
                })
            })
            .collect();
        Ok(SearchPage { devices, more })
    }

    /// Sync every device (see [`Store::sync_search`]) unless another
    /// process is already doing it (`None`).
    pub async fn sync_search_all(&self) -> Result<Option<usize>> {
        let Some(_lock) = self.try_session_lock(SEARCH_LOCK).await? else {
            return Ok(None);
        };
        self.sync_search().await.map(Some)
    }

    /// Bring every device's search text in step with its newest version
    /// (first fill, history clean-up), in one pass by device id. Returns how
    /// many changed. A stored version that cannot be read is logged and
    /// skipped, so it cannot hold up the others.
    pub async fn sync_search(&self) -> Result<usize> {
        const PAGE: i64 = 500;
        #[derive(sqlx::FromRow)]
        struct Stale {
            id: i64,
            seq: i32,
            blob_hash: Vec<u8>,
            created_at: DateTime<Utc>,
            content: Vec<u8>,
        }
        let (mut after, mut changed) = (0i64, 0);
        loop {
            let last: Option<i64> = sqlx::query_scalar(
                "SELECT max(id) FROM (SELECT id FROM devices WHERE id > $1 ORDER BY id LIMIT $2) p",
            )
            .bind(after)
            .bind(PAGE)
            .fetch_one(&self.pool)
            .await?;
            let Some(last) = last else {
                return Ok(changed);
            };
            let stale: Vec<Stale> = sqlx::query_as(
                "SELECT d.id, v.seq, v.blob_hash, v.created_at, b.content
                 FROM devices d
                 CROSS JOIN LATERAL (
                    SELECT seq, blob_hash, created_at FROM config_versions
                    WHERE device_id = d.id ORDER BY seq DESC LIMIT 1) v
                 JOIN config_blobs b ON b.hash = v.blob_hash
                 LEFT JOIN config_search s ON s.device_id = d.id
                 WHERE d.id > $1 AND d.id <= $2
                   AND (s.blob_hash IS DISTINCT FROM v.blob_hash OR s.seq IS DISTINCT FROM v.seq)",
            )
            .bind(after)
            .bind(last)
            .fetch_all(&self.pool)
            .await?;
            for r in stale {
                let text = match crate::versions::decompress(&r.content) {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::warn!(
                            device_id = r.id,
                            seq = r.seq,
                            "config search: cannot read the stored version: {e}"
                        );
                        continue;
                    }
                };
                // A backup saved meanwhile wins: never go back to an older version.
                sqlx::query(
                    "INSERT INTO config_search (device_id, seq, blob_hash, created_at, content)
                     VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT (device_id) DO UPDATE SET seq = EXCLUDED.seq,
                        blob_hash = EXCLUDED.blob_hash, created_at = EXCLUDED.created_at,
                        content = EXCLUDED.content
                     WHERE config_search.seq <= EXCLUDED.seq",
                )
                .bind(r.id)
                .bind(r.seq)
                .bind(&r.blob_hash)
                .bind(r.created_at)
                .bind(searchable(&text).as_ref())
                .execute(&self.pool)
                .await?;
                changed += 1;
            }
            after = last;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(line: &str, q: &str, regex: bool) -> Vec<(String, bool)> {
        let m = Matcher::new(&SearchQuery {
            text: q.into(),
            regex,
            allowed_groups: None,
            group: None,
            limit: 10,
        })
        .unwrap();
        segments(line, &m.ranges(line))
            .into_iter()
            .map(|s| (s.text, s.hit))
            .collect()
    }

    #[test]
    fn plain_matches_ignore_case_and_split_the_line() {
        assert_eq!(
            seg("ntp server 10.1.1.1 prefer NTP", "ntp", false),
            vec![
                ("ntp".into(), true),
                (" server 10.1.1.1 prefer ".into(), false),
                ("NTP".into(), true)
            ]
        );
        // Characters whose lowercase has another byte length.
        assert_eq!(
            seg("İSTANBUL site", "site", false),
            vec![("İSTANBUL ".into(), false), ("site".into(), true)]
        );
    }

    #[test]
    fn regex_and_long_lines() {
        assert_eq!(
            seg("interface Vlan100", r"vlan\d+", true),
            vec![("interface ".into(), false), ("Vlan100".into(), true)]
        );
        let long = format!("{}needle{}", "a".repeat(1000), "b".repeat(1000));
        let s = seg(&long, "needle", false);
        assert_eq!(s.first().unwrap().0, "…");
        assert_eq!(s.last().unwrap().0, "…");
        assert!(s.iter().any(|(t, hit)| *hit && t == "needle"));
        assert!(s.iter().map(|(t, _)| t.chars().count()).sum::<usize>() <= MAX_LINE + 2);
    }

    #[test]
    fn redundant_leading_flags_are_dropped_for_postgres() {
        assert_eq!(pg_pattern("(?i)^ntp"), "^ntp");
        assert_eq!(pg_pattern("(?mi)x"), "x");
        assert_eq!(
            pg_pattern("(?s)x"),
            "(?s)x",
            "other flags are left for PostgreSQL to judge"
        );
        assert_eq!(pg_pattern("(?:a|b)"), "(?:a|b)");
        assert_eq!(pg_pattern("(?)x"), "(?)x");
    }

    #[test]
    fn like_wildcards_are_literal() {
        assert_eq!(like_pattern(r"50%_a\b"), r"%50\%\_a\\b%");
    }
}
