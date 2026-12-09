//! Hiding secrets in snapshots, beyond each driver's own rules.
//!
//! - [`safety_net`] hides the value after secret-like keywords on lines the
//!   driver left alone, whatever the vendor.
//! - [`find_unmasked`] reports lines that still look like they hold a secret
//!   (line numbers and a reason only, never the value).
//! - [`mask`] applies a driver's secret rules and the safety net: used for
//!   new backups and when re-applying the rules to stored history.

use crate::driver::Driver;
use regex::Regex;
use std::sync::LazyLock;

/// What hidden values are replaced with.
pub const REMOVED: &str = "<removed>";

/// Words whose next value is a secret, also as the end of a longer word
/// (`encrypted-password`, `bind-password`) or before `=` (`password=...`).
static KEYWORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^[a-z0-9_-]*(?:password|passwd|secret|passphrase|pre-shared-key|psk|psksecret|shared-key|key-string|authentication-key|auth-key)$",
    )
    .unwrap()
});

/// Tokens between a keyword and its value: an encryption type or format.
const TYPE_WORDS: &[&str] = &[
    "encrypted",
    "cipher",
    "irreversible-cipher",
    "enc",
    "ciphertext",
    "plaintext",
    "simple",
    "clear",
    "hidden",
    "hash",
    "sha1",
    "sha256",
    "sha512",
    "md5",
    "ascii",
    "hex",
];

/// Tokens after a keyword that are not a value: settings about passwords
/// ("password aging 90", "no password strength-check") and plain words of
/// banner text ("your password is personal").
const NOT_A_VALUE: &[&str] = &[
    "{",
    "}",
    "[",
    "]",
    "=",
    "encryption",
    "required",
    "prompt",
    "policy",
    "min-length",
    "minimum-length",
    "max-length",
    "maximum-length",
    "length",
    "none",
    "disable",
    "disabled",
    "enable",
    "enabled",
    "aaa",
    "recovery",
    "change",
    "expire",
    "expiry",
    "expiration",
    "history",
    "lifetime",
    "aging",
    "strength",
    "strength-check",
    "complexity",
    "configuration-control",
    "manager",
    "operator",
    "user-name",
    "level",
    "privilege",
    "all",
    "retry",
    "retries",
    "lockout",
    "reuse",
    "attempts",
    "minimum",
    "maximum",
    "is",
    "are",
    "was",
    "will",
    "must",
    "may",
    "and",
    "or",
    "the",
    "a",
    "an",
    "to",
    "for",
    "of",
    "with",
];

/// Hide the value after secret-like keywords, on lines the driver did not
/// already mask.
pub fn safety_net(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let (body, end) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        // "no password strength-check": a negated command holds no secret.
        if body.contains(REMOVED) || is_section_header(body) || body.trim_start().starts_with("no ")
        {
            out.push_str(line);
            continue;
        }
        out.push_str(&mask_line(body));
        out.push_str(end);
    }
    out
}

/// "! ==== show running-config ====", inserted between commands.
fn is_section_header(line: &str) -> bool {
    let t = line.trim();
    t.ends_with(" ====") && t.contains("==== ")
}

/// A line split into tokens, keeping the whitespace between them.
fn tokens(line: &str) -> Vec<(usize, usize)> {
    let b = line.as_bytes();
    let mut v = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let start = i;
        if b[i] == b'"' {
            // A quoted value may contain spaces.
            i += 1;
            while i < b.len() && b[i] != b'"' {
                i += 1;
            }
            i = (i + 1).min(b.len());
        }
        while i < b.len() && !b[i].is_ascii_whitespace() {
            i += 1;
        }
        v.push((start, i));
    }
    v
}

fn is_keyword(tok: &str) -> bool {
    let t = tok.trim_matches('"').to_ascii_lowercase();
    KEYWORD.is_match(&t)
}

/// Where the secret value is in `line`, as byte ranges.
fn secret_values(line: &str) -> Vec<(usize, usize)> {
    let toks = tokens(line);
    let mut found = Vec::new();
    // In "name=value" lines (RouterOS) words like "secret" are menu names
    // ("/ppp secret add ..."): only "keyword=value" counts there.
    let assignments = toks.iter().any(|&(s, e)| line[s..e].contains('='));
    let mut i = 0;
    while i < toks.len() {
        let (s, e) = toks[i];
        let tok = &line[s..e];
        // keyword=value
        if let Some((k, v)) = tok.split_once('=')
            && !v.is_empty()
            && is_keyword(k)
        {
            found.push((s + k.len() + 1, e));
            i += 1;
            continue;
        }
        if assignments || !is_keyword(tok) {
            i += 1;
            continue;
        }
        // Skip type words and short type numbers ("7", "10").
        let mut j = i + 1;
        while j < toks.len() {
            let t = line[toks[j].0..toks[j].1].to_ascii_lowercase();
            let is_type = TYPE_WORDS.contains(&t.as_str())
                || (t.len() <= 2 && t.bytes().all(|b| b.is_ascii_digit()) && j + 1 < toks.len());
            if !is_type {
                break;
            }
            j += 1;
        }
        let Some(&(vs, ve)) = toks.get(j) else {
            break;
        };
        let value = &line[vs..ve];
        let lower = value.to_ascii_lowercase();
        if is_keyword(value) {
            // e.g. XR "key-string password X": let the next keyword decide.
            i = j;
            continue;
        }
        if !value.contains(REMOVED)
            && !NOT_A_VALUE.contains(&lower.trim_end_matches(';'))
            && !value.starts_with('-')
        {
            // Keep a trailing ";" (brace-style configs).
            let ve = if value.len() > 1 && value.ends_with(';') {
                ve - 1
            } else {
                ve
            };
            found.push((vs, ve));
        }
        i = j + 1;
    }
    found
}

fn mask_line(line: &str) -> String {
    let found = secret_values(line);
    if found.is_empty() {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    for (s, e) in found {
        out.push_str(&line[at..s]);
        out.push_str(REMOVED);
        at = e;
    }
    out.push_str(&line[at..]);
    out
}

/// A line that still looks like it holds a secret.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SecretWarning {
    /// 1-based line number in the stored snapshot.
    pub line: usize,
    /// What it looks like, e.g. "password hash".
    pub kind: String,
}

static DETECTORS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        (
            r"\$(?:1|2[aby]?|5|6|8|9|sha512|sha256|pbkdf2)\$[./0-9A-Za-z$]{4,}",
            "password hash",
        ),
        (r"(?:^|\s)7 [0-9A-F]{8,}(?:\s|$)", "Cisco type 7 password"),
        (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "private key"),
        (r"\bENC [A-Za-z0-9+/=]{16,}", "FortiOS encrypted secret"),
        (r"%\^%#|%\$%\$|%@%@", "Huawei encrypted secret"),
        (r"\s-AQ==\S+", "PAN-OS encrypted secret"),
        (
            r"(?i)^\s*snmp-server community \S+|\bcommunity \S+ (?:RO|RW)\b",
            "SNMP community",
        ),
    ]
    .into_iter()
    .map(|(p, k)| (Regex::new(p).unwrap(), k))
    .collect()
});

/// Lines that still look like they hold a secret. Reports where and what,
/// never the value.
pub fn find_unmasked(text: &str) -> Vec<SecretWarning> {
    let mut v = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.contains(REMOVED) {
            continue;
        }
        let kind = if !secret_values(line).is_empty() {
            Some("value after a password keyword")
        } else {
            DETECTORS
                .iter()
                .find(|(re, _)| re.is_match(line))
                .map(|(_, k)| *k)
        };
        if let Some(kind) = kind {
            v.push(SecretWarning {
                line: n + 1,
                kind: kind.into(),
            });
        }
    }
    v
}

/// Apply `driver`'s secret rules (if known), then the safety net.
pub fn mask(driver: Option<&Driver>, text: &str) -> String {
    let mut s = text.to_string();
    if let Some(d) = driver {
        for rule in &d.secrets {
            s = rule.apply(&s);
        }
    }
    safety_net(&s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safety_net_hides_values_after_keywords() {
        let cases = [
            (
                "ip ftp password 7 0822455D0A16",
                "ip ftp password 7 <removed>",
            ),
            (
                "  set admin-password \"My Pw\"",
                "  set admin-password <removed>",
            ),
            (
                "    encrypted-password $6$abc;",
                "    encrypted-password <removed>;",
            ),
            (
                "radius-server host 1.1.1.1 secret Sec1 auth-port 1812",
                "radius-server host 1.1.1.1 secret <removed> auth-port 1812",
            ),
            (
                "/ppp secret add name=u password=P1",
                "/ppp secret add name=u password=<removed>",
            ),
            (
                " key-string password 13061E",
                " key-string password <removed>",
            ),
            (
                "ntp authentication-key 1 md5 K1 7",
                "ntp authentication-key 1 md5 <removed> 7",
            ),
            (
                " pre-shared-key cipher %^%#abc%^%#",
                " pre-shared-key cipher <removed>",
            ),
            (
                "username a secret sha512 $6$xyz",
                "username a secret sha512 <removed>",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(safety_net(input), want, "{input}");
        }
    }

    #[test]
    fn safety_net_leaves_other_lines_alone() {
        for line in [
            "service password-encryption",
            "password encryption aes",
            "security passwords min-length 8",
            "aaa password-policy {",
            "    password-memory 0",
            "username a secret 9 <removed>",
            "set community 65000:1 additive",
            "! ==== show running-config ====",
            "password",
            " passwd-policy enable",
            "password manager user-name admin sha1 <removed>",
            "set passwd-policy-status enable",
            "key chain OSPF",
        ] {
            assert_eq!(safety_net(line), line);
        }
    }

    #[test]
    fn finds_unmasked_secrets_without_their_values() {
        let text = "hostname r1\n\
                    username a secret 9 <removed>\n\
                    snmp-server community public RO\n\
                    crypto isakmp key Psk1 address 10.0.0.2\n\
                    tacacs host 1.1.1.1 key 7 0822455D0A16\n\
                    -----BEGIN RSA PRIVATE KEY-----\n\
                    set community 65000:1\n\
                    local-user x cipher %^%#abc%^%#\n\
                    set ssh-key \"$1$abcdefgh$ijk\"\n";
        let w = find_unmasked(text);
        let lines: Vec<_> = w.iter().map(|w| w.line).collect();
        assert_eq!(lines, [3, 5, 6, 8, 9], "{w:?}");
        assert!(w.iter().all(|w| !w.kind.contains("0822")));
    }
}
