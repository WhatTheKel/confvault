//! Turning raw terminal bytes into plain text.

use regex::Regex;
use std::sync::LazyLock;

/// ANSI/VT100 escape sequences: CSI (`ESC [ ... final`), charset selection
/// (`ESC ( B`) and single-character escapes (`ESC =`, `ESC 7`, ...).
static ESCAPES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|[()][0-9A-Za-z]|[=>78DEHM])").unwrap()
});

/// Normalize terminal output into plain `\n`-separated text.
///
/// Strips escape sequences and NULs, applies backspaces, and resolves bare
/// carriage returns the way a terminal would (later text on the same line
/// overwrites earlier text, which is how pagers erase `--More--`).
pub fn normalize(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let text = ESCAPES.replace_all(&text, "");
    let text = text.replace('\0', "").replace("\r\n", "\n");

    let mut out = String::with_capacity(text.len());
    for (i, line) in text.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let line = line
            .rsplit('\r')
            .find(|s| !s.trim().is_empty())
            .unwrap_or("");
        if line.contains('\x08') {
            let mut buf = String::with_capacity(line.len());
            for ch in line.chars() {
                if ch == '\x08' {
                    buf.pop();
                } else {
                    buf.push(ch);
                }
            }
            out.push_str(&buf);
        } else {
            out.push_str(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn strips_escapes_and_crlf() {
        assert_eq!(
            normalize(b"\x1b[1mhello\x1b[0m\r\nworld\r\n"),
            "hello\nworld\n"
        );
    }

    #[test]
    fn carriage_return_overwrites_line() {
        assert_eq!(normalize(b"--More--\r        \rnext line\n"), "next line\n");
    }

    #[test]
    fn applies_backspaces() {
        assert_eq!(
            normalize(b"--More--\x08\x08\x08\x08\x08\x08\x08\x08ok\n"),
            "ok\n"
        );
    }
}
