//! Every built-in CLI driver, run against saved device output: the snapshot
//! must equal the saved one, and no planted secret may survive.
//!
//! `tests/fixtures/<driver>.txt` holds what the device shows:
//!
//! ```text
//! prompt: 'R1#'
//! @@@ show version
//! (output)
//! @@@ config global => FGT1 (global) #
//! ```
//!
//! A section is a command and its output; `=> prompt` after a command means
//! the device shows that prompt from then on. Commands without a section
//! (such as `terminal length 0`) print nothing. Each planted secret contains
//! `S3CR3T`. `tests/fixtures/<driver>.snapshot` is the expected snapshot;
//! run with `UPDATE_FIXTURES=1` to write it, then read it before committing.

use confvault_core::{Conn, Credentials, Drivers, SessionOptions, backup, secrets};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::PathBuf;
use std::time::Duration;

/// Planted in every secret of the fixtures.
const MARKER: &str = "S3CR3T";

struct Fixture {
    prompt: String,
    /// Command -> (output, prompt shown after it).
    replies: HashMap<String, (String, Option<String>)>,
}

fn parse(text: &str) -> Fixture {
    let mut lines = text.lines();
    let first = lines.next().expect("empty fixture");
    let prompt = first
        .strip_prefix("prompt: ")
        .expect("the first line must be \"prompt: '...'\"");
    let unquote = |s: &str| s.trim().trim_matches('\'').to_string();
    let mut replies = HashMap::new();
    let mut current: Option<(String, Option<String>, Vec<&str>)> = None;
    let mut flush = |c: Option<(String, Option<String>, Vec<&str>)>| {
        if let Some((cmd, p, body)) = c {
            replies.insert(cmd, (body.join("\n").trim_end().to_string(), p));
        }
    };
    for line in lines {
        if let Some(head) = line.strip_prefix("@@@ ") {
            flush(current.take());
            let (cmd, p) = match head.split_once(" => ") {
                Some((c, p)) => (c.to_string(), Some(unquote(p))),
                None => (head.to_string(), None),
            };
            current = Some((cmd, p, Vec::new()));
        } else if let Some((_, _, body)) = current.as_mut() {
            body.push(line);
        }
    }
    flush(current);
    Fixture {
        prompt: unquote(prompt),
        replies,
    }
}

/// Plays a fixture: echoes each line, prints its output and the prompt, in
/// small chunks to exercise buffering.
struct Device {
    out: VecDeque<Vec<u8>>,
    prompt: String,
    replies: HashMap<String, (String, Option<String>)>,
}

impl Conn for Device {
    async fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self.out.pop_front() {
            Some(c) => Ok(Some(c)),
            None => std::future::pending().await,
        }
    }

    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        let line = String::from_utf8_lossy(data).trim_end().to_string();
        let mut text = format!("{line}\r\n");
        if let Some((body, new_prompt)) = self.replies.get(&line) {
            if let Some(p) = new_prompt {
                self.prompt = p.clone();
            }
            if !body.is_empty() {
                text.push_str(&body.replace('\n', "\r\n"));
                text.push_str("\r\n");
            }
        }
        text.push_str(&self.prompt);
        for chunk in text.as_bytes().chunks(7) {
            self.out.push_back(chunk.to_vec());
        }
        Ok(())
    }
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

#[tokio::test]
async fn drivers_match_saved_output() {
    let drivers = Drivers::builtin().unwrap();
    let update = std::env::var_os("UPDATE_FIXTURES").is_some();
    let creds = Credentials {
        username: "u".into(),
        password: "p".into(),
        enable_password: None,
    };
    let mut failures = Vec::new();
    let mut checked = 0;
    for d in drivers.iter() {
        // HTTP, NETCONF and file drivers do not use a terminal session.
        if d.commands.is_empty() || d.http.is_some() || d.netconf.is_some() || !d.files.is_empty() {
            continue;
        }
        let name = &d.name;
        let Ok(text) = std::fs::read_to_string(dir().join(format!("{name}.txt"))) else {
            failures.push(format!("{name}: no tests/fixtures/{name}.txt"));
            continue;
        };
        let fx = parse(&text);
        for c in d.commands.iter().filter(|c| c.save) {
            if !fx.replies.contains_key(&c.cmd) {
                failures.push(format!("{name}: the fixture has no output for {:?}", c.cmd));
            }
        }
        if !text.contains(MARKER) {
            failures.push(format!("{name}: the fixture plants no {MARKER} secret"));
        }
        let mut dev = Device {
            out: VecDeque::from([format!("\r\nWelcome\r\n{}", fx.prompt).into_bytes()]),
            prompt: fx.prompt,
            replies: fx.replies,
        };
        let opts = SessionOptions {
            read_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let snap =
            match tokio::time::timeout(Duration::from_secs(10), backup(&mut dev, d, &creds, &opts))
                .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    failures.push(format!("{name}: backup failed: {e}"));
                    continue;
                }
                Err(_) => {
                    failures.push(format!("{name}: backup hung"));
                    continue;
                }
            };
        checked += 1;
        for (n, line) in snap.lines().enumerate() {
            if line.contains(MARKER) {
                failures.push(format!("{name}: secret left on line {}: {line}", n + 1));
            }
        }
        for w in secrets::find_unmasked(&snap) {
            failures.push(format!(
                "{name}: line {} still looks like a {}",
                w.line, w.kind
            ));
        }
        let path = dir().join(format!("{name}.snapshot"));
        if update {
            std::fs::write(&path, &snap).unwrap();
        } else {
            match std::fs::read_to_string(&path) {
                Ok(want) if want == snap => {}
                Ok(want) => failures.push(format!(
                    "{name}: snapshot differs (UPDATE_FIXTURES=1 rewrites it)\n--- want\n{want}\n--- got\n{snap}"
                )),
                Err(_) => failures.push(format!("{name}: no tests/fixtures/{name}.snapshot")),
            }
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    assert!(checked >= 31, "only {checked} drivers checked");
}
