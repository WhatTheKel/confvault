//! The session engine: drives a device CLI through a [`Conn`] using a
//! [`Driver`], and returns the cleaned configuration snapshot.

use crate::driver::Driver;
use crate::text::normalize;
use regex::Regex;
use std::future::Future;
use std::io;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::time::timeout;

/// A byte stream to a device's interactive CLI (an SSH shell channel or a
/// Telnet connection). Implemented by `confvault-transport`.
pub trait Conn: Send {
    /// Next chunk of output, or `None` when the device closed the session.
    fn recv(&mut self) -> impl Future<Output = io::Result<Option<Vec<u8>>>> + Send;
    fn send(&mut self, data: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}

#[derive(Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    pub enable_password: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct SessionOptions {
    /// Longest wait for the next expected prompt.
    pub read_timeout: Duration,
    /// Answer `Username:` / `Password:` prompts in-band (Telnet, and SSH
    /// servers that accept "none" auth and then ask on the terminal).
    pub inband_login: bool,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            read_timeout: Duration::from_secs(30),
            inband_login: false,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("timed out waiting for {0}")]
    Timeout(String),
    #[error("connection closed while waiting for {0}")]
    Closed(String),
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("enable failed: still at prompt {0:?}")]
    Enable(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

static LOGIN_USER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(user ?name|login)\s*:\s*$").unwrap());
static LOGIN_PASS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)password\s*:\s*$").unwrap());
static LOGIN_FAILED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(login invalid|login incorrect|authentication failed|access denied|bad password)",
    )
    .unwrap()
});

/// Log in, run the driver's commands and return the cleaned snapshot.
pub async fn backup<C: Conn>(
    conn: &mut C,
    driver: &Driver,
    creds: &Credentials,
    opts: &SessionOptions,
) -> Result<String, SessionError> {
    let mut s = Session {
        conn,
        driver,
        opts,
        buf: Vec::new(),
    };

    let mut prompt = s.login(creds).await?;
    if let Some(en) = &driver.enable
        && en.when.is_match(&prompt)
    {
        prompt = s.enable(creds, &prompt).await?;
    }
    for cmd in &driver.pre_commands {
        s.run(cmd, &prompt).await?;
    }

    let mut snapshot = String::new();
    for c in &driver.commands {
        let mut out = s.run(&c.cmd, &prompt).await?;
        for rule in &c.cleanup {
            out = rule.apply(&out);
        }
        snapshot.push_str(&format!("{}==== {} ====\n", driver.comment, c.cmd));
        snapshot.push_str(out.trim_matches('\n'));
        snapshot.push_str("\n\n");
    }

    if let Some(exit) = &driver.exit {
        // Best effort: the device may close the session before replying.
        let _ = s.conn.send(format!("{exit}\n").as_bytes()).await;
    }

    for rule in driver.cleanup.iter().chain(&driver.secrets) {
        snapshot = rule.apply(&snapshot);
    }
    let mut lines: Vec<&str> = snapshot.lines().map(str::trim_end).collect();
    while lines.last() == Some(&"") {
        lines.pop();
    }
    Ok(lines.join("\n") + "\n")
}

struct Session<'a, C> {
    conn: &'a mut C,
    driver: &'a Driver,
    opts: &'a SessionOptions,
    /// Raw bytes received since the last command was sent.
    buf: Vec<u8>,
}

/// Which pattern ended a wait.
enum Hit {
    Prompt(String),
    Other(usize),
}

impl<C: Conn> Session<'_, C> {
    /// The current unterminated last line, normalized.
    fn tail(&self) -> String {
        let start = self
            .buf
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i + 1);
        normalize(&self.buf[start..]).trim_end().to_string()
    }

    /// Read until the last line matches the prompt (exactly `exact`, if
    /// given, else the driver's prompt regex) or one of `others`. Answers
    /// pager prompts along the way.
    async fn wait(
        &mut self,
        exact: Option<&str>,
        others: &[&Regex],
        what: &str,
    ) -> Result<Hit, SessionError> {
        loop {
            let tail = self.tail();
            if !tail.is_empty() {
                if let Some(p) = &self.driver.pager
                    && p.pattern.is_match(&tail)
                {
                    let cut = self
                        .buf
                        .iter()
                        .rposition(|&b| b == b'\n')
                        .map_or(0, |i| i + 1);
                    self.buf.truncate(cut);
                    self.conn.send(p.send.as_bytes()).await?;
                    continue;
                }
                let is_prompt = match exact {
                    Some(e) => tail == e,
                    None => self.driver.prompt.is_match(&tail),
                };
                if is_prompt {
                    return Ok(Hit::Prompt(tail));
                }
                if let Some(i) = others.iter().position(|r| r.is_match(&tail)) {
                    return Ok(Hit::Other(i));
                }
            }
            match timeout(self.opts.read_timeout, self.conn.recv()).await {
                Err(_) => {
                    return Err(SessionError::Timeout(format!(
                        "{what} (last line: {tail:?})"
                    )));
                }
                Ok(Ok(None)) => return Err(SessionError::Closed(what.into())),
                Ok(Ok(Some(chunk))) => self.buf.extend_from_slice(&chunk),
                Ok(Err(e)) => return Err(e.into()),
            }
        }
    }

    async fn send_line(&mut self, line: &str) -> Result<(), SessionError> {
        self.buf.clear();
        self.conn.send(format!("{line}\n").as_bytes()).await?;
        Ok(())
    }

    /// Reach the first prompt, answering in-band login prompts if enabled.
    async fn login(&mut self, creds: &Credentials) -> Result<String, SessionError> {
        let others: Vec<&Regex> = if self.opts.inband_login {
            vec![&*LOGIN_USER, &*LOGIN_PASS]
        } else {
            vec![]
        };
        let mut nudged = false;
        let mut attempts = 0;
        loop {
            let res = self.wait(None, &others, "initial prompt").await;
            if let Err(SessionError::Timeout(_)) = &res {
                // Some devices print nothing until they see a keystroke.
                if !nudged {
                    nudged = true;
                    self.conn.send(b"\n").await?;
                    continue;
                }
            }
            match res? {
                Hit::Prompt(p) => return Ok(p),
                Hit::Other(i) => {
                    // Only text after our last answer counts, so a banner
                    // saying "access denied" is not mistaken for a failure.
                    if attempts > 0 {
                        let text = normalize(&self.buf);
                        if let Some(line) = text.lines().find(|l| LOGIN_FAILED.is_match(l)) {
                            return Err(SessionError::Auth(line.trim().into()));
                        }
                    }
                    attempts += 1;
                    if attempts > 4 {
                        return Err(SessionError::Auth("login prompt repeated".into()));
                    }
                    let answer = if i == 0 {
                        &creds.username
                    } else {
                        &creds.password
                    };
                    self.send_line(answer).await?;
                }
            }
        }
    }

    async fn enable(&mut self, creds: &Credentials, prompt: &str) -> Result<String, SessionError> {
        let en = self.driver.enable.as_ref().expect("checked by caller");
        self.send_line(&en.command).await?;
        let hit = self.wait(None, &[&en.password_prompt], "enable").await?;
        let new_prompt = match hit {
            Hit::Prompt(p) => p,
            Hit::Other(_) => {
                let pw = creds.enable_password.as_ref().unwrap_or(&creds.password);
                self.send_line(pw).await?;
                match self
                    .wait(None, &[&en.password_prompt], "prompt after enable password")
                    .await?
                {
                    Hit::Prompt(p) => p,
                    Hit::Other(_) => return Err(SessionError::Enable(prompt.into())),
                }
            }
        };
        if en.when.is_match(&new_prompt) {
            return Err(SessionError::Enable(new_prompt));
        }
        Ok(new_prompt)
    }

    /// Run one command and return its output without the echo and prompt.
    async fn run(&mut self, cmd: &str, prompt: &str) -> Result<String, SessionError> {
        self.send_line(cmd).await?;
        self.wait(Some(prompt), &[], &format!("output of {cmd:?}"))
            .await?;
        let text = normalize(&self.buf);
        let mut lines: Vec<&str> = text.lines().collect();
        lines.pop(); // trailing prompt
        if lines.first().is_some_and(|l| l.contains(cmd)) {
            lines.remove(0); // echoed command
        }
        Ok(lines.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Drivers;
    use std::collections::{HashMap, VecDeque};

    /// A scripted fake device: replies to each line it receives.
    struct FakeDevice {
        out: VecDeque<Vec<u8>>,
        prompt: String,
        replies: HashMap<&'static str, &'static str>,
        enabled: bool,
        awaiting_enable_pw: bool,
        pager_pending: Option<String>,
    }

    impl FakeDevice {
        fn new(replies: HashMap<&'static str, &'static str>) -> Self {
            let mut out = VecDeque::new();
            out.push_back(b"\r\nWelcome\r\nR1>".to_vec());
            Self {
                out,
                prompt: "R1>".into(),
                replies,
                enabled: false,
                awaiting_enable_pw: false,
                pager_pending: None,
            }
        }
    }

    impl Conn for FakeDevice {
        async fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
            match self.out.pop_front() {
                Some(c) => Ok(Some(c)),
                None => std::future::pending().await,
            }
        }

        async fn send(&mut self, data: &[u8]) -> io::Result<()> {
            let line = String::from_utf8_lossy(data).trim_end().to_string();
            if data == b" " {
                let rest = self.pager_pending.take().unwrap();
                self.out
                    .push_back(format!("\r        \r{rest}\r\n{}", self.prompt).into_bytes());
                return Ok(());
            }
            if self.awaiting_enable_pw {
                self.awaiting_enable_pw = false;
                if line == "enpw" {
                    self.enabled = true;
                    self.prompt = "R1#".into();
                }
                self.out
                    .push_back(format!("\r\n{}", self.prompt).into_bytes());
                return Ok(());
            }
            if line == "enable" {
                self.awaiting_enable_pw = true;
                self.out.push_back(b"enable\r\nPassword: ".to_vec());
                return Ok(());
            }
            let body = self.replies.get(line.as_str()).copied().unwrap_or("");
            // Split the reply in small chunks to exercise buffering, and page
            // long replies.
            let mut text = format!("{line}\r\n{}", body.replace('\n', "\r\n"));
            if let Some((first, rest)) = body.split_once("\n--PAGE--\n") {
                text = format!("{line}\r\n{}\r\n --More-- ", first.replace('\n', "\r\n"));
                self.pager_pending = Some(rest.replace('\n', "\r\n"));
            } else {
                text.push_str(&format!("\r\n{}", self.prompt));
            }
            for chunk in text.as_bytes().chunks(7) {
                self.out.push_back(chunk.to_vec());
            }
            Ok(())
        }
    }

    fn creds() -> Credentials {
        Credentials {
            username: "u".into(),
            password: "p".into(),
            enable_password: Some("enpw".into()),
        }
    }

    #[tokio::test]
    async fn ios_backup_enables_pages_cleans_and_masks() {
        let drivers = Drivers::builtin().unwrap();
        let ios = drivers.get("cisco_ios").unwrap();
        let mut dev = FakeDevice::new(HashMap::from([
            (
                "show version",
                "Cisco IOS XE Software, Version 17.9.4\nR1 uptime is 3 weeks, 2 days",
            ),
            ("show inventory", "NAME: \"Chassis\", DESCR: \"C9300-48P\""),
            (
                "show running-config",
                "Building configuration...\n\nCurrent configuration : 1234 bytes\n! Last configuration change at 10:00\nhostname R1\nenable secret 9 $9$abcdef\n--PAGE--\nusername admin privilege 15 secret 9 $9$xyz\nsnmp-server community s3cret RO\nkey chain OSPF\n key 1\n  key-string 7 0822455D0A16\ntacacs server T1\n key 7 070C285F4D06\nline vty 0 4\n password 7 1511021F0725\nradius server R1\n key PlainSecret\nend",
            ),
        ]));
        let snap = backup(&mut dev, &ios, &creds(), &SessionOptions::default())
            .await
            .unwrap();

        assert!(dev.enabled);
        assert!(snap.contains("! ==== show running-config ===="));
        assert!(snap.contains("Version 17.9.4"));
        assert!(!snap.contains("uptime is"), "{snap}");
        assert!(!snap.contains("Last configuration change"), "{snap}");
        assert!(!snap.contains("Current configuration"), "{snap}");
        assert!(snap.contains("hostname R1"));
        assert!(snap.contains("enable secret 9 <removed>"), "{snap}");
        assert!(
            snap.contains("username admin privilege 15 secret 9 <removed>"),
            "{snap}"
        );
        assert!(
            snap.contains("snmp-server community <removed> RO"),
            "{snap}"
        );
        assert!(snap.contains("\n key 1\n"), "key-chain id kept: {snap}");
        assert!(snap.contains("  key-string 7 <removed>"), "{snap}");
        assert!(snap.contains(" key 7 <removed>"), "{snap}");
        assert!(snap.contains(" password 7 <removed>"), "{snap}");
        assert!(snap.contains(" key <removed>"), "{snap}");
        assert!(
            !snap.contains("PlainSecret") && !snap.contains("0822455D0A16"),
            "{snap}"
        );
        assert!(!snap.contains("More"), "{snap}");
        assert!(!snap.contains("R1#"), "prompt leaked: {snap}");
        assert!(
            !snap.contains("terminal length"),
            "pre-command leaked: {snap}"
        );
    }

    #[tokio::test]
    async fn wrong_enable_password_is_an_error() {
        let drivers = Drivers::builtin().unwrap();
        let ios = drivers.get("cisco_ios").unwrap();
        let mut dev = FakeDevice::new(HashMap::new());
        let mut c = creds();
        c.enable_password = Some("wrong".into());
        let err = backup(&mut dev, &ios, &c, &SessionOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, SessionError::Enable(_)), "{err}");
    }

    #[tokio::test]
    async fn silent_device_times_out() {
        let drivers = Drivers::builtin().unwrap();
        let ios = drivers.get("cisco_ios").unwrap();
        struct Silent;
        impl Conn for Silent {
            async fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
                std::future::pending().await
            }
            async fn send(&mut self, _: &[u8]) -> io::Result<()> {
                Ok(())
            }
        }
        let mut dev = Silent;
        let opts = SessionOptions {
            read_timeout: Duration::from_millis(50),
            ..Default::default()
        };
        let err = backup(&mut dev, &ios, &creds(), &opts).await.unwrap_err();
        assert!(matches!(err, SessionError::Timeout(_)), "{err}");
    }
}
