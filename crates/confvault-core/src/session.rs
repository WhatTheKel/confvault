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
    /// Hide passwords and keys (driver rules plus the safety net). Off only
    /// when an administrator chose full backups including secrets.
    pub mask_secrets: bool,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            read_timeout: Duration::from_secs(30),
            inband_login: false,
            mask_secrets: true,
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
    LazyLock::new(|| Regex::new(r"(?i)(user(?: ?name)?|login)\s*:\s*$").unwrap());
static LOGIN_PASS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)password\s*:\s*$").unwrap());
static LOGIN_FAILED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(login invalid|login incorrect|authentication failed|access denied|bad password)",
    )
    .unwrap()
});

/// One part of a snapshot: a command's output, a file or an HTTP reply.
#[derive(Debug, Clone)]
pub struct Part {
    /// Section header, e.g. `show running-config` or `file /etc/x.conf`.
    pub title: String,
    pub text: String,
}

/// Log in, run the driver's commands and return the cleaned snapshot.
pub async fn backup<C: Conn>(
    conn: &mut C,
    driver: &Driver,
    creds: &Credentials,
    opts: &SessionOptions,
) -> Result<String, SessionError> {
    let parts = run_commands(conn, driver, creds, opts).await?;
    Ok(assemble(driver, &parts, opts.mask_secrets))
}

/// Log in and run the driver's commands; the saved outputs, each cleaned by
/// its command's rules.
pub async fn run_commands<C: Conn>(
    conn: &mut C,
    driver: &Driver,
    creds: &Credentials,
    opts: &SessionOptions,
) -> Result<Vec<Part>, SessionError> {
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

    let mut parts = Vec::new();
    for c in &driver.commands {
        let mut out = if c.changes_prompt {
            let (out, new_prompt) = s.run_to_any_prompt(&c.cmd).await?;
            prompt = new_prompt;
            out
        } else {
            s.run(&c.cmd, &prompt).await?
        };
        if !c.save {
            continue;
        }
        for rule in &c.cleanup {
            out = rule.apply(&out);
        }
        parts.push(Part {
            title: c.cmd.clone(),
            text: out,
        });
    }

    if let Some(exit) = &driver.exit {
        // Best effort: the device may close the session before replying.
        let _ = s.conn.send(format!("{exit}\n").as_bytes()).await;
    }
    Ok(parts)
}

/// The stored snapshot from its parts: section headers (none when the
/// driver has a single file or request), the driver's cleanup rules, and
/// secrets hidden when `mask_secrets`.
pub fn assemble(driver: &Driver, parts: &[Part], mask_secrets: bool) -> String {
    let mut snapshot = String::new();
    match parts {
        [only] if driver.commands.is_empty() && driver.parts() == 1 => {
            snapshot.push_str(&only.text)
        }
        _ => {
            for p in parts {
                snapshot.push_str(&format!("{}==== {} ====\n", driver.comment, p.title));
                snapshot.push_str(p.text.trim_matches('\n'));
                snapshot.push_str("\n\n");
            }
        }
    }
    for rule in &driver.cleanup {
        snapshot = rule.apply(&snapshot);
    }
    if mask_secrets {
        snapshot = crate::secrets::mask(Some(driver), &snapshot);
    }
    finish_snapshot(&snapshot)
}

/// The stored form of a snapshot: no trailing spaces or blank lines at the
/// end, one final newline.
pub fn finish_snapshot(snapshot: &str) -> String {
    let mut lines: Vec<&str> = snapshot.lines().map(str::trim_end).collect();
    while lines.last() == Some(&"") {
        lines.pop();
    }
    lines.join("\n") + "\n"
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
        let mut others: Vec<&Regex> = if self.opts.inband_login {
            vec![&*LOGIN_USER, &*LOGIN_PASS]
        } else {
            vec![]
        };
        let builtin = others.len();
        others.extend(self.driver.login_answers.iter().map(|a| &a.pattern));
        let mut nudged = false;
        let mut attempts = 0;
        let mut answered = 0;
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
                Hit::Other(i) if i >= builtin => {
                    answered += 1;
                    if answered > 5 {
                        return Err(SessionError::Auth(
                            "the device keeps asking the same login question".into(),
                        ));
                    }
                    let send = self.driver.login_answers[i - builtin].send.clone();
                    self.send_line(&send).await?;
                }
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
        Ok(self.output(cmd))
    }

    /// Run a command that switches mode: wait for any prompt the driver
    /// recognises and return the output and the new prompt.
    async fn run_to_any_prompt(&mut self, cmd: &str) -> Result<(String, String), SessionError> {
        self.send_line(cmd).await?;
        let Hit::Prompt(p) = self
            .wait(None, &[], &format!("prompt after {cmd:?}"))
            .await?
        else {
            unreachable!("no other patterns given")
        };
        Ok((self.output(cmd), p))
    }

    /// The buffered output of `cmd`, without its echo and the prompt.
    fn output(&self, cmd: &str) -> String {
        let text = normalize(&self.buf);
        let mut lines: Vec<&str> = text.lines().collect();
        lines.pop(); // trailing prompt
        if lines.first().is_some_and(|l| l.contains(cmd)) {
            lines.remove(0); // echoed command
        }
        lines.join("\n")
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
        /// What the device shows when a reply fills the screen.
        more: &'static str,
        /// Commands that switch mode, and the prompt they lead to.
        modes: HashMap<&'static str, &'static str>,
        /// A question shown before the first prompt, if any.
        gate: Option<&'static str>,
    }

    impl FakeDevice {
        fn new(replies: HashMap<&'static str, &'static str>) -> Self {
            Self::with("R1>", " --More-- ", replies)
        }

        fn with(
            prompt: &str,
            more: &'static str,
            replies: HashMap<&'static str, &'static str>,
        ) -> Self {
            let mut out = VecDeque::new();
            out.push_back(format!("\r\nWelcome\r\n{prompt}").into_bytes());
            Self {
                out,
                prompt: prompt.into(),
                replies,
                enabled: false,
                awaiting_enable_pw: false,
                pager_pending: None,
                more,
                modes: HashMap::new(),
                gate: None,
            }
        }

        /// Ask `question` first and show the prompt only once answered.
        fn gated(mut self, question: &'static str) -> Self {
            self.out = VecDeque::from([format!("\r\nWelcome\r\n{question}").into_bytes()]);
            self.gate = Some(question);
            self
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
            if self.gate.take().is_some() {
                self.out
                    .push_back(format!("\r\n{}", self.prompt).into_bytes());
                return Ok(());
            }
            if let Some(p) = self.modes.get(line.as_str()) {
                self.prompt = (*p).into();
                self.out.push_back(format!("{line}\r\n{p}").into_bytes());
                return Ok(());
            }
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
                    self.prompt = self.prompt.replace('>', "#");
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
                text = format!("{line}\r\n{}\r\n{}", first.replace('\n', "\r\n"), self.more);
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
    async fn asa_backup_enables_pages_cleans_and_masks() {
        let drivers = Drivers::builtin().unwrap();
        let asa = drivers.get("cisco_asa").unwrap();
        let mut dev = FakeDevice::with(
            "fw1/pri/act>",
            "<--- More --->",
            HashMap::from([
                (
                    "show version",
                    "Cisco Adaptive Security Appliance Software Version 9.18(4)\nfw1 up 12 days 3 hours\nfailover cluster up 40 days 1 hour\nConfiguration last modified by enable_15 at 10:20:11.123 UTC Mon Dec 8 2026",
                ),
                ("show inventory", "Name: \"Chassis\", DESCR: \"ASA 5516-X\""),
                (
                    "show running-config",
                    ": Saved\n:\n: Serial Number: JAD1234\n: Written by enable_15 at 10:20:11 UTC Mon Dec 8 2026\nASA Version 9.18(4)\nhostname fw1\nenable password $sha512$5000$abc pbkdf2\npasswd 2KFQnbNIdI.2KYOU encrypted\nusername admin password $sha512$5000$xyz pbkdf2 privilege 15\n--PAGE--\naaa-server TAC (inside) host 10.0.0.9\n key TacKey1\nsnmp-server host inside 10.0.0.5 community PubComm version 2c\nsnmp-server user u1 G1 v3 encrypted auth sha AUTHHASH priv aes 256 PRIVHASH\nntp authentication-key 1 md5 NtpKey1\nfailover key hex 0123abcd\ntunnel-group 1.2.3.4 ipsec-attributes\n ikev1 pre-shared-key Psk1\n ikev2 remote-authentication pre-shared-key Psk2\nCryptochecksum:0a1b2c3d\n: end",
                ),
            ]),
        );
        let snap = backup(&mut dev, &asa, &creds(), &SessionOptions::default())
            .await
            .unwrap();

        assert!(dev.enabled);
        assert!(snap.contains("Version 9.18(4)"), "{snap}");
        for gone in [
            " up 12 days",
            "failover cluster up",
            "last modified",
            ": Saved",
            ": Written by",
            "Cryptochecksum",
            "More",
            "fw1/pri/act#",
            "terminal pager",
        ] {
            assert!(!snap.contains(gone), "{gone:?} left in: {snap}");
        }
        assert!(snap.contains(": Serial Number: JAD1234"), "{snap}");
        for secret in [
            "$sha512", "2KFQnb", "TacKey1", "PubComm", "AUTHHASH", "PRIVHASH", "NtpKey1",
            "0123abcd", "Psk1", "Psk2",
        ] {
            assert!(!snap.contains(secret), "{secret:?} leaked: {snap}");
        }
        assert!(snap.contains("enable password <removed> pbkdf2"), "{snap}");
        assert!(
            snap.contains("username admin password <removed> pbkdf2 privilege 15"),
            "{snap}"
        );
        assert!(
            snap.contains("snmp-server host inside 10.0.0.5 community <removed> version 2c"),
            "{snap}"
        );
        assert!(snap.contains(" ikev1 pre-shared-key <removed>"), "{snap}");
        assert!(snap.contains(": end"), "{snap}");
    }

    #[tokio::test]
    async fn iosxr_backup_drops_timestamps_and_masks() {
        let drivers = Drivers::builtin().unwrap();
        let xr = drivers.get("cisco_iosxr").unwrap();
        let mut dev = FakeDevice::with(
            "RP/0/RSP0/CPU0:pe1#",
            " --More-- ",
            HashMap::from([
                (
                    "show version",
                    "Tue Dec  9 10:00:00.123 UTC\nCisco IOS XR Software, Version 7.9.2\npe1 uptime is 3 weeks, 2 days\nSystem uptime is 3 weeks",
                ),
                ("show inventory", "NAME: \"Rack 0\", DESCR: \"ASR 9906\""),
                (
                    "show running-config",
                    "Tue Dec  9 10:00:01.456 UTC\nBuilding configuration...\n!! IOS XR Configuration 7.9.2\n!! Last configuration change at Mon Dec  8 09:00:00 2026 by admin\n!\nhostname pe1\nusername admin\n group root-lr\n secret 10 $6$salt$hash\n!\n--PAGE--\ntacacs-server host 10.0.0.9 port 49\n key 7 0822455D0A16\n!\nsnmp-server community PubComm RO\nkey chain KC\n key 1\n  key-string password 13061E010803\n!\nrouter bgp 65000\n neighbor 10.1.1.1\n  password encrypted 1511021F0725\n!\nend",
                ),
            ]),
        );
        let snap = backup(&mut dev, &xr, &creds(), &SessionOptions::default())
            .await
            .unwrap();

        assert!(snap.contains("Version 7.9.2"), "{snap}");
        assert!(snap.contains("!! IOS XR Configuration 7.9.2"), "{snap}");
        for gone in [
            "Tue Dec",
            "uptime is",
            "Building configuration",
            "Last configuration change",
            "More",
            "CPU0:pe1#",
            "terminal",
        ] {
            assert!(!snap.contains(gone), "{gone:?} left in: {snap}");
        }
        for secret in [
            "$6$salt",
            "0822455D0A16",
            "PubComm",
            "13061E010803",
            "1511021F0725",
        ] {
            assert!(!snap.contains(secret), "{secret:?} leaked: {snap}");
        }
        assert!(snap.contains(" secret 10 <removed>"), "{snap}");
        assert!(snap.contains(" key 7 <removed>"), "{snap}");
        assert!(snap.contains("\n key 1\n"), "key-chain id kept: {snap}");
        assert!(snap.contains("  key-string password <removed>"), "{snap}");
        assert!(snap.contains("  password encrypted <removed>"), "{snap}");
        assert!(
            snap.contains("snmp-server community <removed> RO"),
            "{snap}"
        );
    }

    #[tokio::test]
    async fn fortios_vdom_switches_context_and_skips_mode_commands() {
        let drivers = Drivers::builtin().unwrap();
        let fgt = drivers.get("fortinet_fortios_vdom").unwrap();
        let mut dev = FakeDevice::with(
            "FGT1 #",
            "--More--",
            HashMap::from([
                // Only answered in the global context (see `modes`).
                (
                    "get system status",
                    "Version: FortiGate-100F v7.2.8\nVirtual domain configuration: multiple\nSystem time: Tue Dec  9 10:00:00 2026\nUptime: 12 days",
                ),
                (
                    "show",
                    "#config-version=FG100F-7.2.8:opmode=0:vdom=1\n#conf_file_ver=123456\nconfig vdom\nedit root\nnext\nend\nconfig global\nconfig system admin\n    edit \"admin\"\n        set password ENC SH2abcdef\n    next\nend\nend",
                ),
            ]),
        );
        dev.modes = HashMap::from([("config global", "FGT1 (global) #"), ("end", "FGT1 #")]);
        let snap = backup(&mut dev, &fgt, &creds(), &SessionOptions::default())
            .await
            .unwrap();

        assert!(
            snap.contains("Virtual domain configuration: multiple"),
            "{snap}"
        );
        assert!(snap.contains("config vdom\nedit root"), "{snap}");
        assert!(snap.contains("set password ENC <removed>"), "{snap}");
        for gone in [
            "==== config global",
            "==== end",
            "System time",
            "Uptime",
            "conf_file_ver",
            "SH2abcdef",
        ] {
            assert!(!snap.contains(gone), "{gone:?} left in: {snap}");
        }
    }

    #[tokio::test]
    async fn login_answers_get_past_a_question_before_the_prompt() {
        let drivers = Drivers::builtin().unwrap();
        let aoss = drivers.get("aruba_aoss").unwrap();
        let mut dev = FakeDevice::with(
            "HP 2530-24G#",
            "-- MORE --, next page: Space, next line: Enter, quit: Control-C",
            HashMap::from([
                ("show version", "Image stamp: /ws/swbuildm/YA.16.11.0016\nBoot Image: Primary"),
                (
                    "show running-config",
                    "Running configuration:\n\n; J9773A Configuration Editor; Created on release #YA.16.11.0016\nhostname \"HP 2530-24G\"\n--PAGE--\npassword manager user-name admin sha1 \"0123456789abcdef\"\nsnmp-server community \"public\" unrestricted",
                ),
            ]),
        )
        .gated("Press any key to continue");
        // Fails with a timeout unless the question is answered.
        let opts = SessionOptions {
            read_timeout: Duration::from_millis(300),
            ..Default::default()
        };
        let snap = backup(&mut dev, &aoss, &creds(), &opts).await.unwrap();

        assert!(snap.contains("Image stamp"), "{snap}");
        assert!(snap.contains("hostname \"HP 2530-24G\""), "{snap}");
        assert!(
            snap.contains("password manager user-name admin sha1 <removed>"),
            "{snap}"
        );
        assert!(
            snap.contains("snmp-server community <removed> unrestricted"),
            "{snap}"
        );
        assert!(!snap.contains("Running configuration:"), "{snap}");
        assert!(!snap.contains("MORE"), "{snap}");
    }

    #[tokio::test]
    async fn ruggedcom_ros_leaves_the_menu_for_the_shell() {
        let drivers = Drivers::builtin().unwrap();
        let ros = drivers.get("siemens_ruggedcom_ros").unwrap();
        let mut dev = FakeDevice::with(
            ">",
            "--More--",
            HashMap::from([(
                "type config.csv",
                "# ROS v5.8.0 RSG2488\n#\n# Passwords\n#\nAuth Type, Admin Username, Admin Password\nLocal, admin, Adm1n\n\n#\n# System Identification\n#\nSystem Name, Location\n\"sw1\", \"Sub A\"",
            )]),
        )
        // The menu draws with escape codes; its last line offers Ctrl keys.
        .gated("\x1b[2J\x1b[1;1HMain Menu\r\n Administration\r\n Diagnostics\r\n\x1b[24;1H<CTRL> Z-Help  S-Shell  X-Logout");
        let opts = SessionOptions {
            read_timeout: Duration::from_millis(300),
            ..Default::default()
        };
        let snap = backup(&mut dev, &ros, &creds(), &opts).await.unwrap();
        assert!(!snap.contains("Adm1n"), "{snap}");
        assert!(
            snap.contains("Auth Type, Admin Username, Admin Password\n<removed>"),
            "{snap}"
        );
        assert!(snap.contains("\"sw1\", \"Sub A\""), "{snap}");
        assert!(!snap.contains("Main Menu"), "{snap}");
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
