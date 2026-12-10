//! Declarative device drivers.
//!
//! A driver is a YAML document describing how to talk to one platform:
//! how its prompt looks, which commands to run, and how to clean the output
//! (drop volatile lines, mask secrets). Built-in drivers are compiled into the
//! binary; users can add or override drivers from a directory.

use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    #[error("{source_name}: invalid YAML: {err}")]
    Yaml {
        source_name: String,
        err: serde_yaml::Error,
    },
    #[error("{source_name}: invalid regex in {field}: {err}")]
    Regex {
        source_name: String,
        field: String,
        err: regex::Error,
    },
    #[error("{source_name}: {msg}")]
    Invalid { source_name: String, msg: String },
    #[error("{path}: {err}")]
    Io { path: String, err: std::io::Error },
}

// ---------- YAML schema ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DriverSpec {
    name: String,
    #[serde(default)]
    description: String,
    /// Regex matching the device prompt (the last, unterminated line).
    /// Needed when there are commands.
    #[serde(default)]
    prompt: Option<String>,
    /// Prefix for the section headers Confvault inserts between commands.
    #[serde(default = "default_comment")]
    comment: String,
    #[serde(default)]
    pager: Option<PagerSpec>,
    #[serde(default)]
    enable: Option<EnableSpec>,
    /// Questions a device may ask before its first prompt, and the line to
    /// answer with (e.g. "Press any key to continue").
    #[serde(default)]
    login_answers: Vec<AnswerSpec>,
    /// Commands run first to set up the session; their output is discarded.
    #[serde(default)]
    pre_commands: Vec<String>,
    #[serde(default)]
    commands: Vec<CommandSpec>,
    /// Files copied over SSH (SCP), after the commands.
    #[serde(default)]
    files: Vec<String>,
    /// Back up through the device's HTTP(S) API instead of its CLI.
    #[serde(default)]
    http: Option<HttpSpec>,
    /// Back up with NETCONF (RFC 6241) over SSH instead of the CLI.
    #[serde(default)]
    netconf: Option<NetconfSpec>,
    /// Cleanup rules applied to the whole snapshot.
    #[serde(default)]
    cleanup: Vec<RuleSpec>,
    /// Secret-masking rules applied to the whole snapshot, after cleanup.
    #[serde(default)]
    secrets: Vec<RuleSpec>,
    #[serde(default)]
    exit: Option<String>,
}

fn default_comment() -> String {
    "! ".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetconfSpec {
    /// The operations sent, each the content of one `<rpc>`.
    #[serde(default = "default_rpcs")]
    rpcs: Vec<String>,
}

fn default_rpcs() -> Vec<String> {
    vec!["<get-config><source><running/></source></get-config>".into()]
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpSpec {
    /// `false` for plain HTTP. HTTPS certificates are trusted on first use
    /// and pinned, like SSH host keys.
    #[serde(default = "default_true")]
    tls: bool,
    /// `basic`, `bearer` or `header`.
    auth: AuthKind,
    /// The header that carries the API key, with `auth: header`.
    #[serde(default)]
    header: Option<String>,
    requests: Vec<HttpRequestSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AuthKind {
    Basic,
    Bearer,
    Header,
}

/// How the credential set is sent with each request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpAuth {
    /// `Authorization: Basic` with the username and password.
    Basic,
    /// `Authorization: Bearer <password>`: the password holds an API token.
    Bearer,
    /// The password (an API key) in this header.
    Header(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpRequestSpec {
    #[serde(default = "default_get")]
    method: String,
    /// Path and query, starting with `/`.
    path: String,
    /// JSON request body (sent with `Content-Type: application/json`).
    #[serde(default)]
    body: Option<serde_json::Value>,
    /// JSON pointer (RFC 6901) to the part of a JSON reply to keep, e.g.
    /// `/result/1/output`. A string is kept as text, anything else as
    /// indented JSON.
    #[serde(default)]
    extract: Option<String>,
}

fn default_get() -> String {
    "GET".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PagerSpec {
    pattern: String,
    #[serde(default = "default_pager_send")]
    send: String,
}

fn default_pager_send() -> String {
    " ".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerSpec {
    pattern: String,
    /// Sent followed by a newline; empty means just press Enter.
    #[serde(default)]
    send: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnableSpec {
    /// Prompt regex meaning "not yet privileged".
    when: String,
    #[serde(default = "default_enable_command")]
    command: String,
    password_prompt: String,
}

fn default_true() -> bool {
    true
}

fn default_enable_command() -> String {
    "enable".into()
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CommandSpec {
    Plain(String),
    Full {
        cmd: String,
        #[serde(default)]
        cleanup: Vec<RuleSpec>,
        /// The command switches mode and the prompt changes (e.g.
        /// `config global`): wait for any prompt and use it from then on.
        #[serde(default)]
        changes_prompt: bool,
        /// Keep the output in the snapshot (false for mode switches).
        #[serde(default = "default_true")]
        save: bool,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSpec {
    pattern: String,
    /// Replacement (`$1` refers to capture groups). When omitted, every line
    /// matching `pattern` is removed.
    #[serde(default)]
    replace: Option<String>,
}

// ---------- Compiled driver ----------

#[derive(Debug)]
pub struct Rule {
    re: Regex,
    replace: Option<String>,
}

impl Rule {
    pub fn apply(&self, text: &str) -> String {
        match &self.replace {
            Some(rep) => self.re.replace_all(text, rep.as_str()).into_owned(),
            None => {
                let mut out = String::with_capacity(text.len());
                for line in text.split_inclusive('\n') {
                    if !self.re.is_match(line.trim_end_matches(['\n', '\r'])) {
                        out.push_str(line);
                    }
                }
                out
            }
        }
    }
}

#[derive(Debug)]
pub struct Pager {
    pub pattern: Regex,
    pub send: String,
}

#[derive(Debug)]
pub struct Enable {
    pub when: Regex,
    pub command: String,
    pub password_prompt: Regex,
}

#[derive(Debug)]
pub struct Answer {
    pub pattern: Regex,
    pub send: String,
}

#[derive(Debug)]
pub struct Command {
    pub cmd: String,
    pub cleanup: Vec<Rule>,
    pub changes_prompt: bool,
    pub save: bool,
}

#[derive(Debug)]
pub struct Netconf {
    /// Each the content of one `<rpc>`, e.g. `<get-config>...</get-config>`.
    pub rpcs: Vec<String>,
}

#[derive(Debug)]
pub struct Http {
    pub tls: bool,
    pub auth: HttpAuth,
    pub requests: Vec<HttpRequest>,
}

#[derive(Debug)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub body: Option<String>,
    pub extract: Option<String>,
}

#[derive(Debug)]
pub struct Driver {
    pub name: String,
    pub description: String,
    pub prompt: Regex,
    pub comment: String,
    pub pager: Option<Pager>,
    pub enable: Option<Enable>,
    pub login_answers: Vec<Answer>,
    pub pre_commands: Vec<String>,
    pub commands: Vec<Command>,
    /// Files copied over SSH after the commands.
    pub files: Vec<String>,
    /// Set for drivers that use the device's HTTP(S) API (no commands or
    /// files then).
    pub http: Option<Http>,
    /// Set for drivers that use NETCONF (no commands, files or http then).
    pub netconf: Option<Netconf>,
    pub cleanup: Vec<Rule>,
    pub secrets: Vec<Rule>,
    pub exit: Option<String>,
}

impl Driver {
    /// How many parts a snapshot has (saved commands, files, requests). A
    /// snapshot of a single file or request is stored as it is, without a
    /// section header.
    pub fn parts(&self) -> usize {
        self.commands.iter().filter(|c| c.save).count()
            + self.files.len()
            + self.http.as_ref().map_or(0, |h| h.requests.len())
            + self.netconf.as_ref().map_or(0, |n| n.rpcs.len())
    }
}

impl Driver {
    /// Parse and compile a driver. `source_name` is used in error messages.
    pub fn from_yaml(yaml: &str, source_name: &str) -> Result<Driver, DriverError> {
        let spec: DriverSpec = serde_yaml::from_str(yaml).map_err(|err| DriverError::Yaml {
            source_name: source_name.into(),
            err,
        })?;
        let invalid = |msg: &str| DriverError::Invalid {
            source_name: source_name.into(),
            msg: msg.into(),
        };
        if spec.name.is_empty()
            || !spec
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(invalid("name must be non-empty and use only [A-Za-z0-9_-]"));
        }
        let cli = !(spec.commands.is_empty() && spec.files.is_empty());
        match (cli, spec.http.is_some(), spec.netconf.is_some()) {
            (false, false, false) => return Err(invalid("give commands, files, http or netconf")),
            (true, false, false) | (false, true, false) | (false, false, true) => {}
            _ => {
                return Err(invalid("use one of: commands and files, http, or netconf"));
            }
        }
        let netconf = match spec.netconf {
            None => None,
            Some(n) => {
                if n.rpcs.is_empty() {
                    return Err(invalid("netconf.rpcs must not be empty"));
                }
                for (i, r) in n.rpcs.iter().enumerate() {
                    let r = r.trim();
                    if !r.starts_with('<') || r.contains("]]>]]>") {
                        return Err(invalid(&format!(
                            "netconf.rpcs[{i}] must be an XML operation like <get-config>...</get-config>"
                        )));
                    }
                }
                Some(Netconf {
                    rpcs: n.rpcs.into_iter().map(|r| r.trim().to_string()).collect(),
                })
            }
        };
        if !spec.commands.is_empty() && spec.prompt.is_none() {
            return Err(invalid("prompt is required with commands"));
        }
        for f in &spec.files {
            // Sent to the device's SCP server inside single quotes.
            if f.is_empty() || f.contains(['\'', '\n', '\r', '\0']) {
                return Err(invalid(&format!("files: unsupported path {f:?}")));
            }
        }
        let http = match spec.http {
            None => None,
            Some(h) => {
                if h.requests.is_empty() {
                    return Err(invalid("http.requests must not be empty"));
                }
                let auth = match (h.auth, h.header) {
                    (AuthKind::Basic, None) => HttpAuth::Basic,
                    (AuthKind::Bearer, None) => HttpAuth::Bearer,
                    (AuthKind::Header, Some(name))
                        if !name.is_empty()
                            && name
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') =>
                    {
                        HttpAuth::Header(name)
                    }
                    (AuthKind::Header, _) => {
                        return Err(invalid("http.header must name the header for the API key"));
                    }
                    (_, Some(_)) => return Err(invalid("http.header goes with auth: header")),
                };
                let mut requests = Vec::new();
                for (i, r) in h.requests.into_iter().enumerate() {
                    let method = r.method.to_ascii_uppercase();
                    if !matches!(method.as_str(), "GET" | "POST") {
                        return Err(invalid(&format!(
                            "http.requests[{i}].method must be GET or POST"
                        )));
                    }
                    if !r.path.starts_with('/')
                        || r.path.chars().any(|c| c.is_control() || c == ' ')
                    {
                        return Err(invalid(&format!(
                            "http.requests[{i}].path must start with / and have no spaces"
                        )));
                    }
                    if let Some(p) = &r.extract
                        && !p.is_empty()
                        && !p.starts_with('/')
                    {
                        return Err(invalid(&format!(
                            "http.requests[{i}].extract must be a JSON pointer like /result/0"
                        )));
                    }
                    requests.push(HttpRequest {
                        method,
                        path: r.path,
                        body: r.body.map(|b| b.to_string()),
                        extract: r.extract,
                    });
                }
                Some(Http {
                    tls: h.tls,
                    auth,
                    requests,
                })
            }
        };

        let re = |field: &str, pattern: &str| {
            RegexBuilder::new(pattern)
                .multi_line(true)
                .size_limit(16 << 20) // bounds memory for user-written patterns
                .build()
                .map_err(|err| DriverError::Regex {
                    source_name: source_name.into(),
                    field: field.into(),
                    err,
                })
        };
        let rules = |field: &str, specs: Vec<RuleSpec>| {
            specs
                .into_iter()
                .enumerate()
                .map(|(i, r)| {
                    Ok(Rule {
                        re: re(&format!("{field}[{i}]"), &r.pattern)?,
                        replace: r.replace,
                    })
                })
                .collect::<Result<Vec<_>, DriverError>>()
        };

        let commands = spec
            .commands
            .into_iter()
            .enumerate()
            .map(|(i, c)| match c {
                CommandSpec::Plain(cmd) => Ok(Command {
                    cmd,
                    cleanup: vec![],
                    changes_prompt: false,
                    save: true,
                }),
                CommandSpec::Full {
                    cmd,
                    cleanup,
                    changes_prompt,
                    save,
                } => Ok(Command {
                    cleanup: rules(&format!("commands[{i}].cleanup"), cleanup)?,
                    cmd,
                    changes_prompt,
                    save,
                }),
            })
            .collect::<Result<Vec<_>, DriverError>>()?;
        if !commands.is_empty() && !commands.iter().any(|c| c.save) && spec.files.is_empty() {
            return Err(invalid("at least one command must have save: true"));
        }
        let login_answers = spec
            .login_answers
            .into_iter()
            .enumerate()
            .map(|(i, a)| {
                Ok(Answer {
                    pattern: re(&format!("login_answers[{i}].pattern"), &a.pattern)?,
                    send: a.send,
                })
            })
            .collect::<Result<Vec<_>, DriverError>>()?;

        Ok(Driver {
            // Without commands no shell is opened: a prompt that never matches.
            prompt: re("prompt", spec.prompt.as_deref().unwrap_or(r"[^\s\S]"))?,
            pager: spec
                .pager
                .map(|p| {
                    Ok::<_, DriverError>(Pager {
                        pattern: re("pager.pattern", &p.pattern)?,
                        send: p.send,
                    })
                })
                .transpose()?,
            enable: spec
                .enable
                .map(|e| {
                    Ok::<_, DriverError>(Enable {
                        when: re("enable.when", &e.when)?,
                        command: e.command,
                        password_prompt: re("enable.password_prompt", &e.password_prompt)?,
                    })
                })
                .transpose()?,
            cleanup: rules("cleanup", spec.cleanup)?,
            secrets: rules("secrets", spec.secrets)?,
            name: spec.name,
            description: spec.description,
            comment: spec.comment,
            login_answers,
            pre_commands: spec.pre_commands,
            commands,
            files: spec.files,
            http,
            netconf,
            exit: spec.exit,
        })
    }
}

/// The operation an RPC body runs: `get-config` for `<get-config>...`.
pub fn rpc_name(rpc: &str) -> &str {
    let name = rpc.trim_start().trim_start_matches('<');
    let end = name
        .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .unwrap_or(name.len());
    &name[..end]
}

// ---------- Registry ----------

const BUILTIN: &[(&str, &str)] = &[
    ("cisco_ios.yaml", include_str!("../drivers/cisco_ios.yaml")),
    (
        "cisco_nxos.yaml",
        include_str!("../drivers/cisco_nxos.yaml"),
    ),
    (
        "juniper_junos.yaml",
        include_str!("../drivers/juniper_junos.yaml"),
    ),
    (
        "arista_eos.yaml",
        include_str!("../drivers/arista_eos.yaml"),
    ),
    (
        "fortinet_fortios.yaml",
        include_str!("../drivers/fortinet_fortios.yaml"),
    ),
    ("cisco_asa.yaml", include_str!("../drivers/cisco_asa.yaml")),
    (
        "cisco_iosxr.yaml",
        include_str!("../drivers/cisco_iosxr.yaml"),
    ),
    (
        "paloalto_panos.yaml",
        include_str!("../drivers/paloalto_panos.yaml"),
    ),
    (
        "aruba_aoscx.yaml",
        include_str!("../drivers/aruba_aoscx.yaml"),
    ),
    (
        "aruba_aoss.yaml",
        include_str!("../drivers/aruba_aoss.yaml"),
    ),
    (
        "fortinet_fortios_vdom.yaml",
        include_str!("../drivers/fortinet_fortios_vdom.yaml"),
    ),
    (
        "mikrotik_routeros.yaml",
        include_str!("../drivers/mikrotik_routeros.yaml"),
    ),
    (
        "huawei_vrp.yaml",
        include_str!("../drivers/huawei_vrp.yaml"),
    ),
    ("f5_tmos.yaml", include_str!("../drivers/f5_tmos.yaml")),
    (
        "cisco_aireos.yaml",
        include_str!("../drivers/cisco_aireos.yaml"),
    ),
    (
        "siemens_ruggedcom_ros.yaml",
        include_str!("../drivers/siemens_ruggedcom_ros.yaml"),
    ),
    (
        "siemens_ruggedcom_rox.yaml",
        include_str!("../drivers/siemens_ruggedcom_rox.yaml"),
    ),
    ("opengear.yaml", include_str!("../drivers/opengear.yaml")),
    ("pfsense.yaml", include_str!("../drivers/pfsense.yaml")),
    ("opnsense.yaml", include_str!("../drivers/opnsense.yaml")),
    (
        "arista_eos_eapi.yaml",
        include_str!("../drivers/arista_eos_eapi.yaml"),
    ),
    (
        "paloalto_panos_api.yaml",
        include_str!("../drivers/paloalto_panos_api.yaml"),
    ),
    ("netconf.yaml", include_str!("../drivers/netconf.yaml")),
    ("dell_os10.yaml", include_str!("../drivers/dell_os10.yaml")),
    ("dell_os9.yaml", include_str!("../drivers/dell_os9.yaml")),
    ("cisco_sb.yaml", include_str!("../drivers/cisco_sb.yaml")),
    (
        "ruckus_icx.yaml",
        include_str!("../drivers/ruckus_icx.yaml"),
    ),
    (
        "extreme_exos.yaml",
        include_str!("../drivers/extreme_exos.yaml"),
    ),
    (
        "extreme_voss.yaml",
        include_str!("../drivers/extreme_voss.yaml"),
    ),
    (
        "hpe_comware.yaml",
        include_str!("../drivers/hpe_comware.yaml"),
    ),
    (
        "checkpoint_gaia.yaml",
        include_str!("../drivers/checkpoint_gaia.yaml"),
    ),
    ("vyos.yaml", include_str!("../drivers/vyos.yaml")),
    (
        "nokia_sros.yaml",
        include_str!("../drivers/nokia_sros.yaml"),
    ),
    (
        "nokia_sros_md.yaml",
        include_str!("../drivers/nokia_sros_md.yaml"),
    ),
    (
        "cumulus_linux.yaml",
        include_str!("../drivers/cumulus_linux.yaml"),
    ),
    (
        "alliedtelesis_awplus.yaml",
        include_str!("../drivers/alliedtelesis_awplus.yaml"),
    ),
];

/// Where a driver definition came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Shipped inside the binary.
    Builtin,
    /// A YAML file in the drivers directory.
    File,
    /// Saved through the API / GUI (stored in the database).
    Database,
}

impl Origin {
    pub fn as_str(self) -> &'static str {
        match self {
            Origin::Builtin => "builtin",
            Origin::File => "file",
            Origin::Database => "database",
        }
    }
}

/// A driver with its source text.
#[derive(Debug, Clone)]
pub struct Entry {
    pub driver: Arc<Driver>,
    pub yaml: Arc<str>,
    pub origin: Origin,
    /// The definition this one replaced, if any.
    pub overrides: Option<Box<Entry>>,
}

/// The set of available drivers, keyed by name.
#[derive(Debug, Default, Clone)]
pub struct Drivers {
    map: BTreeMap<String, Entry>,
}

impl Drivers {
    /// The drivers shipped with Confvault.
    pub fn builtin() -> Result<Drivers, DriverError> {
        let mut d = Drivers::default();
        for (file, yaml) in BUILTIN {
            d.add(
                Driver::from_yaml(yaml, &format!("builtin:{file}"))?,
                yaml,
                Origin::Builtin,
            );
        }
        Ok(d)
    }

    /// Load every `*.yaml` / `*.yml` file in `dir`, replacing any driver with
    /// the same name.
    pub fn load_dir(&mut self, dir: &Path) -> Result<(), DriverError> {
        let io = |err| DriverError::Io {
            path: dir.display().to_string(),
            err,
        };
        let mut paths: Vec<_> = std::fs::read_dir(dir)
            .map_err(io)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yaml" | "yml")))
            .collect();
        paths.sort();
        for path in paths {
            let yaml = std::fs::read_to_string(&path).map_err(|err| DriverError::Io {
                path: path.display().to_string(),
                err,
            })?;
            self.add(
                Driver::from_yaml(&yaml, &path.display().to_string())?,
                &yaml,
                Origin::File,
            );
        }
        Ok(())
    }

    /// Add a driver, replacing (and remembering) any with the same name.
    pub fn add(&mut self, driver: Driver, yaml: &str, origin: Origin) {
        let name = driver.name.clone();
        let overrides = self.map.remove(&name).map(|mut prev| {
            // Keep only the original definition, not a chain.
            prev.overrides = None;
            Box::new(prev)
        });
        self.map.insert(
            name,
            Entry {
                driver: Arc::new(driver),
                yaml: yaml.into(),
                origin,
                overrides,
            },
        );
    }

    /// Add a driver without source text (tests, programmatic use).
    pub fn insert(&mut self, driver: Driver) {
        self.add(driver, "", Origin::File);
    }

    pub fn get(&self, name: &str) -> Option<Arc<Driver>> {
        self.map.get(name).map(|e| e.driver.clone())
    }

    pub fn entry(&self, name: &str) -> Option<&Entry> {
        self.map.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Driver>> {
        self.map.values().map(|e| &e.driver)
    }

    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.map.values()
    }
}

/// Stored drivers as `(name, yaml)`.
type StoredList = Vec<(String, String)>;

/// The driver set in use, swapped atomically when drivers are edited.
/// Readers take a cheap snapshot with [`LiveDrivers::current`].
#[derive(Debug)]
pub struct LiveDrivers {
    /// Built-in and file drivers; stored drivers are layered on top.
    base: Drivers,
    current: std::sync::RwLock<(Arc<Drivers>, StoredList)>,
}

impl LiveDrivers {
    pub fn new(base: Drivers) -> LiveDrivers {
        LiveDrivers {
            current: std::sync::RwLock::new((Arc::new(base.clone()), vec![])),
            base,
        }
    }

    pub fn current(&self) -> Arc<Drivers> {
        self.current.read().unwrap().0.clone()
    }

    /// The set without stored drivers (used to validate edits).
    pub fn base(&self) -> &Drivers {
        &self.base
    }

    /// Rebuild from the stored `(name, yaml)` drivers if they changed.
    /// A stored driver that no longer compiles is skipped and reported.
    pub fn apply_stored(&self, stored: StoredList) -> Vec<DriverError> {
        if self.current.read().unwrap().1 == stored {
            return vec![];
        }
        let mut set = self.base.clone();
        let mut errors = vec![];
        for (name, yaml) in &stored {
            match Driver::from_yaml(yaml, &format!("database:{name}")) {
                Ok(d) if d.name == *name => set.add(d, yaml, Origin::Database),
                Ok(_) => errors.push(DriverError::Invalid {
                    source_name: format!("database:{name}"),
                    msg: "name in the YAML does not match the stored name".into(),
                }),
                Err(e) => errors.push(e),
            }
        }
        *self.current.write().unwrap() = (Arc::new(set), stored);
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_drivers_compile() {
        let d = Drivers::builtin().unwrap();
        assert_eq!(d.iter().count(), BUILTIN.len());
    }

    /// Typical config lines per driver: the secret goes, the rest stays.
    #[test]
    fn builtin_drivers_mask_secrets() {
        let drivers = Drivers::builtin().unwrap();
        let cases: &[(&str, &str, &str)] = &[
            // Cisco IOS: seen unmasked on a real device.
            (
                "cisco_ios",
                " server-private 10.0.0.9 key 7 0822455D0A16",
                " server-private 10.0.0.9 key 7 <removed>",
            ),
            (
                "cisco_ios",
                " ppp pap sent-username u@isp password 7 0822455D0A16",
                " ppp pap sent-username u@isp password 7 <removed>",
            ),
            (
                "cisco_ios",
                "ip ftp password 7 0822455D0A16",
                "ip ftp password 7 <removed>",
            ),
            (
                "cisco_ios",
                " ppp chap password 0 Plain1",
                " ppp chap password 0 <removed>",
            ),
            (
                "cisco_ios",
                "crypto isakmp key 6 Psk1 address 10.0.0.2",
                "crypto isakmp key <removed> address 10.0.0.2",
            ),
            (
                "cisco_ios",
                " pre-shared-key address 10.0.0.2 key Psk2",
                " pre-shared-key address 10.0.0.2 key <removed>",
            ),
            (
                "cisco_ios",
                " ip ospf message-digest-key 1 md5 7 Ospf1",
                " ip ospf message-digest-key 1 md5 7 <removed>",
            ),
            (
                "cisco_ios",
                " ip ospf authentication-key 7 Ospf2",
                " ip ospf authentication-key 7 <removed>",
            ),
            (
                "cisco_ios",
                " standby 1 authentication md5 key-string 7 Hsrp1",
                " standby 1 authentication md5 key-string 7 <removed>",
            ),
            (
                "cisco_ios",
                "snmp-server user u1 G1 v3 auth sha AuthPw priv aes 128 PrivPw",
                "snmp-server user u1 G1 v3 auth sha <removed> priv aes 128 <removed>",
            ),
            (
                "cisco_ios",
                "ntp authentication-key 1 md5 NtpKey 7",
                "ntp authentication-key 1 md5 <removed> 7",
            ),
            (
                "cisco_ios",
                " wpa-psk ascii 0 WifiPw",
                " wpa-psk ascii 0 <removed>",
            ),
            // Must stay as they are.
            (
                "cisco_ios",
                "service password-encryption",
                "service password-encryption",
            ),
            ("cisco_ios", "key chain OSPF", "key chain OSPF"),
            ("cisco_ios", " key 1", " key 1"),
            (
                "cisco_ios",
                "aaa authentication login default group TAC local",
                "aaa authentication login default group TAC local",
            ),
            (
                "cisco_ios",
                "security passwords min-length 8",
                "security passwords min-length 8",
            ),
            (
                "paloalto_panos",
                "        phash $5$abc$def;",
                "        phash <removed>;",
            ),
            (
                "paloalto_panos",
                "    key -AQ==Zm9vYmFy;",
                "    key <removed>;",
            ),
            ("paloalto_panos", "  pre-shared-key {", "  pre-shared-key {"),
            (
                "paloalto_panos",
                "set mgt-config users admin phash $5$abc",
                "set mgt-config users admin phash <removed>",
            ),
            (
                "paloalto_panos",
                "    community-string public;",
                "    community-string <removed>;",
            ),
            (
                "aruba_aoscx",
                "user admin group administrators password ciphertext AQBapX9",
                "user admin group administrators password ciphertext <removed>",
            ),
            (
                "aruba_aoscx",
                "radius-server host 10.0.0.9 key ciphertext AQBa vrf mgmt",
                "radius-server host 10.0.0.9 key ciphertext <removed> vrf mgmt",
            ),
            (
                "aruba_aoscx",
                "snmp-server community s3cret",
                "snmp-server community <removed>",
            ),
            (
                "aruba_aoss",
                "tacacs-server host 10.0.0.9 key \"Tac Key\"",
                "tacacs-server host 10.0.0.9 key <removed>",
            ),
            (
                "aruba_aoss",
                "snmpv3 user \"u1\" auth sha \"AuthPw\" priv aes \"PrivPw\"",
                "snmpv3 user \"u1\" auth sha <removed> priv aes <removed>",
            ),
            (
                "mikrotik_routeros",
                "/user add name=bk password=Secret1 group=read",
                "/user add name=bk password=<removed> group=read",
            ),
            (
                "mikrotik_routeros",
                "/interface wireless security-profiles set [ find default=yes ] wpa2-pre-shared-key=\"Wifi Pw\"",
                "/interface wireless security-profiles set [ find default=yes ] wpa2-pre-shared-key=<removed>",
            ),
            (
                "mikrotik_routeros",
                "/ip address add address=10.0.0.1/24 interface=ether1",
                "/ip address add address=10.0.0.1/24 interface=ether1",
            ),
            (
                "huawei_vrp",
                " local-user admin password irreversible-cipher $1c$abc$",
                " local-user admin password irreversible-cipher <removed>",
            ),
            (
                "huawei_vrp",
                "snmp-agent community read cipher %^%#abc%^%#",
                "snmp-agent community read cipher <removed>",
            ),
            (
                "huawei_vrp",
                " peer 10.0.0.2 password cipher %^%#xyz%^%#",
                " peer 10.0.0.2 password cipher <removed>",
            ),
            (
                "huawei_vrp",
                "ssh server cipher aes256_ctr aes128_ctr",
                "ssh server cipher aes256_ctr aes128_ctr",
            ),
            (
                "f5_tmos",
                "    encrypted-password $6$salt$hash",
                "    encrypted-password <removed>",
            ),
            ("f5_tmos", "    secret $M$abc==", "    secret <removed>"),
            (
                "f5_tmos",
                "    key /Common/default.key",
                "    key /Common/default.key",
            ),
            (
                "f5_tmos",
                "        preshared-key-encrypted $M$abc==",
                "        preshared-key-encrypted <removed>",
            ),
            (
                "f5_tmos",
                "    admin-encrypted-password \"$M$x\"",
                "    admin-encrypted-password <removed>",
            ),
            ("f5_tmos", "    password-policy {", "    password-policy {"),
            (
                "f5_tmos",
                "    community-name public",
                "    community-name <removed>",
            ),
            (
                "cisco_aireos",
                "config radius auth add 1 10.0.0.9 1812 ascii RadKey",
                "config radius auth add 1 10.0.0.9 1812 ascii <removed>",
            ),
            (
                "cisco_aireos",
                "config snmp community create private",
                "config snmp community create <removed>",
            ),
            (
                "cisco_aireos",
                "config wlan security wpa akm psk set-key ascii WifiPw 3",
                "config wlan security wpa akm psk set-key ascii <removed> 3",
            ),
            (
                "siemens_ruggedcom_ros",
                "#\n# Passwords\n#\nAuth Type, Guest Username, Guest Password, Operator Username, Operator Password, Admin Username, Admin Password\nLocal, guest, Gst1, operator, Op1, admin, Adm1\n\n#\n# System Identification\n#\nSystem Name, Location, Contact\n\"sw1\", \"Sub A\", \"ops\"\n",
                "#\n# Passwords\n#\nAuth Type, Guest Username, Guest Password, Operator Username, Operator Password, Admin Username, Admin Password\n<removed>\n\n#\n# System Identification\n#\nSystem Name, Location, Contact\n\"sw1\", \"Sub A\", \"ops\"\n",
            ),
            (
                "siemens_ruggedcom_ros",
                "#\n# RADIUS Server\n#\nServer, IP Address, Auth UDP Port, Auth Key, Confirm Auth Key\nPrimary, 10.0.0.9, 1812, RadK, RadK\nBackup, 10.0.0.10, 1812, RadK, RadK\n#\n# SNMP Users\n",
                "#\n# RADIUS Server\n#\nServer, IP Address, Auth UDP Port, Auth Key, Confirm Auth Key\n<removed>\n#\n# SNMP Users\n",
            ),
            (
                "siemens_ruggedcom_rox",
                "  auth-key AuthPw1",
                "  auth-key <removed>",
            ),
            (
                "siemens_ruggedcom_rox",
                "   password $1$abcd$efgh",
                "   password <removed>",
            ),
            (
                "siemens_ruggedcom_rox",
                "snmp community public",
                "snmp community <removed>",
            ),
            (
                "opengear",
                "users[0].hashed_password=\"$6$abc$def\"",
                "users[0].hashed_password=\"<removed>\"",
            ),
            (
                "opengear",
                "snmpd.community=\"private\"",
                "snmpd.community=\"<removed>\"",
            ),
            (
                "opengear",
                "auth.radiusPassword=\"RadPw\"",
                "auth.radiusPassword=\"<removed>\"",
            ),
            (
                "opengear",
                "config.users.user1.password $1$abc$def",
                "config.users.user1.password <removed>",
            ),
            (
                "opengear",
                "config.system.snmp.community private",
                "config.system.snmp.community <removed>",
            ),
            (
                "opengear",
                "a\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\nabc\n-----END RSA PRIVATE KEY-----\nb",
                "a\n<removed>\nb",
            ),
            (
                "fortinet_fortios_vdom",
                "        set psksecret ENC abc123",
                "        set psksecret ENC <removed>",
            ),
            (
                "paloalto_panos",
                "                  snmp-community-string Pub1;",
                "                  snmp-community-string <removed>;",
            ),
            (
                "paloalto_panos",
                "set deviceconfig system snmp-setting access-setting version v2c snmp-community-string Pub1",
                "set deviceconfig system snmp-setting access-setting version v2c snmp-community-string <removed>",
            ),
            (
                "dell_os10",
                "username admin password $6$q9QBeYjZ$jfxzVq role sysadmin priv-lvl 15",
                "username admin password <removed> role sysadmin priv-lvl 15",
            ),
            (
                "dell_os10",
                "enable password sha-512 $6$abc$def priv-lvl 15",
                "enable password sha-512 <removed> priv-lvl 15",
            ),
            (
                "dell_os10",
                "snmp-server community Pub1 ro",
                "snmp-server community <removed> ro",
            ),
            (
                "dell_os10",
                "radius-server host 10.0.0.9 key 9 3d4f5a6b",
                "radius-server host 10.0.0.9 key 9 <removed>",
            ),
            (
                "dell_os9",
                "enable secret 5 $1$abc$def",
                "enable secret 5 <removed>",
            ),
            (
                "dell_os9",
                "username admin password 7 1d28e9f33f99cf5c privilege 15",
                "username admin password 7 <removed> privilege 15",
            ),
            (
                "dell_os9",
                "tacacs-server host 10.0.0.9 key 7 9a1f2b3c",
                "tacacs-server host 10.0.0.9 key 7 <removed>",
            ),
            (
                "cisco_sb",
                "username cisco password encrypted 5b0ccc1d4e2f privilege 15",
                "username cisco password encrypted <removed> privilege 15",
            ),
            (
                "cisco_sb",
                "enable password level 15 encrypted 9a8b7c6d",
                "enable password level 15 encrypted <removed>",
            ),
            (
                "cisco_sb",
                "encrypted radius-server host 10.0.0.9 key AbC123== priority 1",
                "encrypted radius-server host 10.0.0.9 key <removed> priority 1",
            ),
            (
                "ruckus_icx",
                "enable super-user-password 8 $1$abc$def",
                "enable super-user-password 8 <removed>",
            ),
            (
                "ruckus_icx",
                "username admin password 8 $1$xyz$uvw",
                "username admin password 8 <removed>",
            ),
            (
                "ruckus_icx",
                "snmp-server community 2 $Sl5kOGlu ro",
                "snmp-server community 2 <removed> ro",
            ),
            (
                "ruckus_icx",
                "tacacs-server key 2 $Sl5kOGlu",
                "tacacs-server key 2 <removed>",
            ),
            (
                "extreme_exos",
                "create account admin admin encrypted \"$5$abc$def\"",
                "create account admin admin encrypted \"<removed>\"",
            ),
            (
                "extreme_exos",
                "configure radius mgmt-access primary server 10.0.0.9 1812 client-ip 10.0.0.1 vr VR-Mgmt shared-secret encrypted \"#$xyz\"",
                "configure radius mgmt-access primary server 10.0.0.9 1812 client-ip 10.0.0.1 vr VR-Mgmt shared-secret encrypted \"<removed>\"",
            ),
            (
                "extreme_voss",
                "snmp-server community \"Pub1\" index first secname \"readview\"",
                "snmp-server community <removed> index first secname \"readview\"",
            ),
            (
                "hpe_comware",
                " password hash $h$6$abc$def",
                " password hash <removed>",
            ),
            (
                "hpe_comware",
                " key authentication cipher $c$3$abcdef",
                " key authentication cipher <removed>",
            ),
            (
                "hpe_comware",
                "snmp-agent community read simple Pub1",
                "snmp-agent community read simple <removed>",
            ),
            (
                "hpe_comware",
                "snmp-agent community write Priv1",
                "snmp-agent community write <removed>",
            ),
            (
                "hpe_comware",
                "snmp-agent usm-user v3 u1 g1 cipher authentication-mode sha $c$3$aaa privacy-mode aes128 $c$3$bbb",
                "snmp-agent usm-user v3 u1 g1 cipher authentication-mode sha <removed> privacy-mode aes128 <removed>",
            ),
            (
                "checkpoint_gaia",
                "set user admin password-hash $6$abc$def",
                "set user admin password-hash <removed>",
            ),
            (
                "checkpoint_gaia",
                "set expert-password-hash $6$abc$def",
                "set expert-password-hash <removed>",
            ),
            (
                "checkpoint_gaia",
                "set snmp community Pub1 read-only",
                "set snmp community <removed> read-only",
            ),
            (
                "checkpoint_gaia",
                "add snmp usm user u1 security-level authPriv auth-pass-type SHA1 auth-pass-phrase Auth1 privacy-pass-type AES128 privacy-pass-phrase Priv1",
                "add snmp usm user u1 security-level authPriv auth-pass-type SHA1 auth-pass-phrase <removed> privacy-pass-type AES128 privacy-pass-phrase <removed>",
            ),
            (
                "vyos",
                "set system login user vyos authentication encrypted-password '$6$abc$def'",
                "set system login user vyos authentication encrypted-password <removed>",
            ),
            (
                "vyos",
                "set vpn ipsec authentication psk p1 secret 'S3cret'",
                "set vpn ipsec authentication psk p1 secret <removed>",
            ),
            (
                "vyos",
                "set service snmp community Pub1 authorization 'ro'",
                "set service snmp community <removed> authorization 'ro'",
            ),
            (
                "vyos",
                "set interfaces wireguard wg0 private-key 'aGVsbG8='",
                "set interfaces wireguard wg0 private-key <removed>",
            ),
            (
                "nokia_sros",
                "            password \"hU0Ft3E/gHE\" hash2",
                "            password \"<removed>\" hash2",
            ),
            (
                "nokia_sros",
                "            community \"Pub1\" r version both",
                "            community \"<removed>\" r version both",
            ),
            (
                "nokia_sros_md",
                "                password \"$2y$10$abc\"",
                "                password \"<removed>\"",
            ),
            (
                "nokia_sros_md",
                "                authentication-key \"Kx1\" hash2",
                "                authentication-key \"<removed>\" hash2",
            ),
            (
                "cumulus_linux",
                "nv set system aaa user cumulus hashed-password '$6$abc$def'",
                "nv set system aaa user cumulus hashed-password <removed>",
            ),
            (
                "cumulus_linux",
                "nv set service snmp-server readonly-community Pub1 access any",
                "nv set service snmp-server readonly-community <removed> access any",
            ),
            (
                "cumulus_linux",
                "nv set vrf default router bgp neighbor 10.0.0.2 password 'B1'",
                "nv set vrf default router bgp neighbor 10.0.0.2 password <removed>",
            ),
            (
                "alliedtelesis_awplus",
                "username manager privilege 15 password 8 $1$abc$def",
                "username manager privilege 15 password 8 <removed>",
            ),
            (
                "alliedtelesis_awplus",
                "radius-server host 10.0.0.9 key 8 xyz123",
                "radius-server host 10.0.0.9 key 8 <removed>",
            ),
            (
                "alliedtelesis_awplus",
                "snmp-server community Pub1 ro",
                "snmp-server community <removed> ro",
            ),
        ];
        for (name, input, want) in cases {
            let d = drivers
                .get(name)
                .unwrap_or_else(|| panic!("no driver {name}"));
            // The full path a backup takes: driver rules, then the safety net.
            let got = crate::secrets::mask(Some(&d), input);
            assert_eq!(&got, want, "{name}");
        }
    }

    /// Prompts as each device shows them; the last line of output is
    /// checked against these while waiting.
    #[test]
    fn builtin_drivers_match_their_prompts() {
        let drivers = Drivers::builtin().unwrap();
        let cases: &[(&str, &str, bool)] = &[
            ("dell_os10", "OS10# ", true),
            ("dell_os10", "OS10(config)# ", true),
            ("dell_os9", "Dell-S4048> ", true),
            ("dell_os9", "Dell-S4048#", true),
            ("cisco_sb", "switch1a2b3c#", true),
            (
                "cisco_sb",
                "More: <space>,  Quit: q or CTRL+Z, One line: <return> ",
                false,
            ),
            ("ruckus_icx", "SSH@ICX7150-48P Router#", true),
            ("ruckus_icx", "ICX7450-48 Switch>", true),
            ("extreme_exos", "X440G2-48p-10G4.1 # ", true),
            ("extreme_exos", "* X440G2-48p-10G4.2 # ", true),
            ("extreme_exos", "* Slot-1 Stack.3 # ", true),
            ("extreme_exos", "# Module devmgr configuration.", false),
            ("extreme_voss", "VSP-8404:1>", true),
            ("extreme_voss", "VSP-8404:1#", true),
            ("extreme_voss", "VSP-8404:1(config)#", true),
            ("hpe_comware", "<HPE-5130>", true),
            ("hpe_comware", "[HPE-5130]", true),
            ("hpe_comware", "RBM_P<FW1>", true),
            ("hpe_comware", " version 7.1.064, Release 3506P10", false),
            ("checkpoint_gaia", "gw-01> ", true),
            ("checkpoint_gaia", "gw-01:0> ", true),
            ("checkpoint_gaia", "[Expert@gw-01:0]# ", false),
            ("vyos", "vyos@vyos:~$ ", true),
            ("vyos", "ubnt@edge-rtr:~$ ", true),
            ("nokia_sros", "A:pe1# ", true),
            ("nokia_sros", "*A:pe1# ", true),
            ("nokia_sros", "A:pe1>config# ", true),
            (
                "nokia_sros",
                "#--------------------------------------------------",
                false,
            ),
            ("nokia_sros_md", "A:admin@pe1# ", true),
            ("nokia_sros_md", "[/]", false),
            ("cumulus_linux", "cumulus@leaf01:mgmt:~$ ", true),
            ("alliedtelesis_awplus", "awplus> ", true),
            ("alliedtelesis_awplus", "awplus#", true),
        ];
        for (name, line, want) in cases {
            let d = drivers.get(name).unwrap();
            assert_eq!(d.prompt.is_match(line), *want, "{name}: {line:?}");
        }
    }

    /// FortiGate signature databases update daily; they must not count as
    /// a configuration change. Versions and identity stay.
    #[test]
    fn fortios_status_drops_daily_database_versions() {
        let status = "Version: FortiGate-100F v7.2.8,build1639,240313 (GA.M)\n\
Firmware Signature: certified\n\
Virus-DB: 92.08722(2026-12-09 01:30)\n\
Extended DB: 92.08721(2026-12-09 01:29)\n\
AV AI/ML Model: 2.17146(2026-12-08 22:53)\n\
IPS-DB: 28.00971(2026-12-08 01:00)\n\
IPS-ETDB: 0.00000(2001-01-01 00:00)\n\
APP-DB: 28.00971(2026-12-08 01:00)\n\
INDUSTRIAL-DB: 28.00971(2026-12-08 01:00)\n\
IPS Malicious URL Database: 5.00187(2026-12-09 00:44)\n\
IoT-Detect: 28.00968(2026-12-07 23:57)\n\
Security Rating Version: 1.00078(2026-12-01 10:00)\n\
Serial-Number: FG100FTK00000000\n\
Hostname: FGT1\n\
Virtual domain configuration: multiple\n\
Current HA mode: a-p, master\n";
        let want = "Version: FortiGate-100F v7.2.8,build1639,240313 (GA.M)\n\
Firmware Signature: certified\n\
Serial-Number: FG100FTK00000000\n\
Hostname: FGT1\n\
Virtual domain configuration: multiple\n\
Current HA mode: a-p, master\n";
        let drivers = Drivers::builtin().unwrap();
        for name in ["fortinet_fortios", "fortinet_fortios_vdom"] {
            let d = drivers.get(name).unwrap();
            let c = d
                .commands
                .iter()
                .find(|c| c.cmd == "get system status")
                .unwrap();
            let got = c
                .cleanup
                .iter()
                .fold(status.to_string(), |t, r| r.apply(&t));
            assert_eq!(got, want, "{name}");
        }
    }

    #[test]
    fn rule_without_replace_removes_lines() {
        let r = Rule {
            re: RegexBuilder::new("^! Last")
                .multi_line(true)
                .build()
                .unwrap(),
            replace: None,
        };
        assert_eq!(r.apply("a\n! Last change\nb\n"), "a\nb\n");
    }

    #[test]
    fn rejects_bad_regex_with_location() {
        let err = Driver::from_yaml("name: x\nprompt: '('\ncommands: [show]\n", "t").unwrap_err();
        assert!(err.to_string().contains("prompt"), "{err}");
    }

    #[test]
    fn stored_drivers_override_and_revert() {
        let live = LiveDrivers::new(Drivers::builtin().unwrap());
        let yaml = "name: cisco_ios\nprompt: '^x#$'\ncommands: [show run]\n";
        assert!(
            live.apply_stored(vec![("cisco_ios".into(), yaml.into())])
                .is_empty()
        );
        let cur = live.current();
        let e = cur.entry("cisco_ios").unwrap();
        assert_eq!(e.origin, Origin::Database);
        assert_eq!(e.overrides.as_ref().unwrap().origin, Origin::Builtin);
        // Broken or mismatched rows are skipped, not fatal.
        let errs = live.apply_stored(vec![
            ("other".into(), yaml.into()),
            ("bad".into(), "{".into()),
        ]);
        assert_eq!(errs.len(), 2);
        assert_eq!(
            live.current().entry("cisco_ios").unwrap().origin,
            Origin::Builtin
        );
    }
}
