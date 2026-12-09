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
    prompt: String,
    /// Prefix for the section headers Confvault inserts between commands.
    #[serde(default = "default_comment")]
    comment: String,
    #[serde(default)]
    pager: Option<PagerSpec>,
    #[serde(default)]
    enable: Option<EnableSpec>,
    /// Commands run first to set up the session; their output is discarded.
    #[serde(default)]
    pre_commands: Vec<String>,
    commands: Vec<CommandSpec>,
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
struct EnableSpec {
    /// Prompt regex meaning "not yet privileged".
    when: String,
    #[serde(default = "default_enable_command")]
    command: String,
    password_prompt: String,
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
pub struct Command {
    pub cmd: String,
    pub cleanup: Vec<Rule>,
}

#[derive(Debug)]
pub struct Driver {
    pub name: String,
    pub description: String,
    pub prompt: Regex,
    pub comment: String,
    pub pager: Option<Pager>,
    pub enable: Option<Enable>,
    pub pre_commands: Vec<String>,
    pub commands: Vec<Command>,
    pub cleanup: Vec<Rule>,
    pub secrets: Vec<Rule>,
    pub exit: Option<String>,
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
        if spec.commands.is_empty() {
            return Err(invalid("commands must not be empty"));
        }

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
                }),
                CommandSpec::Full { cmd, cleanup } => Ok(Command {
                    cleanup: rules(&format!("commands[{i}].cleanup"), cleanup)?,
                    cmd,
                }),
            })
            .collect::<Result<Vec<_>, DriverError>>()?;

        Ok(Driver {
            prompt: re("prompt", &spec.prompt)?,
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
            pre_commands: spec.pre_commands,
            commands,
            exit: spec.exit,
        })
    }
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
