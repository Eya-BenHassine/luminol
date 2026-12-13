//! Rule files: Sigma-style metadata in YAML, naming a detector written in Rust.
//!
//! luminol does not evaluate Sigma detection logic. A rule file carries the metadata of a Sigma
//! rule (title, id, status, tags with the ATT&CK mapping, level, false positives) and, under
//! `detection`, the name of a built-in detector and its thresholds.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// The rules shipped with luminol, embedded so that the binary works from any directory. In
/// directory name order, as [`load_rules`] reads them.
const BUILTIN: [(&str, &str); 4] = [
    (
        "rules/port_scan/rule.yml",
        include_str!("../../../rules/port_scan/rule.yml"),
    ),
    (
        "rules/pq_readiness/rule.yml",
        include_str!("../../../rules/pq_readiness/rule.yml"),
    ),
    (
        "rules/ssh_connections/rule.yml",
        include_str!("../../../rules/ssh_connections/rule.yml"),
    ),
    (
        "rules/suspicious_dns/rule.yml",
        include_str!("../../../rules/suspicious_dns/rule.yml"),
    ),
];

/// The file every rule directory holds.
pub const RULE_FILE: &str = "rule.yml";

/// Longest rule file read, far above what a rule needs, so that a wrong path cannot make
/// luminol read a large file.
const MAX_RULE_FILE_BYTES: u64 = 64 * 1024;

/// Longest window a rule may ask for. Windows hold events in memory until they slide past.
const MAX_WINDOW_SECONDS: u32 = 24 * 60 * 60;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub title: String,
    pub id: String,
    pub status: Status,
    pub description: String,
    pub author: String,
    pub date: String,
    #[serde(default)]
    pub references: Vec<String>,
    /// Sigma tags. `attack.tNNNN` tags give the ATT&CK techniques; at least one is required.
    pub tags: Vec<String>,
    pub level: Level,
    #[serde(default)]
    pub falsepositives: Vec<String>,
    pub detection: Detection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Experimental,
    Test,
    Stable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// The detector a rule runs, and its thresholds.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(
    tag = "detector",
    content = "parameters",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Detection {
    PortScan(PortScanParameters),
    SshConnections(SshConnectionsParameters),
    SuspiciousDns(SuspiciousDnsParameters),
    /// Takes no parameters.
    PqReadiness,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortScanParameters {
    pub min_targets: u32,
    pub window_seconds: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshConnectionsParameters {
    pub min_connections: u32,
    pub window_seconds: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuspiciousDnsParameters {
    pub min_label_bytes: u32,
    pub min_entropy_label_bytes: u32,
    /// Bits per byte, at most 8.
    pub min_entropy: f64,
}

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("{origin}: {message}")]
    Invalid { origin: String, message: String },
    #[error("cannot read {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl Rule {
    /// Parses and checks one rule file. `origin` names it in errors.
    ///
    /// # Errors
    ///
    /// Returns [`RuleError::Invalid`] when the text is not a rule file or a value is out of
    /// range.
    pub fn parse(origin: &str, text: &str) -> Result<Self, RuleError> {
        let invalid = |message: String| RuleError::Invalid {
            origin: origin.to_owned(),
            message,
        };
        let rule: Self = serde_saphyr::from_str(text).map_err(|err| invalid(err.to_string()))?;
        rule.check().map_err(invalid)?;
        Ok(rule)
    }

    /// The ATT&CK technique ids in the tags, such as `T1071.004` for `attack.t1071.004`.
    #[must_use]
    pub fn attack(&self) -> Vec<String> {
        self.tags
            .iter()
            .filter_map(|tag| tag.strip_prefix("attack.t"))
            .map(|technique| format!("T{technique}"))
            .collect()
    }

    fn check(&self) -> Result<(), String> {
        if self.id.is_empty()
            || !self
                .id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(format!(
                "id {:?} must be lowercase letters, digits and dashes",
                self.id
            ));
        }
        if self.attack().is_empty() {
            return Err(format!(
                "rule {} has no attack.tNNNN tag: every rule maps to ATT&CK",
                self.id
            ));
        }
        for technique in self.attack() {
            let digits = technique.trim_start_matches('T');
            if !digits
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            {
                return Err(format!(
                    "rule {}: {technique} is not a technique id",
                    self.id
                ));
            }
        }

        let positive = |name: &str, value: u32| {
            if value == 0 {
                Err(format!("rule {}: {name} must be at least 1", self.id))
            } else {
                Ok(())
            }
        };
        let window = |value: u32| {
            positive("window_seconds", value)?;
            if value > MAX_WINDOW_SECONDS {
                return Err(format!(
                    "rule {}: window_seconds is at most {MAX_WINDOW_SECONDS}",
                    self.id
                ));
            }
            Ok(())
        };
        match self.detection {
            Detection::PortScan(parameters) => {
                positive("min_targets", parameters.min_targets)?;
                window(parameters.window_seconds)
            }
            Detection::SshConnections(parameters) => {
                positive("min_connections", parameters.min_connections)?;
                window(parameters.window_seconds)
            }
            Detection::SuspiciousDns(parameters) => {
                positive("min_label_bytes", parameters.min_label_bytes)?;
                positive(
                    "min_entropy_label_bytes",
                    parameters.min_entropy_label_bytes,
                )?;
                if !(parameters.min_entropy > 0.0 && parameters.min_entropy <= 8.0) {
                    return Err(format!(
                        "rule {}: min_entropy is in bits per byte, above 0 and at most 8",
                        self.id
                    ));
                }
                Ok(())
            }
            Detection::PqReadiness => Ok(()),
        }
    }
}

/// The rules shipped with luminol.
///
/// # Errors
///
/// Fails only if a shipped rule is broken, which the test suite rules out.
pub fn builtin_rules() -> Result<Vec<Rule>, RuleError> {
    let rules = BUILTIN
        .iter()
        .map(|(origin, text)| Rule::parse(origin, text))
        .collect::<Result<Vec<_>, _>>()?;
    unique(rules)
}

/// Reads `rule.yml` from each directory directly under `dir`, in name order.
///
/// # Errors
///
/// Returns an error if a directory cannot be listed, a rule file cannot be read or is invalid,
/// or two rules share an id.
pub fn load_rules(dir: &Path) -> Result<Vec<Rule>, RuleError> {
    let io = |path: &Path| {
        let path = path.to_owned();
        move |source| RuleError::Io { path, source }
    };
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(io(dir))? {
        let path = entry.map_err(io(dir))?.path().join(RULE_FILE);
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort();

    let mut rules = Vec::new();
    for path in files {
        let size = fs::metadata(&path).map_err(io(&path))?.len();
        if size > MAX_RULE_FILE_BYTES {
            return Err(RuleError::Invalid {
                origin: path.display().to_string(),
                message: format!("{size} bytes, more than a rule file may hold"),
            });
        }
        let text = fs::read_to_string(&path).map_err(io(&path))?;
        rules.push(Rule::parse(&path.display().to_string(), &text)?);
    }
    unique(rules)
}

fn unique(rules: Vec<Rule>) -> Result<Vec<Rule>, RuleError> {
    for (index, rule) in rules.iter().enumerate() {
        if rules
            .iter()
            .skip(index + 1)
            .any(|other| other.id == rule.id)
        {
            return Err(RuleError::Invalid {
                origin: rule.id.clone(),
                message: "two rules share this id".to_owned(),
            });
        }
    }
    Ok(rules)
}
