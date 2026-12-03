use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

const BUILTIN_RULE_FILES: &[(&str, &str)] = &[
    (
        "prompt_injection.yaml",
        include_str!("../rules/prompt_injection.yaml"),
    ),
    (
        "path_traversal.yaml",
        include_str!("../rules/path_traversal.yaml"),
    ),
    (
        "exfiltration.yaml",
        include_str!("../rules/exfiltration.yaml"),
    ),
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub description: String,
    pub pattern: String,
    #[serde(default = "default_severity")]
    pub severity: String,
}

fn default_severity() -> String {
    "high".to_owned()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RulesConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub allowlist: Vec<String>,
}

fn default_version() -> u32 {
    1
}

impl RulesConfig {
    pub fn load() -> Result<Self> {
        let mut config = Self {
            version: 1,
            ..Self::default()
        };
        let builtin_dir = Path::new("rules");
        let loaded_runtime_files = if builtin_dir.is_dir() {
            let entries = fs::read_dir(builtin_dir)
                .with_context(|| format!("failed to read {}", builtin_dir.display()))?;
            let mut paths: Vec<PathBuf> = entries
                .map(|entry| {
                    entry
                        .with_context(|| {
                            format!("failed to read an entry in {}", builtin_dir.display())
                        })
                        .map(|entry| entry.path())
                })
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
                .collect();
            paths.sort();
            for path in paths {
                let part = Self::read_file(&path)?;
                config.merge(part);
            }
            true
        } else {
            false
        };
        if !loaded_runtime_files {
            for (_, contents) in BUILTIN_RULE_FILES {
                config.merge(Self::parse(contents, "embedded rule file")?);
            }
        }

        if let Some(home) = dirs::home_dir() {
            let home_config = home.join(".config/chachawall/chacha.yaml");
            if home_config.is_file() {
                config.merge(Self::read_file(&home_config)?);
            }
        }
        let local_config = Path::new("chacha.yaml");
        if local_config.is_file() {
            config.merge(Self::read_file(local_config)?);
        }
        Ok(config)
    }

    pub fn from_yaml(contents: &str) -> Result<Self> {
        Self::parse(contents, "rule configuration")
    }

    fn read_file(path: &Path) -> Result<Self> {
        let contents = fs::read_to_string(path)
            .with_context(|| format!("failed to read rule configuration {}", path.display()))?;
        Self::parse(&contents, &path.display().to_string())
    }

    fn parse(contents: &str, source: &str) -> Result<Self> {
        let config: Self =
            serde_yml::from_str(contents).with_context(|| format!("invalid YAML in {source}"))?;
        if config.version != 1 {
            anyhow::bail!("{source} uses unsupported rule version {}", config.version);
        }
        Ok(config)
    }

    fn merge(&mut self, next: Self) {
        let mut rules = BTreeMap::new();
        for rule in self.rules.drain(..).chain(next.rules) {
            rules.insert(rule.id.clone(), rule);
        }
        self.rules = rules.into_values().collect();
        for pattern in next.allowlist {
            if !self.allowlist.contains(&pattern) {
                self.allowlist.push(pattern);
            }
        }
    }
}
