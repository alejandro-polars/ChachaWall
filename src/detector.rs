use crate::rules::{Rule, RulesConfig};
use anyhow::{Context, Result};
use regex::Regex;
use serde::Serialize;
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub description: String,
    pub severity: String,
    pub location: String,
}

#[derive(Debug)]
struct CompiledRule {
    rule: Rule,
    pattern: Regex,
}

#[derive(Debug)]
pub struct Detector {
    rules: Vec<CompiledRule>,
    allowlist: Vec<Regex>,
}

impl Detector {
    pub fn new(config: RulesConfig) -> Result<Self> {
        let rules = config
            .rules
            .into_iter()
            .map(|rule| {
                let pattern = Regex::new(&rule.pattern)
                    .with_context(|| format!("invalid regex in rule `{}`", rule.id))?;
                Ok(CompiledRule { rule, pattern })
            })
            .collect::<Result<Vec<_>>>()?;
        let allowlist = config
            .allowlist
            .into_iter()
            .map(|pattern| Regex::new(&pattern).context("invalid regex in allowlist"))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { rules, allowlist })
    }

    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.rules.iter().map(|compiled| &compiled.rule)
    }

    pub fn inspect_text(&self, text: &str, location: &str) -> Vec<Finding> {
        let normalized: String = text.nfkc().collect();
        if self
            .allowlist
            .iter()
            .any(|pattern| pattern.is_match(&normalized))
        {
            return Vec::new();
        }
        let mut findings = Vec::new();
        if normalized.chars().any(is_unicode_tag) {
            findings.push(Finding {
                rule_id: "unicode-tag".to_owned(),
                description: "Unicode tag characters can conceal instructions".to_owned(),
                severity: "high".to_owned(),
                location: location.to_owned(),
            });
        }
        if normalized.chars().any(is_zero_width) {
            findings.push(Finding {
                rule_id: "zero-width".to_owned(),
                description: "Zero-width characters can conceal instructions".to_owned(),
                severity: "medium".to_owned(),
                location: location.to_owned(),
            });
        }
        for compiled in &self.rules {
            if compiled.pattern.is_match(&normalized) {
                findings.push(Finding {
                    rule_id: compiled.rule.id.clone(),
                    description: compiled.rule.description.clone(),
                    severity: compiled.rule.severity.clone(),
                    location: location.to_owned(),
                });
            }
        }
        findings
    }

    pub fn inspect_json(&self, value: &serde_json::Value, location: &str) -> Vec<Finding> {
        self.inspect_text(&value.to_string(), location)
    }
}

fn is_unicode_tag(ch: char) -> bool {
    matches!(ch as u32, 0xE0000..=0xE007F)
}

fn is_zero_width(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFE20..=0xFE2F
            | 0xE0100..=0xE01EF
    )
}
