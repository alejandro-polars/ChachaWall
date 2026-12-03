use crate::detector::Finding;
use colored::Colorize;
use serde::Serialize;

#[derive(Serialize)]
struct JsonAlert<'a> {
    event: &'static str,
    rule_id: &'a str,
    severity: &'a str,
    description: &'a str,
    location: &'a str,
}

pub fn report(finding: &Finding, json_log: bool) {
    if json_log {
        let event = JsonAlert {
            event: "chachawall_detection",
            rule_id: &finding.rule_id,
            severity: &finding.severity,
            description: &finding.description,
            location: &finding.location,
        };
        match serde_json::to_string(&event) {
            Ok(line) => eprintln!("{line}"),
            Err(error) => eprintln!("ChachaWall: failed to encode alert: {error}"),
        }
    } else {
        eprintln!(
            "{} {} [{}:{}] {} ({})",
            "ChachaWall".cyan().bold(),
            "DETECTION".red().bold(),
            finding.rule_id,
            finding.severity,
            finding.description,
            finding.location
        );
    }
}
