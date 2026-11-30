//! SARIF 2.1.0 report rendering.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::core::package::Severity;
use crate::output::ReportData;
use crate::vulnerability::models::MatchConfidence;

/// Render a SARIF 2.1.0 document.
pub fn render(data: &ReportData) -> serde_json::Result<String> {
    let mut rule_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut rules = Vec::new();
    for finding in &data.vulnerabilities {
        let rule_id = finding.finding.canonical_id();
        if rule_index.contains_key(&rule_id) {
            continue;
        }
        let index = rules.len();
        rule_index.insert(rule_id.clone(), index);
        let level = sarif_level(finding.finding.severity);
        let score = security_severity(finding.finding.severity, finding.finding.cvss_score);
        let mut rule = json!({
            "id": rule_id,
            "name": finding.finding.id,
            "shortDescription": {
                "text": finding.finding.summary.clone().unwrap_or_else(|| finding.finding.id.clone())
            },
            "fullDescription": {
                "text": finding.finding.details.clone()
                    .or_else(|| finding.finding.summary.clone())
                    .unwrap_or_else(|| finding.finding.id.clone())
            },
            "defaultConfiguration": { "level": level },
            "properties": {
                "tags": ["security", finding.ecosystem.as_str(), finding.finding.severity.as_str().to_ascii_lowercase()],
                "security-severity": score,
                "precision": rule_precision(data, &rule_id)
            }
        });
        if let Some(reference) = finding
            .finding
            .references
            .iter()
            .find(|url| url.starts_with("https://") || url.starts_with("http://"))
        {
            rule["helpUri"] = Value::String(reference.clone());
        }
        rules.push(rule);
    }

    let mut results = Vec::new();
    for finding in &data.vulnerabilities {
        let rule_id = finding.finding.canonical_id();
        let Some(rule_index) = rule_index.get(&rule_id).copied() else {
            continue;
        };
        let level = sarif_level(finding.finding.severity);
        let fixed = if finding.finding.fixed_versions.is_empty() {
            String::new()
        } else {
            format!(" Fixed in: {}.", finding.finding.fixed_versions.join(", "))
        };
        let message = format!(
            "{}@{} is affected by {} ({}).{}",
            finding.package,
            finding.version.as_deref().unwrap_or("unknown"),
            rule_id,
            finding.finding.severity.as_str(),
            fixed
        );
        let mut properties = json!({
            "package": finding.package,
            "package_id": finding.package_id,
            "version": finding.version,
            "ecosystem": finding.ecosystem.as_str(),
            "severity": finding.finding.severity.as_str(),
            "advisory_id": finding.finding.id,
            "aliases": finding.finding.aliases,
            "fixed_versions": finding.finding.fixed_versions,
            "dependency_paths": finding.paths,
        });
        if let Some(score) = finding.finding.cvss_score {
            properties["cvss_score"] = json!(score);
        }
        if let Some(vector) = &finding.finding.cvss_vector {
            properties["cvss_vector"] = json!(vector);
        }
        properties["match_confidence"] = json!(finding.finding.match_confidence);
        properties["check_status"] = json!(finding.check_status.as_str());
        properties["affected_ranges"] = json!(finding.finding.affected_ranges);
        if let Some(note) = &finding.check_note {
            properties["check_note"] = json!(note);
        }
        if finding.finding.match_confidence == MatchConfidence::Uncertain {
            properties["uncertain_reason"] =
                json!("at least one affected version range could not be evaluated");
        } else if let Some(note) = &finding.check_note {
            properties["uncertain_reason"] = json!(note);
        }
        let package_label = match &finding.version {
            Some(version) => format!("{}@{}", finding.package, version),
            None => finding.package.clone(),
        };
        if let Some(priority) = data
            .prioritized_vulnerabilities
            .iter()
            .find(|item| item.advisory == finding.finding.id && item.package == package_label)
        {
            properties["priority_tier"] = json!(priority.tier.as_str());
            properties["priority_rank"] = json!(priority.rank);
            properties["direct_dependency"] = json!(priority.direct);
            properties["dependency_depth"] = json!(priority.depth);
            properties["fixed_version_available"] = json!(priority.fixed_version_available);
            properties["priority_rationale"] = json!(priority.rationale);
            if let Some(reachability) = priority.reachability {
                properties["reachability"] = json!(reachability.as_str());
                if let Some(assessment) = data
                    .reachability
                    .as_ref()
                    .and_then(|analysis| analysis.packages.get(&finding.package_id))
                {
                    properties["reachability_confidence"] = json!(assessment.confidence.as_str());
                }
            }
        }
        results.push(json!({
            "ruleId": rule_id,
            "ruleIndex": rule_index,
            "level": level,
            "message": { "text": message },
            "locations": [{
                "logicalLocations": [{
                    "fullyQualifiedName": finding.package_id,
                    "kind": "package",
                    "name": finding.package,
                }]
            }],
            "partialFingerprints": {
                "rcheckPackageAdvisory/v1": format!("{}:{}", finding.package_id, rule_id)
            },
            "properties": properties,
        }));
    }

    let notifications = data
        .completeness
        .reasons
        .iter()
        .map(|reason| {
            json!({
                "level": "warning",
                "message": { "text": reason }
            })
        })
        .collect::<Vec<_>>();
    let invocation = json!({
        "executionSuccessful": data.completeness.complete,
        "toolExecutionNotifications": notifications,
        "properties": {
            "depth_limit_reached": data.completeness.depth_limit_reached,
            "package_limit_reached": data.completeness.package_limit_reached,
        }
    });

    let mut check_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for package in &data.packages {
        *check_counts
            .entry(package.node.vulnerability_status.as_str())
            .or_default() += 1;
    }
    let run = json!({
        "tool": {
            "driver": {
                "name": "RCheck",
                "fullName": "RCheck dependency analyzer",
                "version": data.tool.version,
                "informationUri": data.tool.information_uri,
                "rules": rules,
            }
        },
        "invocations": [invocation],
        "results": results,
        "properties": {
            "schema_version": data.schema_version,
            "project": {
                "name": data.project.name,
                "path": data.project.path,
                "scanned_at": data.project.scanned_at.to_rfc3339(),
            },
            "summary": {
                "packages": data.summary.stats.total_packages,
                "direct_packages": data.summary.stats.direct_packages,
                "transitive_packages": data.summary.stats.transitive_packages,
                "findings": data.summary.findings,
                "vulnerable_packages": data.summary.stats.vulnerable_packages,
                "risk": data.summary.risk,
                "scan_complete": data.completeness.complete,
            },
            "resolution_summary": data.resolution_summary,
            "classification_summary": data.classification_summary,
            "risk_intelligence": data.risk_intelligence,
            "prioritized_vulnerabilities": data.prioritized_vulnerabilities,
            "unchecked_packages": data.unchecked_packages,
            "unchecked_details": data.unchecked_details,
            "check_status_counts": check_counts,
            "reachability": data.reachability,
            "configuration": data.configuration,
            "workspaces": data.project.workspaces,
            "outdated": data.outdated,
            "filters": data.filters,
        }
    });

    let document = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    });
    serde_json::to_string_pretty(&document)
}

/// SARIF precision reflects how confidently an advisory range was matched.
/// Findings with unparsed ranges are reported with normal rather than high
/// precision so consumers do not overstate certainty.
fn rule_precision(data: &ReportData, rule_id: &str) -> &'static str {
    if data.vulnerabilities.iter().any(|finding| {
        finding.finding.canonical_id() == rule_id
            && finding.finding.match_confidence == MatchConfidence::Uncertain
    }) {
        "normal"
    } else {
        "high"
    }
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium | Severity::Unknown => "warning",
        Severity::Low => "note",
        Severity::None => "none",
    }
}

fn security_severity(severity: Severity, cvss: Option<f64>) -> String {
    let score = cvss.unwrap_or(match severity {
        Severity::Critical => 9.5,
        Severity::High => 8.0,
        Severity::Medium => 5.5,
        Severity::Low => 3.0,
        Severity::None | Severity::Unknown => 0.0,
    });
    format!("{score:.1}")
}
