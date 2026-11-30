//! Structural validation of generated SARIF 2.1.0 documents.
//!
//! The default suite is offline, so these tests check the SARIF 2.1.0
//! requirements that can be asserted locally: version and schema identifier,
//! required object members, enums, rule/result index consistency, unique rule
//! ids, absolute help URIs, deterministic output and agreement with the JSON
//! report. To run an external validator independently:
//!
//! ```sh
//! rcheck report . --format sarif --output report.sarif
//! sarif_multitool validate report.sarif
//! ```

use std::collections::BTreeSet;

use serde_json::Value;

use rcheck::core::graph::{DependencyGraph, ProjectInfo};
use rcheck::core::package::{
    DependencyType, Ecosystem, ResolutionStatus, Severity, VulnerabilityCheckStatus,
};
use rcheck::output::{json as json_report, sarif, ReportContext, ReportData};
use rcheck::vulnerability::models::{MatchConfidence, VulnerabilityFinding};

fn timestamp() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("valid timestamp")
}

fn finding(id: &str, severity: Severity, confidence: MatchConfidence) -> VulnerabilityFinding {
    VulnerabilityFinding {
        id: id.to_string(),
        aliases: vec!["CVE-2026-0001".to_string()],
        cve: Some("CVE-2026-0001".to_string()),
        ghsa: None,
        summary: Some("Example advisory".to_string()),
        details: None,
        severity,
        cvss_score: Some(8.1),
        cvss_vector: None,
        affected_ranges: Vec::new(),
        fixed_versions: vec!["1.2.4".to_string()],
        references: vec!["https://example.test/advisory".to_string()],
        published: None,
        modified: None,
        source: "OSV".to_string(),
        match_confidence: confidence,
    }
}

fn data(uncertain: bool) -> ReportData {
    let mut graph = DependencyGraph::new(ProjectInfo {
        name: "sarif-fixture".to_string(),
        path: "/fixture".to_string(),
        scanned_at: timestamp(),
        tool_version: "test".to_string(),
        ecosystems: vec![Ecosystem::PyPI],
        workspaces: Vec::new(),
    });
    let mut node = rcheck::core::package::PackageNode::new(
        "demo",
        Some("1.2.3".to_string()),
        Ecosystem::PyPI,
        DependencyType::Runtime,
        ResolutionStatus::Resolved,
    );
    node.direct = true;
    node.vulnerability_status = VulnerabilityCheckStatus::Vulnerable;
    node.vulnerabilities = vec![finding(
        "GHSA-test-0001",
        Severity::High,
        if uncertain {
            MatchConfidence::Uncertain
        } else {
            MatchConfidence::Exact
        },
    )];
    let child = graph.insert_node(node);
    graph.add_root_edge(
        child,
        &rcheck::core::dependency::DependencySpec::new(
            Ecosystem::PyPI,
            "demo",
            Some("==1.2.3".to_string()),
            DependencyType::Runtime,
        ),
    );
    let stats = graph.stats();
    let risk = rcheck::analysis::risk::assess_risk(&graph, &stats);
    ReportData::build_with_context(
        &graph,
        &stats,
        &risk,
        &ReportContext {
            profile: Some("test".to_string()),
            coalescing: true,
            ..ReportContext::default()
        },
    )
}

fn at<'a>(value: &'a Value, path: &[&str]) -> &'a Value {
    let mut current = value;
    for key in path {
        current = current
            .get(*key)
            .unwrap_or_else(|| panic!("missing SARIF member {key} in {}", path.join(".")));
    }
    current
}

fn as_array<'a>(value: &'a Value, path: &[&str]) -> &'a Vec<Value> {
    at(value, path)
        .as_array()
        .unwrap_or_else(|| panic!("{} must be an array", path.join(".")))
}

fn validate_structure(document: &Value) {
    assert_eq!(document["version"], "2.1.0");
    assert_eq!(
        document["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    let runs = as_array(document, &["runs"]);
    assert!(!runs.is_empty(), "SARIF requires at least one run");
    for run in runs {
        let driver = &run["tool"]["driver"];
        assert!(driver["name"].as_str().is_some_and(|name| !name.is_empty()));
        assert!(driver["version"].as_str().is_some_and(|v| !v.is_empty()));
        let rules = as_array(run, &["tool", "driver", "rules"]);
        let mut rule_ids = BTreeSet::new();
        for rule in rules {
            let id = rule["id"].as_str().expect("rule.id is a string");
            assert!(!id.is_empty());
            assert!(rule_ids.insert(id), "SARIF rule ids must be unique");
            assert!(rule["shortDescription"]["text"].as_str().is_some());
            assert!(rule["fullDescription"]["text"].as_str().is_some());
            let level = rule["defaultConfiguration"]["level"]
                .as_str()
                .expect("defaultConfiguration.level");
            assert!(matches!(level, "none" | "note" | "warning" | "error"));
            let precision = rule["properties"]["precision"]
                .as_str()
                .expect("rule precision");
            assert!(matches!(precision, "high" | "normal" | "low"));
            let score = rule["properties"]["security-severity"]
                .as_str()
                .expect("security-severity is a string")
                .parse::<f64>()
                .expect("security-severity is numeric");
            assert!((0.0..=10.0).contains(&score));
            if let Some(uri) = rule["helpUri"].as_str() {
                assert!(uri.starts_with("https://") || uri.starts_with("http://"));
            }
        }
        let invocations = as_array(run, &["invocations"]);
        assert!(!invocations.is_empty());
        for invocation in invocations {
            assert!(invocation["executionSuccessful"].is_boolean());
            let notifications = invocation["toolExecutionNotifications"]
                .as_array()
                .expect("notifications array");
            for notification in notifications {
                let level = notification["level"].as_str().expect("notification level");
                assert!(matches!(level, "none" | "note" | "warning" | "error"));
                assert!(notification["message"]["text"].as_str().is_some());
            }
        }
        for result in as_array(run, &["results"]) {
            let rule_id = result["ruleId"].as_str().expect("result.ruleId");
            let rule_index = result["ruleIndex"].as_u64().expect("result.ruleIndex") as usize;
            assert!(rule_index < rules.len());
            assert_eq!(rules[rule_index]["id"].as_str(), Some(rule_id));
            let level = result["level"].as_str().expect("result.level");
            assert!(matches!(level, "none" | "note" | "warning" | "error"));
            assert!(result["message"]["text"]
                .as_str()
                .is_some_and(|text| !text.is_empty()));
            let locations = as_array(result, &["locations"]);
            assert!(!locations.is_empty());
            let logical = as_array(&locations[0], &["logicalLocations"]);
            assert!(!logical.is_empty());
            assert!(logical[0]["name"].as_str().is_some());
            assert!(logical[0]["fullyQualifiedName"].as_str().is_some());
            let fingerprints = result["partialFingerprints"]
                .as_object()
                .expect("partialFingerprints object");
            assert!(!fingerprints.is_empty());
            assert!(fingerprints.values().all(|value| value
                .as_str()
                .is_some_and(|fingerprint| !fingerprint.is_empty())));
            assert!(result["properties"].is_object());
        }
        assert!(run["properties"].is_object());
        assert_eq!(
            run["properties"]["schema_version"].as_str(),
            Some(rcheck::output::SCHEMA_VERSION)
        );
    }
}

#[test]
fn sarif_document_satisfies_local_structural_checks() {
    for uncertain in [false, true] {
        let report = data(uncertain);
        let text = sarif::render(&report).expect("SARIF render");
        let document: Value = serde_json::from_str(&text).expect("valid SARIF JSON");
        validate_structure(&document);
        let again = sarif::render(&report).expect("SARIF render again");
        assert_eq!(text, again, "SARIF rendering must be deterministic");
    }
}

#[test]
fn sarif_results_and_json_findings_agree() {
    let report = data(false);
    let json_text = json_report::render(&report).expect("JSON render");
    let json_value: Value = serde_json::from_str(&json_text).expect("valid JSON report");
    let sarif_text = sarif::render(&report).expect("SARIF render");
    let sarif_value: Value = serde_json::from_str(&sarif_text).expect("valid SARIF JSON");
    let findings = as_array(&json_value, &["vulnerabilities"]);
    let results = as_array(&sarif_value, &["runs"])[0]
        .get("results")
        .and_then(Value::as_array)
        .expect("results");
    assert_eq!(findings.len(), results.len());
    for (finding, result) in findings.iter().zip(results) {
        assert_eq!(
            finding["finding"]["id"],
            result["properties"]["advisory_id"]
        );
        assert_eq!(finding["package_id"], result["properties"]["package_id"]);
        assert_eq!(
            finding["check_status"],
            result["properties"]["check_status"]
        );
    }
}

#[test]
fn uncertain_findings_are_marked_in_sarif_rules_and_results() {
    let report = data(true);
    let value: Value = serde_json::from_str(&sarif::render(&report).expect("SARIF")).unwrap();
    assert_eq!(
        value["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["precision"],
        "normal"
    );
    assert_eq!(
        value["runs"][0]["results"][0]["properties"]["match_confidence"],
        "uncertain"
    );
    assert!(value["runs"][0]["results"][0]["properties"]["uncertain_reason"].is_string());
}
