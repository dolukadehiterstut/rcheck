//! Offline, deterministic end-to-end tests for resolution, reporting and OSV caching.
//!
//! These tests use static fixture projects and injected registry/OSV clients.
//! No test in this file opens a network connection or executes project code.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};

use rcheck::analysis::priority::VulnerabilityFilter;
use rcheck::analysis::reachability::ReachabilityStatus;
use rcheck::cli::FailOn;
use rcheck::core::package::{
    Ecosystem, EcosystemSelection, ResolutionStatus, Severity, VulnerabilityCheckStatus,
};
use rcheck::output::{html, json as json_report, sarif, ReportContext, ReportData};
use rcheck::registry::cache::Cache;
use rcheck::registry::{PackageProvider, ProviderError, RegistryPackage};
use rcheck::scan::{
    run_scan_with, run_scan_with_features_and_clients, NetworkOptions, ScanFeatures, ScanOptions,
};
use rcheck::vulnerability::models::{MatchConfidence, VulnerabilityFinding};
use rcheck::vulnerability::osv::{FailingHttpClient, OsvCheckOutcome, OsvClient, OsvError};
use rcheck::vulnerability::VulnerabilityChecker;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn options(name: &str) -> ScanOptions {
    ScanOptions {
        root: fixture(name),
        check_vulnerabilities: false,
        network: NetworkOptions {
            offline: true,
            no_cache: true,
            ..NetworkOptions::default()
        },
        ..ScanOptions::default()
    }
}

fn finding(id: &str, severity: Severity) -> VulnerabilityFinding {
    VulnerabilityFinding {
        id: id.to_string(),
        aliases: vec!["CVE-2026-0001".to_string()],
        cve: Some("CVE-2026-0001".to_string()),
        ghsa: None,
        summary: Some("Test advisory".to_string()),
        details: None,
        severity,
        cvss_score: Some(8.1),
        cvss_vector: None,
        affected_ranges: Vec::new(),
        fixed_versions: vec!["4.3.5".to_string()],
        references: vec!["https://example.test/advisory".to_string()],
        published: None,
        modified: None,
        source: "test".to_string(),
        match_confidence: MatchConfidence::Exact,
    }
}

/// Provider that fails the test if the resolver tries to use the network.
struct NoCallsProvider {
    calls: AtomicUsize,
}

impl NoCallsProvider {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PackageProvider for NoCallsProvider {
    async fn resolve_version(
        &self,
        _ecosystem: Ecosystem,
        _name: &str,
        _requirement: Option<&str>,
        _locked_version: Option<&str>,
    ) -> Result<Option<String>, ProviderError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(ProviderError::Registry(
            "unexpected registry access in lockfile-only test".to_string(),
        ))
    }

    async fn package(
        &self,
        _ecosystem: Ecosystem,
        _name: &str,
        _version: &str,
    ) -> Result<RegistryPackage, ProviderError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(ProviderError::Registry(
            "unexpected registry access in lockfile-only test".to_string(),
        ))
    }
}

/// Small in-memory registry used to exercise recursive metadata resolution.
struct FixtureProvider;

#[async_trait]
impl PackageProvider for FixtureProvider {
    async fn resolve_version(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        _requirement: Option<&str>,
        locked_version: Option<&str>,
    ) -> Result<Option<String>, ProviderError> {
        match (ecosystem, name) {
            (Ecosystem::PyPI, "parent") => Ok(Some(locked_version.unwrap_or("1.0.0").to_string())),
            (Ecosystem::PyPI, "child") => Ok(Some(locked_version.unwrap_or("2.0.0").to_string())),
            (Ecosystem::Npm, "missing-range") => Ok(None),
            _ => Err(ProviderError::NotFound(name.to_string())),
        }
    }

    async fn package(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        version: &str,
    ) -> Result<RegistryPackage, ProviderError> {
        if ecosystem != Ecosystem::PyPI {
            return Err(ProviderError::NotFound(name.to_string()));
        }
        let requires_dist = match name {
            "parent" => vec!["child>=2.0.0".to_string()],
            _ => Vec::new(),
        };
        Ok(RegistryPackage {
            name: name.to_string(),
            version: version.to_string(),
            ecosystem,
            requires_dist,
            summary: Some(format!("Fixture package {name}")),
            deprecated: (name == "parent").then(|| "use a maintained alternative".to_string()),
            ..RegistryPackage::default()
        })
    }
}

/// In-memory OSV checker with deterministic findings, failures and uncertainty.
struct FixtureChecker {
    findings: BTreeMap<String, VulnerabilityFinding>,
    failures: BTreeSet<String>,
    uncertain: BTreeSet<String>,
}

impl FixtureChecker {
    fn new() -> Self {
        Self {
            findings: BTreeMap::new(),
            failures: BTreeSet::new(),
            uncertain: BTreeSet::new(),
        }
    }

    fn key(ecosystem: Ecosystem, name: &str, version: &str) -> String {
        format!("{}:{}@{}", ecosystem.as_str(), name, version)
    }
}

#[async_trait]
impl VulnerabilityChecker for FixtureChecker {
    async fn query(
        &self,
        ecosystem: Ecosystem,
        package_name: &str,
        version: &str,
    ) -> Result<OsvCheckOutcome, OsvError> {
        let key = Self::key(ecosystem, package_name, version);
        if self.failures.contains(&key) {
            return Err(OsvError::Network("simulated OSV failure".to_string()));
        }
        Ok(OsvCheckOutcome {
            findings: self.findings.get(&key).cloned().into_iter().collect(),
            uncertain: self.uncertain.contains(&key),
            cache_hit: false,
        })
    }
}

fn package_names(outcome: &rcheck::scan::ScanOutcome) -> Vec<String> {
    let mut names = outcome
        .graph
        .packages()
        .map(|(_, node)| node.name.clone())
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[tokio::test]
async fn lockfile_scan_requires_no_registry_access() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let outcome = run_scan_with(&options("locked-npm"), &provider, None)
        .await
        .expect("locked scan should succeed");
    assert_eq!(package_names(&outcome), vec!["debug", "ms"]);
    assert_eq!(outcome.stats.total_packages, 2);
    assert_eq!(outcome.stats.direct_packages, 1);
    assert_eq!(outcome.stats.transitive_packages, 1);
    assert_eq!(outcome.stats.edges, 1);
    assert_eq!(provider.calls(), 0);
    assert!(outcome
        .graph
        .lockfiles
        .iter()
        .any(|path| path.ends_with("package-lock.json")));
    assert_eq!(outcome.exit_code(Some(Severity::Medium)), 0);
}

#[tokio::test]
async fn mixed_project_resolves_both_ecosystems() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let outcome = run_scan_with(&options("locked-mixed"), &provider, None)
        .await
        .expect("mixed scan should succeed");
    assert_eq!(
        package_names(&outcome),
        vec!["debug", "ms", "requests", "urllib3"]
    );
    assert_eq!(outcome.stats.ecosystems.len(), 2);
    assert_eq!(outcome.stats.total_packages, 4);
    assert_eq!(provider.calls(), 0);
    assert_eq!(outcome.exit_code(Some(Severity::High)), 0);
}

#[tokio::test]
async fn registry_metadata_is_followed_transitively() {
    let mut scan = options("registry-python");
    scan.ecosystem = EcosystemSelection::Python;
    let outcome = run_scan_with(&scan, &FixtureProvider, None)
        .await
        .expect("registry scan should succeed");
    assert_eq!(package_names(&outcome), vec!["child", "parent"]);
    assert_eq!(outcome.stats.edges, 1);

    let child = outcome
        .graph
        .packages()
        .find(|(_, node)| node.name == "child")
        .map(|(index, _)| index)
        .expect("child package");
    let paths = outcome.graph.paths_to(child, 4, 10);
    assert_eq!(paths.len(), 1);
    let labels = outcome.graph.path_labels(&paths[0]);
    assert_eq!(&labels[1..], &["parent@1.0.0", "child@2.0.0"]);
    assert!(outcome
        .graph
        .packages()
        .all(|(_, node)| node.resolution_status == ResolutionStatus::Resolved));
}

#[tokio::test]
async fn depth_limit_marks_scan_incomplete() {
    let mut scan = options("registry-python");
    scan.max_depth = 1;
    let outcome = run_scan_with(&scan, &FixtureProvider, None)
        .await
        .expect("depth-limited scan should still produce a graph");
    assert!(outcome.graph.depth_limit_reached);
    assert!(outcome.graph.is_incomplete());
    assert_eq!(outcome.exit_code(Some(Severity::High)), 3);
}

#[tokio::test]
async fn cycles_are_detected_without_hanging() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let outcome = run_scan_with(&options("cycle-npm"), &provider, None)
        .await
        .expect("cyclic lockfile scan should terminate");
    assert!(outcome.stats.has_cycle);
    assert_eq!(outcome.stats.total_packages, 2);
    assert_eq!(provider.calls(), 0);
}

#[tokio::test]
async fn multiple_installed_versions_are_reported_as_conflicts() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let outcome = run_scan_with(&options("conflict-npm"), &provider, None)
        .await
        .expect("conflicted lockfile scan should succeed");
    assert_eq!(outcome.stats.total_packages, 3);
    assert_eq!(outcome.stats.version_conflicts, 1);
    assert_eq!(provider.calls(), 0);
}

#[tokio::test]
async fn unresolved_packages_are_reported_without_guessing() {
    let mut scan = options("unresolved-npm");
    scan.ecosystem = EcosystemSelection::Npm;
    let outcome = run_scan_with(&scan, &FixtureProvider, None)
        .await
        .expect("unresolved scan should produce a graph");
    assert_eq!(outcome.stats.unresolved_packages, 3);
    let reasons = outcome
        .graph
        .packages()
        .filter_map(|(_, node)| node.unresolved_reason.clone())
        .collect::<Vec<_>>();
    assert_eq!(reasons.len(), 3);
    assert!(reasons
        .iter()
        .any(|reason| reason.contains("non-registry dependency")));
    assert!(reasons
        .iter()
        .any(|reason| reason.contains("no version satisfying")));
    assert!(outcome.graph.is_incomplete());
    assert_eq!(outcome.exit_code(Some(Severity::Medium)), 3);
}

#[tokio::test]
async fn findings_drive_threshold_exit_codes() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let mut checker = FixtureChecker::new();
    checker.findings.insert(
        FixtureChecker::key(Ecosystem::Npm, "debug", "4.3.4"),
        finding("GHSA-test-debug", Severity::High),
    );
    let mut scan = options("locked-npm");
    scan.check_vulnerabilities = true;
    let outcome = run_scan_with(&scan, &provider, Some(&checker))
        .await
        .expect("vulnerability scan should succeed");

    assert_eq!(outcome.stats.vulnerable_packages, 1);
    assert_eq!(outcome.findings_at_or_above(Some(Severity::High)), 1);
    assert_eq!(outcome.findings_at_or_above(Some(Severity::Critical)), 0);
    assert_eq!(outcome.exit_code(Some(Severity::Medium)), 1);
    assert_eq!(outcome.exit_code(Some(Severity::High)), 1);
    assert_eq!(outcome.exit_code(Some(Severity::Critical)), 0);
    assert_eq!(outcome.exit_code(FailOn::Never.threshold()), 0);
    assert_eq!(provider.calls(), 0);

    let attached = outcome.graph.attached_findings();
    assert_eq!(attached.len(), 1);
    assert_eq!(attached[0].name, "debug");
    assert_eq!(
        outcome
            .graph
            .graph
            .node_weight(attached[0].node)
            .expect("finding node")
            .vulnerability_status,
        VulnerabilityCheckStatus::Vulnerable
    );
}

#[tokio::test]
async fn osv_failures_are_never_treated_as_clean() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let mut checker = FixtureChecker::new();
    checker
        .failures
        .insert(FixtureChecker::key(Ecosystem::Npm, "debug", "4.3.4"));
    checker
        .uncertain
        .insert(FixtureChecker::key(Ecosystem::Npm, "ms", "2.1.2"));
    let mut scan = options("locked-npm");
    scan.check_vulnerabilities = true;
    let outcome = run_scan_with(&scan, &provider, Some(&checker))
        .await
        .expect("scan with check failures should produce a graph");

    assert_eq!(outcome.stats.failed_checks, 1);
    assert_eq!(outcome.stats.uncertain_checks, 1);
    assert!(outcome.graph.is_incomplete());
    assert_eq!(outcome.graph.api_errors.len(), 1);
    assert_eq!(outcome.exit_code(Some(Severity::Critical)), 3);
    assert!(outcome
        .graph
        .packages()
        .find(|(_, node)| node.name == "debug")
        .is_some_and(|(_, node)| {
            node.vulnerability_status == VulnerabilityCheckStatus::CheckFailed
        }));
}

#[tokio::test]
async fn osv_offline_uses_cache_and_never_falls_back_to_network() {
    let temp = tempfile::tempdir().expect("tempdir");
    let cache = Cache::new(
        Some(temp.path().to_path_buf()),
        true,
        true,
        Duration::from_secs(60),
        Duration::from_secs(60),
    );
    cache
        .put_json("osv", "npm:debug@4.3.4", &json!({"vulns": []}))
        .expect("cache write should succeed");
    let client = OsvClient::new(
        Arc::new(FailingHttpClient {
            message: "network access is forbidden in this test".to_string(),
        }),
        Arc::new(cache),
        "https://api.osv.dev".to_string(),
        1,
        1,
    )
    .expect("offline client");

    let cached = client
        .query(Ecosystem::Npm, "debug", "4.3.4")
        .await
        .expect("cached query should succeed");
    assert!(cached.cache_hit);
    assert!(cached.findings.is_empty());

    let missing = client
        .query(Ecosystem::Npm, "uncached", "1.0.0")
        .await
        .expect_err("offline cache miss must fail");
    assert!(matches!(missing, OsvError::OfflineCacheMiss(_)));
}

#[tokio::test]
async fn reports_are_renderable_and_self_contained() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let mut checker = FixtureChecker::new();
    checker.findings.insert(
        FixtureChecker::key(Ecosystem::Npm, "debug", "4.3.4"),
        finding("GHSA-test-debug", Severity::High),
    );
    let mut scan = options("locked-npm");
    scan.check_vulnerabilities = true;
    let outcome = run_scan_with(&scan, &provider, Some(&checker))
        .await
        .expect("scan should succeed");
    let data = ReportData::build(&outcome.graph, &outcome.stats, &outcome.risk);

    let json_text = json_report::render(&data).expect("JSON rendering");
    let json_value: Value = serde_json::from_str(&json_text).expect("valid JSON report");
    assert_eq!(json_value["schema_version"], "1.3");
    assert_eq!(json_value["packages"].as_array().unwrap().len(), 2);
    // Report edges include the synthetic root edge in addition to package edges.
    assert_eq!(json_value["edges"].as_array().unwrap().len(), 2);
    assert_eq!(json_value["vulnerabilities"].as_array().unwrap().len(), 1);
    assert_eq!(json_value["summary"]["findings"], 1);
    assert_eq!(json_value["completeness"]["complete"], true);

    let html_text = html::render(&data);
    assert!(html_text.starts_with("<!DOCTYPE html>"));
    assert!(html_text.contains("<style>"));
    assert!(html_text.contains("<script>"));
    assert!(html_text.contains("<svg"));
    // Advisory reference links are fine; external assets are not.
    assert!(!html_text.contains("src=\"http"));
    assert!(!html_text.contains("<link"));
    assert!(!html_text.contains("@import"));

    let sarif_text = sarif::render(&data).expect("SARIF rendering");
    let sarif_value: Value = serde_json::from_str(&sarif_text).expect("valid SARIF report");
    assert_eq!(sarif_value["version"], "2.1.0");
    assert_eq!(
        sarif_value["runs"][0]["results"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        sarif_value["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
        "8.1"
    );
    assert_eq!(
        sarif_value["runs"][0]["invocations"][0]["executionSuccessful"],
        true
    );
}

#[test]
fn fail_on_thresholds_match_documented_semantics() {
    assert_eq!(FailOn::Any.threshold(), Some(Severity::Unknown));
    assert_eq!(FailOn::Low.threshold(), Some(Severity::Low));
    assert_eq!(FailOn::Medium.threshold(), Some(Severity::Medium));
    assert_eq!(FailOn::High.threshold(), Some(Severity::High));
    assert_eq!(FailOn::Critical.threshold(), Some(Severity::Critical));
    assert_eq!(FailOn::Never.threshold(), None);
}

#[tokio::test]
async fn shared_lockfile_dependency_is_reachable_from_every_parent() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let outcome = run_scan_with(&options("shared-npm"), &provider, None)
        .await
        .expect("shared lockfile scan should succeed");
    assert_eq!(package_names(&outcome), vec!["alpha", "beta", "shared"]);
    assert_eq!(outcome.stats.edges, 2);
    assert_eq!(provider.calls(), 0);

    let shared = outcome
        .graph
        .packages()
        .find(|(_, node)| node.name == "shared")
        .map(|(index, _)| index)
        .expect("shared package");
    let labels = outcome
        .graph
        .paths_to(shared, 8, 20)
        .into_iter()
        .map(|path| outcome.graph.path_labels(&path))
        .collect::<Vec<_>>();
    assert_eq!(
        labels.len(),
        2,
        "both parent paths should be preserved: {labels:?}"
    );
    assert!(labels.iter().any(|path| {
        path.contains(&"alpha@1.0.0".to_string())
            && path.last().is_some_and(|label| label == "shared@1.0.0")
    }));
    assert!(labels.iter().any(|path| {
        path.contains(&"beta@1.0.0".to_string())
            && path.last().is_some_and(|label| label == "shared@1.0.0")
    }));
}

#[tokio::test]
async fn deep_lockfile_chains_do_not_overflow_the_stack() {
    const DEPTH: usize = 2_000;
    let temp = tempfile::tempdir().expect("tempdir");
    let mut packages = serde_json::Map::new();
    packages.insert(
        String::new(),
        json!({
            "name": "deep-chain",
            "version": "1.0.0",
            "dependencies": {"pkg-00000": "1.0.0"},
        }),
    );
    for index in 0..DEPTH {
        let mut entry = json!({"version": "1.0.0"});
        if index + 1 < DEPTH {
            entry["dependencies"] = json!({format!("pkg-{:05}", index + 1): "1.0.0"});
        }
        packages.insert(format!("node_modules/pkg-{index:05}"), entry);
    }
    std::fs::write(
        temp.path().join("package-lock.json"),
        json!({
            "name": "deep-chain",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": true,
            "packages": packages,
        })
        .to_string(),
    )
    .expect("write deep lockfile");

    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let mut scan = options("unused");
    scan.root = temp.path().to_path_buf();
    scan.max_depth = DEPTH + 1;
    scan.max_packages = DEPTH + 1;
    let outcome = run_scan_with(&scan, &provider, None)
        .await
        .expect("deep lockfile scan should complete");
    assert_eq!(outcome.graph.package_count(), DEPTH);
    assert_eq!(provider.calls(), 0);
    assert!(!outcome.graph.is_incomplete());
}

#[tokio::test]
async fn locked_packages_expose_resolution_provenance_and_classifications() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let outcome = run_scan_with(&options("locked-npm"), &provider, None)
        .await
        .expect("locked scan should succeed");

    let debug = outcome
        .graph
        .packages()
        .find(|(_, node)| node.name == "debug")
        .map(|(_, node)| node.clone())
        .expect("debug package");
    assert_eq!(debug.resolution_source.as_str(), "lockfile");
    assert_eq!(debug.resolution_detail.as_str(), "lockfile_resolved");
    assert_eq!(debug.install_path.as_deref(), Some("node_modules/debug"));
    assert!(debug
        .classifications
        .iter()
        .any(|class| class.as_str() == "direct"));

    let ms = outcome
        .graph
        .packages()
        .find(|(_, node)| node.name == "ms")
        .map(|(_, node)| node.clone())
        .expect("ms package");
    assert_eq!(ms.resolution_detail.as_str(), "lockfile_resolved");
    assert!(ms
        .classifications
        .iter()
        .any(|class| class.as_str() == "transitive"));
}

#[tokio::test]
async fn nested_npm_conflict_is_explained_with_paths_and_references() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let outcome = run_scan_with(&options("conflict-npm"), &provider, None)
        .await
        .expect("conflict scan should succeed");
    let conflict = outcome
        .graph
        .version_conflicts
        .first()
        .expect("version conflict");
    assert_eq!(conflict.name, "foo");
    assert_eq!(conflict.versions, vec!["1.0.0", "2.0.0"]);
    assert_eq!(conflict.assessment.as_str(), "expected");
    assert!(conflict.requirements.contains(&"2.0.0".to_string()));
    assert!(!conflict.paths.is_empty());
    assert!(conflict
        .references
        .iter()
        .any(|reference| reference.parent == "alpha@1.0.0"));
}

#[tokio::test]
async fn registry_metadata_produces_explainable_risk_findings() {
    let mut scan = options("registry-python");
    scan.ecosystem = EcosystemSelection::Python;
    let outcome = run_scan_with(&scan, &FixtureProvider, None)
        .await
        .expect("registry scan should succeed");
    let data = ReportData::build(&outcome.graph, &outcome.stats, &outcome.risk);
    let types = data
        .risk_intelligence
        .findings
        .iter()
        .map(|finding| finding.finding_type.as_str())
        .collect::<Vec<_>>();
    assert!(types.contains(&"deprecated_package"));
    assert!(types.contains(&"missing_license"));
    assert!(data
        .risk_intelligence
        .findings
        .iter()
        .all(|finding| finding.confidence.as_str() == "high"));
}

#[tokio::test]
async fn display_filters_do_not_change_scan_exit_status() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let mut checker = FixtureChecker::new();
    checker.findings.insert(
        FixtureChecker::key(Ecosystem::Npm, "debug", "4.3.4"),
        finding("GHSA-test-debug", Severity::High),
    );
    let mut scan = options("locked-npm");
    scan.check_vulnerabilities = true;
    let outcome = run_scan_with(&scan, &provider, Some(&checker))
        .await
        .expect("vulnerability scan should succeed");
    let exit_code = outcome.exit_code(Some(Severity::High));

    let data = ReportData::build(&outcome.graph, &outcome.stats, &outcome.risk).with_filters(
        VulnerabilityFilter {
            min_severity: Some(Severity::Critical),
            ..VulnerabilityFilter::default()
        },
    );
    assert_eq!(exit_code, 1);
    assert!(data.vulnerabilities.is_empty());
    assert!(data.prioritized_vulnerabilities.is_empty());
}

#[tokio::test]
async fn sarif_reports_uncertain_precision_and_v0_2_metadata() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let mut checker = FixtureChecker::new();
    let mut uncertain = finding("GHSA-test-debug", Severity::High);
    uncertain.match_confidence = MatchConfidence::Uncertain;
    checker.findings.insert(
        FixtureChecker::key(Ecosystem::Npm, "debug", "4.3.4"),
        uncertain,
    );
    let mut scan = options("locked-npm");
    scan.check_vulnerabilities = true;
    let outcome = run_scan_with(&scan, &provider, Some(&checker))
        .await
        .expect("vulnerability scan should succeed");
    let data = ReportData::build(&outcome.graph, &outcome.stats, &outcome.risk);
    let value: Value =
        serde_json::from_str(&sarif::render(&data).expect("SARIF rendering")).expect("valid SARIF");
    let run = &value["runs"][0];
    assert_eq!(
        run["tool"]["driver"]["rules"][0]["properties"]["precision"].as_str(),
        Some("normal")
    );
    assert_eq!(
        run["results"][0]["properties"]["match_confidence"].as_str(),
        Some("uncertain")
    );
    assert!(run["properties"]["resolution_summary"].is_object());
    assert!(run["properties"]["risk_intelligence"]["findings"].is_array());
    assert!(run["properties"]["prioritized_vulnerabilities"].is_array());
    assert!(run["properties"]["unchecked_packages"].is_array());
    assert!(run["properties"]["unchecked_details"].is_array());
    assert!(run["properties"]["check_status_counts"].is_object());
    assert!(run["properties"]["reachability"].is_null());
    assert!(run["properties"]["configuration"].is_null());
    assert_eq!(
        run["results"][0]["properties"]["check_status"].as_str(),
        Some("vulnerable")
    );
    assert_eq!(
        run["results"][0]["properties"]["uncertain_reason"].as_str(),
        Some("at least one affected version range could not be evaluated")
    );
    assert!(run["results"][0]["properties"]["affected_ranges"].is_array());
}

#[tokio::test]
async fn npm_workspaces_are_scanned_without_registry_access() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let outcome = run_scan_with_features_and_clients(
        &options("workspace-npm"),
        &ScanFeatures::default(),
        &provider,
        None,
    )
    .await
    .expect("workspace scan should succeed");
    // The matched `workspace:*` links are skipped. The unmatched path link is
    // kept as an unresolved node, but never becomes a registry request.
    assert_eq!(
        package_names(&outcome),
        vec!["debug", "ms", "unmatched-local"]
    );
    assert_eq!(provider.calls(), 0);
    assert_eq!(outcome.graph.project.workspaces.len(), 2);
    assert!(outcome
        .graph
        .project
        .workspaces
        .iter()
        .any(|path| std::path::Path::new(path)
            .ends_with(std::path::Path::new("packages").join("app"))));
    assert!(outcome
        .graph
        .project
        .workspaces
        .iter()
        .any(|path| std::path::Path::new(path)
            .ends_with(std::path::Path::new("packages").join("local-lib"))));
    assert!(!outcome
        .graph
        .unresolved
        .iter()
        .any(|item| item.name == "local-lib"));
    assert!(outcome
        .graph
        .unresolved
        .iter()
        .any(|item| item.name == "unmatched-local"));
    assert!(outcome
        .graph
        .warnings
        .iter()
        .any(|warning| warning.contains("local workspace link")));
}

#[tokio::test]
async fn reachability_demotes_triage_without_hiding_findings() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let mut checker = FixtureChecker::new();
    checker.findings.insert(
        FixtureChecker::key(Ecosystem::Npm, "lodash", "4.17.21"),
        finding("GHSA-test-lodash", Severity::High),
    );
    let features = ScanFeatures {
        reachability: true,
        ..ScanFeatures::default()
    };
    let mut scan = options("reachability-npm");
    scan.check_vulnerabilities = true;
    let outcome = run_scan_with_features_and_clients(&scan, &features, &provider, Some(&checker))
        .await
        .expect("reachability scan should succeed");
    let analysis = outcome
        .graph
        .reachability
        .as_ref()
        .expect("reachability analysis");
    let status_for = |name: &str| {
        analysis
            .packages
            .values()
            .find(|item| item.name == name)
            .expect("package assessment")
            .status
    };
    assert_eq!(status_for("debug"), ReachabilityStatus::Observed);
    assert_eq!(status_for("lodash"), ReachabilityStatus::DeclaredOnly);
    assert_eq!(status_for("ms"), ReachabilityStatus::DependencyPath);

    let data = ReportData::build_with_context(
        &outcome.graph,
        &outcome.stats,
        &outcome.risk,
        &ReportContext {
            reachability: true,
            ..ReportContext::default()
        },
    );
    assert_eq!(data.vulnerabilities.len(), 1);
    let priority = data
        .prioritized_vulnerabilities
        .first()
        .expect("prioritized finding");
    assert_eq!(
        priority.reachability,
        Some(ReachabilityStatus::DeclaredOnly)
    );
    assert!(priority.rationale.contains("reachability unproven"));
    assert_eq!(outcome.exit_code(Some(Severity::Medium)), 1);
}

#[tokio::test]
async fn html_report_shows_uncertainty_and_structured_unchecked_packages() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let mut checker = FixtureChecker::new();
    let mut uncertain_finding = finding("GHSA-test-debug", Severity::High);
    uncertain_finding.match_confidence = MatchConfidence::Uncertain;
    checker.findings.insert(
        FixtureChecker::key(Ecosystem::Npm, "debug", "4.3.4"),
        uncertain_finding,
    );
    checker
        .uncertain
        .insert(FixtureChecker::key(Ecosystem::Npm, "ms", "2.1.2"));
    let mut scan = options("locked-npm");
    scan.check_vulnerabilities = true;
    let outcome = run_scan_with(&scan, &provider, Some(&checker))
        .await
        .expect("vulnerability scan should succeed");
    let data = ReportData::build(&outcome.graph, &outcome.stats, &outcome.risk);
    assert_eq!(data.unchecked_details.len(), 1);
    let html = html::render(&data);
    assert!(html.contains("<th>Check</th>"));
    assert!(html.contains("<th>Confidence</th>"));
    assert!(html.contains("confidence-uncertain"));
    assert!(html.contains("check-uncertain"));
    assert!(html.contains("Unchecked packages"));
    assert!(html.contains("affected ranges could not be fully evaluated"));
    assert!(html.contains("graph-status"));
    assert!(!html.contains("<script src="));
    assert!(!html.contains("<link rel=\"stylesheet\""));
}

#[test]
fn html_report_escapes_package_supplied_data() {
    let provider = NoCallsProvider {
        calls: AtomicUsize::new(0),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let outcome = runtime
        .block_on(run_scan_with(&options("locked-npm"), &provider, None))
        .expect("locked scan should succeed");
    let mut data = ReportData::build(&outcome.graph, &outcome.stats, &outcome.risk);
    let payload = "<img src=x onerror=alert(1)>";
    data.project.name = payload.to_string();
    if let Some(finding) = data.vulnerabilities.first_mut() {
        finding.finding.summary = Some(payload.to_string());
    }
    let html = html::render(&data);
    assert!(!html.contains(payload));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
}
