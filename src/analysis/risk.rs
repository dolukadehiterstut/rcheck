//! Risk scoring and heuristic supply-chain risk intelligence.
//!
//! Confirmed vulnerabilities are kept separate from heuristic findings. A
//! heuristic finding never becomes a vulnerability and never changes the
//! legacy score; it is evidence for human review.

use serde::{Deserialize, Serialize};

use crate::core::graph::{DependencyGraph, GraphStats};
use crate::core::package::PackageNode;

/// Qualitative risk level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    /// No risk indicators were found.
    None,
    /// Low risk.
    Low,
    /// Moderate risk.
    Moderate,
    /// High risk.
    High,
    /// Critical risk.
    Critical,
}

impl RiskLevel {
    /// Stable label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// A factor contributing to the risk score.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskFactor {
    /// Short factor label.
    pub label: String,
    /// Points contributed by the factor.
    pub points: u32,
}

/// Aggregate risk assessment for a scanned project.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskSummary {
    /// Score from 0 to 100.
    pub score: u32,
    /// Qualitative level.
    pub level: RiskLevel,
    /// Packages with at least one confirmed vulnerability.
    pub packages_at_risk: usize,
    /// Contributing factors, ordered by points descending.
    pub factors: Vec<RiskFactor>,
}

/// Confidence in a heuristic risk finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Directly observed in authoritative metadata.
    High,
    /// Supported by multiple weaker signals.
    Medium,
    /// Heuristic only; likely to need manual review.
    Low,
}

impl Confidence {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// A heuristic risk warning. Never a confirmed vulnerability.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskFinding {
    /// Stable finding type identifier.
    pub finding_type: String,
    /// Package identity (`name@version` when a version is known).
    pub package: String,
    /// Normalized package name.
    pub package_name: String,
    /// Human-readable description.
    pub description: String,
    /// Concrete evidence for the finding.
    pub evidence: String,
    /// Qualitative severity of the warning.
    pub severity: RiskLevel,
    /// Confidence in the observation.
    pub confidence: Confidence,
    /// Data source, e.g. `registry.metadata` or `lockfile`.
    pub source: String,
}

/// Heuristic risk findings, separate from confirmed vulnerabilities.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RiskIntelligence {
    /// Findings ordered by severity, confidence and package name.
    pub findings: Vec<RiskFinding>,
}

fn package_label(node: &PackageNode) -> String {
    match &node.version {
        Some(version) => format!("{}@{}", node.name, version),
        None => node.name.clone(),
    }
}

fn risk_finding(
    finding_type: &str,
    node: &PackageNode,
    description: impl Into<String>,
    evidence: impl Into<String>,
    severity: RiskLevel,
    confidence: Confidence,
    source: &str,
) -> RiskFinding {
    RiskFinding {
        finding_type: finding_type.to_string(),
        package: package_label(node),
        package_name: node.normalized_name.clone(),
        description: description.into(),
        evidence: evidence.into(),
        severity,
        confidence,
        source: source.to_string(),
    }
}

/// Derive conservative, explainable risk warnings from a resolved graph.
pub fn assess_risk_intelligence(graph: &DependencyGraph) -> RiskIntelligence {
    let mut findings = Vec::new();
    for (_, node) in graph.packages() {
        if let Some(deprecated) = node
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.deprecated.as_deref())
        {
            findings.push(risk_finding(
                "deprecated_package",
                node,
                "Package is marked deprecated by the registry",
                deprecated,
                RiskLevel::Moderate,
                Confidence::High,
                "registry.metadata",
            ));
        }
        if let Some(metadata) = &node.metadata {
            if metadata.license.is_none() {
                findings.push(risk_finding(
                    "missing_license",
                    node,
                    "Registry metadata does not declare a license",
                    "license field is absent or empty",
                    RiskLevel::Low,
                    Confidence::High,
                    "registry.metadata",
                ));
            }
        }
        if let Some(requirement) = &node.requirement {
            let unpinned = requirement.contains('*')
                || requirement.contains('^')
                || requirement.contains('~')
                || requirement.contains(">=")
                || requirement.contains("||")
                || requirement.contains(" - ");
            if unpinned {
                findings.push(risk_finding(
                    "unpinned_declaration",
                    node,
                    "Dependency declaration accepts a range of versions",
                    requirement.clone(),
                    RiskLevel::Low,
                    Confidence::High,
                    "manifest",
                ));
            }
        }
        if node.resolution_status == crate::core::package::ResolutionStatus::MetadataFailed {
            findings.push(risk_finding(
                "incomplete_metadata",
                node,
                "Package metadata could not be retrieved",
                node.unresolved_reason
                    .clone()
                    .unwrap_or_else(|| "metadata fetch failed".to_string()),
                RiskLevel::Moderate,
                Confidence::High,
                "registry.metadata",
            ));
        }
        if node.resolution_source == crate::core::package::ResolutionSource::Lockfile
            && node.ecosystem == crate::core::package::Ecosystem::Npm
            && node.integrity.is_none()
        {
            findings.push(risk_finding(
                "missing_integrity",
                node,
                "Lockfile entry has no integrity metadata",
                "npm lockfile entry does not contain an integrity hash",
                RiskLevel::Low,
                Confidence::Medium,
                "lockfile",
            ));
        }
        let advisory_text = node
            .vulnerabilities
            .iter()
            .flat_map(|finding| [finding.summary.as_deref(), finding.details.as_deref()])
            .flatten()
            .any(|text| text.to_ascii_lowercase().contains("malicious"));
        if advisory_text {
            findings.push(risk_finding(
                "known_malicious_advisory",
                node,
                "An advisory describes this package as malicious",
                "matched advisory text contains a malicious-package warning",
                RiskLevel::Critical,
                Confidence::High,
                "osv",
            ));
        }
        for warning in &graph.warnings {
            if warning.contains(&node.name)
                && warning.contains("lockfile version")
                && warning.contains("does not satisfy")
            {
                findings.push(risk_finding(
                    "lockfile_manifest_mismatch",
                    node,
                    "Locked version does not satisfy the manifest requirement",
                    warning.clone(),
                    RiskLevel::High,
                    Confidence::High,
                    "lockfile+manifest",
                ));
            }
        }
    }
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.confidence.cmp(&a.confidence))
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.finding_type.cmp(&b.finding_type))
    });
    RiskIntelligence { findings }
}

/// Compute a deterministic risk summary.
///
/// The score is intentionally simple and explainable: vulnerabilities dominate,
/// while unresolved packages, failed checks and version conflicts also increase
/// risk because they represent uncertainty rather than proven safety.
pub fn assess_risk(_graph: &DependencyGraph, stats: &GraphStats) -> RiskSummary {
    let severity = &stats.severity;
    let mut factors = Vec::new();
    let mut score = 0u32;

    let add = |factors: &mut Vec<RiskFactor>, score: &mut u32, label: String, points: u32| {
        if points > 0 {
            *score = score.saturating_add(points);
            factors.push(RiskFactor { label, points });
        }
    };

    add(
        &mut factors,
        &mut score,
        format!("{} critical vulnerability(ies)", severity.critical),
        severity.critical as u32 * 25,
    );
    add(
        &mut factors,
        &mut score,
        format!("{} high vulnerability(ies)", severity.high),
        severity.high as u32 * 10,
    );
    add(
        &mut factors,
        &mut score,
        format!("{} medium vulnerability(ies)", severity.medium),
        severity.medium as u32 * 4,
    );
    add(
        &mut factors,
        &mut score,
        format!("{} low vulnerability(ies)", severity.low),
        severity.low as u32,
    );
    add(
        &mut factors,
        &mut score,
        format!(
            "{} vulnerability(ies) with unknown severity",
            severity.unknown
        ),
        severity.unknown as u32 * 2,
    );
    add(
        &mut factors,
        &mut score,
        format!("{} unresolved package(s)", stats.unresolved_packages),
        stats.unresolved_packages as u32 * 5,
    );
    add(
        &mut factors,
        &mut score,
        format!(
            "{} package(s) with failed metadata",
            stats.metadata_failed_packages
        ),
        stats.metadata_failed_packages as u32 * 3,
    );
    add(
        &mut factors,
        &mut score,
        format!("{} failed vulnerability check(s)", stats.failed_checks),
        stats.failed_checks as u32 * 5,
    );
    add(
        &mut factors,
        &mut score,
        format!("{} version conflict(s)", stats.version_conflicts),
        stats.version_conflicts as u32 * 3,
    );
    add(
        &mut factors,
        &mut score,
        "dependency cycle detected".to_string(),
        if stats.has_cycle { 5 } else { 0 },
    );

    score = score.min(100);
    factors.sort_by(|a, b| b.points.cmp(&a.points).then_with(|| a.label.cmp(&b.label)));

    let level = if severity.critical > 0 {
        if severity.critical >= 3 || score >= 80 {
            RiskLevel::Critical
        } else {
            RiskLevel::High
        }
    } else if score >= 50 {
        RiskLevel::High
    } else if severity.high > 0 || score >= 20 {
        RiskLevel::Moderate
    } else if score > 0 {
        RiskLevel::Low
    } else {
        RiskLevel::None
    };

    RiskSummary {
        score,
        level,
        packages_at_risk: stats.vulnerable_packages,
        factors,
    }
}
