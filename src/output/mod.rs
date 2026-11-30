//! Report models and renderers.

pub mod graph;
pub mod html;
pub mod json;
pub mod sarif;
pub mod terminal;

use std::collections::BTreeMap;

use serde::Serialize;

use crate::analysis::outdated::OutdatedReport;
use crate::analysis::priority::{self, PrioritizedFinding, VulnerabilityFilter};
use crate::analysis::reachability::ReachabilityAnalysis;
use crate::analysis::risk::{self, RiskIntelligence, RiskSummary};
use crate::analysis::source::SourceAnalysis;
use crate::core::dependency::{ApiErrorRecord, EdgeSource, UnresolvedDependency, VersionConflict};
use crate::core::graph::{DependencyGraph, GraphStats, ProjectInfo};
use crate::core::package::{DependencyType, Ecosystem, PackageNode, VulnerabilityCheckStatus};
use crate::vulnerability::models::VulnerabilityFinding;

/// Current JSON report schema version. v1.3 adds reachability confidence,
/// graph schema versioning and stricter uncertainty metadata without removing
/// v1.0, v1.1 or v1.2 fields.
pub const SCHEMA_VERSION: &str = "1.3";

/// Tool identity included in every report.
#[derive(Debug, Clone, Serialize)]
pub struct ToolInfo {
    /// Tool name.
    pub name: &'static str,
    /// Tool version.
    pub version: &'static str,
    /// Project URL.
    pub information_uri: &'static str,
}

impl Default for ToolInfo {
    fn default() -> Self {
        Self {
            name: "rcheck",
            version: env!("CARGO_PKG_VERSION"),
            information_uri: "https://github.com/dolukadehiterstut/rcheck",
        }
    }
}

/// A package with its stable report identifier.
#[derive(Debug, Clone, Serialize)]
pub struct PackageReport {
    /// Stable package identifier.
    pub id: String,
    /// Package node fields.
    #[serde(flatten)]
    pub node: PackageNode,
}

/// A dependency edge with stable endpoint identifiers.
#[derive(Debug, Clone, Serialize)]
pub struct EdgeReport {
    /// Parent package id (`project` for the synthetic root).
    pub from: String,
    /// Child package id.
    pub to: String,
    /// Raw requirement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requirement: Option<String>,
    /// Dependency type.
    pub dependency_type: DependencyType,
    /// Relationship source.
    pub source: EdgeSource,
}

/// A finding with package context and dependency paths.
#[derive(Debug, Clone, Serialize)]
pub struct VulnerabilityReport {
    /// Stable package identifier.
    pub package_id: String,
    /// Package display name.
    pub package: String,
    /// Package version.
    pub version: Option<String>,
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Normalized finding.
    pub finding: VulnerabilityFinding,
    /// Dependency paths from the project root.
    pub paths: Vec<Vec<String>>,
    /// Vulnerability check status of the containing package.
    pub check_status: VulnerabilityCheckStatus,
    /// Check caveat for the containing package, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_note: Option<String>,
}

/// Summary section of a report.
#[derive(Debug, Clone, Serialize)]
pub struct SummaryReport {
    /// Graph statistics.
    #[serde(flatten)]
    pub stats: GraphStats,
    /// Total findings.
    pub findings: usize,
    /// Risk assessment.
    pub risk: RiskSummary,
    /// Whether every package and check completed.
    pub scan_complete: bool,
    /// Whether the depth limit was hit.
    pub depth_limit_reached: bool,
    /// Whether the package limit was hit.
    pub package_limit_reached: bool,
}

/// Completeness details.
#[derive(Debug, Clone, Serialize)]
pub struct CompletenessReport {
    /// Whether the scan is complete.
    pub complete: bool,
    /// Human-readable reasons the scan is incomplete.
    pub reasons: Vec<String>,
    /// Whether the depth limit was hit.
    pub depth_limit_reached: bool,
    /// Whether the package limit was hit.
    pub package_limit_reached: bool,
}

/// Input files consumed by the scan.
#[derive(Debug, Clone, Serialize)]
pub struct SourcesReport {
    /// Manifest files.
    pub manifest_files: Vec<String>,
    /// Lockfiles.
    pub lockfiles: Vec<String>,
}

/// Details for a package without a definitive vulnerability check.
#[derive(Debug, Clone, Serialize)]
pub struct UncheckedPackageReport {
    /// Stable package identifier.
    pub id: String,
    /// Package display name.
    pub name: String,
    /// Installed version.
    pub version: Option<String>,
    /// Check status.
    pub status: VulnerabilityCheckStatus,
    /// Human-readable caveat.
    pub note: String,
}

/// Effective profile/configuration metadata attached to a report.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ConfigurationReport {
    /// Selected profile name.
    pub profile: String,
    /// Selected environment, when any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// Whether in-flight request coalescing was enabled.
    pub coalescing: bool,
    /// Whether static reachability triage ran.
    pub reachability: bool,
}

/// Context that is not derivable from the graph alone.
#[derive(Debug, Clone, Default)]
pub struct ReportContext {
    /// Selected profile name.
    pub profile: Option<String>,
    /// Selected environment name.
    pub environment: Option<String>,
    /// Whether in-flight request coalescing was enabled.
    pub coalescing: bool,
    /// Whether static reachability triage ran.
    pub reachability: bool,
}

/// Serializable report payload shared by JSON, HTML and SARIF renderers.
#[derive(Debug, Clone, Serialize)]
pub struct ReportData {
    /// Report schema version.
    pub schema_version: &'static str,
    /// Tool identity.
    pub tool: ToolInfo,
    /// Scanned project.
    pub project: ProjectInfo,
    /// Summary statistics.
    pub summary: SummaryReport,
    /// All packages.
    pub packages: Vec<PackageReport>,
    /// All dependency edges.
    pub edges: Vec<EdgeReport>,
    /// Vulnerability findings.
    pub vulnerabilities: Vec<VulnerabilityReport>,
    /// Unresolved dependencies.
    pub unresolved: Vec<UnresolvedDependency>,
    /// API errors.
    pub api_errors: Vec<ApiErrorRecord>,
    /// Version conflicts.
    pub version_conflicts: Vec<VersionConflict>,
    /// Completeness details.
    pub completeness: CompletenessReport,
    /// Input files.
    pub sources: SourcesReport,
    /// Source import analysis, when requested.
    pub source_analysis: Option<SourceAnalysis>,
    /// Scan warnings.
    pub warnings: Vec<String>,
    /// Resolution detail counts.
    pub resolution_summary: BTreeMap<String, usize>,
    /// Package classifications by label.
    pub classification_summary: BTreeMap<String, usize>,
    /// Heuristic risk warnings, separate from confirmed vulnerabilities.
    pub risk_intelligence: RiskIntelligence,
    /// Vulnerabilities ordered by deterministic triage priority.
    pub prioritized_vulnerabilities: Vec<PrioritizedFinding>,
    /// Packages whose vulnerability status is not a definitive check.
    pub unchecked_packages: Vec<String>,
    /// Structured uncertainty details for those packages.
    pub unchecked_details: Vec<UncheckedPackageReport>,
    /// Static reachability assessment, when requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reachability: Option<ReachabilityAnalysis>,
    /// Effective profile/configuration metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration: Option<ConfigurationReport>,
    /// Filters applied to vulnerability reports.
    pub filters: VulnerabilityFilter,
    /// Outdated analysis, when requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outdated: Option<OutdatedReport>,
}

impl ReportData {
    /// Build report data from a completed scan.
    pub fn build(graph: &DependencyGraph, stats: &GraphStats, risk: &RiskSummary) -> Self {
        Self::build_with_context(graph, stats, risk, &ReportContext::default())
    }

    /// Build report data with profile and feature context.
    pub fn build_with_context(
        graph: &DependencyGraph,
        stats: &GraphStats,
        risk: &RiskSummary,
        context: &ReportContext,
    ) -> Self {
        let mut packages = graph
            .packages()
            .map(|(index, node)| PackageReport {
                id: node_id(graph, index),
                node: node.clone(),
            })
            .collect::<Vec<_>>();
        packages.sort_by(|a, b| {
            a.node
                .ecosystem
                .cmp(&b.node.ecosystem)
                .then_with(|| a.node.normalized_name.cmp(&b.node.normalized_name))
                .then_with(|| a.node.version.cmp(&b.node.version))
                .then_with(|| a.node.name.cmp(&b.node.name))
        });

        let mut edges = graph
            .graph
            .edge_indices()
            .filter_map(|edge| {
                let (source, target) = graph.graph.edge_endpoints(edge)?;
                let weight = graph.graph.edge_weight(edge)?;
                Some(EdgeReport {
                    from: node_id(graph, source),
                    to: node_id(graph, target),
                    requirement: weight.requirement.clone(),
                    dependency_type: weight.dependency_type,
                    source: weight.source,
                })
            })
            .collect::<Vec<_>>();
        edges.sort_by(|a, b| {
            a.from
                .cmp(&b.from)
                .then_with(|| a.to.cmp(&b.to))
                .then_with(|| a.dependency_type.cmp(&b.dependency_type))
                .then_with(|| a.requirement.cmp(&b.requirement))
        });

        let mut vulnerabilities = graph
            .attached_findings()
            .into_iter()
            .map(|attached| {
                let paths = graph
                    .paths_to(attached.node, 3, 20)
                    .into_iter()
                    .map(|path| graph.path_labels(&path))
                    .collect::<Vec<_>>();
                let check_status = graph
                    .graph
                    .node_weight(attached.node)
                    .map(|node| node.vulnerability_status)
                    .unwrap_or(VulnerabilityCheckStatus::NotChecked);
                let check_note = graph
                    .graph
                    .node_weight(attached.node)
                    .and_then(|node| node.vulnerability_note.clone())
                    .filter(|note| !note.is_empty());
                VulnerabilityReport {
                    package_id: attached.package.id(),
                    package: attached.name,
                    version: attached.version,
                    ecosystem: attached.ecosystem,
                    finding: attached.finding,
                    paths,
                    check_status,
                    check_note,
                }
            })
            .collect::<Vec<_>>();
        vulnerabilities.sort_by(|a, b| {
            b.finding
                .severity
                .cmp(&a.finding.severity)
                .then_with(|| a.package.cmp(&b.package))
                .then_with(|| a.finding.id.cmp(&b.finding.id))
        });

        let mut resolution_summary = BTreeMap::new();
        let mut classification_summary = BTreeMap::new();
        for (_, node) in graph.packages() {
            *resolution_summary
                .entry(node.resolution_detail.as_str().to_string())
                .or_default() += 1;
            if node.classifications.is_empty() {
                *classification_summary
                    .entry("unclassified".to_string())
                    .or_default() += 1;
            }
            for classification in &node.classifications {
                *classification_summary
                    .entry(classification.as_str().to_string())
                    .or_default() += 1;
            }
        }
        let mut unchecked_details = graph
            .packages()
            .filter(|(_, node)| {
                matches!(
                    node.vulnerability_status,
                    VulnerabilityCheckStatus::NotChecked
                        | VulnerabilityCheckStatus::CheckFailed
                        | VulnerabilityCheckStatus::Uncertain
                )
            })
            .map(|(_, node)| UncheckedPackageReport {
                id: node.key().id(),
                name: node.name.clone(),
                version: node.version.clone(),
                status: node.vulnerability_status,
                note: node.vulnerability_note.clone().unwrap_or_default(),
            })
            .collect::<Vec<_>>();
        // Node indices depend on insertion order. Sort this list so identical
        // graphs produce byte-identical reports regardless of how nodes were
        // inserted during resolution.
        unchecked_details.sort_by(|a, b| {
            a.id.cmp(&b.id)
                .then_with(|| a.status.as_str().cmp(b.status.as_str()))
        });
        Self {
            schema_version: SCHEMA_VERSION,
            tool: ToolInfo::default(),
            project: graph.project.clone(),
            summary: SummaryReport {
                stats: stats.clone(),
                findings: stats.severity.total(),
                risk: risk.clone(),
                scan_complete: graph.scan_complete,
                depth_limit_reached: graph.depth_limit_reached,
                package_limit_reached: graph.package_limit_reached,
            },
            packages,
            edges,
            vulnerabilities,
            unresolved: graph.unresolved.clone(),
            api_errors: graph.api_errors.clone(),
            version_conflicts: graph.version_conflicts.clone(),
            completeness: CompletenessReport {
                complete: !graph.is_incomplete(),
                reasons: graph.completeness_reasons.clone(),
                depth_limit_reached: graph.depth_limit_reached,
                package_limit_reached: graph.package_limit_reached,
            },
            sources: SourcesReport {
                manifest_files: graph.manifest_files.clone(),
                lockfiles: graph.lockfiles.clone(),
            },
            source_analysis: graph.source_analysis.clone(),
            warnings: graph.warnings.clone(),
            resolution_summary,
            classification_summary,
            risk_intelligence: risk::assess_risk_intelligence(graph),
            prioritized_vulnerabilities: priority::prioritize_with_reachability(
                graph,
                graph.reachability.as_ref(),
            ),
            unchecked_packages: priority::unchecked_packages(graph),
            unchecked_details,
            reachability: graph.reachability.clone(),
            configuration: (context.profile.is_some()
                || context.environment.is_some()
                || context.coalescing
                || context.reachability)
                .then(|| ConfigurationReport {
                    profile: context
                        .profile
                        .clone()
                        .unwrap_or_else(|| "default".to_string()),
                    environment: context.environment.clone(),
                    coalescing: context.coalescing,
                    reachability: context.reachability,
                }),
            filters: VulnerabilityFilter::default(),
            outdated: None,
        }
    }

    /// Attach vulnerability filters and prune finding lists accordingly.
    pub fn with_filters(mut self, filters: VulnerabilityFilter) -> Self {
        // Use the stable package id rather than name/version. The same
        // name@version can legitimately appear more than once (for example in
        // separate npm workspaces) with different directness.
        let directness = self
            .packages
            .iter()
            .map(|package| (package.id.as_str(), package.node.direct))
            .collect::<BTreeMap<_, _>>();
        self.vulnerabilities.retain(|finding| {
            let direct = directness
                .get(finding.package_id.as_str())
                .copied()
                .unwrap_or(false);
            filters.matches_fields(finding.finding.severity, direct)
        });
        self.prioritized_vulnerabilities
            .retain(|finding| filters.matches(finding));
        self.filters = filters;
        self
    }

    /// Attach outdated analysis results.
    pub fn with_outdated(mut self, outdated: Option<OutdatedReport>) -> Self {
        self.outdated = outdated;
        self
    }
}

/// Stable report id for a graph node.
pub fn node_id(graph: &DependencyGraph, index: petgraph::graph::NodeIndex) -> String {
    if index == graph.root {
        return "project".to_string();
    }
    graph
        .graph
        .node_weight(index)
        .map(|node| node.key().id())
        .unwrap_or_else(|| format!("node:{}", index.index()))
}

/// Format a duration for terminal output.
pub fn format_duration(duration: std::time::Duration) -> String {
    if duration.as_secs() >= 1 {
        format!("{:.1}s", duration.as_secs_f64())
    } else {
        format!("{}ms", duration.as_millis())
    }
}
