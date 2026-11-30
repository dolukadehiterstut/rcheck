//! Heuristic static reachability triage.
//!
//! This module reads source-import evidence produced by the static source
//! analyzer and combines it with dependency edges. It never executes project
//! code. Results annotate and reorder triage only: vulnerabilities are never
//! removed, and exit codes are never changed by reachability.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use petgraph::Direction;
use serde::{Deserialize, Serialize};

use crate::analysis::source::ImportFinding;
use crate::core::graph::DependencyGraph;
use crate::core::package::{normalize_name, Ecosystem};

/// Strength of the static evidence that a package is reachable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachabilityStatus {
    /// A static import or call-site named the package.
    Observed,
    /// The package sits on a dependency path from a statically observed package.
    DependencyPath,
    /// The package is declared, but no static import/call-site was found.
    DeclaredOnly,
    /// No static evidence was available.
    #[default]
    Unknown,
}

impl ReachabilityStatus {
    /// Stable identifier used in reports and graph filters.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::DependencyPath => "dependency_path",
            Self::DeclaredOnly => "declared_only",
            Self::Unknown => "unknown",
        }
    }
}

/// Confidence in a reachability assessment. This is evidence strength, not a
/// probability that a vulnerable code path is exploitable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceConfidence {
    /// Direct static import or call-site evidence.
    High,
    /// Reached through a dependency edge from direct evidence.
    Medium,
    /// Declared or unknown; no static evidence.
    #[default]
    Low,
}

impl EvidenceConfidence {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// Kind of static evidence supporting a reachability assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// A source file imported the package.
    StaticImport,
    /// The package is reachable along a dependency edge from an observed package.
    DependencyEdge,
    /// The package was declared in a manifest without static import evidence.
    ManifestDeclaration,
}

impl EvidenceKind {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StaticImport => "static_import",
            Self::DependencyEdge => "dependency_edge",
            Self::ManifestDeclaration => "manifest_declaration",
        }
    }
}

/// One deterministic piece of reachability evidence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReachabilityEvidence {
    /// Evidence kind.
    pub kind: EvidenceKind,
    /// Source files or dependency parent associated with the evidence.
    pub sources: Vec<String>,
    /// Human-readable explanation.
    pub detail: String,
}

/// Reachability assessment for one package node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageReachability {
    /// Stable package identifier used by reports.
    pub id: String,
    /// Package display name.
    pub name: String,
    /// Installed version.
    pub version: Option<String>,
    /// Package ecosystem.
    pub ecosystem: Ecosystem,
    /// Whether the package is a direct dependency.
    pub direct: bool,
    /// Shortest dependency depth.
    pub depth: usize,
    /// Evidence strength.
    pub status: ReachabilityStatus,
    /// Confidence in the assessment (evidence strength, not exploitability).
    #[serde(default)]
    pub confidence: EvidenceConfidence,
    /// Supporting static evidence.
    pub evidence: Vec<ReachabilityEvidence>,
    /// Caveat attached to this assessment.
    pub note: String,
}

/// Aggregate reachability counts.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ReachabilitySummary {
    /// Packages with static import evidence.
    pub observed: usize,
    /// Packages reached through dependency edges from observed packages.
    pub dependency_path: usize,
    /// Declared packages with no static import evidence.
    pub declared_only: usize,
    /// Packages with no reachability evidence.
    pub unknown: usize,
}

/// Static reachability analysis for the whole graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReachabilityAnalysis {
    /// Always `true` when this section is present.
    pub enabled: bool,
    /// Explanation of the heuristic and its limits.
    pub note: String,
    /// Per-package assessments keyed by stable package id.
    pub packages: BTreeMap<String, PackageReachability>,
    /// Aggregate counts.
    pub summary: ReachabilitySummary,
}

/// Analyze static reachability from source-import evidence and graph paths.
pub fn analyze(graph: &DependencyGraph) -> ReachabilityAnalysis {
    let source = graph.source_analysis.as_ref();
    let mut imported: BTreeMap<(Ecosystem, String), Vec<&ImportFinding>> = BTreeMap::new();
    if let Some(analysis) = source {
        for (ecosystem, findings) in [
            (Ecosystem::PyPI, &analysis.python),
            (Ecosystem::Npm, &analysis.npm),
        ] {
            for finding in &findings.imports {
                if finding.classification != crate::analysis::source::ImportClassification::Declared
                {
                    continue;
                }
                let name = finding
                    .declared_package
                    .as_deref()
                    .unwrap_or(&finding.module);
                imported
                    .entry((ecosystem, normalize_name(ecosystem, name)))
                    .or_default()
                    .push(finding);
            }
        }
    }

    let mut assessments: BTreeMap<String, PackageReachability> = BTreeMap::new();
    let mut seeds = VecDeque::new();
    for (index, node) in graph.packages() {
        let imports = imported.get(&(node.ecosystem, node.normalized_name.clone()));
        let mut evidence = Vec::new();
        if let Some(findings) = imports {
            for finding in findings {
                evidence.push(ReachabilityEvidence {
                    kind: EvidenceKind::StaticImport,
                    sources: finding.files.clone(),
                    detail: format!(
                        "static {} import of '{}'",
                        finding.kind.as_str(),
                        finding.module
                    ),
                });
            }
            seeds.push_back(index);
        }
        let (status, confidence, note) = if evidence.is_empty() {
            if node.direct {
                (
                    ReachabilityStatus::DeclaredOnly,
                    EvidenceConfidence::Low,
                    "declared in a manifest; no static import was detected".to_string(),
                )
            } else {
                (
                    ReachabilityStatus::Unknown,
                    EvidenceConfidence::Low,
                    "no static import evidence was available".to_string(),
                )
            }
        } else {
            (
                ReachabilityStatus::Observed,
                EvidenceConfidence::High,
                "static source evidence names this package".to_string(),
            )
        };
        assessments.insert(
            node.key().id(),
            PackageReachability {
                id: node.key().id(),
                name: node.name.clone(),
                version: node.version.clone(),
                ecosystem: node.ecosystem,
                direct: node.direct,
                depth: graph.shortest_path(index).len().saturating_sub(1),
                status,
                confidence,
                evidence,
                note,
            },
        );
    }

    let mut visited: BTreeSet<petgraph::graph::NodeIndex> = seeds.iter().copied().collect();
    while let Some(parent) = seeds.pop_front() {
        let parent_name = graph
            .graph
            .node_weight(parent)
            .map(|node| node.name.clone())
            .unwrap_or_else(|| "project".to_string());
        for child in graph.graph.neighbors_directed(parent, Direction::Outgoing) {
            if !visited.insert(child) {
                continue;
            }
            let Some(node) = graph.graph.node_weight(child) else {
                continue;
            };
            let assessment =
                assessments
                    .entry(node.key().id())
                    .or_insert_with(|| PackageReachability {
                        id: node.key().id(),
                        name: node.name.clone(),
                        version: node.version.clone(),
                        ecosystem: node.ecosystem,
                        direct: node.direct,
                        depth: graph.shortest_path(child).len().saturating_sub(1),
                        status: ReachabilityStatus::Unknown,
                        confidence: EvidenceConfidence::Low,
                        evidence: Vec::new(),
                        note: String::new(),
                    });
            assessment.evidence.push(ReachabilityEvidence {
                kind: EvidenceKind::DependencyEdge,
                sources: vec![parent_name.clone()],
                detail: format!("dependency edge from statically observed '{parent_name}'"),
            });
            assessment.status = ReachabilityStatus::DependencyPath;
            assessment.confidence = EvidenceConfidence::Medium;
            assessment.note =
                "reachable through a dependency path from statically observed source evidence"
                    .to_string();
            seeds.push_back(child);
        }
    }

    let mut summary = ReachabilitySummary::default();
    for assessment in assessments.values() {
        match assessment.status {
            ReachabilityStatus::Observed => summary.observed += 1,
            ReachabilityStatus::DependencyPath => summary.dependency_path += 1,
            ReachabilityStatus::DeclaredOnly => summary.declared_only += 1,
            ReachabilityStatus::Unknown => summary.unknown += 1,
        }
    }

    ReachabilityAnalysis {
        enabled: true,
        note: "Heuristic file-level import/call-graph evidence. Absence of evidence does not prove a package is unreachable at runtime.".to_string(),
        packages: assessments,
        summary,
    }
}

/// Conservative priority adjustment for packages without static evidence.
/// Returns the number of rank points to add.
pub fn priority_penalty(analysis: Option<&ReachabilityAnalysis>, package_id: &str) -> u32 {
    let Some(analysis) = analysis else {
        return 0;
    };
    match analysis
        .packages
        .get(package_id)
        .map(|assessment| assessment.status)
    {
        Some(ReachabilityStatus::Observed) => 0,
        Some(ReachabilityStatus::DependencyPath) => 0,
        Some(ReachabilityStatus::DeclaredOnly) => 2,
        Some(ReachabilityStatus::Unknown) => 3,
        None => 2,
    }
}

/// Reachability rationale suffix for prioritized findings.
pub fn priority_rationale(
    analysis: Option<&ReachabilityAnalysis>,
    package_id: &str,
) -> Option<String> {
    let assessment = analysis?.packages.get(package_id)?;
    match assessment.status {
        ReachabilityStatus::Observed => Some("static import evidence".to_string()),
        ReachabilityStatus::DependencyPath => {
            Some("dependency path from static evidence".to_string())
        }
        ReachabilityStatus::DeclaredOnly => {
            Some("declared but no static import evidence; reachability unproven".to_string())
        }
        ReachabilityStatus::Unknown => {
            Some("no static reachability evidence; reachability unproven".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::dependency::DependencySpec;
    use crate::core::graph::ProjectInfo;
    use crate::core::package::{DependencyType, PackageNode, ResolutionStatus};

    fn graph() -> DependencyGraph {
        let project = ProjectInfo {
            name: "test".to_string(),
            path: ".".to_string(),
            scanned_at: chrono::Utc::now(),
            tool_version: "test".to_string(),
            ecosystems: vec![Ecosystem::Npm],
            workspaces: Vec::new(),
        };
        let mut graph = DependencyGraph::new(project);
        let direct = graph.insert_node(PackageNode::new(
            "alpha",
            Some("1.0.0".to_string()),
            Ecosystem::Npm,
            DependencyType::Runtime,
            ResolutionStatus::Resolved,
        ));
        let transitive = graph.insert_node(PackageNode::new(
            "beta",
            Some("1.0.0".to_string()),
            Ecosystem::Npm,
            DependencyType::Runtime,
            ResolutionStatus::Resolved,
        ));
        let spec = DependencySpec::new(
            Ecosystem::Npm,
            "beta",
            Some("^1.0.0".to_string()),
            DependencyType::Runtime,
        );
        graph.add_root_edge(direct, &spec);
        if let Some(node) = graph.graph.node_weight_mut(direct) {
            node.direct = true;
        }
        graph.add_edge(
            direct,
            transitive,
            crate::core::dependency::DependencyEdge {
                requirement: Some("^1.0.0".to_string()),
                dependency_type: DependencyType::Runtime,
                source: crate::core::dependency::EdgeSource::Manifest,
            },
        );
        graph
    }

    #[test]
    fn absent_source_evidence_demotes_but_does_not_hide_packages() {
        let graph = graph();
        let analysis = analyze(&graph);
        assert_eq!(analysis.packages.len(), 2);
        assert_eq!(analysis.summary.declared_only, 1);
        assert_eq!(analysis.summary.unknown, 1);
        let alpha_id = graph
            .packages()
            .find(|(_, node)| node.name == "alpha")
            .map(|(_, node)| node.key().id())
            .unwrap();
        assert_eq!(
            analysis.packages[&alpha_id].status,
            ReachabilityStatus::DeclaredOnly
        );
        assert!(priority_penalty(Some(&analysis), &alpha_id) > 0);
    }
}
