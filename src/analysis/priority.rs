//! Deterministic vulnerability prioritization and filtering.
//!
//! Priority is an ordering aid based on advisory severity and dependency
//! context. It is not an exploitability score: dependency presence alone does
//! not prove that a vulnerable code path is reachable at runtime.

use serde::{Deserialize, Serialize};

use crate::analysis::reachability::{self, ReachabilityAnalysis, ReachabilityStatus};
use crate::core::graph::{AttachedFinding, DependencyGraph};
use crate::core::package::{Severity, VulnerabilityCheckStatus};
use crate::vulnerability::models::MatchConfidence;

/// Priority tier for triage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityTier {
    /// Triage first.
    P0,
    /// Triage early.
    P1,
    /// Standard triage.
    P2,
    /// Lower priority.
    P3,
}

impl PriorityTier {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::P0 => "p0",
            Self::P1 => "p1",
            Self::P2 => "p2",
            Self::P3 => "p3",
        }
    }
}

/// A vulnerability finding with deterministic prioritization context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrioritizedFinding {
    /// Priority tier.
    pub tier: PriorityTier,
    /// Numeric priority key (lower means higher priority).
    pub rank: u32,
    /// Package identity.
    pub package: String,
    /// Ecosystem.
    pub ecosystem: crate::core::package::Ecosystem,
    /// Installed version.
    pub version: Option<String>,
    /// Advisory identifier.
    pub advisory: String,
    /// Advisory severity.
    pub severity: Severity,
    /// Whether the package is a direct dependency.
    pub direct: bool,
    /// Shortest dependency depth from the project root.
    pub depth: usize,
    /// Whether a fixed version is available.
    pub fixed_version_available: bool,
    /// Complete dependency paths.
    pub paths: Vec<Vec<String>>,
    /// Reason for the assigned tier.
    pub rationale: String,
    /// Static reachability evidence, when reachability analysis ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability: Option<ReachabilityStatus>,
    /// Original finding, preserved without modification.
    pub finding: crate::vulnerability::models::VulnerabilityFinding,
}

/// Filters applied to audit output and reports.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct VulnerabilityFilter {
    /// Minimum advisory severity.
    #[serde(default)]
    pub min_severity: Option<Severity>,
    /// Only direct dependencies.
    #[serde(default)]
    pub direct_only: bool,
    /// Only transitive dependencies.
    #[serde(default)]
    pub transitive_only: bool,
}

impl VulnerabilityFilter {
    /// Whether a severity/directness pair passes the filter.
    pub fn matches_fields(&self, severity: Severity, direct: bool) -> bool {
        if let Some(minimum) = self.min_severity {
            if severity < minimum {
                return false;
            }
        }
        if self.direct_only && !direct {
            return false;
        }
        if self.transitive_only && direct {
            return false;
        }
        true
    }

    /// Whether a prioritized finding passes the filter.
    pub fn matches(&self, finding: &PrioritizedFinding) -> bool {
        self.matches_fields(finding.severity, finding.direct)
    }
}

/// Depth of the shortest path from the project root to a node.
pub fn dependency_depth(graph: &DependencyGraph, node: petgraph::graph::NodeIndex) -> usize {
    graph.shortest_path(node).len().saturating_sub(1)
}

/// Build a prioritized view of all attached findings.
pub fn prioritize(graph: &DependencyGraph) -> Vec<PrioritizedFinding> {
    prioritize_with_reachability(graph, graph.reachability.as_ref())
}

/// Build a prioritized view with optional static reachability annotations.
pub fn prioritize_with_reachability(
    graph: &DependencyGraph,
    reachability: Option<&ReachabilityAnalysis>,
) -> Vec<PrioritizedFinding> {
    let mut results = Vec::new();
    for attached in graph.attached_findings() {
        let AttachedFinding {
            node,
            name,
            version,
            ecosystem,
            finding,
            ..
        } = attached;
        let direct = graph
            .graph
            .node_weight(node)
            .map(|package| package.direct)
            .unwrap_or(false);
        let depth = dependency_depth(graph, node);
        let package_id = graph
            .graph
            .node_weight(node)
            .map(|package| package.key().id())
            .unwrap_or_default();
        let reachability_status = reachability
            .and_then(|analysis| analysis.packages.get(&package_id))
            .map(|assessment| assessment.status);
        let fixed_version_available = !finding.fixed_versions.is_empty();
        let raw_paths = graph.paths_to(node, 8, 24);
        let reachable_from_direct = raw_paths.iter().any(|path| {
            path.len() > 2
                && path[..path.len() - 1].iter().any(|index| {
                    graph
                        .graph
                        .node_weight(*index)
                        .is_some_and(|package| package.direct)
                })
        });
        let path_labels = raw_paths
            .into_iter()
            .map(|path| graph.path_labels(&path))
            .collect::<Vec<_>>();
        let severity_rank = severity_rank(finding.severity);
        let mut rank = severity_rank;
        if direct {
            rank = rank.saturating_sub(2);
        }
        if depth <= 1 {
            rank = rank.saturating_sub(1);
        }
        if !fixed_version_available {
            rank += 3;
        }
        if finding.match_confidence == MatchConfidence::Uncertain {
            rank += 2;
        }
        rank = rank.saturating_add(reachability::priority_penalty(reachability, &package_id));
        let tier = if rank <= 1 {
            PriorityTier::P0
        } else if rank <= 4 {
            PriorityTier::P1
        } else if rank <= 7 {
            PriorityTier::P2
        } else {
            PriorityTier::P3
        };
        let mut rationale = format!(
            "{:?} advisory on a {} dependency at depth {}",
            finding.severity,
            if direct { "direct" } else { "transitive" },
            depth
        );
        if fixed_version_available {
            rationale.push_str("; a fixed version is available");
        } else {
            rationale.push_str("; no fixed version is known");
        }
        if reachable_from_direct {
            rationale.push_str("; reachable via a multi-hop direct path");
        }
        if finding.match_confidence == MatchConfidence::Uncertain {
            rationale.push_str("; version matching was uncertain");
        }
        if let Some(note) = reachability::priority_rationale(reachability, &package_id) {
            rationale.push_str("; ");
            rationale.push_str(&note);
        }
        results.push(PrioritizedFinding {
            tier,
            rank,
            package: match &version {
                Some(version) => format!("{name}@{version}"),
                None => name,
            },
            ecosystem,
            version,
            advisory: finding.id.clone(),
            severity: finding.severity,
            direct,
            depth,
            fixed_version_available,
            paths: path_labels,
            rationale,
            reachability: reachability_status,
            finding,
        });
    }
    results.sort_by(|a, b| {
        a.rank
            .cmp(&b.rank)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.advisory.cmp(&b.advisory))
    });
    results
}

fn severity_rank(severity: Severity) -> u32 {
    match severity {
        Severity::Critical => 0,
        Severity::High => 2,
        Severity::Medium => 4,
        Severity::Low => 6,
        Severity::Unknown => 8,
        Severity::None => 10,
    }
}

/// Count packages whose vulnerability status is not a definitive check.
pub fn unchecked_packages(graph: &DependencyGraph) -> Vec<String> {
    let mut names = graph
        .packages()
        .filter(|(_, node)| {
            matches!(
                node.vulnerability_status,
                VulnerabilityCheckStatus::NotChecked
                    | VulnerabilityCheckStatus::CheckFailed
                    | VulnerabilityCheckStatus::Uncertain
            )
        })
        .map(|(_, node)| match &node.version {
            Some(version) => format!("{}@{}", node.name, version),
            None => node.name.clone(),
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_rank_is_ordered() {
        assert!(severity_rank(Severity::Critical) < severity_rank(Severity::High));
        assert!(severity_rank(Severity::High) < severity_rank(Severity::Medium));
        assert!(severity_rank(Severity::Medium) < severity_rank(Severity::Low));
    }

    #[test]
    fn filters_combine_conjunction() {
        let filter = VulnerabilityFilter {
            min_severity: Some(Severity::High),
            direct_only: true,
            transitive_only: false,
        };
        assert!(!filter.matches(&test_finding(Severity::Medium, true)));
        assert!(!filter.matches(&test_finding(Severity::High, false)));
        assert!(filter.matches(&test_finding(Severity::Critical, true)));
    }

    fn test_finding(severity: Severity, direct: bool) -> PrioritizedFinding {
        serde_json::from_value(serde_json::json!({
            "tier": "p1",
            "rank": 4,
            "package": "lib@1.0.0",
            "ecosystem": "pypi",
            "version": "1.0.0",
            "advisory": "OSV-1",
            "severity": severity,
            "direct": direct,
            "depth": 1,
            "fixed_version_available": true,
            "paths": [],
            "rationale": "test",
            "finding": {
                "id": "OSV-1",
                "aliases": [],
                "severity": severity,
                "source": "osv",
                "match_confidence": "exact"
            }
        }))
        .unwrap()
    }
}
