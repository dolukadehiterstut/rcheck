//! Dependency graph container, traversal and statistics.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use chrono::{DateTime, Utc};
use petgraph::algo::is_cyclic_directed;
use petgraph::graph::NodeIndex;
use petgraph::stable_graph::StableGraph;
use petgraph::visit::EdgeRef;
use petgraph::Direction;
use serde::{Deserialize, Serialize};

use crate::analysis::reachability::ReachabilityAnalysis;
use crate::analysis::source::SourceAnalysis;
use crate::core::dependency::{
    ApiErrorRecord, ConflictAssessment, ConflictReference, DependencyEdge, DependencySpec,
    EdgeSource, UnresolvedDependency, VersionConflict,
};
use crate::core::package::{
    normalize_name, DependencyType, Ecosystem, PackageKey, PackageNode, ResolutionDetail,
    ResolutionStatus, Severity, VulnerabilityCheckStatus,
};
use crate::vulnerability::models::VulnerabilityFinding;

/// Metadata about the scanned project.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectInfo {
    /// Project directory name.
    pub name: String,
    /// Absolute or user supplied path.
    pub path: String,
    /// Scan timestamp.
    pub scanned_at: DateTime<Utc>,
    /// RCheck version.
    pub tool_version: String,
    /// Ecosystems detected in the project.
    pub ecosystems: Vec<Ecosystem>,
    /// Discovered npm workspace package directories, when present.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspaces: Vec<String>,
}

/// Summary counts for one ecosystem.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EcosystemStats {
    /// Direct dependencies.
    pub direct: usize,
    /// Transitive dependencies.
    pub transitive: usize,
    /// Total packages.
    pub total: usize,
}

/// Counts of vulnerability findings by severity.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SeverityCounts {
    /// Critical findings.
    pub critical: usize,
    /// High findings.
    pub high: usize,
    /// Medium findings.
    pub medium: usize,
    /// Low findings.
    pub low: usize,
    /// None / informational findings.
    pub none: usize,
    /// Findings without severity data.
    pub unknown: usize,
}

impl SeverityCounts {
    /// Increment the counter for a severity.
    pub fn add(&mut self, severity: Severity) {
        match severity {
            Severity::Critical => self.critical += 1,
            Severity::High => self.high += 1,
            Severity::Medium => self.medium += 1,
            Severity::Low => self.low += 1,
            Severity::None => self.none += 1,
            Severity::Unknown => self.unknown += 1,
        }
    }

    /// Total number of findings.
    pub fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low + self.none + self.unknown
    }

    /// Highest severity present.
    pub fn max_severity(&self) -> Option<Severity> {
        if self.critical > 0 {
            Some(Severity::Critical)
        } else if self.high > 0 {
            Some(Severity::High)
        } else if self.medium > 0 {
            Some(Severity::Medium)
        } else if self.low > 0 {
            Some(Severity::Low)
        } else if self.none > 0 {
            Some(Severity::None)
        } else if self.unknown > 0 {
            Some(Severity::Unknown)
        } else {
            None
        }
    }
}

/// Aggregate graph statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GraphStats {
    /// All packages excluding the synthetic root.
    pub total_packages: usize,
    /// Direct packages.
    pub direct_packages: usize,
    /// Transitive packages.
    pub transitive_packages: usize,
    /// Per-ecosystem counts keyed by ecosystem name.
    pub ecosystems: BTreeMap<String, EcosystemStats>,
    /// Number of packages with at least one confirmed vulnerability.
    pub vulnerable_packages: usize,
    /// Vulnerability counts by severity.
    pub severity: SeverityCounts,
    /// Unresolved package nodes.
    pub unresolved_packages: usize,
    /// Packages whose metadata fetch failed.
    pub metadata_failed_packages: usize,
    /// Vulnerability checks that failed.
    pub failed_checks: usize,
    /// Packages that were not checked.
    pub not_checked_packages: usize,
    /// Checks with uncertain version matching.
    pub uncertain_checks: usize,
    /// Dependency edges (excluding root edges).
    pub edges: usize,
    /// Whether the graph contains a cycle.
    pub has_cycle: bool,
    /// Number of version conflicts.
    pub version_conflicts: usize,
}

/// A vulnerability finding together with the package it affects.
#[derive(Debug, Clone)]
pub struct AttachedFinding {
    /// Node index.
    pub node: NodeIndex,
    /// Package key.
    pub package: PackageKey,
    /// Package display name.
    pub name: String,
    /// Package version.
    pub version: Option<String>,
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// The finding.
    pub finding: VulnerabilityFinding,
}

/// The complete dependency graph produced by a scan.
#[derive(Debug, Clone)]
pub struct DependencyGraph {
    /// Project metadata.
    pub project: ProjectInfo,
    /// Package graph.
    pub graph: StableGraph<PackageNode, DependencyEdge>,
    /// Synthetic project root.
    pub root: NodeIndex,
    /// Index from package identity to node.
    pub index: HashMap<PackageKey, NodeIndex>,
    /// Parser / resolver warnings.
    pub warnings: Vec<String>,
    /// Unresolved dependencies.
    pub unresolved: Vec<UnresolvedDependency>,
    /// API errors encountered during the scan.
    pub api_errors: Vec<ApiErrorRecord>,
    /// Version conflicts discovered after graph construction.
    pub version_conflicts: Vec<VersionConflict>,
    /// Source-code import analysis.
    pub source_analysis: Option<SourceAnalysis>,
    /// Static reachability assessment, when requested.
    pub reachability: Option<ReachabilityAnalysis>,
    /// Manifest files consumed.
    pub manifest_files: Vec<String>,
    /// Lockfiles consumed.
    pub lockfiles: Vec<String>,
    /// Whether every package was resolved and every vulnerability check completed.
    pub scan_complete: bool,
    /// Reasons the scan is incomplete.
    pub completeness_reasons: Vec<String>,
    /// Whether the depth limit was hit.
    pub depth_limit_reached: bool,
    /// Whether the package limit was hit.
    pub package_limit_reached: bool,
    /// Number of packages whose metadata was fetched from a registry.
    pub registry_fetches: usize,
    /// Number of vulnerability cache hits.
    pub vulnerability_cache_hits: usize,
}

impl DependencyGraph {
    /// Create a graph with a synthetic project root.
    pub fn new(project: ProjectInfo) -> Self {
        let mut graph = StableGraph::new();
        let mut root_node = PackageNode::new(
            &project.name,
            None,
            Ecosystem::Project,
            DependencyType::Runtime,
            ResolutionStatus::Resolved,
        );
        root_node.direct = false;
        let root = graph.add_node(root_node);
        Self {
            project,
            graph,
            root,
            index: HashMap::new(),
            warnings: Vec::new(),
            unresolved: Vec::new(),
            api_errors: Vec::new(),
            version_conflicts: Vec::new(),
            source_analysis: None,
            reachability: None,
            manifest_files: Vec::new(),
            lockfiles: Vec::new(),
            scan_complete: true,
            completeness_reasons: Vec::new(),
            depth_limit_reached: false,
            package_limit_reached: false,
            registry_fetches: 0,
            vulnerability_cache_hits: 0,
        }
    }

    /// Add a direct dependency edge from the project root.
    pub fn add_root_edge(&mut self, child: NodeIndex, spec: &DependencySpec) {
        let edge = DependencyEdge {
            requirement: spec.requirement.clone(),
            dependency_type: spec.dependency_type,
            source: EdgeSource::Manifest,
        };
        self.add_edge(self.root, child, edge);
    }

    /// Add an edge, avoiding exact duplicates.
    pub fn add_edge(&mut self, parent: NodeIndex, child: NodeIndex, edge: DependencyEdge) {
        let duplicate = self
            .graph
            .edges_directed(parent, Direction::Outgoing)
            .any(|existing| {
                existing.target() == child
                    && existing.weight().dependency_type == edge.dependency_type
                    && existing.weight().requirement == edge.requirement
                    && existing.weight().source == edge.source
            });
        if !duplicate {
            self.graph.add_edge(parent, child, edge);
        }
    }

    /// Find a node by key.
    pub fn find(&self, key: &PackageKey) -> Option<NodeIndex> {
        self.index.get(key).copied()
    }

    /// Insert a new package node and index it.
    pub fn insert_node(&mut self, node: PackageNode) -> NodeIndex {
        let key = node.key();
        let index = self.graph.add_node(node);
        self.index.insert(key, index);
        index
    }

    /// Get or create a node for an exact package identity.
    pub fn ensure_node(&mut self, node: PackageNode) -> (NodeIndex, bool) {
        let key = node.key();
        if let Some(index) = self.index.get(&key) {
            return (*index, false);
        }
        let index = self.insert_node(node);
        (index, true)
    }

    /// Merge newly requested extras into an existing node, returning whether they changed.
    pub fn merge_extras(&mut self, index: NodeIndex, extras: &[String]) -> bool {
        let Some(node) = self.graph.node_weight_mut(index) else {
            return false;
        };
        let mut changed = false;
        for extra in extras {
            let extra = extra.trim().to_ascii_lowercase();
            if extra.is_empty() {
                continue;
            }
            if !node.extras.iter().any(|existing| existing == &extra) {
                node.extras.push(extra);
                changed = true;
            }
        }
        if changed {
            node.extras.sort();
            node.extras.dedup();
        }
        changed
    }

    /// Mark a node as direct and upgrade its dependency type.
    pub fn mark_direct(&mut self, index: NodeIndex, spec: &DependencySpec) {
        if let Some(node) = self.graph.node_weight_mut(index) {
            node.direct = true;
            node.dependency_type = spec.dependency_type;
            if node.source_file.is_none() {
                node.source_file = spec
                    .source_file
                    .as_ref()
                    .map(|path| path.display().to_string());
            }
            if node.marker.is_none() {
                node.marker = spec.marker.clone();
            }
            node.recompute_classifications();
        }
    }

    /// Record an unresolved dependency and create a placeholder node.
    #[allow(clippy::too_many_arguments)]
    pub fn add_unresolved(
        &mut self,
        parent: NodeIndex,
        ecosystem: Ecosystem,
        name: &str,
        requirement: Option<String>,
        dependency_type: DependencyType,
        source_file: Option<String>,
        reason: String,
        edge_source: EdgeSource,
    ) -> NodeIndex {
        let key = PackageKey {
            ecosystem,
            normalized_name: normalize_name(ecosystem, name),
            version: None,
        };
        let index = if let Some(existing) = self.index.get(&key).copied() {
            existing
        } else {
            let mut node = PackageNode::new(
                name,
                None,
                ecosystem,
                dependency_type,
                ResolutionStatus::Unresolved,
            );
            node.requirement = requirement.clone();
            node.unresolved_reason = Some(reason.clone());
            node.source_file = source_file.clone();
            self.insert_node(node)
        };
        if let Some(node) = self.graph.node_weight_mut(index) {
            if node.unresolved_reason.is_none() {
                node.unresolved_reason = Some(reason.clone());
            }
            if node.requirement.is_none() {
                node.requirement = requirement.clone();
            }
            node.resolution_status = ResolutionStatus::Unresolved;
            node.resolution_detail = ResolutionDetail::Unresolved;
            node.recompute_classifications();
        }
        self.add_edge(
            parent,
            index,
            DependencyEdge {
                requirement: requirement.clone(),
                dependency_type,
                source: edge_source,
            },
        );
        let parent_label = self
            .graph
            .node_weight(parent)
            .map(|node| match &node.version {
                Some(version) => format!("{}@{}", node.name, version),
                None => node.name.clone(),
            });
        self.unresolved.push(UnresolvedDependency {
            ecosystem,
            name: name.to_string(),
            requirement,
            parent: parent_label,
            reason,
            source_file,
        });
        index
    }

    /// Record a scan warning.
    pub fn warn(&mut self, message: impl Into<String>) {
        self.warnings.push(message.into());
    }

    /// Mark the scan incomplete with a reason.
    pub fn mark_incomplete(&mut self, reason: impl Into<String>) {
        self.scan_complete = false;
        let reason = reason.into();
        if !self.completeness_reasons.contains(&reason) {
            self.completeness_reasons.push(reason);
        }
    }

    /// Record an API error and mark the scan incomplete.
    pub fn record_api_error(&mut self, operation: &str, target: &str, message: &str) {
        self.api_errors.push(ApiErrorRecord {
            operation: operation.to_string(),
            target: target.to_string(),
            message: message.to_string(),
        });
        self.mark_incomplete(format!("{operation} failed for {target}"));
    }

    /// Iterate package nodes (excluding the synthetic root).
    pub fn packages(&self) -> impl Iterator<Item = (NodeIndex, &PackageNode)> {
        let root = self.root;
        self.graph
            .node_indices()
            .filter(move |index| *index != root)
            .filter_map(move |index| self.graph.node_weight(index).map(|node| (index, node)))
    }

    /// Number of real packages.
    pub fn package_count(&self) -> usize {
        self.packages().count()
    }

    /// Compute statistics.
    pub fn stats(&self) -> GraphStats {
        let mut stats = GraphStats::default();
        let mut vulnerable = 0usize;
        for (_, node) in self.packages() {
            stats.total_packages += 1;
            if node.direct {
                stats.direct_packages += 1;
            } else {
                stats.transitive_packages += 1;
            }
            let ecosystem = stats
                .ecosystems
                .entry(node.ecosystem.as_str().to_string())
                .or_default();
            ecosystem.total += 1;
            if node.direct {
                ecosystem.direct += 1;
            } else {
                ecosystem.transitive += 1;
            }
            match node.resolution_status {
                ResolutionStatus::Unresolved => stats.unresolved_packages += 1,
                ResolutionStatus::MetadataFailed => stats.metadata_failed_packages += 1,
                ResolutionStatus::Resolved | ResolutionStatus::VersionConflict => {}
            }
            match node.vulnerability_status {
                VulnerabilityCheckStatus::Vulnerable => vulnerable += 1,
                VulnerabilityCheckStatus::CheckFailed => stats.failed_checks += 1,
                VulnerabilityCheckStatus::NotChecked => stats.not_checked_packages += 1,
                VulnerabilityCheckStatus::Uncertain => stats.uncertain_checks += 1,
                VulnerabilityCheckStatus::Clean => {}
            }
            for finding in &node.vulnerabilities {
                stats.severity.add(finding.severity);
            }
        }
        stats.vulnerable_packages = vulnerable;
        stats.edges = self
            .graph
            .edge_indices()
            .filter(|edge| {
                self.graph
                    .edge_endpoints(*edge)
                    .is_some_and(|(source, _)| source != self.root)
            })
            .count();
        stats.has_cycle = is_cyclic_directed(&self.graph);
        stats.version_conflicts = self.version_conflicts.len();
        stats
    }

    /// Collect all findings with package context.
    pub fn attached_findings(&self) -> Vec<AttachedFinding> {
        let mut out = Vec::new();
        for (index, node) in self.packages() {
            for finding in &node.vulnerabilities {
                out.push(AttachedFinding {
                    node: index,
                    package: node.key(),
                    name: node.name.clone(),
                    version: node.version.clone(),
                    ecosystem: node.ecosystem,
                    finding: finding.clone(),
                });
            }
        }
        out.sort_by(|a, b| {
            b.finding
                .severity
                .cmp(&a.finding.severity)
                .then_with(|| a.name.cmp(&b.name))
        });
        out
    }

    /// Find the shortest dependency path from the project root to a node.
    pub fn shortest_path(&self, target: NodeIndex) -> Vec<NodeIndex> {
        if target == self.root {
            return vec![self.root];
        }
        let mut predecessors: HashMap<NodeIndex, NodeIndex> = HashMap::new();
        let mut visited: HashSet<NodeIndex> = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(self.root);
        visited.insert(self.root);
        while let Some(current) = queue.pop_front() {
            for neighbor in self.graph.neighbors_directed(current, Direction::Outgoing) {
                if visited.insert(neighbor) {
                    predecessors.insert(neighbor, current);
                    if neighbor == target {
                        return reconstruct_path(&predecessors, self.root, target);
                    }
                    queue.push_back(neighbor);
                }
            }
        }
        Vec::new()
    }

    /// Enumerate up to `max_paths` simple dependency paths to a node.
    pub fn paths_to(
        &self,
        target: NodeIndex,
        max_paths: usize,
        max_depth: usize,
    ) -> Vec<Vec<NodeIndex>> {
        let mut paths = Vec::new();
        let mut path = vec![self.root];
        let mut on_path = HashSet::new();
        on_path.insert(self.root);
        let mut budget = 200_000usize;
        self.dfs_paths(
            self.root,
            target,
            max_paths,
            max_depth,
            &mut path,
            &mut on_path,
            &mut paths,
            &mut budget,
        );
        if paths.is_empty() {
            let shortest = self.shortest_path(target);
            if !shortest.is_empty() {
                paths.push(shortest);
            }
        }
        paths
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs_paths(
        &self,
        current: NodeIndex,
        target: NodeIndex,
        max_paths: usize,
        max_depth: usize,
        path: &mut Vec<NodeIndex>,
        on_path: &mut HashSet<NodeIndex>,
        paths: &mut Vec<Vec<NodeIndex>>,
        budget: &mut usize,
    ) {
        if paths.len() >= max_paths || *budget == 0 {
            return;
        }
        if current == target && path.len() > 1 {
            paths.push(path.clone());
            return;
        }
        if path.len() > max_depth {
            return;
        }
        *budget -= 1;
        for neighbor in self.graph.neighbors_directed(current, Direction::Outgoing) {
            if on_path.contains(&neighbor) {
                continue;
            }
            on_path.insert(neighbor);
            path.push(neighbor);
            self.dfs_paths(
                neighbor, target, max_paths, max_depth, path, on_path, paths, budget,
            );
            path.pop();
            on_path.remove(&neighbor);
        }
    }

    /// Render a path as human-readable package labels.
    pub fn path_labels(&self, path: &[NodeIndex]) -> Vec<String> {
        path.iter()
            .filter_map(|index| self.graph.node_weight(*index))
            .map(|node| match &node.version {
                Some(version) if node.ecosystem != Ecosystem::Project => {
                    format!("{}@{}", node.name, version)
                }
                _ => node.name.clone(),
            })
            .collect()
    }

    /// Recompute classification metadata for every node after resolution.
    pub fn refresh_classifications(&mut self) {
        for index in self.graph.node_indices().collect::<Vec<_>>() {
            if let Some(node) = self.graph.node_weight_mut(index) {
                node.recompute_classifications();
            }
        }
    }

    /// Detect packages that appear with more than one version, preserving
    /// requirements, parent packages and complete dependency paths.
    pub fn detect_version_conflicts(&mut self) {
        let mut versions: BTreeMap<(Ecosystem, String), BTreeSet<String>> = BTreeMap::new();
        for (_, node) in self.packages() {
            if let Some(version) = &node.version {
                versions
                    .entry((node.ecosystem, node.normalized_name.clone()))
                    .or_default()
                    .insert(version.clone());
            }
        }
        let mut conflicts = Vec::new();
        for ((ecosystem, name), found) in versions {
            if found.len() <= 1 {
                continue;
            }
            let mut referenced_by = Vec::new();
            let mut requirements = Vec::new();
            let mut paths = Vec::new();
            let mut references = Vec::new();
            let mut install_paths = BTreeSet::new();
            for (index, node) in self.packages() {
                if node.normalized_name != name || node.ecosystem != ecosystem {
                    continue;
                }
                if let Some(path) = &node.install_path {
                    install_paths.insert(path.clone());
                }
                for path in self.paths_to(index, 4, 16) {
                    let labels = self.path_labels(&path);
                    if !labels.is_empty() && !paths.contains(&labels) {
                        paths.push(labels);
                    }
                }
                for edge in self.graph.edges_directed(index, Direction::Incoming) {
                    if let Some(parent_node) = self.graph.node_weight(edge.source()) {
                        let parent_version = parent_node.version.clone();
                        let label = match &parent_version {
                            Some(version) => format!("{}@{}", parent_node.name, version),
                            None => parent_node.name.clone(),
                        };
                        if !referenced_by.contains(&label) {
                            referenced_by.push(label.clone());
                        }
                        let requirement = edge.weight().requirement.clone();
                        if let Some(requirement) = &requirement {
                            if !requirement.trim().is_empty()
                                && requirement != "*"
                                && !requirements.contains(requirement)
                            {
                                requirements.push(requirement.clone());
                            }
                        }
                        references.push(ConflictReference {
                            parent: label,
                            requirement,
                            version: node.version.clone().unwrap_or_default(),
                            install_path: node.install_path.clone(),
                            parent_version,
                        });
                    }
                }
            }
            // npm intentionally installs multiple versions side by side under
            // different node_modules paths. Do not present that as a problem.
            let assessment = if ecosystem == Ecosystem::Npm
                && install_paths.len() > 1
                && install_paths
                    .iter()
                    .all(|path| path.contains("node_modules"))
            {
                ConflictAssessment::Expected
            } else {
                ConflictAssessment::PotentiallyProblematic
            };
            conflicts.push(VersionConflict {
                ecosystem,
                name,
                versions: found.into_iter().collect(),
                referenced_by,
                requirements,
                paths,
                references,
                assessment,
            });
        }
        self.version_conflicts = conflicts;
    }

    /// Whether the graph is incomplete.
    pub fn is_incomplete(&self) -> bool {
        !self.scan_complete
            || !self.unresolved.is_empty()
            || !self.api_errors.is_empty()
            || self
                .packages()
                .any(|(_, node)| node.resolution_status == ResolutionStatus::Unresolved)
    }
}

fn reconstruct_path(
    predecessors: &HashMap<NodeIndex, NodeIndex>,
    root: NodeIndex,
    target: NodeIndex,
) -> Vec<NodeIndex> {
    let mut path = vec![target];
    let mut current = target;
    while current != root {
        let Some(parent) = predecessors.get(&current).copied() else {
            return Vec::new();
        };
        path.push(parent);
        current = parent;
    }
    path.reverse();
    path
}
