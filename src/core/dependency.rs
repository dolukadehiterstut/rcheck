//! Dependency declarations, lockfile graph types and shared scan records.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::core::package::{normalize_name, DependencyType, Ecosystem};

/// A dependency declaration found in a manifest or lockfile.
#[derive(Debug, Clone)]
pub struct DependencySpec {
    /// Ecosystem of the dependency.
    pub ecosystem: Ecosystem,
    /// Name as written in the manifest.
    pub name: String,
    /// Normalized package name.
    pub normalized_name: String,
    /// Version constraint, exact version or range.
    pub requirement: Option<String>,
    /// Requested Python extras.
    pub extras: Vec<String>,
    /// How the dependency is used.
    pub dependency_type: DependencyType,
    /// File that declared the dependency.
    pub source_file: Option<PathBuf>,
    /// Exact version supplied by a lockfile or pin.
    pub locked_version: Option<String>,
    /// Integrity metadata supplied by a lockfile.
    pub integrity: Option<String>,
    /// Direct URL / VCS / path dependency that cannot be resolved from a registry.
    pub direct_url: Option<String>,
    /// Whether this is a direct project dependency.
    pub direct: bool,
    /// Marker or condition that gates this dependency.
    pub marker: Option<String>,
}

impl DependencySpec {
    /// Construct a spec and normalize its name.
    pub fn new(
        ecosystem: Ecosystem,
        name: impl Into<String>,
        requirement: Option<String>,
        dependency_type: DependencyType,
    ) -> Self {
        let name = name.into();
        let normalized_name = normalize_name(ecosystem, &name);
        Self {
            ecosystem,
            name,
            normalized_name,
            requirement,
            extras: Vec::new(),
            dependency_type,
            source_file: None,
            locked_version: None,
            integrity: None,
            direct_url: None,
            direct: true,
            marker: None,
        }
    }

    /// Attach a marker or condition.
    pub fn with_marker(mut self, marker: impl Into<String>) -> Self {
        self.marker = Some(marker.into());
        self
    }

    /// Attach the declaring file.
    pub fn with_source_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.source_file = Some(path.into());
        self
    }

    /// Attach an exact locked version.
    pub fn with_locked_version(mut self, version: impl Into<String>) -> Self {
        self.locked_version = Some(version.into());
        self
    }

    /// Attach requested extras.
    pub fn with_extras(mut self, extras: Vec<String>) -> Self {
        self.extras = extras;
        self
    }

    /// Attach a non-registry source URL.
    pub fn with_direct_url(mut self, url: impl Into<String>) -> Self {
        self.direct_url = Some(url.into());
        self
    }

    /// A stable display label.
    pub fn display(&self) -> String {
        match &self.requirement {
            Some(requirement) if !requirement.is_empty() => {
                format!("{} {}", self.name, requirement)
            }
            _ => self.name.clone(),
        }
    }
}

/// Where a dependency edge originated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeSource {
    /// Declared in a project manifest.
    Manifest,
    /// Reconstructed from a lockfile.
    Lockfile,
    /// Extracted from registry package metadata.
    Registry,
}

impl EdgeSource {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manifest => "manifest",
            Self::Lockfile => "lockfile",
            Self::Registry => "registry",
        }
    }
}

/// An edge in the final dependency graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyEdge {
    /// Raw requirement text, when available.
    pub requirement: Option<String>,
    /// How the child is used by the parent.
    pub dependency_type: DependencyType,
    /// Source of the relationship.
    pub source: EdgeSource,
}

/// One dependency relationship inside a lockfile.
#[derive(Debug, Clone)]
pub struct LockEdge {
    /// Dependency name as written.
    pub name: String,
    /// Normalized name.
    pub normalized_name: String,
    /// Requirement text from the lockfile.
    pub requirement: Option<String>,
    /// Dependency type.
    pub dependency_type: DependencyType,
    /// Requested extras.
    pub extras: Vec<String>,
    /// Index into the lock graph's node list, when resolved.
    pub target: Option<usize>,
}

impl LockEdge {
    /// Create an unresolved edge; the parser fills in `target`.
    pub fn new(
        name: impl Into<String>,
        requirement: Option<String>,
        dependency_type: DependencyType,
    ) -> Self {
        let name = name.into();
        Self {
            normalized_name: normalize_name(Ecosystem::PyPI, &name),
            name,
            requirement,
            dependency_type,
            extras: Vec::new(),
            target: None,
        }
    }

    /// Create an edge for a known ecosystem.
    pub fn for_ecosystem(
        ecosystem: Ecosystem,
        name: impl Into<String>,
        requirement: Option<String>,
        dependency_type: DependencyType,
    ) -> Self {
        let name = name.into();
        Self {
            normalized_name: normalize_name(ecosystem, &name),
            name,
            requirement,
            dependency_type,
            extras: Vec::new(),
            target: None,
        }
    }

    /// Attach requested extras.
    pub fn with_extras(mut self, extras: Vec<String>) -> Self {
        self.extras = extras;
        self
    }
}

/// A package entry inside a lockfile.
#[derive(Debug, Clone)]
pub struct LockNode {
    /// Package name.
    pub name: String,
    /// Normalized name.
    pub normalized_name: String,
    /// Exact version from the lockfile.
    pub version: String,
    /// Runtime / optional / peer dependency edges.
    pub edges: Vec<LockEdge>,
    /// Extra-gated dependency edges (Python).
    pub extras: BTreeMap<String, Vec<LockEdge>>,
    /// Whether the lockfile marks this as development-only.
    pub dev: bool,
    /// Whether the lockfile marks this as optional.
    pub optional: bool,
    /// Integrity metadata.
    pub integrity: Option<String>,
    /// License metadata.
    pub license: Option<String>,
    /// Deprecation message.
    pub deprecated: Option<String>,
    /// npm lockfile path (for nearest-ancestor resolution).
    pub source_path: Option<String>,
    /// Whether this is a top-level package.
    pub top_level: bool,
}

impl LockNode {
    /// Create a lock node.
    pub fn new(ecosystem: Ecosystem, name: impl Into<String>, version: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            normalized_name: normalize_name(ecosystem, &name),
            name,
            version: version.into(),
            edges: Vec::new(),
            extras: BTreeMap::new(),
            dev: false,
            optional: false,
            integrity: None,
            license: None,
            deprecated: None,
            source_path: None,
            top_level: false,
        }
    }
}

/// A graph reconstructed from a lockfile.
#[derive(Debug, Clone)]
pub struct LockGraph {
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Lockfile path.
    pub source_file: PathBuf,
    /// All packages in the lockfile.
    pub nodes: Vec<LockNode>,
    /// Human-readable parsing warnings.
    pub warnings: Vec<String>,
}

impl LockGraph {
    /// Create an empty lock graph.
    pub fn new(ecosystem: Ecosystem, source_file: PathBuf) -> Self {
        Self {
            ecosystem,
            source_file,
            nodes: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// Add a node and return its index.
    pub fn push(&mut self, node: LockNode) -> usize {
        self.nodes.push(node);
        self.nodes.len() - 1
    }

    /// Find all nodes matching a normalized name.
    pub fn find_by_name(&self, normalized_name: &str) -> Vec<usize> {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| node.normalized_name == normalized_name)
            .map(|(index, _)| index)
            .collect()
    }

    /// Find a node by name and exact version.
    pub fn find_by_name_version(&self, normalized_name: &str, version: &str) -> Option<usize> {
        self.nodes
            .iter()
            .position(|node| node.normalized_name == normalized_name && node.version == version)
    }

    /// Choose the most likely node for a direct dependency.
    pub fn find_root(&self, spec: &DependencySpec) -> Option<usize> {
        if let Some(version) = &spec.locked_version {
            if let Some(index) = self.find_by_name_version(&spec.normalized_name, version) {
                return Some(index);
            }
        }
        let candidates = self.find_by_name(&spec.normalized_name);
        if candidates.len() == 1 {
            return candidates.first().copied();
        }
        candidates
            .iter()
            .copied()
            .find(|index| self.nodes[*index].top_level)
            .or_else(|| candidates.first().copied())
    }

    /// Build a map of names that occur exactly once (used for fallback resolution).
    pub fn unique_versions(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        let mut ambiguous = BTreeSet::new();
        for node in &self.nodes {
            if map
                .insert(node.normalized_name.clone(), node.version.clone())
                .is_some()
            {
                ambiguous.insert(node.normalized_name.clone());
            }
        }
        for name in ambiguous {
            map.remove(&name);
        }
        map
    }
}

/// A project parsed from one ecosystem's manifests and lockfiles.
#[derive(Debug, Clone)]
pub struct ParsedProject {
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Project name from the manifest, when available.
    pub project_name: Option<String>,
    /// Direct dependencies.
    pub direct: Vec<DependencySpec>,
    /// Lockfile graph, when a supported lockfile exists.
    pub lock: Option<LockGraph>,
    /// Exact versions from pins or version-only lockfiles.
    pub version_overrides: BTreeMap<String, String>,
    /// Manifest files that were read.
    pub files: Vec<PathBuf>,
    /// Lockfiles that were read.
    pub lockfiles: Vec<PathBuf>,
    /// Parser warnings.
    pub warnings: Vec<String>,
}

impl ParsedProject {
    /// Create an empty parsed project.
    pub fn new(ecosystem: Ecosystem) -> Self {
        Self {
            ecosystem,
            project_name: None,
            direct: Vec::new(),
            lock: None,
            version_overrides: BTreeMap::new(),
            files: Vec::new(),
            lockfiles: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

/// A dependency that could not be resolved.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnresolvedDependency {
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Package name.
    pub name: String,
    /// Requirement text.
    pub requirement: Option<String>,
    /// Parent package, if any.
    pub parent: Option<String>,
    /// Why resolution failed.
    pub reason: String,
    /// Source file involved.
    pub source_file: Option<String>,
}

/// A registry / OSV API error recorded during a scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiErrorRecord {
    /// Operation name, e.g. `pypi.metadata`.
    pub operation: String,
    /// Package or URL target.
    pub target: String,
    /// Error message.
    pub message: String,
}

/// Whether a multi-version installation is expected for the ecosystem.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictAssessment {
    /// Multiple versions are an expected part of the ecosystem's layout.
    Expected,
    /// Multiple versions may be problematic and warrant investigation.
    #[default]
    PotentiallyProblematic,
    /// There is not enough information to judge the layout.
    Unknown,
}

impl ConflictAssessment {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Expected => "expected",
            Self::PotentiallyProblematic => "potentially_problematic",
            Self::Unknown => "unknown",
        }
    }
}

/// One edge that references a conflicting package version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictReference {
    /// Parent package label (`name@version`).
    pub parent: String,
    /// Requirement text declared by the parent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement: Option<String>,
    /// Resolved version of the child package.
    pub version: String,
    /// Install location supplied by the lockfile, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_path: Option<String>,
    /// Version of the parent package, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_version: Option<String>,
}

/// Multiple versions of one package detected in the graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionConflict {
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Normalized package name.
    pub name: String,
    /// Distinct versions found.
    pub versions: Vec<String>,
    /// Parent package keys that reference the package.
    pub referenced_by: Vec<String>,
    /// Required version ranges collected from incoming edges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requirements: Vec<String>,
    /// Complete dependency paths to each conflicting version (up to a bound).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<Vec<String>>,
    /// Detailed incoming references.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<ConflictReference>,
    /// Whether this layout is expected or potentially problematic.
    #[serde(default)]
    pub assessment: ConflictAssessment,
}
