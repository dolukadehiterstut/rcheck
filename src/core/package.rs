//! Core package, ecosystem and severity models.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Ecosystem of a package.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    /// Python Package Index.
    #[default]
    #[serde(rename = "pypi")]
    PyPI,
    /// npm registry.
    #[serde(rename = "npm")]
    Npm,
    /// Synthetic project root (not a real package).
    Project,
}

impl Ecosystem {
    /// Stable lower-case identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PyPI => "pypi",
            Self::Npm => "npm",
            Self::Project => "project",
        }
    }

    /// Ecosystem name used by the OSV API.
    pub fn osv_name(self) -> Option<&'static str> {
        match self {
            Self::PyPI => Some("PyPI"),
            Self::Npm => Some("npm"),
            Self::Project => None,
        }
    }

    /// Package URL type.
    pub fn purl_type(self) -> Option<&'static str> {
        match self {
            Self::PyPI => Some("pypi"),
            Self::Npm => Some("npm"),
            Self::Project => None,
        }
    }

    /// Human friendly display name.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::PyPI => "Python (PyPI)",
            Self::Npm => "JavaScript (npm)",
            Self::Project => "Project",
        }
    }

    /// Parse a CLI ecosystem selector.
    pub fn parse_selector(value: &str) -> Option<EcosystemSelection> {
        match value.to_ascii_lowercase().as_str() {
            "auto" | "detect" => Some(EcosystemSelection::Auto),
            "python" | "pypi" | "py" => Some(EcosystemSelection::Python),
            "npm" | "javascript" | "js" | "node" => Some(EcosystemSelection::Npm),
            "all" => Some(EcosystemSelection::All),
            _ => None,
        }
    }
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ecosystem selector used by the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcosystemSelection {
    /// Detect everything.
    Auto,
    /// Python only.
    Python,
    /// npm only.
    Npm,
    /// All supported ecosystems.
    All,
}

impl EcosystemSelection {
    /// Whether the given ecosystem is selected.
    pub fn includes(self, ecosystem: Ecosystem) -> bool {
        match self {
            Self::Auto | Self::All => true,
            Self::Python => ecosystem == Ecosystem::PyPI,
            Self::Npm => ecosystem == Ecosystem::Npm,
        }
    }

    /// Human readable label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Python => "python",
            Self::Npm => "npm",
            Self::All => "all",
        }
    }
}

/// How a dependency is used by its parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyType {
    /// Runtime dependency.
    Runtime,
    /// Development-only dependency.
    Development,
    /// Optional dependency.
    Optional,
    /// Peer dependency (not necessarily installed).
    Peer,
    /// Build-time dependency.
    Build,
}

impl DependencyType {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Runtime => "runtime",
            Self::Development => "development",
            Self::Optional => "optional",
            Self::Peer => "peer",
            Self::Build => "build",
        }
    }
}

impl fmt::Display for DependencyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a dependency is classified in the resolved graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyClassification {
    /// Declared directly by the project.
    Direct,
    /// Reached through at least one other package.
    Transitive,
    /// Development-only dependency.
    Development,
    /// Optional dependency.
    Optional,
    /// Peer dependency (not necessarily installed).
    Peer,
    /// Gated by a marker or condition.
    Conditional,
    /// Gated by an operating system, architecture or platform marker.
    PlatformSpecific,
    /// No exact package identity could be established.
    Unresolved,
}

impl DependencyClassification {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Transitive => "transitive",
            Self::Development => "development",
            Self::Optional => "optional",
            Self::Peer => "peer",
            Self::Conditional => "conditional",
            Self::PlatformSpecific => "platform_specific",
            Self::Unresolved => "unresolved",
        }
    }
}

/// Provenance of a resolved version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionSource {
    /// Exact version came from a lockfile entry.
    Lockfile,
    /// Version was selected from registry metadata.
    Registry,
    /// Version is conditional on a marker and was not fully evaluated.
    Conditional,
    /// Provenance is unknown (legacy or synthesized records).
    #[default]
    Unknown,
}

impl ResolutionSource {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lockfile => "lockfile",
            Self::Registry => "registry",
            Self::Conditional => "conditional",
            Self::Unknown => "unknown",
        }
    }
}

/// Human-readable resolution detail exposed in reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionDetail {
    /// Exact version and metadata are available.
    #[default]
    FullyResolved,
    /// A version is known but some information is missing.
    PartiallyResolved,
    /// Exact version came from a lockfile.
    LockfileResolved,
    /// Version came from registry metadata.
    RegistryResolved,
    /// Inclusion depends on a marker or condition.
    Conditional,
    /// No version could be determined.
    Unresolved,
    /// Resolution was attempted and failed.
    ResolutionFailed,
}

impl ResolutionDetail {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FullyResolved => "fully_resolved",
            Self::PartiallyResolved => "partially_resolved",
            Self::LockfileResolved => "lockfile_resolved",
            Self::RegistryResolved => "registry_resolved",
            Self::Conditional => "conditional",
            Self::Unresolved => "unresolved",
            Self::ResolutionFailed => "resolution_failed",
        }
    }

    /// Derive a detail from the underlying status and provenance.
    pub fn derive(status: ResolutionStatus, source: ResolutionSource, partial: bool) -> Self {
        match status {
            ResolutionStatus::Unresolved => Self::Unresolved,
            ResolutionStatus::MetadataFailed | ResolutionStatus::VersionConflict => {
                Self::ResolutionFailed
            }
            ResolutionStatus::Resolved if partial => Self::PartiallyResolved,
            ResolutionStatus::Resolved => match source {
                ResolutionSource::Lockfile => Self::LockfileResolved,
                ResolutionSource::Registry => Self::RegistryResolved,
                ResolutionSource::Conditional => Self::Conditional,
                ResolutionSource::Unknown => Self::FullyResolved,
            },
        }
    }
}

/// Resolution state of a package node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionStatus {
    /// Exact version known and metadata resolved.
    Resolved,
    /// No version could be resolved.
    Unresolved,
    /// Multiple incompatible versions of the package are present in the graph.
    VersionConflict,
    /// Version known, but registry metadata could not be retrieved.
    MetadataFailed,
}

impl ResolutionStatus {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::Unresolved => "unresolved",
            Self::VersionConflict => "version_conflict",
            Self::MetadataFailed => "metadata_failed",
        }
    }
}

/// Result of checking a package against OSV.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VulnerabilityCheckStatus {
    /// At least one confirmed vulnerability matched.
    Vulnerable,
    /// The check completed and no known vulnerabilities matched.
    Clean,
    /// The check did not run (unresolved version, offline cache miss, disabled, ...).
    NotChecked,
    /// The check was attempted but failed.
    CheckFailed,
    /// Data was returned but version matching could not be completed confidently.
    Uncertain,
}

impl VulnerabilityCheckStatus {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vulnerable => "vulnerable",
            Self::Clean => "clean",
            Self::NotChecked => "not_checked",
            Self::CheckFailed => "check_failed",
            Self::Uncertain => "uncertain",
        }
    }
}

/// Qualitative severity, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Severity was not provided by the advisory source.
    Unknown,
    /// No impact.
    None,
    /// Low severity.
    Low,
    /// Medium severity.
    Medium,
    /// High severity.
    High,
    /// Critical severity.
    Critical,
}

impl Severity {
    /// Upper-case label used in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::None => "NONE",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    /// Parse a severity label from OSV / GHSA data.
    pub fn parse_label(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" | "negligible" => Self::None,
            "low" | "informational" => Self::Low,
            "medium" | "moderate" => Self::Medium,
            "high" | "important" => Self::High,
            "critical" => Self::Critical,
            _ => Self::Unknown,
        }
    }

    /// Convert a CVSS qualitative rating.
    pub fn from_cvss(value: cvss::Severity) -> Self {
        match value {
            cvss::Severity::None => Self::None,
            cvss::Severity::Low => Self::Low,
            cvss::Severity::Medium => Self::Medium,
            cvss::Severity::High => Self::High,
            cvss::Severity::Critical => Self::Critical,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "unknown" => Ok(Self::Unknown),
            "none" => Ok(Self::None),
            "low" => Ok(Self::Low),
            "medium" | "moderate" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(format!("unknown severity '{s}'")),
        }
    }
}

/// Summary metadata attached to a resolved package.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PackageMetadata {
    /// Short description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// License expression or label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// Homepage URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// Source repository URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    /// Python `Requires-Python`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires_python: Option<String>,
    /// npm engines declaration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engines: Option<String>,
    /// npm deprecation message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<String>,
    /// Additional project URLs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub project_urls: BTreeMap<String, String>,
}

/// A node in the dependency graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageNode {
    /// Display name as reported by the ecosystem.
    pub name: String,
    /// Exact resolved version, when known.
    pub version: Option<String>,
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Package URL, when a version is known.
    pub purl: Option<String>,
    /// Whether this package is directly declared by the project.
    pub direct: bool,
    /// Dependency type of the edge that first introduced this node.
    pub dependency_type: DependencyType,
    /// Resolution state.
    pub resolution_status: ResolutionStatus,
    /// PEP 503 / npm normalized name.
    pub normalized_name: String,
    /// Requirement that led to this node (raw text).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requirement: Option<String>,
    /// Requested extras (Python).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extras: Vec<String>,
    /// Lockfile integrity metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity: Option<String>,
    /// Manifest or lockfile that introduced the node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    /// Reason an unresolved node could not be resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unresolved_reason: Option<String>,
    /// Package metadata summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<PackageMetadata>,
    /// Vulnerability check state.
    pub vulnerability_status: VulnerabilityCheckStatus,
    /// Reason for a failed or skipped vulnerability check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vulnerability_note: Option<String>,
    /// Findings attached to this node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vulnerabilities: Vec<crate::vulnerability::models::VulnerabilityFinding>,
    /// Dependency classifications (a package can have more than one).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classifications: Vec<DependencyClassification>,
    /// Marker or condition that gates this dependency, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
    /// Install location from a lockfile, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_path: Option<String>,
    /// Provenance of the resolved version.
    #[serde(default)]
    pub resolution_source: ResolutionSource,
    /// Detailed, human-readable resolution state.
    #[serde(default)]
    pub resolution_detail: ResolutionDetail,
}

impl PackageNode {
    /// Create a node with common defaults.
    pub fn new(
        name: impl Into<String>,
        version: Option<String>,
        ecosystem: Ecosystem,
        dependency_type: DependencyType,
        resolution_status: ResolutionStatus,
    ) -> Self {
        let name = name.into();
        let normalized_name = normalize_name(ecosystem, &name);
        let purl = version
            .as_deref()
            .and_then(|v| package_url(ecosystem, &normalized_name, v));
        Self {
            name,
            version,
            ecosystem,
            purl,
            direct: false,
            dependency_type,
            resolution_status,
            normalized_name,
            requirement: None,
            extras: Vec::new(),
            integrity: None,
            source_file: None,
            unresolved_reason: None,
            metadata: None,
            vulnerability_status: VulnerabilityCheckStatus::NotChecked,
            vulnerability_note: None,
            vulnerabilities: Vec::new(),
            classifications: Vec::new(),
            marker: None,
            install_path: None,
            resolution_source: ResolutionSource::Unknown,
            resolution_detail: ResolutionDetail::FullyResolved,
        }
    }

    /// Whether the node has a concrete version.
    pub fn has_version(&self) -> bool {
        self.version.is_some()
    }

    /// Recompute dependency classifications from the node's recorded facts.
    pub fn recompute_classifications(&mut self) {
        let mut classes = Vec::new();
        if self.resolution_status == ResolutionStatus::Unresolved || self.version.is_none() {
            classes.push(DependencyClassification::Unresolved);
        } else if self.direct {
            classes.push(DependencyClassification::Direct);
        } else {
            classes.push(DependencyClassification::Transitive);
        }
        match self.dependency_type {
            DependencyType::Development => classes.push(DependencyClassification::Development),
            DependencyType::Optional => classes.push(DependencyClassification::Optional),
            DependencyType::Peer => classes.push(DependencyClassification::Peer),
            DependencyType::Build | DependencyType::Runtime => {}
        }
        if let Some(marker) = &self.marker {
            if !marker.trim().is_empty() {
                classes.push(DependencyClassification::Conditional);
            }
            let lower = marker.to_ascii_lowercase();
            if [
                "sys_platform",
                "platform_system",
                "platform_machine",
                "os_name",
                "arch",
                "process.platform",
            ]
            .iter()
            .any(|key| lower.contains(key))
            {
                classes.push(DependencyClassification::PlatformSpecific);
            }
        }
        self.classifications = classes;
    }

    /// Refresh the human-readable resolution detail from recorded facts.
    pub fn refresh_resolution_detail(&mut self, partial: bool) {
        self.resolution_detail =
            ResolutionDetail::derive(self.resolution_status, self.resolution_source, partial);
    }

    /// Build a stable package key.
    pub fn key(&self) -> PackageKey {
        PackageKey {
            ecosystem: self.ecosystem,
            normalized_name: self.normalized_name.clone(),
            version: self.version.clone(),
        }
    }
}

/// Identity of a package within a graph.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PackageKey {
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Normalized package name.
    pub normalized_name: String,
    /// Exact version, or `None` when unresolved.
    pub version: Option<String>,
}

impl PackageKey {
    /// Stable string form used in JSON reports.
    pub fn id(&self) -> String {
        match &self.version {
            Some(version) => format!("{}:{}@{}", self.ecosystem, self.normalized_name, version),
            None => format!("{}:{}@unresolved", self.ecosystem, self.normalized_name),
        }
    }
}

impl fmt::Display for PackageKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.id())
    }
}

/// Normalize a package name according to ecosystem rules.
pub fn normalize_name(ecosystem: Ecosystem, name: &str) -> String {
    match ecosystem {
        Ecosystem::PyPI => normalize_python_name(name),
        Ecosystem::Npm => name.trim().to_ascii_lowercase(),
        Ecosystem::Project => name.trim().to_string(),
    }
}

/// PEP 503 name normalization.
pub fn normalize_python_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = false;
    for ch in name.trim().chars() {
        if ch == '-' || ch == '_' || ch == '.' {
            if !last_dash {
                out.push('-');
                last_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        }
    }
    out.trim_matches('-').to_string()
}

/// Build a package URL (purl) for a resolved package.
pub fn package_url(ecosystem: Ecosystem, normalized_name: &str, version: &str) -> Option<String> {
    let purl_type = ecosystem.purl_type()?;
    let encoded =
        percent_encoding::utf8_percent_encode(normalized_name, percent_encoding::NON_ALPHANUMERIC)
            .to_string();
    Some(format!("pkg:{purl_type}/{encoded}@{version}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_python_names() {
        assert_eq!(normalize_python_name("BeautifulSoup4"), "beautifulsoup4");
        assert_eq!(normalize_python_name("zope.interface"), "zope-interface");
        assert_eq!(normalize_python_name("A__B..C"), "a-b-c");
    }

    #[test]
    fn normalizes_npm_names() {
        assert_eq!(normalize_name(Ecosystem::Npm, "React"), "react");
        assert_eq!(normalize_name(Ecosystem::Npm, "@Types/Node"), "@types/node");
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Unknown < Severity::Low);
        assert_eq!(Severity::parse_label("MODERATE"), Severity::Medium);
    }

    #[test]
    fn purl_encoding() {
        assert_eq!(
            package_url(Ecosystem::PyPI, "requests", "2.31.0").as_deref(),
            Some("pkg:pypi/requests@2.31.0")
        );
        assert!(package_url(Ecosystem::Npm, "@scope/pkg", "1.0.0")
            .unwrap()
            .contains("%40scope"));
    }
}
