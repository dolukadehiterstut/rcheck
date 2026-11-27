//! Ecosystem-specific manifest, lockfile and metadata handling.

pub mod npm;
pub mod python;

use crate::core::package::DependencyType;

/// A dependency extracted from registry metadata.
#[derive(Debug, Clone)]
pub struct ExtractedDependency {
    /// Package name.
    pub name: String,
    /// Version requirement.
    pub requirement: Option<String>,
    /// Requested extras.
    pub extras: Vec<String>,
    /// Dependency type.
    pub dependency_type: DependencyType,
    /// Environment marker / condition text, for reporting.
    pub marker: Option<String>,
    /// Direct URL dependency, which cannot be resolved from the registry.
    pub url: Option<String>,
}
