//! Package registry clients and provider abstraction.

pub mod cache;
pub mod http;
pub mod npm;
pub mod pypi;

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;

use crate::core::package::Ecosystem;
use cache::Cache;
use http::HttpClient;

/// Normalized package metadata returned by a registry.
#[derive(Debug, Clone, Default)]
pub struct RegistryPackage {
    /// Package name as reported by the registry.
    pub name: String,
    /// Exact version.
    pub version: String,
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Python `Requires-Dist` entries.
    pub requires_dist: Vec<String>,
    /// Python `Requires-Python`.
    pub requires_python: Option<String>,
    /// npm runtime dependencies.
    pub dependencies: BTreeMap<String, String>,
    /// npm dev dependencies (root manifest only, normally unused here).
    pub dev_dependencies: BTreeMap<String, String>,
    /// npm optional dependencies.
    pub optional_dependencies: BTreeMap<String, String>,
    /// npm peer dependencies.
    pub peer_dependencies: BTreeMap<String, String>,
    /// npm peer dependency metadata: name -> optional flag.
    pub peer_dependencies_meta: BTreeMap<String, bool>,
    /// npm engines declaration.
    pub engines: Option<String>,
    /// npm deprecation message.
    pub deprecated: Option<String>,
    /// License label.
    pub license: Option<String>,
    /// Integrity metadata.
    pub integrity: Option<String>,
    /// Short summary.
    pub summary: Option<String>,
    /// Homepage URL.
    pub homepage: Option<String>,
    /// Repository URL.
    pub repository: Option<String>,
    /// Additional project URLs.
    pub project_urls: BTreeMap<String, String>,
}

/// Registry/provider failure.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ProviderError {
    /// Offline mode and no cached data.
    #[error("offline cache miss: {0}")]
    OfflineCacheMiss(String),
    /// The package or version does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// A version or requirement could not be parsed.
    #[error("invalid version or requirement: {0}")]
    Invalid(String),
    /// Network failure after retries.
    #[error("network failure: {0}")]
    Network(String),
    /// Unexpected registry response.
    #[error("registry failure: {0}")]
    Registry(String),
}

impl ProviderError {
    /// Stable error kind label for reports.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::OfflineCacheMiss(_) => "offline_cache_miss",
            Self::NotFound(_) => "not_found",
            Self::Invalid(_) => "invalid_requirement",
            Self::Network(_) => "network",
            Self::Registry(_) => "registry",
        }
    }
}

/// Ecosystem-aware registry interface, mockable for deterministic tests.
#[async_trait]
pub trait PackageProvider: Send + Sync {
    /// Resolve a requirement (or locked version) to an exact version.
    ///
    /// `Ok(None)` means the registry responded but no version satisfied the
    /// requirement. `Err` means the lookup itself failed.
    async fn resolve_version(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        requirement: Option<&str>,
        locked_version: Option<&str>,
    ) -> Result<Option<String>, ProviderError>;

    /// Fetch metadata for one exact package version.
    async fn package(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        version: &str,
    ) -> Result<RegistryPackage, ProviderError>;

    /// List all published versions. Providers without index support return an
    /// error so callers can report the check as not performed.
    async fn versions(
        &self,
        _ecosystem: Ecosystem,
        _name: &str,
    ) -> Result<Vec<String>, ProviderError> {
        Err(ProviderError::Invalid(
            "this package provider does not expose version listings".to_string(),
        ))
    }
}

/// Combined PyPI and npm registry provider.
pub struct Registry {
    pypi: pypi::PypiClient,
    npm: npm::NpmClient,
}

impl Registry {
    /// Build a registry provider.
    pub fn new(
        http: Arc<dyn HttpClient>,
        cache: Arc<Cache>,
        pypi_base: String,
        npm_base: String,
        retries: usize,
    ) -> Result<Self, ProviderError> {
        Ok(Self {
            pypi: pypi::PypiClient::new(http.clone(), cache.clone(), pypi_base, retries)?,
            npm: npm::NpmClient::new(http, cache, npm_base, retries)?,
        })
    }
}

#[async_trait]
impl PackageProvider for Registry {
    async fn resolve_version(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        requirement: Option<&str>,
        locked_version: Option<&str>,
    ) -> Result<Option<String>, ProviderError> {
        match ecosystem {
            Ecosystem::PyPI => {
                self.pypi
                    .resolve_version(name, requirement, locked_version)
                    .await
            }
            Ecosystem::Npm => {
                self.npm
                    .resolve_version(name, requirement, locked_version)
                    .await
            }
            Ecosystem::Project => Err(ProviderError::Invalid(
                "project root has no registry package".to_string(),
            )),
        }
    }

    async fn package(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        version: &str,
    ) -> Result<RegistryPackage, ProviderError> {
        match ecosystem {
            Ecosystem::PyPI => self.pypi.package(name, version).await,
            Ecosystem::Npm => self.npm.package(name, version).await,
            Ecosystem::Project => Err(ProviderError::Invalid(
                "project root has no registry package".to_string(),
            )),
        }
    }

    async fn versions(
        &self,
        ecosystem: Ecosystem,
        name: &str,
    ) -> Result<Vec<String>, ProviderError> {
        match ecosystem {
            Ecosystem::PyPI => self.pypi.versions(name).await,
            Ecosystem::Npm => self.npm.versions(name).await,
            Ecosystem::Project => Err(ProviderError::Invalid(
                "project root has no registry package".to_string(),
            )),
        }
    }
}

/// Extract an exact version from a simple `==x` / `===x` Python requirement.
pub fn exact_python_version(requirement: &str) -> Option<String> {
    let trimmed = requirement.trim();
    let rest = trimmed
        .strip_prefix("===")
        .or_else(|| trimmed.strip_prefix("=="))?
        .trim();
    if rest.is_empty() || rest.contains('*') || rest.contains(',') || rest.contains(';') {
        return None;
    }
    rest.parse::<pep440_rs::Version>()
        .ok()
        .map(|v| v.to_string())
}

/// Extract an exact version from a simple npm requirement such as `1.2.3`.
pub fn exact_npm_version(requirement: &str) -> Option<String> {
    let trimmed = requirement.trim().trim_start_matches('=').trim();
    if trimmed.is_empty()
        || trimmed.contains('^')
        || trimmed.contains('~')
        || trimmed.contains('*')
        || trimmed.contains('x')
        || trimmed.contains('X')
        || trimmed.contains(' ')
        || trimmed.contains('|')
        || trimmed.contains('<')
        || trimmed.contains('>')
    {
        return None;
    }
    semver::Version::parse(trimmed.trim_start_matches('v'))
        .ok()
        .map(|v| v.to_string())
}

/// Validate a version string for an ecosystem.
pub fn validate_version(ecosystem: Ecosystem, version: &str) -> bool {
    match ecosystem {
        Ecosystem::PyPI => version.parse::<pep440_rs::Version>().is_ok(),
        Ecosystem::Npm => semver::Version::parse(version.trim_start_matches('v')).is_ok(),
        Ecosystem::Project => false,
    }
}

/// Check whether a concrete version satisfies a raw requirement.
pub fn version_satisfies(ecosystem: Ecosystem, version: &str, requirement: &str) -> bool {
    match ecosystem {
        Ecosystem::PyPI => {
            let Ok(version) = version.parse::<pep440_rs::Version>() else {
                return false;
            };
            let Ok(specifiers) = requirement.parse::<pep440_rs::VersionSpecifiers>() else {
                return false;
            };
            specifiers.contains(&version)
        }
        Ecosystem::Npm => npm::version_satisfies(version, requirement),
        Ecosystem::Project => false,
    }
}

/// Standard maximum response sizes.
pub const PYPI_INDEX_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Maximum size of a PyPI version metadata document.
pub const PYPI_PACKAGE_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Maximum size of an npm packument.
pub const NPM_MAX_BYTES: usize = 64 * 1024 * 1024;
/// Maximum size of an OSV query response.
pub const OSV_MAX_BYTES: usize = 8 * 1024 * 1024;
