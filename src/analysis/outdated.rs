//! Read-only outdated dependency analysis.
//!
//! Version classification is deliberately conservative: SemVer projects use
//! major/minor/patch semantics, while PEP 440 releases use a documented
//! release-segment heuristic. A satisfying range never proves that an update
//! is safe.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use futures::stream::{self, StreamExt};
use semver::Version as SemVer;
use serde::{Deserialize, Serialize};

use crate::core::package::Ecosystem;
use crate::registry::{version_satisfies, PackageProvider};

/// Kind of version change between the installed version and the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateKind {
    /// Already at the newest stable version.
    UpToDate,
    /// Backwards-compatible patch change (or PEP 440 patch segment).
    Patch,
    /// Minor change; may introduce features but is not assumed safe.
    Minor,
    /// Major change; breaking changes are possible.
    Major,
    /// Candidate is a prerelease.
    Prerelease,
    /// Version semantics could not be compared.
    Unknown,
}

impl UpdateKind {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UpToDate => "up_to_date",
            Self::Patch => "patch",
            Self::Minor => "minor",
            Self::Major => "major",
            Self::Prerelease => "prerelease",
            Self::Unknown => "unknown",
        }
    }
}

/// One outdated package result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutdatedPackage {
    /// Package name as resolved in the graph.
    pub name: String,
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Currently installed version.
    pub current: String,
    /// Declared requirement, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement: Option<String>,
    /// Newest stable version reported by the registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_stable: Option<String>,
    /// Newest version satisfying the declared requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_compatible: Option<String>,
    /// Newest prerelease version reported by the registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_prerelease: Option<String>,
    /// Update kind relative to the newest stable version.
    pub update: UpdateKind,
    /// Whether the update crosses a major version boundary.
    pub breaking_change_possible: bool,
    /// Explanation for unclear or unavailable data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A package that could not be checked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UncheckedOutdatedPackage {
    /// Package name.
    pub name: String,
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Currently installed version.
    pub current: String,
    /// Why the check could not be completed.
    pub reason: String,
}

/// Complete outdated report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutdatedReport {
    /// Schema version for this payload.
    pub schema_version: &'static str,
    /// Report generation time.
    pub generated_at: DateTime<Utc>,
    /// Packages with version information.
    pub packages: Vec<OutdatedPackage>,
    /// Packages whose version information was unavailable.
    pub unchecked: Vec<UncheckedOutdatedPackage>,
}

impl Default for OutdatedReport {
    fn default() -> Self {
        Self {
            schema_version: "1.0",
            generated_at: Utc::now(),
            packages: Vec::new(),
            unchecked: Vec::new(),
        }
    }
}

/// A package identity used as input to the outdated analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutdatedInput {
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Package name.
    pub name: String,
    /// Installed version.
    pub version: String,
    /// Declared requirement.
    pub requirement: Option<String>,
}

/// Compare two versions and describe the change.
///
/// For npm, SemVer rules apply. For PyPI, the first three numeric release
/// segments are treated as major/minor/patch; epoch changes and prerelease
/// status are handled explicitly. This is a heuristic, not a safety claim.
pub fn classify_update(ecosystem: Ecosystem, current: &str, candidate: &str) -> UpdateKind {
    if normalize(current) == normalize(candidate) {
        return UpdateKind::UpToDate;
    }
    if is_prerelease(ecosystem, candidate) {
        return UpdateKind::Prerelease;
    }
    match ecosystem {
        Ecosystem::Npm => {
            let (Ok(left), Ok(right)) = (
                SemVer::parse(normalize(current)),
                SemVer::parse(normalize(candidate)),
            ) else {
                return UpdateKind::Unknown;
            };
            if left.major != right.major {
                UpdateKind::Major
            } else if left.minor != right.minor {
                UpdateKind::Minor
            } else if left.patch != right.patch {
                UpdateKind::Patch
            } else {
                UpdateKind::Unknown
            }
        }
        Ecosystem::PyPI => {
            let (Ok(left), Ok(right)) = (
                pep440_rs::Version::from_str(normalize(current)),
                pep440_rs::Version::from_str(normalize(candidate)),
            ) else {
                return UpdateKind::Unknown;
            };
            if left.epoch() != right.epoch() {
                return UpdateKind::Major;
            }
            let left_release = left.release();
            let right_release = right.release();
            match left_release.len().cmp(&right_release.len()) {
                Ordering::Greater => return UpdateKind::Major,
                Ordering::Less => return UpdateKind::Minor,
                Ordering::Equal => {}
            }
            for (index, (before, after)) in left_release.iter().zip(right_release).enumerate() {
                if before != after {
                    return match index {
                        0 => UpdateKind::Major,
                        1 => UpdateKind::Minor,
                        _ => UpdateKind::Patch,
                    };
                }
            }
            UpdateKind::Unknown
        }
        Ecosystem::Project => UpdateKind::Unknown,
    }
}

fn normalize(version: &str) -> &str {
    version.trim().trim_start_matches('v')
}

fn is_prerelease(ecosystem: Ecosystem, version: &str) -> bool {
    match ecosystem {
        Ecosystem::Npm => SemVer::parse(normalize(version))
            .map(|version| !version.pre.is_empty())
            .unwrap_or(false),
        Ecosystem::PyPI => pep440_rs::Version::from_str(normalize(version))
            .map(|version| version.any_prerelease())
            .unwrap_or(false),
        Ecosystem::Project => false,
    }
}

fn is_stable(ecosystem: Ecosystem, version: &str) -> bool {
    !is_prerelease(ecosystem, version)
}

fn max_version(ecosystem: Ecosystem, versions: &[String]) -> Option<String> {
    match ecosystem {
        Ecosystem::Npm => versions
            .iter()
            .filter_map(|version| SemVer::parse(normalize(version)).ok().map(|v| (v, version)))
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, raw)| raw.clone()),
        Ecosystem::PyPI => versions
            .iter()
            .filter_map(|version| {
                pep440_rs::Version::from_str(normalize(version))
                    .ok()
                    .map(|v| (v, version))
            })
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, raw)| raw.clone()),
        Ecosystem::Project => None,
    }
}

/// Analyze installed packages against registry version listings.
///
/// Registry failures are reported in `unchecked`; they are never interpreted
/// as "up to date". The function is fully injectable and performs no I/O
/// outside the provided provider.
pub async fn analyze_outdated(
    inputs: Vec<OutdatedInput>,
    provider: &dyn PackageProvider,
    concurrency: usize,
) -> OutdatedReport {
    let mut report = OutdatedReport::default();
    let results = stream::iter(inputs)
        .map(|input| async move {
            let result = provider
                .versions(input.ecosystem, &input.name)
                .await
                .map(|versions| {
                    versions
                        .into_iter()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect::<Vec<_>>()
                });
            (input, result)
        })
        .buffer_unordered(concurrency.max(1))
        .collect::<Vec<_>>()
        .await;
    for (input, result) in results {
        let versions = match result {
            Ok(versions) => versions,
            Err(error) => {
                report.unchecked.push(UncheckedOutdatedPackage {
                    name: input.name,
                    ecosystem: input.ecosystem,
                    current: input.version,
                    reason: error.to_string(),
                });
                continue;
            }
        };
        if versions.is_empty() {
            report.unchecked.push(UncheckedOutdatedPackage {
                name: input.name,
                ecosystem: input.ecosystem,
                current: input.version,
                reason: "registry returned no versions".to_string(),
            });
            continue;
        }
        let stable = versions
            .iter()
            .filter(|version| is_stable(input.ecosystem, version))
            .cloned()
            .collect::<Vec<_>>();
        let stable_latest = max_version(input.ecosystem, &stable);
        let compatible = input
            .requirement
            .as_deref()
            .filter(|value| !value.trim().is_empty() && *value != "*" && *value != "latest");
        let latest_compatible = compatible.and_then(|requirement| {
            stable
                .iter()
                .filter(|version| version_satisfies(input.ecosystem, version, requirement))
                .cloned()
                .collect::<Vec<_>>()
                .pipe(|versions| max_version(input.ecosystem, &versions))
        });
        let prerelease_latest = max_version(
            input.ecosystem,
            &versions
                .iter()
                .filter(|version| is_prerelease(input.ecosystem, version))
                .cloned()
                .collect::<Vec<_>>(),
        );
        let update = stable_latest
            .as_deref()
            .map(|latest| classify_update(input.ecosystem, &input.version, latest))
            .unwrap_or(UpdateKind::Unknown);
        let breaking_change_possible = update == UpdateKind::Major;
        report.packages.push(OutdatedPackage {
            name: input.name,
            ecosystem: input.ecosystem,
            current: input.version,
            requirement: input.requirement,
            latest_stable: stable_latest,
            latest_compatible,
            latest_prerelease: prerelease_latest,
            update,
            breaking_change_possible,
            note: Some(
                "version classification is informational and does not prove update safety"
                    .to_string(),
            ),
        });
    }
    report.packages.sort_by(|a, b| {
        a.ecosystem
            .cmp(&b.ecosystem)
            .then_with(|| a.name.cmp(&b.name))
    });
    report.unchecked.sort_by(|a, b| {
        a.ecosystem
            .cmp(&b.ecosystem)
            .then_with(|| a.name.cmp(&b.name))
    });
    report
}

trait Pipe: Sized {
    fn pipe<T>(self, f: impl FnOnce(Self) -> T) -> T {
        f(self)
    }
}

impl<T> Pipe for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{ProviderError, RegistryPackage};
    use async_trait::async_trait;
    use std::collections::BTreeMap;

    struct MockProvider {
        versions: BTreeMap<(Ecosystem, String), Vec<String>>,
        fail: BTreeSet<(Ecosystem, String)>,
    }

    #[async_trait]
    impl PackageProvider for MockProvider {
        async fn resolve_version(
            &self,
            _ecosystem: Ecosystem,
            _name: &str,
            _requirement: Option<&str>,
            _locked: Option<&str>,
        ) -> Result<Option<String>, ProviderError> {
            Ok(None)
        }
        async fn package(
            &self,
            _ecosystem: Ecosystem,
            _name: &str,
            _version: &str,
        ) -> Result<RegistryPackage, ProviderError> {
            Err(ProviderError::NotFound("not used".to_string()))
        }
        async fn versions(
            &self,
            ecosystem: Ecosystem,
            name: &str,
        ) -> Result<Vec<String>, ProviderError> {
            let key = (ecosystem, name.to_string());
            if self.fail.contains(&key) {
                return Err(ProviderError::Network("offline".to_string()));
            }
            Ok(self.versions.get(&key).cloned().unwrap_or_default())
        }
    }

    #[test]
    fn classifies_semver_changes() {
        assert_eq!(
            classify_update(Ecosystem::Npm, "1.2.3", "1.2.4"),
            UpdateKind::Patch
        );
        assert_eq!(
            classify_update(Ecosystem::Npm, "1.2.3", "1.3.0"),
            UpdateKind::Minor
        );
        assert_eq!(
            classify_update(Ecosystem::Npm, "1.2.3", "2.0.0"),
            UpdateKind::Major
        );
        assert_eq!(
            classify_update(Ecosystem::Npm, "1.2.3", "2.0.0-rc.1"),
            UpdateKind::Prerelease
        );
        assert_eq!(
            classify_update(Ecosystem::Npm, "1.2.3", "1.2.3"),
            UpdateKind::UpToDate
        );
    }

    #[test]
    fn classifies_pep440_changes() {
        assert_eq!(
            classify_update(Ecosystem::PyPI, "1.2.3", "1.2.4"),
            UpdateKind::Patch
        );
        assert_eq!(
            classify_update(Ecosystem::PyPI, "1.2", "1.3"),
            UpdateKind::Minor
        );
        assert_eq!(
            classify_update(Ecosystem::PyPI, "1.2.3", "2.0"),
            UpdateKind::Major
        );
    }

    #[tokio::test]
    async fn finds_latest_stable_and_compatible() {
        let mut versions = BTreeMap::new();
        versions.insert(
            (Ecosystem::Npm, "lib".to_string()),
            vec![
                "1.2.3".to_string(),
                "1.3.0".to_string(),
                "2.0.0".to_string(),
                "2.1.0-beta.1".to_string(),
            ],
        );
        let provider = MockProvider {
            versions,
            fail: BTreeSet::new(),
        };
        let report = analyze_outdated(
            vec![OutdatedInput {
                ecosystem: Ecosystem::Npm,
                name: "lib".to_string(),
                version: "1.2.3".to_string(),
                requirement: Some("^1.0.0".to_string()),
            }],
            &provider,
            2,
        )
        .await;
        assert_eq!(report.packages.len(), 1);
        let package = &report.packages[0];
        assert_eq!(package.latest_stable.as_deref(), Some("2.0.0"));
        assert_eq!(package.latest_compatible.as_deref(), Some("1.3.0"));
        assert_eq!(package.update, UpdateKind::Major);
        assert!(package.breaking_change_possible);
        assert_eq!(package.latest_prerelease.as_deref(), Some("2.1.0-beta.1"));
    }

    #[tokio::test]
    async fn registry_failure_is_unchecked_not_clean() {
        let provider = MockProvider {
            versions: BTreeMap::new(),
            fail: BTreeSet::from([(Ecosystem::PyPI, "lib".to_string())]),
        };
        let report = analyze_outdated(
            vec![OutdatedInput {
                ecosystem: Ecosystem::PyPI,
                name: "lib".to_string(),
                version: "1.0.0".to_string(),
                requirement: None,
            }],
            &provider,
            1,
        )
        .await;
        assert!(report.packages.is_empty());
        assert_eq!(report.unchecked.len(), 1);
    }
}
