//! npm registry client and npm SemVer range handling.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use regex::Regex;
use semver::{Version, VersionReq};
use serde_json::Value;

use crate::core::package::{normalize_name, Ecosystem};
use crate::registry::cache::Cache;
use crate::registry::http::{with_retry, HttpClient, HttpError};
use crate::registry::{exact_npm_version, ProviderError, RegistryPackage, NPM_MAX_BYTES};

/// Client for the official npm registry.
pub struct NpmClient {
    http: Arc<dyn HttpClient>,
    cache: Arc<Cache>,
    base: String,
    retries: usize,
}

impl NpmClient {
    /// Create a client. The base URL must use HTTPS.
    pub fn new(
        http: Arc<dyn HttpClient>,
        cache: Arc<Cache>,
        base: String,
        retries: usize,
    ) -> Result<Self, ProviderError> {
        let base = base.trim_end_matches('/').to_string();
        if !base.starts_with("https://") {
            return Err(ProviderError::Invalid(
                "npm registry base URL must use HTTPS".to_string(),
            ));
        }
        Ok(Self {
            http,
            cache,
            base,
            retries: retries.max(1),
        })
    }

    /// Resolve an npm requirement to an exact version.
    pub async fn resolve_version(
        &self,
        name: &str,
        requirement: Option<&str>,
        locked_version: Option<&str>,
    ) -> Result<Option<String>, ProviderError> {
        let normalized = normalize_name(Ecosystem::Npm, name);
        if let Some(locked) = locked_version {
            let version = Version::parse(locked.trim_start_matches('v')).map_err(|error| {
                ProviderError::Invalid(format!(
                    "lockfile version '{locked}' for {normalized} is not SemVer: {error}"
                ))
            })?;
            return Ok(Some(version.to_string()));
        }
        if let Some(requirement) = requirement {
            if let Some(exact) = exact_npm_version(requirement) {
                return Ok(Some(exact));
            }
        }
        let packument = self.fetch_packument(&normalized).await?;
        let versions = packument
            .get("versions")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                ProviderError::Registry(format!(
                    "npm response for {normalized} has no versions object"
                ))
            })?;
        let dist_tags = packument.get("dist-tags").and_then(Value::as_object);
        let requirement = requirement.map(str::trim).filter(|value| !value.is_empty());

        if requirement.is_none() || matches!(requirement, Some("*") | Some("latest")) {
            if let Some(latest) = dist_tags
                .and_then(|tags| tags.get("latest"))
                .and_then(Value::as_str)
            {
                if Version::parse(latest.trim_start_matches('v')).is_ok() {
                    return Ok(Some(latest.trim_start_matches('v').to_string()));
                }
            }
            return Ok(max_version(
                versions.keys().filter_map(|key| parse_version(key)),
            ));
        }
        let requirement = requirement.unwrap_or("*");
        if let Some(tag_version) = dist_tags
            .and_then(|tags| tags.get(requirement))
            .and_then(Value::as_str)
        {
            if Version::parse(tag_version.trim_start_matches('v')).is_ok() {
                return Ok(Some(tag_version.trim_start_matches('v').to_string()));
            }
        }
        let alternatives = normalize_npm_requirement(requirement)?;
        let parsed_requirements = alternatives
            .iter()
            .filter_map(|requirement| VersionReq::parse(requirement).ok())
            .collect::<Vec<_>>();
        if parsed_requirements.is_empty() {
            return Err(ProviderError::Invalid(format!(
                "unsupported npm range '{requirement}'"
            )));
        }
        let candidates = versions
            .keys()
            .filter_map(|key| parse_version(key))
            .filter(|version| {
                parsed_requirements
                    .iter()
                    .any(|requirement| requirement.matches(version))
            });
        Ok(max_version(candidates))
    }

    /// Fetch metadata for one exact version.
    pub async fn package(
        &self,
        name: &str,
        version: &str,
    ) -> Result<RegistryPackage, ProviderError> {
        let normalized = normalize_name(Ecosystem::Npm, name);
        let target = Version::parse(version.trim_start_matches('v')).map_err(|error| {
            ProviderError::Invalid(format!(
                "'{version}' is not a valid SemVer version: {error}"
            ))
        })?;
        let packument = self.fetch_packument(&normalized).await?;
        let versions = packument
            .get("versions")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                ProviderError::Registry(format!(
                    "npm response for {normalized} has no versions object"
                ))
            })?;
        let entry = versions
            .get(&target.to_string())
            .or_else(|| {
                versions.iter().find_map(|(key, value)| {
                    parse_version(key)
                        .filter(|parsed| parsed == &target)
                        .map(|_| value)
                })
            })
            .ok_or_else(|| {
                ProviderError::NotFound(format!("npm package {normalized}@{version} not found"))
            })?;
        let dependencies = string_map(entry.get("dependencies"));
        let dev_dependencies = string_map(entry.get("devDependencies"));
        let optional_dependencies = string_map(entry.get("optionalDependencies"));
        let peer_dependencies = string_map(entry.get("peerDependencies"));
        let peer_dependencies_meta = entry
            .get("peerDependenciesMeta")
            .and_then(Value::as_object)
            .map(|map| {
                map.iter()
                    .map(|(name, value)| {
                        (
                            name.clone(),
                            value
                                .get("optional")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                        )
                    })
                    .collect::<BTreeMap<_, _>>()
            })
            .unwrap_or_default();
        let engines = entry.get("engines").and_then(Value::as_object).map(|map| {
            map.iter()
                .filter_map(|(key, value)| value.as_str().map(|value| format!("{key} {value}")))
                .collect::<Vec<_>>()
                .join(", ")
        });
        let repository = entry.get("repository").and_then(|value| {
            value.as_str().map(ToString::to_string).or_else(|| {
                value
                    .get("url")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            })
        });
        let integrity = entry
            .get("dist")
            .and_then(|dist| dist.get("integrity"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| {
                entry
                    .get("dist")
                    .and_then(|dist| dist.get("shasum"))
                    .and_then(Value::as_str)
                    .map(|hash| format!("sha1:{hash}"))
            });
        Ok(RegistryPackage {
            name: entry
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&normalized)
                .to_string(),
            version: entry
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or(version)
                .to_string(),
            ecosystem: Ecosystem::Npm,
            requires_dist: Vec::new(),
            requires_python: None,
            dependencies,
            dev_dependencies,
            optional_dependencies,
            peer_dependencies,
            peer_dependencies_meta,
            engines,
            deprecated: entry
                .get("deprecated")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(ToString::to_string),
            license: entry.get("license").and_then(value_to_label),
            integrity,
            summary: entry
                .get("description")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(ToString::to_string),
            homepage: entry
                .get("homepage")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(ToString::to_string),
            repository,
            project_urls: entry
                .get("bugs")
                .and_then(|bugs| bugs.get("url"))
                .and_then(Value::as_str)
                .map(|url| BTreeMap::from([("Bugs".to_string(), url.to_string())]))
                .unwrap_or_default(),
        })
    }

    /// List all published versions from the cached packument.
    pub async fn versions(&self, name: &str) -> Result<Vec<String>, ProviderError> {
        let normalized = normalize_name(Ecosystem::Npm, name);
        let packument = self.fetch_packument(&normalized).await?;
        let Some(versions) = packument.get("versions").and_then(Value::as_object) else {
            return Err(ProviderError::Registry(format!(
                "npm response for {normalized} has no versions object"
            )));
        };
        Ok(versions
            .keys()
            .filter(|key| parse_version(key).is_some())
            .cloned()
            .collect())
    }

    async fn fetch_packument(&self, normalized_name: &str) -> Result<Value, ProviderError> {
        let encoded = utf8_percent_encode(normalized_name, NON_ALPHANUMERIC).to_string();
        let url = format!("{}/{encoded}", self.base);
        if let Some(value) = self.cache.get_json(
            "npm-package",
            normalized_name,
            self.cache.registry_ttl(),
            false,
        ) {
            return Ok(value);
        }
        if self.cache.offline() {
            return Err(ProviderError::OfflineCacheMiss(format!(
                "npm-package:{normalized_name}"
            )));
        }
        let http = self.http.clone();
        let url_owned = url.clone();
        let value = with_retry(self.retries, Duration::from_millis(250), || {
            let http = http.clone();
            let url = url_owned.clone();
            async move { http.get_json(&url, NPM_MAX_BYTES).await }
        })
        .await
        .map_err(map_http_error)?;
        if let Err(error) = self.cache.put_json("npm-package", normalized_name, &value) {
            tracing::warn!(%error, "failed to write npm cache entry");
        }
        Ok(value)
    }
}

/// Check whether a concrete npm version satisfies an npm range.
pub fn version_satisfies(version: &str, requirement: &str) -> bool {
    let Ok(version) = Version::parse(version.trim_start_matches('v')) else {
        return false;
    };
    let Ok(alternatives) = normalize_npm_requirement(requirement) else {
        return false;
    };
    alternatives.iter().any(|requirement| {
        VersionReq::parse(requirement)
            .map(|requirement| requirement.matches(&version))
            .unwrap_or(false)
    })
}

/// Normalize an npm range into one or more Rust `semver` requirements.
///
/// npm's bare versions are exact, while Rust's `semver` treats them as caret
/// ranges, so bare versions are rewritten explicitly.
pub fn normalize_npm_requirement(requirement: &str) -> Result<Vec<String>, ProviderError> {
    let requirement = requirement.trim();
    if requirement.is_empty() {
        return Ok(vec!["*".to_string()]);
    }
    let lower = requirement.to_ascii_lowercase();
    for unsupported in [
        "npm:",
        "file:",
        "link:",
        "workspace:",
        "portal:",
        "patch:",
        "catalog:",
        "git+",
        "git://",
        "github:",
        "http://",
        "https://",
    ] {
        if lower.starts_with(unsupported) {
            return Err(ProviderError::Invalid(format!(
                "non-registry npm dependency specifier '{requirement}' is not resolvable statically"
            )));
        }
    }
    let hyphen = Regex::new(r"^(\S+)\s+-\s+(\S+)$").expect("valid hyphen range regex");
    let comparator_space = Regex::new(r"([<>=^~]+)\s+").expect("valid comparator whitespace regex");
    let bare_exact =
        Regex::new(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$").expect("valid exact regex");
    let bare_minor = Regex::new(r"^(\d+)\.(\d+)$").expect("valid minor regex");
    let bare_major = Regex::new(r"^(\d+)$").expect("valid major regex");
    let wildcard_minor = Regex::new(r"^(\d+)\.x$").expect("valid wildcard minor regex");
    let wildcard_major = Regex::new(r"^x$").expect("valid wildcard major regex");

    let mut alternatives = Vec::new();
    for alternative in requirement.split("||") {
        let alternative = alternative.trim();
        if alternative.is_empty() {
            continue;
        }
        if wildcard_major.is_match(alternative) {
            alternatives.push("*".to_string());
            continue;
        }
        if let Some(captures) = hyphen.captures(alternative) {
            let start = captures.get(1).map(|m| m.as_str()).unwrap_or("0");
            let end = captures.get(2).map(|m| m.as_str()).unwrap_or("*");
            alternatives.push(format!(">={start}, <={end}"));
            continue;
        }
        // npm accepts both space-separated comparators and comma-separated
        // comparators. Normalize commas to whitespace before tokenizing so a
        // second pass never produces duplicated separators such as `,,`.
        let normalized = comparator_space
            .replace_all(alternative, "$1")
            .replace(',', " ");
        let normalized = normalized.trim().to_string();
        let tokens = normalized.split_whitespace().collect::<Vec<_>>();
        if tokens.len() > 1 && !alternative.starts_with('>') && !alternative.starts_with('<') {
            alternatives.push(tokens.join(", "));
            continue;
        }
        if let Some(captures) = bare_exact.captures(alternative) {
            alternatives.push(format!("={}", &captures[0]));
            continue;
        }
        if let Some(captures) = wildcard_minor.captures(alternative) {
            alternatives.push(format!("{}.x", &captures[1]));
            continue;
        }
        if let Some(captures) = bare_minor.captures(alternative) {
            let major = &captures[1];
            let minor: u64 = captures[2].parse().unwrap_or(0);
            alternatives.push(format!(">={major}.{minor}.0, <{major}.{}.0", minor + 1));
            continue;
        }
        if let Some(captures) = bare_major.captures(alternative) {
            let major: u64 = captures[1].parse().unwrap_or(0);
            alternatives.push(format!(">={major}.0.0, <{}.0.0", major + 1));
            continue;
        }
        if tokens.len() > 1 {
            alternatives.push(tokens.join(", "));
        } else {
            alternatives.push(normalized);
        }
    }
    if alternatives.is_empty() {
        return Err(ProviderError::Invalid(format!(
            "unsupported npm range '{requirement}'"
        )));
    }
    for alternative in &alternatives {
        if VersionReq::parse(alternative).is_err() {
            return Err(ProviderError::Invalid(format!(
                "unsupported npm range '{requirement}' (normalized as '{alternative}')"
            )));
        }
    }
    Ok(alternatives)
}

fn parse_version(value: &str) -> Option<Version> {
    Version::parse(value.trim_start_matches('v')).ok()
}

fn max_version(versions: impl Iterator<Item = Version>) -> Option<String> {
    versions.max().map(|version| version.to_string())
}

fn string_map(value: Option<&Value>) -> BTreeMap<String, String> {
    value
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(key, value)| {
                    value.as_str().map(|value| (key.clone(), value.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn map_http_error(error: HttpError) -> ProviderError {
    if error.status == Some(404) {
        ProviderError::NotFound(error.message)
    } else if error.retryable {
        ProviderError::Network(error.message)
    } else {
        ProviderError::Registry(error.message)
    }
}

fn value_to_label(value: &Value) -> Option<String> {
    if let Some(text) = value.as_str() {
        if !text.trim().is_empty() {
            return Some(text.to_string());
        }
        return None;
    }
    value
        .get("type")
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
        .map(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npm_exact_is_exact() {
        assert!(version_satisfies("1.2.3", "1.2.3"));
        assert!(!version_satisfies("1.2.4", "1.2.3"));
        assert!(version_satisfies("1.2.4", "^1.2.3"));
        assert!(!version_satisfies("1.9.0", "~1.2.3"));
        assert!(version_satisfies("1.2.9", "~1.2.3"));
        assert!(version_satisfies("2.0.0", "1.2.3 || 2.0.0"));
        assert!(version_satisfies("1.5.0", "1.x"));
        assert!(version_satisfies("1.2.9", "1.2"));
        assert!(!version_satisfies("1.3.0", "1.2"));
        assert!(version_satisfies("1.2.5", ">=1.2.3 <2.0.0"));
        assert!(version_satisfies("2.3.4", "1.2.3 - 2.3.4"));
        assert!(!version_satisfies("2.3.5", "1.2.3 - 2.3.4"));
    }

    #[test]
    fn rejects_non_registry_specs() {
        assert!(normalize_npm_requirement("file:../foo").is_err());
        assert!(normalize_npm_requirement("workspace:*").is_err());
        assert!(normalize_npm_requirement("npm:other@1.0.0").is_err());
    }
}
