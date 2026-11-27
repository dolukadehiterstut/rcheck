//! PyPI JSON API client.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::Value;

use crate::core::package::{normalize_python_name, Ecosystem};
use crate::registry::cache::Cache;
use crate::registry::http::{with_retry, HttpClient, HttpError};
use crate::registry::{
    exact_python_version, ProviderError, RegistryPackage, PYPI_INDEX_MAX_BYTES,
    PYPI_PACKAGE_MAX_BYTES,
};

/// Client for the official PyPI JSON API.
pub struct PypiClient {
    http: Arc<dyn HttpClient>,
    cache: Arc<Cache>,
    base: String,
    retries: usize,
}

impl PypiClient {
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
                "PyPI base URL must use HTTPS".to_string(),
            ));
        }
        Ok(Self {
            http,
            cache,
            base,
            retries: retries.max(1),
        })
    }

    /// Resolve a Python requirement to an exact version.
    pub async fn resolve_version(
        &self,
        name: &str,
        requirement: Option<&str>,
        locked_version: Option<&str>,
    ) -> Result<Option<String>, ProviderError> {
        let normalized = normalize_python_name(name);
        if let Some(locked) = locked_version {
            if locked.parse::<pep440_rs::Version>().is_err() {
                return Err(ProviderError::Invalid(format!(
                    "lockfile version '{locked}' for {normalized} is not PEP 440"
                )));
            }
            return Ok(Some(locked.to_string()));
        }
        if let Some(requirement) = requirement {
            if let Some(exact) = exact_python_version(requirement) {
                return Ok(Some(exact));
            }
        }
        let index = self.fetch_index(&normalized).await?;
        let Some(releases) = index.get("releases").and_then(Value::as_object) else {
            return Err(ProviderError::Registry(format!(
                "PyPI response for {normalized} has no releases object"
            )));
        };
        let specifiers = match requirement {
            Some(requirement) if !requirement.trim().is_empty() => Some(
                pep440_rs::VersionSpecifiers::from_str(requirement).map_err(|error| {
                    ProviderError::Invalid(format!(
                        "invalid PEP 440 requirement '{requirement}': {error}"
                    ))
                })?,
            ),
            _ => None,
        };
        let allow_prerelease = specifiers.as_ref().is_some_and(|specifiers| {
            specifiers
                .iter()
                .any(|specifier| specifier.any_prerelease())
        });

        let mut stable: Vec<pep440_rs::Version> = Vec::new();
        let mut prerelease: Vec<pep440_rs::Version> = Vec::new();
        for (version_text, files) in releases {
            let Ok(version) = version_text.parse::<pep440_rs::Version>() else {
                continue;
            };
            if let Some(specifiers) = &specifiers {
                if !specifiers.contains(&version) {
                    continue;
                }
            }
            let all_yanked = files
                .as_array()
                .map(|files| {
                    !files.is_empty()
                        && files
                            .iter()
                            .all(|file| file.get("yanked").and_then(Value::as_bool) == Some(true))
                })
                .unwrap_or(false);
            if all_yanked {
                continue;
            }
            if version.any_prerelease() {
                prerelease.push(version);
            } else {
                stable.push(version);
            }
        }
        let selected = if let Some(version) = stable.into_iter().max() {
            Some(version)
        } else if allow_prerelease {
            prerelease.into_iter().max()
        } else {
            None
        };
        Ok(selected.map(|version| version.to_string()))
    }

    /// Fetch metadata for one exact version.
    pub async fn package(
        &self,
        name: &str,
        version: &str,
    ) -> Result<RegistryPackage, ProviderError> {
        if version.parse::<pep440_rs::Version>().is_err() {
            return Err(ProviderError::Invalid(format!(
                "'{version}' is not a valid PEP 440 version"
            )));
        }
        let normalized = normalize_python_name(name);
        let encoded_name = utf8_percent_encode(&normalized, NON_ALPHANUMERIC).to_string();
        let encoded_version = utf8_percent_encode(version, NON_ALPHANUMERIC).to_string();
        let url = format!("{}/pypi/{encoded_name}/{encoded_version}/json", self.base);
        let key = format!("{normalized}@{version}");
        let value = self
            .fetch_cached(&url, "pypi-package", &key, PYPI_PACKAGE_MAX_BYTES)
            .await?;
        let info = value.get("info").ok_or_else(|| {
            ProviderError::Registry(format!("PyPI response for {normalized} has no info object"))
        })?;
        let requires_dist = info
            .get("requires_dist")
            .and_then(Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let project_urls = info
            .get("project_urls")
            .and_then(Value::as_object)
            .map(|map| {
                map.iter()
                    .filter_map(|(key, value)| {
                        value.as_str().map(|value| (key.clone(), value.to_string()))
                    })
                    .collect::<BTreeMap<_, _>>()
            })
            .unwrap_or_default();
        let homepage = info
            .get("home_page")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(ToString::to_string)
            .or_else(|| project_urls.get("Homepage").cloned());
        let repository = project_urls
            .get("Repository")
            .or_else(|| project_urls.get("Source"))
            .or_else(|| project_urls.get("Code"))
            .cloned();
        let integrity = value
            .get("urls")
            .and_then(Value::as_array)
            .and_then(|files| files.first())
            .and_then(|file| file.get("digests"))
            .and_then(|digests| digests.get("sha256"))
            .and_then(Value::as_str)
            .map(|hash| format!("sha256:{hash}"));
        Ok(RegistryPackage {
            name: info
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&normalized)
                .to_string(),
            version: info
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or(version)
                .to_string(),
            ecosystem: Ecosystem::PyPI,
            requires_dist,
            requires_python: info
                .get("requires_python")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(ToString::to_string),
            dependencies: BTreeMap::new(),
            dev_dependencies: BTreeMap::new(),
            optional_dependencies: BTreeMap::new(),
            peer_dependencies: BTreeMap::new(),
            peer_dependencies_meta: BTreeMap::new(),
            engines: None,
            deprecated: None,
            license: info.get("license").and_then(value_to_label),
            integrity,
            summary: info
                .get("summary")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(ToString::to_string),
            homepage,
            repository,
            project_urls,
        })
    }

    /// List all non-yanked published versions from the cached index.
    pub async fn versions(&self, name: &str) -> Result<Vec<String>, ProviderError> {
        let normalized = normalize_python_name(name);
        let index = self.fetch_index(&normalized).await?;
        let Some(releases) = index.get("releases").and_then(Value::as_object) else {
            return Err(ProviderError::Registry(format!(
                "PyPI response for {normalized} has no releases object"
            )));
        };
        let mut versions = Vec::new();
        for (version, files) in releases {
            if version.parse::<pep440_rs::Version>().is_err() {
                continue;
            }
            let all_yanked = files
                .as_array()
                .map(|files| {
                    !files.is_empty()
                        && files
                            .iter()
                            .all(|file| file.get("yanked").and_then(Value::as_bool) == Some(true))
                })
                .unwrap_or(false);
            if !all_yanked {
                versions.push(version.clone());
            }
        }
        Ok(versions)
    }

    async fn fetch_index(&self, normalized_name: &str) -> Result<Value, ProviderError> {
        let encoded = utf8_percent_encode(normalized_name, NON_ALPHANUMERIC).to_string();
        let url = format!("{}/pypi/{encoded}/json", self.base);
        self.fetch_cached(&url, "pypi-index", normalized_name, PYPI_INDEX_MAX_BYTES)
            .await
    }

    async fn fetch_cached(
        &self,
        url: &str,
        namespace: &str,
        key: &str,
        max_bytes: usize,
    ) -> Result<Value, ProviderError> {
        if let Some(value) = self
            .cache
            .get_json(namespace, key, self.cache.registry_ttl(), false)
        {
            return Ok(value);
        }
        if self.cache.offline() {
            return Err(ProviderError::OfflineCacheMiss(format!(
                "{namespace}:{key}"
            )));
        }
        let http = self.http.clone();
        let url_owned = url.to_string();
        let value = with_retry(self.retries, Duration::from_millis(250), || {
            let http = http.clone();
            let url = url_owned.clone();
            async move { http.get_json(&url, max_bytes).await }
        })
        .await
        .map_err(map_http_error)?;
        if let Err(error) = self.cache.put_json(namespace, key, &value) {
            tracing::warn!(%error, namespace, key, "failed to write cache entry");
        }
        Ok(value)
    }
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
