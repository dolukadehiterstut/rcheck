//! npm manifest parser and lockfile selection.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::Value;
use toml::Value as TomlValue;

use crate::core::dependency::{DependencySpec, ParsedProject};
use crate::core::package::{normalize_name, DependencyType, Ecosystem};
use crate::ecosystems::npm::lockfile;
use crate::errors::{RcheckError, Result};
use crate::registry::exact_npm_version;

/// Parse package.json plus the best available npm lockfile.
pub fn parse_project(
    root: &Path,
    include_dev: bool,
    include_optional: bool,
    include_peer: bool,
) -> Result<ParsedProject> {
    let mut project = ParsedProject::new(Ecosystem::Npm);
    let package_json = root.join("package.json");
    if package_json.is_file() {
        parse_package_json(
            &package_json,
            include_dev,
            include_optional,
            include_peer,
            &mut project,
        )?;
    }

    let package_lock = root.join("package-lock.json");
    let shrinkwrap = root.join("npm-shrinkwrap.json");
    let yarn_lock = root.join("yarn.lock");
    let pnpm_lock = root.join("pnpm-lock.yaml");

    if package_lock.is_file() && shrinkwrap.is_file() {
        project.warnings.push(
            "both package-lock.json and npm-shrinkwrap.json exist; package-lock.json is used"
                .to_string(),
        );
    }
    if package_lock.is_file() {
        project.lock = Some(lockfile::parse_package_lock(&package_lock)?);
        project.lockfiles.push(package_lock);
    } else if shrinkwrap.is_file() {
        project.lock = Some(lockfile::parse_package_lock(&shrinkwrap)?);
        project.lockfiles.push(shrinkwrap);
    } else if pnpm_lock.is_file() {
        project.lock = Some(lockfile::parse_pnpm_lock(&pnpm_lock)?);
        project.lockfiles.push(pnpm_lock);
    } else if yarn_lock.is_file() {
        project.lock = Some(lockfile::parse_yarn_lock(&yarn_lock)?);
        project.lockfiles.push(yarn_lock);
    }

    if let Some(lock) = &project.lock {
        project.version_overrides = lock.unique_versions();
    }
    for spec in &mut project.direct {
        if spec.locked_version.is_none() {
            if let Some(version) = project.version_overrides.get(&spec.normalized_name) {
                spec.locked_version = Some(version.clone());
            }
        }
    }
    Ok(project)
}

fn parse_package_json(
    path: &Path,
    include_dev: bool,
    include_optional: bool,
    include_peer: bool,
    project: &mut ParsedProject,
) -> Result<()> {
    let content = fs::read_to_string(path).map_err(|error| RcheckError::io(path, error))?;
    let document: Value = serde_json::from_str(&content)
        .map_err(|error| RcheckError::parse(path, error.to_string()))?;
    project.files.push(path.to_path_buf());
    if let Some(name) = document.get("name").and_then(Value::as_str) {
        project.project_name = Some(name.to_string());
    }
    let mut selected: BTreeMap<String, (String, DependencyType)> = BTreeMap::new();
    if let Some(dependencies) = document.get("dependencies").and_then(Value::as_object) {
        for (name, value) in dependencies {
            if let Some(requirement) = value.as_str() {
                selected.insert(
                    normalize_name(Ecosystem::Npm, name),
                    (requirement.to_string(), DependencyType::Runtime),
                );
            }
        }
    }
    if include_optional {
        if let Some(dependencies) = document
            .get("optionalDependencies")
            .and_then(Value::as_object)
        {
            for (name, value) in dependencies {
                if let Some(requirement) = value.as_str() {
                    selected.insert(
                        normalize_name(Ecosystem::Npm, name),
                        (requirement.to_string(), DependencyType::Optional),
                    );
                }
            }
        }
    }
    if include_peer {
        if let Some(dependencies) = document.get("peerDependencies").and_then(Value::as_object) {
            for (name, value) in dependencies {
                if let Some(requirement) = value.as_str() {
                    selected
                        .entry(normalize_name(Ecosystem::Npm, name))
                        .or_insert_with(|| (requirement.to_string(), DependencyType::Peer));
                }
            }
        }
    }
    if include_dev {
        if let Some(dependencies) = document.get("devDependencies").and_then(Value::as_object) {
            for (name, value) in dependencies {
                if let Some(requirement) = value.as_str() {
                    selected
                        .entry(normalize_name(Ecosystem::Npm, name))
                        .or_insert_with(|| (requirement.to_string(), DependencyType::Development));
                }
            }
        }
    }

    for (normalized, (requirement, dependency_type)) in selected {
        let name = normalized.clone();
        let mut spec = DependencySpec::new(
            Ecosystem::Npm,
            name,
            Some(requirement.clone()),
            dependency_type,
        );
        spec.source_file = Some(path.to_path_buf());
        if let Some(version) = exact_npm_version(&requirement) {
            spec.locked_version = Some(version);
        }
        if is_non_registry_specifier(&requirement) {
            spec.direct_url = Some(requirement.clone());
        }
        project.direct.push(spec);
    }
    Ok(())
}

/// npm specifiers that cannot be resolved through the registry.
pub fn is_non_registry_specifier(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.starts_with("file:")
        || lower.starts_with("link:")
        || lower.starts_with("workspace:")
        || lower.starts_with("portal:")
        || lower.starts_with("patch:")
        || lower.starts_with("git+")
        || lower.starts_with("git://")
        || lower.starts_with("github:")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
}

/// Parse a minimal pnpm workspace YAML document for tests.
pub fn parse_yaml_for_test(content: &str) -> Option<serde_yaml::Value> {
    serde_yaml::from_str(content).ok()
}

/// Parse a TOML document for tests.
pub fn parse_toml_for_test(content: &str) -> Option<TomlValue> {
    toml::from_str(content).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_non_registry_specifiers() {
        assert!(is_non_registry_specifier("file:../local"));
        assert!(is_non_registry_specifier("workspace:*"));
        assert!(!is_non_registry_specifier("^1.2.3"));
        assert!(!is_non_registry_specifier("latest"));
    }
}
