//! Deterministic npm workspace discovery.
//!
//! Workspace declarations are read as local manifest data only. Discovery never
//! installs packages, runs lifecycle scripts, or turns a local path into a
//! registry request. Matching `workspace:` links are removed from the external
//! dependency set because they describe packages already present in the tree.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde_json::Value;
use walkdir::WalkDir;

use crate::core::dependency::ParsedProject;
use crate::ecosystems::npm::parser;
use crate::errors::{RcheckError, Result};

const MAX_WORKSPACE_PACKAGES: usize = 500;
const MAX_TRAVERSAL_DEPTH: usize = 12;

/// Workspace declaration files discovered under a project root.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceDiscovery {
    /// Canonical workspace package directories containing a `package.json`.
    pub roots: Vec<PathBuf>,
    /// Deterministic notes about declarations that could not be expanded.
    pub warnings: Vec<String>,
}

impl WorkspaceDiscovery {
    /// Whether any workspace package roots were found.
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }
}

/// Discover npm workspace packages from `package.json` and `pnpm-workspace.yaml`.
pub fn discover(root: &Path) -> Result<WorkspaceDiscovery> {
    let mut patterns = Vec::new();
    let mut warnings = Vec::new();
    let package_json = root.join("package.json");
    if package_json.is_file() {
        let content = fs::read_to_string(&package_json)
            .map_err(|error| RcheckError::io(&package_json, error))?;
        let document: Value = serde_json::from_str(&content)
            .map_err(|error| RcheckError::parse(&package_json, error.to_string()))?;
        if let Some(value) = document.get("workspaces") {
            match value {
                Value::Array(entries) => {
                    for entry in entries {
                        match entry.as_str() {
                            Some(pattern) if !pattern.trim().is_empty() => {
                                patterns.push(pattern.trim().to_string());
                            }
                            Some(_) => {
                                warnings.push("ignored an empty npm workspace pattern".to_string())
                            }
                            None => warnings
                                .push("ignored a non-string npm workspace pattern".to_string()),
                        }
                    }
                }
                Value::Object(object) => {
                    if let Some(entries) = object.get("packages").and_then(Value::as_array) {
                        for entry in entries {
                            match entry.as_str() {
                                Some(pattern) if !pattern.trim().is_empty() => {
                                    patterns.push(pattern.trim().to_string());
                                }
                                Some(_) => warnings
                                    .push("ignored an empty npm workspace pattern".to_string()),
                                None => warnings
                                    .push("ignored a non-string npm workspace pattern".to_string()),
                            }
                        }
                    } else {
                        warnings.push(
                            "package.json workspaces object has no packages array".to_string(),
                        );
                    }
                }
                _ => warnings
                    .push("package.json workspaces field is not an array or object".to_string()),
            }
        }
    }

    let pnpm_workspace = root.join("pnpm-workspace.yaml");
    if pnpm_workspace.is_file() {
        let content = fs::read_to_string(&pnpm_workspace)
            .map_err(|error| RcheckError::io(&pnpm_workspace, error))?;
        let document: serde_yaml::Value = serde_yaml::from_str(&content)
            .map_err(|error| RcheckError::parse(&pnpm_workspace, error.to_string()))?;
        if let Some(entries) = document
            .get("packages")
            .and_then(serde_yaml::Value::as_sequence)
        {
            for entry in entries {
                match entry.as_str() {
                    Some(pattern) if !pattern.trim().is_empty() => {
                        patterns.push(pattern.trim().to_string());
                    }
                    Some(_) => warnings.push("ignored an empty pnpm workspace pattern".to_string()),
                    None => {
                        warnings.push("ignored a non-string pnpm workspace pattern".to_string())
                    }
                }
            }
        } else {
            warnings.push("pnpm-workspace.yaml has no packages array".to_string());
        }
    }

    patterns.sort();
    patterns.dedup();
    let includes = patterns
        .iter()
        .filter(|pattern| !pattern.starts_with('!'))
        .cloned()
        .collect::<Vec<_>>();
    let exclusions = patterns
        .iter()
        .filter_map(|pattern| pattern.strip_prefix('!').map(str::to_string))
        .collect::<Vec<_>>();
    if includes.is_empty() {
        return Ok(WorkspaceDiscovery {
            roots: Vec::new(),
            warnings,
        });
    }

    let candidates = candidate_manifests(root)?;
    let excluded = exclusions
        .iter()
        .map(|pattern| pattern_matcher(pattern))
        .collect::<Vec<_>>();
    let mut roots = BTreeSet::new();
    for pattern in &includes {
        let matcher = pattern_matcher(pattern);
        let mut matched = false;
        for (relative, manifest) in &candidates {
            if !matcher.is_match(relative) || excluded.iter().any(|regex| regex.is_match(relative))
            {
                continue;
            }
            matched = true;
            if let Some(dir) = manifest.parent() {
                roots.add_dir(dir, root, &mut warnings);
            }
            if roots.len() >= MAX_WORKSPACE_PACKAGES {
                warnings.push(format!(
                    "workspace discovery capped at {MAX_WORKSPACE_PACKAGES} packages"
                ));
                break;
            }
        }
        if !matched {
            warnings.push(format!(
                "workspace pattern '{pattern}' matched no package.json"
            ));
        }
    }
    let roots = roots.into_iter().collect();
    Ok(WorkspaceDiscovery { roots, warnings })
}

trait AddWorkspaceRoot {
    fn add_dir(&mut self, dir: &Path, project_root: &Path, warnings: &mut Vec<String>);
}

impl AddWorkspaceRoot for BTreeSet<PathBuf> {
    fn add_dir(&mut self, dir: &Path, project_root: &Path, warnings: &mut Vec<String>) {
        let Ok(canonical) = dir.canonicalize() else {
            return;
        };
        let Ok(canonical_project) = project_root.canonicalize() else {
            return;
        };
        if canonical == canonical_project {
            return;
        }
        if !canonical.join("package.json").is_file() {
            return;
        }
        if self.insert(canonical.clone()) && self.len() > MAX_WORKSPACE_PACKAGES {
            self.remove(&canonical);
            warnings.push(format!(
                "workspace discovery capped at {MAX_WORKSPACE_PACKAGES} packages"
            ));
        }
    }
}

fn candidate_manifests(root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut candidates = Vec::new();
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    for entry in WalkDir::new(&root)
        .max_depth(MAX_TRAVERSAL_DEPTH)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !is_excluded(entry))
        .filter_map(std::result::Result::ok)
    {
        if !entry.file_type().is_file() || entry.file_name() != "package.json" {
            continue;
        }
        let manifest = entry.path().to_path_buf();
        let relative = manifest
            .strip_prefix(&root)
            .unwrap_or(&manifest)
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .to_string_lossy()
            .replace('\\', "/");
        candidates.push((relative, manifest));
    }
    candidates.sort();
    Ok(candidates)
}

fn is_excluded(entry: &walkdir::DirEntry) -> bool {
    if entry.depth() == 0 {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    name == "node_modules" || name.starts_with('.')
}

fn pattern_matcher(pattern: &str) -> Regex {
    let pattern = pattern.trim_end_matches('/');
    let characters = pattern.chars().collect::<Vec<_>>();
    let mut source = String::from("^");
    let mut index = 0;
    while index < characters.len() {
        match characters[index] {
            '*' if characters.get(index + 1) == Some(&'*') => {
                if characters.get(index + 2) == Some(&'/') {
                    source.push_str("(?:[^/]+/)*");
                    index += 3;
                } else {
                    source.push_str(".*");
                    index += 2;
                }
            }
            '*' => {
                source.push_str("[^/]*");
                index += 1;
            }
            '?' => {
                source.push_str("[^/]");
                index += 1;
            }
            character
            @ ('.' | '+' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' | '\\') => {
                source.push('\\');
                source.push(character);
                index += 1;
            }
            other => {
                source.push(other);
                index += 1;
            }
        }
    }
    source.push('$');
    Regex::new(&source).unwrap_or_else(|_| Regex::new("^$").expect("valid fallback regex"))
}

/// Parse discovered workspace packages. Each workspace is resolved against the
/// same graph, but has its own manifest provenance.
pub fn parse_projects(
    _root: &Path,
    discovery: &WorkspaceDiscovery,
    include_dev: bool,
    include_optional: bool,
    include_peer: bool,
) -> Result<Vec<ParsedProject>> {
    let mut projects = Vec::new();
    for workspace_root in &discovery.roots {
        projects.push(parser::parse_project(
            workspace_root,
            include_dev,
            include_optional,
            include_peer,
        )?);
    }
    Ok(projects)
}

/// A parsed target of a `workspace:` specifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceLinkTarget {
    /// Package name, when the target looks like a package name.
    pub name: Option<String>,
    /// Relative or absolute path text, when the target looks like a path.
    pub path: Option<String>,
    /// Whether the specifier uses a same-name wildcard such as `workspace:*`.
    pub wildcard: bool,
}

/// Parse a `workspace:` specifier without contacting any registry.
pub fn link_target(specifier: &str) -> Option<WorkspaceLinkTarget> {
    let value = specifier.strip_prefix("workspace:")?.trim();
    if value.is_empty() {
        return None;
    }
    if matches!(value, "*" | "^" | "~") {
        return Some(WorkspaceLinkTarget {
            name: None,
            path: None,
            wildcard: true,
        });
    }
    if value.starts_with('.') || value.starts_with('/') || value.starts_with("file:") {
        return Some(WorkspaceLinkTarget {
            name: None,
            path: Some(value.trim_start_matches("file:").to_string()),
            wildcard: false,
        });
    }
    if value.contains('/') && !value.starts_with('@') {
        return Some(WorkspaceLinkTarget {
            name: Path::new(value)
                .file_name()
                .map(|name| name.to_string_lossy().to_string()),
            path: Some(value.to_string()),
            wildcard: false,
        });
    }
    let name = if let Some(rest) = value.strip_prefix('@') {
        rest.split('@').next().map(|part| format!("@{part}"))
    } else {
        value.split('@').next().map(str::to_string)
    };
    name.map(|name| WorkspaceLinkTarget {
        name: Some(name),
        path: None,
        wildcard: false,
    })
}

/// Remove local workspace links that are satisfied by discovered workspaces.
/// Unmatched local specifiers remain unresolved and are never sent to a registry.
pub fn filter_local_links(
    project: &mut ParsedProject,
    discovery: &WorkspaceDiscovery,
    workspace_projects: &[ParsedProject],
) {
    let mut names = BTreeSet::new();
    for parsed in workspace_projects {
        if let Some(name) = &parsed.project_name {
            names.insert(crate::core::package::normalize_name(
                crate::core::package::Ecosystem::Npm,
                name,
            ));
        }
    }
    for root in &discovery.roots {
        if let Some(name) = root.file_name() {
            names.insert(crate::core::package::normalize_name(
                crate::core::package::Ecosystem::Npm,
                &name.to_string_lossy(),
            ));
        }
    }
    let project_root = discovery
        .roots
        .first()
        .and_then(|root| root.parent().map(Path::to_path_buf));
    let mut removed = BTreeMap::new();
    project.direct.retain(|spec| {
        let Some(requirement) = spec.direct_url.as_deref() else {
            return true;
        };
        let Some(target) = link_target(requirement) else {
            return true;
        };
        let name_match = if target.wildcard {
            names.contains(&spec.normalized_name)
        } else {
            target.name.as_ref().is_some_and(|name| {
                names.contains(&crate::core::package::normalize_name(
                    crate::core::package::Ecosystem::Npm,
                    name,
                ))
            })
        };
        let path_match = target.path.as_ref().is_some_and(|path| {
            let candidate = Path::new(path);
            let candidate = if candidate.is_absolute() {
                candidate.to_path_buf()
            } else if let Some(parent) = &project_root {
                parent.join(candidate)
            } else {
                candidate.to_path_buf()
            };
            candidate
                .canonicalize()
                .ok()
                .is_some_and(|canonical| discovery.roots.contains(&canonical))
        });
        if name_match || path_match {
            *removed.entry(spec.name.clone()).or_insert(0usize) += 1;
            false
        } else {
            true
        }
    });
    for (name, count) in removed {
        project.warnings.push(format!(
            "skipped {count} local workspace link(s) to '{name}'; linked package content is part of this scan"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_workspace_link_targets() {
        let wildcard = link_target("workspace:*").expect("wildcard workspace link");
        assert!(wildcard.wildcard);
        assert_eq!(wildcard.name, None);
        assert_eq!(wildcard.path, None);
        assert!(
            link_target("workspace:^")
                .expect("caret workspace link")
                .wildcard
        );
        assert_eq!(
            link_target("workspace:@scope/pkg@*").and_then(|target| target.name),
            Some("@scope/pkg".to_string())
        );
        assert_eq!(
            link_target("workspace:./packages/a").and_then(|target| target.path),
            Some("./packages/a".to_string())
        );
    }

    #[test]
    fn glob_patterns_match_relative_paths() {
        assert!(pattern_matcher("packages/*").is_match("packages/app"));
        assert!(!pattern_matcher("packages/*").is_match("packages/app/lib"));
        assert!(pattern_matcher("packages/**").is_match("packages/app/lib"));
        assert!(!pattern_matcher("apps/*").is_match("packages/app"));
    }
}
