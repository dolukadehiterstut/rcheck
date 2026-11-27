//! npm lockfile parsers: package-lock.json, npm-shrinkwrap.json, yarn.lock,
//! pnpm-lock.yaml.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde_json::Value;
use serde_yaml::Value as YamlValue;

use crate::core::dependency::{LockEdge, LockGraph, LockNode};
use crate::core::package::{normalize_name, DependencyType, Ecosystem};
use crate::errors::{RcheckError, Result};
use crate::registry::npm::version_satisfies;

/// Parse package-lock.json or npm-shrinkwrap.json (v1, v2 and v3).
pub fn parse_package_lock(path: &Path) -> Result<LockGraph> {
    let content = fs::read_to_string(path).map_err(|error| RcheckError::io(path, error))?;
    let document: Value = serde_json::from_str(&content)
        .map_err(|error| RcheckError::parse(path, error.to_string()))?;
    let mut lock = LockGraph::new(Ecosystem::Npm, path.to_path_buf());
    if let Some(packages) = document.get("packages").and_then(Value::as_object) {
        parse_lock_v2(packages, &mut lock);
    } else if let Some(dependencies) = document.get("dependencies").and_then(Value::as_object) {
        let mut path_map = BTreeMap::new();
        for (name, entry) in dependencies {
            walk_lock_v1(name, entry, "", &mut lock, &mut path_map);
        }
    } else {
        return Err(RcheckError::parse(
            path,
            "package-lock.json contains neither packages nor dependencies",
        ));
    }
    resolve_npm_targets(&mut lock);
    mark_top_level_by_incoming(&mut lock);
    Ok(lock)
}

fn parse_lock_v2(packages: &serde_json::Map<String, Value>, lock: &mut LockGraph) {
    let mut path_to_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut entries = packages.iter().collect::<Vec<_>>();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    for (path, entry) in entries {
        if path.is_empty() {
            continue;
        }
        let link = entry.get("link").and_then(Value::as_bool).unwrap_or(false);
        let Some(version) = entry.get("version").and_then(Value::as_str) else {
            if !link {
                lock.warnings
                    .push(format!("package-lock entry {path} has no version"));
            }
            continue;
        };
        if version.starts_with("file:") || link {
            lock.warnings.push(format!(
                "package-lock entry {path} is a local/link package and is not resolved"
            ));
            continue;
        }
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| node_name_from_path(path))
            .unwrap_or_else(|| path.clone());
        let mut node = LockNode::new(Ecosystem::Npm, name, version);
        node.source_path = Some(path.clone());
        node.top_level = is_top_level_path(path);
        node.dev = entry.get("dev").and_then(Value::as_bool).unwrap_or(false);
        node.optional = entry
            .get("optional")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        node.integrity = entry
            .get("integrity")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        node.license = entry
            .get("license")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        node.deprecated = entry
            .get("deprecated")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let mut edges: BTreeMap<String, (String, DependencyType)> = BTreeMap::new();
        collect_npm_map(
            entry.get("dependencies"),
            DependencyType::Runtime,
            &mut edges,
        );
        collect_npm_map(
            entry.get("optionalDependencies"),
            DependencyType::Optional,
            &mut edges,
        );
        collect_npm_map(
            entry.get("peerDependencies"),
            DependencyType::Peer,
            &mut edges,
        );
        for (dependency, (requirement, dependency_type)) in edges {
            node.edges.push(LockEdge::for_ecosystem(
                Ecosystem::Npm,
                dependency,
                Some(requirement),
                dependency_type,
            ));
        }
        let index = lock.push(node);
        path_to_index.insert(path.clone(), index);
    }
    // Resolve edges using npm's nearest-ancestor node_modules lookup.
    for index in 0..lock.nodes.len() {
        let source_path = lock.nodes[index].source_path.clone().unwrap_or_default();
        let mut edges = std::mem::take(&mut lock.nodes[index].edges);
        for edge in &mut edges {
            if edge.dependency_type == DependencyType::Peer {
                // Peer dependencies are not guaranteed to be installed.
                if let Some(target_path) =
                    resolve_package_path(&path_to_index, &source_path, &edge.name)
                {
                    edge.target = path_to_index.get(&target_path).copied();
                }
                continue;
            }
            match resolve_package_path(&path_to_index, &source_path, &edge.name) {
                Some(target_path) => {
                    edge.target = path_to_index.get(&target_path).copied();
                }
                None => {
                    lock.warnings.push(format!(
                        "package-lock dependency {} of {} has no installed entry",
                        edge.name, lock.nodes[index].name
                    ));
                }
            }
        }
        lock.nodes[index].edges = edges;
    }
}

fn walk_lock_v1(
    name: &str,
    entry: &Value,
    parent_path: &str,
    lock: &mut LockGraph,
    path_to_index: &mut BTreeMap<String, usize>,
) {
    let Some(version) = entry.get("version").and_then(Value::as_str) else {
        lock.warnings
            .push(format!("package-lock dependency {name} has no version"));
        return;
    };
    if version.starts_with("file:") {
        lock.warnings.push(format!(
            "package-lock dependency {name} is a local package and is not resolved"
        ));
        return;
    }
    let path = if parent_path.is_empty() {
        format!("node_modules/{name}")
    } else {
        format!("{parent_path}/node_modules/{name}")
    };
    let mut node = LockNode::new(Ecosystem::Npm, name, version);
    node.source_path = Some(path.clone());
    node.top_level = parent_path.is_empty();
    node.dev = entry.get("dev").and_then(Value::as_bool).unwrap_or(false);
    node.optional = entry
        .get("optional")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    node.integrity = entry
        .get("integrity")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    node.license = entry
        .get("license")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    if let Some(requires) = entry.get("requires").and_then(Value::as_object) {
        for (dependency, requirement) in requires {
            if let Some(requirement) = requirement.as_str() {
                node.edges.push(LockEdge::for_ecosystem(
                    Ecosystem::Npm,
                    dependency,
                    Some(requirement.to_string()),
                    DependencyType::Runtime,
                ));
            }
        }
    }
    let index = lock.push(node);
    path_to_index.insert(path.clone(), index);
    if let Some(children) = entry.get("dependencies").and_then(Value::as_object) {
        for (child_name, child_entry) in children {
            walk_lock_v1(child_name, child_entry, &path, lock, path_to_index);
            let child_path = format!("{path}/node_modules/{child_name}");
            let Some(child_index) = path_to_index.get(&child_path).copied() else {
                continue;
            };
            let child_version = lock.nodes[child_index].version.clone();
            let has_edge = lock.nodes[index]
                .edges
                .iter()
                .any(|edge| edge.name == *child_name);
            if !has_edge {
                let mut edge = LockEdge::for_ecosystem(
                    Ecosystem::Npm,
                    child_name,
                    Some(child_version),
                    DependencyType::Runtime,
                );
                edge.target = Some(child_index);
                lock.nodes[index].edges.push(edge);
            }
        }
    }
}

fn resolve_npm_targets(lock: &mut LockGraph) {
    let path_to_index = lock
        .nodes
        .iter()
        .enumerate()
        .filter_map(|(index, node)| node.source_path.as_ref().map(|path| (path.clone(), index)))
        .collect::<BTreeMap<_, _>>();
    if path_to_index.is_empty() {
        resolve_targets_by_name(lock);
        return;
    }
    for index in 0..lock.nodes.len() {
        let source_path = lock.nodes[index].source_path.clone().unwrap_or_default();
        let mut edges = std::mem::take(&mut lock.nodes[index].edges);
        for edge in &mut edges {
            if edge.target.is_some() {
                continue;
            }
            if let Some(path) = resolve_package_path(&path_to_index, &source_path, &edge.name) {
                edge.target = path_to_index.get(&path).copied();
            }
        }
        lock.nodes[index].edges = edges;
    }
}

fn collect_npm_map(
    value: Option<&Value>,
    dependency_type: DependencyType,
    edges: &mut BTreeMap<String, (String, DependencyType)>,
) {
    if let Some(map) = value.and_then(Value::as_object) {
        for (name, requirement) in map {
            if let Some(requirement) = requirement.as_str() {
                edges.insert(
                    normalize_name(Ecosystem::Npm, name),
                    (requirement.to_string(), dependency_type),
                );
            }
        }
    }
}

fn node_name_from_path(path: &str) -> Option<String> {
    path.rsplit("node_modules/")
        .next()
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

fn is_top_level_path(path: &str) -> bool {
    path.starts_with("node_modules/") && path.matches("node_modules/").count() == 1
}

fn resolve_package_path(
    path_to_index: &BTreeMap<String, usize>,
    current_path: &str,
    dependency: &str,
) -> Option<String> {
    let mut base = current_path.to_string();
    loop {
        let candidate = if base.is_empty() {
            format!("node_modules/{dependency}")
        } else {
            format!("{base}/node_modules/{dependency}")
        };
        if path_to_index.contains_key(&candidate) {
            return Some(candidate);
        }
        if base.is_empty() {
            return None;
        }
        base = parent_node_modules_path(&base);
    }
}

fn parent_node_modules_path(path: &str) -> String {
    if let Some(index) = path.rfind("/node_modules/") {
        return path[..index].to_string();
    }
    if path.starts_with("node_modules/") {
        return String::new();
    }
    String::new()
}

/// Parse yarn.lock (classic v1 and berry YAML formats).
pub fn parse_yarn_lock(path: &Path) -> Result<LockGraph> {
    let content = fs::read_to_string(path).map_err(|error| RcheckError::io(path, error))?;
    let mut lock = LockGraph::new(Ecosystem::Npm, path.to_path_buf());
    if content.contains("__metadata:") {
        parse_yarn_berry(&content, &mut lock);
    } else {
        parse_yarn_v1(&content, &mut lock);
    }
    resolve_targets_by_name(&mut lock);
    mark_top_level_by_incoming(&mut lock);
    Ok(lock)
}

fn parse_yarn_v1(content: &str, lock: &mut LockGraph) {
    let lines = content.lines().collect::<Vec<_>>();
    let mut index = 0usize;
    while index < lines.len() {
        let line = lines[index];
        if line.trim().is_empty() || line.starts_with('#') || line.starts_with(' ') {
            index += 1;
            continue;
        }
        if !line.trim_end().ends_with(':') {
            index += 1;
            continue;
        }
        let header = line.trim_end().trim_end_matches(':');
        let patterns = header
            .split(", ")
            .map(|pattern| pattern.trim().trim_matches('"'))
            .collect::<Vec<_>>();
        let Some((name, _)) = patterns
            .first()
            .and_then(|pattern| split_yarn_pattern(pattern))
        else {
            index += 1;
            continue;
        };
        index += 1;
        let mut version = None;
        let mut integrity = None;
        let mut edges: Vec<LockEdge> = Vec::new();
        let mut current_section = String::new();
        while index < lines.len() {
            let line = lines[index];
            if !line.starts_with(' ') && !line.trim().is_empty() {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                index += 1;
                continue;
            }
            if !line.starts_with("    ") {
                if let Some((key, value)) = trimmed.split_once(' ') {
                    match key {
                        "version" => version = Some(value.trim_matches('"').to_string()),
                        "integrity" => integrity = Some(value.trim_matches('"').to_string()),
                        "dependencies" | "optionalDependencies" | "peerDependencies" => {
                            current_section = key.to_string();
                        }
                        _ => {}
                    }
                } else if trimmed.ends_with(':') {
                    current_section = trimmed.trim_end_matches(':').to_string();
                }
            } else if !current_section.is_empty() {
                if let Some((dependency, requirement)) = trimmed.split_once(' ') {
                    let dependency_type = match current_section.as_str() {
                        "optionalDependencies" => DependencyType::Optional,
                        "peerDependencies" => DependencyType::Peer,
                        _ => DependencyType::Runtime,
                    };
                    edges.push(LockEdge::for_ecosystem(
                        Ecosystem::Npm,
                        dependency.trim_matches('"'),
                        Some(requirement.trim_matches('"').to_string()),
                        dependency_type,
                    ));
                }
            }
            index += 1;
        }
        if let Some(version) = version {
            let mut node = LockNode::new(Ecosystem::Npm, name, version);
            node.integrity = integrity;
            node.edges = edges;
            lock.push(node);
        } else {
            lock.warnings
                .push(format!("yarn.lock entry {name} has no version"));
        }
    }
}

fn split_yarn_pattern(pattern: &str) -> Option<(String, String)> {
    let pattern = pattern.trim().trim_matches('"');
    let separator = if let Some(stripped) = pattern.strip_prefix('@') {
        stripped.find('@').map(|index| index + 1)
    } else {
        pattern.find('@')
    };
    match separator {
        Some(index) => Some((
            pattern[..index].to_string(),
            pattern[index + 1..].to_string(),
        )),
        None => Some((pattern.to_string(), "*".to_string())),
    }
}

fn parse_yarn_berry(content: &str, lock: &mut LockGraph) {
    let document: YamlValue = match serde_yaml::from_str(content) {
        Ok(document) => document,
        Err(error) => {
            lock.warnings
                .push(format!("failed to parse Yarn Berry lockfile: {error}"));
            return;
        }
    };
    let Some(entries) = document.as_mapping() else {
        return;
    };
    for (key, value) in entries {
        let Some(key) = key.as_str() else {
            continue;
        };
        if key == "__metadata" {
            continue;
        }
        let (name, _) = if let Some(index) = key.find("@npm:") {
            (key[..index].to_string(), key[index + 5..].to_string())
        } else {
            match split_yarn_pattern(key) {
                Some(parts) => parts,
                None => continue,
            }
        };
        let Some(version) = value.get("version").and_then(YamlValue::as_str) else {
            lock.warnings
                .push(format!("yarn.lock entry {key} has no version"));
            continue;
        };
        let mut node = LockNode::new(Ecosystem::Npm, name, version);
        node.integrity = value
            .get("checksum")
            .and_then(YamlValue::as_str)
            .map(ToString::to_string);
        for (section, dependency_type) in [
            ("dependencies", DependencyType::Runtime),
            ("optionalDependencies", DependencyType::Optional),
            ("peerDependencies", DependencyType::Peer),
        ] {
            if let Some(dependencies) = value.get(section).and_then(YamlValue::as_mapping) {
                for (dependency, requirement) in dependencies {
                    if let (Some(dependency), Some(requirement)) =
                        (dependency.as_str(), requirement.as_str())
                    {
                        node.edges.push(LockEdge::for_ecosystem(
                            Ecosystem::Npm,
                            dependency,
                            Some(requirement.to_string()),
                            dependency_type,
                        ));
                    }
                }
            }
        }
        lock.push(node);
    }
}

/// Parse pnpm-lock.yaml (v6 and v9 layouts, best effort).
pub fn parse_pnpm_lock(path: &Path) -> Result<LockGraph> {
    let content = fs::read_to_string(path).map_err(|error| RcheckError::io(path, error))?;
    let document: YamlValue = serde_yaml::from_str(&content)
        .map_err(|error| RcheckError::parse(path, error.to_string()))?;
    let mut lock = LockGraph::new(Ecosystem::Npm, path.to_path_buf());
    let mut key_to_index: BTreeMap<String, usize> = BTreeMap::new();
    for section in ["packages", "snapshots"] {
        let Some(entries) = document.get(section).and_then(YamlValue::as_mapping) else {
            continue;
        };
        for (key, value) in entries {
            let Some(key) = key.as_str() else {
                continue;
            };
            let Some((name, version)) = pnpm_name_version(key) else {
                lock.warnings
                    .push(format!("cannot parse pnpm lock key {key}"));
                continue;
            };
            let index = if let Some(index) = key_to_index.get(key).copied() {
                index
            } else if let Some(index) = lock
                .nodes
                .iter()
                .position(|node| node.name == name && node.version == version)
            {
                key_to_index.insert(key.to_string(), index);
                index
            } else {
                let node = LockNode::new(Ecosystem::Npm, name, version);
                let index = lock.push(node);
                key_to_index.insert(key.to_string(), index);
                index
            };
            let node = &mut lock.nodes[index];
            if let Some(resolution) = value.get("resolution") {
                if node.integrity.is_none() {
                    node.integrity = resolution
                        .get("integrity")
                        .and_then(YamlValue::as_str)
                        .map(ToString::to_string);
                }
            }
            if node.license.is_none() {
                node.license = value
                    .get("license")
                    .and_then(YamlValue::as_str)
                    .map(ToString::to_string);
            }
            if let Some(dependencies) = value.get("dependencies").and_then(YamlValue::as_mapping) {
                for (dependency, requirement) in dependencies {
                    let (Some(dependency), Some(requirement)) =
                        (dependency.as_str(), pnpm_requirement(requirement))
                    else {
                        continue;
                    };
                    node.edges.push(LockEdge::for_ecosystem(
                        Ecosystem::Npm,
                        dependency,
                        Some(requirement),
                        DependencyType::Runtime,
                    ));
                }
            }
            if let Some(dependencies) = value
                .get("optionalDependencies")
                .and_then(YamlValue::as_mapping)
            {
                for (dependency, requirement) in dependencies {
                    let (Some(dependency), Some(requirement)) =
                        (dependency.as_str(), pnpm_requirement(requirement))
                    else {
                        continue;
                    };
                    node.edges.push(LockEdge::for_ecosystem(
                        Ecosystem::Npm,
                        dependency,
                        Some(requirement),
                        DependencyType::Optional,
                    ));
                }
            }
        }
    }
    // pnpm v9 stores dependency edges in snapshots and metadata in packages.
    resolve_pnpm_targets(&mut lock);
    mark_top_level_by_incoming(&mut lock);
    Ok(lock)
}

fn pnpm_requirement(value: &YamlValue) -> Option<String> {
    value.as_str().map(ToString::to_string).or_else(|| {
        value
            .get("version")
            .and_then(YamlValue::as_str)
            .map(ToString::to_string)
    })
}

fn pnpm_name_version(key: &str) -> Option<(String, String)> {
    let key = key.trim().trim_start_matches('/');
    let key = key.split('(').next().unwrap_or(key);
    if key.contains('@') {
        let index = key.rfind('@')?;
        let name = &key[..index];
        let version = &key[index + 1..];
        if name.is_empty() || version.is_empty() {
            return None;
        }
        return Some((name.to_string(), version.to_string()));
    }
    let mut parts = key.split('/').collect::<Vec<_>>();
    if parts.len() < 2 {
        return None;
    }
    let version = parts.pop()?.to_string();
    let name = parts.join("/");
    Some((name, version))
}

fn resolve_pnpm_targets(lock: &mut LockGraph) {
    let by_name_version = lock
        .nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (format!("{}@{}", node.normalized_name, node.version), index))
        .collect::<BTreeMap<_, _>>();
    for index in 0..lock.nodes.len() {
        let mut edges = std::mem::take(&mut lock.nodes[index].edges);
        for edge in &mut edges {
            let requirement = edge.requirement.clone().unwrap_or_default();
            let requirement = requirement.split('(').next().unwrap_or(&requirement);
            let key = format!(
                "{}@{}",
                normalize_name(Ecosystem::Npm, &edge.name),
                requirement
            );
            if let Some(target) = by_name_version.get(&key).copied() {
                edge.target = Some(target);
            }
        }
        lock.nodes[index].edges = edges;
    }
    resolve_targets_by_name(lock);
}

fn resolve_targets_by_name(lock: &mut LockGraph) {
    let nodes = lock
        .nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (node.normalized_name.clone(), node.version.clone(), index))
        .collect::<Vec<_>>();
    for index in 0..lock.nodes.len() {
        let mut edges = std::mem::take(&mut lock.nodes[index].edges);
        for edge in &mut edges {
            if edge.target.is_some() {
                continue;
            }
            let candidates = nodes
                .iter()
                .filter(|(name, _, _)| name == &edge.normalized_name)
                .collect::<Vec<_>>();
            if candidates.len() == 1 {
                edge.target = Some(candidates[0].2);
            } else if let Some(requirement) = &edge.requirement {
                let matching = candidates
                    .iter()
                    .filter(|(_, version, _)| version_satisfies(version, requirement))
                    .collect::<Vec<_>>();
                if matching.len() == 1 {
                    edge.target = Some(matching[0].2);
                } else if let Some(first) = matching.first() {
                    edge.target = Some(first.2);
                }
            }
        }
        lock.nodes[index].edges = edges;
    }
}

fn mark_top_level_by_incoming(lock: &mut LockGraph) {
    let mut incoming = BTreeSet::new();
    for node in &lock.nodes {
        for edge in &node.edges {
            if let Some(target) = edge.target {
                incoming.insert(target);
            }
        }
        for edges in node.extras.values() {
            for edge in edges {
                if let Some(target) = edge.target {
                    incoming.insert(target);
                }
            }
        }
    }
    for (index, node) in lock.nodes.iter_mut().enumerate() {
        // Hoisted transitive packages still have a top-level `node_modules/<name>`
        // path, but they are not direct project dependencies. Recompute the flag
        // from incoming edges so root inference does not invent extra root edges.
        node.top_level = !incoming.contains(&index);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scoped_yarn_patterns() {
        let (name, range) = split_yarn_pattern("@types/node@^20.0.0").unwrap();
        assert_eq!(name, "@types/node");
        assert_eq!(range, "^20.0.0");
    }

    #[test]
    fn parses_pnpm_keys() {
        let (name, version) = pnpm_name_version("/express/4.18.2").unwrap();
        assert_eq!(name, "express");
        assert_eq!(version, "4.18.2");
        let (name, version) = pnpm_name_version("@scope/pkg@1.2.3(peer@1.0.0)").unwrap();
        assert_eq!(name, "@scope/pkg");
        assert_eq!(version, "1.2.3");
    }

    #[test]
    fn resolves_nearest_node_modules() {
        let map = BTreeMap::from([
            ("node_modules/a".to_string(), 0usize),
            ("node_modules/a/node_modules/b".to_string(), 1usize),
            ("node_modules/b".to_string(), 2usize),
        ]);
        assert_eq!(
            resolve_package_path(&map, "node_modules/a", "b").as_deref(),
            Some("node_modules/a/node_modules/b")
        );
        assert_eq!(
            resolve_package_path(&map, "node_modules/a/node_modules/b", "a").as_deref(),
            Some("node_modules/a")
        );
    }
}
