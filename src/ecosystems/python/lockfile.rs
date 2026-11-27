//! Python lockfile parsers: poetry.lock and uv.lock.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::str::FromStr;

use pep508_rs::{ExtraName, MarkerTree};
use toml::Value as TomlValue;

use crate::core::dependency::{LockEdge, LockGraph, LockNode};
use crate::core::package::{normalize_python_name, DependencyType, Ecosystem};
use crate::ecosystems::python::metadata::marker_environment;
use crate::ecosystems::python::parser::poetry_constraint_to_pep440;
use crate::errors::{RcheckError, Result};
use crate::registry::version_satisfies;

/// Parse a Poetry lockfile (lock format v1/v2).
pub fn parse_poetry_lock(path: &Path) -> Result<LockGraph> {
    let content = fs::read_to_string(path).map_err(|error| RcheckError::io(path, error))?;
    let document: TomlValue =
        toml::from_str(&content).map_err(|error| RcheckError::parse(path, error.to_string()))?;
    let mut lock = LockGraph::new(Ecosystem::PyPI, path.to_path_buf());
    let Some(packages) = document.get("package").and_then(TomlValue::as_array) else {
        return Err(RcheckError::parse(
            path,
            "poetry.lock has no [[package]] entries",
        ));
    };
    for package in packages {
        let Some(name) = package.get("name").and_then(TomlValue::as_str) else {
            continue;
        };
        let Some(version) = package.get("version").and_then(TomlValue::as_str) else {
            lock.warnings
                .push(format!("poetry.lock package {name} has no version"));
            continue;
        };
        let mut node = LockNode::new(Ecosystem::PyPI, name, version);
        node.optional = package
            .get("optional")
            .and_then(TomlValue::as_bool)
            .unwrap_or(false);
        let groups = package
            .get("groups")
            .and_then(TomlValue::as_array)
            .map(|groups| {
                groups
                    .iter()
                    .filter_map(TomlValue::as_str)
                    .map(|group| group.to_ascii_lowercase())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        node.dev = !groups.is_empty()
            && groups
                .iter()
                .all(|group| matches!(group.as_str(), "dev" | "develop" | "test" | "tests"));
        node.integrity = package
            .get("files")
            .and_then(TomlValue::as_array)
            .and_then(|files| files.first())
            .and_then(|file| file.get("hash"))
            .and_then(TomlValue::as_str)
            .map(ToString::to_string);
        if let Some(dependencies) = package.get("dependencies").and_then(TomlValue::as_table) {
            for (dependency_name, value) in dependencies {
                collect_poetry_edges(&mut node, dependency_name, value, DependencyType::Runtime);
            }
        }
        if let Some(extras) = package.get("extras").and_then(TomlValue::as_table) {
            for (extra, entries) in extras {
                let mut edges = Vec::new();
                if let Some(entries) = entries.as_array() {
                    for entry in entries.iter().filter_map(TomlValue::as_str) {
                        if let Some(edge) = poetry_extra_edge(entry) {
                            edges.push(edge);
                        }
                    }
                }
                node.extras.insert(extra.to_ascii_lowercase(), edges);
            }
        }
        lock.push(node);
    }
    resolve_targets(&mut lock);
    Ok(lock)
}

fn collect_poetry_edges(
    node: &mut LockNode,
    name: &str,
    value: &TomlValue,
    dependency_type: DependencyType,
) {
    match value {
        TomlValue::String(constraint) => {
            node.edges.push(LockEdge::for_ecosystem(
                Ecosystem::PyPI,
                name,
                Some(constraint.clone()),
                dependency_type,
            ));
        }
        TomlValue::Table(table) => {
            let mut edge = LockEdge::for_ecosystem(
                Ecosystem::PyPI,
                name,
                table
                    .get("version")
                    .and_then(TomlValue::as_str)
                    .map(ToString::to_string),
                dependency_type,
            );
            edge.extras = table
                .get("extras")
                .and_then(TomlValue::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(TomlValue::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if let Some(markers) = table.get("markers").and_then(TomlValue::as_str) {
                if !marker_allows(markers) {
                    return;
                }
            }
            node.edges.push(edge);
        }
        TomlValue::Array(entries) => {
            for entry in entries {
                collect_poetry_edges(node, name, entry, dependency_type);
            }
        }
        _ => {}
    }
}

fn poetry_extra_edge(raw: &str) -> Option<LockEdge> {
    let raw = raw.trim();
    let without_parens = raw.replace(['(', ')'], " ");
    let mut parts = without_parens.split_whitespace();
    let head = parts.next()?;
    let (name, extras) = if let Some((name, rest)) = head.split_once('[') {
        (
            name,
            rest.trim_end_matches(']')
                .split(',')
                .map(|extra| extra.trim().to_string())
                .filter(|extra| !extra.is_empty())
                .collect::<Vec<_>>(),
        )
    } else {
        (head, Vec::new())
    };
    let requirement = parts.collect::<Vec<_>>().join(" ");
    let mut edge = LockEdge::for_ecosystem(
        Ecosystem::PyPI,
        name,
        if requirement.is_empty() {
            None
        } else {
            Some(requirement)
        },
        DependencyType::Runtime,
    );
    edge.extras = extras;
    Some(edge)
}

/// Parse a uv.lock file.
pub fn parse_uv_lock(path: &Path) -> Result<LockGraph> {
    let content = fs::read_to_string(path).map_err(|error| RcheckError::io(path, error))?;
    let document: TomlValue =
        toml::from_str(&content).map_err(|error| RcheckError::parse(path, error.to_string()))?;
    let mut lock = LockGraph::new(Ecosystem::PyPI, path.to_path_buf());
    let Some(packages) = document.get("package").and_then(TomlValue::as_array) else {
        return Err(RcheckError::parse(
            path,
            "uv.lock has no [[package]] entries",
        ));
    };
    for package in packages {
        let Some(name) = package.get("name").and_then(TomlValue::as_str) else {
            continue;
        };
        let Some(version) = package.get("version").and_then(TomlValue::as_str) else {
            lock.warnings
                .push(format!("uv.lock package {name} has no version"));
            continue;
        };
        let mut node = LockNode::new(Ecosystem::PyPI, name, version);
        let source = package.get("source");
        node.integrity = source
            .and_then(|source| source.get("sdist"))
            .and_then(|sdist| sdist.get("hash"))
            .and_then(TomlValue::as_str)
            .map(ToString::to_string);
        if let Some(dependencies) = package.get("dependencies").and_then(TomlValue::as_array) {
            for dependency in dependencies {
                if let Some(edge) = uv_edge(dependency, DependencyType::Runtime) {
                    node.edges.push(edge);
                }
            }
        }
        if let Some(optional) = package
            .get("optional-dependencies")
            .and_then(TomlValue::as_table)
        {
            for (extra, dependencies) in optional {
                let mut edges = Vec::new();
                if let Some(dependencies) = dependencies.as_array() {
                    for dependency in dependencies {
                        if let Some(edge) = uv_edge(dependency, DependencyType::Runtime) {
                            edges.push(edge);
                        }
                    }
                }
                node.extras.insert(extra.to_ascii_lowercase(), edges);
            }
        }
        if let Some(dev) = package
            .get("dev-dependencies")
            .and_then(TomlValue::as_table)
        {
            for dependencies in dev.values() {
                if let Some(dependencies) = dependencies.as_array() {
                    for dependency in dependencies {
                        if let Some(edge) = uv_edge(dependency, DependencyType::Development) {
                            node.edges.push(edge);
                        }
                    }
                }
            }
        }
        lock.push(node);
    }
    resolve_targets(&mut lock);
    Ok(lock)
}

fn uv_edge(value: &TomlValue, dependency_type: DependencyType) -> Option<LockEdge> {
    let name = value.get("name").and_then(TomlValue::as_str)?;
    if let Some(marker) = value.get("marker").and_then(TomlValue::as_str) {
        if !marker_allows(marker) {
            return None;
        }
    }
    let mut edge = LockEdge::for_ecosystem(
        Ecosystem::PyPI,
        name,
        value
            .get("version")
            .and_then(TomlValue::as_str)
            .map(ToString::to_string),
        dependency_type,
    );
    edge.extras = value
        .get("extra")
        .and_then(TomlValue::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(TomlValue::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    Some(edge)
}

fn marker_allows(marker: &str) -> bool {
    match MarkerTree::from_str(marker) {
        Ok(marker) => marker.evaluate(marker_environment(), &[] as &[ExtraName]),
        Err(_) => true,
    }
}

fn resolve_targets(lock: &mut LockGraph) {
    let mut incoming = BTreeSet::new();
    for index in 0..lock.nodes.len() {
        let mut edges = std::mem::take(&mut lock.nodes[index].edges);
        for edge in &mut edges {
            edge.target = choose_target(lock, edge);
        }
        let mut extras = std::mem::take(&mut lock.nodes[index].extras);
        for edges_for_extra in extras.values_mut() {
            for edge in edges_for_extra {
                edge.target = choose_target(lock, edge);
            }
        }
        for edge in &edges {
            if let Some(target) = edge.target {
                incoming.insert(target);
            }
        }
        for edges_for_extra in extras.values() {
            for edge in edges_for_extra {
                if let Some(target) = edge.target {
                    incoming.insert(target);
                }
            }
        }
        lock.nodes[index].edges = edges;
        lock.nodes[index].extras = extras;
    }
    for (index, node) in lock.nodes.iter_mut().enumerate() {
        node.top_level = !incoming.contains(&index);
    }
}

fn choose_target(lock: &LockGraph, edge: &LockEdge) -> Option<usize> {
    let candidates = lock.find_by_name(&edge.normalized_name);
    if candidates.len() == 1 {
        return candidates.first().copied();
    }
    if candidates.is_empty() {
        return None;
    }
    if let Some(requirement) = &edge.requirement {
        let pep440 =
            poetry_constraint_to_pep440(requirement).unwrap_or_else(|| requirement.clone());
        let matching = candidates
            .iter()
            .copied()
            .filter(|index| {
                version_satisfies(Ecosystem::PyPI, &lock.nodes[*index].version, &pep440)
            })
            .collect::<Vec<_>>();
        if matching.len() == 1 {
            return matching.first().copied();
        }
        if let Some(first) = matching.first() {
            return Some(*first);
        }
    }
    candidates.first().copied()
}

/// Normalize a Python lockfile package name (helper for tests).
pub fn normalized(name: &str) -> String {
    normalize_python_name(name)
}

/// Build an index of package name to versions, useful for diagnostics.
pub fn versions_by_name(lock: &LockGraph) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in &lock.nodes {
        map.entry(node.normalized_name.clone())
            .or_default()
            .push(node.version.clone());
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_poetry_extra_requirement() {
        let edge = poetry_extra_edge("PySocks (>=1.5.6,!=1.5.7)").unwrap();
        assert_eq!(edge.name, "PySocks");
        assert!(edge.requirement.unwrap().contains("1.5.6"));
    }
}
