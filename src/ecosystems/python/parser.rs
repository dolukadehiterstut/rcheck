//! Python manifest parsers: requirements.txt, pyproject.toml, Pipfile, setup.cfg.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use pep508_rs::{Requirement, VersionOrUrl};
use serde_json::Value as JsonValue;
use toml::Value as TomlValue;

use crate::core::dependency::{DependencySpec, ParsedProject};
use crate::core::package::{normalize_python_name, DependencyType, Ecosystem};
use crate::ecosystems::python::lockfile;
use crate::ecosystems::python::metadata::marker_environment;
use crate::errors::{RcheckError, Result};
use crate::registry::exact_python_version;

/// Parse all supported Python manifests and lockfiles in a project root.
pub fn parse_project(
    root: &Path,
    include_dev: bool,
    include_optional: bool,
) -> Result<ParsedProject> {
    let mut project = ParsedProject::new(Ecosystem::PyPI);
    let canonical_root = root
        .canonicalize()
        .map_err(|error| RcheckError::io(root, error))?;

    let requirements = root.join("requirements.txt");
    if requirements.is_file() {
        let mut visited = BTreeSet::new();
        parse_requirements_file(
            &canonical_root,
            &requirements,
            DependencyType::Runtime,
            include_dev,
            &mut project,
            &mut visited,
            0,
        )?;
    }

    let requirements_dev = root.join("requirements-dev.txt");
    if requirements_dev.is_file() {
        if include_dev {
            let mut visited = BTreeSet::new();
            parse_requirements_file(
                &canonical_root,
                &requirements_dev,
                DependencyType::Development,
                include_dev,
                &mut project,
                &mut visited,
                0,
            )?;
        } else {
            project.warnings.push(
                "requirements-dev.txt found; skipped because --include-dev was not set".to_string(),
            );
        }
    }

    let pyproject = root.join("pyproject.toml");
    if pyproject.is_file() {
        parse_pyproject(
            &canonical_root,
            &pyproject,
            include_dev,
            include_optional,
            &mut project,
        )?;
    }

    let setup_cfg = root.join("setup.cfg");
    if setup_cfg.is_file() {
        parse_setup_cfg(&setup_cfg, include_optional, &mut project)?;
    }

    let pipfile = root.join("Pipfile");
    if pipfile.is_file() {
        parse_pipfile(&pipfile, include_dev, include_optional, &mut project)?;
    }

    let pipfile_lock = root.join("Pipfile.lock");
    if pipfile_lock.is_file() {
        parse_pipfile_lock(&pipfile_lock, include_dev, &mut project)?;
    }

    let uv_lock = root.join("uv.lock");
    let poetry_lock = root.join("poetry.lock");
    if uv_lock.is_file() && poetry_lock.is_file() {
        project.warnings.push(
            "both uv.lock and poetry.lock exist; uv.lock is used as the Python lockfile"
                .to_string(),
        );
    }
    if uv_lock.is_file() {
        project.lock = Some(lockfile::parse_uv_lock(&uv_lock)?);
        project.lockfiles.push(uv_lock);
    } else if poetry_lock.is_file() {
        project.lock = Some(lockfile::parse_poetry_lock(&poetry_lock)?);
        project.lockfiles.push(poetry_lock);
    }

    apply_overrides(&mut project);
    dedupe_direct(&mut project);
    Ok(project)
}

fn apply_overrides(project: &mut ParsedProject) {
    for spec in &mut project.direct {
        if spec.locked_version.is_none() {
            if let Some(version) = project.version_overrides.get(&spec.normalized_name) {
                spec.locked_version = Some(version.clone());
            }
        }
    }
}

fn dedupe_direct(project: &mut ParsedProject) {
    let mut seen = BTreeSet::new();
    project.direct.retain(|spec| {
        seen.insert((
            spec.normalized_name.clone(),
            spec.requirement.clone(),
            spec.dependency_type,
            spec.direct_url.clone(),
        ))
    });
}

#[allow(clippy::too_many_arguments)]
fn parse_requirements_file(
    root: &Path,
    path: &Path,
    dependency_type: DependencyType,
    include_dev: bool,
    project: &mut ParsedProject,
    visited: &mut BTreeSet<PathBuf>,
    depth: usize,
) -> Result<()> {
    if depth > 10 {
        project.warnings.push(format!(
            "requirements include depth exceeded at {}",
            path.display()
        ));
        return Ok(());
    }
    let canonical = match path.canonicalize() {
        Ok(path) => path,
        Err(error) => {
            project
                .warnings
                .push(format!("cannot read {}: {error}", path.display()));
            return Ok(());
        }
    };
    if !canonical.starts_with(root) {
        project.warnings.push(format!(
            "refusing to follow requirements include outside the project: {}",
            path.display()
        ));
        return Ok(());
    }
    if !visited.insert(canonical.clone()) {
        project
            .warnings
            .push(format!("requirements include cycle at {}", path.display()));
        return Ok(());
    }
    let content =
        fs::read_to_string(&canonical).map_err(|error| RcheckError::io(&canonical, error))?;
    project.files.push(canonical.clone());

    for line in logical_lines(&content) {
        let line = strip_comment(&line);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(include) = option_value(line, &["-r", "--requirement"]) {
            let include_path = canonical
                .parent()
                .unwrap_or(root)
                .join(include.trim().trim_matches('"').trim_matches('\''));
            parse_requirements_file(
                root,
                &include_path,
                dependency_type,
                include_dev,
                project,
                visited,
                depth + 1,
            )?;
            continue;
        }
        if let Some(constraint) = option_value(line, &["-c", "--constraint"]) {
            let constraint_path = canonical
                .parent()
                .unwrap_or(root)
                .join(constraint.trim().trim_matches('"').trim_matches('\''));
            parse_constraints_file(root, &constraint_path, project, depth + 1)?;
            continue;
        }
        if line.starts_with("-e") || line.starts_with("--editable") {
            let editable = line
                .trim_start_matches("-e")
                .trim_start_matches("--editable")
                .trim();
            let name = editable
                .split("#egg=")
                .nth(1)
                .and_then(|value| value.split('&').next())
                .map(normalize_python_name);
            if let Some(name) = name {
                let mut spec = DependencySpec::new(Ecosystem::PyPI, name, None, dependency_type);
                spec.direct_url = Some(editable.to_string());
                spec.source_file = Some(canonical.clone());
                project.direct.push(spec);
            } else {
                project.warnings.push(format!(
                    "editable dependency cannot be resolved statically: {editable}"
                ));
            }
            continue;
        }
        if line.starts_with('-') {
            continue;
        }
        let line = line.split(" --hash").next().unwrap_or(line);
        match parse_pep508(line, dependency_type, &canonical) {
            Ok(Some(spec)) => {
                if let Some(version) = &spec.locked_version {
                    project
                        .version_overrides
                        .insert(spec.normalized_name.clone(), version.clone());
                }
                project.direct.push(spec);
            }
            Ok(None) => {}
            Err(message) => project.warnings.push(message),
        }
    }
    let _ = include_dev;
    Ok(())
}

fn parse_constraints_file(
    root: &Path,
    path: &Path,
    project: &mut ParsedProject,
    depth: usize,
) -> Result<()> {
    if depth > 10 {
        return Ok(());
    }
    let Ok(canonical) = path.canonicalize() else {
        project
            .warnings
            .push(format!("cannot read constraints file {}", path.display()));
        return Ok(());
    };
    if !canonical.starts_with(root) {
        project.warnings.push(format!(
            "refusing to follow constraints file outside the project: {}",
            path.display()
        ));
        return Ok(());
    }
    let content =
        fs::read_to_string(&canonical).map_err(|error| RcheckError::io(&canonical, error))?;
    project.files.push(canonical.clone());
    for line in logical_lines(&content) {
        let line = strip_comment(&line);
        let line = line.trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        if let Ok(requirement) = Requirement::<pep508_rs::VerbatimUrl>::from_str(line) {
            if let Some(VersionOrUrl::VersionSpecifier(specifiers)) = &requirement.version_or_url {
                let text = specifiers.to_string();
                if let Some(version) = exact_python_version(&text) {
                    project
                        .version_overrides
                        .insert(normalize_python_name(requirement.name.as_ref()), version);
                }
            }
        }
    }
    Ok(())
}

fn logical_lines(content: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for line in content.lines() {
        let trimmed = line.trim_end();
        if let Some(prefix) = trimmed.strip_suffix('\\') {
            current.push_str(prefix);
            current.push(' ');
        } else {
            current.push_str(line);
            lines.push(std::mem::take(&mut current));
        }
    }
    if !current.trim().is_empty() {
        lines.push(current);
    }
    lines
}

fn strip_comment(line: &str) -> &str {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return "";
    }
    match line.find(" #") {
        Some(index) => &line[..index],
        None => line,
    }
}

fn option_value<'a>(line: &'a str, options: &[&str]) -> Option<&'a str> {
    for option in options {
        if let Some(rest) = line.strip_prefix(option) {
            let rest = rest.trim_start_matches('=').trim();
            if !rest.is_empty() {
                return Some(rest);
            }
        }
    }
    None
}

fn parse_pep508(
    raw: &str,
    dependency_type: DependencyType,
    source_file: &Path,
) -> std::result::Result<Option<DependencySpec>, String> {
    let requirement = Requirement::<pep508_rs::VerbatimUrl>::from_str(raw).map_err(|error| {
        format!(
            "invalid Python requirement '{raw}' in {}: {error}",
            source_file.display()
        )
    })?;
    if !requirement.evaluate_markers(marker_environment(), &[]) {
        return Ok(None);
    }
    let name = requirement.name.as_ref().to_string();
    let mut spec = DependencySpec::new(Ecosystem::PyPI, name, None, dependency_type);
    spec.extras = requirement.extras.iter().map(ToString::to_string).collect();
    spec.source_file = Some(source_file.to_path_buf());
    match &requirement.version_or_url {
        Some(VersionOrUrl::VersionSpecifier(specifiers)) => {
            let text = specifiers.to_string();
            if !text.is_empty() {
                if let Some(version) = exact_python_version(&text) {
                    spec.locked_version = Some(version);
                }
                spec.requirement = Some(text);
            }
        }
        Some(VersionOrUrl::Url(url)) => {
            spec.direct_url = Some(url.to_string());
        }
        None => {}
    }
    Ok(Some(spec))
}

fn parse_pyproject(
    root: &Path,
    path: &Path,
    include_dev: bool,
    include_optional: bool,
    project: &mut ParsedProject,
) -> Result<()> {
    let content = fs::read_to_string(path).map_err(|error| RcheckError::io(path, error))?;
    let document: TomlValue =
        toml::from_str(&content).map_err(|error| RcheckError::parse(path, error.to_string()))?;
    project.files.push(path.to_path_buf());

    if let Some(table) = document.get("project").and_then(TomlValue::as_table) {
        if let Some(name) = table.get("name").and_then(TomlValue::as_str) {
            project.project_name = Some(name.to_string());
        }
        if let Some(dependencies) = table.get("dependencies").and_then(TomlValue::as_array) {
            for dependency in dependencies.iter().filter_map(TomlValue::as_str) {
                push_pep508(project, dependency, DependencyType::Runtime, path);
            }
        }
        if include_optional {
            if let Some(optional) = table
                .get("optional-dependencies")
                .and_then(TomlValue::as_table)
            {
                for dependencies in optional.values() {
                    if let Some(dependencies) = dependencies.as_array() {
                        for dependency in dependencies.iter().filter_map(TomlValue::as_str) {
                            push_pep508(project, dependency, DependencyType::Optional, path);
                        }
                    }
                }
            }
        }
    }

    if let Some(requires) = document
        .get("build-system")
        .and_then(|value| value.get("requires"))
        .and_then(TomlValue::as_array)
    {
        for dependency in requires.iter().filter_map(TomlValue::as_str) {
            push_pep508(project, dependency, DependencyType::Build, path);
        }
    }

    if let Some(dependency_groups) = document
        .get("dependency-groups")
        .and_then(TomlValue::as_table)
    {
        for (group, dependencies) in dependency_groups {
            let dependency_type = if is_dev_group(group) {
                if !include_dev {
                    continue;
                }
                DependencyType::Development
            } else {
                if !include_optional {
                    continue;
                }
                DependencyType::Optional
            };
            if let Some(dependencies) = dependencies.as_array() {
                for dependency in dependencies.iter().filter_map(TomlValue::as_str) {
                    push_pep508(project, dependency, dependency_type, path);
                }
            }
        }
    }

    if let Some(poetry) = document
        .get("tool")
        .and_then(|value| value.get("poetry"))
        .and_then(TomlValue::as_table)
    {
        if project.project_name.is_none() {
            if let Some(name) = poetry.get("name").and_then(TomlValue::as_str) {
                project.project_name = Some(name.to_string());
            }
        }
        if let Some(dependencies) = poetry.get("dependencies").and_then(TomlValue::as_table) {
            for (name, value) in dependencies {
                if name == "python" {
                    continue;
                }
                push_poetry_dependency(
                    project,
                    name,
                    value,
                    DependencyType::Runtime,
                    include_optional,
                    path,
                );
            }
        }
        if include_dev {
            if let Some(dependencies) = poetry.get("dev-dependencies").and_then(TomlValue::as_table)
            {
                for (name, value) in dependencies {
                    push_poetry_dependency(
                        project,
                        name,
                        value,
                        DependencyType::Development,
                        include_optional,
                        path,
                    );
                }
            }
            if let Some(groups) = poetry.get("group").and_then(TomlValue::as_table) {
                for (group, value) in groups {
                    if !is_dev_group(group) {
                        continue;
                    }
                    if let Some(dependencies) =
                        value.get("dependencies").and_then(TomlValue::as_table)
                    {
                        for (name, dependency) in dependencies {
                            push_poetry_dependency(
                                project,
                                name,
                                dependency,
                                DependencyType::Development,
                                include_optional,
                                path,
                            );
                        }
                    }
                }
            }
        }
    }

    if let Some(pdm) = document
        .get("tool")
        .and_then(|value| value.get("pdm"))
        .and_then(TomlValue::as_table)
    {
        if include_dev {
            if let Some(groups) = pdm.get("dev-dependencies").and_then(TomlValue::as_table) {
                for dependencies in groups.values() {
                    if let Some(dependencies) = dependencies.as_array() {
                        for dependency in dependencies.iter().filter_map(TomlValue::as_str) {
                            push_pep508(project, dependency, DependencyType::Development, path);
                        }
                    }
                }
            }
        }
    }

    let _ = root;
    Ok(())
}

fn is_dev_group(group: &str) -> bool {
    matches!(
        group.to_ascii_lowercase().as_str(),
        "dev" | "develop" | "development" | "test" | "tests" | "lint" | "docs" | "typing"
    )
}

fn push_pep508(
    project: &mut ParsedProject,
    raw: &str,
    dependency_type: DependencyType,
    source_file: &Path,
) {
    match parse_pep508(raw, dependency_type, source_file) {
        Ok(Some(spec)) => {
            if let Some(version) = &spec.locked_version {
                project
                    .version_overrides
                    .insert(spec.normalized_name.clone(), version.clone());
            }
            project.direct.push(spec);
        }
        Ok(None) => {}
        Err(message) => project.warnings.push(message),
    }
}

fn push_poetry_dependency(
    project: &mut ParsedProject,
    name: &str,
    value: &TomlValue,
    dependency_type: DependencyType,
    include_optional: bool,
    source_file: &Path,
) {
    match value {
        TomlValue::String(constraint) => {
            let Some(requirement) = poetry_constraint_to_pep440(constraint) else {
                return;
            };
            let mut spec =
                DependencySpec::new(Ecosystem::PyPI, name, Some(requirement), dependency_type);
            spec.source_file = Some(source_file.to_path_buf());
            if let Some(version) = &spec.locked_version {
                project
                    .version_overrides
                    .insert(spec.normalized_name.clone(), version.clone());
            }
            project.direct.push(spec);
        }
        TomlValue::Table(table) => {
            let optional = table
                .get("optional")
                .and_then(TomlValue::as_bool)
                .unwrap_or(false);
            if optional && !include_optional {
                return;
            }
            let actual_type = if optional {
                DependencyType::Optional
            } else {
                dependency_type
            };
            let markers = table.get("markers").and_then(TomlValue::as_str);
            let constraint = table
                .get("version")
                .and_then(TomlValue::as_str)
                .unwrap_or("*");
            let requirement = poetry_constraint_to_pep440(constraint);
            let mut spec = DependencySpec::new(Ecosystem::PyPI, name, requirement, actual_type);
            spec.source_file = Some(source_file.to_path_buf());
            spec.extras = table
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
            if let Some(git) = table.get("git").and_then(TomlValue::as_str) {
                spec.direct_url = Some(format!("git+{git}"));
            } else if let Some(path) = table.get("path").and_then(TomlValue::as_str) {
                spec.direct_url = Some(format!("path:{path}"));
            } else if let Some(url) = table.get("url").and_then(TomlValue::as_str) {
                spec.direct_url = Some(url.to_string());
            }
            if let Some(markers) = markers {
                if !marker_allows(markers, &spec.extras) {
                    return;
                }
            }
            if let Some(version) = &spec.locked_version {
                project
                    .version_overrides
                    .insert(spec.normalized_name.clone(), version.clone());
            }
            project.direct.push(spec);
        }
        TomlValue::Array(entries) => {
            for entry in entries {
                push_poetry_dependency(
                    project,
                    name,
                    entry,
                    dependency_type,
                    include_optional,
                    source_file,
                );
            }
        }
        _ => {}
    }
}

fn marker_allows(marker: &str, extras: &[String]) -> bool {
    let raw = format!("placeholder ; {marker}");
    match Requirement::<pep508_rs::VerbatimUrl>::from_str(&raw) {
        Ok(requirement) => {
            let extras = extras
                .iter()
                .filter_map(|extra| pep508_rs::ExtraName::from_str(extra).ok())
                .collect::<Vec<_>>();
            requirement.evaluate_markers(marker_environment(), &extras)
        }
        Err(_) => true,
    }
}

/// Convert Poetry's caret/tilde/exact constraints to PEP 440 specifiers.
pub fn poetry_constraint_to_pep440(constraint: &str) -> Option<String> {
    let constraint = constraint.trim();
    if constraint.is_empty() || constraint == "*" {
        return None;
    }
    if constraint.starts_with('^') {
        let version = constraint.trim_start_matches('^');
        return caret_to_range(version);
    }
    if constraint.starts_with('~') && !constraint.starts_with("~=") {
        let version = constraint.trim_start_matches('~');
        return tilde_to_range(version);
    }
    if constraint.contains('*') {
        if constraint.starts_with("==") {
            return Some(constraint.to_string());
        }
        return Some(format!("=={constraint}"));
    }
    let first = constraint.chars().next().unwrap_or_default();
    if first.is_ascii_digit() {
        if constraint.contains(',') {
            return Some(constraint.to_string());
        }
        return Some(format!("=={constraint}"));
    }
    Some(constraint.to_string())
}

fn caret_to_range(version: &str) -> Option<String> {
    let parts = numeric_parts(version)?;
    let upper = match parts.as_slice() {
        [major, _, _] if *major > 0 => format!("{}.0.0", major + 1),
        [0, minor, _] if *minor > 0 => format!("0.{}.0", minor + 1),
        [0, 0, patch] => format!("0.0.{}", patch + 1),
        [major] => format!("{}.0.0", major + 1),
        [major, _] => format!("{}.0.0", major + 1),
        _ => return None,
    };
    Some(format!(">={version},<{upper}"))
}

fn tilde_to_range(version: &str) -> Option<String> {
    let parts = numeric_parts(version)?;
    let upper = match parts.as_slice() {
        [major, _, _] => format!("{}.{}.0", major, parts.get(1).copied().unwrap_or(0) + 1),
        [major, minor] => format!("{}.{}.0", major, minor + 1),
        [major] => format!("{}.0.0", major + 1),
        _ => return None,
    };
    Some(format!(">={version},<{upper}"))
}

fn numeric_parts(version: &str) -> Option<Vec<u64>> {
    let version = version.split(['-', '+']).next().unwrap_or(version).trim();
    let parts = version
        .split('.')
        .map(|part| part.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    Some(parts)
}

fn parse_setup_cfg(path: &Path, include_optional: bool, project: &mut ParsedProject) -> Result<()> {
    let content = fs::read_to_string(path).map_err(|error| RcheckError::io(path, error))?;
    project.files.push(path.to_path_buf());
    let sections = parse_ini(&content);
    if let Some(options) = sections.get("options") {
        if let Some(install_requires) = options.get("install_requires") {
            for line in install_requires.lines() {
                let line = strip_comment(line).trim();
                if !line.is_empty() {
                    push_pep508(project, line, DependencyType::Runtime, path);
                }
            }
        }
    }
    if include_optional {
        if let Some(extras) = sections.get("options.extras_require") {
            for requirements in extras.values() {
                for line in requirements.lines() {
                    let line = strip_comment(line).trim();
                    if !line.is_empty() {
                        push_pep508(project, line, DependencyType::Optional, path);
                    }
                }
            }
        }
    }
    Ok(())
}

fn parse_ini(content: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current_section = String::new();
    let mut current_key: Option<String> = None;
    for line in content.lines() {
        if line.trim().is_empty()
            || line.trim_start().starts_with('#')
            || line.trim_start().starts_with(';')
        {
            continue;
        }
        if line.trim_start().starts_with('[') && line.trim_end().ends_with(']') {
            current_section = line
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            sections.entry(current_section.clone()).or_default();
            current_key = None;
            continue;
        }
        if line.starts_with([' ', '\t']) {
            if let Some(key) = &current_key {
                let entry = sections
                    .entry(current_section.clone())
                    .or_default()
                    .entry(key.clone())
                    .or_default();
                if !entry.is_empty() {
                    entry.push('\n');
                }
                entry.push_str(line.trim());
            }
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim().to_string();
            let value = value.trim().to_string();
            sections
                .entry(current_section.clone())
                .or_default()
                .insert(key.clone(), value);
            current_key = Some(key);
        }
    }
    sections
}

fn parse_pipfile(
    path: &Path,
    include_dev: bool,
    include_optional: bool,
    project: &mut ParsedProject,
) -> Result<()> {
    let content = fs::read_to_string(path).map_err(|error| RcheckError::io(path, error))?;
    let document: TomlValue =
        toml::from_str(&content).map_err(|error| RcheckError::parse(path, error.to_string()))?;
    project.files.push(path.to_path_buf());
    if let Some(packages) = document.get("packages").and_then(TomlValue::as_table) {
        for (name, value) in packages {
            push_pipfile_dependency(
                project,
                name,
                value,
                DependencyType::Runtime,
                include_optional,
                path,
            );
        }
    }
    if include_dev {
        if let Some(packages) = document.get("dev-packages").and_then(TomlValue::as_table) {
            for (name, value) in packages {
                push_pipfile_dependency(
                    project,
                    name,
                    value,
                    DependencyType::Development,
                    include_optional,
                    path,
                );
            }
        }
    }
    Ok(())
}

fn push_pipfile_dependency(
    project: &mut ParsedProject,
    name: &str,
    value: &TomlValue,
    dependency_type: DependencyType,
    include_optional: bool,
    source_file: &Path,
) {
    match value {
        TomlValue::String(constraint) => {
            let requirement = if constraint.trim() == "*" {
                None
            } else {
                Some(constraint.to_string())
            };
            let mut spec = DependencySpec::new(Ecosystem::PyPI, name, requirement, dependency_type);
            spec.source_file = Some(source_file.to_path_buf());
            project.direct.push(spec);
        }
        TomlValue::Table(table) => {
            let optional = table
                .get("optional")
                .and_then(TomlValue::as_bool)
                .unwrap_or(false);
            if optional && !include_optional {
                return;
            }
            let actual_type = if optional {
                DependencyType::Optional
            } else {
                dependency_type
            };
            let constraint = table
                .get("version")
                .and_then(TomlValue::as_str)
                .unwrap_or("*");
            let requirement = if constraint.trim() == "*" {
                None
            } else {
                Some(constraint.to_string())
            };
            let mut spec = DependencySpec::new(Ecosystem::PyPI, name, requirement, actual_type);
            spec.source_file = Some(source_file.to_path_buf());
            spec.extras = table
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
                if !marker_allows(markers, &spec.extras) {
                    return;
                }
            }
            if let Some(git) = table.get("git").and_then(TomlValue::as_str) {
                spec.direct_url = Some(format!("git+{git}"));
            } else if let Some(path) = table.get("path").and_then(TomlValue::as_str) {
                spec.direct_url = Some(format!("path:{path}"));
            } else if let Some(url) = table.get("url").and_then(TomlValue::as_str) {
                spec.direct_url = Some(url.to_string());
            }
            project.direct.push(spec);
        }
        _ => {}
    }
}

fn parse_pipfile_lock(path: &Path, include_dev: bool, project: &mut ParsedProject) -> Result<()> {
    let content = fs::read_to_string(path).map_err(|error| RcheckError::io(path, error))?;
    let document: JsonValue = serde_json::from_str(&content)
        .map_err(|error| RcheckError::parse(path, error.to_string()))?;
    project.lockfiles.push(path.to_path_buf());
    project.files.push(path.to_path_buf());
    if let Some(default) = document.get("default").and_then(JsonValue::as_object) {
        collect_pipfile_lock_versions(default, project);
    }
    if include_dev {
        if let Some(develop) = document.get("develop").and_then(JsonValue::as_object) {
            collect_pipfile_lock_versions(develop, project);
        }
    }
    Ok(())
}

fn collect_pipfile_lock_versions(
    packages: &serde_json::Map<String, JsonValue>,
    project: &mut ParsedProject,
) {
    for (name, value) in packages {
        let Some(version) = value.get("version").and_then(JsonValue::as_str) else {
            continue;
        };
        if let Some(version) = exact_python_version(version) {
            project
                .version_overrides
                .insert(normalize_python_name(name), version);
        }
    }
}

/// Parse a requirement string for use by tests and other modules.
pub fn parse_requirement_for_test(
    raw: &str,
    dependency_type: DependencyType,
    source_file: &Path,
) -> std::result::Result<Option<DependencySpec>, String> {
    parse_pep508(raw, dependency_type, source_file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_poetry_constraints() {
        assert_eq!(
            poetry_constraint_to_pep440("^1.2.3").as_deref(),
            Some(">=1.2.3,<2.0.0")
        );
        assert_eq!(
            poetry_constraint_to_pep440("^0.2.3").as_deref(),
            Some(">=0.2.3,<0.3.0")
        );
        assert_eq!(
            poetry_constraint_to_pep440("~1.2.3").as_deref(),
            Some(">=1.2.3,<1.3.0")
        );
        assert_eq!(
            poetry_constraint_to_pep440("2.31.0").as_deref(),
            Some("==2.31.0")
        );
        assert_eq!(poetry_constraint_to_pep440("*"), None);
    }

    #[test]
    fn parses_ini_continuations() {
        let ini = "[options]\ninstall_requires =\n    requests>=2\n    flask\n";
        let sections = parse_ini(ini);
        let value = &sections["options"]["install_requires"];
        assert!(value.contains("requests>=2"));
        assert!(value.contains("flask"));
    }
}
