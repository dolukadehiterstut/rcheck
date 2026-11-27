//! npm registry metadata extraction.

use std::collections::BTreeSet;

use crate::core::package::{normalize_name, DependencyType, Ecosystem};
use crate::ecosystems::ExtractedDependency;
use crate::registry::RegistryPackage;

/// Extract dependency edges from npm package metadata.
///
/// Optional dependencies are included only when requested. Peer dependencies
/// are never assumed to be installed and are included only when requested.
pub fn extract_dependencies(
    package: &RegistryPackage,
    include_optional: bool,
    include_peer: bool,
) -> (Vec<ExtractedDependency>, Vec<String>) {
    let mut dependencies = Vec::new();
    let mut optional_names = BTreeSet::new();
    for name in package.optional_dependencies.keys() {
        // Optional entries take precedence over regular dependency entries, even
        // when optional dependencies are excluded from the traversal.
        optional_names.insert(normalize_name(Ecosystem::Npm, name));
    }
    if include_optional {
        for (name, requirement) in &package.optional_dependencies {
            dependencies.push(ExtractedDependency {
                name: name.clone(),
                requirement: Some(requirement.clone()),
                extras: Vec::new(),
                dependency_type: DependencyType::Optional,
                marker: Some("optionalDependency".to_string()),
                url: None,
            });
        }
    }
    for (name, requirement) in &package.dependencies {
        if optional_names.contains(&normalize_name(Ecosystem::Npm, name)) {
            continue;
        }
        dependencies.push(ExtractedDependency {
            name: name.clone(),
            requirement: Some(requirement.clone()),
            extras: Vec::new(),
            dependency_type: DependencyType::Runtime,
            marker: None,
            url: None,
        });
    }
    if include_peer {
        for (name, requirement) in &package.peer_dependencies {
            let optional = package
                .peer_dependencies_meta
                .get(name)
                .copied()
                .unwrap_or(false);
            dependencies.push(ExtractedDependency {
                name: name.clone(),
                requirement: Some(requirement.clone()),
                extras: Vec::new(),
                dependency_type: DependencyType::Peer,
                marker: optional.then(|| "optional peer dependency".to_string()),
                url: None,
            });
        }
    }
    let warnings = Vec::new();
    (dependencies, warnings)
}

/// Normalize an npm dependency name.
pub fn normalized(name: &str) -> String {
    normalize_name(Ecosystem::Npm, name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn extracts_optional_and_peer_only_when_requested() {
        let package = RegistryPackage {
            dependencies: BTreeMap::from([
                ("accepts".to_string(), "~1.3.8".to_string()),
                ("optional-thing".to_string(), "^1.0.0".to_string()),
            ]),
            optional_dependencies: BTreeMap::from([(
                "optional-thing".to_string(),
                "^2.0.0".to_string(),
            )]),
            peer_dependencies: BTreeMap::from([("react".to_string(), ">=17".to_string())]),
            ..RegistryPackage::default()
        };

        let (dependencies, _) = extract_dependencies(&package, false, false);
        assert_eq!(dependencies.len(), 1);
        assert_eq!(dependencies[0].name, "accepts");

        let (dependencies, _) = extract_dependencies(&package, true, true);
        let names = dependencies
            .iter()
            .map(|dependency| dependency.name.as_str())
            .collect::<Vec<_>>();
        assert!(names.contains(&"optional-thing"));
        assert!(names.contains(&"react"));
        assert_eq!(
            dependencies
                .iter()
                .filter(|dependency| dependency.name == "optional-thing")
                .count(),
            1
        );
    }
}
