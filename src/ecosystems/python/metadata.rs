//! Python registry metadata extraction (PEP 508 / environment markers).

use std::str::FromStr;
use std::sync::OnceLock;

use pep508_rs::{
    ExtraName, MarkerEnvironment, MarkerEnvironmentBuilder, Requirement, VersionOrUrl,
};

use crate::core::package::{normalize_python_name, DependencyType};
use crate::ecosystems::ExtractedDependency;
use crate::registry::RegistryPackage;

/// Fixed marker environment used for static analysis.
///
/// RCheck does not execute the scanned project, so it cannot know the exact
/// Python interpreter used. A modern CPython 3.11 environment is assumed and
/// this assumption is documented in the README.
pub fn marker_environment() -> &'static MarkerEnvironment {
    static ENVIRONMENT: OnceLock<MarkerEnvironment> = OnceLock::new();
    ENVIRONMENT.get_or_init(|| {
        let os = std::env::consts::OS;
        let (os_name, sys_platform, platform_system) = match os {
            "windows" => ("nt", "win32", "Windows"),
            "macos" => ("posix", "darwin", "Darwin"),
            _ => ("posix", "linux", "Linux"),
        };
        let machine = match std::env::consts::ARCH {
            "x86_64" => "x86_64",
            "aarch64" => "aarch64",
            "x86" => "i686",
            other => other,
        };
        MarkerEnvironment::try_from(MarkerEnvironmentBuilder {
            implementation_name: "cpython",
            implementation_version: "3.11.9",
            os_name,
            platform_machine: machine,
            platform_python_implementation: "CPython",
            platform_release: "",
            platform_system,
            platform_version: "",
            python_full_version: "3.11.9",
            python_version: "3.11",
            sys_platform,
        })
        .expect("static marker environment is valid")
    })
}

/// Extract active dependencies from `Requires-Dist` metadata.
///
/// Returns `(dependencies, warnings)`. Invalid requirement strings are skipped
/// with a warning instead of aborting the package.
pub fn extract_dependencies(
    package: &RegistryPackage,
    extras: &[String],
) -> (Vec<ExtractedDependency>, Vec<String>) {
    let environment = marker_environment();
    let extra_names = extras
        .iter()
        .filter_map(|extra| ExtraName::from_str(extra).ok())
        .collect::<Vec<_>>();
    let mut dependencies = Vec::new();
    let mut warnings = Vec::new();
    for raw in &package.requires_dist {
        let requirement = match Requirement::<pep508_rs::VerbatimUrl>::from_str(raw) {
            Ok(requirement) => requirement,
            Err(error) => {
                warnings.push(format!(
                    "invalid Requires-Dist entry for {}@{}: {raw} ({error})",
                    package.name, package.version
                ));
                continue;
            }
        };
        if !requirement.evaluate_markers(environment, &extra_names) {
            continue;
        }
        let name = requirement.name.as_ref().to_string();
        let (version_requirement, url) = match &requirement.version_or_url {
            Some(VersionOrUrl::VersionSpecifier(specifiers)) => {
                let text = specifiers.to_string();
                (if text.is_empty() { None } else { Some(text) }, None)
            }
            Some(VersionOrUrl::Url(url)) => (None, Some(url.to_string())),
            None => (None, None),
        };
        let dependency_extras = requirement
            .extras
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        dependencies.push(ExtractedDependency {
            name,
            requirement: version_requirement,
            extras: dependency_extras,
            dependency_type: DependencyType::Runtime,
            marker: requirement
                .marker
                .contents()
                .map(|contents| contents.to_string()),
            url,
        });
    }
    (dependencies, warnings)
}

/// Whether a package's `Requires-Python` admits the assumed interpreter.
pub fn requires_python_allows(package: &RegistryPackage) -> bool {
    let Some(requires_python) = &package.requires_python else {
        return true;
    };
    let Ok(specifiers) = pep440_rs::VersionSpecifiers::from_str(requires_python) else {
        return true;
    };
    let version: pep440_rs::Version = "3.11.9".parse().expect("static version");
    specifiers.contains(&version)
}

/// Normalize a Python dependency name from registry metadata.
pub fn normalized(name: &str) -> String {
    normalize_python_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(requires_dist: Vec<&str>) -> RegistryPackage {
        RegistryPackage {
            name: "demo".to_string(),
            version: "1.0.0".to_string(),
            ecosystem: crate::core::package::Ecosystem::PyPI,
            requires_dist: requires_dist.into_iter().map(ToString::to_string).collect(),
            ..RegistryPackage::default()
        }
    }

    #[test]
    fn evaluates_markers_and_extras() {
        let package = package(vec![
            "requests>=2.0",
            "pytest; extra == \"test\"",
            "tomli; python_version < \"3.8\"",
            "typing-extensions; python_version >= \"3.8\"",
        ]);
        let (dependencies, warnings) = extract_dependencies(&package, &[]);
        assert!(warnings.is_empty());
        let names = dependencies
            .iter()
            .map(|dependency| dependency.name.as_str())
            .collect::<Vec<_>>();
        assert!(names.contains(&"requests"));
        assert!(names.contains(&"typing-extensions"));
        assert!(!names.contains(&"pytest"));
        assert!(!names.contains(&"tomli"));

        let (with_extra, _) = extract_dependencies(&package, &["test".to_string()]);
        assert!(with_extra
            .iter()
            .any(|dependency| dependency.name == "pytest"));
    }

    #[test]
    fn skips_invalid_requirements() {
        let (dependencies, warnings) =
            extract_dependencies(&package(vec!["not a valid req !!!"]), &[]);
        assert!(dependencies.is_empty());
        assert_eq!(warnings.len(), 1);
    }
}
