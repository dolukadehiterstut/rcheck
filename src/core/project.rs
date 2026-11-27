//! Project root validation and ecosystem detection.

use std::fs;
use std::path::{Path, PathBuf};

use crate::core::package::{Ecosystem, EcosystemSelection};
use crate::errors::{RcheckError, Result};

/// A project root with detected ecosystems and manifest files.
#[derive(Debug, Clone)]
pub struct DetectedProject {
    /// Canonical project root.
    pub root: PathBuf,
    /// Project display name (directory name by default).
    pub name: String,
    /// Detected ecosystems, in stable order.
    pub ecosystems: Vec<Ecosystem>,
    /// Python manifest and lockfile paths.
    pub python_files: Vec<PathBuf>,
    /// npm manifest and lockfile paths.
    pub npm_files: Vec<PathBuf>,
    /// Detection warnings.
    pub warnings: Vec<String>,
}

const PYTHON_FILES: &[&str] = &[
    "requirements.txt",
    "requirements-dev.txt",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "Pipfile",
    "Pipfile.lock",
    "setup.cfg",
];

const NPM_FILES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
];

/// Detect ecosystems under a project root.
pub fn detect_project(root: &Path, selection: EcosystemSelection) -> Result<DetectedProject> {
    let metadata = fs::metadata(root).map_err(|error| RcheckError::io(root, error))?;
    if !metadata.is_dir() {
        return Err(RcheckError::Config(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    let root = root
        .canonicalize()
        .map_err(|error| RcheckError::io(root, error))?;
    let python_files = existing_files(&root, PYTHON_FILES);
    let npm_files = existing_files(&root, NPM_FILES);
    let python_detected = !python_files.is_empty();
    let npm_detected = !npm_files.is_empty();

    let mut ecosystems = Vec::new();
    if selection.includes(Ecosystem::PyPI) && python_detected {
        ecosystems.push(Ecosystem::PyPI);
    }
    if selection.includes(Ecosystem::Npm) && npm_detected {
        ecosystems.push(Ecosystem::Npm);
    }
    if ecosystems.is_empty() {
        let selected = selection.as_str();
        return Err(RcheckError::Config(format!(
            "no supported manifests found in {} for ecosystem selection '{selected}'",
            root.display()
        )));
    }
    let name = root
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("project")
        .to_string();
    let mut warnings = Vec::new();
    if python_detected && !selection.includes(Ecosystem::PyPI) {
        warnings.push("Python manifests detected but excluded by --ecosystem".to_string());
    }
    if npm_detected && !selection.includes(Ecosystem::Npm) {
        warnings.push("npm manifests detected but excluded by --ecosystem".to_string());
    }
    Ok(DetectedProject {
        root,
        name,
        ecosystems,
        python_files,
        npm_files,
        warnings,
    })
}

fn existing_files(root: &Path, names: &[&str]) -> Vec<PathBuf> {
    names
        .iter()
        .map(|name| root.join(name))
        .filter(|path| path.is_file())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_mixed_project() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("requirements.txt"), "requests==2.31.0\n").unwrap();
        fs::write(temp.path().join("package.json"), "{}").unwrap();
        let detected = detect_project(temp.path(), EcosystemSelection::Auto).unwrap();
        assert_eq!(detected.ecosystems.len(), 2);
        assert!(detected.ecosystems.contains(&Ecosystem::PyPI));
        assert!(detected.ecosystems.contains(&Ecosystem::Npm));
    }

    #[test]
    fn rejects_unsupported_selection() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("requirements.txt"), "requests\n").unwrap();
        assert!(detect_project(temp.path(), EcosystemSelection::Npm).is_err());
    }
}
