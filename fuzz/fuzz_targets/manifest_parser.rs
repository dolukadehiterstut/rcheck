#![no_main]

use std::fs;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Manifest/lockfile parsers only read files. Arbitrary bytes must be
    // rejected or tolerated without a panic, and must never trigger a network
    // request or project-code execution.
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    for name in [
        "requirements.txt",
        "pyproject.toml",
        "Pipfile",
        "setup.cfg",
        "poetry.lock",
        "uv.lock",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "pnpm-workspace.yaml",
    ] {
        let _ = fs::write(dir.path().join(name), data);
    }
    let _ = rcheck::ecosystems::python::parser::parse_project(dir.path(), true, true);
    let _ = rcheck::ecosystems::npm::parser::parse_project(dir.path(), true, true, true);
    let _ = rcheck::ecosystems::python::lockfile::parse_poetry_lock(
        &dir.path().join("poetry.lock"),
    );
    let _ = rcheck::ecosystems::python::lockfile::parse_uv_lock(&dir.path().join("uv.lock"));
    let _ = rcheck::ecosystems::npm::lockfile::parse_package_lock(
        &dir.path().join("package-lock.json"),
    );
    let _ = rcheck::ecosystems::npm::lockfile::parse_yarn_lock(&dir.path().join("yarn.lock"));
    let _ = rcheck::ecosystems::npm::lockfile::parse_pnpm_lock(
        &dir.path().join("pnpm-lock.yaml"),
    );
    let _ = rcheck::ecosystems::npm::workspace::discover(dir.path());
});
