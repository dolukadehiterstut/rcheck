//! CLI-level tests. Every invocation uses offline mode and lockfile-only
//! fixtures, so these tests never contact a registry or OSV.dev.

use std::path::PathBuf;

use assert_cmd::Command;
use serde_json::Value;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn offline_base(args: &mut Command) {
    args.arg("--offline")
        .arg("--no-cache")
        .arg("--no-vulnerabilities");
}

#[test]
fn scan_json_reports_the_locked_graph() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    command.arg("scan").arg("--json");
    offline_base(&mut command);
    command.arg(fixture("locked-npm"));
    let assert = command.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON report");
    assert_eq!(report["schema_version"], "1.2");
    assert_eq!(report["packages"].as_array().unwrap().len(), 2);
    assert_eq!(report["summary"]["total_packages"], 2);
    assert_eq!(report["completeness"]["complete"], true);
}

#[test]
fn tree_prints_dependency_edges() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    command.arg("tree");
    offline_base(&mut command);
    command.arg(fixture("locked-npm"));
    let assert = command.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    assert!(stdout.contains("debug@4.3.4"), "{stdout}");
    assert!(stdout.contains("ms@2.1.2"), "{stdout}");
}

#[test]
fn check_exit_codes_distinguish_clean_and_incomplete_scans() {
    let mut clean = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    clean.arg("check");
    offline_base(&mut clean);
    clean.arg(fixture("empty-npm"));
    clean.assert().success();

    let mut incomplete = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    incomplete.arg("check");
    offline_base(&mut incomplete);
    incomplete.arg(fixture("unresolved-npm"));
    incomplete.assert().code(3);
}

#[test]
fn report_writes_html_and_sarif_to_stdout() {
    let mut html = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    html.arg("report")
        .arg("--format")
        .arg("html")
        .arg("--output")
        .arg("-");
    offline_base(&mut html);
    html.arg(fixture("locked-npm"));
    let assert = html.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    assert!(stdout.starts_with("<!DOCTYPE html>"));
    assert!(stdout.contains("<svg"));
    assert!(stdout.contains("<style>"));

    let mut sarif = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    sarif
        .arg("report")
        .arg("--format")
        .arg("sarif")
        .arg("--output")
        .arg("-");
    offline_base(&mut sarif);
    sarif.arg(fixture("locked-npm"));
    let assert = sarif.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    let report: Value = serde_json::from_str(&stdout).expect("valid SARIF");
    assert_eq!(report["version"], "2.1.0");
    assert_eq!(report["runs"][0]["results"].as_array().unwrap().len(), 0);
}

#[test]
fn json_flag_forces_json_report_format() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    command
        .arg("report")
        .arg("--format")
        .arg("html")
        .arg("--json")
        .arg("--output")
        .arg("-");
    offline_base(&mut command);
    command.arg(fixture("locked-npm"));
    let assert = command.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON report");
    assert_eq!(report["schema_version"], "1.2");
}

#[test]
fn report_writes_a_file_with_default_name() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut command = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    command
        .arg("report")
        .arg("--format")
        .arg("html")
        .arg("--quiet");
    offline_base(&mut command);
    command.arg(fixture("locked-npm")).current_dir(temp.path());
    command.assert().success();
    let path = temp.path().join("rcheck-report.html");
    let content = std::fs::read_to_string(path).expect("report file");
    assert!(content.starts_with("<!DOCTYPE html>"));
}

#[test]
fn invalid_arguments_exit_with_code_two() {
    let mut depth = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    depth
        .arg("scan")
        .arg("--depth")
        .arg("0")
        .arg(fixture("empty-npm"));
    depth
        .assert()
        .code(2)
        .stderr(predicates::str::contains("invalid configuration"));

    let mut ecosystem = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    ecosystem
        .arg("scan")
        .arg("--ecosystem")
        .arg("rubygems")
        .arg(fixture("empty-npm"));
    ecosystem.assert().code(2);

    let mut verbosity = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    verbosity
        .arg("scan")
        .arg("--verbose")
        .arg("--quiet")
        .arg(fixture("empty-npm"));
    verbosity.assert().code(2);
}

#[test]
fn offline_info_without_cache_fails_instead_of_guessing() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    command
        .arg("info")
        .arg("some-package")
        .arg("--offline")
        .arg("--no-cache")
        .arg("--no-vulnerabilities");
    command
        .assert()
        .code(3)
        .stderr(predicates::str::contains("error:"));

    let mut invalid = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    invalid.arg("info").arg("");
    invalid.assert().code(2);
}

#[test]
fn imports_reports_static_import_kinds_without_network() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    command
        .arg("imports")
        .arg("--json")
        .arg(fixture("imports-mixed"));
    let assert = command.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    let report: Value = serde_json::from_str(&stdout).expect("valid imports JSON");
    assert_eq!(report["analysis"]["files_scanned"], 3);
    let python = report["analysis"]["python"]["imports"]
        .as_array()
        .expect("python imports");
    let find = |module: &str| {
        python
            .iter()
            .find(|item| item["module"] == module)
            .unwrap_or_else(|| panic!("missing import {module}"))
            .clone()
    };
    assert_eq!(find("requests")["kind"], "import");
    assert_eq!(find("requests")["classification"], "declared");
    assert_eq!(find("mysterypkg")["kind"], "aliased_import");
    assert_eq!(
        find("mysterypkg")["classification"],
        "potentially_undeclared"
    );
    assert_eq!(find("localmod")["kind"], "from_import");
    assert_eq!(find("os")["classification"], "standard_library");

    let npm = report["analysis"]["npm"]["imports"]
        .as_array()
        .expect("npm imports");
    let npm_find = |module: &str| {
        npm.iter()
            .find(|item| item["module"] == module)
            .unwrap_or_else(|| panic!("missing npm import {module}"))
            .clone()
    };
    assert_eq!(npm_find("debug")["kind"], "es_module");
    assert_eq!(npm_find("debug")["classification"], "declared");
    assert_eq!(npm_find("lodash-es")["kind"], "dynamic");
    assert_eq!(
        npm_find("lodash-es")["classification"],
        "potentially_undeclared"
    );
    assert_eq!(npm_find("path")["kind"], "commonjs");
}

#[test]
fn outdated_offline_reports_unchecked_packages() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    command
        .arg("outdated")
        .arg("--offline")
        .arg("--no-cache")
        .arg("--json")
        .arg(fixture("locked-npm"));
    let assert = command.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    let report: Value = serde_json::from_str(&stdout).expect("valid outdated JSON");
    assert_eq!(report["schema_version"], "1.0");
    assert_eq!(report["packages"].as_array().unwrap().len(), 0);
    let unchecked = report["unchecked"].as_array().expect("unchecked packages");
    assert_eq!(unchecked.len(), 2);
    assert!(unchecked.iter().any(|item| item["name"] == "debug"));
    assert!(unchecked.iter().any(|item| item["name"] == "ms"));
}

#[test]
fn graph_exports_dot_and_interactive_html() {
    let mut dot = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    dot.arg("graph")
        .arg("--format")
        .arg("dot")
        .arg("--output")
        .arg("-");
    offline_base(&mut dot);
    dot.arg(fixture("locked-npm"));
    let assert = dot.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    assert!(stdout.starts_with("digraph rcheck {"));
    assert!(stdout.contains("debug@4.3.4"));
    assert!(stdout.contains("ms@2.1.2"));

    let mut html = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    html.arg("graph")
        .arg("--format")
        .arg("html")
        .arg("--output")
        .arg("-")
        .arg("--quiet");
    offline_base(&mut html);
    html.arg(fixture("locked-npm"));
    let assert = html.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    assert!(stdout.starts_with("<!DOCTYPE html>"));
    assert!(stdout.contains("id=\"graph-data\""));
    assert!(stdout.contains("id=\"viewport\""));
    assert!(stdout.contains("debug@4.3.4"));
}

#[test]
fn graph_filters_are_display_only_and_apply_to_dot() {
    let mut vulnerable = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    vulnerable
        .arg("graph")
        .arg("--format")
        .arg("dot")
        .arg("--filter-status")
        .arg("vulnerable")
        .arg("--output")
        .arg("-");
    offline_base(&mut vulnerable);
    vulnerable.arg(fixture("locked-npm"));
    let assert = vulnerable.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    assert!(stdout.starts_with("digraph rcheck {"));
    assert!(!stdout.contains("debug@4.3.4"));
    assert!(!stdout.contains("ms@2.1.2"));

    let mut unchecked = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    unchecked
        .arg("graph")
        .arg("--format")
        .arg("dot")
        .arg("--filter-status")
        .arg("not-checked")
        .arg("--output")
        .arg("-");
    offline_base(&mut unchecked);
    unchecked.arg(fixture("locked-npm"));
    let assert = unchecked.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    assert!(stdout.contains("debug@4.3.4"));
    assert!(stdout.contains("ms@2.1.2"));

    let mut reachability = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    reachability
        .arg("graph")
        .arg("--format")
        .arg("dot")
        .arg("--reachability")
        .arg("--filter-reachability")
        .arg("declared-only")
        .arg("--output")
        .arg("-");
    offline_base(&mut reachability);
    reachability.arg(fixture("reachability-npm"));
    let assert = reachability.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    assert!(stdout.contains("lodash@4.17.21"));
    assert!(!stdout.contains("debug@4.3.4"));
}

#[test]
fn profiles_environment_and_coalescing_flags_are_reported() {
    let temp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        temp.path().join("rcheck.toml"),
        "profile = \"full\"\n\n[environments.ci]\nreachability = true\n",
    )
    .expect("write config");

    let mut command = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    command
        .arg("scan")
        .arg("--json")
        .arg("--profile")
        .arg("fast")
        .arg("--environment")
        .arg("ci")
        .arg("--offline")
        .arg("--no-cache")
        .arg("--no-vulnerabilities")
        .env("RCHECK_PROFILE", "safe")
        .current_dir(temp.path())
        .arg(fixture("locked-npm"));
    let assert = command.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON report");
    assert_eq!(report["configuration"]["profile"], "fast");
    assert_eq!(report["configuration"]["environment"], "ci");
    assert_eq!(report["configuration"]["coalescing"], true);
    assert_eq!(report["configuration"]["reachability"], true);
    assert!(report["reachability"].is_object());

    let mut no_coalesce = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    no_coalesce.arg("scan").arg("--json").arg("--no-coalesce");
    offline_base(&mut no_coalesce);
    no_coalesce.arg(fixture("locked-npm"));
    let assert = no_coalesce.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON report");
    assert_eq!(report["configuration"]["coalescing"], false);
}

#[test]
fn reachability_flag_adds_static_triage_to_json_reports() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    command.arg("scan").arg("--json").arg("--reachability");
    offline_base(&mut command);
    command.arg(fixture("reachability-npm"));
    let assert = command.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON report");
    assert_eq!(report["configuration"]["reachability"], true);
    assert!(report["source_analysis"].is_object());
    assert!(
        report["reachability"]["summary"]["observed"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );
}

#[test]
fn cache_commands_support_an_explicit_directory() {
    let temp = tempfile::tempdir().expect("tempdir");
    for operation in ["info", "clear", "prune"] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rcheck"));
        command
            .arg("cache")
            .arg(operation)
            .arg("--cache-dir")
            .arg(temp.path())
            .arg("--json");
        let assert = command.assert().success();
        let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
        let report: Value = serde_json::from_str(&stdout).expect("cache JSON");
        assert_eq!(
            report["root"],
            temp.path().to_string_lossy().as_ref(),
            "cache root for {operation}"
        );
    }
}

#[test]
fn config_file_controls_offline_mode_and_is_validated() {
    let temp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        temp.path().join("rcheck.toml"),
        "offline = true\nno_cache = true\ntimeout = 1\n",
    )
    .expect("write config");

    let mut info = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    info.arg("info")
        .arg("some-package")
        .arg("--no-vulnerabilities")
        .current_dir(temp.path());
    info.assert()
        .code(3)
        .stderr(predicates::str::contains("error:"));

    std::fs::write(
        temp.path().join("rcheck.toml"),
        "pypi_base = \"http://example.test\"\n",
    )
    .expect("write invalid config");
    let mut invalid = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    invalid
        .arg("scan")
        .arg("--max-depth")
        .arg("2")
        .arg(fixture("locked-npm"))
        .current_dir(temp.path());
    invalid
        .assert()
        .code(2)
        .stderr(predicates::str::contains("must use HTTPS"));
}

#[test]
fn scan_json_includes_v0_2_report_sections() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rcheck"));
    command.arg("scan").arg("--json");
    offline_base(&mut command);
    command.arg(fixture("locked-npm"));
    let assert = command.assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON report");
    assert_eq!(report["schema_version"], "1.2");
    assert!(report["resolution_summary"]["lockfile_resolved"] == 2);
    assert_eq!(report["classification_summary"]["direct"], 1);
    assert_eq!(report["classification_summary"]["transitive"], 1);
    assert!(report["risk_intelligence"]["findings"].is_array());
    assert!(report["prioritized_vulnerabilities"].is_array());
    assert!(report["unchecked_packages"].is_array());
    assert!(report["filters"].is_object());
    let packages = report["packages"].as_array().expect("packages");
    let debug = packages
        .iter()
        .find(|package| package["name"] == "debug")
        .expect("debug package");
    assert_eq!(debug["resolution_source"], "lockfile");
    assert_eq!(debug["resolution_detail"], "lockfile_resolved");
    assert_eq!(debug["install_path"], "node_modules/debug");
}
