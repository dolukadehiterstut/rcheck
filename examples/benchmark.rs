//! Reproducible offline benchmarks for RCheck's core paths.
//!
//! Run with `cargo run --release --example benchmark -- [--json]`. Every
//! measurement uses generated lockfiles in a temporary directory, injected
//! in-memory clients and no network access. Report the host CPU/Rust version
//! alongside results; see docs/PERFORMANCE.md.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::{json, Map, Value};

use rcheck::core::package::{Ecosystem, EcosystemSelection};
use rcheck::output::{html, json as json_report, sarif, ReportData};
use rcheck::registry::cache::Cache;
use rcheck::registry::{PackageProvider, ProviderError, RegistryPackage};
use rcheck::scan::{run_scan_with, NetworkOptions, ScanOptions, ScanOutcome};
use rcheck::vulnerability::osv::OsvCheckOutcome;
use rcheck::vulnerability::VulnerabilityChecker;

struct NoCallsProvider;

#[async_trait]
impl PackageProvider for NoCallsProvider {
    async fn resolve_version(
        &self,
        _ecosystem: Ecosystem,
        _name: &str,
        _requirement: Option<&str>,
        _locked_version: Option<&str>,
    ) -> Result<Option<String>, ProviderError> {
        Err(ProviderError::Registry(
            "benchmark lockfile must not call the registry".to_string(),
        ))
    }

    async fn package(
        &self,
        _ecosystem: Ecosystem,
        _name: &str,
        _version: &str,
    ) -> Result<RegistryPackage, ProviderError> {
        Err(ProviderError::Registry(
            "benchmark lockfile must not call the registry".to_string(),
        ))
    }
}

struct CleanChecker;

#[async_trait]
impl VulnerabilityChecker for CleanChecker {
    async fn query(
        &self,
        _ecosystem: Ecosystem,
        _package_name: &str,
        _version: &str,
    ) -> Result<OsvCheckOutcome, rcheck::vulnerability::osv::OsvError> {
        Ok(OsvCheckOutcome::default())
    }
}

#[derive(serde::Serialize)]
struct Measurement {
    scenario: String,
    detail: String,
    repetitions: usize,
    min_ms: f64,
    median_ms: f64,
    packages: usize,
    edges: usize,
}

fn report(measurement: &Measurement, as_json: bool) {
    if as_json {
        println!(
            "{}",
            serde_json::to_string(measurement).expect("serialize measurement")
        );
    } else {
        println!(
            "{:<22} {:<14} n={:<2} min={:>9.2}ms median={:>9.2}ms packages={:<5} edges={:<5}",
            measurement.scenario,
            measurement.detail,
            measurement.repetitions,
            measurement.min_ms,
            measurement.median_ms,
            measurement.packages,
            measurement.edges,
        );
    }
}

fn summarize(
    scenario: &str,
    detail: &str,
    samples: &mut [Duration],
    packages: usize,
    edges: usize,
    as_json: bool,
) {
    samples.sort();
    let min = samples.first().copied().unwrap_or_default();
    let median = samples[samples.len() / 2];
    report(
        &Measurement {
            scenario: scenario.to_string(),
            detail: detail.to_string(),
            repetitions: samples.len(),
            min_ms: min.as_secs_f64() * 1000.0,
            median_ms: median.as_secs_f64() * 1000.0,
            packages,
            edges,
        },
        as_json,
    );
}

/// Write a package-lock.json whose packages form a single parent-aware chain.
fn write_lockfile(root: &Path, count: usize) {
    let mut packages = Map::new();
    let name = |index: usize| format!("pkg-{index:05}");
    let mut root_deps = Map::new();
    root_deps.insert(name(0), json!("1.0.0"));
    packages.insert(
        String::new(),
        json!({ "name": "benchmark", "version": "1.0.0", "dependencies": root_deps }),
    );
    for index in 0..count {
        let mut entry = json!({ "version": format!("1.{index}.0") });
        if index + 1 < count {
            let mut deps = Map::new();
            deps.insert(name(index + 1), json!("1.0.0"));
            entry["dependencies"] = Value::Object(deps);
        }
        packages.insert(format!("node_modules/{}", name(index)), entry);
    }
    let document = json!({
        "name": "benchmark",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": packages,
    });
    fs::write(
        root.join("package-lock.json"),
        serde_json::to_string(&document).expect("serialize lockfile"),
    )
    .expect("write lockfile");
}

fn options(root: &Path, count: usize, concurrency: usize, check: bool) -> ScanOptions {
    ScanOptions {
        root: root.to_path_buf(),
        ecosystem: EcosystemSelection::Npm,
        max_depth: count + 2,
        max_packages: count + 10,
        check_vulnerabilities: check,
        network: NetworkOptions {
            offline: true,
            no_cache: true,
            concurrency,
            ..NetworkOptions::default()
        },
        ..ScanOptions::default()
    }
}

async fn scan(root: &Path, count: usize, concurrency: usize, check: bool) -> ScanOutcome {
    let checker = CleanChecker;
    let checker: Option<&dyn VulnerabilityChecker> =
        check.then_some(&checker as &dyn VulnerabilityChecker);
    run_scan_with(
        &options(root, count, concurrency, check),
        &NoCallsProvider,
        checker,
    )
    .await
    .expect("benchmark scan must succeed")
}

async fn benchmark_scans(root: &Path, as_json: bool) {
    for (label, count) in [("small", 50usize), ("medium", 500), ("large", 2000)] {
        write_lockfile(root, count);
        let mut samples = Vec::new();
        let mut outcome = None;
        for _ in 0..3 {
            let start = Instant::now();
            let result = scan(root, count, 12, false).await;
            samples.push(start.elapsed());
            outcome = Some(result);
        }
        let outcome = outcome.expect("at least one repetition");
        let stats = outcome.graph.stats();
        assert_eq!(
            stats.total_packages, count,
            "all lockfile packages must resolve"
        );
        summarize(
            "scan-lockfile",
            label,
            &mut samples,
            stats.total_packages,
            stats.edges,
            as_json,
        );

        let data = ReportData::build(&outcome.graph, &outcome.stats, &outcome.risk);
        for (name, render) in [("json", 0usize), ("html", 1), ("sarif", 2)] {
            let mut render_samples = Vec::new();
            for _ in 0..3 {
                let start = Instant::now();
                match render {
                    0 => {
                        json_report::render(&data).expect("JSON render");
                    }
                    1 => {
                        let _ = html::render(&data);
                    }
                    _ => {
                        sarif::render(&data).expect("SARIF render");
                    }
                }
                render_samples.push(start.elapsed());
            }
            summarize(
                "render-report",
                &format!("{label}-{name}"),
                &mut render_samples,
                stats.total_packages,
                stats.edges,
                as_json,
            );
        }

        let target = outcome
            .graph
            .packages()
            .last()
            .map(|(index, _)| index)
            .expect("target node");
        let mut path_samples = Vec::new();
        for _ in 0..3 {
            let start = Instant::now();
            let paths = outcome.graph.paths_to(target, 20, 20);
            assert!(!paths.is_empty());
            path_samples.push(start.elapsed());
        }
        summarize(
            "paths-to",
            label,
            &mut path_samples,
            stats.total_packages,
            stats.edges,
            as_json,
        );
    }
}

async fn benchmark_concurrency(root: &Path, as_json: bool) {
    let count = 500;
    write_lockfile(root, count);
    for concurrency in [1usize, 12, 64] {
        let mut samples = Vec::new();
        let mut outcome = None;
        for _ in 0..3 {
            let start = Instant::now();
            let result = scan(root, count, concurrency, true).await;
            samples.push(start.elapsed());
            outcome = Some(result);
        }
        let stats = outcome.expect("repetition").graph.stats();
        summarize(
            "osv-injected",
            &format!("concurrency-{concurrency}"),
            &mut samples,
            stats.total_packages,
            stats.edges,
            as_json,
        );
    }
}

fn benchmark_cache(root: &Path, as_json: bool) {
    let cache = Cache::for_root(
        root.join("cache"),
        false,
        Duration::from_secs(3600),
        Duration::from_secs(3600),
    );
    let entries = 2_000;
    for index in 0..entries {
        cache
            .put_json(
                "osv",
                &format!("PyPI:pkg-{index}@1.0.0"),
                &json!({ "vulns": [] }),
            )
            .expect("cache write");
    }
    let mut samples = Vec::new();
    for _ in 0..3 {
        let start = Instant::now();
        for index in 0..entries {
            assert!(cache
                .get_json(
                    "osv",
                    &format!("PyPI:pkg-{index}@1.0.0"),
                    cache.osv_ttl(),
                    false
                )
                .is_some());
        }
        samples.push(start.elapsed());
    }
    summarize(
        "cache-offline",
        "2000-reads",
        &mut samples,
        entries,
        0,
        as_json,
    );
}

#[tokio::main]
async fn main() {
    let as_json = std::env::args().any(|arg| arg == "--json");
    let dir = tempfile::tempdir().expect("temporary benchmark directory");
    let root: PathBuf = dir.path().to_path_buf();
    if !as_json {
        println!(
            "RCheck offline benchmark — rcheck {}, target {}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::ARCH
        );
    }
    benchmark_scans(&root, as_json).await;
    benchmark_concurrency(&root, as_json).await;
    benchmark_cache(&root, as_json);
}
