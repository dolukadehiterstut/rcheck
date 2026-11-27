//! Scan orchestration: detection, parsing, resolution, analysis and OSV checks.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;

use crate::analysis::reachability;
use crate::analysis::risk::{assess_risk, RiskSummary};
use crate::analysis::source::{self, SourceAnalysis};
use crate::core::dependency::{ApiErrorRecord, ParsedProject};
use crate::core::graph::{DependencyGraph, GraphStats, ProjectInfo};
use crate::core::package::{
    Ecosystem, EcosystemSelection, PackageMetadata, Severity, VulnerabilityCheckStatus,
};
use crate::core::project::detect_project;
use crate::core::resolver::{resolve_ecosystem, ResolverConfig};
use crate::ecosystems::npm::workspace::{self, WorkspaceDiscovery};
use crate::errors::{RcheckError, Result};
use crate::registry::cache::Cache;
use crate::registry::http::{CoalescingHttpClient, HttpClient, ReqwestHttpClient};
use crate::registry::{PackageProvider, Registry};
use crate::vulnerability::models::VulnerabilityFinding;
use crate::vulnerability::osv::OsvClient;
use crate::vulnerability::{scan_graph, VulnerabilityChecker, VulnerabilityScanStats};

/// Default PyPI JSON API base URL.
pub const DEFAULT_PYPI_BASE: &str = "https://pypi.org";
/// Default npm registry base URL.
pub const DEFAULT_NPM_BASE: &str = "https://registry.npmjs.org";
/// Default OSV query API base URL.
pub const DEFAULT_OSV_BASE: &str = "https://api.osv.dev";
/// Registry metadata cache lifetime.
pub const REGISTRY_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// OSV response cache lifetime.
pub const OSV_CACHE_TTL: Duration = Duration::from_secs(6 * 60 * 60);

/// Network, cache and timeout configuration.
#[derive(Debug, Clone)]
pub struct NetworkOptions {
    /// Use only cached responses; never make a network request.
    pub offline: bool,
    /// Disable the local cache entirely.
    pub no_cache: bool,
    /// Override the cache directory.
    pub cache_dir: Option<PathBuf>,
    /// Per-request timeout.
    pub timeout: Duration,
    /// Number of attempts for retryable requests.
    pub retries: usize,
    /// Maximum concurrent registry / OSV requests.
    pub concurrency: usize,
    /// Optional PyPI base URL override (HTTPS required).
    pub pypi_base: Option<String>,
    /// Optional npm base URL override (HTTPS required).
    pub npm_base: Option<String>,
    /// Optional OSV base URL override (HTTPS required).
    pub osv_base: Option<String>,
}

impl Default for NetworkOptions {
    fn default() -> Self {
        Self {
            offline: false,
            no_cache: false,
            cache_dir: None,
            timeout: Duration::from_secs(30),
            retries: 3,
            concurrency: 12,
            pypi_base: None,
            npm_base: None,
            osv_base: None,
        }
    }
}

/// Opt-in v0.3 scan features that do not change v0.2 option fields.
#[derive(Debug, Clone)]
pub struct ScanFeatures {
    /// Run heuristic static reachability triage.
    pub reachability: bool,
    /// Coalesce duplicate in-flight HTTP requests.
    pub coalesce: bool,
    /// Profile selected on the command line or in configuration.
    pub profile: Option<String>,
    /// Environment-specific configuration selected for this scan.
    pub environment: Option<String>,
}

impl Default for ScanFeatures {
    fn default() -> Self {
        Self {
            reachability: false,
            coalesce: true,
            profile: None,
            environment: None,
        }
    }
}

/// Options controlling a project scan.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Project root.
    pub root: PathBuf,
    /// Ecosystem selection.
    pub ecosystem: EcosystemSelection,
    /// Maximum dependency depth.
    pub max_depth: usize,
    /// Maximum number of package nodes.
    pub max_packages: usize,
    /// Include development dependencies.
    pub include_dev: bool,
    /// Include optional dependencies.
    pub include_optional: bool,
    /// Include peer dependencies.
    pub include_peer: bool,
    /// Run heuristic source import analysis.
    pub source_analysis: bool,
    /// Run OSV vulnerability checks.
    pub check_vulnerabilities: bool,
    /// Network and cache configuration.
    pub network: NetworkOptions,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            ecosystem: EcosystemSelection::Auto,
            max_depth: 30,
            max_packages: 10_000,
            include_dev: false,
            include_optional: false,
            include_peer: false,
            source_analysis: false,
            check_vulnerabilities: true,
            network: NetworkOptions::default(),
        }
    }
}

/// Fully resolved scan result.
pub struct ScanOutcome {
    /// Dependency graph and scan metadata.
    pub graph: DependencyGraph,
    /// Aggregate statistics.
    pub stats: GraphStats,
    /// Risk assessment.
    pub risk: RiskSummary,
    /// Vulnerability phase statistics, when checks ran.
    pub vulnerability_stats: Option<VulnerabilityScanStats>,
    /// Heuristic source analysis, when requested.
    pub source_analysis: Option<SourceAnalysis>,
    /// Wall-clock scan duration.
    pub duration: Duration,
}

impl ScanOutcome {
    /// Count findings at or above a threshold. `None` never fails the scan.
    pub fn findings_at_or_above(&self, threshold: Option<Severity>) -> usize {
        let Some(threshold) = threshold else {
            return 0;
        };
        self.graph
            .attached_findings()
            .iter()
            .filter(|finding| finding.finding.severity >= threshold)
            .count()
    }

    /// Standard exit code for a completed scan.
    pub fn exit_code(&self, threshold: Option<Severity>) -> i32 {
        if self.findings_at_or_above(threshold) > 0 {
            1
        } else if self.graph.is_incomplete() {
            3
        } else {
            0
        }
    }
}

/// Registry and OSV clients built from network options.
pub struct Clients {
    /// Combined PyPI/npm provider.
    pub registry: Registry,
    /// OSV client.
    pub osv: OsvClient,
}

/// Build production clients with default v0.3 features.
pub fn build_clients(network: &NetworkOptions) -> Result<Clients> {
    build_clients_with_features(network, &ScanFeatures::default())
}

/// Build production clients with explicit scan features.
pub fn build_clients_with_features(
    network: &NetworkOptions,
    features: &ScanFeatures,
) -> Result<Clients> {
    if network.timeout.is_zero() {
        return Err(RcheckError::Config(
            "request timeout must be greater than zero".to_string(),
        ));
    }
    if network.retries == 0 {
        return Err(RcheckError::Config(
            "retry count must be at least 1".to_string(),
        ));
    }
    if network.concurrency == 0 {
        return Err(RcheckError::Config(
            "concurrency must be at least 1".to_string(),
        ));
    }
    let cache = Arc::new(build_cache(network));
    let transport: Arc<dyn HttpClient> = Arc::new(
        ReqwestHttpClient::new(network.timeout)
            .map_err(|error| RcheckError::Fatal(error.message))?,
    );
    let http: Arc<dyn HttpClient> = if features.coalesce {
        Arc::new(CoalescingHttpClient::new(transport))
    } else {
        transport
    };
    let pypi_base = network
        .pypi_base
        .clone()
        .unwrap_or_else(|| env_base("RCHECK_PYPI_BASE", DEFAULT_PYPI_BASE));
    let npm_base = network
        .npm_base
        .clone()
        .unwrap_or_else(|| env_base("RCHECK_NPM_BASE", DEFAULT_NPM_BASE));
    let osv_base = network
        .osv_base
        .clone()
        .unwrap_or_else(|| env_base("RCHECK_OSV_BASE", DEFAULT_OSV_BASE));
    let registry = Registry::new(
        http.clone(),
        cache.clone(),
        pypi_base,
        npm_base,
        network.retries,
    )
    .map_err(|error| RcheckError::Config(error.to_string()))?;
    let osv = OsvClient::new(http, cache, osv_base, network.retries, network.concurrency)
        .map_err(|error| RcheckError::Config(error.to_string()))?;
    Ok(Clients { registry, osv })
}

fn env_base(variable: &str, default: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| default.to_string())
}

fn build_cache(network: &NetworkOptions) -> Cache {
    let ttl = (REGISTRY_CACHE_TTL, OSV_CACHE_TTL);
    if network.no_cache {
        // Keep the offline flag even when caching is disabled so clients still
        // refuse to make network requests in --offline --no-cache mode.
        Cache::new(None, false, network.offline, ttl.0, ttl.1)
    } else {
        Cache::new(
            network.cache_dir.clone(),
            true,
            network.offline,
            ttl.0,
            ttl.1,
        )
    }
}

/// Run a complete scan using the production registry and OSV clients.
pub async fn run_scan(options: &ScanOptions) -> Result<ScanOutcome> {
    run_scan_with_features(options, &ScanFeatures::default()).await
}

/// Run a complete scan with explicit v0.3 features.
pub async fn run_scan_with_features(
    options: &ScanOptions,
    features: &ScanFeatures,
) -> Result<ScanOutcome> {
    validate_scan_options(options)?;
    let clients = build_clients_with_features(&options.network, features)?;
    let checker: Option<&dyn VulnerabilityChecker> = if options.check_vulnerabilities {
        Some(&clients.osv)
    } else {
        None
    };
    run_scan_with_features_and_clients(options, features, &clients.registry, checker).await
}

/// Run a scan with injectable clients and default v0.3 features.
///
/// This is the v0.2 entry point used by deterministic tests.
pub async fn run_scan_with(
    options: &ScanOptions,
    provider: &dyn PackageProvider,
    checker: Option<&dyn VulnerabilityChecker>,
) -> Result<ScanOutcome> {
    run_scan_with_features_and_clients(options, &ScanFeatures::default(), provider, checker).await
}

/// Run a scan with injectable clients and explicit v0.3 features.
pub async fn run_scan_with_features_and_clients(
    options: &ScanOptions,
    features: &ScanFeatures,
    provider: &dyn PackageProvider,
    checker: Option<&dyn VulnerabilityChecker>,
) -> Result<ScanOutcome> {
    validate_scan_options(options)?;
    let started = Instant::now();
    let detected = detect_project(&options.root, options.ecosystem)?;
    let discovery = if detected.ecosystems.contains(&Ecosystem::Npm) {
        workspace::discover(&detected.root)?
    } else {
        WorkspaceDiscovery::default()
    };
    let project = ProjectInfo {
        name: detected.name.clone(),
        path: detected.root.display().to_string(),
        scanned_at: Utc::now(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        ecosystems: detected.ecosystems.clone(),
        workspaces: discovery
            .roots
            .iter()
            .map(|root| root.display().to_string())
            .collect(),
    };
    let mut graph = DependencyGraph::new(project);
    for warning in &detected.warnings {
        graph.warn(warning.clone());
    }
    for warning in &discovery.warnings {
        graph.warn(warning.clone());
    }

    let resolver_config = ResolverConfig {
        max_depth: options.max_depth,
        max_packages: options.max_packages,
        include_dev: options.include_dev,
        include_optional: options.include_optional,
        include_peer: options.include_peer,
        concurrency: options.network.concurrency,
    };

    for ecosystem in &detected.ecosystems {
        let parsed_projects = match ecosystem {
            Ecosystem::PyPI => vec![crate::ecosystems::python::parser::parse_project(
                &detected.root,
                options.include_dev,
                options.include_optional,
            )?],
            Ecosystem::Npm => parse_npm_roots(&detected.root, &discovery, options)?,
            Ecosystem::Project => continue,
        };
        for parsed in parsed_projects {
            record_parsed_files(&mut graph, &parsed);
            resolve_ecosystem(&mut graph, &parsed, provider, &resolver_config).await;
        }
    }

    let mut source_analysis = None;
    if options.source_analysis || features.reachability {
        let (python_declared, npm_declared) = declared_names(&graph);
        let analysis = source::analyze_project(&detected.root, &python_declared, &npm_declared);
        source_analysis = Some(analysis.clone());
        graph.source_analysis = Some(analysis);
    }
    if features.reachability {
        graph.reachability = Some(reachability::analyze(&graph));
    }

    let vulnerability_stats = if let Some(checker) = checker {
        Some(scan_graph(&mut graph, checker, options.network.concurrency).await)
    } else {
        None
    };

    graph.detect_version_conflicts();
    let stats = graph.stats();
    let risk = assess_risk(&graph, &stats);
    Ok(ScanOutcome {
        graph,
        stats,
        risk,
        vulnerability_stats,
        source_analysis,
        duration: started.elapsed(),
    })
}

fn validate_scan_options(options: &ScanOptions) -> Result<()> {
    if options.max_depth == 0 {
        return Err(RcheckError::Config(
            "--depth must be greater than zero".to_string(),
        ));
    }
    if options.max_packages == 0 {
        return Err(RcheckError::Config(
            "--max-packages must be greater than zero".to_string(),
        ));
    }
    if options.network.concurrency == 0 {
        return Err(RcheckError::Config(
            "--concurrency must be greater than zero".to_string(),
        ));
    }
    if options.network.timeout.is_zero() {
        return Err(RcheckError::Config(
            "--timeout must be greater than zero".to_string(),
        ));
    }
    if options.network.retries == 0 {
        return Err(RcheckError::Config(
            "--retries must be greater than zero".to_string(),
        ));
    }
    Ok(())
}

fn record_parsed_files(graph: &mut DependencyGraph, parsed: &ParsedProject) {
    for file in &parsed.files {
        let display = file.display().to_string();
        if !graph.manifest_files.contains(&display) {
            graph.manifest_files.push(display);
        }
    }
    for file in &parsed.lockfiles {
        let display = file.display().to_string();
        if !graph.lockfiles.contains(&display) {
            graph.lockfiles.push(display);
        }
    }
    for warning in &parsed.warnings {
        graph.warn(warning.clone());
    }
}

fn parse_npm_roots(
    root: &Path,
    discovery: &WorkspaceDiscovery,
    options: &ScanOptions,
) -> Result<Vec<ParsedProject>> {
    let mut root_project = crate::ecosystems::npm::parser::parse_project(
        root,
        options.include_dev,
        options.include_optional,
        options.include_peer,
    )?;
    let mut workspace_projects = workspace::parse_projects(
        root,
        discovery,
        options.include_dev,
        options.include_optional,
        options.include_peer,
    )?;
    workspace::filter_local_links(&mut root_project, discovery, &workspace_projects);
    let workspace_snapshot = workspace_projects.clone();
    for parsed in &mut workspace_projects {
        workspace::filter_local_links(parsed, discovery, &workspace_snapshot);
        if parsed.lock.is_none() {
            if let Some(lock) = &root_project.lock {
                parsed.lock = Some(lock.clone());
                parsed.lockfiles = root_project.lockfiles.clone();
                parsed.version_overrides = root_project.version_overrides.clone();
                for spec in &mut parsed.direct {
                    if spec.locked_version.is_none() {
                        if let Some(version) = parsed.version_overrides.get(&spec.normalized_name) {
                            spec.locked_version = Some(version.clone());
                        }
                    }
                }
            }
        }
    }
    let mut projects = Vec::with_capacity(workspace_projects.len() + 1);
    projects.push(root_project);
    projects.extend(workspace_projects);
    Ok(projects)
}

/// Result of a standalone, network-free import analysis.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ImportsOutcome {
    /// Project root.
    pub root: String,
    /// Detected ecosystems.
    pub ecosystems: Vec<Ecosystem>,
    /// Manifest files read.
    pub manifest_files: Vec<String>,
    /// Parser warnings.
    pub warnings: Vec<String>,
    /// Import analysis.
    pub analysis: SourceAnalysis,
}

/// Analyze source imports without resolving or contacting any registry.
pub fn analyze_imports(root: &Path, ecosystem: EcosystemSelection) -> Result<ImportsOutcome> {
    let detected = detect_project(root, ecosystem)?;
    let mut python_declared = BTreeSet::new();
    let mut npm_declared = BTreeSet::new();
    let mut manifest_files = Vec::new();
    let mut warnings = detected.warnings.clone();
    let discovery = if detected.ecosystems.contains(&Ecosystem::Npm) {
        workspace::discover(&detected.root)?
    } else {
        WorkspaceDiscovery::default()
    };
    warnings.extend(discovery.warnings.iter().cloned());
    for ecosystem in &detected.ecosystems {
        let parsed_projects = match ecosystem {
            Ecosystem::PyPI => {
                vec![crate::ecosystems::python::parser::parse_project(
                    &detected.root,
                    true,
                    true,
                )?]
            }
            Ecosystem::Npm => {
                let options = ScanOptions {
                    root: detected.root.clone(),
                    include_dev: true,
                    include_optional: true,
                    include_peer: true,
                    ..ScanOptions::default()
                };
                parse_npm_roots(&detected.root, &discovery, &options)?
            }
            Ecosystem::Project => continue,
        };
        for parsed in parsed_projects {
            for file in &parsed.files {
                let display = file.display().to_string();
                if !manifest_files.contains(&display) {
                    manifest_files.push(display);
                }
            }
            warnings.extend(parsed.warnings.iter().cloned());
            for spec in &parsed.direct {
                match ecosystem {
                    Ecosystem::PyPI => {
                        python_declared.insert(spec.normalized_name.clone());
                    }
                    Ecosystem::Npm => {
                        npm_declared.insert(spec.normalized_name.clone());
                    }
                    Ecosystem::Project => {}
                }
            }
        }
    }
    Ok(ImportsOutcome {
        root: detected.root.display().to_string(),
        ecosystems: detected.ecosystems.clone(),
        manifest_files,
        warnings,
        analysis: source::analyze_project(&detected.root, &python_declared, &npm_declared),
    })
}

fn declared_names(graph: &DependencyGraph) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut python = BTreeSet::new();
    let mut npm = BTreeSet::new();
    for (_, node) in graph.packages() {
        if !node.direct {
            continue;
        }
        match node.ecosystem {
            Ecosystem::PyPI => {
                python.insert(node.normalized_name.clone());
            }
            Ecosystem::Npm => {
                npm.insert(node.normalized_name.clone());
            }
            Ecosystem::Project => {}
        }
    }
    (python, npm)
}

/// Options for the `info` command.
#[derive(Debug, Clone)]
pub struct InfoOptions {
    /// Package name as typed by the user.
    pub name: String,
    /// Ecosystem selection.
    pub ecosystem: EcosystemSelection,
    /// Network and cache configuration.
    pub network: NetworkOptions,
}

/// Result of looking up one package.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PackageInfoOutcome {
    /// Ecosystem used for the lookup.
    pub ecosystem: Ecosystem,
    /// Package name reported by the registry.
    pub name: String,
    /// Resolved version.
    pub version: String,
    /// Package metadata.
    pub metadata: PackageMetadata,
    /// Vulnerability findings.
    pub vulnerabilities: Vec<VulnerabilityFinding>,
    /// Vulnerability check status.
    pub vulnerability_status: VulnerabilityCheckStatus,
    /// Optional explanatory note.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// API errors encountered during the lookup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_errors: Vec<ApiErrorRecord>,
    /// Whether the lookup was incomplete.
    pub incomplete: bool,
}

impl PackageInfoOutcome {
    /// Standard exit code for an info lookup.
    pub fn exit_code(&self, threshold: Option<Severity>) -> i32 {
        let failing = threshold.is_some_and(|threshold| {
            self.vulnerabilities
                .iter()
                .any(|finding| finding.severity >= threshold)
        });
        if failing {
            1
        } else if self.incomplete {
            3
        } else {
            0
        }
    }
}

/// Look up package metadata and advisories without scanning a project.
pub async fn fetch_package_info(
    options: &InfoOptions,
    provider: &dyn PackageProvider,
    checker: Option<&dyn VulnerabilityChecker>,
) -> Result<PackageInfoOutcome> {
    validate_package_name(&options.name)?;
    if options.network.concurrency == 0 {
        return Err(RcheckError::Config(
            "--concurrency must be greater than zero".to_string(),
        ));
    }
    let candidates = info_candidates(&options.name, options.ecosystem);
    let mut last_error = None;
    let mut selected = None;
    for ecosystem in candidates {
        match provider
            .resolve_version(ecosystem, &options.name, None, None)
            .await
        {
            Ok(Some(version)) => {
                selected = Some((ecosystem, version));
                break;
            }
            Ok(None) => {
                last_error = Some(format!(
                    "no versions found for {} in {}",
                    options.name,
                    ecosystem.display_name()
                ));
            }
            Err(error) => {
                if matches!(error, crate::registry::ProviderError::NotFound(_)) {
                    last_error = Some(error.to_string());
                    continue;
                }
                return Err(map_provider_error(error));
            }
        }
    }
    let Some((ecosystem, version)) = selected else {
        return Err(RcheckError::Registry(
            last_error.unwrap_or_else(|| format!("package {} not found", options.name)),
        ));
    };
    let package = provider
        .package(ecosystem, &options.name, &version)
        .await
        .map_err(map_provider_error)?;
    let metadata = PackageMetadata {
        summary: package.summary.clone(),
        license: package.license.clone(),
        homepage: package.homepage.clone(),
        repository: package.repository.clone(),
        requires_python: package.requires_python.clone(),
        engines: package.engines.clone(),
        deprecated: package.deprecated.clone(),
        project_urls: package.project_urls.clone(),
    };

    let mut outcome = PackageInfoOutcome {
        ecosystem,
        name: package.name,
        version: package.version,
        metadata,
        vulnerabilities: Vec::new(),
        vulnerability_status: VulnerabilityCheckStatus::NotChecked,
        note: None,
        api_errors: Vec::new(),
        incomplete: false,
    };

    if let Some(checker) = checker {
        match checker
            .query(ecosystem, &outcome.name, &outcome.version)
            .await
        {
            Ok(result) => {
                if result.findings.is_empty() {
                    if result.uncertain {
                        outcome.vulnerability_status = VulnerabilityCheckStatus::Uncertain;
                        outcome.note =
                            Some("advisory ranges could not be fully evaluated".to_string());
                        outcome.incomplete = true;
                    } else {
                        outcome.vulnerability_status = VulnerabilityCheckStatus::Clean;
                    }
                } else {
                    outcome.vulnerability_status = VulnerabilityCheckStatus::Vulnerable;
                    outcome.vulnerabilities = result.findings;
                }
            }
            Err(error) => {
                outcome.vulnerability_status = VulnerabilityCheckStatus::CheckFailed;
                outcome.note = Some(error.to_string());
                outcome.api_errors.push(ApiErrorRecord {
                    operation: "osv.query".to_string(),
                    target: format!("{}@{}", outcome.name, outcome.version),
                    message: error.to_string(),
                });
                outcome.incomplete = true;
            }
        }
    } else {
        outcome.note = Some("vulnerability checks were not requested".to_string());
    }

    Ok(outcome)
}

fn info_candidates(name: &str, selection: EcosystemSelection) -> Vec<Ecosystem> {
    match selection {
        EcosystemSelection::Python => vec![Ecosystem::PyPI],
        EcosystemSelection::Npm => vec![Ecosystem::Npm],
        EcosystemSelection::Auto | EcosystemSelection::All => {
            if name.starts_with('@') || name.contains('/') {
                vec![Ecosystem::Npm, Ecosystem::PyPI]
            } else {
                vec![Ecosystem::PyPI, Ecosystem::Npm]
            }
        }
    }
}

fn validate_package_name(name: &str) -> Result<()> {
    let name = name.trim();
    if name.is_empty() {
        return Err(RcheckError::Config(
            "package name must not be empty".to_string(),
        ));
    }
    if name.len() > 214 {
        return Err(RcheckError::Config("package name is too long".to_string()));
    }
    if name.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(RcheckError::Config(
            "package name must not contain whitespace or control characters".to_string(),
        ));
    }
    Ok(())
}

fn map_provider_error(error: crate::registry::ProviderError) -> RcheckError {
    match error {
        crate::registry::ProviderError::OfflineCacheMiss(target) => {
            RcheckError::Cache(format!("offline cache miss for {target}"))
        }
        crate::registry::ProviderError::Network(message) => RcheckError::Network(message),
        crate::registry::ProviderError::Registry(message) => RcheckError::Registry(message),
        crate::registry::ProviderError::Invalid(message) => RcheckError::Config(message),
        crate::registry::ProviderError::NotFound(message) => RcheckError::Registry(message),
    }
}
