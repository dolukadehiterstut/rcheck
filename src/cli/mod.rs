//! Command-line interface definitions.

pub mod commands;

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::core::package::{Ecosystem, EcosystemSelection, Severity};

/// RCheck command-line interface.
#[derive(Debug, Parser)]
#[command(
    name = "rcheck",
    version,
    about = "Static dependency analyzer and OSV vulnerability scanner for Python and npm projects",
    long_about = "RCheck resolves Python/PyPI and JavaScript/npm dependency graphs from manifests and lockfiles, checks exact versions against OSV.dev, and produces terminal, JSON, HTML and SARIF reports. It never executes scanned project code or installs packages.",
    propagate_version = true
)]
pub struct Cli {
    /// Path to a TOML configuration file. Command-line options override it.
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Select a built-in or custom configuration profile.
    #[arg(long, global = true, value_name = "NAME")]
    pub profile: Option<String>,
    /// Select an environment-specific configuration table.
    #[arg(long, global = true, value_name = "NAME")]
    pub environment: Option<String>,
    /// Disable in-flight duplicate request coalescing.
    #[arg(long, global = true)]
    pub no_coalesce: bool,
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Available subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan a project and print a full report.
    Scan(ScanArgs),
    /// Print the resolved dependency tree.
    Tree(ScanArgs),
    /// Scan a project and show vulnerability findings only.
    Audit(ScanArgs),
    /// Run a scan and return an exit code suitable for CI.
    Check(ScanArgs),
    /// Look up registry metadata and advisories for one package.
    Info(InfoArgs),
    /// Scan a project and write a report file.
    Report(ReportArgs),
    /// Analyze source imports against declared dependencies.
    Imports(ImportsArgs),
    /// Report packages with newer registry versions available.
    Outdated(OutdatedArgs),
    /// Generate an interactive dependency graph.
    Graph(GraphArgs),
    /// Inspect, clear or prune the local cache.
    Cache(CacheArgs),
}

/// Arguments shared by project-scanning commands.
#[derive(Debug, Clone, Args)]
pub struct ScanArgs {
    /// Project directory.
    #[arg(value_name = "PATH", default_value = ".")]
    pub path: PathBuf,
    /// Maximum dependency depth.
    #[arg(long, alias = "max-depth", value_name = "N")]
    pub depth: Option<usize>,
    /// Maximum number of package nodes.
    #[arg(long = "max-packages", value_name = "N")]
    pub max_packages: Option<usize>,
    /// Ecosystem to scan.
    #[arg(long, default_value = "auto", value_parser = parse_ecosystem, value_name = "auto|python|npm|all")]
    pub ecosystem: EcosystemSelection,
    /// Include development dependencies.
    #[arg(long)]
    pub include_dev: bool,
    /// Include optional dependencies.
    #[arg(long)]
    pub include_optional: bool,
    /// Include peer dependencies.
    #[arg(long)]
    pub include_peer: bool,
    /// Run heuristic source import analysis.
    #[arg(long)]
    pub source_analysis: bool,
    /// Add heuristic static reachability triage to reports.
    #[arg(long)]
    pub reachability: bool,
    /// Include read-only registry update analysis in reports.
    #[arg(long)]
    pub outdated: bool,
    /// Use only cached registry and OSV responses.
    #[arg(long)]
    pub offline: bool,
    /// Disable the local cache.
    #[arg(long)]
    pub no_cache: bool,
    /// Override the cache directory.
    #[arg(long, value_name = "DIR")]
    pub cache_dir: Option<PathBuf>,
    /// Per-request timeout in seconds.
    #[arg(long, value_name = "SECONDS")]
    pub timeout: Option<u64>,
    /// Number of attempts for retryable requests.
    #[arg(long, value_name = "N")]
    pub retries: Option<usize>,
    /// Maximum concurrent registry / OSV requests.
    #[arg(long, value_name = "N")]
    pub concurrency: Option<usize>,
    /// Minimum severity that causes exit code 1.
    #[arg(long, value_enum, value_name = "SEVERITY")]
    pub fail_on: Option<FailOn>,
    /// Skip OSV vulnerability checks.
    #[arg(long)]
    pub no_vulnerabilities: bool,
    /// Emit JSON instead of terminal output.
    #[arg(long)]
    pub json: bool,
    /// Show additional detail.
    #[arg(long)]
    pub verbose: bool,
    /// Suppress non-error output.
    #[arg(long, conflicts_with = "verbose")]
    pub quiet: bool,
    /// Only show findings at or above this severity.
    #[arg(long, value_enum, value_name = "SEVERITY")]
    pub severity: Option<FailOn>,
    /// Only show findings on direct dependencies.
    #[arg(long, conflicts_with = "transitive_only")]
    pub direct_only: bool,
    /// Only show findings on transitive dependencies.
    #[arg(long, conflicts_with = "direct_only")]
    pub transitive_only: bool,
}

/// Arguments for `info`.
#[derive(Debug, Clone, Args)]
pub struct InfoArgs {
    /// Package name.
    #[arg(value_name = "PACKAGE")]
    pub package: String,
    /// Ecosystem to query.
    #[arg(long, default_value = "auto", value_parser = parse_ecosystem, value_name = "auto|python|npm")]
    pub ecosystem: EcosystemSelection,
    /// Use only cached registry and OSV responses.
    #[arg(long)]
    pub offline: bool,
    /// Disable the local cache.
    #[arg(long)]
    pub no_cache: bool,
    /// Override the cache directory.
    #[arg(long, value_name = "DIR")]
    pub cache_dir: Option<PathBuf>,
    /// Per-request timeout in seconds.
    #[arg(long, value_name = "SECONDS")]
    pub timeout: Option<u64>,
    /// Number of attempts for retryable requests.
    #[arg(long, value_name = "N")]
    pub retries: Option<usize>,
    /// Maximum concurrent registry / OSV requests.
    #[arg(long, value_name = "N")]
    pub concurrency: Option<usize>,
    /// Minimum severity that causes exit code 1.
    #[arg(long, value_enum, value_name = "SEVERITY")]
    pub fail_on: Option<FailOn>,
    /// Skip OSV vulnerability checks.
    #[arg(long)]
    pub no_vulnerabilities: bool,
    /// Emit JSON instead of terminal output.
    #[arg(long)]
    pub json: bool,
    /// Show additional detail.
    #[arg(long)]
    pub verbose: bool,
    /// Suppress non-error output.
    #[arg(long, conflicts_with = "verbose")]
    pub quiet: bool,
}

/// Arguments for `report`.
#[derive(Debug, Clone, Args)]
pub struct ReportArgs {
    /// Scan options.
    #[command(flatten)]
    pub scan: ScanArgs,
    /// Report format.
    #[arg(long, value_enum, default_value_t = ReportFormat::Html)]
    pub format: ReportFormat,
    /// Output file, or `-` for stdout.
    #[arg(long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

/// Arguments for `imports`.
#[derive(Debug, Clone, Args)]
pub struct ImportsArgs {
    /// Project directory.
    #[arg(value_name = "PATH", default_value = ".")]
    pub path: PathBuf,
    /// Ecosystem to analyze.
    #[arg(long, default_value = "auto", value_parser = parse_ecosystem, value_name = "auto|python|npm|all")]
    pub ecosystem: EcosystemSelection,
    /// Emit JSON instead of terminal output.
    #[arg(long)]
    pub json: bool,
    /// Show additional detail.
    #[arg(long)]
    pub verbose: bool,
    /// Suppress non-error output.
    #[arg(long, conflicts_with = "verbose")]
    pub quiet: bool,
}

/// Arguments for `outdated`.
#[derive(Debug, Clone, Args)]
pub struct OutdatedArgs {
    /// Project directory.
    #[arg(value_name = "PATH", default_value = ".")]
    pub path: PathBuf,
    /// Ecosystem to scan.
    #[arg(long, default_value = "auto", value_parser = parse_ecosystem, value_name = "auto|python|npm|all")]
    pub ecosystem: EcosystemSelection,
    /// Maximum dependency depth.
    #[arg(long, alias = "max-depth", value_name = "N")]
    pub depth: Option<usize>,
    /// Maximum number of package nodes.
    #[arg(long = "max-packages", value_name = "N")]
    pub max_packages: Option<usize>,
    /// Include development dependencies.
    #[arg(long)]
    pub include_dev: bool,
    /// Include optional dependencies.
    #[arg(long)]
    pub include_optional: bool,
    /// Include peer dependencies.
    #[arg(long)]
    pub include_peer: bool,
    /// Use only cached registry responses.
    #[arg(long)]
    pub offline: bool,
    /// Disable the local cache.
    #[arg(long)]
    pub no_cache: bool,
    /// Override the cache directory.
    #[arg(long, value_name = "DIR")]
    pub cache_dir: Option<PathBuf>,
    /// Per-request timeout in seconds.
    #[arg(long, value_name = "SECONDS")]
    pub timeout: Option<u64>,
    /// Number of attempts for retryable requests.
    #[arg(long, value_name = "N")]
    pub retries: Option<usize>,
    /// Maximum concurrent registry requests.
    #[arg(long, value_name = "N")]
    pub concurrency: Option<usize>,
    /// Emit JSON instead of terminal output.
    #[arg(long)]
    pub json: bool,
    /// Show additional detail.
    #[arg(long)]
    pub verbose: bool,
    /// Suppress non-error output.
    #[arg(long, conflicts_with = "verbose")]
    pub quiet: bool,
}

/// Arguments for `graph`.
#[derive(Debug, Clone, Args)]
pub struct GraphArgs {
    /// Scan options.
    #[command(flatten)]
    pub scan: ScanArgs,
    /// Output file, or `-` for stdout.
    #[arg(long, short, value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Graph export format.
    #[arg(long, value_enum, default_value_t = GraphFormat::Html)]
    pub format: GraphFormat,
    /// Display filters applied to graph exports; exit codes are unchanged.
    #[command(flatten)]
    pub filters: GraphFilterArgs,
}

/// Display-only filters for graph exports.
#[derive(Debug, Clone, Default, Args)]
pub struct GraphFilterArgs {
    /// Show only nodes matching this vulnerability/check status.
    #[arg(long, value_enum, value_name = "STATUS")]
    pub filter_status: Option<GraphStatusFilter>,
    /// Show only nodes matching this static reachability status.
    #[arg(long, value_enum, value_name = "STATUS")]
    pub filter_reachability: Option<GraphReachabilityFilter>,
    /// Hide nodes with a clean, definitive vulnerability check.
    #[arg(long)]
    pub hide_clean: bool,
}

/// Vulnerability/check status graph filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum GraphStatusFilter {
    /// Keep all nodes.
    All,
    /// Nodes with at least one attached finding.
    Vulnerable,
    /// Nodes with uncertain matching or an uncertain check.
    Uncertain,
    /// Nodes with a definitive clean check.
    Clean,
    /// Nodes whose vulnerability check failed.
    CheckFailed,
    /// Nodes that were not checked.
    NotChecked,
}

/// Static reachability graph filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum GraphReachabilityFilter {
    /// Keep all nodes.
    All,
    /// Statically observed imports.
    Observed,
    /// Dependency paths from observed packages.
    DependencyPath,
    /// Declared but not statically observed.
    DeclaredOnly,
    /// No static evidence.
    Unknown,
}

/// Supported graph export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GraphFormat {
    /// Interactive self-contained HTML.
    Html,
    /// Graphviz DOT.
    Dot,
}

impl GraphFormat {
    /// Default file extension.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Html => "html",
            Self::Dot => "dot",
        }
    }
}

/// Arguments for `cache`.
#[derive(Debug, Clone, Args)]
pub struct CacheArgs {
    /// Cache operation.
    #[command(subcommand)]
    pub operation: CacheOperation,
}

/// Cache management operations.
#[derive(Debug, Clone, Subcommand)]
pub enum CacheOperation {
    /// Show cache location, entry counts and sizes.
    Info(CachePathArgs),
    /// Remove all cache entries.
    Clear(CachePathArgs),
    /// Remove expired or corrupted cache entries.
    Prune(CachePathArgs),
}

/// Shared cache path options.
#[derive(Debug, Clone, Args)]
pub struct CachePathArgs {
    /// Override the cache directory.
    #[arg(long, value_name = "DIR")]
    pub cache_dir: Option<PathBuf>,
    /// Emit JSON instead of terminal output.
    #[arg(long)]
    pub json: bool,
}

/// Supported report formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    /// Plain terminal text.
    Terminal,
    /// Versioned JSON report (current schema in `docs/JSON_SCHEMA.md`).
    Json,
    /// Self-contained HTML.
    Html,
    /// SARIF 2.1.0.
    Sarif,
}

impl ReportFormat {
    /// Default file extension.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Terminal => "txt",
            Self::Json => "json",
            Self::Html => "html",
            Self::Sarif => "sarif",
        }
    }
}

/// Severity threshold for CI failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOn {
    /// Any finding fails.
    Any,
    /// Low or higher fails.
    Low,
    /// Medium or higher fails.
    #[value(alias = "moderate")]
    Medium,
    /// High or higher fails.
    High,
    /// Only critical findings fail.
    Critical,
    /// Never fail because of findings.
    #[value(alias = "none")]
    Never,
}

impl FailOn {
    /// Convert to a severity threshold. `None` means findings never fail.
    pub fn threshold(self) -> Option<Severity> {
        match self {
            Self::Any => Some(Severity::Unknown),
            Self::Low => Some(Severity::Low),
            Self::Medium => Some(Severity::Medium),
            Self::High => Some(Severity::High),
            Self::Critical => Some(Severity::Critical),
            Self::Never => None,
        }
    }
}

fn parse_ecosystem(value: &str) -> Result<EcosystemSelection, String> {
    Ecosystem::parse_selector(value)
        .ok_or_else(|| format!("invalid ecosystem '{value}' (expected auto, python, npm, or all)"))
}
