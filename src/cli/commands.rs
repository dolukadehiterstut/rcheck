//! Command execution.

use std::path::PathBuf;
use std::time::Duration;

use clap::ValueEnum;

use crate::analysis::outdated::{analyze_outdated, OutdatedInput, OutdatedReport};
use crate::analysis::priority::VulnerabilityFilter;
use crate::cli::{
    CacheArgs, CacheOperation, Cli, Command, FailOn, GraphArgs, GraphFilterArgs, GraphFormat,
    GraphReachabilityFilter as CliReachabilityFilter, GraphStatusFilter as CliStatusFilter,
    ImportsArgs, InfoArgs, OutdatedArgs, ReportArgs, ReportFormat, ScanArgs,
};
use crate::config::ConfigFile;
use crate::errors::{RcheckError, Result};
use crate::output::graph as graph_output;
use crate::output::graph::{GraphFilterOptions, GraphReachabilityFilter, GraphStatusFilter};
use crate::output::terminal::TerminalOptions;
use crate::output::{html, json, sarif, terminal, ReportContext, ReportData};
use crate::registry::cache::Cache;
use crate::scan::{
    analyze_imports, build_clients_with_features, fetch_package_info, run_scan_with_features,
    InfoOptions, NetworkOptions, ScanFeatures, ScanOptions, ScanOutcome, OSV_CACHE_TTL,
    REGISTRY_CACHE_TTL,
};
use crate::vulnerability::VulnerabilityChecker;

/// Execute a parsed CLI command and return the process exit code.
pub async fn execute(cli: Cli) -> Result<i32> {
    let config = ConfigFile::discover_selected(
        cli.config.as_deref(),
        cli.profile.as_deref(),
        cli.environment.as_deref(),
    )?;
    config.validate()?;
    let features = ScanFeatures {
        reachability: config.reachability.unwrap_or(false),
        coalesce: !cli.no_coalesce && !config.no_coalesce.unwrap_or(false),
        profile: config.profile.clone(),
        environment: config.environment.clone(),
    };
    match cli.command {
        Command::Scan(args) => run_scan_command(args, ScanMode::Scan, &config, &features).await,
        Command::Tree(args) => run_scan_command(args, ScanMode::Tree, &config, &features).await,
        Command::Audit(args) => run_scan_command(args, ScanMode::Audit, &config, &features).await,
        Command::Check(args) => run_scan_command(args, ScanMode::Check, &config, &features).await,
        Command::Info(args) => run_info(args, &config, &features).await,
        Command::Report(args) => run_report(args, &config, &features).await,
        Command::Imports(args) => run_imports(args),
        Command::Outdated(args) => run_outdated(args, &config, &features).await,
        Command::Graph(args) => run_graph(args, &config, &features).await,
        Command::Cache(args) => run_cache(args, &config),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanMode {
    Scan,
    Tree,
    Audit,
    Check,
}

async fn run_scan_command(
    args: ScanArgs,
    mode: ScanMode,
    config: &ConfigFile,
    features: &ScanFeatures,
) -> Result<i32> {
    let options = scan_options(&args, config, mode != ScanMode::Tree)?;
    let features = features_for_scan(&args, features);
    let mut outcome = run_scan_with_features(&options, &features).await?;
    // Exit status is a property of the completed scan. Display filters must not
    // be able to hide a finding that would otherwise fail a CI check.
    let exit_code = outcome.exit_code(resolve_fail_on(args.fail_on, config)?.threshold());
    let outdated = if args.outdated {
        Some(outdated_report(&options, &outcome, &features).await?)
    } else {
        None
    };
    let filters = filters_from_args(&args)?;
    if filters.direct_only || filters.transitive_only || filters.min_severity.is_some() {
        apply_filters(&mut outcome, filters);
    }
    let terminal_options = TerminalOptions::new(args.verbose, args.quiet);
    if args.json {
        let data = ReportData::build_with_context(
            &outcome.graph,
            &outcome.stats,
            &outcome.risk,
            &report_context(&features),
        )
        .with_filters(filters)
        .with_outdated(outdated);
        println!("{}", json::render(&data).map_err(json_error)?);
    } else {
        let mut text = match mode {
            ScanMode::Scan => terminal::render_scan(&outcome, &terminal_options),
            ScanMode::Tree => terminal::render_tree(&outcome, &terminal_options),
            ScanMode::Audit => terminal::render_audit(&outcome, &terminal_options),
            ScanMode::Check => terminal::render_check(&outcome, &terminal_options),
        };
        if let Some(report) = &outdated {
            text.push_str(&terminal::render_outdated(report, &terminal_options));
        }
        if !text.is_empty() {
            print!("{text}");
        }
    }
    Ok(exit_code)
}

fn filters_from_args(args: &ScanArgs) -> Result<VulnerabilityFilter> {
    Ok(VulnerabilityFilter {
        min_severity: args.severity.and_then(FailOn::threshold),
        direct_only: args.direct_only,
        transitive_only: args.transitive_only,
    })
}

fn apply_filters(outcome: &mut ScanOutcome, filters: VulnerabilityFilter) {
    for index in outcome.graph.graph.node_indices().collect::<Vec<_>>() {
        if let Some(node) = outcome.graph.graph.node_weight_mut(index) {
            let direct = node.direct;
            node.vulnerabilities
                .retain(|finding| filters.matches_fields(finding.severity, direct));
        }
    }
    outcome.stats = outcome.graph.stats();
    outcome.risk = crate::analysis::risk::assess_risk(&outcome.graph, &outcome.stats);
}

fn outdated_inputs(outcome: &ScanOutcome) -> Vec<OutdatedInput> {
    outcome
        .graph
        .packages()
        .filter_map(|(_, node)| {
            node.version.as_ref().map(|version| OutdatedInput {
                ecosystem: node.ecosystem,
                name: node.normalized_name.clone(),
                version: version.clone(),
                requirement: node.requirement.clone(),
            })
        })
        .collect()
}

async fn outdated_report(
    options: &ScanOptions,
    outcome: &ScanOutcome,
    features: &ScanFeatures,
) -> Result<OutdatedReport> {
    let clients = build_clients_with_features(&options.network, features)?;
    Ok(analyze_outdated(
        outdated_inputs(outcome),
        &clients.registry,
        options.network.concurrency,
    )
    .await)
}

async fn run_info(args: InfoArgs, config: &ConfigFile, features: &ScanFeatures) -> Result<i32> {
    let network = network_options(
        config,
        args.offline || config.offline.unwrap_or(false),
        args.no_cache || config.no_cache.unwrap_or(false),
        args.cache_dir.clone().or_else(|| config.cache_dir.clone()),
        args.timeout,
        args.retries,
        args.concurrency,
    )?;
    let options = InfoOptions {
        name: args.package.clone(),
        ecosystem: args.ecosystem,
        network,
    };
    let clients = build_clients_with_features(&options.network, features)?;
    let checker: Option<&dyn VulnerabilityChecker> = if args.no_vulnerabilities {
        None
    } else {
        Some(&clients.osv)
    };
    let info = fetch_package_info(&options, &clients.registry, checker).await?;
    let terminal_options = TerminalOptions::new(args.verbose, args.quiet);
    if args.json {
        println!("{}", json::render_info(&info).map_err(json_error)?);
    } else {
        let text = terminal::render_info(&info, &terminal_options);
        if !text.is_empty() {
            print!("{text}");
        }
    }
    Ok(info.exit_code(resolve_fail_on(args.fail_on, config)?.threshold()))
}

async fn run_report(args: ReportArgs, config: &ConfigFile, features: &ScanFeatures) -> Result<i32> {
    let options = scan_options(&args.scan, config, true)?;
    let features = features_for_scan(&args.scan, features);
    let mut outcome = run_scan_with_features(&options, &features).await?;
    let exit_code = outcome.exit_code(resolve_fail_on(args.scan.fail_on, config)?.threshold());
    let outdated = if args.scan.outdated {
        Some(outdated_report(&options, &outcome, &features).await?)
    } else {
        None
    };
    let filters = filters_from_args(&args.scan)?;
    if filters.direct_only || filters.transitive_only || filters.min_severity.is_some() {
        apply_filters(&mut outcome, filters);
    }
    let data = ReportData::build_with_context(
        &outcome.graph,
        &outcome.stats,
        &outcome.risk,
        &report_context(&features),
    )
    .with_filters(filters)
    .with_outdated(outdated.clone());
    let format = if args.scan.json {
        ReportFormat::Json
    } else {
        args.format
    };
    let terminal_options = TerminalOptions::new(args.scan.verbose, args.scan.quiet);
    let content = match format {
        ReportFormat::Terminal => {
            let mut text = terminal::render_scan(&outcome, &terminal_options);
            if let Some(report) = &outdated {
                text.push_str(&terminal::render_outdated(report, &terminal_options));
            }
            text
        }
        ReportFormat::Json => json::render(&data).map_err(json_error)?,
        ReportFormat::Html => html::render(&data),
        ReportFormat::Sarif => sarif::render(&data).map_err(json_error)?,
    };
    write_report(format, args.output, &content, args.scan.quiet)?;
    Ok(exit_code)
}

fn run_imports(args: ImportsArgs) -> Result<i32> {
    let outcome = analyze_imports(&args.path, args.ecosystem)?;
    let terminal_options = TerminalOptions::new(args.verbose, args.quiet);
    if args.json {
        println!("{}", json::render_value(&outcome).map_err(json_error)?);
    } else {
        let text = terminal::render_imports(&outcome, &terminal_options);
        if !text.is_empty() {
            print!("{text}");
        }
    }
    Ok(0)
}

async fn run_outdated(
    args: OutdatedArgs,
    config: &ConfigFile,
    features: &ScanFeatures,
) -> Result<i32> {
    let options = scan_options_from_parts(
        args.path.clone(),
        args.ecosystem,
        args.depth,
        args.max_packages,
        args.include_dev,
        args.include_optional,
        args.include_peer,
        false,
        false,
        config,
        network_options(
            config,
            args.offline || config.offline.unwrap_or(false),
            args.no_cache || config.no_cache.unwrap_or(false),
            args.cache_dir.clone().or_else(|| config.cache_dir.clone()),
            args.timeout,
            args.retries,
            args.concurrency,
        )?,
    )?;
    let clients = build_clients_with_features(&options.network, features)?;
    let outcome = run_scan_with_features(&options, features).await?;
    let inputs = outdated_inputs(&outcome);
    let report = analyze_outdated(inputs, &clients.registry, options.network.concurrency).await;
    let terminal_options = TerminalOptions::new(args.verbose, args.quiet);
    if args.json {
        println!("{}", json::render_value(&report).map_err(json_error)?);
    } else {
        let text = terminal::render_outdated(&report, &terminal_options);
        if !text.is_empty() {
            print!("{text}");
        }
    }
    Ok(if outcome.graph.is_incomplete() { 3 } else { 0 })
}

async fn run_graph(args: GraphArgs, config: &ConfigFile, features: &ScanFeatures) -> Result<i32> {
    let options = scan_options(&args.scan, config, !args.scan.no_vulnerabilities)?;
    let features = features_for_scan(&args.scan, features);
    let outcome = run_scan_with_features(&options, &features).await?;
    let filters = graph_filters(&args.filters);
    let note = if filters == GraphFilterOptions::default() {
        "Dependency presence does not prove exploitability or static reachability."
    } else {
        "Display filter applied; exit status still reflects the unfiltered scan."
    };
    let content = match args.format {
        GraphFormat::Dot => graph_output::render_dot_with_filters(&outcome.graph, &filters),
        GraphFormat::Html => {
            graph_output::render_interactive_html_with_filters(&outcome.graph, note, &filters)
                .map_err(json_error)?
        }
    };
    let mut output = args
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("rcheck-graph.{}", args.format.extension())));
    if output.as_os_str() == "-" {
        print!("{content}");
    } else {
        if output.extension().is_none() {
            output.set_extension(args.format.extension());
        }
        std::fs::write(&output, content).map_err(|error| RcheckError::io(&output, error))?;
        if !args.scan.quiet {
            eprintln!("wrote graph to {}", output.display());
        }
    }
    Ok(outcome.exit_code(resolve_fail_on(args.scan.fail_on, config)?.threshold()))
}

fn run_cache(args: CacheArgs, config: &ConfigFile) -> Result<i32> {
    let path_args = match &args.operation {
        CacheOperation::Info(args) => args.clone(),
        CacheOperation::Clear(args) => args.clone(),
        CacheOperation::Prune(args) => args.clone(),
    };
    let root = path_args
        .cache_dir
        .or_else(|| config.cache_dir.clone())
        .unwrap_or_else(Cache::default_root);
    let cache = Cache::for_root(root, false, REGISTRY_CACHE_TTL, OSV_CACHE_TTL);
    match args.operation {
        CacheOperation::Info(_) => {
            let stats = cache.stats();
            if path_args.json {
                println!("{}", json::render_value(&stats).map_err(json_error)?);
            } else {
                print!(
                    "{}",
                    terminal::render_cache(&stats, None, &TerminalOptions::default())
                );
            }
        }
        CacheOperation::Clear(_) => {
            let removed = cache
                .clear()
                .map_err(|error| RcheckError::Fatal(format!("failed to clear cache: {error}")))?;
            let stats = cache.stats();
            if path_args.json {
                println!("{}", json::render_value(&stats).map_err(json_error)?);
            } else {
                print!(
                    "{}",
                    terminal::render_cache(&stats, Some(removed), &TerminalOptions::default())
                );
            }
        }
        CacheOperation::Prune(_) => {
            let removed = cache
                .prune()
                .map_err(|error| RcheckError::Fatal(format!("failed to prune cache: {error}")))?;
            let stats = cache.stats();
            if path_args.json {
                println!("{}", json::render_value(&stats).map_err(json_error)?);
            } else {
                print!(
                    "{}",
                    terminal::render_cache(&stats, Some(removed), &TerminalOptions::default())
                );
            }
        }
    }
    Ok(0)
}

fn write_report(
    format: ReportFormat,
    output: Option<PathBuf>,
    content: &str,
    quiet: bool,
) -> Result<()> {
    let output = match output {
        Some(path) if path.as_os_str() == "-" => {
            print!("{content}");
            return Ok(());
        }
        Some(path) => path,
        None if format == ReportFormat::Terminal => {
            print!("{content}");
            return Ok(());
        }
        None => PathBuf::from(format!("rcheck-report.{}", format.extension())),
    };
    std::fs::write(&output, content).map_err(|error| RcheckError::io(&output, error))?;
    if !quiet {
        eprintln!(
            "wrote {} report to {}",
            format_label(format),
            output.display()
        );
    }
    Ok(())
}

fn format_label(format: ReportFormat) -> &'static str {
    match format {
        ReportFormat::Terminal => "terminal",
        ReportFormat::Json => "JSON",
        ReportFormat::Html => "HTML",
        ReportFormat::Sarif => "SARIF",
    }
}

fn features_for_scan(args: &ScanArgs, base: &ScanFeatures) -> ScanFeatures {
    let mut features = base.clone();
    features.reachability = args.reachability || features.reachability;
    features
}

fn report_context(features: &ScanFeatures) -> ReportContext {
    ReportContext {
        profile: features.profile.clone(),
        environment: features.environment.clone(),
        coalescing: features.coalesce,
        reachability: features.reachability,
    }
}

fn graph_filters(args: &GraphFilterArgs) -> GraphFilterOptions {
    let status = match args.filter_status {
        Some(CliStatusFilter::All) | None => GraphStatusFilter::All,
        Some(CliStatusFilter::Vulnerable) => GraphStatusFilter::Vulnerable,
        Some(CliStatusFilter::Uncertain) => GraphStatusFilter::Uncertain,
        Some(CliStatusFilter::Clean) => GraphStatusFilter::Clean,
        Some(CliStatusFilter::CheckFailed) => GraphStatusFilter::CheckFailed,
        Some(CliStatusFilter::NotChecked) => GraphStatusFilter::NotChecked,
    };
    let reachability = match args.filter_reachability {
        Some(CliReachabilityFilter::All) | None => GraphReachabilityFilter::All,
        Some(CliReachabilityFilter::Observed) => GraphReachabilityFilter::Observed,
        Some(CliReachabilityFilter::DependencyPath) => GraphReachabilityFilter::DependencyPath,
        Some(CliReachabilityFilter::DeclaredOnly) => GraphReachabilityFilter::DeclaredOnly,
        Some(CliReachabilityFilter::Unknown) => GraphReachabilityFilter::Unknown,
    };
    GraphFilterOptions {
        status,
        reachability,
        hide_clean: args.hide_clean,
    }
}

fn resolve_fail_on(cli: Option<FailOn>, config: &ConfigFile) -> Result<FailOn> {
    match cli {
        Some(value) => Ok(value),
        None => parse_fail_on(config.fail_on.as_deref()),
    }
}

fn parse_fail_on(value: Option<&str>) -> Result<FailOn> {
    match value {
        Some(value) => FailOn::from_str(value, true)
            .map_err(|error| RcheckError::Config(format!("invalid fail_on '{value}': {error}"))),
        None => Ok(FailOn::Medium),
    }
}

fn scan_options(
    args: &ScanArgs,
    config: &ConfigFile,
    allow_vulnerability_checks: bool,
) -> Result<ScanOptions> {
    scan_options_from_parts(
        args.path.clone(),
        args.ecosystem,
        args.depth,
        args.max_packages,
        args.include_dev,
        args.include_optional,
        args.include_peer,
        args.source_analysis || config.source_analysis.unwrap_or(false),
        allow_vulnerability_checks && !args.no_vulnerabilities,
        config,
        network_options(
            config,
            args.offline || config.offline.unwrap_or(false),
            args.no_cache || config.no_cache.unwrap_or(false),
            args.cache_dir.clone().or_else(|| config.cache_dir.clone()),
            args.timeout,
            args.retries,
            args.concurrency,
        )?,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_options_from_parts(
    path: PathBuf,
    ecosystem: crate::core::package::EcosystemSelection,
    depth: Option<usize>,
    max_packages: Option<usize>,
    include_dev: bool,
    include_optional: bool,
    include_peer: bool,
    source_analysis: bool,
    check_vulnerabilities: bool,
    config: &ConfigFile,
    network: NetworkOptions,
) -> Result<ScanOptions> {
    let max_depth = ConfigFile::value(depth, config.max_depth, 30);
    let max_package_count = ConfigFile::value(max_packages, config.max_packages, 10_000);
    if max_depth == 0 {
        return Err(RcheckError::Config(
            "--depth must be greater than zero".to_string(),
        ));
    }
    if max_package_count == 0 {
        return Err(RcheckError::Config(
            "--max-packages must be greater than zero".to_string(),
        ));
    }
    Ok(ScanOptions {
        root: path,
        ecosystem,
        max_depth,
        max_packages: max_package_count,
        include_dev: include_dev || config.include_dev.unwrap_or(false),
        include_optional: include_optional || config.include_optional.unwrap_or(false),
        include_peer: include_peer || config.include_peer.unwrap_or(false),
        source_analysis,
        check_vulnerabilities,
        network,
    })
}

#[allow(clippy::too_many_arguments)]
fn network_options(
    config: &ConfigFile,
    offline: bool,
    no_cache: bool,
    cache_dir: Option<PathBuf>,
    timeout: Option<u64>,
    retries: Option<usize>,
    concurrency: Option<usize>,
) -> Result<NetworkOptions> {
    let timeout = ConfigFile::value(timeout, config.timeout, 30);
    let retries = ConfigFile::value(retries, config.retries, 3);
    let concurrency = ConfigFile::value(concurrency, config.concurrency, 12);
    if timeout == 0 {
        return Err(RcheckError::Config(
            "--timeout must be greater than zero".to_string(),
        ));
    }
    if retries == 0 {
        return Err(RcheckError::Config(
            "--retries must be greater than zero".to_string(),
        ));
    }
    if concurrency == 0 {
        return Err(RcheckError::Config(
            "--concurrency must be greater than zero".to_string(),
        ));
    }
    Ok(NetworkOptions {
        offline,
        no_cache,
        cache_dir,
        timeout: Duration::from_secs(timeout),
        retries,
        concurrency,
        pypi_base: config.pypi_base.clone(),
        npm_base: config.npm_base.clone(),
        osv_base: config.osv_base.clone(),
    })
}

fn json_error(error: serde_json::Error) -> RcheckError {
    RcheckError::Fatal(format!("failed to serialize report: {error}"))
}
