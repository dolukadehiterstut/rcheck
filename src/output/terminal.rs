//! Human-readable terminal reports.

use std::collections::BTreeSet;
use std::fmt::Write;

use colored::Colorize;
use comfy_table::{Cell, ContentArrangement, Table};
use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use petgraph::Direction;

use crate::core::graph::DependencyGraph;
use crate::core::package::{DependencyType, Ecosystem, PackageNode, Severity};
use crate::output::{format_duration, VulnerabilityReport};
use crate::scan::{PackageInfoOutcome, ScanOutcome};

/// Terminal output controls.
#[derive(Debug, Clone, Default)]
pub struct TerminalOptions {
    /// Show extra detail.
    pub verbose: bool,
    /// Suppress non-error output.
    pub quiet: bool,
    /// Maximum findings shown in tables.
    pub max_findings: usize,
}

impl TerminalOptions {
    /// Default options with a bounded table size.
    pub fn new(verbose: bool, quiet: bool) -> Self {
        Self {
            verbose,
            quiet,
            max_findings: if verbose { 200 } else { 20 },
        }
    }
}

/// Render a full scan report.
pub fn render_scan(outcome: &ScanOutcome, options: &TerminalOptions) -> String {
    if options.quiet {
        return String::new();
    }
    let mut out = String::new();
    let graph = &outcome.graph;
    let stats = &outcome.stats;

    let _ = writeln!(
        out,
        "{} {}",
        "RCheck".cyan().bold(),
        env!("CARGO_PKG_VERSION").dimmed()
    );
    let _ = writeln!(out, "Project: {}", graph.project.path);
    let ecosystems = graph
        .project
        .ecosystems
        .iter()
        .map(|ecosystem| ecosystem.display_name())
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(out, "Ecosystems: {ecosystems}");
    let _ = writeln!(
        out,
        "Scanned {} package(s) ({} direct, {} transitive) in {}",
        stats.total_packages,
        stats.direct_packages,
        stats.transitive_packages,
        format_duration(outcome.duration)
    );
    let _ = writeln!(
        out,
        "Risk: {} (score {}/100){}",
        risk_label(outcome),
        outcome.risk.score,
        if outcome.risk.packages_at_risk > 0 {
            format!(", {} package(s) at risk", outcome.risk.packages_at_risk)
        } else {
            String::new()
        }
    );
    let _ = writeln!(
        out,
        "Vulnerabilities: {} ({} critical, {} high, {} medium, {} low, {} unknown)",
        stats.severity.total(),
        stats.severity.critical,
        stats.severity.high,
        stats.severity.medium,
        stats.severity.low,
        stats.severity.unknown
    );
    if stats.unresolved_packages > 0
        || stats.metadata_failed_packages > 0
        || stats.failed_checks > 0
        || stats.not_checked_packages > 0
        || stats.version_conflicts > 0
    {
        let _ = writeln!(
            out,
            "Coverage: {} unresolved, {} metadata failed, {} failed checks, {} not checked, {} conflicts",
            stats.unresolved_packages,
            stats.metadata_failed_packages,
            stats.failed_checks,
            stats.not_checked_packages,
            stats.version_conflicts
        );
    }
    if graph.is_incomplete() {
        let _ = writeln!(
            out,
            "{} scan incomplete: {}",
            "warning:".yellow().bold(),
            graph.completeness_reasons.join("; ")
        );
    }

    let findings = outcome.graph.attached_findings();
    if !findings.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", "Vulnerabilities".bold());
        out.push_str(&findings_table(outcome, options.max_findings));
        if findings.len() > options.max_findings {
            let _ = writeln!(
                out,
                "  ... {} more finding(s); use --verbose to show more",
                findings.len() - options.max_findings
            );
        }
    } else if outcome.vulnerability_stats.is_some() {
        let _ = writeln!(out);
        if outcome.graph.is_incomplete() {
            let _ = writeln!(
                out,
                "{}",
                "No known vulnerabilities found in completed checks; the scan is incomplete and is not a clean result."
                    .yellow()
                    .bold()
            );
        } else {
            let _ = writeln!(out, "{}", "No known vulnerabilities found.".green());
        }
    }

    if !outcome.graph.unresolved.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", "Unresolved dependencies".bold());
        out.push_str(&unresolved_table(outcome, 10));
    }
    if !outcome.graph.version_conflicts.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", "Version conflicts".bold());
        for conflict in &outcome.graph.version_conflicts {
            let _ = writeln!(
                out,
                "  {} ({}): {}",
                conflict.name,
                conflict.ecosystem,
                conflict.versions.join(", ")
            );
        }
    }
    if options.verbose {
        if !outcome.graph.warnings.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}", "Warnings".bold());
            for warning in &outcome.graph.warnings {
                let _ = writeln!(out, "  - {warning}");
            }
        }
        if !outcome.graph.manifest_files.is_empty() || !outcome.graph.lockfiles.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}", "Sources".bold());
            for file in &outcome.graph.manifest_files {
                let _ = writeln!(out, "  manifest: {file}");
            }
            for file in &outcome.graph.lockfiles {
                let _ = writeln!(out, "  lockfile: {file}");
            }
        }
        if let Some(analysis) = &outcome.graph.source_analysis {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{} ({} source files)",
                "Source analysis".bold(),
                analysis.files_scanned
            );
            for (label, result) in [("Python", &analysis.python), ("npm", &analysis.npm)] {
                if !result.potentially_undeclared.is_empty() {
                    let _ = writeln!(
                        out,
                        "  {label} imports without a declared dependency: {}",
                        result.potentially_undeclared.join(", ")
                    );
                }
            }
        }
        if options.verbose && !outcome.graph.packages().next().is_none() {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}", "Packages".bold());
            out.push_str(&packages_table(outcome, 200));
        }
    }

    out
}

/// Render an audit report (vulnerabilities only).
pub fn render_audit(outcome: &ScanOutcome, options: &TerminalOptions) -> String {
    if options.quiet {
        return String::new();
    }
    let mut out = String::new();
    let findings = outcome.graph.attached_findings();
    let _ = writeln!(
        out,
        "{}: {} package(s), {} finding(s), risk {}",
        "Audit".cyan().bold(),
        outcome.stats.total_packages,
        findings.len(),
        risk_label(outcome)
    );
    if findings.is_empty() {
        if outcome.graph.is_incomplete() {
            let _ = writeln!(
                out,
                "{}",
                "No known vulnerabilities found in completed checks; the scan is incomplete and is not a clean result."
                    .yellow()
                    .bold()
            );
        } else {
            let _ = writeln!(out, "{}", "No known vulnerabilities found.".green());
        }
    } else {
        out.push_str(&findings_table(outcome, options.max_findings));
        if findings.len() > options.max_findings {
            let _ = writeln!(
                out,
                "  ... {} more finding(s)",
                findings.len() - options.max_findings
            );
        }
    }
    if !outcome.graph.unresolved.is_empty() {
        let _ = writeln!(out);
        out.push_str(&unresolved_table(outcome, 10));
    }
    if outcome.graph.is_incomplete() {
        let _ = writeln!(
            out,
            "{} scan incomplete: {}",
            "warning:".yellow().bold(),
            outcome.graph.completeness_reasons.join("; ")
        );
    }
    out
}

/// Render a compact check result.
pub fn render_check(outcome: &ScanOutcome, options: &TerminalOptions) -> String {
    if options.quiet {
        return String::new();
    }
    let findings = outcome.graph.attached_findings();
    let mut line = format!(
        "rcheck: {} package(s), {} finding(s), risk {}",
        outcome.stats.total_packages,
        findings.len(),
        risk_label(outcome)
    );
    if findings.is_empty() {
        line.push_str(if outcome.graph.is_incomplete() {
            ", no known vulnerabilities in completed checks (incomplete scan)"
        } else {
            ", no known vulnerabilities"
        });
    } else {
        let severity = &outcome.stats.severity;
        line.push_str(&format!(
            " ({} critical, {} high, {} medium, {} low, {} unknown)",
            severity.critical, severity.high, severity.medium, severity.low, severity.unknown
        ));
    }
    if outcome.graph.is_incomplete() {
        line.push_str(&format!(
            "; incomplete: {}",
            outcome.graph.completeness_reasons.join("; ")
        ));
    }
    line.push('\n');
    line
}

/// Render a dependency tree from the synthetic project root.
pub fn render_tree(outcome: &ScanOutcome, options: &TerminalOptions) -> String {
    if options.quiet {
        return String::new();
    }
    let mut out = String::new();
    let graph = &outcome.graph;
    let _ = writeln!(
        out,
        "{} (project, {} package(s))",
        graph.project.name.bold(),
        outcome.stats.total_packages
    );
    let mut on_path = BTreeSet::new();
    on_path.insert(graph.root);
    let mut lines = 0usize;
    let mut truncated = false;
    render_children(
        graph,
        graph.root,
        "",
        &mut on_path,
        &mut out,
        0,
        &mut lines,
        &mut truncated,
    );
    if truncated {
        let _ = writeln!(out, "... tree truncated");
    }
    if graph.is_incomplete() {
        let _ = writeln!(
            out,
            "{} tree is incomplete: {}",
            "warning:".yellow().bold(),
            graph.completeness_reasons.join("; ")
        );
    }
    out
}

/// Render package metadata and advisories from `info`.
pub fn render_info(info: &PackageInfoOutcome, options: &TerminalOptions) -> String {
    if options.quiet {
        return String::new();
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} ({})",
        info.name.bold(),
        info.version.cyan(),
        info.ecosystem.display_name()
    );
    if let Some(summary) = &info.metadata.summary {
        let _ = writeln!(out, "  {summary}");
    }
    if let Some(license) = &info.metadata.license {
        let _ = writeln!(out, "  License: {license}");
    }
    if let Some(homepage) = &info.metadata.homepage {
        let _ = writeln!(out, "  Homepage: {homepage}");
    }
    if let Some(repository) = &info.metadata.repository {
        let _ = writeln!(out, "  Repository: {repository}");
    }
    if let Some(requires_python) = &info.metadata.requires_python {
        let _ = writeln!(out, "  Requires-Python: {requires_python}");
    }
    if let Some(engines) = &info.metadata.engines {
        let _ = writeln!(out, "  Engines: {engines}");
    }
    if let Some(deprecated) = &info.metadata.deprecated {
        let _ = writeln!(out, "  {} {deprecated}", "Deprecated:".red().bold());
    }
    match info.vulnerability_status {
        crate::core::package::VulnerabilityCheckStatus::Vulnerable => {
            let _ = writeln!(
                out,
                "  {} {} finding(s)",
                "Vulnerable:".red().bold(),
                info.vulnerabilities.len()
            );
            for finding in &info.vulnerabilities {
                let _ = writeln!(
                    out,
                    "    {} {} — {}",
                    severity_label(finding.severity),
                    finding.id,
                    finding.summary.as_deref().unwrap_or("(no summary)")
                );
            }
        }
        crate::core::package::VulnerabilityCheckStatus::Clean => {
            let _ = writeln!(out, "  {}", "No known vulnerabilities.".green());
        }
        crate::core::package::VulnerabilityCheckStatus::Uncertain => {
            let _ = writeln!(
                out,
                "  {} advisory matching was uncertain",
                "warning:".yellow().bold()
            );
        }
        crate::core::package::VulnerabilityCheckStatus::CheckFailed => {
            let _ = writeln!(
                out,
                "  {} vulnerability check failed",
                "warning:".yellow().bold()
            );
        }
        crate::core::package::VulnerabilityCheckStatus::NotChecked => {
            let _ = writeln!(out, "  Vulnerability check not performed.");
        }
    }
    if let Some(note) = &info.note {
        let _ = writeln!(out, "  Note: {note}");
    }
    if !info.api_errors.is_empty() {
        let _ = writeln!(out, "  {}", "API errors:".red().bold());
        for error in &info.api_errors {
            let _ = writeln!(out, "    {}: {}", error.operation, error.message);
        }
    }
    out
}

fn findings_table(outcome: &ScanOutcome, limit: usize) -> String {
    let findings = outcome.graph.attached_findings();
    let mut table = Table::new();
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec!["Severity", "Package", "Advisory", "Fixed", "Summary"]);
    for finding in findings.iter().take(limit) {
        let fixed = if finding.finding.fixed_versions.is_empty() {
            "-".to_string()
        } else {
            finding.finding.fixed_versions.join(", ")
        };
        table.add_row(vec![
            Cell::new(severity_label(finding.finding.severity)),
            Cell::new(format!(
                "{}@{}",
                finding.name,
                finding.version.as_deref().unwrap_or("?")
            )),
            Cell::new(
                finding
                    .finding
                    .cve
                    .as_deref()
                    .unwrap_or(&finding.finding.id),
            ),
            Cell::new(fixed),
            Cell::new(finding.finding.summary.as_deref().unwrap_or("")),
        ]);
    }
    format!("{table}\n")
}

fn unresolved_table(outcome: &ScanOutcome, limit: usize) -> String {
    let mut table = Table::new();
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec!["Package", "Requirement", "Parent", "Reason"]);
    for unresolved in outcome.graph.unresolved.iter().take(limit) {
        table.add_row(vec![
            Cell::new(&unresolved.name),
            Cell::new(unresolved.requirement.as_deref().unwrap_or("*")),
            Cell::new(unresolved.parent.as_deref().unwrap_or("project")),
            Cell::new(&unresolved.reason),
        ]);
    }
    let mut out = format!("{table}\n");
    if outcome.graph.unresolved.len() > limit {
        let _ = writeln!(
            out,
            "  ... {} more unresolved entr(ies)",
            outcome.graph.unresolved.len() - limit
        );
    }
    out
}

fn packages_table(outcome: &ScanOutcome, limit: usize) -> String {
    let mut table = Table::new();
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec![
        "Package",
        "Version",
        "Ecosystem",
        "Type",
        "Status",
        "Vulns",
    ]);
    let mut packages = outcome.graph.packages().collect::<Vec<_>>();
    packages.sort_by(|a, b| {
        a.1.ecosystem
            .cmp(&b.1.ecosystem)
            .then_with(|| a.1.normalized_name.cmp(&b.1.normalized_name))
            .then_with(|| a.1.version.cmp(&b.1.version))
    });
    for (_, node) in packages.iter().take(limit) {
        table.add_row(vec![
            Cell::new(&node.name),
            Cell::new(node.version.as_deref().unwrap_or("-")),
            Cell::new(node.ecosystem.as_str()),
            Cell::new(node.dependency_type.as_str()),
            Cell::new(node.resolution_status.as_str()),
            Cell::new(node.vulnerabilities.len()),
        ]);
    }
    let mut out = format!("{table}\n");
    if packages.len() > limit {
        let _ = writeln!(out, "  ... {} more package(s)", packages.len() - limit);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn render_children(
    graph: &DependencyGraph,
    parent: NodeIndex,
    prefix: &str,
    on_path: &mut BTreeSet<NodeIndex>,
    out: &mut String,
    depth: usize,
    lines: &mut usize,
    truncated: &mut bool,
) {
    if depth > 60 || *truncated {
        *truncated = true;
        return;
    }
    let mut children = graph
        .graph
        .edges_directed(parent, Direction::Outgoing)
        .filter_map(|edge| {
            let child = edge.target();
            if child == graph.root {
                return None;
            }
            graph.graph.node_weight(child).map(|node| {
                (
                    child,
                    edge.weight().dependency_type,
                    edge.weight().requirement.clone(),
                    node,
                )
            })
        })
        .collect::<Vec<_>>();
    children.sort_by(|a, b| {
        a.3.name
            .cmp(&b.3.name)
            .then_with(|| a.3.version.cmp(&b.3.version))
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let mut seen = BTreeSet::new();
    children.retain(|(child, dependency_type, requirement, _)| {
        seen.insert((*child, *dependency_type, requirement.clone()))
    });

    for (index, (child, dependency_type, requirement, node)) in children.iter().enumerate() {
        if *lines >= 500 {
            *truncated = true;
            return;
        }
        *lines += 1;
        let last = index + 1 == children.len();
        let branch = if last { "└─" } else { "├─" };
        let child_prefix = if last { "   " } else { "│  " };
        let label = tree_label(node);
        let requirement = requirement
            .as_deref()
            .filter(|value| !value.is_empty() && *value != "*")
            .map(|value| format!(" ({value})"))
            .unwrap_or_default();
        let kind = match dependency_type {
            DependencyType::Runtime => String::new(),
            other => format!(" [{}]", other.as_str()),
        };
        let _ = writeln!(out, "{prefix}{branch} {label}{requirement}{kind}");
        if on_path.contains(child) {
            let _ = writeln!(out, "{prefix}{child_prefix}↻ cycle");
            continue;
        }
        on_path.insert(*child);
        let nested_prefix = format!("{prefix}{child_prefix}");
        render_children(
            graph,
            *child,
            &nested_prefix,
            on_path,
            out,
            depth + 1,
            lines,
            truncated,
        );
        on_path.remove(child);
    }
}

fn tree_label(node: &PackageNode) -> String {
    let mut label = match &node.version {
        Some(version) if node.ecosystem != Ecosystem::Project => {
            format!("{}@{}", node.name, version)
        }
        _ => node.name.clone(),
    };
    if node.direct {
        label.push('*');
    }
    if node.resolution_status == crate::core::package::ResolutionStatus::Unresolved {
        label.push_str(" (unresolved)");
    }
    if !node.vulnerabilities.is_empty() {
        label.push_str(&format!(" [{} vuln]", node.vulnerabilities.len()));
    }
    label
}

fn risk_label(outcome: &ScanOutcome) -> String {
    match outcome.risk.level {
        crate::analysis::risk::RiskLevel::None => "NONE".green().to_string(),
        crate::analysis::risk::RiskLevel::Low => "LOW".cyan().to_string(),
        crate::analysis::risk::RiskLevel::Moderate => "MODERATE".yellow().to_string(),
        crate::analysis::risk::RiskLevel::High => "HIGH".red().to_string(),
        crate::analysis::risk::RiskLevel::Critical => "CRITICAL".red().bold().to_string(),
    }
}

fn severity_label(severity: Severity) -> String {
    match severity {
        Severity::Critical => "CRITICAL".red().bold().to_string(),
        Severity::High => "HIGH".red().to_string(),
        Severity::Medium => "MEDIUM".yellow().to_string(),
        Severity::Low => "LOW".cyan().to_string(),
        Severity::None => "NONE".dimmed().to_string(),
        Severity::Unknown => "UNKNOWN".dimmed().to_string(),
    }
}

/// Render standalone import analysis results.
pub fn render_imports(outcome: &crate::scan::ImportsOutcome, options: &TerminalOptions) -> String {
    if options.quiet {
        return String::new();
    }
    use crate::analysis::source::ImportClassification;
    let mut out = String::new();
    let _ = writeln!(out, "{}", "Source import analysis".bold());
    let _ = writeln!(out, "Project: {}", outcome.root);
    let _ = writeln!(
        out,
        "Source files scanned: {}",
        outcome.analysis.files_scanned
    );
    for (label, ecosystem) in [
        ("Python", &outcome.analysis.python),
        ("JavaScript", &outcome.analysis.npm),
    ] {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", label.bold());
        let _ = writeln!(
            out,
            "  imports: {}, declared but not detected: {}, potentially undeclared: {}",
            ecosystem.imports.len(),
            ecosystem.declared_without_detected_import.len(),
            ecosystem.potentially_undeclared.len()
        );
        let mut table = Table::new();
        table
            .load_preset(comfy_table::presets::UTF8_FULL)
            .set_content_arrangement(ContentArrangement::Dynamic)
            .set_header(vec!["module", "kind", "classification", "files"]);
        for finding in &ecosystem.imports {
            let classification = match finding.classification {
                ImportClassification::Declared => "declared",
                ImportClassification::PotentiallyUndeclared => "potentially undeclared",
                ImportClassification::StandardLibrary => "standard library",
                ImportClassification::BuiltinNode => "node builtin",
                ImportClassification::LocalModule => "local",
            };
            table.add_row(vec![
                Cell::new(&finding.module),
                Cell::new(finding.kind.as_str()),
                Cell::new(classification),
                Cell::new(finding.files.join(", ")),
            ]);
        }
        if !ecosystem.imports.is_empty() {
            let _ = writeln!(out, "{table}");
        }
        if !ecosystem.potentially_undeclared.is_empty() {
            let _ = writeln!(
                out,
                "  potentially undeclared: {}",
                ecosystem.potentially_undeclared.join(", ")
            );
        }
        if !ecosystem.declared_without_detected_import.is_empty() {
            let _ = writeln!(
                out,
                "  declared but not detected: {}",
                ecosystem.declared_without_detected_import.join(", ")
            );
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", outcome.analysis.note.dimmed());
    for warning in &outcome.warnings {
        let _ = writeln!(out, "{} {warning}", "warning:".yellow());
    }
    for warning in &outcome.analysis.warnings {
        let _ = writeln!(out, "{} {warning}", "warning:".yellow());
    }
    out
}

/// Render outdated dependency results.
pub fn render_outdated(
    report: &crate::analysis::outdated::OutdatedReport,
    options: &TerminalOptions,
) -> String {
    if options.quiet {
        return String::new();
    }
    let mut out = String::new();
    let _ = writeln!(out, "{}", "Outdated dependencies".bold());
    if report.packages.is_empty() && report.unchecked.is_empty() {
        let _ = writeln!(out, "No resolvable packages were found.");
    }
    let mut table = Table::new();
    table
        .load_preset(comfy_table::presets::UTF8_FULL)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec![
            "package",
            "current",
            "compatible",
            "stable",
            "update",
            "breaking?",
        ]);
    for package in &report.packages {
        table.add_row(vec![
            Cell::new(format!("{} ({})", package.name, package.ecosystem.as_str())),
            Cell::new(&package.current),
            Cell::new(package.latest_compatible.as_deref().unwrap_or("-")),
            Cell::new(package.latest_stable.as_deref().unwrap_or("-")),
            Cell::new(package.update.as_str()),
            Cell::new(if package.breaking_change_possible {
                "yes"
            } else {
                "no"
            }),
        ]);
    }
    if !report.packages.is_empty() {
        let _ = writeln!(out, "{table}");
    }
    if !report.unchecked.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", "Not checked".yellow().bold());
        for package in &report.unchecked {
            let _ = writeln!(
                out,
                "  {}@{}: {}",
                package.name, package.current, package.reason
            );
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        "Version classification does not prove that an update is safe.".dimmed()
    );
    out
}

/// Render cache statistics or a mutation result.
pub fn render_cache(
    stats: &crate::registry::cache::CacheStats,
    removed: Option<usize>,
    options: &TerminalOptions,
) -> String {
    if options.quiet {
        return String::new();
    }
    let mut out = String::new();
    let _ = writeln!(out, "{}", "Cache".bold());
    let _ = writeln!(out, "Directory: {}", stats.root);
    let _ = writeln!(
        out,
        "Enabled: {} | Offline: {} | Format version: {}",
        stats.enabled, stats.offline, stats.version
    );
    let _ = writeln!(
        out,
        "Entries: {} | Size: {} bytes | Expired: {} | Invalid: {}",
        stats.entries, stats.bytes, stats.expired, stats.invalid
    );
    for (namespace, count) in &stats.namespaces {
        let _ = writeln!(out, "  {namespace}: {count}");
    }
    if let Some(removed) = removed {
        let _ = writeln!(out, "Removed {removed} cache entry/entries.");
    }
    out
}

/// Render findings without a graph, used by tests and library consumers.
pub fn render_findings(findings: &[VulnerabilityReport]) -> String {
    let mut out = String::new();
    for finding in findings {
        let _ = writeln!(
            out,
            "{} {}@{} {}",
            finding.finding.severity,
            finding.package,
            finding.version.as_deref().unwrap_or("?"),
            finding.finding.id
        );
    }
    out
}
