//! Self-contained HTML report renderer.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write;

use crate::core::package::{Ecosystem, Severity, VulnerabilityCheckStatus};
use crate::output::{ReportData, VulnerabilityReport};
use crate::vulnerability::models::MatchConfidence;

/// Render a complete, self-contained HTML report.
pub fn render(data: &ReportData) -> String {
    let mut html = String::new();
    let title = format!("RCheck report — {}", data.project.name);
    let _ = write!(
        html,
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{}</title>
<style>
:root {{ color-scheme: light dark; --bg:#f8fafc; --panel:#ffffff; --text:#0f172a; --muted:#64748b; --line:#e2e8f0; --accent:#0f766e; --critical:#b91c1c; --high:#dc2626; --medium:#d97706; --low:#0891b2; --none:#64748b; --unknown:#6b7280; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#0f172a; --panel:#111827; --text:#e5e7eb; --muted:#94a3b8; --line:#334155; --accent:#2dd4bf; }} }}
* {{ box-sizing: border-box; }}
body {{ margin:0; padding:24px; background:var(--bg); color:var(--text); font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }}
h1,h2,h3 {{ line-height:1.2; }}
h1 {{ font-size:1.5rem; margin:0 0 4px; }}
h2 {{ font-size:1.1rem; margin:28px 0 10px; }}
a {{ color:var(--accent); }}
.muted {{ color:var(--muted); }}
.cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:18px 0; }}
.card {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px; }}
.card .value {{ font-size:1.6rem; font-weight:700; }}
.card .label {{ color:var(--muted); font-size:.8rem; text-transform:uppercase; letter-spacing:.04em; }}
.panel {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px; overflow:auto; }}
table {{ width:100%; border-collapse:collapse; min-width:640px; }}
th,td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }}
th {{ color:var(--muted); font-size:.78rem; text-transform:uppercase; letter-spacing:.04em; }}
tr:last-child td {{ border-bottom:none; }}
.badge {{ display:inline-block; padding:1px 7px; border-radius:999px; color:#fff; font-size:.72rem; font-weight:700; }}
.sev-critical {{ background:var(--critical); }}
.sev-high {{ background:var(--high); }}
.sev-medium {{ background:var(--medium); }}
.sev-low {{ background:var(--low); }}
.sev-none,.sev-unknown {{ background:var(--none); }}
.check-vulnerable {{ color:var(--high); border:1px solid var(--high); }}
.check-clean {{ color:var(--accent); border:1px solid var(--accent); }}
.check-uncertain,.check-check_failed,.check-not_checked {{ color:var(--medium); border:1px solid var(--medium); }}
.confidence-uncertain {{ color:var(--medium); font-weight:700; }}
.toolbar {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin:10px 0; }}
input[type=search] {{ padding:8px 10px; border:1px solid var(--line); border-radius:8px; background:var(--panel); color:var(--text); min-width:240px; }}
button {{ padding:6px 10px; border:1px solid var(--line); border-radius:8px; background:var(--panel); color:var(--text); cursor:pointer; }}
button.active {{ border-color:var(--accent); color:var(--accent); font-weight:700; }}
.note {{ border-left:3px solid var(--medium); padding:8px 12px; background:var(--panel); margin:10px 0; }}
.graph {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; overflow:auto; }}
.graph svg {{ display:block; min-width:100%; }}
.graph text {{ font:11px system-ui,sans-serif; fill:var(--text); }}
.graph .edge {{ stroke:var(--muted); stroke-width:1; opacity:.55; }}
.graph .node rect {{ fill:#ecfeff; stroke:#0e7490; stroke-width:1; rx:6; }}
.graph .node.vuln rect {{ fill:#fee2e2; stroke:#b91c1c; }}
.graph .node.uncertain rect {{ fill:#fef3c7; stroke:#b45309; }}
.graph .node.root rect {{ fill:#0f766e; stroke:#0f766e; }}
.graph .node.root text {{ fill:#fff; }}
.path {{ color:var(--muted); font-size:.85rem; }}
details summary {{ cursor:pointer; color:var(--muted); }}
footer {{ margin-top:28px; color:var(--muted); font-size:.8rem; }}
</style>
</head>
<body>
"#,
        escape(&title)
    );

    let _ = writeln!(html, "<h1>RCheck report</h1>");
    let _ = writeln!(
        html,
        "<div class=\"muted\">{} · {} · scanned {}</div>",
        escape(&data.project.name),
        escape(&data.project.path),
        escape(&data.project.scanned_at.to_rfc3339())
    );
    let ecosystems = data
        .project
        .ecosystems
        .iter()
        .map(|ecosystem| ecosystem.display_name())
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(
        html,
        "<div class=\"muted\">Tool {} {} · ecosystems: {}</div>",
        escape(data.tool.name),
        escape(data.tool.version),
        escape(&ecosystems)
    );

    if let Some(configuration) = &data.configuration {
        let mut details = vec![
            format!("profile: {}", configuration.profile),
            format!(
                "coalescing: {}",
                if configuration.coalescing {
                    "on"
                } else {
                    "off"
                }
            ),
            format!(
                "reachability: {}",
                if configuration.reachability {
                    "on"
                } else {
                    "off"
                }
            ),
        ];
        if let Some(environment) = &configuration.environment {
            details.push(format!("environment: {environment}"));
        }
        if !data.project.workspaces.is_empty() {
            details.push(format!(
                "workspaces: {}",
                data.project.workspaces.join(", ")
            ));
        }
        let _ = writeln!(
            html,
            "<div class=\"note\"><strong>Scan configuration.</strong> {}</div>",
            escape(&details.join(" · "))
        );
    } else if !data.project.workspaces.is_empty() {
        let _ = writeln!(
            html,
            "<div class=\"note\"><strong>Workspaces.</strong> {}</div>",
            escape(&data.project.workspaces.join(", "))
        );
    }

    let _ = writeln!(html, "<div class=\"cards\">");
    card(
        &mut html,
        "Packages",
        &data.summary.stats.total_packages.to_string(),
    );
    card(
        &mut html,
        "Direct / transitive",
        &format!(
            "{} / {}",
            data.summary.stats.direct_packages, data.summary.stats.transitive_packages
        ),
    );
    card(&mut html, "Findings", &data.summary.findings.to_string());
    card(
        &mut html,
        "Risk",
        &format!(
            "{} ({})",
            data.summary.risk.level.as_str(),
            data.summary.risk.score
        ),
    );
    card(
        &mut html,
        "Unresolved",
        &data.summary.stats.unresolved_packages.to_string(),
    );
    card(
        &mut html,
        "Incomplete",
        if data.completeness.complete {
            "no"
        } else {
            "yes"
        },
    );
    let _ = writeln!(html, "</div>");

    if !data.completeness.complete {
        let _ = writeln!(
            html,
            "<div class=\"note\"><strong>Scan incomplete.</strong>"
        );
        let _ = writeln!(html, "<ul>");
        for reason in &data.completeness.reasons {
            let _ = writeln!(html, "<li>{}</li>", escape(reason));
        }
        let _ = writeln!(html, "</ul></div>");
    }

    let filters = &data.filters;
    if filters.min_severity.is_some() || filters.direct_only || filters.transitive_only {
        let minimum = filters
            .min_severity
            .map(|severity| severity.as_str().to_string())
            .unwrap_or_else(|| "any".to_string());
        let scope = if filters.direct_only {
            "direct dependencies only"
        } else if filters.transitive_only {
            "transitive dependencies only"
        } else {
            "all dependencies"
        };
        let _ = writeln!(
            html,
            "<div class=\"note\"><strong>Display filter.</strong> Minimum severity {}; {}. Exit status is always computed from the unfiltered scan.</div>",
            escape(&minimum),
            escape(scope)
        );
    }

    let _ = writeln!(html, "<h2>Resolution detail</h2><div class=\"panel\">");
    let resolution = data
        .resolution_summary
        .iter()
        .map(|(label, count)| format!("{label}: {count}"))
        .collect::<Vec<_>>()
        .join(" · ");
    let classifications = data
        .classification_summary
        .iter()
        .map(|(label, count)| format!("{label}: {count}"))
        .collect::<Vec<_>>()
        .join(" · ");
    let _ = writeln!(
        html,
        "<p class=\"muted\">{}</p><p class=\"muted\">{}</p>",
        escape(&resolution),
        escape(&classifications)
    );
    let _ = writeln!(html, "</div>");

    let _ = writeln!(html, "<h2>Dependency graph</h2>");
    let _ = writeln!(
        html,
        "<div class=\"toolbar\"><label>Status <select id=\"graph-status\"><option value=\"\">all</option><option value=\"vulnerable\">vulnerable</option><option value=\"uncertain\">uncertain</option><option value=\"clean\">clean</option><option value=\"check_failed\">check failed</option><option value=\"not_checked\">not checked</option></select></label><label>Reachability <select id=\"graph-reachability\"><option value=\"\">all</option><option value=\"observed\">observed</option><option value=\"dependency_path\">dependency path</option><option value=\"declared_only\">declared only</option><option value=\"unknown\">unknown</option></select></label><label><input id=\"graph-hide-clean\" type=\"checkbox\"> hide clean</label></div>"
    );
    let _ = writeln!(html, "{}", render_graph_svg(data));

    let _ = writeln!(html, "<h2>Vulnerabilities</h2>");
    if data.vulnerabilities.is_empty() {
        let _ = writeln!(
            html,
            "<p class=\"muted\">No known vulnerabilities were found.</p>"
        );
    } else {
        let _ = writeln!(
            html,
            "<div class=\"toolbar\"><input id=\"vuln-search\" type=\"search\" placeholder=\"Filter vulnerabilities…\">"
        );
        let _ = writeln!(
            html,
            "<button class=\"active\" data-sev=\"all\">All</button><button data-sev=\"critical\">Critical</button><button data-sev=\"high\">High</button><button data-sev=\"medium\">Medium</button><button data-sev=\"low\">Low</button><button data-sev=\"unknown\">Unknown</button></div>"
        );
        let _ = writeln!(html, "<div class=\"panel\"><table id=\"vuln-table\"><thead><tr><th>Severity</th><th>Package</th><th>Advisory</th><th>Check</th><th>Confidence</th><th>Fixed</th><th>Summary</th><th>Path</th></tr></thead><tbody>");
        for finding in &data.vulnerabilities {
            let severity = finding.finding.severity;
            let sev_class = severity_class(severity);
            let reference = finding
                .finding
                .references
                .first()
                .map(|url| {
                    format!(
                        "<a href=\"{}\" rel=\"noreferrer noopener\" target=\"_blank\">{}</a>",
                        escape_attr(url),
                        escape(&finding.finding.id)
                    )
                })
                .unwrap_or_else(|| escape(&finding.finding.id));
            let fixed = if finding.finding.fixed_versions.is_empty() {
                "—".to_string()
            } else {
                escape(&finding.finding.fixed_versions.join(", "))
            };
            let path = finding
                .paths
                .first()
                .map(|path| path.join(" → "))
                .unwrap_or_default();
            let search = format!(
                "{} {} {} {}",
                finding.package,
                finding.finding.id,
                finding.finding.summary.as_deref().unwrap_or(""),
                finding.finding.cve.as_deref().unwrap_or("")
            );
            let check_class = check_class(finding.check_status);
            let check_note = finding.check_note.as_deref().unwrap_or("");
            let confidence = match finding.finding.match_confidence {
                MatchConfidence::Exact => "exact",
                MatchConfidence::Uncertain => "uncertain",
            };
            let confidence_class = if finding.finding.match_confidence == MatchConfidence::Uncertain
            {
                "confidence-uncertain"
            } else {
                ""
            };
            let _ = writeln!(
                html,
                "<tr data-severity=\"{}\" data-check=\"{}\" data-search=\"{}\"><td><span class=\"badge {}\">{}</span></td><td>{}@{}</td><td>{}</td><td><span class=\"{}\" title=\"{}\">{}</span></td><td class=\"{}\">{}</td><td>{}</td><td>{}</td><td class=\"path\">{}</td></tr>",
                sev_class,
                escape_attr(finding.check_status.as_str()),
                escape_attr(&search),
                sev_class,
                escape(severity.as_str()),
                escape(&finding.package),
                escape(finding.version.as_deref().unwrap_or("?")),
                reference,
                check_class,
                escape_attr(check_note),
                escape(finding.check_status.as_str()),
                confidence_class,
                escape(confidence),
                fixed,
                escape(finding.finding.summary.as_deref().unwrap_or("")),
                escape(&path)
            );
        }
        let _ = writeln!(html, "</tbody></table></div>");
    }

    if !data.risk_intelligence.findings.is_empty() {
        let _ = writeln!(
            html,
            "<h2>Risk intelligence</h2><p class=\"muted\">Heuristic warnings for human review. These are not confirmed vulnerabilities and do not change the numeric risk score.</p>"
        );
        let _ = writeln!(html, "<div class=\"panel\"><table><thead><tr><th>Type</th><th>Package</th><th>Severity</th><th>Confidence</th><th>Source</th><th>Evidence</th></tr></thead><tbody>");
        for finding in &data.risk_intelligence.findings {
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape(&finding.finding_type),
                escape(&finding.package),
                escape(finding.severity.as_str()),
                escape(finding.confidence.as_str()),
                escape(&finding.source),
                escape(&finding.evidence)
            );
        }
        let _ = writeln!(html, "</tbody></table></div>");
    }

    if !data.prioritized_vulnerabilities.is_empty() {
        let _ = writeln!(
            html,
            "<h2>Triage priority</h2><p class=\"muted\">Deterministic ordering aid based on advisory severity and dependency context; it is not an exploitability prediction.</p>"
        );
        let _ = writeln!(html, "<div class=\"panel\"><table><thead><tr><th>Tier</th><th>Rank</th><th>Package</th><th>Advisory</th><th>Scope</th><th>Depth</th><th>Fix</th><th>Rationale</th></tr></thead><tbody>");
        for finding in &data.prioritized_vulnerabilities {
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape(finding.tier.as_str()),
                finding.rank,
                escape(&finding.package),
                escape(&finding.advisory),
                if finding.direct { "direct" } else { "transitive" },
                finding.depth,
                if finding.fixed_version_available {
                    "available"
                } else {
                    "unknown"
                },
                escape(&finding.rationale)
            );
        }
        let _ = writeln!(html, "</tbody></table></div>");
    }

    if !data.unchecked_packages.is_empty() {
        let _ = writeln!(
            html,
            "<h2>Unchecked packages</h2><p class=\"muted\">These packages do not have a definitive vulnerability check result. They remain part of the incomplete-scan accounting and exit status.</p>"
        );
        let _ = writeln!(html, "<div class=\"panel\"><table><thead><tr><th>Package</th><th>Status</th><th>Reason</th></tr></thead><tbody>");
        for package in &data.unchecked_details {
            let version = package.version.as_deref().unwrap_or("?");
            let _ = writeln!(
                html,
                "<tr><td>{}@{}</td><td><span class=\"{}\">{}</span></td><td>{}</td></tr>",
                escape(&package.name),
                escape(version),
                check_class(package.status),
                escape(package.status.as_str()),
                escape(&package.note)
            );
        }
        let _ = writeln!(html, "</tbody></table></div>");
    }

    if let Some(reachability) = &data.reachability {
        let _ = writeln!(
            html,
            "<h2>Static reachability</h2><p class=\"muted\">{}</p>",
            escape(&reachability.note)
        );
        let _ = writeln!(
            html,
            "<div class=\"panel\"><p class=\"muted\">observed: {} · dependency paths: {} · declared only: {} · unknown: {}</p></div>",
            reachability.summary.observed,
            reachability.summary.dependency_path,
            reachability.summary.declared_only,
            reachability.summary.unknown
        );
        let _ = writeln!(html, "<div class=\"panel\"><table><thead><tr><th>Package</th><th>Status</th><th>Confidence</th><th>Evidence</th><th>Note</th></tr></thead><tbody>");
        for assessment in reachability.packages.values() {
            let evidence = assessment
                .evidence
                .iter()
                .map(|item| item.detail.clone())
                .collect::<Vec<_>>()
                .join(" · ");
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape(&assessment.name),
                escape(assessment.status.as_str()),
                escape(assessment.confidence.as_str()),
                escape(&evidence),
                escape(&assessment.note)
            );
        }
        let _ = writeln!(html, "</tbody></table></div>");
    }

    if let Some(outdated) = &data.outdated {
        let _ = writeln!(
            html,
            "<h2>Outdated dependencies</h2><p class=\"muted\">Registry version information only. A newer version is not evidence that an update is safe.</p>"
        );
        if outdated.packages.is_empty() {
            let _ = writeln!(
                html,
                "<div class=\"panel\"><p class=\"muted\">No version information was available.</p></div>"
            );
        } else {
            let _ = writeln!(html, "<div class=\"panel\"><table><thead><tr><th>Package</th><th>Current</th><th>Newest stable / compatible</th><th>Update</th><th>Breaking possible</th><th>Note</th></tr></thead><tbody>");
            for package in &outdated.packages {
                let newest = package
                    .latest_stable
                    .as_deref()
                    .or(package.latest_compatible.as_deref())
                    .unwrap_or("unknown");
                let _ =
                    writeln!(
                    html,
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    escape(&package.name),
                    escape(&package.current),
                    escape(newest),
                    escape(package.update.as_str()),
                    if package.breaking_change_possible { "yes" } else { "no" },
                    escape(package.note.as_deref().unwrap_or(""))
                );
            }
            let _ = writeln!(html, "</tbody></table></div>");
        }
        if !outdated.unchecked.is_empty() {
            let details = outdated
                .unchecked
                .iter()
                .map(|package| format!("{}@{} ({})", package.name, package.current, package.reason))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                html,
                "<div class=\"note\"><strong>Unchecked versions.</strong> {}</div>",
                escape(&details)
            );
        }
    }

    let _ = writeln!(html, "<h2>Packages</h2>");
    let _ = writeln!(
        html,
        "<div class=\"toolbar\"><input id=\"pkg-search\" type=\"search\" placeholder=\"Filter packages…\"></div>"
    );
    let _ = writeln!(html, "<div class=\"panel\"><table id=\"pkg-table\"><thead><tr><th>Package</th><th>Version</th><th>Ecosystem</th><th>Type</th><th>Status</th><th>Vulnerabilities</th></tr></thead><tbody>");
    for package in &data.packages {
        let search = format!(
            "{} {} {} {}",
            package.node.name,
            package.node.version.as_deref().unwrap_or(""),
            package.node.ecosystem.as_str(),
            package.node.normalized_name
        );
        let _ = writeln!(
            html,
            "<tr data-search=\"{}\"><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_attr(&search),
            escape(&package.node.name),
            escape(package.node.version.as_deref().unwrap_or("—")),
            escape(package.node.ecosystem.as_str()),
            escape(package.node.dependency_type.as_str()),
            escape(package.node.resolution_status.as_str()),
            package.node.vulnerabilities.len()
        );
    }
    let _ = writeln!(html, "</tbody></table></div>");

    if !data.unresolved.is_empty() {
        let _ = writeln!(html, "<h2>Unresolved dependencies</h2><div class=\"panel\"><table><thead><tr><th>Package</th><th>Requirement</th><th>Parent</th><th>Reason</th></tr></thead><tbody>");
        for unresolved in &data.unresolved {
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape(&unresolved.name),
                escape(unresolved.requirement.as_deref().unwrap_or("*")),
                escape(unresolved.parent.as_deref().unwrap_or("project")),
                escape(&unresolved.reason)
            );
        }
        let _ = writeln!(html, "</tbody></table></div>");
    }

    if !data.version_conflicts.is_empty() {
        let _ = writeln!(html, "<h2>Version conflicts</h2><div class=\"panel\"><table><thead><tr><th>Package</th><th>Ecosystem</th><th>Versions</th></tr></thead><tbody>");
        for conflict in &data.version_conflicts {
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape(&conflict.name),
                escape(conflict.ecosystem.as_str()),
                escape(&conflict.versions.join(", "))
            );
        }
        let _ = writeln!(html, "</tbody></table></div>");
    }

    if let Some(analysis) = &data.source_analysis {
        let _ = writeln!(html, "<h2>Source analysis</h2><div class=\"panel\">");
        let _ = writeln!(
            html,
            "<p class=\"muted\">{} ({} source files)</p>",
            escape(&analysis.note),
            analysis.files_scanned
        );
        for (label, result) in [("Python", &analysis.python), ("npm", &analysis.npm)] {
            if !result.potentially_undeclared.is_empty() {
                let _ = writeln!(
                    html,
                    "<p><strong>{}</strong> imports without a declared dependency: {}</p>",
                    escape(label),
                    escape(&result.potentially_undeclared.join(", "))
                );
            }
        }
        let _ = writeln!(html, "</div>");
    }

    if !data.api_errors.is_empty() {
        let _ = writeln!(html, "<h2>API errors</h2><div class=\"panel\"><table><thead><tr><th>Operation</th><th>Target</th><th>Message</th></tr></thead><tbody>");
        for error in &data.api_errors {
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape(&error.operation),
                escape(&error.target),
                escape(&error.message)
            );
        }
        let _ = writeln!(html, "</tbody></table></div>");
    }

    if !data.warnings.is_empty() {
        let _ = writeln!(html, "<h2>Warnings</h2><div class=\"panel\"><ul>");
        for warning in &data.warnings {
            let _ = writeln!(html, "<li>{}</li>", escape(warning));
        }
        let _ = writeln!(html, "</ul></div>");
    }

    let _ = writeln!(
        html,
        "<footer>Generated by {} {}. Schema {}. This report is static and does not execute project code.</footer>",
        escape(data.tool.name),
        escape(data.tool.version),
        escape(data.schema_version)
    );
    let _ = writeln!(
        html,
        r#"<script>
(function() {{
  const vulnSearch = document.getElementById('vuln-search');
  const pkgSearch = document.getElementById('pkg-search');
  const buttons = Array.from(document.querySelectorAll('[data-sev]'));
  let severity = 'all';
  function applyVulns() {{
    const query = (vulnSearch && vulnSearch.value || '').toLowerCase();
    document.querySelectorAll('#vuln-table tbody tr').forEach(function(row) {{
      const text = (row.getAttribute('data-search') || '').toLowerCase();
      const rowSev = row.getAttribute('data-severity');
      const matchSev = severity === 'all' || rowSev === severity;
      row.style.display = (matchSev && text.includes(query)) ? '' : 'none';
    }});
  }}
  if (vulnSearch) vulnSearch.addEventListener('input', applyVulns);
  buttons.forEach(function(button) {{
    button.addEventListener('click', function() {{
      buttons.forEach(function(other) {{ other.classList.remove('active'); }});
      button.classList.add('active');
      severity = button.getAttribute('data-sev');
      applyVulns();
    }});
  }});
  if (pkgSearch) {{
    pkgSearch.addEventListener('input', function() {{
      const query = pkgSearch.value.toLowerCase();
      document.querySelectorAll('#pkg-table tbody tr').forEach(function(row) {{
        const text = (row.getAttribute('data-search') || '').toLowerCase();
        row.style.display = text.includes(query) ? '' : 'none';
      }});
    }});
  }}
  function applyGraphFilters() {{
    const status = document.getElementById('graph-status');
    const reach = document.getElementById('graph-reachability');
    const hideClean = document.getElementById('graph-hide-clean');
    if (!status || !reach || !hideClean) return;
    const wantedStatus = status.value;
    const wantedReach = reach.value;
    document.querySelectorAll('#report-graph g[data-check]').forEach(function(node) {{
      const check = node.getAttribute('data-check');
      const uncertain = node.getAttribute('data-uncertain') === 'true';
      const vulnerable = node.getAttribute('data-vulnerable') === 'true';
      if (check === 'project') {{ node.style.display = ''; return; }}
      let show = !wantedStatus
        || (wantedStatus === 'uncertain' ? uncertain : check === wantedStatus);
      if (show && wantedReach && node.getAttribute('data-reachability') !== wantedReach) show = false;
      if (show && hideClean.checked && check === 'clean' && !uncertain && !vulnerable) show = false;
      node.style.display = show ? '' : 'none';
    }});
  }}
  ['graph-status','graph-reachability','graph-hide-clean'].forEach(function(id) {{
    const element = document.getElementById(id);
    if (element) element.addEventListener(id === 'graph-hide-clean' ? 'change' : 'change', applyGraphFilters);
  }});
}})();
</script>
</body>
</html>
"#
    );
    html
}

fn card(html: &mut String, label: &str, value: &str) {
    let _ = writeln!(
        html,
        "<div class=\"card\"><div class=\"value\">{}</div><div class=\"label\">{}</div></div>",
        escape(value),
        escape(label)
    );
}

fn check_class(status: VulnerabilityCheckStatus) -> &'static str {
    match status {
        VulnerabilityCheckStatus::Vulnerable => "check-vulnerable",
        VulnerabilityCheckStatus::Clean => "check-clean",
        VulnerabilityCheckStatus::NotChecked => "check-not_checked",
        VulnerabilityCheckStatus::CheckFailed => "check-check_failed",
        VulnerabilityCheckStatus::Uncertain => "check-uncertain",
    }
}

fn severity_class(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "sev-critical",
        Severity::High => "sev-high",
        Severity::Medium => "sev-medium",
        Severity::Low => "sev-low",
        Severity::None => "sev-none",
        Severity::Unknown => "sev-unknown",
    }
}

fn escape(value: &str) -> String {
    html_escape::encode_text(value).to_string()
}

fn escape_attr(value: &str) -> String {
    html_escape::encode_double_quoted_attribute(value).to_string()
}

struct GraphNode {
    label: String,
    vulnerable: bool,
    uncertain: bool,
    check_status: String,
    reachability: Option<String>,
}

fn render_graph_svg(data: &ReportData) -> String {
    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    nodes.insert(
        "project".to_string(),
        GraphNode {
            label: data.project.name.clone(),
            vulnerable: false,
            uncertain: false,
            check_status: "project".to_string(),
            reachability: None,
        },
    );
    for package in &data.packages {
        let uncertain = package.node.vulnerability_status == VulnerabilityCheckStatus::Uncertain
            || package
                .node
                .vulnerabilities
                .iter()
                .any(|finding| finding.match_confidence == MatchConfidence::Uncertain);
        let reachability = data
            .reachability
            .as_ref()
            .and_then(|analysis| analysis.packages.get(&package.id))
            .map(|assessment| assessment.status.as_str().to_string());
        nodes.insert(
            package.id.clone(),
            GraphNode {
                label: match &package.node.version {
                    Some(version) => format!("{}@{}", package.node.name, version),
                    None => package.node.name.clone(),
                },
                vulnerable: !package.node.vulnerabilities.is_empty(),
                uncertain,
                check_status: package.node.vulnerability_status.as_str().to_string(),
                reachability,
            },
        );
    }

    let mut adjacency: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for edge in &data.edges {
        if nodes.contains_key(&edge.from) && nodes.contains_key(&edge.to) {
            adjacency
                .entry(edge.from.clone())
                .or_default()
                .push(edge.to.clone());
        }
    }
    for children in adjacency.values_mut() {
        children.sort();
        children.dedup();
    }

    const MAX_NODES: usize = 120;
    let mut selected = BTreeSet::new();
    let mut depth: BTreeMap<String, usize> = BTreeMap::new();
    let mut queue = VecDeque::new();
    selected.insert("project".to_string());
    depth.insert("project".to_string(), 0);
    queue.push_back("project".to_string());
    while let Some(current) = queue.pop_front() {
        if selected.len() >= MAX_NODES {
            break;
        }
        let current_depth = depth.get(&current).copied().unwrap_or(0);
        if let Some(children) = adjacency.get(&current) {
            for child in children {
                if selected.contains(child) {
                    continue;
                }
                selected.insert(child.clone());
                depth.insert(child.clone(), current_depth + 1);
                queue.push_back(child.clone());
                if selected.len() >= MAX_NODES {
                    break;
                }
            }
        }
    }

    let mut by_depth: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for id in &selected {
        by_depth
            .entry(depth.get(id).copied().unwrap_or(1))
            .or_default()
            .push(id.clone());
    }
    for group in by_depth.values_mut() {
        group.sort_by(|a, b| {
            nodes
                .get(a)
                .map(|node| node.label.as_str())
                .unwrap_or(a)
                .cmp(nodes.get(b).map(|node| node.label.as_str()).unwrap_or(b))
        });
    }
    let max_depth = by_depth.keys().copied().max().unwrap_or(0);
    let max_group = by_depth.values().map(Vec::len).max().unwrap_or(1);
    let width = ((max_depth + 1) * 220).max(600);
    let height = (max_group * 46 + 80).max(120);
    let mut positions: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (depth, ids) in &by_depth {
        for (index, id) in ids.iter().enumerate() {
            positions.insert(id.clone(), (30 + depth * 220, 40 + index * 46));
        }
    }

    let mut svg = String::new();
    let _ = writeln!(
        svg,
        "<div class=\"graph\" id=\"report-graph\"><svg viewBox=\"0 0 {} {}\" width=\"{}\" height=\"{}\" role=\"img\" aria-label=\"Dependency graph\">",
        width, height, width, height
    );
    for edge in &data.edges {
        if !selected.contains(&edge.from) || !selected.contains(&edge.to) {
            continue;
        }
        let (Some((x1, y1)), Some((x2, y2))) = (positions.get(&edge.from), positions.get(&edge.to))
        else {
            continue;
        };
        let _ = writeln!(
            svg,
            "<line class=\"edge\" x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" />",
            x1 + 180,
            y1 + 14,
            x2,
            y2 + 14
        );
    }
    for (id, (x, y)) in &positions {
        let node = match nodes.get(id) {
            Some(node) => node,
            None => continue,
        };
        let mut classes = vec!["node"];
        if *id == "project" {
            classes.push("root");
        } else {
            if node.vulnerable {
                classes.push("vuln");
            }
            if node.uncertain {
                classes.push("uncertain");
            }
        }
        let class = classes.join(" ");
        let reachability = node.reachability.as_deref().unwrap_or("");
        let label = truncate(&node.label, 30);
        let _ = writeln!(
            svg,
            "<g class=\"{}\" data-check=\"{}\" data-reachability=\"{}\" data-uncertain=\"{}\" data-vulnerable=\"{}\"><title>{}</title><rect x=\"{}\" y=\"{}\" width=\"180\" height=\"28\"></rect><text x=\"{}\" y=\"{}\">{}</text></g>",
            escape_attr(&class),
            escape_attr(&node.check_status),
            escape_attr(reachability),
            if node.uncertain { "true" } else { "false" },
            if node.vulnerable { "true" } else { "false" },
            escape(&node.label),
            x,
            y,
            x + 8,
            y + 18,
            escape(&label)
        );
    }
    let _ = writeln!(svg, "</svg></div>");
    svg
}

fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_string();
    }
    let mut out = value
        .chars()
        .take(max.saturating_sub(1))
        .collect::<String>();
    out.push('…');
    out
}

/// Render a small finding summary for tests.
pub fn render_finding_summary(findings: &[VulnerabilityReport]) -> String {
    findings
        .iter()
        .map(|finding| {
            format!(
                "{} {} {}",
                finding.finding.severity, finding.package, finding.finding.id
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Human-readable ecosystem label for templates.
pub fn ecosystem_label(ecosystem: Ecosystem) -> &'static str {
    ecosystem.display_name()
}
