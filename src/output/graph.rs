//! Dependency graph export: Graphviz DOT and interactive, self-contained HTML.
//!
//! All package-derived strings are escaped. The HTML output embeds JSON using
//! a script-safe encoding and uses no external assets or backend services.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write;

use petgraph::graph::NodeIndex;
use petgraph::visit::{EdgeRef, IntoEdgeReferences};
use petgraph::Direction;
use serde::Serialize;

use crate::analysis::reachability::ReachabilityStatus;
use crate::core::graph::DependencyGraph;
use crate::core::package::{Ecosystem, Severity, VulnerabilityCheckStatus};
use crate::vulnerability::models::MatchConfidence;

/// Version of the exported graph payload. Additive changes keep this stable;
/// removing or changing field semantics requires a new version.
pub const GRAPH_SCHEMA_VERSION: &str = "1.0";

/// Vulnerability/check status displayed or filtered in graph exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphStatusFilter {
    /// Keep every node.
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

/// Static reachability status displayed or filtered in graph exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphReachabilityFilter {
    /// Keep every node.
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

/// Display-only filters for graph exports. These never affect exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphFilterOptions {
    /// Filter by vulnerability/check status.
    pub status: GraphStatusFilter,
    /// Filter by static reachability status.
    pub reachability: GraphReachabilityFilter,
    /// Hide nodes with definitive clean checks.
    pub hide_clean: bool,
}

impl Default for GraphFilterOptions {
    fn default() -> Self {
        Self {
            status: GraphStatusFilter::All,
            reachability: GraphReachabilityFilter::All,
            hide_clean: false,
        }
    }
}

/// A node in the exported graph payload.
#[derive(Debug, Clone, Serialize)]
struct GraphNode {
    id: usize,
    label: String,
    name: String,
    version: Option<String>,
    ecosystem: String,
    direct: bool,
    root: bool,
    vulnerable: bool,
    uncertain: bool,
    check_status: String,
    check_note: Option<String>,
    reachability: Option<String>,
    severity: String,
    classifications: Vec<String>,
    depth: usize,
    layer: usize,
}

/// An edge in the exported graph payload.
#[derive(Debug, Clone, Serialize)]
struct GraphEdge {
    source: usize,
    target: usize,
    requirement: Option<String>,
    kind: String,
    vulnerable_path: bool,
}

#[derive(Debug, Serialize)]
struct GraphPayload {
    schema_version: &'static str,
    nodes: Vec<GraphNode>,
    edges: Vec<GraphEdge>,
    vulnerable: Vec<usize>,
}

fn label(node: &crate::core::package::PackageNode) -> String {
    match &node.version {
        Some(version) if node.ecosystem != Ecosystem::Project => {
            format!("{}@{}", node.name, version)
        }
        _ => node.name.clone(),
    }
}

fn max_severity(node: &crate::core::package::PackageNode) -> Severity {
    node.vulnerabilities
        .iter()
        .map(|finding| finding.severity)
        .max()
        .unwrap_or(Severity::None)
}

fn node_is_uncertain(node: &crate::core::package::PackageNode) -> bool {
    node.vulnerability_status == VulnerabilityCheckStatus::Uncertain
        || node
            .vulnerabilities
            .iter()
            .any(|finding| finding.match_confidence == MatchConfidence::Uncertain)
}

fn node_reachability(
    graph: &DependencyGraph,
    node: &crate::core::package::PackageNode,
) -> Option<ReachabilityStatus> {
    graph
        .reachability
        .as_ref()?
        .packages
        .get(&node.key().id())
        .map(|assessment| assessment.status)
}

fn node_matches_filter(
    graph: &DependencyGraph,
    index: NodeIndex,
    node: &crate::core::package::PackageNode,
    filters: &GraphFilterOptions,
) -> bool {
    if index == graph.root {
        return true;
    }
    let uncertain = node_is_uncertain(node);
    let status_match = match filters.status {
        GraphStatusFilter::All => true,
        GraphStatusFilter::Vulnerable => !node.vulnerabilities.is_empty(),
        GraphStatusFilter::Uncertain => uncertain,
        GraphStatusFilter::Clean => node.vulnerability_status == VulnerabilityCheckStatus::Clean,
        GraphStatusFilter::CheckFailed => {
            node.vulnerability_status == VulnerabilityCheckStatus::CheckFailed
        }
        GraphStatusFilter::NotChecked => {
            node.vulnerability_status == VulnerabilityCheckStatus::NotChecked
        }
    };
    if !status_match {
        return false;
    }
    let reachability_match = match filters.reachability {
        GraphReachabilityFilter::All => true,
        GraphReachabilityFilter::Observed => {
            node_reachability(graph, node) == Some(ReachabilityStatus::Observed)
        }
        GraphReachabilityFilter::DependencyPath => {
            node_reachability(graph, node) == Some(ReachabilityStatus::DependencyPath)
        }
        GraphReachabilityFilter::DeclaredOnly => {
            node_reachability(graph, node) == Some(ReachabilityStatus::DeclaredOnly)
        }
        GraphReachabilityFilter::Unknown => {
            node_reachability(graph, node) == Some(ReachabilityStatus::Unknown)
        }
    };
    if !reachability_match {
        return false;
    }
    if filters.hide_clean
        && node.vulnerability_status == VulnerabilityCheckStatus::Clean
        && !uncertain
        && node.vulnerabilities.is_empty()
    {
        return false;
    }
    true
}

fn depths(graph: &DependencyGraph) -> BTreeMap<NodeIndex, usize> {
    let mut result = BTreeMap::new();
    let mut queue = VecDeque::from([(graph.root, 0usize)]);
    while let Some((node, depth)) = queue.pop_front() {
        if result.insert(node, depth).is_some() {
            continue;
        }
        for child in graph.graph.neighbors_directed(node, Direction::Outgoing) {
            queue.push_back((child, depth + 1));
        }
    }
    result
}

fn build_payload(graph: &DependencyGraph, filters: &GraphFilterOptions) -> GraphPayload {
    let depth_map = depths(graph);
    let mut nodes = Vec::new();
    let mut vulnerable_nodes = BTreeSet::new();
    let mut visible = BTreeSet::new();
    if let Some(root) = graph.graph.node_weight(graph.root) {
        nodes.push(GraphNode {
            id: graph.root.index(),
            label: graph.project.name.clone(),
            name: root.name.clone(),
            version: None,
            ecosystem: root.ecosystem.as_str().to_string(),
            direct: false,
            root: true,
            vulnerable: false,
            uncertain: false,
            check_status: root.vulnerability_status.as_str().to_string(),
            check_note: root.vulnerability_note.clone(),
            reachability: None,
            severity: Severity::None.as_str().to_ascii_lowercase(),
            classifications: Vec::new(),
            depth: 0,
            layer: 0,
        });
        visible.insert(graph.root.index());
    }
    for (index, node) in graph.packages() {
        if !node_matches_filter(graph, index, node, filters) {
            continue;
        }
        visible.insert(index.index());
        let vulnerable = !node.vulnerabilities.is_empty();
        if vulnerable {
            vulnerable_nodes.insert(index.index());
        }
        nodes.push(GraphNode {
            id: index.index(),
            label: label(node),
            name: node.name.clone(),
            version: node.version.clone(),
            ecosystem: node.ecosystem.as_str().to_string(),
            direct: node.direct,
            root: false,
            vulnerable,
            uncertain: node_is_uncertain(node),
            check_status: node.vulnerability_status.as_str().to_string(),
            check_note: node.vulnerability_note.clone(),
            reachability: node_reachability(graph, node).map(|status| status.as_str().to_string()),
            severity: max_severity(node).as_str().to_ascii_lowercase(),
            classifications: node
                .classifications
                .iter()
                .map(|classification| classification.as_str().to_string())
                .collect(),
            depth: *depth_map.get(&index).unwrap_or(&0),
            layer: *depth_map.get(&index).unwrap_or(&0),
        });
    }
    let mut edges = Vec::new();
    for edge in graph.graph.edge_references() {
        if !visible.contains(&edge.source().index()) || !visible.contains(&edge.target().index()) {
            continue;
        }
        edges.push(GraphEdge {
            source: edge.source().index(),
            target: edge.target().index(),
            requirement: edge.weight().requirement.clone(),
            kind: edge.weight().source.as_str().to_string(),
            vulnerable_path: vulnerable_nodes.contains(&edge.target().index()),
        });
    }
    GraphPayload {
        schema_version: GRAPH_SCHEMA_VERSION,
        nodes,
        edges,
        vulnerable: vulnerable_nodes.into_iter().collect(),
    }
}

fn escape_html(value: &str) -> String {
    html_escape::encode_text(value).into_owned()
}

fn script_safe_json<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let json = serde_json::to_string(value)?;
    Ok(json
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029"))
}

/// Render Graphviz DOT with default filters. Labels are quoted and escaped.
pub fn render_dot(graph: &DependencyGraph) -> String {
    render_dot_with_filters(graph, &GraphFilterOptions::default())
}

/// Render Graphviz DOT with display-only filters.
pub fn render_dot_with_filters(graph: &DependencyGraph, filters: &GraphFilterOptions) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "digraph rcheck {{");
    let _ = writeln!(out, "  rankdir=LR;");
    let _ = writeln!(out, "  node [shape=box, fontname=\"Helvetica\"];");
    let mut visible = BTreeSet::from([graph.root.index()]);
    for (index, node) in graph.packages() {
        if !node_matches_filter(graph, index, node, filters) {
            continue;
        }
        visible.insert(index.index());
        let mut attributes = vec![format!("label=\"{}\"", escape_dot(&label(node)))];
        if !node.vulnerabilities.is_empty() {
            attributes.push("color=\"red\"".to_string());
            attributes.push("style=\"filled\"".to_string());
            attributes.push("fillcolor=\"#ffe4e4\"".to_string());
        }
        if node.direct {
            attributes.push("penwidth=2".to_string());
        }
        let _ = writeln!(out, "  n{} [{}];", index.index(), attributes.join(", "));
    }
    for edge in graph.graph.edge_references() {
        if !visible.contains(&edge.source().index()) || !visible.contains(&edge.target().index()) {
            continue;
        }
        let requirement = edge
            .weight()
            .requirement
            .as_deref()
            .map(escape_dot)
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  n{} -> n{} [label=\"{}\", color=\"{}\"];",
            edge.source().index(),
            edge.target().index(),
            requirement,
            edge.weight().source.as_str()
        );
    }
    let _ = writeln!(out, "}}");
    out
}

fn escape_dot(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Render an interactive, standalone HTML graph with default filters.
pub fn render_interactive_html(
    graph: &DependencyGraph,
    payload_error_message: &str,
) -> Result<String, serde_json::Error> {
    render_interactive_html_with_filters(
        graph,
        payload_error_message,
        &GraphFilterOptions::default(),
    )
}

/// Render an interactive, standalone HTML graph with display-only filters.
pub fn render_interactive_html_with_filters(
    graph: &DependencyGraph,
    payload_error_message: &str,
    filters: &GraphFilterOptions,
) -> Result<String, serde_json::Error> {
    let payload = build_payload(graph, filters);
    let data = script_safe_json(&payload)?;
    let project = escape_html(&graph.project.name);
    let scanned = escape_html(&graph.project.scanned_at.to_rfc3339());
    let note = escape_html(payload_error_message);
    Ok(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RCheck dependency graph - {project}</title>
<style>
:root {{ color-scheme: light dark; font-family: system-ui, sans-serif; }}
body {{ margin: 0; background: #10141c; color: #e6edf3; }}
header {{ padding: 12px 16px; background: #161b26; border-bottom: 1px solid #2b3444; }}
header h1 {{ font-size: 18px; margin: 0 0 8px; }}
.controls {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
.controls label {{ font-size: 13px; }}
select, input {{ background: #202737; color: inherit; border: 1px solid #394356; padding: 4px 8px; border-radius: 4px; }}
main {{ display: flex; height: calc(100vh - 92px); }}
#canvas {{ flex: 1; overflow: hidden; cursor: grab; position: relative; }}
#canvas.dragging {{ cursor: grabbing; }}
#side {{ width: 320px; border-left: 1px solid #2b3444; padding: 12px; overflow: auto; font-size: 13px; }}
.node {{ fill: #253049; stroke: #4d6387; stroke-width: 1.5; cursor: pointer; }}
.node.direct {{ stroke: #58a6ff; stroke-width: 3; }}
.node.vulnerable {{ fill: #5a2530; stroke: #ff6b6b; }}
.node.selected {{ stroke: #ffd166; stroke-width: 4; }}
.edge {{ stroke: #5b6a83; stroke-width: 1.2; }}
.edge.vulnerable {{ stroke: #ff6b6b; stroke-width: 2; }}
text {{ font-size: 10px; fill: #e6edf3; pointer-events: none; }}
.legend {{ font-size: 12px; opacity: 0.8; margin-top: 10px; }}
</style>
</head>
<body>
<header>
  <h1>RCheck dependency graph - {project} <small>{scanned}</small></h1>
  <div class="controls">
    <input id="search" type="search" placeholder="Search package..." aria-label="Search package">
    <label>Ecosystem <select id="ecosystem"><option value="">all</option><option value="pypi">pypi</option><option value="npm">npm</option><option value="project">project</option></select></label>
    <label>Severity <select id="severity"><option value="">all</option><option value="critical">critical</option><option value="high">high</option><option value="medium">medium</option><option value="low">low</option><option value="none">none / clean</option></select></label>
    <label>Dependency <select id="dependency"><option value="">all</option><option value="direct">direct</option><option value="transitive">transitive</option></select></label>
    <label>Check <select id="checkStatus"><option value="">all</option><option value="vulnerable">vulnerable</option><option value="uncertain">uncertain</option><option value="clean">clean</option><option value="check_failed">check failed</option><option value="not_checked">not checked</option></select></label>
    <label>Reachability <select id="reachabilityFilter"><option value="">all</option><option value="observed">observed</option><option value="dependency_path">dependency path</option><option value="declared_only">declared only</option><option value="unknown">unknown</option></select></label>
    <label><input id="vulnerableOnly" type="checkbox"> vulnerable only</label>
    <label><input id="hideClean" type="checkbox"> hide clean</label>
    <button id="reset">Reset view</button>
  </div>
</header>
<main>
<div id="canvas"><svg id="svg" width="100%" height="100%" role="img" aria-label="Dependency graph"><g id="viewport"></g></svg></div>
<aside id="side"><h2>Package details</h2><div id="details">Select a node to inspect its metadata and dependency paths.</div><div class="legend">Scroll to zoom, drag to pan, click a node to select it. {note}</div></aside>
</main>
<script id="graph-data" type="application/json">{data}</script>
<script>
(function () {{
  const data = JSON.parse(document.getElementById('graph-data').textContent);
  const svg = document.getElementById('svg');
  const viewport = document.getElementById('viewport');
  const details = document.getElementById('details');
  const nodesById = new Map(data.nodes.map(n => [n.id, n]));
  const outgoing = new Map();
  const incoming = new Map();
  data.edges.forEach(e => {{
    if (!outgoing.has(e.source)) outgoing.set(e.source, []);
    if (!incoming.has(e.target)) incoming.set(e.target, []);
    outgoing.get(e.source).push(e);
    incoming.get(e.target).push(e);
  }});
  const NS = 'http://www.w3.org/2000/svg';
  let scale = 1, tx = 40, ty = 40, dragging = false, last = null, selected = null;
  function el(name, attrs = {{}}) {{ const e = document.createElementNS(NS, name); Object.entries(attrs).forEach(([k,v]) => e.setAttribute(k,v)); return e; }}
  function visible(n) {{
    if (n.root) return true;
    const eco = document.getElementById('ecosystem').value;
    const sev = document.getElementById('severity').value;
    const dep = document.getElementById('dependency').value;
    const check = document.getElementById('checkStatus').value;
    const reach = document.getElementById('reachabilityFilter').value;
    const query = document.getElementById('search').value.toLowerCase();
    if (check && (check === 'uncertain' ? !n.uncertain : n.check_status !== check)) return false;
    if (reach && n.reachability !== reach) return false;
    if (document.getElementById('hideClean').checked && n.check_status === 'clean' && !n.uncertain && !n.vulnerable) return false;
    if (eco && n.ecosystem !== eco) return false;
    if (sev === 'none') {{
      if (n.vulnerable || n.severity !== 'none') return false;
    }} else if (sev && n.severity !== sev) {{
      return false;
    }}
    if (dep === 'direct' && !n.direct) return false;
    if (dep === 'transitive' && n.direct) return false;
    if (document.getElementById('vulnerableOnly').checked && !n.vulnerable) return false;
    if (query && !n.name.toLowerCase().includes(query)) return false;
    return true;
  }}
  function pathsTo(id) {{
    const result = [];
    function walk(current, path) {{
      if (path.length > 40 || result.length > 12) return;
      const parents = incoming.get(current) || [];
      if (!parents.length) {{ result.push([...path].reverse()); return; }}
      for (const edge of parents) walk(edge.source, [...path, edge.source]);
    }}
    walk(id, [id]);
    return result;
  }}
  function showDetails(id) {{
    const n = nodesById.get(id);
    if (!n) return;
    selected = id;
    const cls = n.classifications.length ? n.classifications.join(', ') : 'unclassified';
    const paths = pathsTo(id).map(p => p.map(i => nodesById.get(i).label).join(' -> '));
    details.replaceChildren();
    const title = document.createElement('h3'); title.textContent = n.label; details.appendChild(title);
    const rows = [
      ['Ecosystem', n.ecosystem], ['Version', n.version || 'unknown'],
      ['Classifications', cls], ['Direct', String(n.direct)],
      ['Vulnerable', String(n.vulnerable)], ['Uncertain', String(n.uncertain)],
      ['Check', n.check_status], ['Check note', n.check_note || 'none'],
      ['Reachability', n.reachability || 'not analyzed'], ['Max severity', n.severity],
      ['Dependency paths', paths.join('; ') || 'direct root dependency']
    ];
    const table = document.createElement('table');
    rows.forEach(([k,v]) => {{ const tr = document.createElement('tr'); const a = document.createElement('th'); a.textContent = k; const b = document.createElement('td'); b.textContent = v; tr.append(a,b); table.appendChild(tr); }});
    details.appendChild(table);
    render();
  }}
  function render() {{
    while (viewport.firstChild) viewport.removeChild(viewport.firstChild);
    const shown = new Set(data.nodes.filter(visible).map(n => n.id));
    const byLayer = new Map();
    data.nodes.filter(n => shown.has(n.id)).forEach(n => {{ if (!byLayer.has(n.layer)) byLayer.set(n.layer, []); byLayer.get(n.layer).push(n); }});
    const coords = new Map();
    byLayer.forEach((nodes, layer) => nodes.forEach((n, i) => coords.set(n.id, {{ x: 40 + layer * 240, y: 40 + i * 70 }})));
    data.edges.forEach(e => {{
      if (!shown.has(e.source) || !shown.has(e.target)) return;
      const a = coords.get(e.source), b = coords.get(e.target);
      const line = el('line', {{ x1: a.x + 130, y1: a.y + 14, x2: b.x, y2: b.y + 14, class: 'edge' + (e.vulnerable_path ? ' vulnerable' : '') }});
      const title = el('title', {{}}); title.textContent = (e.requirement || '') + ' (' + e.kind + ')'; line.appendChild(title);
      viewport.appendChild(line);
    }});
    data.nodes.filter(n => shown.has(n.id)).forEach(n => {{
      const p = coords.get(n.id);
      const classes = ['node', n.direct ? 'direct' : '', n.vulnerable ? 'vulnerable' : '', selected === n.id ? 'selected' : ''].filter(Boolean).join(' ');
      const group = el('g', {{}});
      const rect = el('rect', {{ x: p.x, y: p.y, width: 260, height: 28, rx: 6, class: classes }});
      const text = el('text', {{ x: p.x + 8, y: p.y + 18 }}); text.textContent = n.label.length > 36 ? n.label.slice(0, 35) + '…' : n.label;
      group.append(rect, text); group.addEventListener('click', () => showDetails(n.id));
      viewport.appendChild(group);
    }});
    viewport.setAttribute('transform', 'translate(' + tx + ',' + ty + ') scale(' + scale + ')');
  }}
  svg.addEventListener('wheel', e => {{ e.preventDefault(); scale = Math.min(3, Math.max(0.25, scale * (e.deltaY > 0 ? 0.9 : 1.1))); render(); }}, {{ passive: false }});
  const canvas = document.getElementById('canvas');
  canvas.addEventListener('mousedown', e => {{ dragging = true; last = {{ x: e.clientX, y: e.clientY }}; canvas.classList.add('dragging'); }});
  window.addEventListener('mousemove', e => {{ if (!dragging) return; tx += e.clientX - last.x; ty += e.clientY - last.y; last = {{ x: e.clientX, y: e.clientY }}; render(); }});
  window.addEventListener('mouseup', () => {{ dragging = false; canvas.classList.remove('dragging'); }});
  document.getElementById('reset').addEventListener('click', () => {{ scale = 1; tx = 40; ty = 40; render(); }});
  ['search','ecosystem','severity','dependency','checkStatus','reachabilityFilter','vulnerableOnly','hideClean'].forEach(id => document.getElementById(id).addEventListener(id === 'search' ? 'input' : 'change', render));
  render();
}})();
</script>
</body>
</html>
"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::dependency::DependencySpec;
    use crate::core::graph::ProjectInfo;
    use crate::core::package::{DependencyType, PackageNode, ResolutionStatus};

    fn graph_with_package(name: &str) -> DependencyGraph {
        let project = ProjectInfo {
            name: "<project>&\"><script>alert(1)</script>".to_string(),
            path: ".".to_string(),
            scanned_at: chrono::Utc::now(),
            tool_version: "0.2.0".to_string(),
            ecosystems: vec![Ecosystem::Npm],
            workspaces: Vec::new(),
        };
        let mut graph = DependencyGraph::new(project);
        let node = graph.insert_node(PackageNode::new(
            name,
            Some("1.0.0".to_string()),
            Ecosystem::Npm,
            DependencyType::Runtime,
            ResolutionStatus::Resolved,
        ));
        let spec = DependencySpec::new(
            Ecosystem::Npm,
            name,
            Some("^1.0.0".to_string()),
            DependencyType::Runtime,
        );
        graph.add_root_edge(node, &spec);
        graph
    }

    #[test]
    fn dot_labels_are_escaped() {
        let graph = graph_with_package("pkg\"\\\nname");
        let dot = render_dot(&graph);
        assert!(dot.contains("pkg\\\"\\\\\\nname"));
        assert!(!dot.contains("pkg\"\\\nname@1.0.0"));
    }

    #[test]
    fn interactive_html_escapes_project_and_embedded_payload() {
        let graph = graph_with_package("<script>alert('package')</script>");
        let html = render_interactive_html(&graph, "note <b>").expect("HTML rendering");
        assert!(html.contains("&lt;project&gt;&amp;"));
        assert!(!html.contains("<project>"));
        assert!(html.contains("\\u003cscript\\u003ealert"));
        assert!(!html.contains("<script>alert('package')</script>"));
        assert!(!html.contains("note <b>"));
    }

    #[test]
    fn interactive_html_renders_nodes_without_optional_attrs() {
        let graph = graph_with_package("renderable-package");
        let html = render_interactive_html(&graph, "").expect("HTML rendering");
        assert!(html.contains("function el(name, attrs = {})"));
        assert!(html.contains("el('title', {})"));
        assert!(html.contains("group.append(rect, text)"));
        assert!(!html.contains("rect.appendChild(text)"));
    }
}
