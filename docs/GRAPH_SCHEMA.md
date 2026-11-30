# Graph export schema

> **Status:** graph exports are schema-versioned but provisional. The embedded
> payload has a version (`1.0`) and its documented fields are the intended
> automation surface, but layout, filters, and DOT/HTML presentation may still
> change. JSON and SARIF remain the stable report contracts.

This document describes `rcheck graph` output in v0.4.0. The payload is built in
`src/output/graph.rs` from the same `DependencyGraph` used by reports.

```sh
rcheck graph . --format html --output graph.html
rcheck graph . --format dot --output graph.dot
rcheck graph . --format html --filter-status vulnerable --hide-clean
```

`--output -` writes to stdout. `graph` accepts the shared scan arguments; unlike
report commands, report-specific flags such as `--outdated`, `--severity`,
`--direct-only`, and `--transitive-only` do not change its output.

## Versioning

- `GRAPH_SCHEMA_VERSION = "1.0"`.
- Additive changes keep the version stable; removing or changing field semantics
  requires a new version.
- The version is emitted in the JSON payload embedded in interactive HTML.
- DOT output is rendered from the same node/edge data but has no explicit
  `schema_version` marker; it is a visual export, not a machine-readable
  contract.

## Embedded payload

Interactive HTML contains:

```html
<script id="graph-data" type="application/json">{payload}</script>
```

The payload object has:

| Key | Type | Notes |
| --- | --- | --- |
| `schema_version` | string | `"1.0"`. |
| `nodes` | array | `GraphNode` objects, including the synthetic root. |
| `edges` | array | `GraphEdge` objects whose endpoints are both visible. |
| `vulnerable` | array | Visible node ids with at least one attached finding. |

Node ids are `petgraph` `NodeIndex` values rendered as integers. They describe
the in-memory graph and are not stable package ids across scans. Use `name`,
`version`, and `ecosystem` for human identification. The stable report id is in
the JSON/SARIF reports, not in this payload.

### `nodes[]`

| Key | Type | Notes |
| --- | --- | --- |
| `id` | integer | Node index. |
| `label` | string | `name@version` for resolved non-project packages; otherwise `name`. Root uses the project name. |
| `name` | string | Display name. |
| `version` | string or `null` | Exact version when known. |
| `ecosystem` | string | `pypi`, `npm`, or `project`. |
| `direct` | boolean | Directly declared by the project; false for the root. |
| `root` | boolean | True only for the synthetic project root. |
| `vulnerable` | boolean | True when the node has at least one attached finding. |
| `uncertain` | boolean | True when check status is `uncertain` or any finding has `match_confidence: uncertain`. |
| `check_status` | string | `vulnerable`, `clean`, `not_checked`, `check_failed`, or `uncertain`. |
| `check_note` | string or `null` | Caveat from the vulnerability check. |
| `reachability` | string or `null` | `observed`, `dependency_path`, `declared_only`, or `unknown`; `null` when reachability did not run or the node is the root. |
| `severity` | string | Lowercase maximum finding severity: `unknown`, `none`, `low`, `medium`, `high`, or `critical`; `none` when no findings. |
| `classifications` | array | Zero or more of `direct`, `transitive`, `development`, `optional`, `peer`, `conditional`, `platform_specific`, `unresolved`. |
| `depth` | integer | Shortest BFS distance from the root. |
| `layer` | integer | Same value as `depth`; used for horizontal layout. |

The root node is always emitted and always visible. Other nodes are emitted only
if they pass active export filters.

### `edges[]`

| Key | Type | Notes |
| --- | --- | --- |
| `source`, `target` | integer | Node ids. Edges are omitted unless both endpoints are visible. |
| `requirement` | string or `null` | Raw requirement text from the dependency edge. |
| `kind` | string | Edge source: `manifest`, `lockfile`, or `registry`. |
| `vulnerable_path` | boolean | True when the target node has at least one attached finding. It marks the edge red in HTML. |

## Display-only filters

| Flag | Values | Effect |
| --- | --- | --- |
| `--filter-status` | `all`, `vulnerable`, `uncertain`, `clean`, `check-failed`, `not-checked` | Keep nodes by vulnerability/check status. |
| `--filter-reachability` | `all`, `observed`, `dependency-path`, `declared-only`, `unknown` | Keep nodes by static reachability status. Requires `--reachability` to be meaningful. |
| `--hide-clean` | flag | Hide nodes with `check_status: clean`, no uncertainty, and no findings. |

Rules:

- Filters apply to non-root nodes; the root stays visible.
- An edge is shown only when both endpoints remain visible.
- `vulnerable` requires at least one finding, not merely a `vulnerable` check
  status.
- `uncertain` includes uncertain check status or uncertain finding confidence.
- Filters are computed after the scan and never affect exit status. A filtered
  graph can omit a finding that still causes `rcheck graph` to exit `1`; exit
  codes use `ScanOutcome::exit_code` before filters.

## HTML export

`--format html` produces a self-contained page with inline CSS/JavaScript and no
external assets or backend calls. It includes:

- search input,
- ecosystem, severity, dependency, check-status, and reachability selectors,
- `vulnerable only` and `hide clean` checkboxes,
- reset button,
- pan/zoom via wheel and drag,
- layered SVG layout using `node.layer`,
- a details pane with ecosystem, version, classifications, directness,
  vulnerability/uncertainty, check status/note, reachability, max severity, and
  dependency paths.

Implementation details that consumers should not rely on as stable:

- labels longer than 36 characters are truncated to 35 plus an ellipsis,
- the details pane walks at most 12 paths and stops a walk after 40 path nodes,
- colors and node geometry are presentation only.

The project name, scan timestamp, and note are HTML-escaped. The JSON payload is
escaped for script embedding by replacing `<`, `>`, `&`, U+2028, and U+2029.

## DOT export

`--format dot` emits:

```dot
digraph rcheck {
  rankdir=LR;
  node [shape=box, fontname="Helvetica"];
  n1 [label="pkg@1.0.0", color="red", style="filled", fillcolor="#ffe4e4", penwidth=2];
  n0 -> n1 [label="^1.0.0", color="manifest"];
}
```

- Vulnerable nodes are red/filled; direct nodes use `penwidth=2`.
- Edge labels are the raw requirement; edge color is `manifest`, `lockfile`, or
  `registry`.
- Labels escape backslashes, quotes, and newlines.
- Only visible nodes/edges are emitted. The synthetic root is not declared as a
  node, but its index (`n0`) may appear as an edge endpoint for direct
  dependencies.

DOT is intended for quick visual inspection with Graphviz. It does not carry
`schema_version`, package ids, check status, reachability, or classification
metadata.

## Relationship to report SVG

The HTML report (`rcheck report --format html`) has a separate inline SVG graph
capped at roughly 120 nodes with 30-character labels. It is not the same payload
as `rcheck graph --format html`; the report SVG is for readability, while graph
exports buffer the full filtered graph.
