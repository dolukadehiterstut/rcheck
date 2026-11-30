# Architecture

This document describes the code in this repository at `Cargo.toml` version
`0.4.0`. It is a map of the implementation, not a roadmap. Report schemas are
documented separately in [JSON_SCHEMA.md](JSON_SCHEMA.md) and
[GRAPH_SCHEMA.md](GRAPH_SCHEMA.md); trust boundaries are in
[SECURITY_MODEL.md](SECURITY_MODEL.md); operational problems are in
[TROUBLESHOOTING.md](TROUBLESHOOTING.md).

## High-level shape

```
CLI / library call
      |
      v
config + profile/environment resolution      src/config.rs, src/cli/mod.rs
      |
      v
project + workspace detection               src/core/project.rs
      |                                     src/ecosystems/npm/workspace.rs
      v
manifest/lockfile parsers                   src/ecosystems/{python,npm}
      |
      v
dependency resolution into DependencyGraph  src/core/{dependency,graph,resolver}.rs
      |                                     injected PackageProvider
      v
optional source + reachability analysis     src/analysis/{source,reachability}.rs
      |
      v
OSV checks over resolved versions           src/vulnerability/*
      |                                     injected VulnerabilityChecker
      v
conflicts, stats, risk, prioritization      src/core/graph.rs, src/analysis/*
      |
      v
terminal / JSON / HTML / SARIF / graph      src/output/*
```

`src/lib.rs` exposes the library modules and re-exports the public scan
entrypoints. `src/main.rs` is a small `clap` + `tokio` wrapper: it initializes
tracing from `RUST_LOG` (or `--verbose`/`--quiet`), calls `cli::commands::execute`,
prints errors to stderr, and exits with the returned code.

## Module responsibilities

| Area | Files | Responsibility |
| --- | --- | --- |
| CLI | `src/cli/mod.rs`, `src/cli/commands.rs` | Defines subcommands/flags and turns them into scan options, features, filters, output, and exit codes. |
| Configuration | `src/config.rs` | Discovers `rcheck.toml`, resolves built-in/custom profiles and environments, validates HTTPS base URLs and non-zero limits. |
| Orchestration | `src/scan.rs` | Builds clients, validates options, runs the pipeline, and defines `ScanOutcome::exit_code`. |
| Core model | `src/core/package.rs`, `dependency.rs`, `graph.rs` | Package identity, enum values, graph nodes/edges, unresolved records, completeness tracking, path search, conflict detection, and stats. |
| Detection | `src/core/project.rs` | Finds supported manifests for the selected ecosystem. |
| Resolution | `src/core/resolver.rs` | Uses lockfile versions first, then registry metadata through `PackageProvider`; enforces depth/package limits. |
| Ecosystem parsers | `src/ecosystems/python/`, `src/ecosystems/npm/` | Read manifests and lockfiles as data; npm also discovers workspaces and filters local links. |
| Network/cache | `src/registry/{http,cache,npm,pypi}.rs`, `src/registry/mod.rs` | HTTPS transport, response limits, retries, in-flight coalescing, cache, and registry providers. |
| Advisories | `src/vulnerability/{osv,matcher,models}.rs` | OSV query client, version-range matching, deduplication, confidence, and finding models. |
| Analysis | `src/analysis/{source,reachability,risk,priority,outdated}.rs` | Static import evidence, heuristic reachability, risk notes, deterministic priority tiers, and optional registry version comparisons. |
| Rendering | `src/output/*` | Terminal text, JSON report model/renderer, self-contained HTML, SARIF 2.1.0, and graph exports. |
| Errors | `src/errors.rs` | `RcheckError` classes and process exit codes. |

## Scan pipeline

`run_scan_with_features_and_clients` is the central pipeline. Production callers
reach it through `run_scan` or `run_scan_with_features`;
`build_clients_with_features` constructs the production clients used by those
paths. Tests inject their own clients through `run_scan_with` or
`run_scan_with_features_and_clients`.

1. **Validate options.** Zero depth, package count, timeout, retries, or
   concurrency is rejected as configuration input. Production client construction
   also rejects zero timeout/retries/concurrency and non-HTTPS endpoints.
2. **Detect the project.** `detect_project` returns the root, ecosystems, name,
   and warnings. It rejects non-directories and a selection with no supported
   manifests. For npm, `workspace::discover` finds workspace roots from
   `package.json` `workspaces` and `pnpm-workspace.yaml` `packages`.
3. **Parse inputs.** Python and npm parsers produce `ParsedProject` values with
   declared dependencies, lockfile graphs, version overrides, files, and
   warnings. npm workspace parsing merges workspace projects into the same
   graph and filters matched local links.
4. **Resolve versions and edges.** `resolve_ecosystem` builds `PackageNode`s and
   `DependencyEdge`s. Exact lockfile versions take precedence; registry metadata
   is used when resolution is needed. Nodes are keyed by
   `(ecosystem, normalized_name, version)`; missing versions become unresolved
   nodes rather than guesses. Depth and package limits mark the graph incomplete.
5. **Enrich with static analysis.** `--source-analysis` or `--reachability` runs
   `source::analyze_project`; `--reachability` additionally adds per-package
   reachability assessments. Source analysis reads text files only.
6. **Check advisories.** When enabled, `scan_graph` queries OSV for every node
   with an exact version and supported ecosystem. Results are attached as
   confirmed findings, `clean`, `uncertain`, `check_failed`, or `not_checked`.
   Failures and uncertainty mark the scan incomplete; a failed check is never a
   clean result.
7. **Derive final data.** `detect_version_conflicts`, `graph.stats()`, and
   `assess_risk` produce conflicts, counts, and heuristic risk notes.
   Prioritization and renderers build views over the same graph.
8. **Compute exit status before display filters.** `ScanOutcome::exit_code`
   returns `1` for findings at or above the threshold, otherwise `3` for an
   incomplete graph, otherwise `0`. `--severity`, `--direct-only`,
   `--transitive-only`, and graph filters can change what is shown but not this
   calculation.

## Injection boundaries

The pipeline depends on three narrow traits, which is how the offline test suite
avoids network access:

| Boundary | Trait / implementation | Used for |
| --- | --- | --- |
| Package resolution | `PackageProvider`: `resolve_version`, `package`, `versions` | Registry metadata, version selection, and outdated analysis. `Registry` is the production implementation. |
| HTTP | `HttpClient`: `get_json`, `post_json` | Production `ReqwestHttpClient`, optional `CoalescingHttpClient` decorator, and test doubles. |
| Advisories | `VulnerabilityChecker::query` | Production `OsvClient` and mock checkers. |

`build_clients_with_features` wraps the transport in `CoalescingHttpClient`
unless `--no-coalesce` / `no_coalesce = true` is set. Coalescing keys on method,
URL, canonical POST body, and `max_bytes`; it shares only in-flight operations
and does not persist failures as clean cache entries.

## Configuration and defaults

Configuration layers, from lowest to highest precedence:

1. built-in profile (`default` unless selected),
2. custom `[profiles.<name>]` with the same name,
3. base fields in `rcheck.toml`,
4. `[environments.<name>]` overrides,
5. CLI flags.

Selection comes from CLI flags first, then `RCHECK_PROFILE` / `RCHECK_ENV`,
then the file's `profile` / `environment` keys. The config file is chosen by
`--config`, then `RCHECK_CONFIG`, then `./rcheck.toml`. Built-ins are `default`,
`fast`, `safe`, `ci`, `full`, and `offline`.

`ScanOptions::default()` uses `max_depth = 30`, `max_packages = 10_000`, and
`check_vulnerabilities = true`. `NetworkOptions::default()` uses a 30-second
timeout, 3 retry attempts, concurrency 12, and no overrides.
`ScanFeatures::default()` has `reachability = false`, `coalesce = true`, and no
profile/environment selection.

Default endpoints are `https://pypi.org`, `https://registry.npmjs.org`, and
`https://api.osv.dev`. Overrides in config or `RCHECK_PYPI_BASE`,
`RCHECK_NPM_BASE`, and `RCHECK_OSV_BASE` must still be HTTPS URLs.

## Bounds and resource controls

These are implementation constants, not performance promises:

| Area | Control |
| --- | --- |
| Graph | `--depth` / `--max-packages` (defaults 30 / 10,000); `paths_to` uses a 200,000-step search budget. JSON report paths use `paths_to(node, 3, 20)`; conflict paths use `paths_to(index, 4, 16)`. |
| Registry responses | PyPI index 32 MiB, PyPI package metadata 16 MiB, npm packument 64 MiB, OSV query 8 MiB. Non-success bodies are previewed from at most 64 KiB / 300 characters. |
| HTTP | Configurable timeout, retries, and concurrency; redirect limit 5; HTTPS same-origin redirects only. `reqwest` is built with `rustls-tls` and `gzip`; no brotli/deflate feature is enabled. |
| Cache | Format version 2, 96 MiB maximum per entry, 24-hour registry TTL, 6-hour OSV TTL, and stale entries accepted in offline mode. |
| Workspace discovery | 500 packages, traversal depth 12, `follow_links(false)`, skips `node_modules` and dot-directories. |
| Source analysis | 5,000 files and 1 MiB per source file; symlinks are not followed. |
| Rendering | Terminal findings 200 verbose / 20 normal, tree depth 60 and 500 lines, unresolved table 10; inline HTML SVG about 120 nodes with 30-character labels; interactive graph path search stops at 40 path nodes or 12 results. |

## Completeness and exit codes

`DependencyGraph::is_incomplete()` is true when `scan_complete` is false, any
unresolved dependency, API error, or unresolved node exists. The resolver marks
depth/package truncation and resolution failures; `scan_graph` marks unresolved
packages, OSV failures, uncertain matches, and not-checked packages when the OSV
phase runs.

`RcheckError::exit_code()` maps `Config` and `Parse` to `2`, and `Io`, `Network`,
`Registry`, `Cache`, and `Fatal` to `3`. A completed scan uses
`ScanOutcome::exit_code`: findings take precedence, then incompleteness, then
success. `--fail-on never` disables finding-based failure; `--fail-on any` uses
`Severity::Unknown` as its threshold.

## Outputs

All structured non-graph reports are built from `ReportData`:

- Terminal: `src/output/terminal.rs` renders human-oriented scan, audit, check,
  tree, info, imports, and outdated output.
- JSON: schema `1.3`; see [JSON_SCHEMA.md](JSON_SCHEMA.md).
- HTML: self-contained report with inline CSS/JS and a capped inline SVG graph.
- SARIF: version `2.1.0`, rules keyed by `finding.canonical_id()`, result
  locations and dependency paths, with run properties carrying scan metadata.
- Graph exports: versioned payload `1.0` for the embedded interactive graph and
  DOT rendering from the same filters; see [GRAPH_SCHEMA.md](GRAPH_SCHEMA.md).

Graph exports have a versioned payload, but their layout and DOT/HTML
presentation are provisional. JSON and SARIF are the stable report contracts;
the documented graph payload fields are the intended graph automation surface.

## Testing

The default suite is offline and deterministic:

- unit tests live beside modules in `src/**`,
- end-to-end and CLI behavior live in `tests/integration.rs` and `tests/cli.rs`,
- seeded property-style tests live in `tests/properties.rs` (graph stats/paths,
  report ordering, npm ranges, PEP 440 ordering, deduplication, uncertainty),
- SARIF 2.1.0 structural and cross-format consistency checks live in
  `tests/sarif_validation.rs`,
- deterministic fuzz-style regressions live in `tests/fuzz_inputs.rs`, with
  optional libFuzzer harnesses in the separate `fuzz/` workspace (not part of
  the default suite),
- live registry/OSV smoke tests in `tests/live.rs` are `#[ignore]` and run
  separately with `cargo test --test live -- --ignored`.

An offline measurement harness lives in `examples/benchmark.rs` and is documented
in [PERFORMANCE.md](PERFORMANCE.md); it is an example, not a Cargo `[[bench]]`
target. CI runs the format check on Ubuntu, and runs clippy, tests, and the
release build on Ubuntu, macOS, and Windows. Release packaging is described in
[CONTRIBUTING.md](../CONTRIBUTING.md).

## Explicit non-goals

RCheck does not install packages, build source distributions, execute project
code, run lifecycle scripts, follow URLs found in project files, resolve
arbitrary local paths, validate signatures, or prove runtime reachability or
exploitability. Static reachability and risk intelligence are triage heuristics.
