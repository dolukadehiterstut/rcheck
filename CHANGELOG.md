# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-11-30

Security and correctness hardening release.

### Added

- Versioned report contracts: JSON schema `1.3` and graph payload schema `1.0`, with documented
  additive compatibility rules in `docs/JSON_SCHEMA.md` and `docs/GRAPH_SCHEMA.md`.
- Explicit reachability evidence confidence (`EvidenceConfidence`) exposed in JSON, HTML, SARIF
  and graph payloads alongside status, evidence and caveats.
- Deterministic seeded property tests for graph statistics, path traversal, report determinism
  and OSV version-range semantics (`tests/properties.rs`); seeded malformed-input regressions for
  manifests, lockfiles, OSV JSON, configuration and cache entries (`tests/fuzz_inputs.rs`); local
  SARIF 2.1.0 structural and cross-format consistency checks (`tests/sarif_validation.rs`).
- Optional libFuzzer harnesses in `fuzz/` for manifest parsing, OSV responses and cache entries,
  kept out of the default suite.
- Reproducible offline benchmark harness (`examples/benchmark.rs`) covering small/medium/large
  lockfile graphs, report rendering, bounded path enumeration, injected OSV checks at different
  concurrency limits and cache-heavy offline reads. Measured results and host details are in
  `docs/PERFORMANCE.md`.
- CI workflows for Linux/macOS/Windows, an opt-in live-test job, a dependency-audit workflow,
  dependabot configuration and native multi-platform release artifacts with SHA-256 checksums.
- Documentation: architecture, security model/threat model, JSON and graph schemas,
  troubleshooting and performance evidence.

### Changed

- Report display filters now key on stable `package_id`; two packages with the same name and
  version (for example in separate npm workspaces) can no longer be filtered incorrectly.
- OSV version comparison uses a total order, so range evaluation and fixed-version sorting cannot
  depend on input ordering. PEP 440 ordering and npm SemVer are kept distinct.
- Advisory records with empty `affected`, unsupported or malformed ranges, GIT-only ranges or
  unparseable events are uncertain rather than clean. A matched finding with an unevaluable range
  keeps its finding but makes the scan incomplete.
- Merging duplicate advisories preserves uncertainty from either record instead of upgrading the
  merged finding to exact confidence; affected ranges are unioned.
- HTTP redirects are followed only on the same HTTPS origin (same host and effective port, no
  credentials), preventing manifest-driven or advisory-driven SSRF via redirects.
- Cache reads, stats, clear and prune reject symlinked entries and symlinked namespaces; one entry
  is capped at 96 MiB and temporary writes use `create_new`.
- HTML graph exports no longer hide findings when a package's severity is `none`.
- Incomplete scans are explicitly described in terminal output instead of implying a clean result.

### Hardening

- Full OSV responses are validated before cache insertion; malformed or empty advisory IDs mark
  results uncertain instead of clean.
- No failed, uncertain, unchecked or unresolved result is ever reported as clean or removed from
  exit-status calculation by display/reachability/graph filters.
- No new runtime dependencies were added in v0.4.0; fuzz harnesses live in a separate workspace.

### Fixed

- Stable filter identity for duplicate `name@version` packages.
- `unchecked_details` are sorted by stable package id, so reports are byte-identical for identical
  graphs regardless of node insertion order.
- Duplicate advisory merges choose a deterministic primary id and sort/de-duplicate aliases, fixed
  versions, affected ranges and references, so report bytes do not depend on OSV advisory order.
- Python module-to-distribution mappings are normalized on both sides, so aliases such as
  `rest_framework`, `pydantic_core` and `google.cloud.secretmanager` work during real scans rather
  than only when the helper is called directly.
- SARIF rule precision and result metadata for uncertain matches; reachability confidence is
  present in all structured reports.
- The graph payload carries a schema version and documents that filters are display-only.

## [0.3.0] - 2026-11-27

Workspace & Reachability Intelligence.

### Added

- npm workspace scanning: `package.json` `workspaces` arrays/objects and `pnpm-workspace.yaml`
  `packages` patterns, with `*`, `**`, `?` and `!` exclusions, local path handling, deterministic
  warnings, and a 500-package/depth-12 cap. Discovered workspaces are merged into the existing
  graph without adding synthetic project nodes.
- Matched `workspace:` links are skipped; unmatched `workspace:`/`file:`/`link:` specifiers stay
  unresolved and are never registry-requested.
- Opt-in static reachability triage (`--reachability`, `reachability = true`) with
  `observed`/`dependency_path`/`declared_only`/`unknown` statuses, evidence, summary counts and
  priority annotations. Reachability never hides findings or changes exit codes.
- In-flight duplicate request coalescing for registry and OSV HTTP calls, keyed by method, URL,
  body and size limit. Coalescing is enabled by default and can be disabled with
  `--no-coalesce` or `no_coalesce = true`.
- Configuration profiles and environments: built-in `default|fast|safe|ci|full|offline`,
  custom `[profiles.*]` and `[environments.*]`, `RCHECK_PROFILE` and `RCHECK_ENV`, with
  precedence built-in profile < custom profile < base file < environment < CLI flags.
- Global `--profile`, `--environment` and `--no-coalesce`; scan-level `--reachability`; graph
  display filters `--filter-status`, `--filter-reachability` and `--hide-clean` for DOT and
  interactive HTML exports.
- Schema `1.2` fields: per-finding `check_status`/`check_note`, `unchecked_details`,
  `configuration`, `reachability`, workspace metadata and SARIF run properties. HTML reports
  show check/confidence columns, structured unchecked packages, reachability evidence,
  configuration details and graph filters.

### Changed

- JSON schema is now `1.2`; all v1.0 and v1.1 fields remain present for backward compatibility.
- Reports carry scan context: effective profile, environment, coalescing and reachability.
- Static and interactive graphs show uncertainty/reachability metadata and support display-only
  filters. The synthetic project root is now shown in interactive graph payloads.
- Public `run_scan`, `run_scan_with`, `build_clients`, `ReportData::build`, `render_dot` and
  `render_interactive_html` remain as wrappers. New feature-aware APIs accept `ScanFeatures`.

### Hardening

- Coalesced failures are shared only while a request is in flight; later callers retry. No
  failed, uncertain or unchecked result is ever persisted or reported as clean.
- Workspace discovery never installs packages, runs lifecycle scripts, canonicalizes to
  registry URLs, or turns unmatched local links into registry requests.
- Reachability and all display/graph filters continue to leave exit status `0/1/2/3`
  unchanged where v0.2 would produce the same result.
- No new runtime or development dependencies were added in v0.3.0.

### Fixed

- Interactive HTML graph rendering no longer aborts on the first edge when an SVG helper is
  called without attributes; node labels are now sibling `<text>` elements instead of invalid
  children of `<rect>`.

## [0.2.0] - 2026-11-27

Advanced Dependency Intelligence.

### Added

- Commands: `imports`, `outdated`, `graph` (`--format dot|html`) and
  `cache info|clear|prune`, alongside `scan`, `tree`, `audit`, `check`, `info` and `report`.
- Optional `rcheck.toml` configuration discovered from `--config`, `RCHECK_CONFIG` or the
  current directory; CLI flags override file values. Added HTTPS-only config base URLs and
  `RCHECK_PYPI_BASE`, `RCHECK_NPM_BASE`, `RCHECK_OSV_BASE` overrides.
- Shared scan flags: `--outdated`, `--severity`, `--direct-only`, `--transitive-only` and
  `--max-depth` as an alias for `--depth`.
- Resolution source/detail and package classifications, parent-aware lockfile edges, install
  path, source-file/marker provenance, and version conflicts with requirements, paths and
  references in reports.
- Heuristic risk intelligence findings kept separate from confirmed vulnerabilities, plus
  deterministic P0–P3 vulnerability prioritization and display-only severity/directness filters.
- Opt-in outdated analysis for terminal, JSON, HTML and SARIF reports, using SemVer for npm
  and PEP 440 release-segment heuristics for Python.
- Interactive self-contained HTML graph export with zoom/pan, search, filters, selection and
  dependency paths, plus Graphviz DOT export.
- Cache management commands and cache format version 2 with obsolete/corrupt entry handling.

### Changed

- JSON schema is now `1.1`; all v1.0 fields remain present for backward compatibility.
- SARIF and HTML reports include resolution, risk intelligence, prioritization and optional
  outdated sections; the static HTML graph is capped at roughly 120 nodes while `graph`
  exports the full graph.
- Display filters no longer affect exit status: codes are computed from the unfiltered scan
  (`0` clean, `1` findings at threshold, `2` invalid args/config, `3` fatal/incomplete).
- Lockfile expansion is keyed by parent package so shared dependencies remain reachable through
  each parent while cycles are still bounded, and it uses an explicit work queue so deep chains
  no longer consume one stack frame per package.

### Hardening

- Obsolete and corrupt cache entries are ignored and removed instead of being interpreted as
  valid responses; expired entries can be pruned explicitly.
- Failed, uncertain and unchecked vulnerability lookups continue to mark scans incomplete
  rather than producing clean results.
- Graph exports embed data with script-safe JSON and escaped labels, with no external assets.

## [0.1.0] - 2026-11-27

Initial MVP release.

### Added

- Recursive dependency resolution for PyPI and npm, including transitive edges, cycles,
  extras, manifest/lockfile conflicts and unresolved dependencies.
- Lockfile support for `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package-lock.json`,
  `npm-shrinkwrap.json`, `yarn.lock` and `pnpm-lock.yaml`.
- HTTPS-only PyPI, npm and OSV.dev clients with timeouts, bounded retries, size limits,
  bounded concurrency, local caching and offline mode.
- Commands: `scan`, `tree`, `audit`, `check`, `info` and `report`.
- Terminal, JSON (`1.0`), self-contained HTML (with inline SVG graph) and SARIF 2.1.0
  output.
- Deterministic risk scoring and documented exit codes (`0`, `1`, `2`, `3`).
- Heuristic static source import analysis that never executes project code.
- Offline deterministic unit/integration tests plus separately ignored live smoke tests.
- Documentation: README, LICENSE, SECURITY, CHANGELOG and CONTRIBUTING.

### Notes

- No packages are installed and no project lifecycle scripts are executed.
- npm workspaces are detected but not automatically expanded in this release.
