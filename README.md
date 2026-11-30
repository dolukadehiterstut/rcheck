# RCheck

RCheck v0.4.0 is a static, cross-ecosystem dependency analyzer and vulnerability scanner for
Python/PyPI and JavaScript/npm projects. It reads manifests and lockfiles, builds a dependency
graph, checks exact versions against [OSV.dev](https://osv.dev/), and produces terminal, JSON,
HTML, SARIF and graph reports.

Source repository: <https://github.com/dolukadehiterstut/rcheck.git>

> **Stability boundary.** JSON report schema `1.3` and graph payload schema `1.0` are versioned
> additive interfaces. Graph *layout* and the interactive HTML/DOT presentation are not stable
> APIs; use the documented payload fields for automation. Triage heuristics (risk scores,
> priority tiers and static reachability) are evidence aids, not exploitability proofs.

RCheck is deliberately conservative:

- It **never executes scanned project code**, installs packages, or runs lifecycle scripts.
- It **never fetches arbitrary URLs** from manifests. Only configured PyPI, npm and OSV HTTPS
  endpoints are contacted, with size limits, retries, timeouts and bounded concurrency.
- An incomplete scan is reported as incomplete. Failed, uncertain and unchecked vulnerability
  results are **never** treated as clean.
- Reachability and display/graph filters are triage aids only. They never remove a finding from
  exit-status calculation.

---

## For standard users

### Install

Rust 1.85 or newer is required.

```sh
git clone https://github.com/dolukadehiterstut/rcheck.git
cd rcheck
cargo build --release
./target/release/rcheck --help
```

You can also install the binary with `cargo install --path .`.

### Your first scan

Run this in a Python or npm project:

```sh
rcheck scan .
```

That prints a human-readable report: packages, dependency paths, confirmed OSV findings, risk
notes and an overall risk score. If there is a lockfile, RCheck uses the exact versions in it;
no package installation is needed.

For CI, use `check` so the result is communicated through the exit code:

```sh
rcheck check . --fail-on high
```

### Everyday commands

| Command | What it is for |
| --- | --- |
| `rcheck scan .` | Full terminal report for humans. |
| `rcheck tree .` | Dependency tree only; no vulnerability checks. |
| `rcheck audit .` | Confirmed vulnerability findings only. |
| `rcheck check . --fail-on high` | CI-friendly pass/fail check. |
| `rcheck report . --format html` | Write a self-contained HTML report. |
| `rcheck report . --format json` | Write a machine-readable JSON report. |
| `rcheck report . --format sarif` | Write a SARIF 2.1.0 report for code-scanning tools. |
| `rcheck info <package> --ecosystem python` | Look up one package's metadata/advisories. |
| `rcheck cache info` | Inspect the local response cache. |

Useful flags:

| Flag | Effect |
| --- | --- |
| `--include-dev` | Include development dependencies. |
| `--include-optional` | Include optional dependencies. |
| `--include-peer` | Include peer dependencies. |
| `--offline` | Use cached data only; make no network requests. |
| `--no-vulnerabilities` | Skip OSV lookups; just build the dependency view. |
| `--reachability` | Add static import-based triage. |
| `--profile ci` | Use a predefined configuration profile. |
| `--quiet` | Reduce terminal output. |

### What to do with the result

- **`scan`** is for reading and understanding a project.
- **`check`** is for CI. Exit code `0` means no finding reached your threshold; `1` means a
  finding did; `2` means bad arguments/config; `3` means the scan was incomplete or hit a fatal
  error.
- **`report`** writes a report to stdout or a file. By default, non-terminal reports are written
  to `rcheck-report.<ext>`.
- If you need reproducibility, prefer a lockfile. If RCheck cannot resolve a version, it reports
  the package as unresolved instead of guessing.

### Common recipes

```sh
# Quick dependency tree, no network
rcheck tree . --offline --no-vulnerabilities

# Full scan including dev and optional dependencies
rcheck scan . --include-dev --include-optional

# CI gate that fails on high or critical findings
rcheck check . --fail-on high

# Offline audit using only cached responses
rcheck audit . --offline

# Generate a shareable HTML report
rcheck report . --format html --output report.html

# Static import check: no registry or OSV access
rcheck imports .
```

### Graphs

Graph exports use versioned payload schema `1.0`:

```sh
rcheck graph . --format html --output graph.html
rcheck graph . --format dot --output graph.dot
```

Node and edge fields, status/reachability filters and the display-only filter contract are
documented in [docs/GRAPH_SCHEMA.md](docs/GRAPH_SCHEMA.md). Filters never alter findings or exit
codes. The generated HTML is self-contained and does not load external assets; visual layout and
styling may still change between releases.

---

## For geeks

### How it works

RCheck runs a deterministic pipeline:

1. **Discover** manifests and lockfiles for Python/PyPI and npm.
2. **Parse** declared dependencies, exact locked versions, markers, extras and workspace links.
3. **Build** one dependency graph with parent-aware edges and resolution provenance.
4. **Resolve** missing versions from fixed HTTPS registry endpoints when allowed.
5. **Check** exact versions against OSV.dev; failures and uncertainty remain explicit.
6. **Triage** with heuristic risk intelligence, deterministic P0–P3 priority tiers and optional
   static reachability evidence.
7. **Render** terminal, JSON, HTML, SARIF or provisional graph output.

Scanned code is never executed. Workspace discovery reads manifests as data only, matches local
links against discovered workspaces, and never turns an unmatched local path into a registry
request.

### Supported inputs

| Ecosystem | Manifests | Lockfiles |
| --- | --- | --- |
| Python | `requirements.txt`, `pyproject.toml`, `Pipfile`, `setup.cfg` | `poetry.lock`, `uv.lock`, `Pipfile.lock` |
| npm | `package.json`, `pnpm-workspace.yaml` | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` |

Lockfiles are the source of truth: exact versions and edges are read directly, so a fully locked
project can be scanned with `--offline`. Reports record `resolution_source`/`resolution_detail`,
classifications (direct, transitive, development, optional, peer, conditional, platform-specific,
unresolved), source files, install paths and markers when available. Version conflicts include the
competing requirements, paths and incoming references.

Python markers and extras are evaluated for a fixed CPython 3.11.9 environment on the host OS and
architecture. RCheck cannot introspect a real virtualenv because it never installs or executes
project code.

### npm workspaces

RCheck discovers workspace packages from:

- `package.json` `workspaces` arrays,
- `package.json` `workspaces.packages`,
- `pnpm-workspace.yaml` `packages`,

including `*`, `**`, `?` and `!` exclusion patterns. Discovered manifests are merged into the
same graph; no extra synthetic project nodes are created. Matched `workspace:` links are skipped.
Unmatched `workspace:`, `file:`, `link:`, `git+`, URL and other non-registry specifiers remain
unresolved and are never sent to a registry. Discovery is capped at 500 packages and traversal
depth 12.

### Reachability

`--reachability` reads the same source files as `imports` and classifies each package:

| Status | Meaning |
| --- | --- |
| `observed` | A static Python/JavaScript import named the package: ES module, CommonJS `require()` or statically visible dynamic `import()`. |
| `dependency_path` | The package sits on a path from an observed package. |
| `declared_only` | Declared in a manifest, but no static import evidence was found. |
| `unknown` | No static evidence was available. |

Each assessment records deterministic evidence, a caveat and an evidence-confidence label so
consumers can distinguish strong signals from inference. Python relative imports, aliases, literal
dynamic imports and several package/module mappings are recognized; JavaScript/TypeScript ESM,
CommonJS, static dynamic imports, TS aliases and local `#` imports are recognized. Reachability
adds a rank penalty and rationale to triage priorities, but never removes a finding or changes an
exit code. It is a heuristic: a missing import does not prove that a dependency is unused, and
dynamic imports or native extension loading may be invisible.

### In-flight request coalescing

Duplicate concurrent HTTP requests with the same method, URL, body and size limit share one
in-flight operation. Both registry and OSV lookups are wrapped. Failures are shared only while the
request is in flight; they are never cached as clean results, and later callers retry. Coalescing
is on by default and can be disabled with `--no-coalesce` or `no_coalesce = true`.

### Profiles, environments and configuration

An optional `rcheck.toml` is discovered from `--config`, then `RCHECK_CONFIG`, then the current
working directory. Unknown fields and non-HTTPS base URLs are rejected as configuration errors
(exit code 2).

Resolution order, later layers overriding earlier ones:

1. built-in profile (`default` unless selected),
2. custom `[profiles.<name>]` with the same name,
3. base `rcheck.toml` fields,
4. `[environments.<name>]` overrides,
5. CLI flags.

Select a layer with `--profile`, `--environment`, `RCHECK_PROFILE` or `RCHECK_ENV`. CLI selection
wins over environment variables, which win over the file's `profile`/`environment` keys.

Built-in profiles:

| Profile | Effect |
| --- | --- |
| `default` | Standard limits and network settings. |
| `fast` | Depth 12, 5,000 packages, concurrency 24, timeout 15s, 2 retries. |
| `safe` | Depth 50, 20,000 packages, concurrency 4, timeout 60s, 5 retries. |
| `ci` | `--fail-on high`, dev dependencies, depth 40, reachability enabled. |
| `full` | Dev/optional/peer dependencies, source analysis, reachability, depth 60, 20,000 packages. |
| `offline` | Cached responses only; no network requests. |

Example configuration:

```toml
# Base settings
profile = "default"
cache_dir = "/tmp/rcheck-cache"
offline = false
no_cache = false
max_depth = 30
max_packages = 10000
concurrency = 12
timeout = 30
retries = 3
include_dev = false
include_optional = false
include_peer = false
source_analysis = false
reachability = false
no_coalesce = false
fail_on = "medium"
pypi_base = "https://pypi.org"
npm_base = "https://registry.npmjs.org"
osv_base = "https://api.osv.dev"

[profiles.strict]
fail_on = "high"
include_dev = true
reachability = true

[environments.staging]
offline = true
no_coalesce = true
```

All fields are optional. Base URLs can also be set with `RCHECK_PYPI_BASE`, `RCHECK_NPM_BASE` and
`RCHECK_OSV_BASE` when not set in the config file; every override must still be an HTTPS URL.

### Output formats

| Format | Notes |
| --- | --- |
| Terminal | Human-readable summary, findings, dependency paths, risk and outdated sections. Reachability details are available in structured formats and graphs. |
| JSON | Schema `1.3`, backward compatible with v1.0–v1.2 fields. Includes project/workspace metadata, statistics, packages, edges, findings with `check_status`/`check_note`, unresolved dependencies, API errors, conflicts, completeness reasons, resolution/classification summaries, heuristic `risk_intelligence`, prioritized vulnerabilities, `unchecked_details`, optional `reachability` (with evidence confidence) and `configuration`, applied display filters and optional `outdated` results. See [docs/JSON_SCHEMA.md](docs/JSON_SCHEMA.md). |
| HTML | Single self-contained report with inline CSS/JavaScript and an inline SVG graph capped at roughly 120 nodes. Includes check/confidence columns, structured unchecked packages, reachability evidence and configuration/workspace metadata. |
| SARIF | SARIF 2.1.0 with rules, results, logical package locations, dependency paths and `security-severity`. Run properties carry resolution/risk summaries, check status counts, priorities, uncertainty details, reachability (including confidence), configuration and optional outdated results. Structural tests cover the locally checkable SARIF 2.1.0 constraints; run an external validator as described in [tests/sarif_validation.rs](tests/sarif_validation.rs). |

Render reports explicitly:

```sh
rcheck report . --format json  --output report.json
rcheck report . --format html  --output report.html
rcheck report . --format sarif --output report.sarif
```

`--json` forces JSON format for `report` regardless of `--format`. Use `--output -` for stdout.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed and no finding reached `--fail-on`. |
| `1` | At least one finding reached `--fail-on`. |
| `2` | Invalid arguments or configuration. |
| `3` | Fatal error, or the scan is incomplete: unresolved packages, failed/uncertain/unchecked checks, depth/package limits. |

Findings take precedence over incompleteness: when both are present, the exit code is `1`.
Display filters, graph filters and reachability do not affect this calculation. `--fail-on never`
(`none`) disables finding-based failure. `imports` and `cache` return `0` on success; `outdated`
returns `3` when the underlying scan is incomplete.

### Graph export options

`rcheck graph` supports:

| Flag | Description |
| --- | --- |
| `--format html\|dot` | Choose self-contained interactive HTML or Graphviz DOT. |
| `-o/--output FILE` | Write to a file; `-` means stdout. |
| `--filter-status STATUS` | Keep `all`, `vulnerable`, `uncertain`, `clean`, `check-failed` or `not-checked`. |
| `--filter-reachability STATUS` | Keep `all`, `observed`, `dependency-path`, `declared-only` or `unknown`. Requires `--reachability` for meaningful filtering. |
| `--hide-clean` | Hide nodes with a definitive clean vulnerability check. |

These filters are display-only and never alter exit status. The serialized payload is versioned
(`1.0`) with additive compatibility; visual layout is not a stable API. Both exports buffer the
full graph, while the inline report SVG is capped at roughly 120 nodes for readability.

### Caching, offline mode and endpoints

Responses are cached in the platform cache directory under `rcheck/` unless `--no-cache` is set.
The cache entry format is version 2; obsolete and corrupt entries are ignored and removed, and
expired entries can be removed with `cache prune`. Entries larger than 96 MiB, symlinked entries
and symlinked namespaces are rejected. `--offline` accepts stale cache entries but refuses all
network requests. With `--no-cache`, offline lookups that are not cached fail immediately instead
of returning an empty result. `cache info`, `cache clear` and `cache prune` accept `--cache-dir`
and `--json`. The cache is a performance optimization, not a security boundary; see
[docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md).

Default endpoints:

- PyPI JSON API: `https://pypi.org`
- npm registry: `https://registry.npmjs.org`
- OSV query API: `https://api.osv.dev`

They may be overridden in `rcheck.toml` or with `RCHECK_PYPI_BASE`, `RCHECK_NPM_BASE` and
`RCHECK_OSV_BASE`, but every override must still be an HTTPS URL. Redirects are followed only when
they stay on the same HTTPS origin (host and effective port, no credentials). URLs found inside
manifests, lockfiles or advisories are never fetched.

### Reference: shared flags

`scan`, `tree`, `audit`, `check` and `report` accept a path (default `.`) and these options.
`graph` accepts the same scan arguments but exports graph data rather than report findings, so
report-specific flags such as `--outdated`, `--severity` and `--direct-only` do not change its
output.

| Flag | Default | Description |
| --- | --- | --- |
| `--depth N` / `--max-depth N` | `30` | Maximum dependency depth. |
| `--max-packages N` | `10000` | Maximum number of package nodes. |
| `--ecosystem auto\|python\|npm\|all` | `auto` | Which ecosystems to scan. |
| `--include-dev` | off | Include development dependencies. |
| `--include-optional` | off | Include optional dependencies. |
| `--include-peer` | off | Include peer dependencies. |
| `--source-analysis` | off | Heuristically compare source imports with declared dependencies. |
| `--reachability` | off | Add static import-based reachability triage to reports. |
| `--outdated` | off | Add opt-in registry update analysis to terminal, JSON, HTML and SARIF reports (`scan`/`tree`/`audit`/`check`/`report` only). |
| `--severity LEVEL` | all | Display filter: show findings at or above `any`, `low`, `medium`, `high` or `critical` (`never`/`none` shows all). |
| `--direct-only` / `--transitive-only` | off | Display filter: only show findings on direct/transitive dependencies. |
| `--offline` | off | Use cached responses only; never make a network request. |
| `--no-cache` | off | Disable the local cache. |
| `--cache-dir DIR` | platform cache dir | Override the cache directory. |
| `--timeout SECONDS` | `30` | Per-request timeout. |
| `--retries N` | `3` | Attempts for retryable requests. |
| `--concurrency N` | `12` | Maximum simultaneous registry/OSV requests. |
| `--no-vulnerabilities` | off | Skip OSV checks. |
| `--fail-on LEVEL` | `medium` | `any`, `low`, `medium`, `high`, `critical` or `never` for exit code 1. |
| `--json` | off | Emit JSON instead of terminal output. |
| `--verbose` / `--quiet` | normal | More or less terminal detail; mutually exclusive. |

Global flags, valid for every command:

| Flag | Default | Description |
| --- | --- | --- |
| `--config FILE` | discovered | Explicit configuration file. |
| `--profile NAME` | `default` | Select a built-in or custom configuration profile. |
| `--environment NAME` | none | Select an environment-specific override table. |
| `--no-coalesce` | off | Disable in-flight duplicate HTTP request coalescing. |

`info` accepts a package name, ecosystem selection and network/output flags. `outdated` accepts
the path, ecosystem, depth/package limits, dependency-type, network/cache and output flags, but
does not perform OSV checks or use severity thresholds. `imports` accepts the path, `--ecosystem`,
`--json`, `--verbose` and `--quiet`.

### Known limitations

- Static reachability is heuristic import detection and dependency-path propagation, not runtime
  coverage or exploitability proof. Dynamic loading may be missed.
- npm workspace discovery is capped at 500 packages and depth 12; unmatched local links are
  reported as unresolved rather than resolved to arbitrary paths.
- `paths_to` has a fixed 200,000-step search budget, so very large graphs may omit paths.
- When a package has confirmed findings, an OSV `Uncertain` match may not appear as that package's
  `vulnerability_status`; uncertainty is still reported in finding metadata and makes the scan
  incomplete.
- Coalescing only deduplicates overlapping in-flight requests; it is not a persistent cache.
- The static HTML report graph is capped at roughly 120 nodes; full graph exports are available
  separately, and their serialized payload is versioned while visual layout is not.
- Risk findings, priority tiers and reachability evidence are heuristics, not exploitability
  scores.
- Performance figures in [docs/PERFORMANCE.md](docs/PERFORMANCE.md) come from one machine and
  synthetic lockfile chains; no performance targets are guaranteed.
- Outdated analysis is registry-version information only, not a security or compatibility verdict.
- Python source distributions that require building metadata are not installed or built.
- OSV matching is exact for parsed ecosystem ranges; advisory data with unevaluable ranges is
  reported as uncertain and makes the scan incomplete.
- Results describe the dependency graph RCheck could resolve statically, not a runtime environment.

### Testing

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cargo build --release
```

The default suite is offline and deterministic: fixture projects and injected registry/OSV clients
cover every feature. It also includes seeded property tests (`tests/properties.rs`), fuzz-style
malformed-input regressions (`tests/fuzz_inputs.rs`) and local SARIF structural checks
(`tests/sarif_validation.rs`). Optional libFuzzer harnesses live in `fuzz/` and are not part of
the default suite. Live registry and OSV smoke tests are separate and ignored by default:

```sh
cargo test --test live -- --ignored
```

Reproducible offline benchmarks and the measured results are in
[docs/PERFORMANCE.md](docs/PERFORMANCE.md):

```sh
cargo run --release --example benchmark
```

### Documentation and planned work

- [Architecture](docs/ARCHITECTURE.md), [security model](docs/SECURITY_MODEL.md),
  [JSON schema](docs/JSON_SCHEMA.md), [graph schema](docs/GRAPH_SCHEMA.md),
  [troubleshooting](docs/TROUBLESHOOTING.md) and [performance evidence](docs/PERFORMANCE.md).

Planned work grounded in current limitations (not shipped in v0.4.0):

- richer JavaScript/TypeScript call-graph evidence and framework-aware reachability,
- per-workspace lockfile linking and more precise local link resolution,
- profile exports/imports and machine-readable configuration summaries,
- SARIF baselines and richer uncertainty/prediction metadata,
- optional structured evidence for dynamic imports and native extension loading.

## License

MIT. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
