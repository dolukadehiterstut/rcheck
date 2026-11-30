# Troubleshooting

This document maps common symptoms in v0.4.0 to the code paths that produce
them. For schema details, see [JSON_SCHEMA.md](JSON_SCHEMA.md) and
[GRAPH_SCHEMA.md](GRAPH_SCHEMA.md). For trust assumptions, see
[SECURITY_MODEL.md](SECURITY_MODEL.md).

## Start with the report, not the terminal summary

The JSON report carries the diagnostic fields behind a terminal message:

```sh
rcheck scan . --json > scan.json
```

Inspect these keys:

- `completeness.complete` and `completeness.reasons`,
- `summary.scan_complete`, `summary.unresolved_packages`,
  `summary.failed_checks`, `summary.uncertain_checks`,
  `summary.not_checked_packages`,
- `unresolved`, `api_errors`, `warnings`, `unchecked_packages`, and
  `unchecked_details`,
- per-package `vulnerability_status` and `vulnerability_note`.

An empty `vulnerabilities` array alone does **not** mean the project was checked
and found clean.

## Exit codes

| Code | Source | Meaning |
| --- | --- | --- |
| `0` | `ScanOutcome::exit_code` | Scan complete and no finding reached `--fail-on`. |
| `1` | `ScanOutcome::exit_code` | At least one attached finding reached the threshold. Findings take precedence over incompleteness. |
| `2` | `RcheckError::Config` / `RcheckError::Parse` | Invalid arguments, configuration, manifest, or lockfile. |
| `3` | `RcheckError::Io` / `Network` / `Registry` / `Cache` / `Fatal`, or an incomplete scan | Fatal error or unresolved/checked-failed/uncertain/limited scan. |

`--fail-on never` (alias `none`) sets the finding threshold to `None`, so only
incompleteness can produce `3`. `--fail-on any` uses `Severity::Unknown`;
`low`, `medium`, `high`, and `critical` use their matching severities. Default
is `medium`.

`--severity`, `--direct-only`, `--transitive-only`, and all `graph` filters are
applied after exit status is computed. A filtered report can omit a finding
that still caused exit `1`.

## Configuration and arguments

| Symptom / message | Cause | Action |
| --- | --- | --- |
| `invalid configuration: ...` | CLI or file validation failed. This exits `2`. | Check the nested message below. |
| `invalid config: ...` | `rcheck.toml` could not be parsed; unknown fields are rejected by `deny_unknown_fields`. | Remove or correct unknown keys. |
| `unknown profile '<name>'; built-in profiles are default, fast, safe, ci, full and offline` | `--profile`, `RCHECK_PROFILE`, or file `profile` selected a name that is neither built-in nor defined in `[profiles.<name>]`. | Fix the name or add the custom profile. |
| `unknown environment '<name>'` | Selected environment has no matching `[environments.<name>]`. | Fix `--environment`, `RCHECK_ENV`, or file `environment`. |
| `pypi_base must use HTTPS`, `npm_base must use HTTPS`, `osv_base must use HTTPS` | Config base URL override is not HTTPS. | Use an `https://` URL. |
| `PyPI base URL must use HTTPS`, `npm registry base URL must use HTTPS`, `OSV base URL must use HTTPS` | Production client was constructed with a non-HTTPS endpoint. | Check `RCHECK_PYPI_BASE`, `RCHECK_NPM_BASE`, `RCHECK_OSV_BASE`, config, and CLI-derived overrides. |
| `--depth must be greater than zero`, `--max-packages must be greater than zero`, `--timeout must be greater than zero`, `--retries must be greater than zero`, `--concurrency must be greater than zero` | `validate_scan_options` rejected a zero value from CLI/config. | Set a positive value. |
| `request timeout must be greater than zero`, `retry count must be at least 1`, `concurrency must be at least 1` | Client construction rejected a zero network limit. | Raise the value; defaults are 30s / 3 / 12. |
| `invalid ecosystem '<value>' (expected auto, python, npm, or all)` | Bad `--ecosystem`. | Use one of the listed selectors. |

Config discovery order is `--config`, then `RCHECK_CONFIG`, then `./rcheck.toml`.
Effective precedence is built-in profile < custom profile < base file <
environment < CLI flags. Profile/environment selection itself prefers CLI flags
over `RCHECK_PROFILE` / `RCHECK_ENV`, then the file's `profile` / `environment`.

## Project detection and inputs

| Symptom / message | Cause | Action |
| --- | --- | --- |
| `<path> is not a directory` | The positional path is not a directory. | Pass a project root directory. |
| `no supported manifests found in <path> for ecosystem selection '<selected>'` | No recognized manifests for the chosen ecosystem. | Check the path or `--ecosystem`; supported inputs are Python `requirements.txt`, `pyproject.toml`, `Pipfile`, `setup.cfg`, and npm `package.json` / `pnpm-workspace.yaml`. |
| `failed to parse <path>: <message>` | A manifest or lockfile could not be parsed. This exits `2`. | Fix the file; see `warnings` for non-fatal parser notes. |
| `source analysis stopped after 5000 files` | Static source analysis file cap. | This is a warning; reduce the scanned tree if evidence is missing. |
| `workspace discovery capped at 500 packages` | npm workspace discovery cap or traversal depth 12 hit. | Split the workspace or accept an incomplete view. |

Lockfiles are the source of truth for exact versions. Prefer a lockfile for
reproducible results; without one, RCheck may need registry metadata and will
report unresolved nodes rather than guessing. `--include-dev`,
`--include-optional`, and `--include-peer` add dependency types that are
excluded by default.

npm workspace discovery reads `package.json` `workspaces` and
`pnpm-workspace.yaml` `packages`. Matched `workspace:` links are skipped;
unmatched `workspace:`, `file:`, `link:`, `git+`, URL, and other non-registry
specifiers remain unresolved and are never fetched.

## Resolution and graph limits

| Report symptom | Meaning | Action |
| --- | --- | --- |
| `ResolutionStatus::Unresolved`, `resolution_detail: "unresolved"`, or `... @unresolved` id | No exact version could be determined. | Add a lockfile/pin, include the relevant dependency type, or allow registry access. |
| `resolution_detail: "resolution_failed"` or `metadata_failed` | A registry lookup failed. | Check network/cache messages in `api_errors` and retry. |
| `completeness.reasons` contains `maximum package count (N) reached; graph is truncated` | `--max-packages` / `max_packages` hit. | Raise the limit deliberately. |
| `completeness.reasons` contains `maximum dependency depth (N) reached at ...` | `--depth` hit for a package with further dependencies. | Raise `--depth`. |
| `version_conflicts` contains a conflict with `assessment: "expected"` | Multiple npm versions under different `node_modules` paths. | Usually no action; this is not presented as a problem. |
| `assessment: "potentially_problematic"` | Multiple versions without the npm expected-layout evidence. | Inspect `requirements`, `referenced_by`, `paths`, and `references`. |

`paths_to` has a fixed 200,000-step search budget. JSON report paths are limited
to 3 paths of depth 20; conflict paths to 4 paths of depth 16. A missing path is
not proof that no dependency path exists.

## Offline mode and cache

| Symptom / message | Cause | Action |
| --- | --- | --- |
| `offline cache miss for <target>` | `--offline` / profile `offline` and no usable cached registry response. This maps to `RcheckError::Cache` and exits `3`. | Run online once to warm the cache, pass `--cache-dir`, or drop `--offline`. |
| `offline cache miss: <key>` in an `api_errors` record | OSV had no cached response during an offline scan. | Warm the OSV cache or run with network access. |
| `cache namespace is not a real directory` | A namespace path is a symlink or non-directory during cache write. | Remove the symlink or use a clean `--cache-dir`. |
| Cache entries ignored or pruned | Version mismatch, corrupt JSON, future `fetched_at`, oversize entry, symlink/non-regular file, or expired TTL. | Run `rcheck cache info --json`, then `rcheck cache prune` or `rcheck cache clear`. |
| Stale advisory results in offline mode | Offline mode deliberately accepts stale cache entries. | Reconnect and rescan; registry TTL is 24h, OSV TTL 6h. |

Useful commands:

```sh
rcheck cache info --json
rcheck cache prune --cache-dir /path/to/cache
rcheck cache clear
rcheck tree . --offline --no-vulnerabilities
```

`--no-cache` disables cache reads/writes while still refusing network requests
when combined with `--offline`. The default cache root is the platform cache
directory under `rcheck/`, with a `.rcheck-cache` fallback. Reads reject
symlinks and files over 96 MiB; writes refuse symlinked namespaces.

## Network, redirects, and response size

| Symptom / message | Cause | Action |
| --- | --- | --- |
| `redirect target is not the original HTTPS origin` | Redirect left the original HTTPS host/port, used plaintext HTTP, included credentials, or exceeded the 5-redirect limit. | Fix the configured endpoint or its server redirect rules. |
| `response size <N> exceeds limit of <M> bytes` or `response exceeded limit of <M> bytes` | Response body exceeded the cap for that endpoint. | Use a smaller registry endpoint/mirror; caps are 32 MiB PyPI index, 16 MiB PyPI metadata, 64 MiB npm, 8 MiB OSV. |
| `HTTP <code> from <url>: <preview>` | Non-success status. 5xx, 429, and 408 are retryable; the preview is capped at 64 KiB / 300 chars. | Check endpoint health, retry, or raise `--retries`. |
| `invalid JSON response from <url>: ...` | Body was not valid JSON or had an unexpected structure. | Check the endpoint; OSV responses must be objects with an array `vulns` when present. |
| `network failure: ...` | Request failed after retries or hit concurrency/transport errors. | Check connectivity, TLS, `--timeout`, `--retries`, and `--concurrency`. |

All endpoints must be HTTPS. URLs found in project files or advisories are never
fetched. In-flight coalescing is enabled by default; `--no-coalesce` disables it
but does not change endpoint restrictions. Coalesced failures are not cached as
clean results.

## Vulnerability checks

| Status in report | Meaning | Action |
| --- | --- | --- |
| `vulnerable` | At least one OSV finding matched an exact version. | Inspect `vulnerabilities[]` and `prioritized_vulnerabilities[]`. |
| `clean` | The OSV check completed with no matched findings. | Normal successful state. |
| `uncertain` | Advisory data was returned but at least one affected range could not be evaluated, or the check status itself is uncertain. The scan is incomplete. | Inspect `check_note`, `finding.match_confidence`, and `affected_ranges`; verify manually. |
| `check_failed` | The OSV query failed. It is recorded in `api_errors` and the scan is incomplete. | Check network/cache errors and retry. |
| `not_checked` | The package had no exact version, unsupported OSV ecosystem, or the OSV phase was skipped. | Add a lockfile/pin or remove `--no-vulnerabilities`. |

When the OSV phase runs, unresolved packages, failed checks, uncertainty, and
not-checked packages mark the graph incomplete. `--no-vulnerabilities` skips the
phase entirely and leaves `not_checked` states; it is a dependency-view mode, not
a clean result.

Findings take precedence over incompleteness in the exit code, so a scan with
both a high finding and an API failure exits `1`, not `3`. Use `--fail-on never`
only when you intentionally want incompleteness, not findings, to control CI.

## Reachability and risk surprises

- `--reachability` adds `observed`, `dependency_path`, `declared_only`, and
  `unknown` assessments from static import evidence. A `declared_only` package
  is not proven unused; dynamic imports and native loading may be invisible.
- `--source-analysis` and `--reachability` read source files but never execute
  them.
- `risk_intelligence` contains heuristic findings such as deprecated packages,
  missing licenses, unpinned declarations, and missing npm integrity metadata.
  These are not confirmed vulnerabilities and do not become findings.
- `prioritized_vulnerabilities` orders confirmed findings with `p0`..`p3` tiers
  and a numeric `rank`. It does not remove anything from `vulnerabilities`.

## Output truncation and filters

| Surface | Limit / behavior |
| --- | --- |
| Terminal findings | 200 with `--verbose`, 20 otherwise; a count of omitted findings is printed. |
| Terminal tree | Stops after depth 60 or 500 lines. |
| Terminal unresolved table | 10 rows. |
| HTML report SVG | Roughly 120 nodes, labels truncated to 30 characters. |
| Interactive graph export | Full filtered graph; label truncation at 36 characters; details paths stop at 40 path nodes or 12 results. |
| DOT export | Full filtered graph; labels escape backslashes, quotes, and newlines. |
| Graph filters | Root always visible; edges require both endpoints visible; filters do not change exit code. |

Use JSON or SARIF when a pipeline needs complete structured data. HTML, DOT,
and the report SVG are visual views.

## Logging and debugging

`RUST_LOG` overrides the default tracing level. Otherwise `--verbose` selects
`debug`, `--quiet` selects `error`, and normal output uses `warn`:

```sh
RUST_LOG=debug rcheck scan . > scan.json
RUST_LOG=rcheck=debug rcheck report . --format json --output report.json
```

If a failure looks like a parser or resolver bug, reduce the case to a fixture
and use the offline test suite:

```sh
cargo test --all
cargo test --test properties
cargo test --test fuzz_inputs
cargo test --test live -- --ignored   # network required; not in the default suite
```

See [CONTRIBUTING.md](../CONTRIBUTING.md) for test placement and safety rules.
