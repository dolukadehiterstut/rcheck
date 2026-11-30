# JSON report schema

This document describes the JSON report emitted by v0.4.0 code. It is derived
from `ReportData` in `src/output/mod.rs` and rendered with `serde_json` by
`src/output/json.rs`. Graph exports have a separate, provisional payload
described in [GRAPH_SCHEMA.md](GRAPH_SCHEMA.md).

## Producing a report

```sh
rcheck report . --format json --output report.json
rcheck scan . --json
```

The report format constant is `SCHEMA_VERSION = "1.3"`. Version 1.3 adds
reachability confidence and stricter uncertainty fields without removing
v1.0, v1.1, or v1.2 fields. Graph exports carry their own `schema_version`
(`1.0`); it is not duplicated in the report object. Consumers should treat
unknown fields as additive; `Option` fields marked "omitted when absent" are
not emitted when `None`.

`rcheck info <package> --json` also sets `schema_version` to `1.3`, but its
payload is `{ "schema_version", "tool", "package" }`, not the full report
described here.

## Conventions

- **Stable package id**: `ecosystem:normalized_name@version`, or
  `ecosystem:normalized_name@unresolved` when no exact version was determined.
  The synthetic project root uses `"project"`.
- **Normalization**: PyPI names use PEP 503-style normalization (`-`, `_`, `.`
  collapse to `-`, lowercase); npm names are lowercased.
- **Ordering**: packages are sorted by ecosystem, normalized name, version, and
  display name; edges by `from`, `to`, `dependency_type`, and `requirement`;
  findings by descending severity, package, and advisory id. Several nested
  lists are sorted with `BTreeMap`/`BTreeSet` or explicit sort keys.
- **Timestamps**: `project.scanned_at` comes from `chrono::Utc::now()` at scan
  time, and optional outdated reports use their own `generated_at`. Collection
  ordering is deterministic, but timestamps change between runs.
- **Enums**: serialized as lowercase snake_case unless stated below.
- **Filters**: `--severity`, `--direct-only`, and `--transitive-only` prune the
  finding lists and populate `filters`; exit status was computed before filters
  were applied.

## Top-level object

| Key | Type | Notes |
| --- | --- | --- |
| `schema_version` | string | Currently `"1.3"`. |
| `tool` | object | `{ "name": "rcheck", "version": <Cargo package version>, "information_uri": <repository URL> }`. |
| `project` | object | `name`, `path`, `scanned_at`, `tool_version`, `ecosystems`, and optional `workspaces`. |
| `summary` | object | Counts and risk; see below. |
| `packages` | array | `PackageReport` objects; see below. |
| `edges` | array | `EdgeReport` objects; see below. |
| `vulnerabilities` | array | `VulnerabilityReport` objects; see below. |
| `unresolved` | array | `UnresolvedDependency` records. |
| `api_errors` | array | `ApiErrorRecord` records (`operation`, `target`, `message`). |
| `version_conflicts` | array | `VersionConflict` records; see below. |
| `completeness` | object | `complete`, `reasons`, `depth_limit_reached`, `package_limit_reached`. |
| `sources` | object | `manifest_files` and `lockfiles` consumed by the scan. |
| `source_analysis` | object or `null` | Present as `null` unless source analysis ran. |
| `warnings` | array | Parser, resolver, discovery, and analysis warnings. |
| `resolution_summary` | object | Counts keyed by resolution detail string. |
| `classification_summary` | object | Counts keyed by classification label. |
| `risk_intelligence` | object | Heuristic `findings`; never confirmed vulnerabilities. |
| `prioritized_vulnerabilities` | array | `PrioritizedFinding` objects with `tier` (`p0`..`p3`) and numeric `rank`. |
| `unchecked_packages` | array | Display labels for packages without definitive checks. |
| `unchecked_details` | array | Structured `{ id, name, version, status, note }` records. |
| `reachability` | object | Omitted unless `--reachability` ran. |
| `configuration` | object | Omitted only when no profile/environment/coalescing/reachability context is present; otherwise includes `profile`, optional `environment`, `coalescing`, `reachability`. |
| `filters` | object | `min_severity` (`null` when unset), `direct_only`, `transitive_only`. |
| `outdated` | object | Omitted unless outdated analysis ran; its own `schema_version` is `"1.0"`. |

### `summary`

`summary` flattens `GraphStats` and adds report-level fields:

| Key | Meaning |
| --- | --- |
| `total_packages`, `direct_packages`, `transitive_packages` | Counts excluding the synthetic root. |
| `ecosystems` | Map of ecosystem name to `{ direct, transitive, total }`. |
| `severity` | Finding counts: `critical`, `high`, `medium`, `low`, `none`, `unknown`. |
| `vulnerable_packages`, `unresolved_packages`, `metadata_failed_packages` | Package counts by state. |
| `failed_checks`, `not_checked_packages`, `uncertain_checks` | Vulnerability check counts. |
| `edges`, `has_cycle`, `version_conflicts` | Graph structure counts/flags; `edges` excludes root edges. |
| `findings` | Total attached findings (`SeverityCounts::total()`). |
| `risk` | `{ score: 0..100, level, packages_at_risk, factors }`. `level` is `none`, `low`, `moderate`, `high`, or `critical`. |
| `scan_complete`, `depth_limit_reached`, `package_limit_reached` | Mirrors graph completeness flags. |

`completeness.complete` is `!graph.is_incomplete()`. `completeness.reasons`
contains human-readable reasons such as failed API operations, unresolved
dependencies, failed/uncertain/unchecked checks, and limit truncation.

## `packages[]`

Each entry has an `id` plus the flattened `PackageNode` fields. Important keys:

| Key | Notes |
| --- | --- |
| `id` | Stable package id described above. |
| `name`, `version`, `ecosystem`, `normalized_name`, `purl` | `version` and `purl` are serialized as `null` when absent. `requirement`, `source_file`, `integrity`, `marker`, `install_path`, `metadata`, `unresolved_reason`, and `vulnerability_note` are omitted when absent; `extras`, `vulnerabilities`, and `classifications` are omitted when empty. |
| `direct`, `dependency_type` | `dependency_type`: `runtime`, `development`, `optional`, `peer`, `build`. |
| `resolution_status` | `resolved`, `unresolved`, `version_conflict`, `metadata_failed`. |
| `resolution_source` | `lockfile`, `registry`, `conditional`, `unknown`. |
| `resolution_detail` | `fully_resolved`, `partially_resolved`, `lockfile_resolved`, `registry_resolved`, `conditional`, `unresolved`, `resolution_failed`. |
| `vulnerability_status` | `vulnerable`, `clean`, `not_checked`, `check_failed`, `uncertain`. |
| `vulnerabilities` | Omitted when empty. Each item is a `VulnerabilityFinding`. |
| `classifications` | Omitted when empty. Values: `direct`, `transitive`, `development`, `optional`, `peer`, `conditional`, `platform_specific`, `unresolved`. |
| `extras` | Omitted when empty. |

## `edges[]`

| Key | Notes |
| --- | --- |
| `from`, `to` | Stable ids; `project` for the synthetic root. |
| `requirement` | Raw requirement text, omitted when absent. |
| `dependency_type` | Same enum as packages. |
| `source` | `manifest`, `lockfile`, or `registry`. |

## `vulnerabilities[]` and finding details

A `VulnerabilityReport` contains `package_id`, `package`, `version`,
`ecosystem`, `finding`, `paths`, `check_status`, and optional `check_note`.
`paths` is produced by `paths_to(node, 3, 20)` and rendered as label arrays.

`finding` is a `VulnerabilityFinding`:

| Key | Notes |
| --- | --- |
| `id`, `aliases`, `cve`, `ghsa` | `aliases`, `cve`, `ghsa`, text fields, CVSS fields, ranges, fixes, references, and timestamps are omitted when absent/empty. |
| `summary`, `details`, `severity` | `severity`: `unknown`, `none`, `low`, `medium`, `high`, `critical`. |
| `cvss_score`, `cvss_vector` | Optional numeric score and vector. |
| `affected_ranges` | Objects with `range_type`, optional `introduced`, `fixed`, `last_affected`, `limit`, and `display`. |
| `fixed_versions`, `references`, `published`, `modified`, `source` | Advisory metadata. |
| `match_confidence` | `exact` or `uncertain`. `uncertain` means at least one affected range could not be evaluated; it makes the scan incomplete. |

Rule identity for deduplication/SARIF is `canonical_id()`: `cve`, else `ghsa`,
else the OSV `id`.

## Other collections

### `unresolved[]` and `api_errors[]`

`unresolved` entries contain `ecosystem`, `name`, optional `requirement`,
`parent`, `source_file`, and a `reason`. Local `workspace:`, `file:`, `link:`,
and URL specifiers that cannot be matched remain unresolved; they are not sent
to a registry.

`api_errors` entries contain `operation`, `target`, and `message`. Recording an
API error also marks the graph incomplete.

### `version_conflicts[]`

| Key | Notes |
| --- | --- |
| `ecosystem`, `name`, `versions` | Distinct versions of one normalized package name. |
| `referenced_by`, `requirements`, `paths`, `references` | Parent labels, incoming requirement text, up to four paths of depth 16, and detailed `ConflictReference` records; `requirements`, `paths`, and `references` are omitted when empty. |
| `assessment` | `expected`, `potentially_problematic`, or `unknown`. Multiple npm versions under different `node_modules` paths are assessed as `expected`. |

### `source_analysis`

When present, it has `files_scanned`, `python`, `npm`, `warnings`, and `note`.
Each ecosystem object contains `imports`, `potentially_undeclared`,
`declared_without_detected_import`, `standard_library`, `local_modules`, and
`unresolved`. Import kinds include `unknown`, `import`, `from_import`,
`aliased_import`, `relative`, `es_module`, `commonjs`, and `dynamic`.

### `reachability`

Present only with `--reachability`. It contains `enabled`, `note`, `summary`
(`observed`, `dependency_path`, `declared_only`, `unknown`), and `packages`
keyed by stable package id. Each assessment has `id`, `name`, `version`,
`ecosystem`, `direct`, `depth`, `status`, `confidence`, `evidence`, and `note`.
`confidence` is `high`, `medium`, or `low` and describes evidence strength, not
exploitability.

### `prioritized_vulnerabilities[]`

Each entry carries `tier`, `rank`, `package`, `ecosystem`, `version`,
`advisory`, `severity`, `direct`, `depth`, `fixed_version_available`, `paths`,
`rationale`, optional `reachability`, and the original `finding`. Lower `rank`
means higher priority. Tier boundaries are `p0 <= 1`, `p1 <= 4`, `p2 <= 7`,
and `p3` otherwise.

### `outdated`

When present, it contains `schema_version` (`"1.0"`), `generated_at`,
`packages`, and `unchecked`. Package entries include `name`, `ecosystem`,
`current`, optional `requirement`, `latest_stable`, `latest_compatible`,
`latest_prerelease`, `update`, `breaking_change_possible`, and optional `note`.
`update` is `up_to_date`, `patch`, `minor`, `major`, `prerelease`, or `unknown`.
Registry failures appear in `unchecked`; they are not interpreted as up to date.

## Consumer guidance

- Key findings and packages by `id`/`package_id`, not display name: the same
  `name@version` can occur in multiple npm workspaces with different
  directness.
- Do not equate an empty `vulnerabilities` list with a clean scan. Check
  `completeness.complete`, `summary.scan_complete`, `api_errors`, `unresolved`,
  `unchecked_details`, and per-package `vulnerability_status`.
- Treat `risk_intelligence` and `prioritized_vulnerabilities` as triage aids.
  Confirmed advisories remain in `vulnerabilities` regardless of priority or
  reachability.
- Do not treat graph HTML/DOT as an automation contract; use this JSON schema or
  SARIF instead.
