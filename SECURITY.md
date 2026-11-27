# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.3.x | Yes |
| 0.2.x | No — upgrade to 0.3.x |
| 0.1.x | No — upgrade to 0.3.x |

Only the latest published 0.3.x release receives security fixes.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to **security@rcheck.example** instead of
opening a public issue. Include:

- affected version and platform,
- a minimal manifest/lockfile or advisory payload that reproduces the problem,
- the command you ran and the observed versus expected behavior.

You should receive an acknowledgement within seven days. Please allow up to 30 days for a
fix and coordinated disclosure. Do not include secrets or private project data in public
reproductions.

## Threat model and safety design

RCheck is a static analyzer. It treats scanned manifests, lockfiles, registry responses and
OSV responses as untrusted input.

- **No code execution.** RCheck never installs packages, builds source distributions, or
  runs npm lifecycle scripts. Source import and static reachability analysis only read files
  as text; workspace discovery reads local manifests only.
- **No arbitrary network destinations.** Registry and OSV endpoints are fixed at startup and
  must use HTTPS, including when set in `rcheck.toml`, profiles/environments or overridden with
  `RCHECK_*_BASE` environment variables. URLs and local links found in manifests, lockfiles or
  advisories are reported as data and are never fetched. Unmatched `workspace:`, `file:` and
  `link:` specifiers remain unresolved. Optional outdated analysis only queries those same
  registry endpoints.
- **Bounded resource use.** Responses have maximum byte limits, requests have timeouts,
  retries are capped, concurrency is bounded, and dependency depth/package counts are
  configurable limits. Malformed or oversized input is rejected or recorded as incomplete.
- **Fail closed.** Failed metadata or OSV lookups, uncertain version matching, unresolved
  dependencies and limit truncation mark the scan incomplete and affect the exit code.
  A failed check is never reported as clean. Display filters (`--severity`, `--direct-only`,
  `--transitive-only`), graph filters (`--filter-status`, `--filter-reachability`,
  `--hide-clean`) and static reachability cannot hide a finding from exit-status calculation.
- **Coalescing never launders failures.** In-flight duplicate registry/OSV requests share one
  operation, but errors are only shared while that operation is active. They are never cached
  as clean results; later callers retry. `--no-coalesce` disables the optimization.
- **HTML reports are inert.** Reports and interactive graphs contain no external assets or
  backend calls; untrusted text is escaped and inline JSON is script-safe before embedding.

## Cache trust

The local cache can be poisoned by anyone with write access to the cache directory. Treat it
as a performance optimization, not a security boundary. Entries use cache format version 2;
obsolete and corrupt entries are ignored and removed, and expired entries can be pruned.
Use `--no-cache` in environments
where cache integrity cannot be guaranteed, and verify advisories against OSV.dev directly
for high-impact decisions.

## Scope notes

RCheck reports what can be determined statically from the project files and public
registries. It cannot detect malicious behavior inside a dependency, validate package
signatures, or replace a full software composition analysis program. Risk intelligence and
static reachability findings are heuristics rather than runtime evidence or exploitability
proof; outdated analysis reports registry-version information rather than a security verdict.
Workspace scanning reads local manifests only and does not resolve arbitrary local paths.
The default test suite is deterministic and offline; live network tests are ignored and run
separately.
