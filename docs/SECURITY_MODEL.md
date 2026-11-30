# Security model

This document describes the trust boundaries implemented in the v0.4.0 code in
this repository. It complements [SECURITY.md](../SECURITY.md); it does not
replace coordinated disclosure. Report suspected vulnerabilities privately at
<https://github.com/dolukadehiterstut/rcheck/security/advisories/new>.

## What RCheck is

RCheck is a static analyzer. It reads project files and public registry/OSV
responses, builds a dependency graph, and reports what can be determined from
that data. It does not execute scanned code, install packages, build source
distributions, or run lifecycle scripts. It is not a runtime monitor, a
sandbox, a signature verifier, or proof of exploitability.

The implementation goal is that malformed or hostile input produces a bounded,
explicitly incomplete result rather than execution, unbounded resource use, or
a false clean verdict.

## Trust boundaries

| Input / surface | Treated as | Main controls in code |
| --- | --- | --- |
| Manifests and lockfiles in the scanned project | Untrusted data | Parsed as text; no commands, paths, or URLs from them are executed or fetched. Names are normalized; versions are validated per ecosystem. Unresolvable specifiers become unresolved nodes. |
| Local source files | Untrusted text | Read only for heuristic import detection. Files are capped (5,000 files, 1 MiB each), symlinks are not followed, and results are evidence annotations only. |
| npm workspace globs | Untrusted local data | Discovery is capped at 500 packages and depth 12, skips `node_modules` and dot-directories, uses `follow_links(false)`, and does not turn unmatched `workspace:`, `file:`, or `link:` specifiers into registry requests. |
| Registry and OSV responses | Untrusted responses from fixed HTTPS endpoints | HTTPS-only endpoints, bounded redirects, response byte caps, JSON validation, retries with backoff, bounded concurrency, and cache validation before use. Malformed advisory records become uncertainty, not clean results. |
| Local cache | Untrusted storage | Versioned entries, size caps, symlink rejection, sanitized namespaces, hashed keys, and temp-write-then-rename with `create_new`. Cache failures are misses, not correctness dependencies. |
| Generated reports | Output embedded in terminals, browsers, and CI systems | Text is HTML-escaped; attributes use attribute escaping; interactive graph JSON replaces `<`, `>`, `&`, U+2028, and U+2029 before embedding. Reports contain no external assets or backend calls. |

## Network boundaries

All outbound requests are limited to the configured PyPI, npm, and OSV HTTPS
endpoints. Defaults are `https://pypi.org`, `https://registry.npmjs.org`, and
`https://api.osv.dev`. Base URLs can be changed in `rcheck.toml` or with
`RCHECK_PYPI_BASE`, `RCHECK_NPM_BASE`, and `RCHECK_OSV_BASE`, but each override
must start with `https://`; non-HTTPS values are configuration errors.

The production HTTP client installs a custom redirect policy:

- at most 5 redirects,
- both the original URL and each redirect target must use HTTPS,
- the redirect target must use the same host and effective port as the original
  URL, compared case-insensitively for the host,
- credentials in the redirect URL are rejected.

Otherwise the request fails with `redirect target is not the original HTTPS
origin`. This prevents a registry response from moving the scanner to plaintext
HTTP, another host, another port, or localhost. The `reqwest` dependency is
built with `rustls-tls` and `gzip`; brotli and deflate are not enabled.

URLs, integrations, and local links found in manifests, lockfiles, or advisories
are reported as data and are never fetched. Outdated analysis uses
`PackageProvider::versions` against the same configured registries.

## Resource limits

The code enforces these bounds to keep hostile inputs finite:

- response caps: PyPI index 32 MiB, PyPI package metadata 16 MiB, npm packument
  64 MiB, OSV query 8 MiB,
- non-success response previews are limited to 64 KiB and 300 characters,
- configurable request timeout, retry count, and concurrency; zero values are
  rejected,
- resolver and OSV fan-out use `buffer_unordered(concurrency.max(1))`; the OSV
  client also holds a `Semaphore`,
- dependency depth defaults to 30 and package count to 10,000; both can be
  raised but not disabled,
- path enumeration has a fixed 200,000-step budget; JSON report paths use
  `paths_to(node, 3, 20)`, conflict paths use `paths_to(index, 4, 16)`,
- HTML report SVG is capped at roughly 120 nodes; terminal findings are capped
  at 200 verbose / 20 normal and tree lines at 500.

Oversized responses are rejected before unbounded buffering. Malformed input is
recorded as a warning, an unresolved dependency, an API error, or an incomplete
scan depending on where it is encountered.

## Cache trust

The local cache is a performance optimization, not a security boundary. Anyone
with write access to the cache directory can poison it; use `--no-cache` where
cache integrity cannot be guaranteed, and verify high-impact advisories against
OSV.dev directly.

Current controls in `src/registry/cache.rs`:

- `CACHE_VERSION = 2`; obsolete or corrupt entries are ignored and removed,
- a hard `MAX_CACHE_ENTRY_BYTES = 96 * 1024 * 1024` (96 MiB) cap per entry,
  deliberately above the largest response cap,
- reads use `symlink_metadata` and reject symlinks and non-regular files,
- namespace directories are sanitized; writes refuse a symlinked namespace,
- keys are BLAKE3 hashes, avoiding attacker-controlled filenames,
- writes use a unique temp file created with `create_new` and then renamed,
- registry TTL is 24 hours and OSV TTL is 6 hours; offline mode accepts stale
  entries,
- `cache info`, `cache prune`, and `cache clear` can inspect or remove entries;
  `--cache-dir` selects an explicit cache root.

In-flight coalescing is separate from the durable cache. Identical concurrent
requests share one operation keyed by method, URL, canonical body, and size
limit. Failures are shared only while that operation is active, are never
cached as clean results, and later callers retry. `--no-coalesce` disables the
optimization.

## Fail-closed behavior

A check that did not complete is never silently clean:

- unresolved versions remain unresolved nodes and are not checked against OSV,
- when the OSV phase runs, `check_failed`, `uncertain`, and `not_checked`
  packages are attached to the result and mark the graph incomplete,
- registry API failures are recorded in `api_errors` and mark the graph
  incomplete,
- depth and package-limit truncation mark the graph incomplete,
- uncertain advisory ranges set `MatchConfidence::Uncertain`; a record with a
  stable ID but unparsed ranges is treated as uncertainty rather than absence
  of advisories,
- findings take precedence over incompleteness in `ScanOutcome::exit_code`:
  `1` for a finding at or above the threshold, otherwise `3` if incomplete,
  otherwise `0`.

Display filters (`--severity`, `--direct-only`, `--transitive-only`) and graph
filters (`--filter-status`, `--filter-reachability`, `--hide-clean`) are applied
after exit status is computed. Reachability is heuristic and cannot remove a
finding. Configuration/parse errors exit `2`; I/O, network, registry, cache, and
fatal errors exit `3`.

`--no-vulnerabilities` is a dependency-view mode: it skips the OSV phase and
leaves package check states as `not_checked`. It is not a claim that packages
were checked and found clean.

## Report safety

HTML reports use `html_escape` for text and double-quoted attributes. The
interactive graph embeds its versioned JSON payload in a `application/json`
script block; `<`, `>`, `&`, U+2028, and U+2029 are escaped before insertion.
DOT labels escape backslashes, quotes, and newlines. Reports do not load
external assets or call backends. Treat generated files as data derived from
untrusted input and open them with normal browser/editor safeguards.

## Limitations and residual risks

- RCheck cannot detect malicious behavior inside a dependency or validate
  package signatures, provenance attestations, or integrity metadata.
- HTTPS and same-origin redirects rely on TLS and the configured endpoint; a
  compromised configured endpoint can still return false or stale data.
- OSV coverage, advisory severity, and range data vary by source. Unevaluable
  ranges produce uncertainty, not certainty.
- Static import and risk analysis are heuristics: dynamic imports, native
  extension loading, and generated code may be missed. A missing import does
  not prove a package is unused.
- Workspace scanning reads local manifests only and does not resolve arbitrary
  local paths.
- The cache is only as trustworthy as its directory permissions; offline mode
  deliberately accepts stale cache entries.
- Results describe the graph RCheck could resolve statically, not a runtime
  environment or exploitability verdict.
