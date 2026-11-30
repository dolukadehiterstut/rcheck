# Contributing to RCheck

Thanks for helping improve RCheck. This document describes the development workflow and the
safety rules that apply to every change. The implementation map is in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), trust boundaries in
[docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md), and output contracts in
[docs/JSON_SCHEMA.md](docs/JSON_SCHEMA.md) and
[docs/GRAPH_SCHEMA.md](docs/GRAPH_SCHEMA.md). For user-facing symptoms and diagnostic fields,
see [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## Development setup

```sh
git clone <your fork>
cd rcheck
cargo build
cargo test --all
```

Rust 1.85 or newer and a C toolchain for native dependencies are required. The default test
suite must work with no network access.

## Required checks

Run all of these before opening a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cargo build --release
```

CI runs the format check on Ubuntu, and runs the lint, test, and build commands across Ubuntu,
macOS, and Windows. Clippy warnings are treated as errors, including in tests. A separate
security-audit workflow runs `cargo audit --lockfile Cargo.lock` on a weekly schedule and on
dependency-manifest changes.

## Tests

- Every new feature needs deterministic offline/mock tests: configuration discovery, profiles,
  environments and CLI overrides, resolution provenance and classifications, parent-aware
  lockfile edges, conflict paths, npm workspace discovery and local link handling, risk
  intelligence, prioritization, static reachability, display/graph filters, outdated analysis,
  request coalescing, uncertainty presentation, graph/DOT and HTML output, and cache format
  2/management commands.
- Put deterministic tests in `src/**` unit modules, `tests/integration.rs`, `tests/cli.rs`, or
  the focused test files described below.
- Use the fixture projects under `tests/fixtures/` for parser and end-to-end behavior, including
  `workspace-npm/` and `reachability-npm/` for workspace and reachability behavior.
- Use `run_scan_with` or `run_scan_with_features_and_clients` with `PackageProvider` and
  `VulnerabilityChecker` implementations to test resolution and OSV handling without network
  access. Mock `PackageProvider::versions` for outdated analysis; use `ConfigFile::parse` and
  temporary directories for config/cache tests. Test that coalesced failures are never reused
  as clean results.
- CLI tests must use `--offline --no-cache --no-vulnerabilities` with lockfile-only fixtures.
  Assert that display filters, graph filters and reachability affect output but never exit
  status, and that HTML/graph output has no external assets and safely escapes untrusted text.
- Add property-style coverage in `tests/properties.rs` for graph statistics and path
  enumeration, report ordering, npm half-open ranges, PEP 440 ordering, deduplication, and
  uncertainty. These tests use fixed seeds and standard-library generators; do not add a
  property-testing dependency without a concrete need. When comparing serialized reports,
  account for timestamp fields such as `scanned_at` and `generated_at`.
- Add SARIF structural tests in `tests/sarif_validation.rs` when changing findings, severity
  mapping, or run properties. Assert SARIF `2.1.0`, rule ids from `canonical_id()`,
  severity-to-level mapping, `security-severity`, logical locations, partial fingerprints,
  dependency paths, uncertainty metadata, and the run-level properties emitted by
  `src/output/sarif.rs`.
- Keep deterministic fuzz-style regressions in `tests/fuzz_inputs.rs` for malformed manifest,
  lockfile, OSV, cache, and configuration bytes. Optional libFuzzer harnesses already live in
  the separate `fuzz/` workspace (`manifest_parser`, `osv_response`, and `cache_entry`) and are
  not part of `cargo test --all`. When changing them, keep their inputs bounded and offline,
  never execute scanned project code, and add a fixed-seed regression for every reproducible
  panic. Do not claim campaign results that were not measured.
- The reproducible offline measurement harness is `examples/benchmark.rs`, documented in
  [docs/PERFORMANCE.md](docs/PERFORMANCE.md); it is an example target, not a Cargo `[[bench]]`
  target. Do not add performance claims without running that harness and recording the host,
  command, and measurement conditions.
- Live registry/OSV smoke tests belong in `tests/live.rs` and must be marked `#[ignore]`.
  Keep them separate from the default suite and run them locally with
  `cargo test --test live -- --ignored`. CI runs them only through manual workflow dispatch
  with the `live-tests` input.
- Never add a test that executes scanned project code, installs packages or relies on a
  public registry being in a particular state.

## Safety rules for code changes

- Keep all outbound requests HTTPS-only and limited to the configured PyPI, npm and OSV
  endpoints, including profile/environment overrides. Do not fetch URLs or local links taken
  from manifests, lockfiles or advisories.
- Preserve same-origin redirect behavior: at most five redirects, same HTTPS host and
  effective port, and no credentials in redirect targets.
- Maintain response size limits, timeouts, retries and bounded concurrency. Coalescing must
  deduplicate only in-flight requests and must never turn a failure into a cached clean result.
- Treat text from project files and API responses as untrusted: escape it for HTML, validate
  it before use, and cap the amount processed. Keep cache entries versioned, bounded, and
  intolerant of symlinks or corrupt data.
- Never turn a failed or uncertain lookup into a clean result. Incomplete scans must remain
  visible in reports and exit codes.
- Do not add package installation, build steps, shell invocation or lifecycle-script support.

## Adding an ecosystem or manifest format

1. Add parsers under `src/ecosystems/<name>/` that produce `ParsedProject` and `LockGraph`
   values without executing project code.
2. Extend `PackageProvider` only if a new registry protocol is needed; prefer reusing the
   existing HTTP client with size limits and retries.
3. Add an OSV ecosystem mapping and range matcher support, or explicitly mark the ecosystem
   as unsupported so scans are incomplete rather than silently clean.
4. Add offline fixtures and tests covering direct, transitive, conflicting and unresolved
   dependencies.
5. Update README, CHANGELOG, SECURITY, CLI help text, and the relevant files under `docs/`.
6. Prefer additive serde-defaulted report fields so older consumers keep working; bump the
   report schema version only when field semantics change or fields are removed. Keep the
   graph payload version in sync with `GRAPH_SCHEMA_VERSION`.

## Release workflow

The release workflow is `.github/workflows/release.yml`. It runs on `v*` tags or through
`workflow_dispatch` with an explicit `version` input. Before triggering it:

1. Make sure `Cargo.toml` and `Cargo.lock` carry the intended version and dependencies.
2. Update release notes/CHANGELOG in the same change; generated GitHub release notes are added
   by the workflow.
3. Run `cargo build --release --locked` locally with the same toolchain policy used by CI.

The workflow builds release binaries with `cargo build --release --locked` for
`x86_64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, and
`x86_64-pc-windows-msvc`. Each build is packaged with a SHA-256 checksum and uploaded as an
artifact. After all builds succeed, a separate job with `contents: write` publishes the GitHub
release with generated notes. Actions are pinned to full commit SHAs; refresh pins deliberately
when upgrading them.

## Pull requests

- Keep changes focused and explain behavior changes in the changelog.
- Include tests for bug fixes and new features.
- Use `cargo fmt` before committing; avoid unrelated formatting churn.
- Describe how you verified the change, including whether live tests were run.
- If a report schema changes, update the version and the corresponding document under
  `docs/`.

## Security reports

Please follow [SECURITY.md](SECURITY.md) for private disclosure rather than filing a public
issue for a vulnerability. Use
<https://github.com/dolukadehiterstut/rcheck/security/advisories/new>.
