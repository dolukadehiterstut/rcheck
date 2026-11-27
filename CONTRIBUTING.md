# Contributing to RCheck

Thanks for helping improve RCheck. This document describes the development workflow and the
safety rules that apply to every change.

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

CI uses the same commands. Clippy warnings are treated as errors, including in tests.

## Tests

- Every new feature needs deterministic offline/mock tests: configuration discovery, profiles,
  environments and CLI overrides, resolution provenance and classifications, parent-aware
  lockfile edges, conflict paths, npm workspace discovery and local link handling, risk
  intelligence, prioritization, static reachability, display/graph filters, outdated analysis,
  request coalescing, uncertainty presentation, graph/DOT and HTML output, and cache format
  2/management commands.
- Put deterministic tests in `src/**` unit modules, `tests/integration.rs` or `tests/cli.rs`.
- Use the fixture projects under `tests/fixtures/` for parser and end-to-end behavior, including
  `workspace-npm/` and `reachability-npm/` for v0.3 features.
- Use `run_scan_with` or `run_scan_with_features_and_clients` with `PackageProvider` and
  `VulnerabilityChecker` implementations to test resolution and OSV handling without network
  access. Mock `PackageProvider::versions` for outdated analysis; use `ConfigFile::parse` and
  temporary directories for config/cache tests. Test that coalesced failures are never reused
  as clean results.
- CLI tests must use `--offline --no-cache --no-vulnerabilities` with lockfile-only fixtures.
  Assert that display filters, graph filters and reachability affect output but never exit
  status, and that HTML/graph output has no external assets and safely escapes untrusted text.
- Live registry/OSV smoke tests belong in `tests/live.rs` and must be marked `#[ignore]`.
  Keep them separate from the default suite and run them locally with
  `cargo test --test live -- --ignored`.
- Never add a test that executes scanned project code, installs packages or relies on a
  public registry being in a particular state.

## Safety rules for code changes

- Keep all outbound requests HTTPS-only and limited to the configured PyPI, npm and OSV
  endpoints, including profile/environment overrides. Do not fetch URLs or local links taken
  from manifests, lockfiles or advisories.
- Maintain response size limits, timeouts, retries and bounded concurrency. Coalescing must
  deduplicate only in-flight requests and must never turn a failure into a cached clean result.
- Treat text from project files and API responses as untrusted: escape it for HTML, validate
  it before use, and cap the amount processed.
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
5. Update README, CHANGELOG, SECURITY and the CLI help text.
6. Prefer additive serde-defaulted report fields so v0.2/v1.1 consumers keep working; bump the
   schema version only when new fields are introduced.

## Pull requests

- Keep changes focused and explain behavior changes in the changelog.
- Include tests for bug fixes and new features.
- Use `cargo fmt` before committing; avoid unrelated formatting churn.
- Describe how you verified the change, including whether live tests were run.

## Security reports

Please follow [SECURITY.md](SECURITY.md) for private disclosure rather than filing a public
issue for a vulnerability.
