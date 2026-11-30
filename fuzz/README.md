# libFuzzer targets

Optional fuzz harnesses for parsers and untrusted-response handling. They are a
separate workspace and are not part of `cargo test --all`.

Requirements: nightly Rust with `rust-fuzz`/libFuzzer support and `cargo-fuzz`.

```sh
cargo install cargo-fuzz --locked
cargo +nightly fuzz run manifest_parser
cargo +nightly fuzz run osv_response
cargo +nightly fuzz run cache_entry
```

- `manifest_parser`: arbitrary bytes are written as Python/npm manifests and
  lockfiles in a temporary directory; all parsers must reject or tolerate them
  without a panic. No parser fetches URLs or executes project code.
- `osv_response`: arbitrary JSON is deserialized as an OSV response and matched
  against concrete PyPI/npm versions; malformed advisories must never panic.
- `cache_entry`: arbitrary bytes are written as a cache entry; reads, stats,
  prune and clear must treat it safely.

The default suite includes deterministic seeded equivalents in
`tests/fuzz_inputs.rs` so regressions are caught without nightly or libFuzzer.
The harnesses were `cargo check`ed on stable; no fuzzing campaign results are
claimed here.
