# Performance evidence

This document records measured behavior, not performance targets or guarantees.
No target thresholds were defined for v0.4.0, so nothing is claimed to "pass"
or "fail" a benchmark. Numbers below are from a single run of three repetitions
per scenario on one development machine; they are wall-clock medians/minima
with no statistical confidence interval.

## Reproduction

```sh
cargo build --release --example benchmark
./target/release/examples/benchmark          # human-readable table
./target/release/examples/benchmark --json   # one JSON object per measurement
```

The harness (in `examples/benchmark.rs`) generates `package-lock.json` files in
a temporary directory and uses injected, in-memory registry/OSV clients. It
opens no network connections. Generated graphs are single parent-aware chains
of 50, 500 and 2,000 packages.

## Host used for the recorded run

| Item | Value |
| --- | --- |
| Date | 2026-11-30 |
| CPU | 13th Gen Intel Core i7-13620H, 10 cores / 16 threads, x86_64 |
| Memory | 15 GiB total (approximately 5.3 GiB available at run time) |
| Rust | rustc 1.100.0 (0ef1bc386 2026-11-09), cargo 1.100.0 |
| Profile | `--release` (thin LTO, one codegen unit, stripped) |
| OS | Linux (containerized development environment) |

## Measured results (milliseconds)

### Lockfile scans and report rendering

| Scenario | Detail | Min | Median | Packages | Edges |
| --- | --- | ---: | ---: | ---: | ---: |
| scan-lockfile | small (50) | 0.29 | 0.31 | 50 | 49 |
| scan-lockfile | medium (500) | 2.74 | 2.80 | 500 | 499 |
| scan-lockfile | large (2,000) | 11.42 | 11.52 | 2,000 | 1,999 |
| render-report | small JSON | 0.08 | 0.09 | 50 | 49 |
| render-report | small HTML | 0.17 | 0.18 | 50 | 49 |
| render-report | small SARIF | 0.28 | 0.28 | 50 | 49 |
| render-report | medium JSON | 0.81 | 0.93 | 500 | 499 |
| render-report | medium HTML | 1.13 | 1.15 | 500 | 499 |
| render-report | medium SARIF | 2.29 | 2.35 | 500 | 499 |
| render-report | large JSON | 3.23 | 3.96 | 2,000 | 1,999 |
| render-report | large HTML | 4.17 | 4.18 | 2,000 | 1,999 |
| render-report | large SARIF | 9.60 | 10.03 | 2,000 | 1,999 |
| paths-to | small | 0.01 | 0.01 | 50 | 49 |
| paths-to | medium | 0.06 | 0.06 | 500 | 499 |
| paths-to | large | 0.23 | 0.24 | 2,000 | 1,999 |

`paths-to` requests at most 20 paths with a depth limit of 20 for one node;
the fixed 200,000-step search budget is unchanged.

### Injected OSV checks under different concurrency limits

| Scenario | Detail | Min | Median | Packages |
| --- | --- | ---: | ---: | ---: |
| osv-injected | concurrency 1 | 2.81 | 2.88 | 500 |
| osv-injected | concurrency 12 | 2.84 | 2.87 | 500 |
| osv-injected | concurrency 64 | 2.90 | 2.99 | 500 |

The checker returns immediately and performs no I/O, so this measures scan
orchestration only. It does **not** demonstrate throughput against OSV.dev or
any real registry; network latency, retries and rate limits dominate those
scans.

### Offline cache reads

| Scenario | Detail | Min | Median | Reads |
| --- | --- | ---: | ---: | ---: |
| cache-offline | 2,000 reads | 8.99 | 9.11 | 2,000 |

Entries were pre-populated in a temporary cache directory. Cache reads were
about 4.5 microseconds per entry on this host, dominated by hashing, file
metadata and JSON deserialization.

## Interpretation and limitations

- Generated dependency chains are a narrow workload. Real projects with wide
  fan-out, duplicate versions, workspaces and many findings will differ.
- Only three repetitions were measured. Treat small differences (for example
  between concurrency settings) as noise; the harness is intended to expose
  large regressions, not to rank nearby configurations.
- Report rendering times include in-memory work only; writing large files to a
  slow disk is not measured.
- The HTML report's inline SVG remains capped at roughly 120 nodes; full graph
  exports buffer the whole graph and were not part of this run.
- Results are not comparable to other machines or releases without re-running
  the harness under the same conditions.
