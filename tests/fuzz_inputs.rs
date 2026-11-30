//! Deterministic fuzz-style regression tests for untrusted input handling.
//!
//! The project deliberately has no libfuzzer dependency in its default build.
//! These seeded tests exercise the same classes of malformed input — manifest
//! and lockfile bytes, OSV JSON and corrupt cache entries — offline and with a
//! fixed seed, so any panic is reproducible from the seed in the assertion.

use std::collections::BTreeSet;
use std::fs;
use std::time::Duration;

use serde_json::Value;

use rcheck::config::ConfigFile;
use rcheck::core::package::Ecosystem;
use rcheck::ecosystems::npm::lockfile as npm_lockfile;
use rcheck::ecosystems::npm::workspace;
use rcheck::ecosystems::python::lockfile as python_lockfile;
use rcheck::registry::cache::Cache;
use rcheck::vulnerability::matcher::match_vulnerability;
use rcheck::vulnerability::models::{MatchConfidence, OsvQueryResponse, OsvVulnerability};

struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        const SYNTAX: &[u8] = b"{}[]:,\"'#=-<>/\\ \n\t\0";
        (0..length)
            .map(|_| {
                let value = self.next();
                // Bias towards syntax characters and non-UTF-8 bytes.
                match value % 4 {
                    0 => (value >> 3) as u8,
                    1 => SYNTAX[(value as usize >> 8) % SYNTAX.len()],
                    2 => b'a' + (value % 26) as u8,
                    _ => 0xff,
                }
            })
            .collect()
    }

    fn json(&mut self, depth: u8) -> Value {
        let choice = self.next() % if depth == 0 { 5 } else { 8 };
        match choice {
            0 => Value::Null,
            1 => Value::Bool(self.next() % 2 == 0),
            2 => Value::Number((self.next() % 1_000).into()),
            3 => Value::String(random_string(self)),
            4 => {
                let len = 1 + (self.next() % 16) as usize;
                Value::String(String::from_utf8_lossy(&self.bytes(len)).into_owned())
            }
            5 => {
                let count = self.next() % 5;
                Value::Array((0..count).map(|_| self.json(depth - 1)).collect())
            }
            _ => {
                let mut object = serde_json::Map::new();
                let count = self.next() % 5;
                for _ in 0..count {
                    let key = random_string(self);
                    let value = self.json(depth - 1);
                    object.insert(key, value);
                }
                Value::Object(object)
            }
        }
    }
}

fn random_string(rng: &mut Lcg) -> String {
    let alphabet = b"abcXYZ019_.-/@ \n\"{}[]";
    let len = 1 + (rng.next() % 24) as usize;
    let bytes = (0..len)
        .map(|_| alphabet[(rng.next() as usize) % alphabet.len()])
        .collect::<Vec<_>>();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[test]
fn malformed_manifest_and_lockfile_bytes_never_panic() {
    for seed in 1..80u64 {
        let mut rng = Lcg::new(seed);
        let dir = tempfile::tempdir().expect("temp dir");
        for filename in [
            "requirements.txt",
            "pyproject.toml",
            "Pipfile",
            "setup.cfg",
            "poetry.lock",
            "uv.lock",
            "package.json",
            "package-lock.json",
            "pnpm-lock.yaml",
            "pnpm-workspace.yaml",
            "yarn.lock",
        ] {
            let len = (rng.next() % 512) as usize;
            let bytes = rng.bytes(len);
            fs::write(dir.path().join(filename), bytes).expect("write fixture");
        }
        let _ = rcheck::ecosystems::python::parser::parse_project(dir.path(), true, true);
        let _ = rcheck::ecosystems::npm::parser::parse_project(dir.path(), true, true, true);
        let _ = python_lockfile::parse_poetry_lock(&dir.path().join("poetry.lock"));
        let _ = python_lockfile::parse_uv_lock(&dir.path().join("uv.lock"));
        let _ = npm_lockfile::parse_package_lock(&dir.path().join("package-lock.json"));
        let _ = npm_lockfile::parse_yarn_lock(&dir.path().join("yarn.lock"));
        let _ = npm_lockfile::parse_pnpm_lock(&dir.path().join("pnpm-lock.yaml"));
        let _ = workspace::discover(dir.path());
        let declared = BTreeSet::new();
        let _ = rcheck::analysis::source::analyze_project(dir.path(), &declared, &declared);
    }
}

#[test]
fn malformed_osv_responses_preserve_confidence_invariants() {
    let empty = OsvVulnerability::default();
    let result = match_vulnerability(&empty, Ecosystem::PyPI, "demo", "1.2.3");
    assert!(!result.matched, "an empty advisory cannot prove a match");
    assert!(
        result.uncertain,
        "an empty advisory is uncertainty, not clean"
    );
    assert_eq!(result.confidence, MatchConfidence::Uncertain);

    for seed in 1..120u64 {
        let mut rng = Lcg::new(seed);
        let value = rng.json(3);
        let Ok(response) = serde_json::from_value::<OsvQueryResponse>(value.clone()) else {
            continue;
        };
        // Deserialized responses (including partial records) must be safe to
        // match, and their confidence flag must agree with their level.
        for vulnerability in &response.vulns {
            let result = match_vulnerability(vulnerability, Ecosystem::PyPI, "demo", "1.2.3");
            assert_eq!(
                result.uncertain,
                result.confidence == MatchConfidence::Uncertain,
                "confidence must agree with uncertainty (seed {seed})"
            );
            if result.matched {
                assert!(
                    !result.affected_ranges.is_empty(),
                    "a confirmed match must cite a range (seed {seed})"
                );
            }
            if vulnerability.affected.is_empty() {
                assert!(
                    !result.matched,
                    "empty advisory must not match (seed {seed})"
                );
                assert!(
                    result.uncertain,
                    "empty advisory must stay uncertain (seed {seed})"
                );
            }
        }
    }
}

#[test]
fn corrupt_cache_entries_are_treated_as_misses() {
    for seed in 1..40u64 {
        let mut rng = Lcg::new(seed);
        let dir = tempfile::tempdir().expect("temp dir");
        let cache = Cache::for_root(
            dir.path().to_path_buf(),
            false,
            Duration::from_secs(3600),
            Duration::from_secs(3600),
        );
        let path = cache.path_for("osv", "demo:1.2.3");
        fs::create_dir_all(path.parent().expect("cache namespace")).expect("create namespace");
        let len = 1 + (rng.next() % 256) as usize;
        let mut bytes = rng.bytes(len);
        // Guarantee malformed JSON so the test checks corrupt-entry handling
        // rather than the unlikely case of random bytes forming a valid entry.
        bytes.insert(0, 0xff);
        fs::write(&path, bytes).expect("write entry");
        // Stats are observed before the read: a corrupt read removes the entry.
        let stats = cache.stats();
        assert_eq!(stats.entries, 0);
        assert!(stats.invalid > 0);
        assert!(cache
            .get_json("osv", "demo:1.2.3", cache.osv_ttl(), false)
            .is_none());
        assert!(!path.exists(), "a corrupt entry must be removed on read");
        cache.prune().expect("prune");
    }
}

#[test]
fn malformed_configuration_text_is_a_validation_error_not_a_panic() {
    for seed in 1..60u64 {
        let mut rng = Lcg::new(seed);
        let text = random_string(&mut rng);
        let _ = ConfigFile::parse(&text);
    }
}
