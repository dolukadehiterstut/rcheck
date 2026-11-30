//! Deterministic property tests for graph construction and version-range matching.
//!
//! These tests use a seeded generator instead of external property-testing
//! crates, so the default suite stays offline and reproducible. Every failing
//! case can be replayed with the seed printed by the assertion message.

use std::collections::BTreeSet;

use chrono::DateTime;
use petgraph::graph::NodeIndex;
use petgraph::Direction;

use rcheck::core::dependency::{DependencyEdge, EdgeSource};
use rcheck::core::graph::{DependencyGraph, ProjectInfo};
use rcheck::core::package::{DependencyType, Ecosystem, ResolutionStatus, Severity};
use rcheck::output::ReportData;
use rcheck::vulnerability::matcher::{deduplicate_findings, match_vulnerability};
use rcheck::vulnerability::models::{
    AffectedRange, MatchConfidence, OsvAffected, OsvEvent, OsvPackage, OsvRange, OsvVulnerability,
    VulnerabilityFinding,
};

/// Small linear congruential generator; `next` returns a 31-bit value.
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
}

fn fixed_time() -> DateTime<chrono::Utc> {
    DateTime::from_timestamp(1_700_000_000, 0).expect("valid fixed timestamp")
}

fn project() -> ProjectInfo {
    ProjectInfo {
        name: "property-fixture".to_string(),
        path: "/fixture".to_string(),
        scanned_at: fixed_time(),
        tool_version: "test".to_string(),
        ecosystems: vec![Ecosystem::Npm],
        workspaces: Vec::new(),
    }
}

fn edge(index: u64) -> DependencyEdge {
    DependencyEdge {
        requirement: Some(format!("^{index}.0.0")),
        dependency_type: if index % 2 == 0 {
            DependencyType::Runtime
        } else {
            DependencyType::Development
        },
        source: EdgeSource::Lockfile,
    }
}

/// Build a deterministic DAG (or a graph with one cycle).
fn build_graph(seed: u64, with_cycle: bool) -> DependencyGraph {
    let mut rng = Lcg::new(seed);
    let mut graph = DependencyGraph::new(project());
    let count = 5 + (rng.next() % 20) as usize;
    let nodes = (0..count)
        .map(|index| {
            graph.insert_node(rcheck::core::package::PackageNode::new(
                format!("pkg-{index:03}"),
                Some(format!("1.{index}.0")),
                Ecosystem::Npm,
                DependencyType::Runtime,
                ResolutionStatus::Resolved,
            ))
        })
        .collect::<Vec<_>>();
    // Connect the synthetic root and give every node a parent so all nodes are
    // reachable and shortest paths are non-trivial.
    graph.add_root_edge(
        nodes[0],
        &rcheck::core::dependency::DependencySpec::new(
            Ecosystem::Npm,
            "pkg-000",
            None,
            DependencyType::Runtime,
        ),
    );
    for index in 1..count {
        graph.add_edge(
            nodes[(index - 1) / 2],
            nodes[index],
            edge((index * 7) as u64),
        );
    }
    for (from, &parent) in nodes.iter().enumerate() {
        for (to, &child) in nodes.iter().enumerate().skip(from + 1) {
            if rng.next() % 3 == 0 {
                let weight = edge((from + to) as u64);
                graph.add_edge(parent, child, weight.clone());
                // Adding the identical edge again must be a no-op.
                graph.add_edge(parent, child, weight);
            }
        }
    }
    if with_cycle {
        graph.add_edge(nodes[count - 1], nodes[0], edge(99));
    }
    graph
}

fn independent_shortest_path(graph: &DependencyGraph, target: NodeIndex) -> usize {
    let mut seen = BTreeSet::new();
    seen.insert(graph.root);
    let mut frontier = vec![(graph.root, 0usize)];
    let mut cursor = 0;
    while cursor < frontier.len() {
        let (current, depth) = frontier[cursor];
        cursor += 1;
        for neighbor in graph.graph.neighbors_directed(current, Direction::Outgoing) {
            if neighbor == target {
                return depth + 1;
            }
            if seen.insert(neighbor) {
                frontier.push((neighbor, depth + 1));
            }
        }
    }
    usize::MAX
}

#[test]
fn graph_statistics_match_unique_edges_for_seeded_graphs() {
    for seed in 1..64u64 {
        for with_cycle in [false, true] {
            let graph = build_graph(seed, with_cycle);
            let stats = graph.stats();
            let root_edges = graph
                .graph
                .edges_directed(graph.root, Direction::Outgoing)
                .count();
            assert_eq!(stats.total_packages, graph.package_count(), "seed {seed}");
            assert_eq!(
                stats.direct_packages + stats.transitive_packages,
                stats.total_packages,
                "seed {seed}"
            );
            assert_eq!(
                stats.edges,
                graph.graph.edge_count() - root_edges,
                "seed {seed}"
            );
            assert_eq!(
                stats.has_cycle,
                petgraph::algo::is_cyclic_directed(&graph.graph),
                "seed {seed}"
            );
        }
    }
}

#[test]
fn cycle_detection_distinguishes_dags_from_cycles() {
    let acyclic = build_graph(7, false);
    assert!(!acyclic.stats().has_cycle);
    let cyclic = build_graph(7, true);
    // The extra edge only closes a cycle when the two endpoints are connected
    // through the generated tree, which is true for the seeded tree above.
    assert!(petgraph::algo::is_cyclic_directed(&cyclic.graph));
    assert!(cyclic.stats().has_cycle);
}

#[test]
fn paths_are_simple_and_shortest_path_is_minimal() {
    for seed in 1..32u64 {
        let graph = build_graph(seed, true);
        for target in graph.graph.node_indices() {
            let paths = graph.paths_to(target, 4, 8);
            assert!(!paths.is_empty(), "seed {seed}, target {target:?}");
            for path in paths {
                assert_eq!(path.first().copied(), Some(graph.root), "seed {seed}");
                assert_eq!(path.last().copied(), Some(target), "seed {seed}");
                let unique = path.iter().collect::<BTreeSet<_>>();
                assert_eq!(unique.len(), path.len(), "path must be simple, seed {seed}");
            }
            if target != graph.root {
                let shortest = graph.shortest_path(target);
                let expected = independent_shortest_path(&graph, target);
                assert_ne!(expected, usize::MAX, "seed {seed}");
                assert_eq!(
                    shortest.len().saturating_sub(1),
                    expected,
                    "seed {seed}, target {target:?}"
                );
            }
        }
    }
}

#[test]
fn reports_are_deterministic_for_identical_graphs() {
    let left = build_graph(42, false);
    let right = build_graph(42, false);
    let left = serde_json::to_string(&ReportData::build(
        &left,
        &left.stats(),
        &rcheck::analysis::risk::assess_risk(&left, &left.stats()),
    ))
    .unwrap();
    let right = serde_json::to_string(&ReportData::build(
        &right,
        &right.stats(),
        &rcheck::analysis::risk::assess_risk(&right, &right.stats()),
    ))
    .unwrap();
    assert_eq!(left, right);
}

#[test]
fn reports_do_not_depend_on_node_insertion_order_for_the_same_edges() {
    let mut first = DependencyGraph::new(project());
    let mut second = DependencyGraph::new(project());
    let a = first.insert_node(rcheck::core::package::PackageNode::new(
        "alpha",
        Some("1.0.0".to_string()),
        Ecosystem::Npm,
        DependencyType::Runtime,
        ResolutionStatus::Resolved,
    ));
    let b = first.insert_node(rcheck::core::package::PackageNode::new(
        "beta",
        Some("2.0.0".to_string()),
        Ecosystem::Npm,
        DependencyType::Runtime,
        ResolutionStatus::Resolved,
    ));
    first.add_edge(a, b, edge(1));
    let b2 = second.insert_node(rcheck::core::package::PackageNode::new(
        "beta",
        Some("2.0.0".to_string()),
        Ecosystem::Npm,
        DependencyType::Runtime,
        ResolutionStatus::Resolved,
    ));
    let a2 = second.insert_node(rcheck::core::package::PackageNode::new(
        "alpha",
        Some("1.0.0".to_string()),
        Ecosystem::Npm,
        DependencyType::Runtime,
        ResolutionStatus::Resolved,
    ));
    second.add_edge(a2, b2, edge(1));
    let render = |graph: &DependencyGraph| {
        let stats = graph.stats();
        serde_json::to_string(&ReportData::build(
            graph,
            &stats,
            &rcheck::analysis::risk::assess_risk(graph, &stats),
        ))
        .unwrap()
    };
    assert_eq!(render(&first), render(&second));
}

fn npm_vulnerability(introduced: &str, fixed: &str, reverse_events: bool) -> OsvVulnerability {
    let events = if reverse_events {
        vec![
            OsvEvent {
                fixed: Some(fixed.to_string()),
                ..OsvEvent::default()
            },
            OsvEvent {
                introduced: Some(introduced.to_string()),
                ..OsvEvent::default()
            },
        ]
    } else {
        vec![
            OsvEvent {
                introduced: Some(introduced.to_string()),
                ..OsvEvent::default()
            },
            OsvEvent {
                fixed: Some(fixed.to_string()),
                ..OsvEvent::default()
            },
        ]
    };
    OsvVulnerability {
        id: "GHSA-prop-0001".to_string(),
        affected: vec![OsvAffected {
            package: Some(OsvPackage {
                name: "demo".to_string(),
                ecosystem: "npm".to_string(),
                purl: None,
            }),
            ranges: vec![OsvRange {
                kind: "ECOSYSTEM".to_string(),
                events,
                repo: None,
            }],
            ..OsvAffected::default()
        }],
        ..OsvVulnerability::default()
    }
}

#[test]
fn npm_ranges_are_half_open_and_event_order_independent() {
    for introduced in 0..12u64 {
        for fixed in (introduced + 1)..12u64 {
            let lower = format!("1.{introduced}.0");
            let upper = format!("1.{fixed}.0");
            let normal = npm_vulnerability(&lower, &upper, false);
            let reversed = npm_vulnerability(&lower, &upper, true);
            for installed in 0..12u64 {
                let version = format!("1.{installed}.0");
                let expected = installed >= introduced && installed < fixed;
                for vulnerability in [&normal, &reversed] {
                    let result =
                        match_vulnerability(vulnerability, Ecosystem::Npm, "demo", &version);
                    assert_eq!(result.matched, expected, "{lower} <= {version} < {upper}");
                    assert!(!result.uncertain, "well-formed range must be exact");
                    assert_eq!(result.confidence, MatchConfidence::Exact);
                }
            }
        }
    }
}

#[test]
fn malformed_ranges_are_never_silently_clean() {
    for introduced in 0..10u64 {
        for fixed in 0..10u64 {
            if introduced <= fixed {
                continue;
            }
            let vulnerability =
                npm_vulnerability(&format!("1.{introduced}.0"), &format!("1.{fixed}.0"), false);
            for installed in 0..10u64 {
                let result = match_vulnerability(
                    &vulnerability,
                    Ecosystem::Npm,
                    "demo",
                    &format!("1.{installed}.0"),
                );
                assert!(
                    result.uncertain,
                    "malformed range must remain uncertain (introduced={introduced}, fixed={fixed})"
                );
            }
        }
    }
}

#[test]
fn pep440_prereleases_and_epochs_are_ordered() {
    let vulnerability = OsvVulnerability {
        id: "PYSEC-prop-0001".to_string(),
        affected: vec![OsvAffected {
            package: Some(OsvPackage {
                name: "demo".to_string(),
                ecosystem: "PyPI".to_string(),
                purl: None,
            }),
            ranges: vec![OsvRange {
                kind: "ECOSYSTEM".to_string(),
                events: vec![
                    OsvEvent {
                        introduced: Some("1.0.0".to_string()),
                        ..OsvEvent::default()
                    },
                    OsvEvent {
                        fixed: Some("2.0.0".to_string()),
                        ..OsvEvent::default()
                    },
                ],
                repo: None,
            }],
            ..OsvAffected::default()
        }],
        ..OsvVulnerability::default()
    };
    for version in ["1.0.0", "1.5.0", "1.9.9"] {
        let result = match_vulnerability(&vulnerability, Ecosystem::PyPI, "demo", version);
        assert!(result.matched, "{version} must be affected");
    }
    for version in ["1.0.0rc1", "2.0.0", "1!0.1"] {
        let result = match_vulnerability(&vulnerability, Ecosystem::PyPI, "demo", version);
        assert!(!result.matched, "{version} must not be affected");
        assert!(!result.uncertain, "{version} is a valid PEP 440 version");
    }
}

fn duplicate_finding(id: &str, alias: &str, fixed: &str, display: &str) -> VulnerabilityFinding {
    VulnerabilityFinding {
        id: id.to_string(),
        aliases: vec![alias.to_string()],
        cve: Some("CVE-2026-0002".to_string()),
        ghsa: None,
        summary: None,
        details: None,
        severity: Severity::High,
        cvss_score: None,
        cvss_vector: None,
        affected_ranges: vec![AffectedRange {
            range_type: "ECOSYSTEM".to_string(),
            introduced: Some("1.0.0".to_string()),
            fixed: Some(fixed.to_string()),
            last_affected: None,
            limit: None,
            display: display.to_string(),
        }],
        fixed_versions: vec![fixed.to_string()],
        references: vec![format!("https://example.test/{alias}")],
        published: None,
        modified: None,
        source: "OSV".to_string(),
        match_confidence: MatchConfidence::Exact,
    }
}

#[test]
fn duplicate_advisory_merging_is_order_independent() {
    let first = duplicate_finding("OSV-A", "OSV-B", "2.0.0", ">=1.0.0, <2.0.0");
    let second = duplicate_finding("OSV-B", "OSV-A", "1.5.0", ">=1.0.0, <1.5.0");
    let left = deduplicate_findings(vec![first.clone(), second.clone()]);
    let right = deduplicate_findings(vec![second, first]);
    let serialize = |findings: &[VulnerabilityFinding]| {
        serde_json::to_string(findings).expect("findings serialize")
    };
    assert_eq!(left.len(), 1);
    assert_eq!(serialize(&left), serialize(&right));
}

#[test]
fn deduplication_is_idempotent_and_preserves_uncertainty() {
    let mut base = VulnerabilityFinding {
        id: "OSV-1".to_string(),
        cve: Some("CVE-2026-0001".to_string()),
        match_confidence: MatchConfidence::Exact,
        ..serde_json::from_value(serde_json::json!({
            "id": "OSV-1",
            "aliases": [],
            "severity": "high",
            "source": "test",
            "match_confidence": "exact"
        }))
        .unwrap()
    };
    base.match_confidence = MatchConfidence::Uncertain;
    let once = deduplicate_findings(vec![base.clone(), base.clone()]);
    let twice = deduplicate_findings(once.clone());
    let serialize = |findings: &[VulnerabilityFinding]| {
        serde_json::to_string(findings).expect("findings serialize")
    };
    assert_eq!(once.len(), 1);
    assert_eq!(serialize(&once), serialize(&twice));
    assert_eq!(once[0].match_confidence, MatchConfidence::Uncertain);
}

#[test]
fn unparseable_versions_are_uncertain_and_valid_versions_are_exact() {
    // A total-order invariant check across a range of installed versions that
    // cannot be parsed. Unparseable versions must be uncertain, never clean.
    let vulnerability = npm_vulnerability("1.0.0", "2.0.0", false);
    for version in ["", "not-a-version", "1.2.3.4"] {
        let result = match_vulnerability(&vulnerability, Ecosystem::Npm, "demo", version);
        assert!(
            !result.matched,
            "{version:?} must not produce a confirmed match"
        );
        assert!(result.uncertain, "{version:?} is not a valid npm version");
        assert_eq!(result.confidence, MatchConfidence::Uncertain);
    }
    for version in ["v1.2.3", "1.2.3+build"] {
        let result = match_vulnerability(&vulnerability, Ecosystem::Npm, "demo", version);
        assert!(result.matched, "{version:?} is inside the affected range");
        assert!(!result.uncertain);
        assert_eq!(result.confidence, MatchConfidence::Exact);
    }
}

#[test]
fn seeded_generator_is_reproducible() {
    let mut left = Lcg::new(123);
    let mut right = Lcg::new(123);
    for _ in 0..100 {
        assert_eq!(left.next(), right.next());
    }
}
