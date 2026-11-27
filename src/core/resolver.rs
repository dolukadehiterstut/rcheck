//! Dependency resolver shared by Python and npm.
//!
//! The resolver builds a complete graph from either a lockfile graph (exact
//! versions and relationships) or registry metadata (range resolution and
//! metadata traversal). Lockfile expansion uses an explicit work queue so deep
//! dependency chains cannot overflow the stack. It never executes project code.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

use futures::stream::{self, StreamExt};
use petgraph::graph::NodeIndex;

use crate::core::dependency::{
    DependencyEdge, DependencySpec, EdgeSource, LockGraph, LockNode, ParsedProject,
};
use crate::core::graph::DependencyGraph;
use crate::core::package::{
    normalize_name, DependencyType, Ecosystem, PackageMetadata, PackageNode, ResolutionSource,
    ResolutionStatus,
};
use crate::ecosystems::npm::metadata as npm_metadata;
use crate::ecosystems::python::metadata as python_metadata;
use crate::ecosystems::ExtractedDependency;
use crate::registry::{version_satisfies, PackageProvider, ProviderError, RegistryPackage};

/// Resolver limits and filtering options.
#[derive(Debug, Clone)]
pub struct ResolverConfig {
    /// Maximum dependency depth (root direct dependencies are depth 1).
    pub max_depth: usize,
    /// Maximum number of package nodes.
    pub max_packages: usize,
    /// Include development dependencies.
    pub include_dev: bool,
    /// Include optional dependencies.
    pub include_optional: bool,
    /// Include peer dependencies.
    pub include_peer: bool,
    /// Bounded concurrency for registry requests.
    pub concurrency: usize,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            max_depth: 30,
            max_packages: 10_000,
            include_dev: false,
            include_optional: false,
            include_peer: false,
            concurrency: 12,
        }
    }
}

/// Resolver statistics.
#[derive(Debug, Clone, Default)]
pub struct ResolveStats {
    /// Packages resolved from lockfiles or registries.
    pub resolved: usize,
    /// Unresolved dependencies.
    pub unresolved: usize,
    /// Packages whose metadata fetch failed.
    pub metadata_failed: usize,
    /// Packages whose metadata came from a registry.
    pub registry_packages: usize,
}

#[derive(Debug, Clone)]
struct PendingRequest {
    spec: DependencySpec,
    parent: NodeIndex,
    depth: usize,
    direct: bool,
    edge_source: EdgeSource,
}

enum ResolveOutcome {
    Resolved {
        version: String,
        package: Result<Arc<RegistryPackage>, String>,
        warnings: Vec<String>,
    },
    NoMatch,
    Error(String),
    Skipped(String),
}

/// Resolve one ecosystem's parsed project into the shared graph.
pub async fn resolve_ecosystem(
    graph: &mut DependencyGraph,
    parsed: &ParsedProject,
    provider: &dyn PackageProvider,
    config: &ResolverConfig,
) -> ResolveStats {
    let mut stats = ResolveStats::default();
    let mut counter = graph.package_count();
    let mut overrides = parsed.version_overrides.clone();
    if let Some(lock) = &parsed.lock {
        for (name, version) in lock.unique_versions() {
            overrides.entry(name).or_insert(version);
        }
    }

    let mut fallback: Vec<PendingRequest> = Vec::new();
    let direct_specs = if parsed.direct.is_empty() {
        if let Some(lock) = &parsed.lock {
            infer_lock_roots(lock, &mut graph.warnings)
        } else {
            parsed
                .version_overrides
                .iter()
                .map(|(name, version)| {
                    let mut spec = DependencySpec::new(
                        parsed.ecosystem,
                        name.clone(),
                        None,
                        DependencyType::Runtime,
                    );
                    spec.locked_version = Some(version.clone());
                    spec.source_file = parsed.lockfiles.first().cloned();
                    spec
                })
                .collect::<Vec<_>>()
        }
    } else {
        parsed.direct.clone()
    };
    if let Some(lock) = &parsed.lock {
        let mut lock_tasks = Vec::new();
        for spec in &direct_specs {
            if spec.ecosystem != parsed.ecosystem {
                continue;
            }
            if let Some(url) = &spec.direct_url {
                add_unresolved_limited(
                    graph,
                    &mut counter,
                    config,
                    graph.root,
                    spec,
                    format!("non-registry dependency cannot be resolved statically: {url}"),
                    EdgeSource::Manifest,
                    &mut stats,
                );
                continue;
            }
            if let Some(lock_index) = lock.find_root(spec) {
                let lock_node = &lock.nodes[lock_index];
                if let Some(requirement) = &spec.requirement {
                    if !requirement.trim().is_empty()
                        && requirement != "*"
                        && requirement != "latest"
                        && !version_satisfies(parsed.ecosystem, &lock_node.version, requirement)
                    {
                        graph.warn(format!(
                            "lockfile version {}@{} does not satisfy manifest requirement {}",
                            lock_node.name, lock_node.version, requirement
                        ));
                    }
                }
                lock_tasks.push(LockTask {
                    lock_index,
                    parent_lock: None,
                    parent: graph.root,
                    spec: spec.clone(),
                    dependency_type: spec.dependency_type,
                    requested_extras: spec.extras.clone(),
                    depth: 1,
                    direct: true,
                    edge_source: EdgeSource::Manifest,
                });
            } else {
                fallback.push(PendingRequest {
                    spec: spec.clone(),
                    parent: graph.root,
                    depth: 1,
                    direct: true,
                    edge_source: EdgeSource::Manifest,
                });
            }
        }
        expand_lock_graph(graph, lock, lock_tasks, config, &mut counter, &mut stats);
    } else {
        for spec in &direct_specs {
            if spec.ecosystem != parsed.ecosystem {
                continue;
            }
            if let Some(url) = &spec.direct_url {
                add_unresolved_limited(
                    graph,
                    &mut counter,
                    config,
                    graph.root,
                    spec,
                    format!("non-registry dependency cannot be resolved statically: {url}"),
                    EdgeSource::Manifest,
                    &mut stats,
                );
                continue;
            }
            fallback.push(PendingRequest {
                spec: spec.clone(),
                parent: graph.root,
                depth: 1,
                direct: true,
                edge_source: EdgeSource::Manifest,
            });
        }
    }

    let mut expanded_extras: HashMap<NodeIndex, Vec<String>> = HashMap::new();
    let overrides = Arc::new(overrides);
    let mut queue = fallback;
    while !queue.is_empty() {
        if counter >= config.max_packages {
            graph.package_limit_reached = true;
            graph.mark_incomplete(format!(
                "maximum package count ({}) reached; graph is truncated",
                config.max_packages
            ));
            break;
        }
        let current = std::mem::take(&mut queue);
        let outcomes = stream::iter(current)
            .map(|pending| {
                let overrides = overrides.clone();
                async move {
                    let outcome = resolve_request(provider, &pending, &overrides).await;
                    (pending, outcome)
                }
            })
            .buffer_unordered(config.concurrency.max(1))
            .collect::<Vec<_>>()
            .await;
        for (pending, outcome) in outcomes {
            match outcome {
                ResolveOutcome::Resolved {
                    version,
                    package,
                    warnings,
                } => {
                    for warning in warnings {
                        graph.warn(warning);
                    }
                    let metadata_ok = package.is_ok();
                    let package_data = package.as_ref().ok().cloned();
                    let mut node = PackageNode::new(
                        pending.spec.name.clone(),
                        Some(version.clone()),
                        parsed.ecosystem,
                        pending.spec.dependency_type,
                        if metadata_ok {
                            ResolutionStatus::Resolved
                        } else {
                            ResolutionStatus::MetadataFailed
                        },
                    );
                    node.requirement = pending.spec.requirement.clone();
                    node.extras = pending.spec.extras.clone();
                    node.integrity = pending.spec.integrity.clone().or_else(|| {
                        package_data
                            .as_ref()
                            .and_then(|package| package.integrity.clone())
                    });
                    node.source_file = pending
                        .spec
                        .source_file
                        .as_ref()
                        .map(|path| path.display().to_string());
                    node.marker = pending.spec.marker.clone();
                    node.resolution_source = if pending.spec.locked_version.is_some()
                        || overrides.get(&pending.spec.normalized_name).is_some()
                    {
                        ResolutionSource::Lockfile
                    } else {
                        ResolutionSource::Registry
                    };
                    node.refresh_resolution_detail(!metadata_ok);
                    if let Some(package) = &package_data {
                        node.metadata = Some(metadata_from_registry(package));
                        if node.integrity.is_none() {
                            node.integrity = package.integrity.clone();
                        }
                    }
                    let Some((index, is_new)) =
                        ensure_node_limited(graph, node, &mut counter, config)
                    else {
                        continue;
                    };
                    if is_new {
                        stats.resolved += 1;
                        stats.registry_packages += 1;
                        graph.registry_fetches += 1;
                    }
                    // A package reached through multiple paths may request new
                    // extras. Merge them so optional dependencies are expanded.
                    let extras_added = graph.merge_extras(index, &pending.spec.extras);
                    if !metadata_ok && is_new {
                        stats.metadata_failed += 1;
                        graph.mark_incomplete(format!(
                            "metadata fetch failed for {}@{}",
                            pending.spec.name, version
                        ));
                        if let Some(error) = package.as_ref().err() {
                            graph.record_api_error(
                                "registry.metadata",
                                &format!("{}@{}", pending.spec.name, version),
                                error,
                            );
                        }
                    }
                    if pending.direct {
                        graph.mark_direct(index, &pending.spec);
                    }
                    add_edge_for_request(graph, pending.parent, index, &pending);
                    let extras = graph
                        .graph
                        .node_weight(index)
                        .map(|node| node.extras.clone())
                        .unwrap_or_default();
                    let extras_changed = extras_added
                        || expanded_extras
                            .get(&index)
                            .map(|processed| processed != &extras)
                            .unwrap_or(true);
                    if extras_changed {
                        expanded_extras.insert(index, extras.clone());
                    }
                    if let Some(package) = &package_data {
                        if is_new || extras_changed {
                            if pending.depth >= config.max_depth {
                                if package_has_dependencies(package, parsed.ecosystem) {
                                    graph.depth_limit_reached = true;
                                    graph.mark_incomplete(format!(
                                        "maximum dependency depth ({}) reached at {}@{}",
                                        config.max_depth, pending.spec.name, version
                                    ));
                                }
                            } else {
                                enqueue_registry_dependencies(
                                    graph,
                                    &mut queue,
                                    parsed.ecosystem,
                                    index,
                                    pending.depth + 1,
                                    package,
                                    config,
                                    &mut stats,
                                    &mut counter,
                                );
                            }
                        }
                    }
                }
                ResolveOutcome::NoMatch => {
                    add_unresolved_limited(
                        graph,
                        &mut counter,
                        config,
                        pending.parent,
                        &pending.spec,
                        format!(
                            "no version satisfying requirement '{}'",
                            pending.spec.requirement.as_deref().unwrap_or("*")
                        ),
                        pending.edge_source,
                        &mut stats,
                    );
                }
                ResolveOutcome::Error(message) => {
                    graph.record_api_error(
                        "registry.resolve",
                        &format!(
                            "{} {}",
                            pending.spec.name,
                            pending.spec.requirement.as_deref().unwrap_or("*")
                        ),
                        &message,
                    );
                    add_unresolved_limited(
                        graph,
                        &mut counter,
                        config,
                        pending.parent,
                        &pending.spec,
                        message,
                        pending.edge_source,
                        &mut stats,
                    );
                }
                ResolveOutcome::Skipped(reason) => {
                    add_unresolved_limited(
                        graph,
                        &mut counter,
                        config,
                        pending.parent,
                        &pending.spec,
                        reason,
                        pending.edge_source,
                        &mut stats,
                    );
                }
            }
        }
    }

    graph.refresh_classifications();
    graph.detect_version_conflicts();
    stats
}

async fn resolve_request(
    provider: &dyn PackageProvider,
    pending: &PendingRequest,
    overrides: &BTreeMap<String, String>,
) -> ResolveOutcome {
    if let Some(url) = &pending.spec.direct_url {
        return ResolveOutcome::Skipped(format!(
            "non-registry dependency cannot be resolved statically: {url}"
        ));
    }
    let locked = pending
        .spec
        .locked_version
        .clone()
        .or_else(|| overrides.get(&pending.spec.normalized_name).cloned());
    let mut warnings = Vec::new();
    if let (Some(locked), Some(requirement)) = (&locked, &pending.spec.requirement) {
        if !requirement.trim().is_empty()
            && requirement != "*"
            && requirement != "latest"
            && !version_satisfies(pending.spec.ecosystem, locked, requirement)
        {
            warnings.push(format!(
                "locked version {}@{} does not satisfy requirement '{}'; using lockfile version",
                pending.spec.name, locked, requirement
            ));
        }
    }
    match provider
        .resolve_version(
            pending.spec.ecosystem,
            &pending.spec.name,
            pending.spec.requirement.as_deref(),
            locked.as_deref(),
        )
        .await
    {
        Ok(Some(version)) => {
            let package = provider
                .package(pending.spec.ecosystem, &pending.spec.name, &version)
                .await
                .map(Arc::new)
                .map_err(|error: ProviderError| error.to_string());
            ResolveOutcome::Resolved {
                version,
                package,
                warnings,
            }
        }
        Ok(None) => ResolveOutcome::NoMatch,
        Err(error) => ResolveOutcome::Error(error.to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
fn enqueue_registry_dependencies(
    graph: &mut DependencyGraph,
    queue: &mut Vec<PendingRequest>,
    ecosystem: Ecosystem,
    parent: NodeIndex,
    depth: usize,
    package: &RegistryPackage,
    config: &ResolverConfig,
    stats: &mut ResolveStats,
    counter: &mut usize,
) {
    let (dependencies, warnings) = match ecosystem {
        Ecosystem::PyPI => {
            let extras = graph
                .graph
                .node_weight(parent)
                .map(|node| node.extras.clone())
                .unwrap_or_default();
            python_metadata::extract_dependencies(package, &extras)
        }
        Ecosystem::Npm => npm_metadata::extract_dependencies(
            package,
            config.include_optional,
            config.include_peer,
        ),
        Ecosystem::Project => return,
    };
    for warning in warnings {
        graph.warn(warning);
    }
    for dependency in dependencies {
        if let Some(url) = &dependency.url {
            let mut spec = DependencySpec::new(
                ecosystem,
                dependency.name.clone(),
                None,
                dependency.dependency_type,
            );
            spec.direct_url = Some(url.clone());
            add_unresolved_limited(
                graph,
                counter,
                config,
                parent,
                &spec,
                format!("direct URL dependency cannot be resolved statically: {url}"),
                EdgeSource::Registry,
                stats,
            );
            continue;
        }
        let mut spec = DependencySpec::new(
            ecosystem,
            dependency.name.clone(),
            dependency.requirement.clone(),
            dependency.dependency_type,
        );
        spec.extras = dependency.extras.clone();
        spec.direct = false;
        spec.marker = dependency.marker.clone();
        queue.push(PendingRequest {
            spec,
            parent,
            depth,
            direct: false,
            edge_source: EdgeSource::Registry,
        });
    }
}

#[derive(Default)]
struct LockExpansion {
    /// Expansion key is (parent lock node, child lock node); a `None` parent is
    /// a root inferred from the lockfile or manifest. Keying by parent keeps
    /// shared dependencies reachable through every parent while still stopping
    /// cycles (an edge is expanded only once per parent).
    edges: HashSet<(Option<usize>, usize)>,
    extras: HashSet<(usize, String)>,
}

/// One pending lockfile expansion, owned so the traversal can be iterative.
/// A deep dependency chain must not consume one Rust stack frame per package.
struct LockTask {
    lock_index: usize,
    parent_lock: Option<usize>,
    parent: NodeIndex,
    spec: DependencySpec,
    dependency_type: DependencyType,
    requested_extras: Vec<String>,
    depth: usize,
    direct: bool,
    edge_source: EdgeSource,
}

/// Expand all initial lockfile tasks using an explicit work queue.
#[allow(clippy::too_many_arguments)]
fn expand_lock_graph(
    graph: &mut DependencyGraph,
    lock: &LockGraph,
    tasks: Vec<LockTask>,
    config: &ResolverConfig,
    counter: &mut usize,
    stats: &mut ResolveStats,
) {
    let mut state = LockExpansion::default();
    let mut queue = VecDeque::from(tasks);
    while let Some(task) = queue.pop_front() {
        expand_lock_task(
            graph, lock, task, config, counter, &mut state, stats, &mut queue,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_lock_task(
    graph: &mut DependencyGraph,
    lock: &LockGraph,
    task: LockTask,
    config: &ResolverConfig,
    counter: &mut usize,
    state: &mut LockExpansion,
    stats: &mut ResolveStats,
    queue: &mut VecDeque<LockTask>,
) {
    let LockTask {
        lock_index,
        parent_lock,
        parent,
        spec,
        dependency_type,
        requested_extras,
        depth,
        direct,
        edge_source,
    } = task;
    let lock_node = &lock.nodes[lock_index];
    let mut node = PackageNode::new(
        lock_node.name.clone(),
        Some(lock_node.version.clone()),
        lock.ecosystem,
        dependency_type,
        ResolutionStatus::Resolved,
    );
    node.requirement = spec.requirement.clone();
    node.integrity = lock_node.integrity.clone();
    node.source_file = Some(lock.source_file.display().to_string());
    node.install_path = lock_node.source_path.clone();
    node.marker = spec.marker.clone();
    node.resolution_source = ResolutionSource::Lockfile;
    node.refresh_resolution_detail(
        lock.warnings.iter().any(|warning| {
            warning.contains(&lock_node.name) || warning.contains(&lock_node.version)
        }),
    );
    node.recompute_classifications();
    if lock_node.license.is_some() || lock_node.deprecated.is_some() {
        node.metadata = Some(PackageMetadata {
            license: lock_node.license.clone(),
            deprecated: lock_node.deprecated.clone(),
            ..PackageMetadata::default()
        });
    }
    let Some((index, is_new)) = ensure_node_limited(graph, node, counter, config) else {
        return;
    };
    if is_new {
        stats.resolved += 1;
    }
    if direct {
        graph.mark_direct(index, &spec);
    }
    graph.merge_extras(index, &requested_extras);
    let edge = DependencyEdge {
        requirement: spec.requirement.clone(),
        dependency_type,
        source: edge_source,
    };
    if parent == graph.root {
        graph.add_root_edge(index, &spec);
    } else {
        graph.add_edge(parent, index, edge);
    }

    let at_depth_limit = depth >= config.max_depth;
    let has_active_edges = lock_node
        .edges
        .iter()
        .any(|edge| dependency_type_enabled(edge.dependency_type, config));
    let has_active_extra_edges = lock_node
        .extras
        .values()
        .flatten()
        .any(|edge| dependency_type_enabled(edge.dependency_type, config));
    if at_depth_limit {
        if has_active_edges || (has_active_extra_edges && !requested_extras.is_empty()) {
            graph.depth_limit_reached = true;
            graph.mark_incomplete(format!(
                "maximum dependency depth ({}) reached at {}@{}",
                config.max_depth, lock_node.name, lock_node.version
            ));
        }
    } else if state.edges.insert((parent_lock, lock_index)) {
        for edge in &lock_node.edges {
            if !dependency_type_enabled(edge.dependency_type, config) {
                continue;
            }
            match edge.target {
                Some(target) => {
                    let child_spec = DependencySpec {
                        ecosystem: lock.ecosystem,
                        name: edge.name.clone(),
                        normalized_name: edge.normalized_name.clone(),
                        requirement: edge.requirement.clone(),
                        extras: edge.extras.clone(),
                        dependency_type: edge.dependency_type,
                        source_file: Some(lock.source_file.clone()),
                        locked_version: Some(lock.nodes[target].version.clone()),
                        integrity: lock.nodes[target].integrity.clone(),
                        direct_url: None,
                        direct: false,
                        marker: None,
                    };
                    queue.push_back(LockTask {
                        lock_index: target,
                        parent_lock: Some(lock_index),
                        parent: index,
                        spec: child_spec,
                        dependency_type: edge.dependency_type,
                        requested_extras: edge.extras.clone(),
                        depth: depth + 1,
                        direct: false,
                        edge_source: EdgeSource::Lockfile,
                    });
                }
                None => {
                    if edge.dependency_type == DependencyType::Peer {
                        graph.warn(format!(
                            "peer dependency {} of {}@{} is not present in the lockfile",
                            edge.name, lock_node.name, lock_node.version
                        ));
                    }
                    let child_spec = DependencySpec {
                        ecosystem: lock.ecosystem,
                        name: edge.name.clone(),
                        normalized_name: edge.normalized_name.clone(),
                        requirement: edge.requirement.clone(),
                        extras: edge.extras.clone(),
                        dependency_type: edge.dependency_type,
                        source_file: Some(lock.source_file.clone()),
                        locked_version: None,
                        integrity: None,
                        direct_url: None,
                        direct: false,
                        marker: None,
                    };
                    add_unresolved_limited(
                        graph,
                        counter,
                        config,
                        index,
                        &child_spec,
                        "lockfile does not contain a resolved entry for this dependency"
                            .to_string(),
                        EdgeSource::Lockfile,
                        stats,
                    );
                }
            }
        }
    }
    if !at_depth_limit {
        let current_extras = graph
            .graph
            .node_weight(index)
            .map(|node| node.extras.clone())
            .unwrap_or_default();
        for extra in current_extras {
            if !state.extras.insert((lock_index, extra.clone())) {
                continue;
            }
            let Some(extra_edges) = lock_node.extras.get(&extra) else {
                continue;
            };
            for edge in extra_edges {
                match edge.target {
                    Some(target) => {
                        let child_spec = DependencySpec {
                            ecosystem: lock.ecosystem,
                            name: edge.name.clone(),
                            normalized_name: edge.normalized_name.clone(),
                            requirement: edge.requirement.clone(),
                            extras: edge.extras.clone(),
                            dependency_type: edge.dependency_type,
                            source_file: Some(lock.source_file.clone()),
                            locked_version: Some(lock.nodes[target].version.clone()),
                            integrity: lock.nodes[target].integrity.clone(),
                            direct_url: None,
                            direct: false,
                            marker: None,
                        };
                        queue.push_back(LockTask {
                            lock_index: target,
                            parent_lock: Some(lock_index),
                            parent: index,
                            spec: child_spec,
                            dependency_type: edge.dependency_type,
                            requested_extras: edge.extras.clone(),
                            depth: depth + 1,
                            direct: false,
                            edge_source: EdgeSource::Lockfile,
                        });
                    }
                    None => {
                        add_unresolved_limited(
                            graph,
                            counter,
                            config,
                            index,
                            &DependencySpec::new(
                                lock.ecosystem,
                                edge.name.clone(),
                                edge.requirement.clone(),
                                edge.dependency_type,
                            ),
                            "lockfile does not contain a resolved entry for this extra dependency"
                                .to_string(),
                            EdgeSource::Lockfile,
                            stats,
                        );
                    }
                }
            }
        }
    }
}

fn dependency_type_enabled(dependency_type: DependencyType, config: &ResolverConfig) -> bool {
    match dependency_type {
        DependencyType::Development => config.include_dev,
        DependencyType::Optional => config.include_optional,
        DependencyType::Peer => config.include_peer,
        DependencyType::Runtime | DependencyType::Build => true,
    }
}

fn ensure_node_limited(
    graph: &mut DependencyGraph,
    node: PackageNode,
    counter: &mut usize,
    config: &ResolverConfig,
) -> Option<(NodeIndex, bool)> {
    let key = node.key();
    if let Some(index) = graph.find(&key) {
        return Some((index, false));
    }
    if *counter >= config.max_packages {
        graph.package_limit_reached = true;
        graph.mark_incomplete(format!(
            "maximum package count ({}) reached; graph is truncated",
            config.max_packages
        ));
        return None;
    }
    let index = graph.insert_node(node);
    *counter += 1;
    Some((index, true))
}

#[allow(clippy::too_many_arguments)]
fn add_unresolved_limited(
    graph: &mut DependencyGraph,
    counter: &mut usize,
    config: &ResolverConfig,
    parent: NodeIndex,
    spec: &DependencySpec,
    reason: String,
    edge_source: EdgeSource,
    stats: &mut ResolveStats,
) {
    let key = crate::core::package::PackageKey {
        ecosystem: spec.ecosystem,
        normalized_name: spec.normalized_name.clone(),
        version: None,
    };
    let exists = graph.find(&key).is_some();
    if !exists && *counter >= config.max_packages {
        graph.package_limit_reached = true;
        graph.mark_incomplete(format!(
            "maximum package count ({}) reached; graph is truncated",
            config.max_packages
        ));
        return;
    }
    let source_file = spec
        .source_file
        .as_ref()
        .map(|path| path.display().to_string());
    graph.add_unresolved(
        parent,
        spec.ecosystem,
        &spec.name,
        spec.requirement.clone(),
        spec.dependency_type,
        source_file,
        reason,
        edge_source,
    );
    if !exists {
        *counter += 1;
        stats.unresolved += 1;
    }
    graph.mark_incomplete("one or more dependencies could not be resolved");
}

fn add_edge_for_request(
    graph: &mut DependencyGraph,
    parent: NodeIndex,
    child: NodeIndex,
    pending: &PendingRequest,
) {
    if parent == graph.root {
        graph.add_root_edge(child, &pending.spec);
    } else {
        graph.add_edge(
            parent,
            child,
            DependencyEdge {
                requirement: pending.spec.requirement.clone(),
                dependency_type: pending.spec.dependency_type,
                source: pending.edge_source,
            },
        );
    }
}

fn infer_lock_roots(lock: &LockGraph, warnings: &mut Vec<String>) -> Vec<DependencySpec> {
    let mut roots = lock
        .nodes
        .iter()
        .filter(|node| node.top_level)
        .collect::<Vec<_>>();
    if roots.is_empty() {
        warnings.push(
            "lockfile has no obvious root packages; treating every package as a root".to_string(),
        );
        roots = lock.nodes.iter().collect();
    }
    roots
        .into_iter()
        .map(|node| {
            let mut spec = DependencySpec::new(
                lock.ecosystem,
                node.name.clone(),
                None,
                DependencyType::Runtime,
            );
            spec.locked_version = Some(node.version.clone());
            spec.integrity = node.integrity.clone();
            spec.source_file = Some(lock.source_file.clone());
            spec
        })
        .collect()
}

fn metadata_from_registry(package: &RegistryPackage) -> PackageMetadata {
    PackageMetadata {
        summary: package.summary.clone(),
        license: package.license.clone(),
        homepage: package.homepage.clone(),
        repository: package.repository.clone(),
        requires_python: package.requires_python.clone(),
        engines: package.engines.clone(),
        deprecated: package.deprecated.clone(),
        project_urls: package.project_urls.clone(),
    }
}

fn package_has_dependencies(package: &RegistryPackage, ecosystem: Ecosystem) -> bool {
    match ecosystem {
        Ecosystem::PyPI => !package.requires_dist.is_empty(),
        Ecosystem::Npm => {
            !package.dependencies.is_empty()
                || !package.optional_dependencies.is_empty()
                || !package.peer_dependencies.is_empty()
        }
        Ecosystem::Project => false,
    }
}

/// Normalize a name for use by resolver callers.
pub fn normalize_for_ecosystem(ecosystem: Ecosystem, name: &str) -> String {
    normalize_name(ecosystem, name)
}

/// Convert a lock node into a standalone spec (used by tests).
pub fn spec_from_lock_node(ecosystem: Ecosystem, node: &LockNode, path: &Path) -> DependencySpec {
    DependencySpec {
        ecosystem,
        name: node.name.clone(),
        normalized_name: node.normalized_name.clone(),
        requirement: None,
        extras: Vec::new(),
        dependency_type: DependencyType::Runtime,
        source_file: Some(path.to_path_buf()),
        locked_version: Some(node.version.clone()),
        integrity: node.integrity.clone(),
        direct_url: None,
        direct: false,
        marker: None,
    }
}

/// Convert extracted dependencies into pending requests (used by tests).
pub fn pending_from_extracted(
    parent: NodeIndex,
    ecosystem: Ecosystem,
    dependencies: Vec<ExtractedDependency>,
    depth: usize,
) -> Vec<(NodeIndex, DependencySpec, usize)> {
    dependencies
        .into_iter()
        .map(|dependency| {
            let mut spec = DependencySpec::new(
                ecosystem,
                dependency.name,
                dependency.requirement,
                dependency.dependency_type,
            );
            spec.marker = dependency.marker;
            (parent, spec, depth)
        })
        .collect()
}

/// Build a set of direct dependency names from a parsed project.
pub fn declared_names(parsed: &ParsedProject) -> BTreeSet<String> {
    parsed
        .direct
        .iter()
        .map(|spec| spec.normalized_name.clone())
        .collect()
}
