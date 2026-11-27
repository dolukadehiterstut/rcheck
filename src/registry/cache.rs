//! Local, best-effort cache for registry metadata and OSV responses.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Cache entry format version. Entries written by older versions are ignored
/// and removed rather than silently interpreted.
pub const CACHE_VERSION: u32 = 2;

/// Namespaced JSON cache.
#[derive(Debug, Clone)]
pub struct Cache {
    root: PathBuf,
    enabled: bool,
    offline: bool,
    registry_ttl: Duration,
    osv_ttl: Duration,
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheEntry {
    /// Cache format version.
    #[serde(default)]
    version: u32,
    fetched_at: DateTime<Utc>,
    data: Value,
}

/// Summary information for cache management commands and reports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    /// Cache root directory.
    pub root: String,
    /// Whether caching is enabled.
    pub enabled: bool,
    /// Whether offline mode is active.
    pub offline: bool,
    /// Number of readable current-version entries.
    pub entries: usize,
    /// Total size of readable current-version entries in bytes.
    pub bytes: u64,
    /// Number of expired entries.
    pub expired: usize,
    /// Number of corrupted or obsolete entries.
    pub invalid: usize,
    /// Entry counts by namespace.
    pub namespaces: BTreeMap<String, usize>,
    /// Cache format version.
    pub version: u32,
}

impl Cache {
    /// Create a cache. If `root` is `None`, the platform cache directory is used.
    pub fn new(
        root: Option<PathBuf>,
        enabled: bool,
        offline: bool,
        registry_ttl: Duration,
        osv_ttl: Duration,
    ) -> Self {
        let root = root.unwrap_or_else(default_cache_dir);
        Self {
            root,
            enabled,
            offline,
            registry_ttl,
            osv_ttl,
        }
    }

    /// Create a cache rooted at an explicit directory (used by management commands).
    pub fn for_root(
        root: PathBuf,
        offline: bool,
        registry_ttl: Duration,
        osv_ttl: Duration,
    ) -> Self {
        Self {
            root,
            enabled: true,
            offline,
            registry_ttl,
            osv_ttl,
        }
    }

    /// Create a disabled cache.
    pub fn disabled() -> Self {
        Self {
            root: default_cache_dir(),
            enabled: false,
            offline: false,
            registry_ttl: Duration::ZERO,
            osv_ttl: Duration::ZERO,
        }
    }

    /// Default cache directory.
    pub fn default_root() -> PathBuf {
        default_cache_dir()
    }

    /// Cache root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Whether caching is enabled.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Whether offline mode is active.
    pub fn offline(&self) -> bool {
        self.offline
    }

    /// Registry metadata TTL.
    pub fn registry_ttl(&self) -> Duration {
        self.registry_ttl
    }

    /// OSV response TTL.
    pub fn osv_ttl(&self) -> Duration {
        self.osv_ttl
    }

    /// Read a cached JSON value.
    ///
    /// In offline mode, stale entries are accepted. A cache read failure is
    /// treated as a miss: the cache is an optimization, not a correctness
    /// dependency.
    pub fn get_json(
        &self,
        namespace: &str,
        key: &str,
        ttl: Duration,
        allow_stale: bool,
    ) -> Option<Value> {
        if !self.enabled {
            return None;
        }
        let path = self.path_for(namespace, key);
        let bytes = fs::read(&path).ok()?;
        let Ok(entry) = serde_json::from_slice::<CacheEntry>(&bytes) else {
            let _ = fs::remove_file(&path);
            return None;
        };
        if entry.version != CACHE_VERSION || entry.fetched_at > Utc::now() {
            let _ = fs::remove_file(&path);
            return None;
        }
        let age = Utc::now().signed_duration_since(entry.fetched_at);
        let age = age.to_std().unwrap_or(Duration::ZERO);
        if self.offline || allow_stale || age <= ttl {
            Some(entry.data)
        } else {
            None
        }
    }

    /// Store a JSON value, atomically when possible.
    pub fn put_json(&self, namespace: &str, key: &str, data: &Value) -> Result<(), std::io::Error> {
        if !self.enabled {
            return Ok(());
        }
        let path = self.path_for(namespace, key);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let entry = CacheEntry {
            version: CACHE_VERSION,
            fetched_at: Utc::now(),
            data: data.clone(),
        };
        let bytes = serde_json::to_vec(&entry).map_err(std::io::Error::other)?;
        let temp = path.with_extension(format!(
            "tmp-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        fs::write(&temp, bytes)?;
        match fs::rename(&temp, &path) {
            Ok(()) => Ok(()),
            Err(error) => {
                let _ = fs::remove_file(&temp);
                Err(error)
            }
        }
    }

    /// Compute the file path for a cache key.
    pub fn path_for(&self, namespace: &str, key: &str) -> PathBuf {
        let digest = blake3::hash(key.as_bytes()).to_hex().to_string();
        self.root
            .join(sanitize_namespace(namespace))
            .join(format!("{digest}.json"))
    }

    /// TTL for a namespace.
    pub fn ttl_for(&self, namespace: &str) -> Duration {
        if namespace.starts_with("osv") {
            self.osv_ttl
        } else {
            self.registry_ttl
        }
    }

    /// Remove a single cache entry.
    pub fn remove(&self, namespace: &str, key: &str) -> std::io::Result<()> {
        match fs::remove_file(self.path_for(namespace, key)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Summarize cache contents without modifying anything.
    pub fn stats(&self) -> CacheStats {
        let mut stats = CacheStats {
            root: self.root.display().to_string(),
            enabled: self.enabled,
            offline: self.offline,
            version: CACHE_VERSION,
            ..CacheStats::default()
        };
        let Ok(namespaces) = fs::read_dir(&self.root) else {
            return stats;
        };
        for namespace_entry in namespaces.flatten() {
            let Ok(kind) = namespace_entry.file_type() else {
                continue;
            };
            if !kind.is_dir() {
                continue;
            }
            let namespace = namespace_entry.file_name().to_string_lossy().into_owned();
            let Ok(files) = fs::read_dir(namespace_entry.path()) else {
                continue;
            };
            for file in files.flatten() {
                if !file.path().is_file() {
                    continue;
                }
                let bytes = match fs::read(file.path()) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        stats.invalid += 1;
                        continue;
                    }
                };
                let Ok(entry) = serde_json::from_slice::<CacheEntry>(&bytes) else {
                    stats.invalid += 1;
                    continue;
                };
                if entry.version != CACHE_VERSION || entry.fetched_at > Utc::now() {
                    stats.invalid += 1;
                    continue;
                }
                let age = Utc::now()
                    .signed_duration_since(entry.fetched_at)
                    .to_std()
                    .unwrap_or(Duration::ZERO);
                let ttl = self.ttl_for(&namespace);
                if !self.offline && age > ttl {
                    stats.expired += 1;
                }
                stats.entries += 1;
                stats.bytes += bytes.len() as u64;
                *stats.namespaces.entry(namespace.clone()).or_default() += 1;
            }
        }
        stats
    }

    /// Delete all cache entries.
    pub fn clear(&self) -> std::io::Result<usize> {
        let mut removed = 0;
        let Ok(namespaces) = fs::read_dir(&self.root) else {
            return Ok(0);
        };
        for namespace_entry in namespaces.flatten() {
            if !namespace_entry.path().is_dir() {
                continue;
            }
            let Ok(files) = fs::read_dir(namespace_entry.path()) else {
                continue;
            };
            for file in files.flatten() {
                if file.path().is_file() && fs::remove_file(file.path()).is_ok() {
                    removed += 1;
                }
            }
            let _ = fs::remove_dir(namespace_entry.path());
        }
        Ok(removed)
    }

    /// Remove expired, obsolete and corrupted entries.
    pub fn prune(&self) -> std::io::Result<usize> {
        let mut removed = 0;
        let Ok(namespaces) = fs::read_dir(&self.root) else {
            return Ok(0);
        };
        for namespace_entry in namespaces.flatten() {
            let Ok(kind) = namespace_entry.file_type() else {
                continue;
            };
            if !kind.is_dir() {
                continue;
            }
            let namespace = namespace_entry.file_name().to_string_lossy().into_owned();
            let Ok(files) = fs::read_dir(namespace_entry.path()) else {
                continue;
            };
            for file in files.flatten() {
                let path = file.path();
                if !path.is_file() {
                    continue;
                }
                let remove = match fs::read(&path) {
                    Ok(bytes) => !matches!(
                        serde_json::from_slice::<CacheEntry>(&bytes),
                        Ok(entry)
                            if entry.version == CACHE_VERSION
                                && entry.fetched_at <= Utc::now()
                                && (self.offline
                                    || Utc::now()
                                        .signed_duration_since(entry.fetched_at)
                                        .to_std()
                                        .unwrap_or(Duration::ZERO)
                                        <= self.ttl_for(&namespace))
                    ),
                    Err(_) => true,
                };
                if remove && fs::remove_file(&path).is_ok() {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }
}

fn sanitize_namespace(namespace: &str) -> String {
    namespace
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

fn default_cache_dir() -> PathBuf {
    directories::BaseDirs::new()
        .map(|dirs| dirs.cache_dir().join("rcheck"))
        .unwrap_or_else(|| PathBuf::from(".rcheck-cache"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stores_and_reads_values() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::new(
            Some(temp.path().to_path_buf()),
            true,
            false,
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        cache
            .put_json("test", "key", &json!({"hello": "world"}))
            .unwrap();
        let value = cache
            .get_json("test", "key", Duration::from_secs(60), false)
            .unwrap();
        assert_eq!(value["hello"], "world");
    }

    #[test]
    fn disabled_cache_is_a_miss() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::new(
            Some(temp.path().to_path_buf()),
            false,
            false,
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        cache.put_json("test", "key", &json!({})).unwrap();
        assert!(cache
            .get_json("test", "key", Duration::from_secs(60), false)
            .is_none());
    }

    #[test]
    fn offline_accepts_stale_entries() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::new(
            Some(temp.path().to_path_buf()),
            true,
            true,
            Duration::ZERO,
            Duration::ZERO,
        );
        cache.put_json("osv", "pkg", &json!({"vulns": []})).unwrap();
        assert!(cache
            .get_json("osv", "pkg", Duration::ZERO, false)
            .is_some());
    }

    #[test]
    fn obsolete_entries_are_counted_and_pruned() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::new(
            Some(temp.path().to_path_buf()),
            true,
            false,
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        cache.put_json("test", "old", &json!({"ok": true})).unwrap();
        let path = cache.path_for("test", "old");
        let mut entry: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        entry["version"] = json!(CACHE_VERSION - 1);
        fs::write(&path, serde_json::to_vec(&entry).unwrap()).unwrap();

        let stats = cache.stats();
        assert_eq!(stats.invalid, 1);
        assert_eq!(stats.entries, 0);
        assert_eq!(cache.prune().unwrap(), 1);
        assert_eq!(cache.stats().invalid, 0);
    }

    #[test]
    fn expired_entries_are_pruned_but_accepted_offline() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::new(
            Some(temp.path().to_path_buf()),
            true,
            false,
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        cache.put_json("osv", "old", &json!({"vulns": []})).unwrap();
        let path = cache.path_for("osv", "old");
        let mut entry: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        entry["fetched_at"] = json!((Utc::now() - chrono::Duration::hours(2)).to_rfc3339());
        fs::write(&path, serde_json::to_vec(&entry).unwrap()).unwrap();

        assert_eq!(cache.stats().expired, 1);
        let offline = Cache::for_root(
            temp.path().to_path_buf(),
            true,
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        assert!(offline
            .get_json("osv", "old", Duration::ZERO, false)
            .is_some());
        assert_eq!(cache.prune().unwrap(), 1);
    }

    #[test]
    fn clear_removes_all_entries() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::new(
            Some(temp.path().to_path_buf()),
            true,
            false,
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        cache.put_json("test", "one", &json!(1)).unwrap();
        cache.put_json("osv", "two", &json!(2)).unwrap();
        assert_eq!(cache.clear().unwrap(), 2);
        assert_eq!(cache.stats().entries, 0);
    }
}
