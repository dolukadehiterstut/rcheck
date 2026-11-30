#![no_main]

use std::fs;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use rcheck::registry::cache::Cache;

fuzz_target!(|data: &[u8]| {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let cache = Cache::for_root(
        dir.path().to_path_buf(),
        false,
        Duration::from_secs(3600),
        Duration::from_secs(3600),
    );
    let path = cache.path_for("osv", "demo@1.2.3");
    let Ok(()) = fs::create_dir_all(path.parent().expect("cache namespace")) else {
        return;
    };
    let _ = fs::write(&path, data);
    // Corrupt or hostile entries must be treated as misses and maintenance
    // commands must not panic.
    let _ = cache.get_json("osv", "demo@1.2.3", cache.osv_ttl(), false);
    let _ = cache.stats();
    let _ = cache.prune();
    let _ = cache.clear();
});
