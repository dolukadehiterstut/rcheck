//! Live registry/OSV smoke tests. These are excluded from the default test run
//! because they require network access and are inherently non-deterministic.
//!
//! Run explicitly with: `cargo test --test live -- --ignored`

use rcheck::core::package::EcosystemSelection;
use rcheck::scan::{build_clients, fetch_package_info, InfoOptions, NetworkOptions};
use rcheck::vulnerability::VulnerabilityChecker;

#[tokio::test]
#[ignore = "requires live network access"]
async fn live_pypi_and_osv_lookup() {
    let options = InfoOptions {
        name: "requests".to_string(),
        ecosystem: EcosystemSelection::Python,
        network: NetworkOptions::default(),
    };
    let clients = build_clients(&options.network).expect("live clients");
    let checker: &dyn VulnerabilityChecker = &clients.osv;
    let info = fetch_package_info(&options, &clients.registry, Some(checker))
        .await
        .expect("live info lookup");
    assert_eq!(info.name.to_ascii_lowercase(), "requests");
    assert!(!info.version.is_empty());
}

#[tokio::test]
#[ignore = "requires live network access"]
async fn live_npm_and_osv_lookup() {
    let options = InfoOptions {
        name: "lodash".to_string(),
        ecosystem: EcosystemSelection::Npm,
        network: NetworkOptions::default(),
    };
    let clients = build_clients(&options.network).expect("live clients");
    let checker: &dyn VulnerabilityChecker = &clients.osv;
    let info = fetch_package_info(&options, &clients.registry, Some(checker))
        .await
        .expect("live info lookup");
    assert_eq!(info.name, "lodash");
    assert!(!info.version.is_empty());
}
