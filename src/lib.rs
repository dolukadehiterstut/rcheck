//! RCheck: static cross-ecosystem dependency analysis and OSV vulnerability scanning.
//!
//! The library never executes scanned project code, never installs packages and
//! never runs lifecycle scripts. All network access is HTTPS-only and limited to
//! the configured PyPI, npm and OSV endpoints.

pub mod analysis;
pub mod cli;
pub mod config;
pub mod core;
pub mod ecosystems;
pub mod errors;
pub mod output;
pub mod registry;
pub mod scan;
pub mod vulnerability;

pub use errors::{RcheckError, Result};
pub use scan::{
    build_clients, build_clients_with_features, fetch_package_info, run_scan, run_scan_with,
    run_scan_with_features, run_scan_with_features_and_clients, InfoOptions, NetworkOptions,
    PackageInfoOutcome, ScanFeatures, ScanOptions, ScanOutcome,
};
