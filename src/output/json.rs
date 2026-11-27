//! JSON report rendering.

use serde::Serialize;
use serde_json::json;

use crate::output::{ReportData, ToolInfo, SCHEMA_VERSION};
use crate::scan::PackageInfoOutcome;

/// Render the full JSON report.
pub fn render(data: &ReportData) -> serde_json::Result<String> {
    serde_json::to_string_pretty(data)
}

/// Render a single-package `info` response.
pub fn render_info(info: &PackageInfoOutcome) -> serde_json::Result<String> {
    let payload = json!({
        "schema_version": SCHEMA_VERSION,
        "tool": ToolInfo::default(),
        "package": info,
    });
    serde_json::to_string_pretty(&payload)
}

/// Render any serializable value as pretty JSON (used by tests).
pub fn render_value<T: Serialize>(value: &T) -> serde_json::Result<String> {
    serde_json::to_string_pretty(value)
}
