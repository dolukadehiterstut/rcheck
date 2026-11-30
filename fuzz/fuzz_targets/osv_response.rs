#![no_main]

use libfuzzer_sys::fuzz_target;
use rcheck::core::package::Ecosystem;
use rcheck::vulnerability::matcher::{
    deduplicate_findings, match_vulnerability, matching_affected_entries, to_finding,
};
use rcheck::vulnerability::models::OsvQueryResponse;

fuzz_target!(|data: &[u8]| {
    let Ok(response) = serde_json::from_slice::<OsvQueryResponse>(data) else {
        return;
    };
    let mut findings = Vec::new();
    for vulnerability in &response.vulns {
        for ecosystem in [Ecosystem::PyPI, Ecosystem::Npm] {
            let result = match_vulnerability(vulnerability, ecosystem, "demo", "1.2.3");
            if result.matched {
                let affected = matching_affected_entries(vulnerability, ecosystem, "demo");
                findings.push(to_finding(vulnerability, &affected, &result));
            }
        }
    }
    let _ = deduplicate_findings(findings);
});
