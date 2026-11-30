use crate::db::{DatabaseManager, FindingRecord};
use crate::error::AppResult;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftDiff {
    pub baseline_scan_id: String,
    pub current_scan_id: String,
    pub new_findings: Vec<FindingRecord>,
    pub resolved_findings: Vec<FindingRecord>,
    pub persisting_findings: Vec<FindingRecord>,
}

/// Compare two historical scans by deterministic `fingerprint` hashes.
pub fn compute_scan_diff(
    db: &DatabaseManager,
    baseline_scan_id: &str,
    current_scan_id: &str,
) -> AppResult<DriftDiff> {
    let baseline = db.list_findings_for_scan(baseline_scan_id)?;
    let current = db.list_findings_for_scan(current_scan_id)?;
    Ok(diff_finding_lists(
        baseline_scan_id,
        current_scan_id,
        &baseline,
        &current,
    ))
}

pub fn diff_finding_lists(
    baseline_scan_id: &str,
    current_scan_id: &str,
    baseline: &[FindingRecord],
    current: &[FindingRecord],
) -> DriftDiff {
    let base_map: HashMap<&str, &FindingRecord> = baseline
        .iter()
        .map(|f| (f.fingerprint.as_str(), f))
        .collect();
    let cur_map: HashMap<&str, &FindingRecord> = current
        .iter()
        .map(|f| (f.fingerprint.as_str(), f))
        .collect();

    let mut new_findings = Vec::new();
    let mut persisting_findings = Vec::new();
    let mut resolved_findings = Vec::new();

    for f in current {
        if base_map.contains_key(f.fingerprint.as_str()) {
            persisting_findings.push(f.clone());
        } else {
            new_findings.push(f.clone());
        }
    }

    for f in baseline {
        if !cur_map.contains_key(f.fingerprint.as_str()) {
            resolved_findings.push(f.clone());
        }
    }

    DriftDiff {
        baseline_scan_id: baseline_scan_id.to_string(),
        current_scan_id: current_scan_id.to_string(),
        new_findings,
        resolved_findings,
        persisting_findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_finding(fp: &str, scan_id: &str, rule_id: &str) -> FindingRecord {
        FindingRecord {
            finding_id: format!("{scan_id}-{fp}"),
            scan_id: scan_id.to_string(),
            asset_id: None,
            fingerprint: fp.to_string(),
            rule_id: rule_id.to_string(),
            category: "AI_AGENT".to_string(),
            title: rule_id.to_string(),
            severity: "HIGH".to_string(),
            cvss_score: Some(7.5),
            epss_score: Some(0.2),
            is_kev: false,
            evidence_json: "{}".to_string(),
            compliance_tags: vec![],
            remediation_cmd: None,
            ai_explanation: None,
        }
    }

    #[test]
    fn test_drift_diff_categorizes_new_resolved_persisting() {
        let base = vec![
            mk_finding("fp-persist", "scan-1", "OS-CIS-001"),
            mk_finding("fp-fixed", "scan-1", "AI-MCP-001"),
        ];
        let curr = vec![
            mk_finding("fp-persist", "scan-2", "OS-CIS-001"),
            mk_finding("fp-added", "scan-2", "SEC-KEY-001"),
        ];

        let diff = diff_finding_lists("scan-1", "scan-2", &base, &curr);
        assert_eq!(diff.new_findings.len(), 1);
        assert_eq!(diff.new_findings[0].fingerprint, "fp-added");
        assert_eq!(diff.resolved_findings.len(), 1);
        assert_eq!(diff.resolved_findings[0].fingerprint, "fp-fixed");
        assert_eq!(diff.persisting_findings.len(), 1);
        assert_eq!(diff.persisting_findings[0].fingerprint, "fp-persist");
    }
}
