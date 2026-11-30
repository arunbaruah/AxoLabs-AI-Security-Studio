use crate::collectors::model_scanner::ModelScanResult;
use crate::db::{new_uuid_v7, AssetRecord, DatabaseManager, FindingRecord};
use crate::engine::rule_evaluator::compute_fingerprint;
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

/// Compare two historical scans by deterministic `fingerprint` hashes and check `MODEL_FILE` SHA-256 baselines for post-deployment tampering.
pub fn compute_scan_diff(
    db: &DatabaseManager,
    baseline_scan_id: &str,
    current_scan_id: &str,
) -> AppResult<DriftDiff> {
    let baseline = db.list_findings_for_scan(baseline_scan_id)?;
    let current = db.list_findings_for_scan(current_scan_id)?;
    let mut diff = diff_finding_lists(baseline_scan_id, current_scan_id, &baseline, &current);

    let baseline_assets = db.list_assets_for_scan(baseline_scan_id)?;
    let current_assets = db.list_assets_for_scan(current_scan_id)?;
    let model_drift = detect_model_weight_drift(
        current_scan_id,
        &baseline_assets,
        &current_assets,
        &diff.new_findings,
    );
    diff.new_findings.extend(model_drift);

    Ok(diff)
}

fn extract_model_sha256(asset: &AssetRecord) -> Option<String> {
    let raw = asset.metadata_json.as_deref()?;
    if let Ok(parsed) = serde_json::from_str::<ModelScanResult>(raw) {
        if let Some(sha) = parsed.sha256 {
            return Some(sha.to_ascii_lowercase());
        }
    }
    serde_json::from_str::<serde_json::Value>(raw)
        .ok()
        .and_then(|v| v.get("sha256").and_then(|s| s.as_str()).map(|s| s.to_ascii_lowercase()))
}

/// Detect unregistered or registered `MODEL_FILE` assets whose SHA-256 changed between two scans.
pub fn detect_model_weight_drift(
    current_scan_id: &str,
    baseline_assets: &[AssetRecord],
    current_assets: &[AssetRecord],
    existing_new_findings: &[FindingRecord],
) -> Vec<FindingRecord> {
    let mut base_hashes: HashMap<(&str, &str), String> = HashMap::new();
    for asset in baseline_assets {
        if asset.asset_type == "MODEL_FILE" {
            if let (Some(loc), Some(sha)) = (asset.location.as_deref(), extract_model_sha256(asset)) {
                base_hashes.insert((asset.name.as_str(), loc), sha);
            }
        }
    }

    let mut drift_findings = Vec::new();
    for asset in current_assets {
        if asset.asset_type != "MODEL_FILE" {
            continue;
        }
        let (Some(loc), Some(cur_sha)) = (asset.location.as_deref(), extract_model_sha256(asset)) else {
            continue;
        };
        let Some(base_sha) = base_hashes.get(&(asset.name.as_str(), loc)) else {
            continue;
        };
        if base_sha != &cur_sha {
            let fp = compute_fingerprint("AI-MOD-003", &format!("drift:{}", asset.name), loc);
            let already_present = existing_new_findings
                .iter()
                .any(|f| f.fingerprint == fp || (f.rule_id == "AI-MOD-003" && f.evidence_json.contains(loc)));
            if already_present {
                continue;
            }
            let evidence = serde_json::json!({
                "file_name": asset.name,
                "path": loc,
                "baseline_sha256": base_sha,
                "current_sha256": cur_sha,
                "drift_type": "POST_DEPLOYMENT_WEIGHT_MODIFICATION",
            });
            drift_findings.push(FindingRecord {
                finding_id: new_uuid_v7(),
                scan_id: current_scan_id.to_string(),
                asset_id: Some(asset.asset_id.clone()),
                fingerprint: fp,
                rule_id: "AI-MOD-003".to_string(),
                category: "AI_AGENT".to_string(),
                title: format!(
                    "Model Checkpoint Hash Mismatch — Post-Deployment Weight Drift: {}",
                    asset.name
                ),
                severity: "CRITICAL".to_string(),
                cvss_score: Some(9.6),
                epss_score: Some(0.55),
                is_kev: false,
                evidence_json: evidence.to_string(),
                compliance_tags: vec![
                    "OWASP-ASI04".to_string(),
                    "MITRE-ATLAS-AML.T0010".to_string(),
                ],
                remediation_cmd: Some(
                    "Quarantine modified model weights immediately and compare against your known-good baseline checkpoint.".to_string(),
                ),
                ai_explanation: None,
            });
        }
    }
    drift_findings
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

    #[test]
    fn test_model_sha256_drift_between_scans_flags_critical_aimod003() {
        let mut db = DatabaseManager::open_in_memory().expect("db");
        let s1 = crate::db::ScanRecord {
            scan_id: "scan-m1".to_string(),
            started_at: 1000,
            completed_at: Some(1005),
            status: "COMPLETED".to_string(),
            host_os: "windows".to_string(),
            os_version: "11".to_string(),
            kernel_version: "26200".to_string(),
            overall_score: Some(100),
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            report_sha256: None,
        };
        let mut s2 = s1.clone();
        s2.scan_id = "scan-m2".to_string();
        s2.started_at = 2000;
        db.insert_scan(&s1).expect("s1");
        db.insert_scan(&s2).expect("s2");

        let meta1 = serde_json::json!({
            "file_name": "custom-local.safetensors",
            "sha256": "aaaa1111"
        })
        .to_string();
        let meta2 = serde_json::json!({
            "file_name": "custom-local.safetensors",
            "sha256": "bbbb2222"
        })
        .to_string();

        db.insert_assets(&[AssetRecord {
            asset_id: "a1".to_string(),
            scan_id: "scan-m1".to_string(),
            asset_type: "MODEL_FILE".to_string(),
            name: "custom-local.safetensors".to_string(),
            version: None,
            purl: None,
            location: Some("C:\\models\\custom-local.safetensors".to_string()),
            metadata_json: Some(meta1),
        }])
        .expect("insert a1");
        db.insert_assets(&[AssetRecord {
            asset_id: "a2".to_string(),
            scan_id: "scan-m2".to_string(),
            asset_type: "MODEL_FILE".to_string(),
            name: "custom-local.safetensors".to_string(),
            version: None,
            purl: None,
            location: Some("C:\\models\\custom-local.safetensors".to_string()),
            metadata_json: Some(meta2),
        }])
        .expect("insert a2");

        let diff = compute_scan_diff(&db, "scan-m1", "scan-m2").expect("diff");
        let drift_finding = diff
            .new_findings
            .iter()
            .find(|f| f.rule_id == "AI-MOD-003")
            .expect("Expected AI-MOD-003 drift finding on weight hash mutation");
        assert_eq!(drift_finding.severity, "CRITICAL");
    }
}
