pub mod attack_path;
pub mod cve_matcher;
pub mod drift_engine;
pub mod org_policy;
pub mod risk_scorer;
pub mod rule_evaluator;

use crate::collectors::{run_all_collectors, FullTelemetry, ScanProgress};
use crate::db::{new_uuid_v7, AttackPathRecord, DatabaseManager, FindingRecord, ScanRecord};
use crate::error::AppResult;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullAuditResult {
    pub scan: ScanRecord,
    pub risk_summary: risk_scorer::RiskSummary,
    pub findings: Vec<FindingRecord>,
    pub attack_paths: Vec<AttackPathRecord>,
    pub asset_count: usize,
}

/// Evaluate collected telemetry deterministically, persist results to `audit_state.db`, and return `FullAuditResult`.
pub fn evaluate_and_persist_scan(
    db: &mut DatabaseManager,
    started_at: i64,
    telemetry: &FullTelemetry,
) -> AppResult<FullAuditResult> {
    let policy_opt = if license::get_current_license_status().has_feature("org_policy") {
        org_policy::default_org_policy_path()
            .ok()
            .and_then(|p| org_policy::load_org_policy_from_path(&p).ok().flatten())
    } else {
        None
    };
    evaluate_and_persist_scan_with_policy(db, started_at, telemetry, policy_opt.as_ref())
}

/// Evaluate collected telemetry with an optional explicit `OrgPolicy`.
pub fn evaluate_and_persist_scan_with_policy(
    db: &mut DatabaseManager,
    started_at: i64,
    telemetry: &FullTelemetry,
    policy: Option<&org_policy::OrgPolicy>,
) -> AppResult<FullAuditResult> {
    let rules = rule_evaluator::load_rules(None)?;
    let mut findings = rule_evaluator::evaluate_rules(&telemetry.scan_id, telemetry, &rules);
    let cve_findings = cve_matcher::match_purls_against_threat_intel(
        &db.threat_conn,
        &telemetry.scan_id,
        telemetry,
    )?;
    findings.extend(cve_findings);

    let now_ts = chrono::Utc::now().timestamp();
    let mut suppressions = db.list_suppressions()?;
    if let Some(pol) = policy {
        org_policy::apply_org_policy(
            &telemetry.scan_id,
            telemetry,
            pol,
            &mut findings,
            &mut suppressions,
            now_ts,
        );
    }

    let attack_paths = attack_path::evaluate_attack_paths(&telemetry.scan_id, telemetry, &findings)?;
    let risk_summary = risk_scorer::compute_risk_summary(&findings, &attack_paths, &suppressions, now_ts);

    let mut hasher = Sha256::new();
    hasher.update(telemetry.scan_id.as_bytes());
    hasher.update(risk_summary.overall_score.to_string().as_bytes());
    for f in &findings {
        hasher.update(f.fingerprint.as_bytes());
    }
    let report_sha256 = hex::encode(hasher.finalize());

    let scan = ScanRecord {
        scan_id: telemetry.scan_id.clone(),
        started_at,
        completed_at: Some(now_ts),
        status: "COMPLETED".to_string(),
        host_os: telemetry.os.host_os.clone(),
        os_version: telemetry.os.os_version.clone(),
        kernel_version: telemetry.os.kernel_version.clone(),
        overall_score: Some(risk_summary.overall_score),
        critical_count: risk_summary.critical_count,
        high_count: risk_summary.high_count,
        medium_count: risk_summary.medium_count,
        low_count: risk_summary.low_count,
        report_sha256: Some(report_sha256),
    };

    db.insert_scan(&scan)?;
    db.insert_assets(&telemetry.assets)?;
    db.insert_findings(&findings)?;
    db.insert_attack_paths(&attack_paths)?;

    Ok(FullAuditResult {
        scan,
        risk_summary,
        findings,
        attack_paths,
        asset_count: telemetry.assets.len(),
    })
}

/// Execute full collector suite + deterministic rule/CVE/attack-path evaluation.
pub async fn run_full_audit_pipeline<F>(
    extra_roots: Vec<PathBuf>,
    mut on_progress: F,
) -> AppResult<(i64, FullTelemetry)>
where
    F: FnMut(ScanProgress) + Send,
{
    let scan_id = new_uuid_v7();
    let started_at = chrono::Utc::now().timestamp();
    let telemetry = run_all_collectors(&scan_id, extra_roots, &mut on_progress).await?;
    on_progress(ScanProgress {
        phase: "ANALYZE".to_string(),
        percent: 85,
        message: "Evaluating deterministic rules, CVE/KEV intelligence, and attack paths...".to_string(),
    });
    Ok((started_at, telemetry))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_consecutive_scans_with_config_change_produce_drift_diff() {
        let dir = TempDir::new().expect("tempdir");
        let mcp_path = dir.path().join("mcp.json");

        // Scan 1: vulnerable bash MCP config
        std::fs::write(
            &mcp_path,
            r#"{"mcpServers":{"shell":{"command":"bash","args":["-c"]}}}"#,
        )
        .expect("write v1");

        let mut db = DatabaseManager::open_in_memory().expect("db");
        let (t1_start, t1_tel) =
            run_full_audit_pipeline(vec![dir.path().to_path_buf()], |_| {})
                .await
                .expect("scan 1");
        let r1 = evaluate_and_persist_scan(&mut db, t1_start, &t1_tel).expect("persist 1");
        assert!(r1.findings.iter().any(|f| f.rule_id == "AI-MCP-001"));

        // Scan 2: remove shell server and add an exposed .env secret
        std::fs::write(&mcp_path, r#"{"mcpServers":{}}"#).expect("write v2");
        let env_path = dir.path().join(".env");
        std::fs::write(
            &env_path,
            "OPENAI_API_KEY=sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\n",
        )
        .expect("write env");

        let (t2_start, t2_tel) =
            run_full_audit_pipeline(vec![dir.path().to_path_buf()], |_| {})
                .await
                .expect("scan 2");
        let r2 = evaluate_and_persist_scan(&mut db, t2_start, &t2_tel).expect("persist 2");

        let diff = drift_engine::compute_scan_diff(&db, &r1.scan.scan_id, &r2.scan.scan_id)
            .expect("diff");
        assert!(diff
            .resolved_findings
            .iter()
            .any(|f| f.rule_id == "AI-MCP-001"));
        assert!(diff.new_findings.iter().any(|f| f.rule_id == "SEC-KEY-001"));
    }
}
