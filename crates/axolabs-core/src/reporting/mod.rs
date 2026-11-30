pub mod pdf_html;
pub mod preflight_lazarus;
pub mod sarif_json;
pub mod sbom;

use crate::ai::redactor::RedactionContext;
use crate::db::{DatabaseManager, FindingRecord};
use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    Html,
    Sarif,
    Json,
    Cyclonedx,
    Aibom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedReport {
    pub format: ReportFormat,
    pub content: String,
    pub sha256: String,
    pub sanitized: bool,
    pub suggested_filename: String,
}

pub fn compute_sha256(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hex::encode(hasher.finalize())
}

fn severity_rank(sev: &str) -> u8 {
    match sev.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

/// Filter findings at or above an optional minimum severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
pub fn filter_findings_by_min_severity(
    findings: &[FindingRecord],
    min_severity: Option<&str>,
) -> Vec<FindingRecord> {
    let Some(min_sev) = min_severity.map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("ALL")) else {
        return findings.to_vec();
    };
    let threshold = severity_rank(min_sev);
    findings
        .iter()
        .filter(|f| severity_rank(&f.severity) >= threshold)
        .cloned()
        .collect()
}

pub fn export_scan_report(
    db: &DatabaseManager,
    scan_id: &str,
    format: ReportFormat,
    sanitize: bool,
    min_severity: Option<&str>,
    ctx: &RedactionContext,
) -> AppResult<ExportedReport> {
    let mut scan = db
        .list_scans()?
        .into_iter()
        .find(|s| s.scan_id == scan_id)
        .ok_or_else(|| AppError::NotFound(format!("Scan {scan_id} not found")))?;
    let all_findings = db.list_findings_for_scan(scan_id)?;
    let findings = filter_findings_by_min_severity(&all_findings, min_severity);

    if min_severity
        .map(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("ALL"))
        .unwrap_or(false)
    {
        scan.critical_count = findings.iter().filter(|f| f.severity == "CRITICAL").count() as i64;
        scan.high_count = findings.iter().filter(|f| f.severity == "HIGH").count() as i64;
        scan.medium_count = findings.iter().filter(|f| f.severity == "MEDIUM").count() as i64;
        scan.low_count = findings.iter().filter(|f| f.severity == "LOW").count() as i64;
    }

    let attack_paths = db.list_attack_paths_for_scan(scan_id)?;
    let assets = db.list_assets_for_scan(scan_id)?;

    let short_id: String = scan_id.chars().take(8).collect();
    let suffix = if sanitize { "_sanitized" } else { "" };

    let (content, sha256, ext) = match format {
        ReportFormat::Html => {
            let (html, sha) = pdf_html::generate_html_report(
                &scan,
                &findings,
                &attack_paths,
                &assets,
                sanitize,
                ctx,
            );
            (html, sha, "html")
        }
        ReportFormat::Sarif => {
            let (sarif, sha) = sarif_json::generate_sarif_2_1_0(&findings, sanitize, ctx)?;
            (sarif, sha, "sarif.json")
        }
        ReportFormat::Json => {
            let (json, sha) =
                sarif_json::generate_json_report(&scan, &findings, &attack_paths, sanitize, ctx)?;
            (json, sha, "json")
        }
        ReportFormat::Cyclonedx => {
            let (bom, sha) = sbom::generate_cyclonedx_sbom(&scan, &assets)?;
            (bom, sha, "cdx.json")
        }
        ReportFormat::Aibom => {
            let (bom, sha) = sbom::generate_cyclonedx_aibom(&scan, &assets, sanitize, ctx)?;
            (bom, sha, "aibom.cdx.json")
        }
    };

    Ok(ExportedReport {
        format,
        content,
        sha256,
        sanitized: sanitize,
        suggested_filename: format!("axolabs_security_audit_{short_id}{suffix}.{ext}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{AssetRecord, AttackPathRecord, FindingRecord, ScanRecord};

    fn fixture_db() -> (DatabaseManager, String, RedactionContext) {
        let mut db = DatabaseManager::open_in_memory().expect("db");
        let scan_id = "01930000-0000-7000-8000-000000000001".to_string();
        db.insert_scan(&ScanRecord {
            scan_id: scan_id.clone(),
            started_at: 1732920000,
            completed_at: Some(1732920010),
            status: "COMPLETED".to_string(),
            host_os: "windows".to_string(),
            os_version: "11".to_string(),
            kernel_version: "10.0.26100".to_string(),
            overall_score: Some(65),
            critical_count: 1,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            report_sha256: Some("abc".to_string()),
        })
        .expect("insert scan");

        db.insert_assets(&[AssetRecord {
            asset_id: "a1".to_string(),
            scan_id: scan_id.clone(),
            asset_type: "PACKAGE".to_string(),
            name: "langchain".to_string(),
            version: Some("0.1.10".to_string()),
            purl: Some("pkg:pypi/langchain@0.1.10".to_string()),
            location: Some("C:\\Users\\alice_sec\\proj\\requirements.txt".to_string()),
            metadata_json: None,
        }])
        .expect("insert assets");

        db.insert_findings(&[FindingRecord {
            finding_id: "f1".to_string(),
            scan_id: scan_id.clone(),
            asset_id: Some("a1".to_string()),
            fingerprint: "fp-1".to_string(),
            rule_id: "SEC-KEY-001".to_string(),
            category: "SECRETS".to_string(),
            title: "Exposed key for alice_sec on ws-99".to_string(),
            severity: "CRITICAL".to_string(),
            cvss_score: Some(9.0),
            epss_score: Some(0.5),
            is_kev: false,
            evidence_json: r#"{"path":"C:\\Users\\alice_sec\\.env","ip":"192.168.1.50"}"#.to_string(),
            compliance_tags: vec!["OWASP-LLM02".to_string()],
            remediation_cmd: Some("Revoke key".to_string()),
            ai_explanation: None,
        }])
        .expect("insert findings");

        db.insert_attack_paths(&[AttackPathRecord {
            path_id: "p1".to_string(),
            scan_id: scan_id.clone(),
            title: "[AP-001] RCE".to_string(),
            combined_severity: "CRITICAL".to_string(),
            linked_finding_ids: vec!["f1".to_string()],
            narrative: "Narrative mentioning alice_sec".to_string(),
        }])
        .expect("insert paths");

        let ctx = RedactionContext {
            username: "alice_sec".to_string(),
            hostname: "ws-99".to_string(),
            home_dir: "C:\\Users\\alice_sec".to_string(),
            extra_secrets: vec![],
        };
        (db, scan_id, ctx)
    }

    #[test]
    fn test_html_report_sanitize_toggle_zero_leak_and_sha256() {
        let (db, scan_id, ctx) = fixture_db();
        let sanitized =
            export_scan_report(&db, &scan_id, ReportFormat::Html, true, None, &ctx).expect("html");
        assert!(sanitized
            .suggested_filename
            .starts_with("axolabs_security_audit_"));
        assert!(sanitized
            .content
            .contains("AxoLabs AI Security Studio — Security Audit Report"));
        assert!(!sanitized.content.contains("alice_sec"));
        assert!(!sanitized.content.contains("192.168.1.50"));
        assert!(sanitized.content.contains("[USER_1]"));
        assert!(sanitized.content.contains("Report Content SHA-256:"));
        assert!(sanitized.content.contains("Scan Date:"));
        assert!(sanitized.content.contains("Windows 11 (Build 10.0.26100)"));
        assert!(sanitized.content.contains("Scan Coverage &amp; Asset Inventory"));
        assert!(sanitized.content.contains("Installed Packages Scanned"));
        assert!(sanitized.content.contains("AI Executive Summary"));
        // Verify pretty-printed JSON inside <pre> evidence block (HTML-escaped quotes)
        assert!(sanitized.content.contains("\n  &quot;ip&quot;: "));
        assert_eq!(compute_sha256(&sanitized.content), sanitized.sha256);
        assert_eq!(sanitized.sha256.len(), 64);
    }

    #[test]
    fn test_sarif_2_1_0_schema_compliance() {
        let (db, scan_id, ctx) = fixture_db();
        let exported =
            export_scan_report(&db, &scan_id, ReportFormat::Sarif, true, None, &ctx).expect("sarif");
        assert!(exported
            .suggested_filename
            .starts_with("axolabs_security_audit_"));
        let val: serde_json::Value = serde_json::from_str(&exported.content).expect("json");
        assert_eq!(val["version"], "2.1.0");
        assert_eq!(
            val["runs"][0]["tool"]["driver"]["name"],
            "AxoLabs AI Security Studio"
        );
        assert_eq!(val["runs"][0]["results"][0]["ruleId"], "SEC-KEY-001");
        assert_eq!(val["runs"][0]["results"][0]["level"], "error");
        assert!(!exported.content.contains("alice_sec"));
    }

    #[test]
    fn test_cyclonedx_sbom_contains_purl_components() {
        let (db, scan_id, ctx) = fixture_db();
        let exported = export_scan_report(&db, &scan_id, ReportFormat::Cyclonedx, false, None, &ctx)
            .expect("cdx");
        let val: serde_json::Value = serde_json::from_str(&exported.content).expect("json");
        assert_eq!(val["bomFormat"], "CycloneDX");
        assert_eq!(val["specVersion"], "1.5");
        assert_eq!(
            val["components"][0]["purl"],
            "pkg:pypi/langchain@0.1.10"
        );
    }

    #[test]
    fn test_severity_filtered_report_generation() {
        let (mut db, scan_id, ctx) = fixture_db();
        db.insert_findings(&[
            FindingRecord {
                finding_id: "f-med".to_string(),
                scan_id: scan_id.clone(),
                asset_id: None,
                fingerprint: "fp-med".to_string(),
                rule_id: "OS-EXT-001".to_string(),
                category: "SOFTWARE".to_string(),
                title: "Medium browser ext".to_string(),
                severity: "MEDIUM".to_string(),
                cvss_score: Some(5.0),
                epss_score: Some(0.1),
                is_kev: false,
                evidence_json: "{}".to_string(),
                compliance_tags: vec![],
                remediation_cmd: None,
                ai_explanation: None,
            },
            FindingRecord {
                finding_id: "f-low".to_string(),
                scan_id: scan_id.clone(),
                asset_id: None,
                fingerprint: "fp-low".to_string(),
                rule_id: "INFO-001".to_string(),
                category: "OS".to_string(),
                title: "Low hygiene notice".to_string(),
                severity: "LOW".to_string(),
                cvss_score: Some(2.0),
                epss_score: Some(0.01),
                is_kev: false,
                evidence_json: "{}".to_string(),
                compliance_tags: vec![],
                remediation_cmd: None,
                ai_explanation: None,
            },
        ])
        .expect("insert extra findings");

        let high_plus = export_scan_report(&db, &scan_id, ReportFormat::Json, false, Some("HIGH"), &ctx)
            .expect("high+");
        let parsed: serde_json::Value = serde_json::from_str(&high_plus.content).expect("json");
        assert_eq!(parsed["findings"].as_array().expect("arr").len(), 1);
        assert_eq!(parsed["findings"][0]["rule_id"], "SEC-KEY-001");

        let med_plus = export_scan_report(&db, &scan_id, ReportFormat::Html, false, Some("MEDIUM"), &ctx)
            .expect("med+");
        assert!(med_plus.content.contains("Medium browser ext"));
        assert!(!med_plus.content.contains("Low hygiene notice"));
    }

    #[test]
    fn test_cyclonedx_1_6_aibom_models_sdks_and_endpoints() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let model_file = dir.path().join("qwen_model.gguf");
        std::fs::write(&model_file, b"GGUF\x03\x00\x00\x00mock-weights").expect("write model");
        let model_res = crate::collectors::model_scanner::inspect_model_file(&model_file)
            .expect("inspect model");
        let expected_sha = model_res.sha256.clone().expect("sha256");

        let mut db = DatabaseManager::open_in_memory().expect("db");
        let scan_id = "01930000-0000-7000-8000-000000000099".to_string();
        db.insert_scan(&ScanRecord {
            scan_id: scan_id.clone(),
            started_at: 1764480000,
            completed_at: Some(1764480005),
            status: "COMPLETED".to_string(),
            host_os: "windows".to_string(),
            os_version: "11 (26200)".to_string(),
            kernel_version: "26200".to_string(),
            overall_score: Some(92),
            critical_count: 0,
            high_count: 0,
            medium_count: 1,
            low_count: 0,
            report_sha256: None,
        })
        .expect("insert scan");

        db.insert_assets(&[
            AssetRecord {
                asset_id: "m1".to_string(),
                scan_id: scan_id.clone(),
                asset_type: "MODEL_FILE".to_string(),
                name: "qwen_model.gguf".to_string(),
                version: None,
                purl: None,
                location: Some(model_file.to_string_lossy().into_owned()),
                metadata_json: serde_json::to_string(&model_res).ok(),
            },
            AssetRecord {
                asset_id: "sdk1".to_string(),
                scan_id: scan_id.clone(),
                asset_type: "AI_AGENT".to_string(),
                name: "openai".to_string(),
                version: Some("1.58.0".to_string()),
                purl: Some("pkg:pypi/openai@1.58.0".to_string()),
                location: Some("C:\\Users\\alice_sec\\proj\\requirements.txt".to_string()),
                metadata_json: None,
            },
            AssetRecord {
                asset_id: "mcp1".to_string(),
                scan_id: scan_id.clone(),
                asset_type: "MCP_SERVER".to_string(),
                name: "remote-mcp".to_string(),
                version: None,
                purl: None,
                location: Some("C:\\Users\\alice_sec\\.cursor\\mcp.json".to_string()),
                metadata_json: Some(r#"{"url":"https://api.githubcopilot.com/mcp"}"#.to_string()),
            },
        ])
        .expect("insert assets");

        let ctx = RedactionContext {
            username: "alice_sec".to_string(),
            hostname: "ws-99".to_string(),
            home_dir: "C:\\Users\\alice_sec".to_string(),
            extra_secrets: vec![],
        };

        let exported =
            export_scan_report(&db, &scan_id, ReportFormat::Aibom, true, None, &ctx).expect("aibom");
        assert!(exported.suggested_filename.ends_with(".aibom.cdx.json"));
        assert!(!exported.content.contains("alice_sec"));

        let val: serde_json::Value = serde_json::from_str(&exported.content).expect("json");
        assert_eq!(val["bomFormat"], "CycloneDX");
        assert_eq!(val["specVersion"], "1.6");
        let comps = val["components"].as_array().expect("components");
        assert_eq!(comps.len(), 3);
        let model_comp = comps
            .iter()
            .find(|c| c["type"] == "machine-learning-model")
            .expect("model");
        assert_eq!(model_comp["hashes"][0]["alg"], "SHA-256");
        assert_eq!(model_comp["hashes"][0]["content"], expected_sha);
        let sdk_comp = comps.iter().find(|c| c["name"] == "openai").expect("sdk");
        assert_eq!(sdk_comp["purl"], "pkg:pypi/openai@1.58.0");
    }
}
