use crate::collectors::FullTelemetry;
use crate::db::{new_uuid_v7, FindingRecord};
use crate::engine::rule_evaluator::compute_fingerprint;
use crate::error::AppResult;
use rusqlite::{params, Connection};
use semver::Version;

#[derive(Debug, Clone)]
pub struct MatchedCve {
    pub cve_id: String,
    pub ecosystem: String,
    pub package_name: String,
    pub installed_version: String,
    pub cvss_v4_score: f64,
    pub epss_score: f64,
    pub is_kev: bool,
    pub summary: String,
}

/// Parse a PURL (`pkg:<ecosystem>/<name>@<version>`) into `(ecosystem, name, version)`.
pub fn parse_purl(purl: &str) -> Option<(String, String, String)> {
    let body = purl.strip_prefix("pkg:")?;
    let (eco, rest) = body.split_once('/')?;
    let (name, ver) = rest.split_once('@')?;
    Some((
        eco.to_ascii_lowercase(),
        name.to_ascii_lowercase(),
        ver.to_string(),
    ))
}

/// Parse version strings leniently into `semver::Version` (e.g. `0.1` -> `0.1.0`, `1.2.3-rc1` -> `1.2.3-rc1`).
pub fn parse_lenient_semver(raw: &str) -> Option<Version> {
    let cleaned = raw
        .trim()
        .trim_start_matches('v')
        .split('+')
        .next()
        .unwrap_or("")
        .trim();
    if let Ok(v) = Version::parse(cleaned) {
        return Some(v);
    }
    let parts: Vec<&str> = cleaned.split('.').collect();
    if parts.len() == 2 {
        let padded = format!("{}.{}.0", parts[0], parts[1]);
        if let Ok(v) = Version::parse(&padded) {
            return Some(v);
        }
    }
    None
}

pub fn version_in_affected_range(
    installed: &str,
    v_start: Option<&str>,
    v_end_excl: Option<&str>,
) -> bool {
    let Some(inst) = parse_lenient_semver(installed) else {
        return false;
    };
    if let Some(start) = v_start.and_then(parse_lenient_semver) {
        if inst < start {
            return false;
        }
    }
    if let Some(end_excl) = v_end_excl.and_then(parse_lenient_semver) {
        if inst >= end_excl {
            return false;
        }
    }
    true
}

/// Match discovered packages and Shadow AI libraries against `threat_intel.db`.
pub fn match_purls_against_threat_intel(
    threat_conn: &Connection,
    scan_id: &str,
    telemetry: &FullTelemetry,
) -> AppResult<Vec<FindingRecord>> {
    let mut stmt = threat_conn.prepare(
        "SELECT c.cve_id, c.cvss_v4_score, c.epss_score, c.is_kev, c.summary,
                a.ecosystem, a.package_name, a.version_start, a.version_end_excl
         FROM affected_packages a
         JOIN cve_records c ON c.cve_id = a.cve_id
         WHERE LOWER(a.package_name) = ?1",
    )?;

    let mut findings = Vec::new();
    let mut seen_fingerprints = std::collections::HashSet::new();

    for asset in &telemetry.assets {
        let Some(ref purl) = asset.purl else {
            continue;
        };
        let Some((eco, pkg_name, ver)) = parse_purl(purl) else {
            continue;
        };

        let rows = stmt.query_map(params![pkg_name], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<f64>>(1)?,
                row.get::<_, Option<f64>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
            ))
        })?;

        for row in rows {
            let (cve_id, cvss_opt, epss_opt, is_kev_i, summary_opt, row_eco, row_pkg, v_start, v_end) =
                row?;
            if row_eco != "generic" && row_eco.to_ascii_lowercase() != eco {
                continue;
            }
            if !version_in_affected_range(&ver, v_start.as_deref(), v_end.as_deref()) {
                continue;
            }

            let cvss = cvss_opt.unwrap_or(7.5);
            let epss = epss_opt.unwrap_or(0.1);
            let is_kev = is_kev_i != 0;
            let severity = if is_kev || cvss >= 9.0 {
                "CRITICAL"
            } else if cvss >= 7.0 {
                "HIGH"
            } else if cvss >= 4.0 {
                "MEDIUM"
            } else {
                "LOW"
            }
            .to_string();

            let mut compliance = vec![
                "OWASP-ASI04".to_string(),
                "OWASP-LLM03".to_string(),
                "OWASP-MCP04".to_string(),
            ];
            if is_kev {
                compliance.push("CISA-KEV".to_string());
            }

            let evidence = serde_json::json!({
                "cve_id": cve_id,
                "purl": purl,
                "ecosystem": eco,
                "package_name": row_pkg,
                "installed_version": ver,
                "version_end_excl": v_end,
                "is_kev": is_kev,
                "summary": summary_opt,
            });

            let fix_hint = v_end
                .as_ref()
                .map(|v| format!("Upgrade {pkg_name} to version >= {v} (remediates {cve_id})."));

            let fingerprint =
                compute_fingerprint(&cve_id, purl, asset.location.as_deref().unwrap_or(""));
            if !seen_fingerprints.insert(fingerprint.clone()) {
                continue;
            }

            findings.push(FindingRecord {
                finding_id: new_uuid_v7(),
                scan_id: scan_id.to_string(),
                asset_id: Some(asset.asset_id.clone()),
                fingerprint,
                rule_id: cve_id.clone(),
                category: "SOFTWARE".to_string(),
                title: format!(
                    "{}: Vulnerable {} {} ({})",
                    cve_id,
                    pkg_name,
                    ver,
                    if is_kev { "CISA KEV" } else { "CVE" }
                ),
                severity,
                cvss_score: Some(cvss),
                epss_score: Some(epss),
                is_kev,
                evidence_json: evidence.to_string(),
                compliance_tags: compliance,
                remediation_cmd: fix_hint,
                ai_explanation: summary_opt,
            });
        }
    }

    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::ai_collector::AiDiscoveryTelemetry;
    use crate::collectors::os_collector::{EncryptionStatus, FirewallStatus, OsTelemetry};
    use crate::db::{AssetRecord, DatabaseManager};

    #[test]
    fn test_cve_kev_matching_against_threat_intel_db() {
        let db = DatabaseManager::open_in_memory().expect("db");
        let telemetry = FullTelemetry {
            scan_id: "s1".to_string(),
            os: OsTelemetry {
                host_os: "linux".to_string(),
                os_name: "Ubuntu".to_string(),
                os_version: "24.04".to_string(),
                kernel_version: "6.8".to_string(),
                hostname: "host".to_string(),
                current_user: "alice".to_string(),
                home_dir: "/home/alice".to_string(),
                local_users: vec![],
                admin_users: vec![],
                disk_encryption: EncryptionStatus::Enabled,
                disk_encryption_detail: "".to_string(),
                firewall_status: FirewallStatus::Enabled,
                firewall_detail: "".to_string(),
                sudoers_nopasswd_entries: vec![],
            },
            sockets: vec![],
            packages: vec![],
            browser_extensions: vec![],
            ai: AiDiscoveryTelemetry {
                mcp_servers: vec![],
                ai_endpoints: vec![],
                shadow_ai_packages: vec![],
                agent_configs: vec![],
            },
            models: vec![],
            secrets: vec![],
            assets: vec![
                AssetRecord {
                    asset_id: "a1".to_string(),
                    scan_id: "s1".to_string(),
                    asset_type: "PACKAGE".to_string(),
                    name: "langchain".to_string(),
                    version: Some("0.1.10".to_string()),
                    purl: Some("pkg:pypi/langchain@0.1.10".to_string()),
                    location: Some("/app/requirements.txt".to_string()),
                    metadata_json: None,
                },
                AssetRecord {
                    asset_id: "a2".to_string(),
                    scan_id: "s1".to_string(),
                    asset_type: "PACKAGE".to_string(),
                    name: "mcp-remote".to_string(),
                    version: Some("0.1.15".to_string()),
                    purl: Some("pkg:npm/mcp-remote@0.1.15".to_string()),
                    location: Some("/app/package-lock.json".to_string()),
                    metadata_json: None,
                },
            ],
        };

        let matches =
            match_purls_against_threat_intel(&db.threat_conn, "s1", &telemetry).expect("match");
        assert_eq!(matches.len(), 2);
        assert!(matches.iter().any(|f| f.rule_id == "CVE-2024-28088"));
        let kev = matches.iter().find(|f| f.rule_id == "CVE-2025-6514").expect("kev");
        assert!(kev.is_kev);
        assert_eq!(kev.severity, "CRITICAL");
        assert!(kev.compliance_tags.contains(&"OWASP-MCP04".to_string()));
    }

    #[test]
    fn test_frontier_sdk_cve_matching_and_deduplication() {
        let db = DatabaseManager::open_in_memory().expect("db");
        let assets = vec![
            ("openai", "1.50.0", "pypi", "requirements.txt"),
            ("openai", "1.50.0", "pypi", "requirements.txt"),
            ("anthropic", "0.35.0", "pypi", "requirements.txt"),
            ("google-genai", "0.2.0", "pypi", "requirements.txt"),
            ("langgraph", "0.2.40", "pypi", "requirements.txt"),
            ("crewai", "0.70.0", "pypi", "requirements.txt"),
            ("autogen", "0.2.30", "pypi", "requirements.txt"),
            ("pydantic-ai", "0.0.14", "pypi", "requirements.txt"),
        ]
        .into_iter()
        .enumerate()
        .map(|(idx, (name, ver, eco, loc))| AssetRecord {
            asset_id: format!("f-{idx}"),
            scan_id: "s-frontier".to_string(),
            asset_type: if idx == 1 { "AI_AGENT" } else { "PACKAGE" }.to_string(),
            name: name.to_string(),
            version: Some(ver.to_string()),
            purl: Some(format!("pkg:{eco}/{name}@{ver}")),
            location: Some(loc.to_string()),
            metadata_json: None,
        })
        .collect();

        let telemetry = FullTelemetry {
            scan_id: "s-frontier".to_string(),
            os: OsTelemetry {
                host_os: "windows".to_string(),
                os_name: "Windows".to_string(),
                os_version: "11".to_string(),
                kernel_version: "10".to_string(),
                hostname: "ws".to_string(),
                current_user: "bob".to_string(),
                home_dir: "C:\\Users\\bob".to_string(),
                local_users: vec![],
                admin_users: vec![],
                disk_encryption: EncryptionStatus::Enabled,
                disk_encryption_detail: "".to_string(),
                firewall_status: FirewallStatus::Enabled,
                firewall_detail: "".to_string(),
                sudoers_nopasswd_entries: vec![],
            },
            sockets: vec![],
            packages: vec![],
            browser_extensions: vec![],
            ai: AiDiscoveryTelemetry {
                mcp_servers: vec![],
                ai_endpoints: vec![],
                shadow_ai_packages: vec![],
                agent_configs: vec![],
            },
            models: vec![],
            secrets: vec![],
            assets,
        };

        let matches =
            match_purls_against_threat_intel(&db.threat_conn, "s-frontier", &telemetry)
                .expect("frontier matches");
        assert_eq!(matches.len(), 7, "Duplicate openai asset should be deduplicated cleanly");
    }
}
