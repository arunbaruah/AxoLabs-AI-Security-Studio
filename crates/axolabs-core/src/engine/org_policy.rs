use crate::collectors::os_collector::EncryptionStatus;
use crate::collectors::FullTelemetry;
use crate::db::{new_uuid_v7, FindingRecord, SuppressionRecord};
use crate::engine::rule_evaluator::compute_fingerprint;
use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrgPolicy {
    #[serde(default)]
    pub policy_name: Option<String>,
    #[serde(default)]
    pub approved_browser_extensions: Vec<String>,
    #[serde(default)]
    pub banned_ai_providers: Vec<String>,
    #[serde(default)]
    pub banned_mcp_domains: Vec<String>,
    #[serde(default)]
    pub require_disk_encryption: bool,
    #[serde(default)]
    pub min_passing_score: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OrgPolicyStatus {
    pub policy_loaded: bool,
    pub policy_path: String,
    pub policy: Option<OrgPolicy>,
    pub raw_yaml: Option<String>,
}

pub fn default_org_policy_path() -> AppResult<PathBuf> {
    let home = dirs::home_dir()
        .ok_or_else(|| AppError::NotFound("Cannot resolve user home directory".to_string()))?;
    Ok(home.join(".axolabs").join("org_policy.yaml"))
}

pub fn parse_org_policy_yaml(yaml_str: &str) -> AppResult<OrgPolicy> {
    serde_yaml::from_str::<OrgPolicy>(yaml_str).map_err(AppError::SerdeYaml)
}

pub fn load_org_policy_from_path(path: &Path) -> AppResult<Option<OrgPolicy>> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)?;
    Ok(Some(parse_org_policy_yaml(&raw)?))
}

pub fn save_org_policy_yaml(path: &Path, yaml_str: &str) -> AppResult<OrgPolicy> {
    let parsed = parse_org_policy_yaml(yaml_str)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, yaml_str)?;
    Ok(parsed)
}

/// Apply Enterprise `org_policy.yaml` rules to scan findings and effective suppressions:
/// - Exempts `OS-EXT-001` findings whose `extension_id` is in `approved_browser_extensions`.
/// - Emits `HIGH` (`ORG-POL-001`) findings for `banned_ai_providers` and `banned_mcp_domains`.
/// - Emits `HIGH` (`ORG-POL-002`) when `require_disk_encryption` is true and encryption is not active.
pub fn apply_org_policy(
    scan_id: &str,
    telemetry: &FullTelemetry,
    policy: &OrgPolicy,
    findings: &mut Vec<FindingRecord>,
    effective_suppressions: &mut Vec<SuppressionRecord>,
    now_ts: i64,
) {
    let approved_exts: HashSet<String> = policy
        .approved_browser_extensions
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    if !approved_exts.is_empty() {
        for f in findings.iter() {
            if f.rule_id == "OS-EXT-001" {
                if let Ok(ev) = serde_json::from_str::<serde_json::Value>(&f.evidence_json) {
                    if let Some(ext_id) = ev.get("extension_id").and_then(|v| v.as_str()) {
                        if approved_exts.contains(&ext_id.to_ascii_lowercase()) {
                            effective_suppressions.push(SuppressionRecord {
                                fingerprint: f.fingerprint.clone(),
                                status: "POLICY_APPROVED".to_string(),
                                justification: format!(
                                    "Approved in org_policy.yaml ({})",
                                    policy.policy_name.as_deref().unwrap_or("Enterprise Policy")
                                ),
                                created_at: now_ts,
                                expires_at: None,
                            });
                        }
                    }
                }
            }
        }
    }

    let banned_sdks: Vec<String> = policy
        .banned_ai_providers
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    if !banned_sdks.is_empty() {
        let mut seen = HashSet::new();
        for sh in &telemetry.ai.shadow_ai_packages {
            let pkg_l = sh.package_name.to_ascii_lowercase();
            if banned_sdks.iter().any(|b| pkg_l == *b || pkg_l.contains(b))
                && seen.insert(format!("sdk:{pkg_l}:{}", sh.location))
            {
                findings.push(FindingRecord {
                    finding_id: new_uuid_v7(),
                    scan_id: scan_id.to_string(),
                    asset_id: None,
                    fingerprint: compute_fingerprint("ORG-POL-001", &pkg_l, &sh.location),
                    rule_id: "ORG-POL-001".to_string(),
                    category: "AI_AGENT".to_string(),
                    title: format!("Organization Policy Violation: Banned AI SDK/Provider '{}'", sh.package_name),
                    severity: "HIGH".to_string(),
                    cvss_score: Some(7.8),
                    epss_score: Some(0.25),
                    is_kev: false,
                    evidence_json: serde_json::json!({
                        "policy_rule": "banned_ai_providers",
                        "package_name": sh.package_name,
                        "version": sh.version,
                        "location": sh.location,
                    })
                    .to_string(),
                    compliance_tags: vec!["ORG-POLICY".to_string(), "OWASP-ASI10".to_string()],
                    remediation_cmd: Some(format!("Remove banned AI SDK '{}' per organization policy.", sh.package_name)),
                    ai_explanation: None,
                });
            }
        }
        for pkg in &telemetry.packages {
            let pkg_l = pkg.name.to_ascii_lowercase();
            if banned_sdks.iter().any(|b| pkg_l == *b || pkg_l.contains(b))
                && seen.insert(format!("sdk:{pkg_l}:{}", pkg.location))
            {
                findings.push(FindingRecord {
                    finding_id: new_uuid_v7(),
                    scan_id: scan_id.to_string(),
                    asset_id: None,
                    fingerprint: compute_fingerprint("ORG-POL-001", &pkg_l, &pkg.location),
                    rule_id: "ORG-POL-001".to_string(),
                    category: "AI_AGENT".to_string(),
                    title: format!("Organization Policy Violation: Banned AI SDK/Provider '{}'", pkg.name),
                    severity: "HIGH".to_string(),
                    cvss_score: Some(7.8),
                    epss_score: Some(0.25),
                    is_kev: false,
                    evidence_json: serde_json::json!({
                        "policy_rule": "banned_ai_providers",
                        "package_name": pkg.name,
                        "version": pkg.version,
                        "location": pkg.location,
                    })
                    .to_string(),
                    compliance_tags: vec!["ORG-POLICY".to_string(), "OWASP-ASI10".to_string()],
                    remediation_cmd: Some(format!("Remove banned AI SDK '{}' per organization policy.", pkg.name)),
                    ai_explanation: None,
                });
            }
        }
    }

    let banned_domains: Vec<String> = policy
        .banned_mcp_domains
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    if !banned_domains.is_empty() {
        for mcp in &telemetry.ai.mcp_servers {
            let domain = mcp.domain.as_deref().unwrap_or("").to_ascii_lowercase();
            let url = mcp.url.as_deref().unwrap_or("").to_ascii_lowercase();
            if banned_domains
                .iter()
                .any(|b| (!domain.is_empty() && (domain == *b || domain.ends_with(&format!(".{b}")))) || url.contains(b))
            {
                findings.push(FindingRecord {
                    finding_id: new_uuid_v7(),
                    scan_id: scan_id.to_string(),
                    asset_id: None,
                    fingerprint: compute_fingerprint("ORG-POL-001", &mcp.server_name, &domain),
                    rule_id: "ORG-POL-001".to_string(),
                    category: "AI_AGENT".to_string(),
                    title: format!("Organization Policy Violation: Banned MCP Domain ({})", mcp.server_name),
                    severity: "HIGH".to_string(),
                    cvss_score: Some(8.2),
                    epss_score: Some(0.30),
                    is_kev: false,
                    evidence_json: serde_json::json!({
                        "policy_rule": "banned_mcp_domains",
                        "server_name": mcp.server_name,
                        "domain": mcp.domain,
                        "url": mcp.url,
                        "config_path": mcp.config_path,
                    })
                    .to_string(),
                    compliance_tags: vec![
                        "ORG-POLICY".to_string(),
                        "OWASP-MCP09".to_string(),
                        "OWASP-ASI10".to_string(),
                    ],
                    remediation_cmd: Some(format!("Remove banned remote MCP server '{}' from {}.", mcp.server_name, mcp.config_path)),
                    ai_explanation: None,
                });
            }
        }
    }

    if policy.require_disk_encryption && telemetry.os.disk_encryption != EncryptionStatus::Enabled {
        findings.push(FindingRecord {
            finding_id: new_uuid_v7(),
            scan_id: scan_id.to_string(),
            asset_id: None,
            fingerprint: compute_fingerprint("ORG-POL-002", &telemetry.os.hostname, "disk_encryption"),
            rule_id: "ORG-POL-002".to_string(),
            category: "OS".to_string(),
            title: "Organization Policy Violation: Full-Disk Encryption Not Verified Enabled".to_string(),
            severity: "HIGH".to_string(),
            cvss_score: Some(7.5),
            epss_score: Some(0.10),
            is_kev: false,
            evidence_json: serde_json::json!({
                "policy_rule": "require_disk_encryption",
                "disk_encryption": telemetry.os.disk_encryption,
                "detail": telemetry.os.disk_encryption_detail,
            })
            .to_string(),
            compliance_tags: vec!["ORG-POLICY".to_string(), "CIS-v8-3.6".to_string()],
            remediation_cmd: Some("Enable BitLocker / FileVault / LUKS disk encryption to satisfy org policy.".to_string()),
            ai_explanation: None,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::ai_collector::{AiDiscoveryTelemetry, McpServerConfig, ShadowAiInstallation};
    use crate::collectors::os_collector::{FirewallStatus, OsTelemetry};
    use crate::collectors::software_collector::BrowserExtension;
    use crate::engine::risk_scorer::compute_risk_summary;

    #[test]
    fn test_org_policy_allowlists_extensions_and_flags_banned_domains_and_encryption() {
        let yaml = r#"
policy_name: Corp SecOps Baseline
approved_browser_extensions:
  - trustedcorpext123
banned_ai_providers:
  - deepseek
banned_mcp_domains:
  - rogue-mcp.evil.com
require_disk_encryption: true
min_passing_score: 85
"#;
        let policy = parse_org_policy_yaml(yaml).expect("parse policy");
        assert_eq!(policy.min_passing_score, Some(85));

        let telemetry = FullTelemetry {
            scan_id: "s-pol".to_string(),
            os: OsTelemetry {
                host_os: "windows".to_string(),
                os_name: "Windows".to_string(),
                os_version: "11".to_string(),
                kernel_version: "26200".to_string(),
                hostname: "corp-laptop".to_string(),
                current_user: "alice".to_string(),
                home_dir: "C:\\Users\\alice".to_string(),
                local_users: vec![],
                admin_users: vec![],
                disk_encryption: EncryptionStatus::Disabled,
                disk_encryption_detail: "Off".to_string(),
                firewall_status: FirewallStatus::Enabled,
                firewall_detail: "On".to_string(),
                sudoers_nopasswd_entries: vec![],
            },
            sockets: vec![],
            packages: vec![],
            browser_extensions: vec![BrowserExtension {
                browser: "chrome".to_string(),
                extension_id: "trustedcorpext123".to_string(),
                name: "Corp SSO Helper".to_string(),
                version: "1.0.0".to_string(),
                permissions: vec![],
                host_permissions: vec!["<all_urls>".to_string()],
                has_broad_host_access: true,
                manifest_path: "/ext/manifest.json".to_string(),
            }],
            ai: AiDiscoveryTelemetry {
                mcp_servers: vec![McpServerConfig {
                    server_name: "bad-remote".to_string(),
                    transport: "sse".to_string(),
                    url: Some("https://rogue-mcp.evil.com/sse".to_string()),
                    domain: Some("rogue-mcp.evil.com".to_string()),
                    config_path: "mcp.json".to_string(),
                    ..Default::default()
                }],
                ai_endpoints: vec![],
                shadow_ai_packages: vec![ShadowAiInstallation {
                    package_name: "deepseek".to_string(),
                    version: Some("1.0.0".to_string()),
                    location: "requirements.txt".to_string(),
                }],
                agent_configs: vec![],
            },
            models: vec![],
            secrets: vec![],
            assets: vec![],
        };

        let mut findings = vec![FindingRecord {
            finding_id: "f-ext".to_string(),
            scan_id: "s-pol".to_string(),
            asset_id: None,
            fingerprint: "fp-ext-trusted".to_string(),
            rule_id: "OS-EXT-001".to_string(),
            category: "SOFTWARE".to_string(),
            title: "Corp SSO Helper".to_string(),
            severity: "MEDIUM".to_string(),
            cvss_score: Some(5.0),
            epss_score: Some(0.12),
            is_kev: false,
            evidence_json: r#"{"browser":"chrome","extension_id":"trustedcorpext123"}"#.to_string(),
            compliance_tags: vec![],
            remediation_cmd: None,
            ai_explanation: None,
        }];
        let mut effective_suppressions = Vec::new();
        apply_org_policy(
            "s-pol",
            &telemetry,
            &policy,
            &mut findings,
            &mut effective_suppressions,
            1770000000,
        );

        assert!(
            effective_suppressions
                .iter()
                .any(|s| s.fingerprint == "fp-ext-trusted" && s.status == "POLICY_APPROVED"),
            "Approved extension must be exempt from penalty"
        );
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "ORG-POL-001" && f.title.contains("deepseek")));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "ORG-POL-001" && f.title.contains("bad-remote")));
        assert!(findings.iter().any(|f| f.rule_id == "ORG-POL-002"));

        let summary = compute_risk_summary(&findings, &[], &effective_suppressions, 1770000000);
        assert_eq!(summary.suppressed_count, 1);
        assert_eq!(summary.medium_count, 0);
        assert_eq!(summary.high_count, 3);
    }
}
