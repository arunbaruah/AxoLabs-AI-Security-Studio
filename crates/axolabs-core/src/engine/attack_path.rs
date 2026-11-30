use crate::collectors::FullTelemetry;
use crate::db::{new_uuid_v7, AttackPathRecord, FindingRecord};
use crate::error::AppResult;
use serde::Deserialize;
use std::collections::HashSet;

const EMBEDDED_ATTACK_PATHS: &str =
    include_str!("../../../../src-tauri/rules/attack_paths.yaml");

#[derive(Debug, Clone, Deserialize)]
pub struct AttackPathsFile {
    pub attack_paths: Vec<AttackPathRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AttackPathRule {
    pub id: String,
    pub title: String,
    pub combined_severity: String,
    pub requires_all: Vec<AttackRequirement>,
    pub narrative: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AttackRequirement {
    pub rule_id: Option<String>,
    pub any_of_rules: Option<Vec<String>>,
    pub asset_capability: Option<String>,
    pub missing_control: Option<String>,
    pub any_of: Option<Vec<AttackRequirement>>,
    pub all_of: Option<Vec<AttackRequirement>>,
}

pub fn load_attack_path_rules() -> AppResult<Vec<AttackPathRule>> {
    let parsed: AttackPathsFile = serde_yaml::from_str(EMBEDDED_ATTACK_PATHS)?;
    Ok(parsed.attack_paths)
}

fn evaluate_requirement(
    req: &AttackRequirement,
    findings: &[FindingRecord],
    aggregate_caps: &HashSet<String>,
    any_missing_hitl: bool,
    unsandboxed_shell_without_hitl: bool,
    linked_ids: &mut Vec<String>,
) -> bool {
    if let Some(ref required_rule_id) = req.rule_id {
        let matching: Vec<String> = findings
            .iter()
            .filter(|f| f.rule_id == *required_rule_id)
            .map(|f| f.finding_id.clone())
            .collect();
        if matching.is_empty() {
            return false;
        }
        linked_ids.extend(matching);
        return true;
    }

    if let Some(ref rule_list) = req.any_of_rules {
        let matching: Vec<String> = findings
            .iter()
            .filter(|f| rule_list.iter().any(|rid| rid == &f.rule_id))
            .map(|f| f.finding_id.clone())
            .collect();
        if matching.is_empty() {
            return false;
        }
        linked_ids.extend(matching);
        return true;
    }

    if let Some(ref sub_any) = req.any_of {
        for branch in sub_any {
            let mut branch_links = Vec::new();
            if evaluate_requirement(
                branch,
                findings,
                aggregate_caps,
                any_missing_hitl,
                unsandboxed_shell_without_hitl,
                &mut branch_links,
            ) {
                linked_ids.extend(branch_links);
                return true;
            }
        }
        return false;
    }

    if let Some(ref sub_all) = req.all_of {
        let mut branch_links = Vec::new();
        for item in sub_all {
            if !evaluate_requirement(
                item,
                findings,
                aggregate_caps,
                any_missing_hitl,
                unsandboxed_shell_without_hitl,
                &mut branch_links,
            ) {
                return false;
            }
        }
        linked_ids.extend(branch_links);
        return true;
    }

    if let Some(ref cap) = req.asset_capability {
        if cap == "SHELL_EXEC" {
            return unsandboxed_shell_without_hitl;
        }
        return aggregate_caps.contains(cap);
    }

    if let Some(ref control) = req.missing_control {
        if control == "HITL_APPROVAL_GATE" {
            return any_missing_hitl;
        }
    }

    false
}

/// Correlate individual findings and MCP capabilities into toxic Attack Paths (`AP-001`, `AP-002`, `AP-003`).
pub fn evaluate_attack_paths(
    scan_id: &str,
    telemetry: &FullTelemetry,
    findings: &[FindingRecord],
) -> AppResult<Vec<AttackPathRecord>> {
    let rules = load_attack_path_rules()?;
    let mut results = Vec::new();

    // Aggregate MCP capabilities and missing HITL controls across all discovered MCP servers
    let mut aggregate_caps: HashSet<String> = HashSet::new();
    let mut any_missing_hitl = false;
    let mut unsandboxed_shell_without_hitl = false;
    for mcp in &telemetry.ai.mcp_servers {
        for cap in &mcp.capabilities {
            aggregate_caps.insert(cap.clone());
        }
        if !mcp.has_hitl_approval_gate {
            any_missing_hitl = true;
            if mcp.capabilities.iter().any(|c| c == "SHELL_EXEC") {
                unsandboxed_shell_without_hitl = true;
            }
        }
    }

    for rule in rules {
        let mut linked_ids = Vec::new();
        let mut all_satisfied = true;

        for req in &rule.requires_all {
            if !evaluate_requirement(
                req,
                findings,
                &aggregate_caps,
                any_missing_hitl,
                unsandboxed_shell_without_hitl,
                &mut linked_ids,
            ) {
                all_satisfied = false;
                break;
            }
        }

        if all_satisfied {
            // Link any MCP-related findings for AP-002/AP-003 context
            if linked_ids.is_empty() {
                for f in findings.iter().filter(|f| f.category == "AI_AGENT") {
                    linked_ids.push(f.finding_id.clone());
                }
            }
            results.push(AttackPathRecord {
                path_id: new_uuid_v7(),
                scan_id: scan_id.to_string(),
                title: format!("[{}] {}", rule.id, rule.title),
                combined_severity: rule.combined_severity,
                linked_finding_ids: linked_ids,
                narrative: rule.narrative,
            });
        }
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::ai_collector::{AiDiscoveryTelemetry, McpServerConfig};
    use crate::collectors::os_collector::{EncryptionStatus, FirewallStatus, OsTelemetry};

    fn empty_telemetry_with_mcps(mcps: Vec<McpServerConfig>) -> FullTelemetry {
        FullTelemetry {
            scan_id: "s1".to_string(),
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
                mcp_servers: mcps,
                ai_endpoints: vec![],
                shadow_ai_packages: vec![],
                agent_configs: vec![],
            },
            models: vec![],
            secrets: vec![],
            assets: vec![],
        }
    }

    #[test]
    fn test_ap001_and_ap002_toxic_combination_detection() {
        let mcps = vec![
            McpServerConfig {
                server_name: "fs".to_string(),
                command: "npx".to_string(),
                args: vec!["server-filesystem".to_string()],
                env_keys: vec![],
                has_hitl_approval_gate: false,
                capabilities: vec!["READ_PRIVATE_DATA".to_string()],
                config_path: "mcp.json".to_string(),
                ..Default::default()
            },
            McpServerConfig {
                server_name: "web".to_string(),
                command: "uvx".to_string(),
                args: vec!["mcp-server-fetch".to_string()],
                env_keys: vec![],
                has_hitl_approval_gate: false,
                capabilities: vec![
                    "UNTRUSTED_INPUT".to_string(),
                    "OUTBOUND_NETWORK_WRITE".to_string(),
                ],
                config_path: "mcp.json".to_string(),
                ..Default::default()
            },
        ];

        let telemetry = empty_telemetry_with_mcps(mcps);
        let findings = vec![
            FindingRecord {
                finding_id: "f-llm".to_string(),
                scan_id: "s1".to_string(),
                asset_id: None,
                fingerprint: "fp-llm".to_string(),
                rule_id: "AI-LLM-001".to_string(),
                category: "NETWORK".to_string(),
                title: "Exposed Ollama".to_string(),
                severity: "CRITICAL".to_string(),
                cvss_score: Some(9.4),
                epss_score: Some(0.5),
                is_kev: false,
                evidence_json: "{}".to_string(),
                compliance_tags: vec![],
                remediation_cmd: None,
                ai_explanation: None,
            },
            FindingRecord {
                finding_id: "f-mcp".to_string(),
                scan_id: "s1".to_string(),
                asset_id: None,
                fingerprint: "fp-mcp".to_string(),
                rule_id: "AI-MCP-001".to_string(),
                category: "AI_AGENT".to_string(),
                title: "Shell MCP".to_string(),
                severity: "CRITICAL".to_string(),
                cvss_score: Some(9.4),
                epss_score: Some(0.2),
                is_kev: false,
                evidence_json: "{}".to_string(),
                compliance_tags: vec![],
                remediation_cmd: None,
                ai_explanation: None,
            },
        ];

        let paths = evaluate_attack_paths("s1", &telemetry, &findings).expect("attack paths");
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().any(|p| p.title.contains("AP-001")));
        assert!(paths.iter().any(|p| p.title.contains("AP-002")));
    }

    #[test]
    fn test_ap003_sleeper_agent_rce_chaining() {
        let mcps = vec![McpServerConfig {
            server_name: "shell-no-hitl".to_string(),
            command: "bash".to_string(),
            args: vec!["-c".to_string()],
            env_keys: vec![],
            has_hitl_approval_gate: false,
            capabilities: vec!["SHELL_EXEC".to_string()],
            config_path: "mcp.json".to_string(),
            ..Default::default()
        }];

        let telemetry = empty_telemetry_with_mcps(mcps);
        let findings = vec![FindingRecord {
            finding_id: "f-mod4".to_string(),
            scan_id: "s1".to_string(),
            asset_id: None,
            fingerprint: "fp-mod4".to_string(),
            rule_id: "AI-MOD-004".to_string(),
            category: "AI_AGENT".to_string(),
            title: "Lazarus weight spikes".to_string(),
            severity: "CRITICAL".to_string(),
            cvss_score: Some(9.5),
            epss_score: Some(0.45),
            is_kev: false,
            evidence_json: "{}".to_string(),
            compliance_tags: vec![],
            remediation_cmd: None,
            ai_explanation: None,
        }];

        let paths = evaluate_attack_paths("s1", &telemetry, &findings).expect("ap003");
        assert!(
            paths.iter().any(|p| p.title.contains("AP-003") && p.combined_severity == "CRITICAL"),
            "Expected AP-003 Sleeper Agent RCE path when AI-MOD-004 + unsandboxed SHELL_EXEC co-occur"
        );
    }
}
