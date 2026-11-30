use crate::ai::redactor::{FourStageRedactor, RedactionContext, TokenVault};
use crate::collectors::os_collector::{EncryptionStatus, FirewallStatus, OsTelemetry};
use crate::db::{AssetRecord, AttackPathRecord, FindingRecord, ScanRecord};
use crate::reporting::compute_sha256;
use chrono::DateTime;

fn maybe_redact(input: &str, sanitize: bool, ctx: &RedactionContext) -> String {
    if !sanitize {
        return input.to_string();
    }
    let mut vault = TokenVault::new();
    let out = FourStageRedactor::redact(input, ctx, &mut vault);
    vault.wipe();
    out
}

pub(crate) fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub(crate) fn wrap_html_with_sha256_footer(body_without_footer: &str) -> (String, String) {
    let body_sha256 = compute_sha256(body_without_footer);
    let with_footer = body_without_footer.replace(
        "</body>",
        &format!(
            "<footer style='margin-top:2rem;font-size:0.75rem;color:#475569;'>Report Content SHA-256: <code>{body_sha256}</code></footer></body>"
        ),
    );
    let final_sha = compute_sha256(&with_footer);
    (with_footer, final_sha)
}

/// Format OS header cleanly without repeating build numbers (e.g. `Windows 11 (Build 26200)`).
pub fn format_host_os_line(scan: &ScanRecord) -> String {
    let os_label = match scan.host_os.to_ascii_lowercase().as_str() {
        "windows" => "Windows",
        "macos" => "macOS",
        "linux" => "Linux",
        _ => scan.host_os.as_str(),
    };
    let ver = scan.os_version.trim();
    let kernel = scan.kernel_version.trim();

    if kernel.is_empty() || kernel == "unknown" {
        return format!("{os_label} {ver}");
    }
    if let Some(base_ver) = ver.strip_suffix(&format!("({kernel})")).map(str::trim) {
        return format!("{os_label} {base_ver} (Build {kernel})");
    }
    if ver.contains(kernel) {
        return format!("{os_label} {ver}");
    }
    format!("{os_label} {ver} (Build {kernel})")
}

fn format_scan_timestamp(scan: &ScanRecord) -> String {
    let started = DateTime::from_timestamp(scan.started_at, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| scan.started_at.to_string());
    if let Some(done) = scan.completed_at {
        let dur = (done - scan.started_at).max(0);
        format!("{started} (Duration: {dur}s)")
    } else {
        started
    }
}

pub(crate) fn pretty_evidence_json(raw: &str) -> String {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Ok(pretty) = serde_json::to_string_pretty(&val) {
            return pretty;
        }
    }
    raw.to_string()
}

fn build_scan_coverage_html(
    assets: &[AssetRecord],
    sanitize: bool,
    ctx: &RedactionContext,
) -> String {
    let mut packages = 0usize;
    let mut extensions = 0usize;
    let mut sockets = 0usize;
    let mut mcp_configs = 0usize;
    let mut endpoints = 0usize;
    let mut models = 0usize;
    let mut agent_configs = 0usize;
    let mut warnings: Vec<String> = Vec::new();
    let mut os_checks_run = 0usize;

    for a in assets {
        match a.asset_type.as_str() {
            "OS" => {
                os_checks_run = 3; // Disk encryption, Firewall, Privilege/Admin checks
                if let Some(meta) = a.metadata_json.as_deref() {
                    if let Ok(os) = serde_json::from_str::<OsTelemetry>(meta) {
                        if matches!(
                            os.disk_encryption,
                            EncryptionStatus::RequiresElevation | EncryptionStatus::Unknown
                        ) {
                            warnings.push(format!(
                                "Disk encryption check ({:?}): {}",
                                os.disk_encryption, os.disk_encryption_detail
                            ));
                        }
                        if matches!(
                            os.firewall_status,
                            FirewallStatus::RequiresElevation | FirewallStatus::Unknown
                        ) {
                            warnings.push(format!(
                                "Firewall check ({:?}): {}",
                                os.firewall_status, os.firewall_detail
                            ));
                        }
                    }
                }
            }
            "PACKAGE" | "AI_AGENT" => packages += 1,
            "BROWSER_EXT" => extensions += 1,
            "NETWORK_SOCKET" => sockets += 1,
            "MCP_SERVER" => mcp_configs += 1,
            "AGENT_CONFIG" => agent_configs += 1,
            "LLM_ENDPOINT" | "VECTOR_DB" => endpoints += 1,
            "MODEL_FILE" => models += 1,
            _ => {}
        }
    }

    let warning_html = if warnings.is_empty() {
        "<span class='cov-ok'>None — all unprivileged host, network, software, and AI collectors completed cleanly.</span>".to_string()
    } else {
        let items: String = warnings
            .iter()
            .map(|w| {
                format!(
                    "<li>{}</li>",
                    escape_html(&maybe_redact(w, sanitize, ctx))
                )
            })
            .collect();
        format!("<ul class='warn-list'>{items}</ul>")
    };

    format!(
        "<section class='coverage-box'>
          <div class='cov-grid'>
            <div class='cov-item'><span>OS Checks Run</span><strong>{os_checks_run}</strong></div>
            <div class='cov-item'><span>Installed Packages Scanned</span><strong>{packages}</strong></div>
            <div class='cov-item'><span>Browser Extensions Audited</span><strong>{extensions}</strong></div>
            <div class='cov-item'><span>Listening Ports Inspected</span><strong>{sockets}</strong></div>
            <div class='cov-item'><span>MCP Configs Audited</span><strong>{mcp_configs}</strong></div>
            <div class='cov-item'><span>Agent Configs Audited</span><strong>{agent_configs}</strong></div>
            <div class='cov-item'><span>Local LLM / Vector Endpoints Checked</span><strong>{endpoints}</strong></div>
            <div class='cov-item'><span>Model Files Scanned</span><strong>{models}</strong></div>
          </div>
          <div class='cov-warn'><strong>Collector Warnings / Notes:</strong> {warning_html}</div>
        </section>"
    )
}

fn build_ai_summary_html(
    findings: &[FindingRecord],
    sanitize: bool,
    ctx: &RedactionContext,
) -> String {
    let enriched: Vec<(&str, &str)> = findings
        .iter()
        .filter_map(|f| {
            f.ai_explanation
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| (f.rule_id.as_str(), s))
        })
        .collect();

    if enriched.is_empty() {
        return "<div class='ai-box ai-skipped'><strong>AI Enrichment Status:</strong> AI executive synthesis was skipped (offline / deterministic mode active). All rules, CVE/KEV matches, risk scores, and attack-path correlations above ran 100% locally with zero external network calls.</div>".to_string();
    }

    let items: String = enriched
        .into_iter()
        .take(10)
        .map(|(rule_id, summary)| {
            let safe_summary = escape_html(&maybe_redact(summary, sanitize, ctx));
            format!("<li><code>{}</code>: {safe_summary}</li>", escape_html(rule_id))
        })
        .collect();
    format!("<div class='ai-box'><ul>{items}</ul></div>")
}

/// Generate a standalone Executive & Technical HTML report (print-to-PDF ready) with optional redaction.
pub fn generate_html_report(
    scan: &ScanRecord,
    findings: &[FindingRecord],
    attack_paths: &[AttackPathRecord],
    assets: &[AssetRecord],
    sanitize: bool,
    ctx: &RedactionContext,
) -> (String, String) {
    let score = scan.overall_score.unwrap_or(100);
    let host_line = format_host_os_line(scan);
    let safe_host = escape_html(&maybe_redact(&host_line, sanitize, ctx));
    let scan_date = escape_html(&format_scan_timestamp(scan));
    let coverage_html = build_scan_coverage_html(assets, sanitize, ctx);
    let ai_summary_html = build_ai_summary_html(findings, sanitize, ctx);

    let mut finding_rows = String::new();
    for f in findings {
        let title = escape_html(&maybe_redact(&f.title, sanitize, ctx));
        let pretty_ev = pretty_evidence_json(&f.evidence_json);
        let evidence = escape_html(&maybe_redact(&pretty_ev, sanitize, ctx));
        let tags = escape_html(&f.compliance_tags.join(", "));
        let rem = escape_html(&maybe_redact(
            f.remediation_cmd.as_deref().unwrap_or("Review evidence"),
            sanitize,
            ctx,
        ));
        finding_rows.push_str(&format!(
            "<tr>
                <td><span class='badge sev-{}'>{}</span></td>
                <td><code>{}</code></td>
                <td>{}</td>
                <td>{}</td>
                <td><pre>{}</pre></td>
                <td>{}</td>
            </tr>\n",
            escape_html(&f.severity.to_ascii_lowercase()),
            escape_html(&f.severity),
            escape_html(&f.rule_id),
            title,
            tags,
            evidence,
            rem
        ));
    }

    let mut path_cards = String::new();
    for p in attack_paths {
        let title = escape_html(&maybe_redact(&p.title, sanitize, ctx));
        let narrative = escape_html(&maybe_redact(&p.narrative, sanitize, ctx));
        path_cards.push_str(&format!(
            "<div class='card'><strong>{}</strong> <span class='badge sev-critical'>{}</span><p>{}</p></div>\n",
            title,
            escape_html(&p.combined_severity),
            narrative
        ));
    }

    let body = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>AxoLabs AI Security Studio — Security Audit Report — {scan_id}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #0f172a; background: #fff; }}
  h1, h2 {{ color: #0f172a; border-bottom: 1px solid #cbd5e1; padding-bottom: 0.4rem; }}
  .meta {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 1rem; margin: 1rem 0 1.5rem; }}
  .stat {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 0.9rem; background: #f8fafc; }}
  .coverage-box {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 1rem; background: #f8fafc; margin-bottom: 1.5rem; }}
  .cov-grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 0.75rem; }}
  .cov-item {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 6px; padding: 0.6rem 0.75rem; display: flex; flex-direction: column; gap: 0.2rem; }}
  .cov-item span {{ font-size: 0.75rem; color: #475569; }}
  .cov-item strong {{ font-size: 1.1rem; color: #0f172a; }}
  .cov-warn {{ margin-top: 0.85rem; font-size: 0.82rem; color: #334155; }}
  .cov-ok {{ color: #166534; }}
  .warn-list {{ margin: 0.35rem 0 0 1.25rem; color: #9a3412; }}
  .ai-box {{ border: 1px solid #ddd6fe; border-radius: 8px; padding: 0.9rem 1rem; background: #f5f3ff; font-size: 0.85rem; color: #1e1b4b; margin-bottom: 1.5rem; }}
  .ai-skipped {{ border-color: #cbd5e1; background: #f8fafc; color: #334155; }}
  .card {{ border: 1px solid #fecaca; border-radius: 8px; padding: 1rem; margin-bottom: 0.75rem; background: #fef2f2; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 0.5rem; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  pre {{ white-space: pre-wrap; word-break: break-word; margin: 0; font-size: 0.75rem; background: #f8fafc; padding: 0.45rem; border-radius: 4px; border: 1px solid #e2e8f0; }}
  .badge {{ padding: 0.15rem 0.45rem; border-radius: 4px; font-weight: 700; font-size: 0.75rem; }}
  .sev-critical {{ background: #fee2e2; color: #991b1b; }}
  .sev-high {{ background: #ffedd5; color: #9a3412; }}
  .sev-medium {{ background: #fef3c7; color: #92400e; }}
  .sev-low {{ background: #e0f2fe; color: #075985; }}
  @media print {{ body {{ margin: 0.5in; }} }}
</style>
</head>
<body>
  <h1>AxoLabs AI Security Studio — Security Audit Report</h1>
  <p><strong>Scan ID:</strong> <code>{scan_id}</code> &bull; <strong>Scan Date:</strong> {scan_date} &bull; <strong>Host:</strong> {safe_host} &bull; <strong>Sanitized:</strong> {sanitized}</p>
  <div class="meta">
    <div class="stat"><div>Security Score</div><h2>{score}/100</h2></div>
    <div class="stat"><div>Critical</div><h2>{crit}</h2></div>
    <div class="stat"><div>High</div><h2>{high}</h2></div>
    <div class="stat"><div>Medium / Low</div><h2>{med} / {low}</h2></div>
  </div>
  <h2>Scan Coverage &amp; Asset Inventory</h2>
  {coverage_html}
  <h2>AI Executive Summary</h2>
  {ai_summary_html}
  <h2>Attack Paths ({ap_count})</h2>
  {paths_section}
  <h2>Verified Findings ({f_count})</h2>
  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Title</th><th>Compliance</th><th>Evidence</th><th>Remediation</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>
</body>
</html>"#,
        scan_id = escape_html(&scan.scan_id),
        scan_date = scan_date,
        safe_host = safe_host,
        sanitized = if sanitize { "YES (Redacted)" } else { "NO (Local Raw)" },
        score = score,
        crit = scan.critical_count,
        high = scan.high_count,
        med = scan.medium_count,
        low = scan.low_count,
        coverage_html = coverage_html,
        ai_summary_html = ai_summary_html,
        ap_count = attack_paths.len(),
        paths_section = if path_cards.is_empty() {
            "<p>No toxic attack paths detected.</p>".to_string()
        } else {
            path_cards
        },
        f_count = findings.len(),
        finding_rows = finding_rows,
    );

    wrap_html_with_sha256_footer(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_host_os_line_deduplicates_build_number() {
        let scan = ScanRecord {
            scan_id: "s1".to_string(),
            started_at: 1732920000,
            completed_at: Some(1732920004),
            status: "COMPLETED".to_string(),
            host_os: "windows".to_string(),
            os_version: "11 (26200)".to_string(),
            kernel_version: "26200".to_string(),
            overall_score: Some(85),
            critical_count: 0,
            high_count: 0,
            medium_count: 2,
            low_count: 0,
            report_sha256: None,
        };
        assert_eq!(format_host_os_line(&scan), "Windows 11 (Build 26200)");
    }

    #[test]
    fn test_html_report_renders_collector_warnings_and_ai_explanations() {
        let scan = ScanRecord {
            scan_id: "s2".to_string(),
            started_at: 1732920000,
            completed_at: Some(1732920002),
            status: "COMPLETED".to_string(),
            host_os: "windows".to_string(),
            os_version: "11 (26200)".to_string(),
            kernel_version: "26200".to_string(),
            overall_score: Some(90),
            critical_count: 0,
            high_count: 0,
            medium_count: 1,
            low_count: 0,
            report_sha256: None,
        };
        let os_meta = OsTelemetry {
            host_os: "windows".to_string(),
            os_name: "Windows".to_string(),
            os_version: "11 (26200)".to_string(),
            kernel_version: "26200".to_string(),
            hostname: "workstation-1".to_string(),
            current_user: "bob".to_string(),
            home_dir: "C:\\Users\\bob".to_string(),
            local_users: vec![],
            admin_users: vec![],
            disk_encryption: EncryptionStatus::RequiresElevation,
            disk_encryption_detail: "BitLocker query requires administrative rights".to_string(),
            firewall_status: FirewallStatus::Enabled,
            firewall_detail: "Enabled".to_string(),
            sudoers_nopasswd_entries: vec![],
        };
        let assets = vec![AssetRecord {
            asset_id: "os1".to_string(),
            scan_id: "s2".to_string(),
            asset_type: "OS".to_string(),
            name: "Windows".to_string(),
            version: Some("11 (26200)".to_string()),
            purl: None,
            location: Some("workstation-1".to_string()),
            metadata_json: serde_json::to_string(&os_meta).ok(),
        }];
        let findings = vec![FindingRecord {
            finding_id: "f1".to_string(),
            scan_id: "s2".to_string(),
            asset_id: None,
            fingerprint: "fp".to_string(),
            rule_id: "OS-EXT-001".to_string(),
            category: "SOFTWARE".to_string(),
            title: "Broad Extension".to_string(),
            severity: "MEDIUM".to_string(),
            cvss_score: Some(5.0),
            epss_score: Some(0.1),
            is_kev: false,
            evidence_json: r#"{"browser":"chrome"}"#.to_string(),
            compliance_tags: vec![],
            remediation_cmd: None,
            ai_explanation: Some("Restrict host permissions for bob on workstation-1.".to_string()),
        }];
        let ctx = RedactionContext {
            username: "bob".to_string(),
            hostname: "workstation-1".to_string(),
            home_dir: "C:\\Users\\bob".to_string(),
            extra_secrets: vec![],
        };
        let (html, _) = generate_html_report(&scan, &findings, &[], &assets, true, &ctx);
        assert!(html.contains("Windows 11 (Build 26200)"));
        assert!(html.contains("BitLocker query requires administrative rights"));
        assert!(html.contains("Restrict host permissions for [USER_1] on [HOST_1]."));
        assert!(!html.contains("workstation-1"));
    }
}
