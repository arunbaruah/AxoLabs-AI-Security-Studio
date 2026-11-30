use axolabs_core::ai::redactor::RedactionContext;
use axolabs_core::collectors::model_provenance::ProvenanceCheckOutcome;
use axolabs_core::collectors::weight_inspector::{
    diff_model_weights, inspect_model_with_provenance, ModelWeightDiffResult,
    ModelWeightInspectionResult,
};
use axolabs_core::db::{DatabaseManager, FindingRecord};
use axolabs_core::engine::org_policy::{load_org_policy_from_path, OrgPolicy};
use axolabs_core::engine::{evaluate_and_persist_scan_with_policy, run_full_audit_pipeline};
use axolabs_core::reporting::{export_scan_report, filter_findings_by_min_severity, ReportFormat};
use clap::{Parser, Subcommand, ValueEnum};
use license::{
    activate_current_license, get_current_license_status, LicenseStatus, EDITION_ENTERPRISE,
};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "axolabs-audit",
    version = "0.1.0",
    about = "AxoLabs AI Security Studio — Headless Enterprise CI/CD CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a full host, MCP, Frontier SDK, secret, and model audit.
    Scan {
        #[arg(long, value_enum, default_value_t = CliFormat::Json)]
        format: CliFormat,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, value_enum)]
        min_severity: Option<CliSeverity>,
        #[arg(long, value_enum)]
        fail_on: Option<CliFailSeverity>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        sanitize: bool,
    },
    /// Inspect or activate an offline Enterprise AXO1 license key.
    License {
        #[command(subcommand)]
        action: LicenseAction,
    },
    /// Inspect a single .safetensors file or sharded model directory for Lazarus weight backdoors & hash provenance.
    InspectModel {
        #[arg(value_name = "FILE_OR_FOLDER")]
        suspect: PathBuf,
        #[arg(long, value_name = "CLEAN_FILE_OR_FOLDER")]
        reference: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = InspectFormat::Json)]
        format: InspectFormat,
    },
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum InspectFormat {
    Json,
    Html,
}

#[derive(Subcommand)]
enum LicenseAction {
    /// Print current Community / Enterprise edition and feature flags.
    Status,
    /// Activate an AXO1 offline Enterprise license key (~/.axolabs/license.key).
    Activate { key: String },
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum CliFormat {
    Json,
    Sarif,
    Html,
    Aibom,
}

impl From<CliFormat> for ReportFormat {
    fn from(f: CliFormat) -> Self {
        match f {
            CliFormat::Json => ReportFormat::Json,
            CliFormat::Sarif => ReportFormat::Sarif,
            CliFormat::Html => ReportFormat::Html,
            CliFormat::Aibom => ReportFormat::Aibom,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum CliSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl CliSeverity {
    fn as_str(self) -> &'static str {
        match self {
            CliSeverity::Low => "LOW",
            CliSeverity::Medium => "MEDIUM",
            CliSeverity::High => "HIGH",
            CliSeverity::Critical => "CRITICAL",
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum CliFailSeverity {
    High,
    Critical,
}

impl CliFailSeverity {
    fn as_str(self) -> &'static str {
        match self {
            CliFailSeverity::High => "HIGH",
            CliFailSeverity::Critical => "CRITICAL",
        }
    }
}

fn severity_rank(s: &str) -> u8 {
    match s.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

/// Deterministic CI/CD exit code evaluation:
/// `0` = pass, `1` = runtime/license error, `2` = policy or `--fail-on` severity threshold breached.
pub fn determine_cli_exit_code(
    status: &LicenseStatus,
    findings: &[FindingRecord],
    fail_on: Option<&str>,
    overall_score: i64,
    min_passing_score: Option<i64>,
) -> i32 {
    if status.require_feature("cli").is_err() {
        return 1;
    }
    if let Some(threshold) = fail_on {
        let min_rank = severity_rank(threshold);
        if findings.iter().any(|f| severity_rank(&f.severity) >= min_rank) {
            return 2;
        }
    }
    if let Some(min_score) = min_passing_score {
        if overall_score < min_score {
            return 2;
        }
    }
    0
}

fn current_redaction_context() -> RedactionContext {
    let username = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown".to_string());
    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "localhost".to_string());
    let home_dir = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_default();
    RedactionContext {
        username,
        hostname,
        home_dir,
        extra_secrets: Vec::new(),
    }
}

fn handle_license_command(action: LicenseAction) -> ExitCode {
    match action {
        LicenseAction::Status => {
            let status = get_current_license_status();
            println!(
                "Edition: {}",
                if status.is_enterprise && status.valid {
                    format!(
                        "{} (Licensed to {})",
                        EDITION_ENTERPRISE,
                        status.org_name.as_deref().unwrap_or("Unknown")
                    )
                } else {
                    status.edition.clone()
                }
            );
            println!("License file: {}", status.license_path);
            if !status.features.is_empty() {
                println!("Features: {}", status.features.join(", "));
            }
            if let Some(err) = status.error {
                eprintln!("Notice: {err}");
            }
            ExitCode::from(0)
        }
        LicenseAction::Activate { key } => match activate_current_license(&key) {
            Ok(status) => {
                println!(
                    "Activated {} for {} (expires: {})",
                    status.edition,
                    status.org_name.as_deref().unwrap_or("Unknown"),
                    status.expires_at.unwrap_or_default()
                );
                ExitCode::from(0)
            }
            Err(err) => {
                eprintln!("License activation failed: {err}");
                ExitCode::from(1)
            }
        },
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::License { action } => handle_license_command(action),
        Commands::Scan {
            format,
            out,
            min_severity,
            fail_on,
            policy,
            sanitize,
        } => {
            let status = get_current_license_status();
            if let Err(err) = status.require_feature("cli") {
                eprintln!("{err}");
                return ExitCode::from(1);
            }
            if format == CliFormat::Aibom {
                if let Err(err) = status.require_feature("aibom") {
                    eprintln!("{err}");
                    return ExitCode::from(1);
                }
            }
            if format == CliFormat::Sarif {
                if let Err(err) = status.require_feature("pdf_sarif") {
                    eprintln!("{err}");
                    return ExitCode::from(1);
                }
            }
            if policy.is_some() {
                if let Err(err) = status.require_feature("org_policy") {
                    eprintln!("{err}");
                    return ExitCode::from(1);
                }
            }

            let loaded_policy: Option<OrgPolicy> = match policy {
                Some(ref p) => match load_org_policy_from_path(p) {
                    Ok(Some(pol)) => Some(pol),
                    Ok(None) => {
                        eprintln!("Policy file not found: {}", p.display());
                        return ExitCode::from(1);
                    }
                    Err(err) => {
                        eprintln!("Invalid org_policy.yaml: {err}");
                        return ExitCode::from(1);
                    }
                },
                None => None,
            };

            let data_dir = std::env::temp_dir().join("axolabs-cli-cache");
            let mut db = match DatabaseManager::open_in_dir(&data_dir) {
                Ok(d) => d,
                Err(err) => {
                    eprintln!("Database error: {err}");
                    return ExitCode::from(1);
                }
            };

            let (started_at, telemetry) = match run_full_audit_pipeline(Vec::new(), |_| {}).await {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("Audit collection failed: {err}");
                    return ExitCode::from(1);
                }
            };

            let audit = match evaluate_and_persist_scan_with_policy(
                &mut db,
                started_at,
                &telemetry,
                loaded_policy.as_ref(),
            ) {
                Ok(a) => a,
                Err(err) => {
                    eprintln!("Audit evaluation failed: {err}");
                    return ExitCode::from(1);
                }
            };

            let min_sev_str = min_severity.map(|s| s.as_str());
            let ctx = current_redaction_context();
            let report = match export_scan_report(
                &db,
                &audit.scan.scan_id,
                format.into(),
                sanitize,
                min_sev_str,
                &ctx,
            ) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("Report export failed: {err}");
                    return ExitCode::from(1);
                }
            };

            if let Some(out_path) = out {
                if let Err(err) = std::fs::write(&out_path, &report.content) {
                    eprintln!("Failed to write {}: {err}", out_path.display());
                    return ExitCode::from(1);
                }
                eprintln!(
                    "Wrote {} (SHA-256: {})",
                    out_path.display(),
                    report.sha256
                );
            } else {
                println!("{}", report.content);
            }

            let filtered_findings = filter_findings_by_min_severity(&audit.findings, min_sev_str);
            let min_score = loaded_policy.as_ref().and_then(|p| p.min_passing_score);
            let exit_code = determine_cli_exit_code(
                &status,
                &filtered_findings,
                fail_on.map(|f| f.as_str()),
                audit.risk_summary.overall_score,
                min_score,
            );
            ExitCode::from(exit_code as u8)
        }
        Commands::InspectModel {
            suspect,
            reference,
            format,
        } => {
            let status = get_current_license_status();
            if let Err(err) = status.require_feature("cli") {
                eprintln!("{err}");
                return ExitCode::from(1);
            }

            if let Some(ref_path) = reference {
                match diff_model_weights(&ref_path, &suspect) {
                    Ok(diff) => {
                        match format {
                            InspectFormat::Json => {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&diff).unwrap_or_default()
                                );
                            }
                            InspectFormat::Html => {
                                println!("{}", render_diff_html(&diff));
                            }
                        }
                        if diff.suspicious_tampering_detected {
                            ExitCode::from(2)
                        } else {
                            ExitCode::from(0)
                        }
                    }
                    Err(err) => {
                        eprintln!("Model weight diff failed: {err}");
                        ExitCode::from(1)
                    }
                }
            } else {
                match inspect_model_with_provenance(&suspect) {
                    Ok(report) => {
                        let hash_mismatch = matches!(
                            report.provenance_status,
                            Some(ProvenanceCheckOutcome::HashMismatch { .. })
                        );
                        match format {
                            InspectFormat::Json => {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&report).unwrap_or_default()
                                );
                            }
                            InspectFormat::Html => {
                                println!("{}", render_inspect_html(&report));
                            }
                        }
                        if report.flagged_anomalous || hash_mismatch {
                            ExitCode::from(2)
                        } else {
                            ExitCode::from(0)
                        }
                    }
                    Err(err) => {
                        eprintln!("Model inspection failed: {err}");
                        ExitCode::from(1)
                    }
                }
            }
        }
    }
}

fn escape_html_basic(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_inspect_html(r: &ModelWeightInspectionResult) -> String {
    let json_pretty = serde_json::to_string_pretty(r).unwrap_or_default();
    let verdict = if r.flagged_anomalous
        || matches!(
            r.provenance_status,
            Some(ProvenanceCheckOutcome::HashMismatch { .. })
        ) {
        "FLAGGED ANOMALOUS / TAMPERING SUSPECTED"
    } else {
        "CLEAN"
    };
    format!(
        "<!doctype html><html><head><meta charset='utf-8'><title>AxoLabs AI Security Studio — Model Inspection</title><style>body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px}}pre{{background:#020617;padding:16px;border-radius:8px;overflow:auto}}</style></head><body><h1>AxoLabs AI Security Studio — Model Weight Inspection ({verdict})</h1><p>File: {} | Duration: {} ms</p><pre>{}</pre></body></html>",
        escape_html_basic(&r.file_path),
        r.scan_duration_ms,
        escape_html_basic(&json_pretty)
    )
}

fn render_diff_html(d: &ModelWeightDiffResult) -> String {
    let json_pretty = serde_json::to_string_pretty(d).unwrap_or_default();
    let verdict = if d.suspicious_tampering_detected {
        "WEIGHT MODIFICATION DETECTED"
    } else {
        "IDENTICAL / NO ANOMALOUS DIFF"
    };
    format!(
        "<!doctype html><html><head><meta charset='utf-8'><title>AxoLabs AI Security Studio — Model Weight Diff</title><style>body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px}}pre{{background:#020617;padding:16px;border-radius:8px;overflow:auto}}</style></head><body><h1>AxoLabs AI Security Studio — Model Weight Diff ({verdict})</h1><p>Clean: {} | Suspect: {} | Modified Neurons: {} | Duration: {} ms</p><pre>{}</pre></body></html>",
        escape_html_basic(&d.clean_path),
        escape_html_basic(&d.suspect_path),
        d.total_modified_neurons,
        d.scan_duration_ms,
        escape_html_basic(&json_pretty)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn mock_finding(sev: &str) -> FindingRecord {
        FindingRecord {
            finding_id: "f1".to_string(),
            scan_id: "s1".to_string(),
            asset_id: None,
            fingerprint: "fp1".to_string(),
            rule_id: "R1".to_string(),
            category: "AI_AGENT".to_string(),
            title: "Test".to_string(),
            severity: sev.to_string(),
            cvss_score: Some(8.0),
            epss_score: Some(0.2),
            is_kev: false,
            evidence_json: "{}".to_string(),
            compliance_tags: vec![],
            remediation_cmd: None,
            ai_explanation: None,
        }
    }

    #[test]
    fn test_cli_exit_codes_and_license_gate() {
        let community = LicenseStatus::community(Path::new("license.key"), None);
        assert_eq!(
            determine_cli_exit_code(&community, &[], None, 100, None),
            1,
            "Community license must be gated from CLI (exit 1)"
        );

        let enterprise = LicenseStatus {
            edition: EDITION_ENTERPRISE.to_string(),
            is_enterprise: true,
            valid: true,
            license_id: Some("lic1".to_string()),
            org_name: Some("Acme".to_string()),
            tier: Some("enterprise".to_string()),
            seats: Some(10),
            issued_at: Some(1760000000),
            expires_at: Some(1800000000),
            features: vec!["cli".to_string()],
            license_path: "license.key".to_string(),
            error: None,
        };

        assert_eq!(
            determine_cli_exit_code(&enterprise, &[mock_finding("MEDIUM")], Some("HIGH"), 90, None),
            0,
            "MEDIUM finding below HIGH fail-on threshold should exit 0"
        );
        assert_eq!(
            determine_cli_exit_code(&enterprise, &[mock_finding("HIGH")], Some("HIGH"), 90, None),
            2,
            "HIGH finding meeting HIGH threshold should exit 2"
        );
        assert_eq!(
            determine_cli_exit_code(&enterprise, &[mock_finding("CRITICAL")], Some("HIGH"), 90, None),
            2,
            "CRITICAL finding exceeding HIGH threshold should exit 2"
        );
        assert_eq!(
            determine_cli_exit_code(&enterprise, &[], None, 70, Some(85)),
            2,
            "Score below min_passing_score should exit 2"
        );
    }
}
