pub use axolabs_core::{ai, collectors, db, engine, error, remediation, reporting};

use axolabs_core::ai::llm_client::{
    explain_findings_local, synthesize_executive_brief_byok, ExecutiveBrief, LlmProviderMode,
    StructuredRemediation,
};
use axolabs_core::ai::redactor::{FourStageRedactor, RedactionContext, TokenVault};
use axolabs_core::ai::sidecar::{check_local_health, LlamaSidecarManager, SidecarStatus};
use axolabs_core::collectors::weight_inspector::{
    diff_model_weights as core_diff_model_weights, inspect_model_with_provenance,
    ModelWeightDiffResult, ModelWeightInspectionResult,
};
use axolabs_core::collectors::{run_phase1_collectors, Phase1Telemetry, ScanProgress};
use axolabs_core::db::{
    new_uuid_v7, AssetRecord, AttackPathRecord, DatabaseManager, DbStatus, FindingRecord,
    ScanRecord, SuppressionRecord,
};
use axolabs_core::engine::drift_engine::{compute_scan_diff, DriftDiff};
use axolabs_core::engine::org_policy::{
    default_org_policy_path, load_org_policy_from_path, save_org_policy_yaml, OrgPolicyStatus,
};
use axolabs_core::engine::risk_scorer::compute_risk_summary;
use axolabs_core::engine::rule_evaluator::{
    check_preflight_content, load_rules, scan_agentic_project_folder, PreflightCheckResult,
    RuleDefinition,
};
use axolabs_core::engine::{evaluate_and_persist_scan, run_full_audit_pipeline, FullAuditResult};
use axolabs_core::error::AppError;
use axolabs_core::remediation::{
    apply_config_patch_for_finding, default_quarantine_root, launch_browser_extension_settings,
    list_quarantined_files_in_root, preview_config_patch_for_finding, quarantine_file_in_root,
    restore_quarantined_file_in_root, verify_network_exposure_closed, ConfigPatchPreview,
    QuarantineManifest, VerifyFixResult,
};
use axolabs_core::reporting::preflight_lazarus::{
    export_lazarus_report as core_export_lazarus_report,
    export_preflight_report as core_export_preflight_report, LazarusReportInput,
};
use axolabs_core::reporting::{export_scan_report, ExportedReport, ReportFormat};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State};

#[derive(Debug, Serialize)]
pub struct IpcError {
    pub code: String,
    pub message: String,
}

impl From<AppError> for IpcError {
    fn from(err: AppError) -> Self {
        Self {
            code: err.code().to_string(),
            message: err.to_string(),
        }
    }
}

pub struct AppState {
    pub db: Mutex<DatabaseManager>,
    pub sidecar: tokio::sync::Mutex<LlamaSidecarManager>,
    pub data_dir: PathBuf,
    pub vault_initialized: AtomicBool,
    pub preloaded_rules: Arc<Mutex<Option<Vec<RuleDefinition>>>>,
}

#[derive(Debug, Serialize)]
pub struct HealthCheckResponse {
    pub status: String,
    pub app_version: String,
    pub host_os: String,
    pub privileged: bool,
    pub db_status: DbStatus,
}

#[derive(Debug, Serialize)]
pub struct ScanDetailsResponse {
    pub scan: ScanRecord,
    pub assets: Vec<AssetRecord>,
    pub findings: Vec<FindingRecord>,
    pub attack_paths: Vec<AttackPathRecord>,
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

#[tauri::command]
fn health_check(state: State<'_, AppState>) -> Result<HealthCheckResponse, IpcError> {
    let t0 = Instant::now();
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    let db_status = db.status()?;
    eprintln!(
        "[startup-timing] ipc health_check completed in {:.2}ms",
        t0.elapsed().as_secs_f64() * 1000.0
    );

    Ok(HealthCheckResponse {
        status: "ok".to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        host_os: std::env::consts::OS.to_string(),
        privileged: false,
        db_status,
    })
}

#[tauri::command]
fn get_db_status(state: State<'_, AppState>) -> Result<DbStatus, IpcError> {
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    Ok(db.status()?)
}

fn ensure_stronghold_plugin(app: &AppHandle, state: &AppState) -> Result<(), IpcError> {
    if !state.vault_initialized.swap(true, Ordering::AcqRel) {
        let t0 = Instant::now();
        let salt_path = state.data_dir.join("stronghold_salt.txt");
        if let Err(err) = app.plugin(tauri_plugin_stronghold::Builder::with_argon2(&salt_path).build())
        {
            state.vault_initialized.store(false, Ordering::Release);
            return Err(IpcError {
                code: "VAULT_INIT_ERROR".to_string(),
                message: err.to_string(),
            });
        }
        eprintln!(
            "[startup-timing] lazy Stronghold plugin initialized in {:.2}ms",
            t0.elapsed().as_secs_f64() * 1000.0
        );
    }
    Ok(())
}

#[tauri::command]
fn ensure_vault_ready(app: AppHandle, state: State<'_, AppState>) -> Result<(), IpcError> {
    ensure_stronghold_plugin(&app, &state)
}

#[tauri::command]
fn get_vault_salt_info(app: AppHandle, state: State<'_, AppState>) -> Result<String, IpcError> {
    ensure_stronghold_plugin(&app, &state)?;
    let vault_path = state.data_dir.join("stronghold.snapshot");
    Ok(vault_path.to_string_lossy().into_owned())
}

#[tauri::command]
async fn collect_core_telemetry(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Phase1Telemetry, IpcError> {
    let scan_id = new_uuid_v7();
    let started_at = chrono::Utc::now().timestamp();

    let telemetry = run_phase1_collectors(&scan_id, Vec::new(), |progress| {
        let _ = app.emit("scan:progress", progress);
    })
    .await?;

    let scan = ScanRecord {
        scan_id: scan_id.clone(),
        started_at,
        completed_at: Some(chrono::Utc::now().timestamp()),
        status: "COMPLETED".to_string(),
        host_os: telemetry.os.host_os.clone(),
        os_version: telemetry.os.os_version.clone(),
        kernel_version: telemetry.os.kernel_version.clone(),
        overall_score: None,
        critical_count: 0,
        high_count: 0,
        medium_count: 0,
        low_count: 0,
        report_sha256: None,
    };

    let mut db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    db.insert_scan(&scan)?;
    db.insert_assets(&telemetry.assets)?;

    Ok(telemetry)
}

#[tauri::command]
async fn start_full_audit(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<FullAuditResult, IpcError> {
    let (started_at, telemetry) = run_full_audit_pipeline(Vec::new(), |progress| {
        let _ = app.emit("scan:progress", progress);
    })
    .await?;

    let result = {
        let mut db = state.db.lock().map_err(|_| IpcError {
            code: "LOCK_POISONED".to_string(),
            message: "Database lock poisoned".to_string(),
        })?;
        evaluate_and_persist_scan(&mut db, started_at, &telemetry)?
    };

    let _ = app.emit(
        "scan:progress",
        ScanProgress {
            phase: "COMPLETE".to_string(),
            percent: 100,
            message: format!(
                "Audit complete: score {}/100 ({} findings, {} attack paths)",
                result.risk_summary.overall_score,
                result.findings.len(),
                result.attack_paths.len()
            ),
        },
    );

    Ok(result)
}

#[tauri::command]
fn get_scan_history(state: State<'_, AppState>) -> Result<Vec<ScanRecord>, IpcError> {
    let t0 = Instant::now();
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    let scans = db.list_scans()?;
    eprintln!(
        "[startup-timing] ipc get_scan_history ({} scans) completed in {:.2}ms",
        scans.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    Ok(scans)
}

#[tauri::command]
fn get_scan_details(
    state: State<'_, AppState>,
    scan_id: String,
) -> Result<ScanDetailsResponse, IpcError> {
    let t0 = Instant::now();
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    let scans = db.list_scans()?;
    let scan = scans
        .into_iter()
        .find(|s| s.scan_id == scan_id)
        .ok_or_else(|| IpcError {
            code: "NOT_FOUND".to_string(),
            message: format!("Scan {scan_id} not found"),
        })?;
    let assets = db.list_assets_for_scan(&scan_id)?;
    let findings = db.list_findings_for_scan(&scan_id)?;
    let attack_paths = db.list_attack_paths_for_scan(&scan_id)?;
    eprintln!(
        "[startup-timing] ipc get_scan_details ({} assets, {} findings) completed in {:.2}ms",
        assets.len(),
        findings.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    Ok(ScanDetailsResponse {
        scan,
        assets,
        findings,
        attack_paths,
    })
}

#[tauri::command]
fn get_scan_diff(
    state: State<'_, AppState>,
    baseline_scan_id: String,
    current_scan_id: String,
) -> Result<DriftDiff, IpcError> {
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    Ok(compute_scan_diff(&db, &baseline_scan_id, &current_scan_id)?)
}

#[tauri::command]
fn check_preflight_mcp(
    file_name: String,
    content: String,
) -> Result<PreflightCheckResult, IpcError> {
    Ok(check_preflight_content(&file_name, &content)?)
}

#[tauri::command]
async fn scan_agentic_app_folder(folder_path: String) -> Result<PreflightCheckResult, IpcError> {
    let trimmed = folder_path.trim().to_string();
    if trimmed.is_empty() {
        return Err(IpcError {
            code: "VALIDATION_ERROR".to_string(),
            message: "Project folder path cannot be empty".to_string(),
        });
    }
    tokio::task::spawn_blocking(move || scan_agentic_project_folder(&PathBuf::from(&trimmed)))
        .await
        .map_err(|e| IpcError {
            code: "TASK_JOIN_ERROR".to_string(),
            message: e.to_string(),
        })?
        .map_err(Into::into)
}

#[tauri::command]
async fn inspect_model_weights(target_path: String) -> Result<ModelWeightInspectionResult, IpcError> {
    let trimmed = target_path.trim().to_string();
    if trimmed.is_empty() {
        return Err(IpcError {
            code: "VALIDATION_ERROR".to_string(),
            message: "Target .safetensors file or model folder path cannot be empty".to_string(),
        });
    }
    tokio::task::spawn_blocking(move || inspect_model_with_provenance(&PathBuf::from(&trimmed)))
        .await
        .map_err(|e| IpcError {
            code: "TASK_JOIN_ERROR".to_string(),
            message: e.to_string(),
        })?
        .map_err(|msg| IpcError {
            code: "MODEL_INSPECT_ERROR".to_string(),
            message: msg,
        })
}

#[tauri::command]
async fn diff_model_weights(
    clean_path: String,
    suspect_path: String,
) -> Result<ModelWeightDiffResult, IpcError> {
    let clean = clean_path.trim().to_string();
    let suspect = suspect_path.trim().to_string();
    if clean.is_empty() || suspect.is_empty() {
        return Err(IpcError {
            code: "VALIDATION_ERROR".to_string(),
            message: "Both clean reference and suspect .safetensors file/folder paths are required"
                .to_string(),
        });
    }
    tokio::task::spawn_blocking(move || {
        core_diff_model_weights(&PathBuf::from(&clean), &PathBuf::from(&suspect))
    })
    .await
    .map_err(|e| IpcError {
        code: "TASK_JOIN_ERROR".to_string(),
        message: e.to_string(),
    })?
    .map_err(|msg| IpcError {
        code: "MODEL_DIFF_ERROR".to_string(),
        message: msg,
    })
}

fn recalculate_scan_after_suppression(
    db: &DatabaseManager,
    scan_id: &str,
) -> Result<Option<ScanRecord>, IpcError> {
    let findings = db.list_findings_for_scan(scan_id)?;
    let attack_paths = db.list_attack_paths_for_scan(scan_id)?;
    let suppressions = db.list_suppressions()?;
    let now = chrono::Utc::now().timestamp();
    let summary = compute_risk_summary(&findings, &attack_paths, &suppressions, now);
    db.update_scan_scores(
        scan_id,
        summary.overall_score,
        summary.critical_count,
        summary.high_count,
        summary.medium_count,
        summary.low_count,
    )?;
    Ok(db.list_scans()?.into_iter().find(|s| s.scan_id == scan_id))
}

#[tauri::command]
fn upsert_suppression(
    state: State<'_, AppState>,
    fingerprint: String,
    status: String,
    justification: String,
    expires_at: Option<i64>,
    scan_id: Option<String>,
) -> Result<Option<ScanRecord>, IpcError> {
    if justification.trim().is_empty() {
        return Err(IpcError {
            code: "VALIDATION_ERROR".to_string(),
            message: "Suppression justification is mandatory".to_string(),
        });
    }
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    db.upsert_suppression(&SuppressionRecord {
        fingerprint,
        status,
        justification,
        created_at: chrono::Utc::now().timestamp(),
        expires_at,
    })?;
    if let Some(sid) = scan_id.as_deref() {
        return recalculate_scan_after_suppression(&db, sid);
    }
    Ok(None)
}

fn require_enterprise_feature(feature: &str) -> Result<(), IpcError> {
    license::get_current_license_status()
        .require_feature(feature)
        .map_err(|e| IpcError {
            code: "ENTERPRISE_LICENSE_REQUIRED".to_string(),
            message: e.to_string(),
        })
}

#[tauri::command]
fn bulk_upsert_suppressions(
    state: State<'_, AppState>,
    fingerprints: Vec<String>,
    status: String,
    justification: String,
    expires_at: Option<i64>,
    scan_id: Option<String>,
) -> Result<Option<ScanRecord>, IpcError> {
    require_enterprise_feature("auto_patch")?;
    if fingerprints.is_empty() {
        return Err(IpcError {
            code: "VALIDATION_ERROR".to_string(),
            message: "Select at least one finding to suppress".to_string(),
        });
    }
    if justification.trim().is_empty() {
        return Err(IpcError {
            code: "VALIDATION_ERROR".to_string(),
            message: "Suppression justification is mandatory".to_string(),
        });
    }
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    let now = chrono::Utc::now().timestamp();
    for fp in fingerprints {
        db.upsert_suppression(&SuppressionRecord {
            fingerprint: fp,
            status: status.clone(),
            justification: justification.clone(),
            created_at: now,
            expires_at,
        })?;
    }
    if let Some(sid) = scan_id.as_deref() {
        return recalculate_scan_after_suppression(&db, sid);
    }
    Ok(None)
}

#[tauri::command]
fn delete_suppression(
    state: State<'_, AppState>,
    fingerprint: String,
    scan_id: Option<String>,
) -> Result<Option<ScanRecord>, IpcError> {
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    db.delete_suppression(&fingerprint)?;
    if let Some(sid) = scan_id.as_deref() {
        return recalculate_scan_after_suppression(&db, sid);
    }
    Ok(None)
}

#[tauri::command]
fn list_suppressions(state: State<'_, AppState>) -> Result<Vec<SuppressionRecord>, IpcError> {
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    Ok(db.list_suppressions()?)
}

#[tauri::command]
fn list_scan_assets(
    state: State<'_, AppState>,
    scan_id: String,
) -> Result<Vec<AssetRecord>, IpcError> {
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    Ok(db.list_assets_for_scan(&scan_id)?)
}

#[tauri::command]
async fn get_sidecar_status(state: State<'_, AppState>) -> Result<SidecarStatus, IpcError> {
    let mut sc = state.sidecar.lock().await;
    Ok(sc.status())
}

#[tauri::command]
async fn start_local_sidecar(
    state: State<'_, AppState>,
    binary_path: String,
    model_path: String,
    use_gpu: bool,
) -> Result<SidecarStatus, IpcError> {
    let mut sc = state.sidecar.lock().await;
    Ok(sc
        .start(PathBuf::from(binary_path), PathBuf::from(model_path), use_gpu)
        .await?)
}

#[tauri::command]
async fn stop_local_sidecar(state: State<'_, AppState>) -> Result<SidecarStatus, IpcError> {
    let mut sc = state.sidecar.lock().await;
    sc.stop();
    Ok(sc.status())
}

#[tauri::command]
async fn test_local_sidecar_connection(state: State<'_, AppState>) -> Result<String, IpcError> {
    let status = {
        let mut sc = state.sidecar.lock().await;
        sc.status()
    };
    if let Some(port) = status.port {
        let ok = check_local_health(port).await;
        if ok {
            Ok(format!("Loopback sidecar healthy on http://127.0.0.1:{port}/health"))
        } else {
            Err(IpcError {
                code: "SIDECAR_UNREACHABLE".to_string(),
                message: format!("Loopback sidecar on port {port} did not respond within 500ms"),
            })
        }
    } else {
        Err(IpcError {
            code: "SIDECAR_STOPPED".to_string(),
            message: "Local llama-server sidecar is currently stopped. Deterministic rule-based synthesis remains active.".to_string(),
        })
    }
}

#[tauri::command]
async fn explain_scan_findings(
    state: State<'_, AppState>,
    scan_id: String,
    finding_ids: Option<Vec<String>>,
) -> Result<Vec<StructuredRemediation>, IpcError> {
    let findings = {
        let db = state.db.lock().map_err(|_| IpcError {
            code: "LOCK_POISONED".to_string(),
            message: "Database lock poisoned".to_string(),
        })?;
        let mut all = db.list_findings_for_scan(&scan_id)?;
        if let Some(ids) = finding_ids {
            all.retain(|f| ids.contains(&f.finding_id));
        }
        all
    };

    let endpoint = {
        let mut sc = state.sidecar.lock().await;
        if sc.status().running {
            sc.endpoint_url()
        } else {
            None
        }
    };

    let ctx = current_redaction_context();
    let explanations = explain_findings_local(endpoint.as_deref(), &findings, &ctx).await?;

    {
        let db = state.db.lock().map_err(|_| IpcError {
            code: "LOCK_POISONED".to_string(),
            message: "Database lock poisoned".to_string(),
        })?;
        for exp in &explanations {
            db.update_finding_ai_enrichment(
                &exp.finding_id,
                &exp.plain_english_risk,
                exp.safe_command.as_deref(),
            )?;
        }
    }

    Ok(explanations)
}

#[tauri::command]
async fn synthesize_executive_brief(
    state: State<'_, AppState>,
    scan_id: String,
    provider: LlmProviderMode,
    api_key: String,
) -> Result<ExecutiveBrief, IpcError> {
    if !matches!(provider, LlmProviderMode::LocalSidecar) {
        require_enterprise_feature("byok_cloud")?;
    }
    let (score, findings) = {
        let db = state.db.lock().map_err(|_| IpcError {
            code: "LOCK_POISONED".to_string(),
            message: "Database lock poisoned".to_string(),
        })?;
        let scans = db.list_scans()?;
        let score = scans
            .into_iter()
            .find(|s| s.scan_id == scan_id)
            .and_then(|s| s.overall_score)
            .unwrap_or(100);
        let findings = db.list_findings_for_scan(&scan_id)?;
        (score, findings)
    };

    let ctx = current_redaction_context();
    Ok(synthesize_executive_brief_byok(&provider, &api_key, score, &findings, &ctx).await?)
}

#[tauri::command]
fn redact_preview(input: String) -> Result<String, IpcError> {
    let ctx = current_redaction_context();
    let mut vault = TokenVault::new();
    let redacted = FourStageRedactor::redact(&input, &ctx, &mut vault);
    vault.wipe();
    Ok(redacted)
}

#[tauri::command]
fn export_report(
    state: State<'_, AppState>,
    scan_id: String,
    format: ReportFormat,
    sanitize: bool,
    min_severity: Option<String>,
) -> Result<ExportedReport, IpcError> {
    match format {
        ReportFormat::Aibom => require_enterprise_feature("aibom")?,
        ReportFormat::Sarif => require_enterprise_feature("pdf_sarif")?,
        ReportFormat::Html | ReportFormat::Json | ReportFormat::Cyclonedx => {}
    }
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    let ctx = current_redaction_context();
    Ok(export_scan_report(
        &db,
        &scan_id,
        format,
        sanitize,
        min_severity.as_deref(),
        &ctx,
    )?)
}

#[tauri::command]
fn export_preflight_report(
    result: PreflightCheckResult,
    format: ReportFormat,
    for_pdf: Option<bool>,
) -> Result<ExportedReport, IpcError> {
    if for_pdf.unwrap_or(false) {
        require_enterprise_feature("pdf_sarif")?;
    }
    let ctx = current_redaction_context();
    Ok(core_export_preflight_report(&result, format, &ctx)?)
}

#[tauri::command]
fn export_lazarus_report(
    input: LazarusReportInput,
    format: ReportFormat,
    for_pdf: Option<bool>,
) -> Result<ExportedReport, IpcError> {
    if for_pdf.unwrap_or(false) {
        require_enterprise_feature("pdf_sarif")?;
    }
    let ctx = current_redaction_context();
    Ok(core_export_lazarus_report(&input, format, &ctx)?)
}

#[tauri::command]
fn save_exported_report_file(file_path: String, content: String) -> Result<String, IpcError> {
    let trimmed = file_path.trim();
    if trimmed.is_empty() {
        return Err(IpcError {
            code: "VALIDATION_ERROR".to_string(),
            message: "Save path cannot be empty".to_string(),
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.ends_with(".html") || lower.ends_with(".json")) {
        return Err(IpcError {
            code: "VALIDATION_ERROR".to_string(),
            message: "Exported report path must end with .html or .json".to_string(),
        });
    }
    let path = PathBuf::from(trimmed);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(AppError::Io)?;
    }
    std::fs::write(&path, content.as_bytes()).map_err(AppError::Io)?;
    Ok(path.to_string_lossy().into_owned())
}

#[tauri::command]
fn open_browser_extension_settings(
    browser: String,
    extension_id: String,
) -> Result<String, IpcError> {
    Ok(launch_browser_extension_settings(&browser, &extension_id)?)
}

#[tauri::command]
fn quarantine_file(file_path: String) -> Result<QuarantineManifest, IpcError> {
    let root = default_quarantine_root()?;
    Ok(quarantine_file_in_root(&root, std::path::Path::new(&file_path))?)
}

#[tauri::command]
fn restore_quarantined_file(quarantine_id: String) -> Result<QuarantineManifest, IpcError> {
    let root = default_quarantine_root()?;
    Ok(restore_quarantined_file_in_root(&root, &quarantine_id)?)
}

#[tauri::command]
fn list_quarantined_files() -> Result<Vec<QuarantineManifest>, IpcError> {
    let root = default_quarantine_root()?;
    Ok(list_quarantined_files_in_root(&root)?)
}

#[tauri::command]
fn preview_config_patch(
    state: State<'_, AppState>,
    finding_id: String,
) -> Result<ConfigPatchPreview, IpcError> {
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    let finding = db.find_finding_by_id(&finding_id)?;
    Ok(preview_config_patch_for_finding(&finding)?)
}

#[tauri::command]
fn apply_config_patch(
    state: State<'_, AppState>,
    finding_id: String,
) -> Result<ConfigPatchPreview, IpcError> {
    require_enterprise_feature("auto_patch")?;
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    let finding = db.find_finding_by_id(&finding_id)?;
    Ok(apply_config_patch_for_finding(&finding)?)
}

#[tauri::command]
fn get_license_status() -> license::LicenseStatus {
    license::get_current_license_status()
}

#[tauri::command]
fn activate_license(license_key: String) -> Result<license::LicenseStatus, IpcError> {
    license::activate_current_license(&license_key).map_err(|e| IpcError {
        code: "LICENSE_ERROR".to_string(),
        message: e.to_string(),
    })
}

#[tauri::command]
fn get_org_policy() -> Result<OrgPolicyStatus, IpcError> {
    let path = default_org_policy_path()?;
    let raw_yaml = if path.is_file() {
        std::fs::read_to_string(&path).ok()
    } else {
        None
    };
    let policy = load_org_policy_from_path(&path)?;
    Ok(OrgPolicyStatus {
        policy_loaded: policy.is_some(),
        policy_path: path.to_string_lossy().into_owned(),
        policy,
        raw_yaml,
    })
}

#[tauri::command]
fn save_org_policy(yaml_content: String) -> Result<OrgPolicyStatus, IpcError> {
    require_enterprise_feature("org_policy")?;
    let path = default_org_policy_path()?;
    let policy = save_org_policy_yaml(&path, &yaml_content)?;
    Ok(OrgPolicyStatus {
        policy_loaded: true,
        policy_path: path.to_string_lossy().into_owned(),
        policy: Some(policy),
        raw_yaml: Some(yaml_content),
    })
}

#[tauri::command]
fn import_org_policy_file(file_path: String) -> Result<OrgPolicyStatus, IpcError> {
    require_enterprise_feature("org_policy")?;
    let raw = std::fs::read_to_string(file_path.trim()).map_err(AppError::Io)?;
    let path = default_org_policy_path()?;
    let policy = save_org_policy_yaml(&path, &raw)?;
    Ok(OrgPolicyStatus {
        policy_loaded: true,
        policy_path: path.to_string_lossy().into_owned(),
        policy: Some(policy),
        raw_yaml: Some(raw),
    })
}

#[tauri::command]
fn clear_org_policy() -> Result<OrgPolicyStatus, IpcError> {
    let path = default_org_policy_path()?;
    if path.is_file() {
        std::fs::remove_file(&path).map_err(AppError::Io)?;
    }
    Ok(OrgPolicyStatus {
        policy_loaded: false,
        policy_path: path.to_string_lossy().into_owned(),
        policy: None,
        raw_yaml: None,
    })
}

#[tauri::command]
fn verify_finding_fix(
    state: State<'_, AppState>,
    finding_id: String,
) -> Result<VerifyFixResult, IpcError> {
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    let finding = db.find_finding_by_id(&finding_id)?;
    Ok(verify_network_exposure_closed(&finding)?)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let setup_start = Instant::now();
            // Only initialize the auto-updater when `plugins.updater` (pubkey + endpoints)
            // is configured in tauri.conf.json; air-gapped / dev runs skip it cleanly.
            if app.config().plugins.0.contains_key("updater") {
                app.handle()
                    .plugin(tauri_plugin_updater::Builder::new().build())?;
            }

            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("axolabs-security-studio"));
            std::fs::create_dir_all(&data_dir)?;

            // Fast DB handle open (schemas/WAL only); defer threat-intel seeding and YAML rule
            // pre-loading to a background thread so `setup()` returns in single-digit milliseconds.
            // Stronghold Argon2 vault is lazy-loaded only when AI & Vault / BYOK is accessed.
            let db = DatabaseManager::open_in_dir_fast(&data_dir)
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;
            let preloaded_rules = Arc::new(Mutex::new(None));

            app.manage(AppState {
                db: Mutex::new(db),
                sidecar: tokio::sync::Mutex::new(LlamaSidecarManager::new()),
                data_dir: data_dir.clone(),
                vault_initialized: AtomicBool::new(false),
                preloaded_rules: Arc::clone(&preloaded_rules),
            });

            tauri::async_runtime::spawn_blocking(move || {
                let bg_start = Instant::now();
                if let Err(err) = DatabaseManager::seed_threat_intel_in_dir(&data_dir) {
                    eprintln!("[startup-timing] background threat_intel seed warning: {err}");
                }
                if let Ok(rules) = load_rules(None) {
                    if let Ok(mut guard) = preloaded_rules.lock() {
                        *guard = Some(rules);
                    }
                }
                eprintln!(
                    "[startup-timing] background seed + rules preload completed in {:.2}ms",
                    bg_start.elapsed().as_secs_f64() * 1000.0
                );
            });

            eprintln!(
                "[startup-timing] Tauri setup() finished in {:.2}ms",
                setup_start.elapsed().as_secs_f64() * 1000.0
            );
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            health_check,
            get_db_status,
            ensure_vault_ready,
            get_vault_salt_info,
            collect_core_telemetry,
            start_full_audit,
            get_scan_history,
            get_scan_details,
            get_scan_diff,
            check_preflight_mcp,
            scan_agentic_app_folder,
            inspect_model_weights,
            diff_model_weights,
            upsert_suppression,
            bulk_upsert_suppressions,
            delete_suppression,
            list_suppressions,
            list_scan_assets,
            get_sidecar_status,
            start_local_sidecar,
            stop_local_sidecar,
            test_local_sidecar_connection,
            explain_scan_findings,
            synthesize_executive_brief,
            redact_preview,
            export_report,
            export_preflight_report,
            export_lazarus_report,
            save_exported_report_file,
            open_browser_extension_settings,
            quarantine_file,
            restore_quarantined_file,
            list_quarantined_files,
            preview_config_patch,
            apply_config_patch,
            verify_finding_fix,
            get_license_status,
            activate_license,
            get_org_policy,
            save_org_policy,
            import_org_policy_file,
            clear_org_policy,
        ])
        .build(tauri::generate_context!());

    match app {
        Ok(app) => {
            app.run(|app_handle, event| {
                if let RunEvent::Exit = event {
                    if let Some(state) = app_handle.try_state::<AppState>() {
                        if let Ok(mut sc) = state.sidecar.try_lock() {
                            sc.stop();
                        }
                    }
                }
            });
        }
        Err(e) => {
            eprintln!("Fatal Tauri build error: {e}");
        }
    }
}
