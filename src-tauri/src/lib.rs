pub use aegis_core::{ai, collectors, db, engine, error, reporting};

use aegis_core::ai::llm_client::{
    explain_findings_local, synthesize_executive_brief_byok, ExecutiveBrief, LlmProviderMode,
    StructuredRemediation,
};
use aegis_core::ai::redactor::{FourStageRedactor, RedactionContext, TokenVault};
use aegis_core::ai::sidecar::{LlamaSidecarManager, SidecarStatus};
use aegis_core::collectors::{run_phase1_collectors, Phase1Telemetry, ScanProgress};
use aegis_core::db::{
    new_uuid_v7, AssetRecord, AttackPathRecord, DatabaseManager, DbStatus, FindingRecord,
    ScanRecord, SuppressionRecord,
};
use aegis_core::engine::drift_engine::{compute_scan_diff, DriftDiff};
use aegis_core::engine::rule_evaluator::{
    check_preflight_content, load_rules, PreflightCheckResult, RuleDefinition,
};
use aegis_core::engine::{evaluate_and_persist_scan, run_full_audit_pipeline, FullAuditResult};
use aegis_core::error::AppError;
use aegis_core::reporting::{export_scan_report, ExportedReport, ReportFormat};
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
fn upsert_suppression(
    state: State<'_, AppState>,
    fingerprint: String,
    status: String,
    justification: String,
    expires_at: Option<i64>,
) -> Result<(), IpcError> {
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
    Ok(())
}

#[tauri::command]
fn delete_suppression(state: State<'_, AppState>, fingerprint: String) -> Result<(), IpcError> {
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    db.delete_suppression(&fingerprint)?;
    Ok(())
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
) -> Result<ExportedReport, IpcError> {
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    let ctx = current_redaction_context();
    Ok(export_scan_report(&db, &scan_id, format, sanitize, &ctx)?)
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
            upsert_suppression,
            delete_suppression,
            list_suppressions,
            list_scan_assets,
            get_sidecar_status,
            start_local_sidecar,
            stop_local_sidecar,
            explain_scan_findings,
            synthesize_executive_brief,
            redact_preview,
            export_report,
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
