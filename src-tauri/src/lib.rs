pub use aegis_core::{collectors, db, error};

use aegis_core::collectors::{run_all_collectors, run_phase1_collectors, FullTelemetry, Phase1Telemetry};
use aegis_core::db::{new_uuid_v7, AssetRecord, DatabaseManager, DbStatus, ScanRecord};
use aegis_core::error::AppError;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, Manager, State};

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
    pub data_dir: PathBuf,
}

#[derive(Debug, Serialize)]
pub struct HealthCheckResponse {
    pub status: String,
    pub app_version: String,
    pub host_os: String,
    pub privileged: bool,
    pub db_status: DbStatus,
}

#[tauri::command]
fn health_check(state: State<'_, AppState>) -> Result<HealthCheckResponse, IpcError> {
    let db = state.db.lock().map_err(|_| IpcError {
        code: "LOCK_POISONED".to_string(),
        message: "Database lock poisoned".to_string(),
    })?;
    let db_status = db.status()?;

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

#[tauri::command]
fn get_vault_salt_info(state: State<'_, AppState>) -> Result<String, IpcError> {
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
async fn collect_full_telemetry(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<FullTelemetry, IpcError> {
    let scan_id = new_uuid_v7();
    let started_at = chrono::Utc::now().timestamp();

    let telemetry = run_all_collectors(&scan_id, Vec::new(), |progress| {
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("aegisai-auditor"));
            std::fs::create_dir_all(&data_dir)?;

            let salt_path = data_dir.join("stronghold_salt.txt");
            app.handle().plugin(
                tauri_plugin_stronghold::Builder::with_argon2(&salt_path).build(),
            )?;

            let db = DatabaseManager::open_in_dir(&data_dir)
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;

            app.manage(AppState {
                db: Mutex::new(db),
                data_dir,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            health_check,
            get_db_status,
            get_vault_salt_info,
            collect_core_telemetry,
            collect_full_telemetry,
            list_scan_assets,
        ])
        .run(tauri::generate_context!())
        .unwrap_or_else(|e| {
            eprintln!("Fatal Tauri runtime error: {e}");
        });
}
