pub mod ai_collector;
pub mod model_provenance;
pub mod model_scanner;
pub mod network_collector;
pub mod os_collector;
pub mod secrets_scanner;
pub mod software_collector;
pub mod weight_inspector;

use crate::db::{new_uuid_v7, AssetRecord, DatabaseManager, ScanRecord};
use crate::error::AppResult;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub type NormalizedAsset = AssetRecord;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub phase: String,
    pub percent: u8,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Phase1Telemetry {
    pub scan_id: String,
    pub os: os_collector::OsTelemetry,
    pub sockets: Vec<network_collector::ListeningSocket>,
    pub packages: Vec<software_collector::PackageAsset>,
    pub browser_extensions: Vec<software_collector::BrowserExtension>,
    pub assets: Vec<NormalizedAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullTelemetry {
    pub scan_id: String,
    pub os: os_collector::OsTelemetry,
    pub sockets: Vec<network_collector::ListeningSocket>,
    pub packages: Vec<software_collector::PackageAsset>,
    pub browser_extensions: Vec<software_collector::BrowserExtension>,
    pub ai: ai_collector::AiDiscoveryTelemetry,
    pub models: Vec<model_scanner::ModelScanResult>,
    pub secrets: Vec<secrets_scanner::SecretFinding>,
    pub assets: Vec<NormalizedAsset>,
}

/// Deterministic SHA256 identifier scoped to `scan_id` for normalized assets.
pub fn compute_asset_id(scan_id: &str, asset_type: &str, name: &str, location: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(scan_id.as_bytes());
    hasher.update(b"|");
    hasher.update(asset_type.as_bytes());
    hasher.update(b"|");
    hasher.update(name.as_bytes());
    hasher.update(b"|");
    hasher.update(location.as_bytes());
    hex::encode(hasher.finalize())
}

/// Run OS, Network, and Software/Extension collectors concurrently via `tokio::join!`.
pub async fn run_phase1_collectors<F>(
    scan_id: &str,
    extra_lockfile_roots: Vec<PathBuf>,
    mut on_progress: F,
) -> AppResult<Phase1Telemetry>
where
    F: FnMut(ScanProgress) + Send,
{
    on_progress(ScanProgress {
        phase: "COLLECT_CORE".to_string(),
        percent: 10,
        message: "Collecting OS posture, listening sockets, and software inventory...".to_string(),
    });

    let os_task = tokio::task::spawn_blocking(|| os_collector::collect_os_telemetry(None));
    let net_task = tokio::task::spawn_blocking(network_collector::collect_listening_sockets);
    let sw_task = tokio::task::spawn_blocking(move || {
        software_collector::collect_software_and_extensions(&extra_lockfile_roots)
    });

    let (os_res, net_res, sw_res) = tokio::join!(os_task, net_task, sw_task);

    let os = os_res.map_err(|e| crate::error::AppError::Validation(e.to_string()))??;
    let sockets = net_res.map_err(|e| crate::error::AppError::Validation(e.to_string()))??;
    let (packages, browser_extensions) =
        sw_res.map_err(|e| crate::error::AppError::Validation(e.to_string()))??;

    let mut assets = Vec::new();
    assets.extend(os_collector::os_telemetry_to_assets(scan_id, &os));
    assets.extend(network_collector::sockets_to_assets(scan_id, &sockets));
    assets.extend(software_collector::software_to_assets(
        scan_id,
        &packages,
        &browser_extensions,
    ));

    on_progress(ScanProgress {
        phase: "COLLECT_CORE".to_string(),
        percent: 100,
        message: format!("Collected {} normalized host assets", assets.len()),
    });

    Ok(Phase1Telemetry {
        scan_id: scan_id.to_string(),
        os,
        sockets,
        packages,
        browser_extensions,
        assets,
    })
}

/// Run all Phase 1 + Phase 2 collectors in parallel (`tokio::join!`), including AI/MCP, model, and secret scanners.
pub async fn run_all_collectors<F>(
    scan_id: &str,
    extra_roots: Vec<PathBuf>,
    mut on_progress: F,
) -> AppResult<FullTelemetry>
where
    F: FnMut(ScanProgress) + Send,
{
    on_progress(ScanProgress {
        phase: "COLLECT_ALL".to_string(),
        percent: 15,
        message: "Running OS, network, software, MCP, model, and secret collectors...".to_string(),
    });

    let roots_sw = extra_roots.clone();
    let roots_mcp = extra_roots.clone();
    let roots_shadow = extra_roots.clone();
    let roots_agents = extra_roots.clone();
    let roots_models = extra_roots.clone();
    let roots_secrets = extra_roots;

    let os_task = tokio::task::spawn_blocking(|| os_collector::collect_os_telemetry(None));
    let net_task = tokio::task::spawn_blocking(network_collector::collect_listening_sockets);
    let sw_task = tokio::task::spawn_blocking(move || {
        software_collector::collect_software_and_extensions(&roots_sw)
    });
    let mcp_task =
        tokio::task::spawn_blocking(move || ai_collector::discover_mcp_configs(&roots_mcp));
    let shadow_task =
        tokio::task::spawn_blocking(move || ai_collector::discover_shadow_ai_packages(&roots_shadow));
    let agents_task =
        tokio::task::spawn_blocking(move || ai_collector::discover_agent_configs(&roots_agents));
    let models_task = tokio::task::spawn_blocking(move || {
        model_scanner::scan_default_model_directories(&roots_models)
    });
    let secrets_task = tokio::task::spawn_blocking(move || {
        secrets_scanner::scan_default_secret_locations(&roots_secrets)
    });

    let (os_res, net_res, sw_res, mcp_res, shadow_res, agents_res, models_res, secrets_res) =
        tokio::join!(
            os_task,
            net_task,
            sw_task,
            mcp_task,
            shadow_task,
            agents_task,
            models_task,
            secrets_task
        );

    let os = os_res.map_err(|e| crate::error::AppError::Validation(e.to_string()))??;
    let sockets = net_res.map_err(|e| crate::error::AppError::Validation(e.to_string()))??;
    let (packages, browser_extensions) =
        sw_res.map_err(|e| crate::error::AppError::Validation(e.to_string()))??;
    let mcp_servers = mcp_res.map_err(|e| crate::error::AppError::Validation(e.to_string()))?;
    let shadow_ai_packages =
        shadow_res.map_err(|e| crate::error::AppError::Validation(e.to_string()))?;
    let agent_configs =
        agents_res.map_err(|e| crate::error::AppError::Validation(e.to_string()))?;
    let models = models_res.map_err(|e| crate::error::AppError::Validation(e.to_string()))?;
    let secrets = secrets_res.map_err(|e| crate::error::AppError::Validation(e.to_string()))?;

    on_progress(ScanProgress {
        phase: "PROBE_ENDPOINTS".to_string(),
        percent: 70,
        message: "Probing discovered local LLM and Vector DB endpoints...".to_string(),
    });

    let ai_endpoints = ai_collector::detect_and_probe_ai_endpoints(&sockets).await;
    let ai = ai_collector::AiDiscoveryTelemetry {
        mcp_servers,
        ai_endpoints,
        shadow_ai_packages,
        agent_configs,
    };

    let mut assets = Vec::new();
    assets.extend(os_collector::os_telemetry_to_assets(scan_id, &os));
    assets.extend(network_collector::sockets_to_assets(scan_id, &sockets));
    assets.extend(software_collector::software_to_assets(
        scan_id,
        &packages,
        &browser_extensions,
    ));
    assets.extend(ai_collector::ai_discovery_to_assets(scan_id, &ai));
    assets.extend(model_scanner::models_to_assets(scan_id, &models));

    on_progress(ScanProgress {
        phase: "COLLECT_ALL".to_string(),
        percent: 100,
        message: format!(
            "Collected {} assets, {} model artifacts, {} secret hits",
            assets.len(),
            models.len(),
            secrets.len()
        ),
    });

    Ok(FullTelemetry {
        scan_id: scan_id.to_string(),
        os,
        sockets,
        packages,
        browser_extensions,
        ai,
        models,
        secrets,
        assets,
    })
}

/// Execute Phase 1 telemetry collection and persist scan + normalized assets to `audit_state.db`.
pub async fn run_and_persist_phase1<F>(
    db: &mut DatabaseManager,
    extra_lockfile_roots: Vec<PathBuf>,
    on_progress: F,
) -> AppResult<Phase1Telemetry>
where
    F: FnMut(ScanProgress) + Send,
{
    let scan_id = new_uuid_v7();
    let started_at = chrono::Utc::now().timestamp();
    let telemetry = run_phase1_collectors(&scan_id, extra_lockfile_roots, on_progress).await?;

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

    db.insert_scan(&scan)?;
    db.insert_assets(&telemetry.assets)?;
    Ok(telemetry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_parallel_phase1_orchestration_and_persistence() {
        let mut db = DatabaseManager::open_in_memory().expect("in memory db");
        let mut events = Vec::new();
        let telemetry = run_and_persist_phase1(&mut db, Vec::new(), |evt| {
            events.push(evt);
        })
        .await
        .expect("phase 1 run");

        assert!(!events.is_empty());
        assert_eq!(events.last().expect("last").percent, 100);
        assert!(!telemetry.assets.is_empty());

        let persisted = db
            .list_assets_for_scan(&telemetry.scan_id)
            .expect("list assets");
        assert_eq!(persisted.len(), telemetry.assets.len());
    }
}
