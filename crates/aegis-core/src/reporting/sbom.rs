use crate::ai::redactor::{FourStageRedactor, RedactionContext, TokenVault};
use crate::collectors::model_scanner::ModelScanResult;
use crate::db::{AssetRecord, ScanRecord};
use crate::error::AppResult;
use crate::reporting::compute_sha256;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

fn maybe_redact(input: &str, sanitize: bool, ctx: &RedactionContext) -> String {
    if !sanitize {
        return input.to_string();
    }
    let mut vault = TokenVault::new();
    let out = FourStageRedactor::redact(input, ctx, &mut vault);
    vault.wipe();
    out
}

fn sha256_path_fallback(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

/// Generate a CycloneDX 1.5 JSON Software & AI Bill of Materials (SBOM).
pub fn generate_cyclonedx_sbom(
    scan: &ScanRecord,
    assets: &[AssetRecord],
) -> AppResult<(String, String)> {
    let mut components = Vec::new();
    for asset in assets {
        if !matches!(
            asset.asset_type.as_str(),
            "PACKAGE" | "AI_AGENT" | "MODEL_FILE" | "MCP_SERVER"
        ) {
            continue;
        }
        let ctype = match asset.asset_type.as_str() {
            "MODEL_FILE" => "machine-learning-model",
            "AI_AGENT" | "MCP_SERVER" => "application",
            _ => "library",
        };
        components.push(serde_json::json!({
            "type": ctype,
            "bom-ref": asset.asset_id,
            "name": asset.name,
            "version": asset.version.clone().unwrap_or_else(|| "unknown".to_string()),
            "purl": asset.purl,
            "properties": [
                { "name": "axolabs:asset_type", "value": asset.asset_type },
            ]
        }));
    }

    let sbom = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{}", scan.scan_id),
        "version": 1,
        "metadata": {
            "tools": [{
                "vendor": "AxoLabs AI",
                "name": "AxoLabs AI Security Studio",
                "version": "0.1.0"
            }],
            "component": {
                "type": "operating-system",
                "name": scan.host_os,
                "version": scan.os_version
            }
        },
        "components": components
    });

    let serialized = serde_json::to_string_pretty(&sbom)?;
    let sha = compute_sha256(&serialized);
    Ok((serialized, sha))
}

/// Generate a CycloneDX 1.6 JSON AI Bill of Materials (AI-BOM) with model SHA-256 hashes,
/// AI/Agentic SDK PURLs, MCP servers, and local LLM / Vector DB endpoints.
pub fn generate_cyclonedx_aibom(
    scan: &ScanRecord,
    assets: &[AssetRecord],
    sanitize: bool,
    ctx: &RedactionContext,
) -> AppResult<(String, String)> {
    let mut components = Vec::new();

    for asset in assets {
        match asset.asset_type.as_str() {
            "MODEL_FILE" => {
                let model_meta = asset
                    .metadata_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<ModelScanResult>(s).ok());
                let sha = model_meta
                    .as_ref()
                    .and_then(|m| m.sha256.clone())
                    .or_else(|| asset.location.as_deref().and_then(|p| sha256_path_fallback(Path::new(p))));
                let format_str = model_meta
                    .as_ref()
                    .map(|m| format!("{:?}", m.format))
                    .unwrap_or_else(|| "Unknown".to_string());
                let size_bytes = model_meta.as_ref().map(|m| m.file_size_bytes).unwrap_or(0);
                let safe_loc = asset
                    .location
                    .as_deref()
                    .map(|l| maybe_redact(l, sanitize, ctx));

                let mut comp = serde_json::json!({
                    "type": "machine-learning-model",
                    "bom-ref": asset.asset_id,
                    "name": maybe_redact(&asset.name, sanitize, ctx),
                    "version": asset.version.clone().unwrap_or_else(|| "local".to_string()),
                    "modelCard": {
                        "modelParameters": {
                            "format": format_str,
                        }
                    },
                    "properties": [
                        { "name": "axolabs:asset_type", "value": "MODEL_FILE" },
                        { "name": "axolabs:model_format", "value": format_str },
                        { "name": "axolabs:file_size_bytes", "value": size_bytes.to_string() },
                        { "name": "axolabs:location", "value": safe_loc.unwrap_or_default() },
                    ]
                });
                if let Some(h) = sha {
                    comp["hashes"] = serde_json::json!([{
                        "alg": "SHA-256",
                        "content": h
                    }]);
                }
                components.push(comp);
            }
            "PACKAGE" | "AI_AGENT" => {
                let is_frontier = asset.asset_type == "AI_AGENT" || is_frontier_package_name(&asset.name);
                if !is_frontier && asset.purl.is_none() {
                    continue;
                }
                let safe_loc = asset
                    .location
                    .as_deref()
                    .map(|l| maybe_redact(l, sanitize, ctx))
                    .unwrap_or_default();
                components.push(serde_json::json!({
                    "type": "library",
                    "bom-ref": asset.asset_id,
                    "name": asset.name,
                    "version": asset.version.clone().unwrap_or_else(|| "unknown".to_string()),
                    "purl": asset.purl,
                    "properties": [
                        { "name": "axolabs:asset_type", "value": asset.asset_type },
                        { "name": "axolabs:frontier_ai_sdk", "value": is_frontier.to_string() },
                        { "name": "axolabs:location", "value": safe_loc },
                    ]
                }));
            }
            "MCP_SERVER" | "AGENT_CONFIG" | "LLM_ENDPOINT" | "VECTOR_DB" => {
                let safe_name = maybe_redact(&asset.name, sanitize, ctx);
                let safe_loc = asset
                    .location
                    .as_deref()
                    .map(|l| maybe_redact(l, sanitize, ctx))
                    .unwrap_or_default();
                let safe_meta = asset
                    .metadata_json
                    .as_deref()
                    .map(|m| maybe_redact(m, sanitize, ctx))
                    .unwrap_or_default();
                components.push(serde_json::json!({
                    "type": "service",
                    "bom-ref": asset.asset_id,
                    "name": safe_name,
                    "version": asset.version.clone().unwrap_or_else(|| "runtime".to_string()),
                    "properties": [
                        { "name": "axolabs:asset_type", "value": asset.asset_type },
                        { "name": "axolabs:endpoint_or_config", "value": safe_loc },
                        { "name": "axolabs:metadata", "value": safe_meta },
                    ]
                }));
            }
            _ => {}
        }
    }

    let ts = chrono::DateTime::from_timestamp(scan.started_at, 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_default();

    let aibom = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", scan.scan_id),
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {
                "components": [{
                    "type": "application",
                    "publisher": "AxoLabs AI",
                    "name": "AxoLabs AI Security Studio",
                    "version": "0.1.0"
                }]
            },
            "component": {
                "type": "operating-system",
                "name": scan.host_os,
                "version": scan.os_version
            }
        },
        "components": components
    });

    let serialized = serde_json::to_string_pretty(&aibom)?;
    let sha = compute_sha256(&serialized);
    Ok((serialized, sha))
}

fn is_frontier_package_name(name: &str) -> bool {
    let norm = name.trim().to_ascii_lowercase().replace('_', "-");
    matches!(
        norm.as_str(),
        "openai"
            | "anthropic"
            | "@anthropic-ai/sdk"
            | "google-genai"
            | "google-generativeai"
            | "@google/genai"
            | "langchain"
            | "langgraph"
            | "crewai"
            | "autogen"
            | "pyautogen"
            | "autogen-agentchat"
            | "pydantic-ai"
            | "transformers"
            | "llama-cpp-python"
    ) || norm.starts_with("langchain-")
        || norm.starts_with("@langchain/")
}
