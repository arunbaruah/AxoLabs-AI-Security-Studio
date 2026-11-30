use crate::db::{AssetRecord, ScanRecord};
use crate::error::AppResult;
use crate::reporting::compute_sha256;

/// Generate a CycloneDX 1.5 JSON Software & AI Bill of Materials (SBOM / AI-BOM).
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
