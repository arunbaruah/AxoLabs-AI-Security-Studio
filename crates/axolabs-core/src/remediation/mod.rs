use crate::collectors::network_collector::collect_listening_sockets;
use crate::db::{new_uuid_v7, FindingRecord};
use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineManifest {
    pub quarantine_id: String,
    pub original_path: String,
    pub quarantined_file_path: String,
    pub file_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub quarantined_at: i64,
    pub restored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigPatchPreview {
    pub finding_id: String,
    pub rule_id: String,
    pub file_path: String,
    pub summary: String,
    pub unified_diff: String,
    pub has_changes: bool,
    pub backup_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyFixResult {
    pub finding_id: String,
    pub port: u16,
    pub bind_address: String,
    pub verified_closed: bool,
    pub detail: String,
}

/// Strictly validate browser name and alphanumeric extension ID to prevent command/URL injection.
pub fn validate_browser_extension_url(browser: &str, extension_id: &str) -> AppResult<String> {
    let trimmed_id = extension_id.trim();
    if trimmed_id.is_empty()
        || trimmed_id.len() > 64
        || !trimmed_id.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Err(AppError::Validation(
            "Invalid browser extension_id: must be 1-64 ASCII alphanumeric characters".to_string(),
        ));
    }

    let scheme = match browser.trim().to_ascii_lowercase().as_str() {
        "chrome" | "google-chrome" => "chrome://extensions",
        "edge" | "msedge" | "microsoft-edge" => "edge://extensions",
        other => {
            return Err(AppError::Validation(format!(
                "Unsupported browser '{other}' for extension deep-link"
            )));
        }
    };

    Ok(format!("{scheme}/?id={trimmed_id}"))
}

/// Launch Chrome or Edge directly to its extension management URL without shell interpolation.
pub fn launch_browser_extension_settings(browser: &str, extension_id: &str) -> AppResult<String> {
    let url = validate_browser_extension_url(browser, extension_id)?;
    let lower_browser = browser.trim().to_ascii_lowercase();

    #[cfg(target_os = "windows")]
    {
        let candidates: Vec<&str> = if lower_browser.contains("edge") {
            vec![
                "msedge.exe",
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            ]
        } else {
            vec![
                "chrome.exe",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            ]
        };

        let mut launched = false;
        for bin in candidates {
            if Command::new(bin).arg(&url).spawn().is_ok() {
                launched = true;
                break;
            }
        }
        if !launched {
            return Err(AppError::NotFound(format!(
                "Could not locate {browser} executable; copy URL: {url}"
            )));
        }
    }

    #[cfg(target_os = "macos")]
    {
        let app_name = if lower_browser.contains("edge") {
            "Microsoft Edge"
        } else {
            "Google Chrome"
        };
        Command::new("open").args(["-a", app_name, &url]).spawn()?;
    }

    #[cfg(target_os = "linux")]
    {
        let bin = if lower_browser.contains("edge") {
            "microsoft-edge"
        } else {
            "google-chrome"
        };
        if Command::new(bin).arg(&url).spawn().is_err() {
            Command::new("xdg-open").arg(&url).spawn()?;
        }
    }

    Ok(url)
}

pub fn default_quarantine_root() -> AppResult<PathBuf> {
    let home = dirs::home_dir()
        .ok_or_else(|| AppError::NotFound("Unable to resolve user home directory".to_string()))?;
    Ok(home.join(".axolabs").join("quarantine"))
}

fn sha256_file(path: &Path) -> AppResult<(String, u64)> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), size))
}

fn set_non_executable_readonly(path: &Path) -> AppResult<()> {
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_readonly(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o400);
    }
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

fn clear_readonly_for_restore(path: &Path) -> AppResult<()> {
    let mut perms = std::fs::metadata(path)?.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o644);
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
    }
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

/// Move a suspicious model artifact into `~/.axolabs/quarantine/<uuid>/` with `manifest.json`.
pub fn quarantine_file_in_root(
    quarantine_root: &Path,
    file_path: &Path,
) -> AppResult<QuarantineManifest> {
    if !file_path.is_file() {
        return Err(AppError::NotFound(format!(
            "Target file does not exist: {}",
            file_path.display()
        )));
    }
    let ext = file_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(ext.as_str(), "pt" | "pth" | "ckpt" | "bin" | "pkl") {
        return Err(AppError::Validation(format!(
            "Refusing to quarantine unsupported extension '.{ext}' (allowed: .pt, .pth, .ckpt, .bin, .pkl)"
        )));
    }

    let quarantine_id = new_uuid_v7();
    let entry_dir = quarantine_root.join(&quarantine_id);
    std::fs::create_dir_all(&entry_dir)?;

    let (sha256, size_bytes) = sha256_file(file_path)?;
    let file_name = file_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| AppError::Validation("Missing file name".to_string()))?;

    let dest_file = entry_dir.join(&file_name);
    if std::fs::rename(file_path, &dest_file).is_err() {
        std::fs::copy(file_path, &dest_file)?;
        std::fs::remove_file(file_path)?;
    }
    set_non_executable_readonly(&dest_file)?;

    let manifest = QuarantineManifest {
        quarantine_id,
        original_path: file_path.to_string_lossy().into_owned(),
        quarantined_file_path: dest_file.to_string_lossy().into_owned(),
        file_name,
        sha256,
        size_bytes,
        quarantined_at: chrono::Utc::now().timestamp(),
        restored: false,
    };

    let manifest_path = entry_dir.join("manifest.json");
    std::fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
    Ok(manifest)
}

/// Restore a quarantined file back to its original path recorded in `manifest.json`.
pub fn restore_quarantined_file_in_root(
    quarantine_root: &Path,
    quarantine_id: &str,
) -> AppResult<QuarantineManifest> {
    let trimmed_id = quarantine_id.trim();
    if trimmed_id.is_empty()
        || trimmed_id.len() > 64
        || !trimmed_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(AppError::Validation("Invalid quarantine_id".to_string()));
    }

    let entry_dir = quarantine_root.join(trimmed_id);
    let manifest_path = entry_dir.join("manifest.json");
    if !manifest_path.is_file() {
        return Err(AppError::NotFound(format!(
            "Quarantine entry not found: {trimmed_id}"
        )));
    }

    let raw = std::fs::read_to_string(&manifest_path)?;
    let mut manifest: QuarantineManifest = serde_json::from_str(&raw)?;
    let src = PathBuf::from(&manifest.quarantined_file_path);
    let dest = PathBuf::from(&manifest.original_path);

    if !src.is_file() {
        return Err(AppError::NotFound(format!(
            "Quarantined payload missing at {}",
            src.display()
        )));
    }
    if dest.exists() {
        return Err(AppError::Validation(format!(
            "Cannot restore: a file already exists at {}",
            dest.display()
        )));
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }

    clear_readonly_for_restore(&src)?;
    if std::fs::rename(&src, &dest).is_err() {
        std::fs::copy(&src, &dest)?;
        std::fs::remove_file(&src)?;
    }

    manifest.restored = true;
    std::fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
    Ok(manifest)
}

pub fn list_quarantined_files_in_root(quarantine_root: &Path) -> AppResult<Vec<QuarantineManifest>> {
    if !quarantine_root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(quarantine_root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let manifest_path = entry.path().join("manifest.json");
        if manifest_path.is_file() {
            if let Ok(raw) = std::fs::read_to_string(&manifest_path) {
                if let Ok(m) = serde_json::from_str::<QuarantineManifest>(&raw) {
                    if !m.restored {
                        out.push(m);
                    }
                }
            }
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.quarantined_at));
    Ok(out)
}

fn extract_config_path_from_finding(finding: &FindingRecord) -> AppResult<PathBuf> {
    let val: serde_json::Value = serde_json::from_str(&finding.evidence_json)?;
    let path_str = val
        .get("config_path")
        .or_else(|| val.get("file_path"))
        .or_else(|| val.get("path"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AppError::Validation(format!(
                "Finding {} does not reference an editable config file path",
                finding.rule_id
            ))
        })?;
    let p = PathBuf::from(path_str);
    if !p.is_file() {
        return Err(AppError::NotFound(format!(
            "Referenced config file not found on disk: {path_str}"
        )));
    }
    Ok(p)
}

fn patch_agent_config_content(original: &str, path: &Path) -> AppResult<(String, String)> {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.ends_with(".json") {
        let mut val: serde_json::Value = serde_json::from_str(original)?;
        if let Some(obj) = val.as_object_mut() {
            obj.entry("max_iterations".to_string())
                .or_insert(serde_json::json!(15));
            obj.entry("token_budget".to_string())
                .or_insert(serde_json::json!(50000));
        }
        let updated = serde_json::to_string_pretty(&val)?;
        return Ok((
            updated,
            "Added max_iterations: 15 and token_budget: 50000 guardrails".to_string(),
        ));
    }

    let mut lines: Vec<String> = original.lines().map(ToString::to_string).collect();
    let lower_full = original.to_ascii_lowercase();
    let mut added = Vec::new();
    if !lower_full.contains("max_iterations") && !lower_full.contains("recursion_limit") {
        lines.push("max_iterations: 15".to_string());
        added.push("max_iterations: 15");
    }
    if !lower_full.contains("token_budget") && !lower_full.contains("max_tokens") {
        lines.push("token_budget: 50000".to_string());
        added.push("token_budget: 50000");
    }
    let mut updated = lines.join("\n");
    if original.ends_with('\n') {
        updated.push('\n');
    }
    Ok((updated, format!("Added YAML circuit breakers: {}", added.join(", "))))
}

fn patch_mcp_config_content(finding: &FindingRecord, original: &str) -> AppResult<(String, String)> {
    let ev: serde_json::Value = serde_json::from_str(&finding.evidence_json)?;
    let server_name = ev
        .get("server_name")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let mut root: serde_json::Value = serde_json::from_str(original)?;
    let servers_key = if root.get("mcpServers").is_some() {
        "mcpServers"
    } else {
        "servers"
    };

    if let Some(entry) = root
        .get_mut(servers_key)
        .and_then(|s| s.as_object_mut())
        .and_then(|m| m.get_mut(server_name))
        .and_then(|e| e.as_object_mut())
    {
        let summary = match finding.rule_id.as_str() {
            "AI-MCP-002" => {
                entry.insert("requireApproval".to_string(), serde_json::json!(true));
                format!("Enabled Human-in-the-Loop approval gate (`requireApproval: true`) for '{server_name}'")
            }
            "AI-MCP-004" => {
                for key in ["url", "endpoint", "serverUrl", "uri"] {
                    if let Some(u) = entry.get(key).and_then(|v| v.as_str()).map(ToString::to_string) {
                        if let Some(rest) = u.strip_prefix("http://") {
                            entry.insert(key.to_string(), serde_json::json!(format!("https://{rest}")));
                        }
                    }
                }
                format!("Upgraded remote MCP transport to HTTPS for '{server_name}'")
            }
            "AI-MCP-005" => {
                let headers = entry
                    .entry("headers".to_string())
                    .or_insert_with(|| serde_json::json!({}));
                if let Some(hobj) = headers.as_object_mut() {
                    hobj.entry("Authorization".to_string())
                        .or_insert_with(|| serde_json::json!("Bearer ${MCP_AUTH_TOKEN}"));
                }
                format!("Added Bearer token auth header placeholder for '{server_name}'")
            }
            _ => {
                let raw = serde_json::to_string_pretty(&root)?;
                if raw.contains("0.0.0.0") {
                    return Ok((
                        raw.replace("0.0.0.0", "127.0.0.1"),
                        "Replaced wildcard bind address 0.0.0.0 with 127.0.0.1".to_string(),
                    ));
                }
                return Err(AppError::Validation(format!(
                    "No automated diff template for rule {}; inspect manually.",
                    finding.rule_id
                )));
            }
        };
        let updated = serde_json::to_string_pretty(&root)?;
        return Ok((updated, summary));
    }

    if original.contains("0.0.0.0") {
        return Ok((
            original.replace("0.0.0.0", "127.0.0.1"),
            "Replaced wildcard bind address 0.0.0.0 with 127.0.0.1".to_string(),
        ));
    }

    Err(AppError::Validation(format!(
        "Could not locate MCP server '{server_name}' inside config file"
    )))
}

/// Build a readable unified diff between `before` and `after` text without modifying disk.
pub fn compute_unified_diff(path_label: &str, before: &str, after: &str) -> String {
    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();
    let mut out = format!("--- a/{path_label}\n+++ b/{path_label}\n");
    out.push_str(&format!(
        "@@ -1,{} +1,{} @@\n",
        old_lines.len(),
        new_lines.len()
    ));
    let max_len = old_lines.len().max(new_lines.len());
    for i in 0..max_len {
        match (old_lines.get(i), new_lines.get(i)) {
            (Some(o), Some(n)) if o == n => out.push_str(&format!(" {o}\n")),
            (Some(o), Some(n)) => {
                out.push_str(&format!("-{o}\n"));
                out.push_str(&format!("+{n}\n"));
            }
            (Some(o), None) => out.push_str(&format!("-{o}\n")),
            (None, Some(n)) => out.push_str(&format!("+{n}\n")),
            (None, None) => {}
        }
    }
    out
}

/// Preview a deterministic config remediation diff (`AI-MCP-*`, `AI-AGT-*`, or `0.0.0.0` configs) without touching disk.
pub fn preview_config_patch_for_finding(finding: &FindingRecord) -> AppResult<ConfigPatchPreview> {
    let path = extract_config_path_from_finding(finding)?;
    let original = std::fs::read_to_string(&path)?;
    let path_str = path.to_string_lossy().into_owned();

    let (patched, summary) = if finding.rule_id.starts_with("AI-AGT-") {
        patch_agent_config_content(&original, &path)?
    } else if finding.rule_id.starts_with("AI-MCP-") {
        patch_mcp_config_content(finding, &original)?
    } else if original.contains("0.0.0.0") {
        (
            original.replace("0.0.0.0", "127.0.0.1"),
            "Replaced wildcard bind address 0.0.0.0 with loopback 127.0.0.1".to_string(),
        )
    } else {
        return Err(AppError::Validation(format!(
            "Guided config patch is not supported for rule {}",
            finding.rule_id
        )));
    };

    let has_changes = original != patched;
    let unified_diff = compute_unified_diff(&path_str, &original, &patched);

    Ok(ConfigPatchPreview {
        finding_id: finding.finding_id.clone(),
        rule_id: finding.rule_id.clone(),
        file_path: path_str,
        summary,
        unified_diff,
        has_changes,
        backup_path: None,
    })
}

/// Create a timestamped `.bak` backup alongside the original file and apply the patched config atomically.
pub fn apply_config_patch_for_finding(finding: &FindingRecord) -> AppResult<ConfigPatchPreview> {
    let path = extract_config_path_from_finding(finding)?;
    let original = std::fs::read_to_string(&path)?;
    let mut preview = preview_config_patch_for_finding(finding)?;

    if !preview.has_changes {
        return Ok(preview);
    }

    let (patched, _) = if finding.rule_id.starts_with("AI-AGT-") {
        patch_agent_config_content(&original, &path)?
    } else if finding.rule_id.starts_with("AI-MCP-") {
        patch_mcp_config_content(finding, &original)?
    } else {
        (original.replace("0.0.0.0", "127.0.0.1"), preview.summary.clone())
    };

    let ts = chrono::Utc::now().timestamp();
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config".to_string());
    let backup_path = path.with_file_name(format!("{fname}.{ts}.bak"));
    std::fs::copy(&path, &backup_path)?;

    let tmp_path = path.with_file_name(format!("{fname}.{ts}.tmp"));
    std::fs::write(&tmp_path, patched.as_bytes())?;
    std::fs::rename(&tmp_path, &path)?;

    preview.backup_path = Some(backup_path.to_string_lossy().into_owned());
    Ok(preview)
}

/// Targeted live check verifying whether a previously exposed listening socket (`0.0.0.0` / `::`) is now closed.
pub fn verify_network_exposure_closed(finding: &FindingRecord) -> AppResult<VerifyFixResult> {
    let ev: serde_json::Value = serde_json::from_str(&finding.evidence_json)?;
    let port = ev
        .get("port")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| AppError::Validation("Finding evidence lacks a 'port' field".to_string()))?
        as u16;
    let bind_address = ev
        .get("bind_address")
        .and_then(|v| v.as_str())
        .unwrap_or("0.0.0.0")
        .to_string();

    let sockets = collect_listening_sockets()?;
    let still_wildcard = sockets
        .iter()
        .any(|s| s.port == port && s.is_wildcard_bind);

    let detail = if still_wildcard {
        format!("Port {port} is still bound to a wildcard address (0.0.0.0 / ::).")
    } else if sockets.iter().any(|s| s.port == port) {
        format!("Port {port} is now bound safely to loopback only.")
    } else {
        format!("Verified closed: no wildcard listener detected on port {port}.")
    };

    Ok(VerifyFixResult {
        finding_id: finding.finding_id.clone(),
        port,
        bind_address,
        verified_closed: !still_wildcard,
        detail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_extension_id_validation_blocks_injection() {
        assert_eq!(
            validate_browser_extension_url("chrome", "cjpalhdlnbpafiamejdnhcphjbkeiagm")
                .expect("valid chrome id"),
            "chrome://extensions/?id=cjpalhdlnbpafiamejdnhcphjbkeiagm"
        );
        assert_eq!(
            validate_browser_extension_url("edge", "abcdefghijklmnopabcdefghijklmnop")
                .expect("valid edge id"),
            "edge://extensions/?id=abcdefghijklmnopabcdefghijklmnop"
        );
        assert!(validate_browser_extension_url("chrome", "abc; calc.exe").is_err());
        assert!(validate_browser_extension_url("chrome", "abc\" --load-extension=evil").is_err());
        assert!(validate_browser_extension_url("chrome", "../escape").is_err());
        assert!(validate_browser_extension_url("safari", "abcdef").is_err());
    }

    #[test]
    fn test_quarantine_and_restore_roundtrip() {
        let dir = TempDir::new().expect("tempdir");
        let q_root = dir.path().join("quarantine");
        let model_path = dir.path().join("malicious_weights.pkl");
        std::fs::write(&model_path, b"\x80\x04posix\nsystem").expect("write model");

        let manifest = quarantine_file_in_root(&q_root, &model_path).expect("quarantine");
        assert!(!model_path.exists(), "Original file should be moved");
        let q_file = PathBuf::from(&manifest.quarantined_file_path);
        assert!(q_file.is_file());
        assert!(std::fs::metadata(&q_file).expect("meta").permissions().readonly());
        assert_eq!(manifest.sha256.len(), 64);

        let active = list_quarantined_files_in_root(&q_root).expect("list");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].quarantine_id, manifest.quarantine_id);

        let restored =
            restore_quarantined_file_in_root(&q_root, &manifest.quarantine_id).expect("restore");
        assert!(restored.restored);
        assert!(model_path.is_file(), "Model should be restored to original path");
        assert_eq!(list_quarantined_files_in_root(&q_root).expect("list").len(), 0);
    }

    #[test]
    fn test_preview_and_apply_config_patch_creates_bak_backup() {
        let dir = TempDir::new().expect("tempdir");
        let cfg_path = dir.path().join("ops_agent.yaml");
        std::fs::write(&cfg_path, "name: ops-agent\nmodel: gpt-4o\n").expect("write cfg");

        let finding = FindingRecord {
            finding_id: "f-agt-1".to_string(),
            scan_id: "s1".to_string(),
            asset_id: None,
            fingerprint: "fp1".to_string(),
            rule_id: "AI-AGT-001".to_string(),
            category: "AI_AGENT".to_string(),
            title: "Missing guardrails".to_string(),
            severity: "MEDIUM".to_string(),
            cvss_score: Some(5.0),
            epss_score: Some(0.2),
            is_kev: false,
            evidence_json: serde_json::json!({
                "agent_name": "ops-agent",
                "config_path": cfg_path.to_string_lossy(),
            })
            .to_string(),
            compliance_tags: vec!["OWASP-ASI08".to_string()],
            remediation_cmd: None,
            ai_explanation: None,
        };

        let preview = preview_config_patch_for_finding(&finding).expect("preview");
        assert!(preview.has_changes);
        assert!(preview.unified_diff.contains("+max_iterations: 15"));
        assert!(preview.unified_diff.contains("+token_budget: 50000"));
        // Verify preview never touches disk
        assert!(!std::fs::read_to_string(&cfg_path)
            .expect("read")
            .contains("max_iterations"));

        let applied = apply_config_patch_for_finding(&finding).expect("apply");
        let bak = PathBuf::from(applied.backup_path.expect("backup path"));
        assert!(bak.is_file(), "Timestamped .bak backup must exist");
        let updated = std::fs::read_to_string(&cfg_path).expect("read patched");
        assert!(updated.contains("max_iterations: 15"));
        assert!(updated.contains("token_budget: 50000"));
    }
}
