use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFinding {
    pub provider: String,
    pub file_path: String,
    pub line_number: usize,
    pub masked_preview: String,
    pub secret_sha256: String,
    pub detection_method: String,
    pub shannon_entropy: Option<f64>,
    #[serde(skip_serializing)]
    pub raw_secret_for_redaction_vault: String,
}

struct SecretPattern {
    name: &'static str,
    regex: Regex,
}

fn compiled_patterns() -> Vec<SecretPattern> {
    let defs = [
        ("OpenAI API Key", r"sk-(?:proj-)?[a-zA-Z0-9]{32,}"),
        ("Anthropic API Key", r"sk-ant-api03-[a-zA-Z0-9\-_]{80,}"),
        ("Google Gemini API Key", r"AIzaSy[a-zA-Z0-9\-_]{33}"),
        ("Groq API Key", r"gsk_[a-zA-Z0-9]{52}"),
        ("Apify API Token", r"apify_api_[a-zA-Z0-9]{36}"),
        ("AWS Access Key ID", r"AKIA[0-9A-Z]{16}"),
    ];
    defs.into_iter()
        .filter_map(|(name, pat)| Regex::new(pat).ok().map(|regex| SecretPattern { name, regex }))
        .collect()
}

/// Compute Shannon entropy in bits per character.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    let len = total as f64;
    counts.values().fold(0.0, |acc, &c| {
        let p = (c as f64) / len;
        acc - p * p.log2()
    })
}

pub fn mask_secret(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let prefix: String = chars.iter().take(6).collect();
    let suffix: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{prefix}****{suffix}")
}

fn hash_secret(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

/// Scan default `.env`, shell history, and MCP config locations for leaked credentials.
pub fn scan_default_secret_locations(extra_roots: &[PathBuf]) -> Vec<SecretFinding> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut search_roots: Vec<PathBuf> = extra_roots.to_vec();
    if let Ok(cwd) = std::env::current_dir() {
        search_roots.push(cwd);
    }

    if let Some(home) = dirs::home_dir() {
        for hist in [
            ".bash_history",
            ".zsh_history",
            ".env",
            ".env.local",
            ".claude.json",
            ".cursor/mcp.json",
            ".vscode/mcp.json",
            ".codeium/windsurf/mcp_config.json",
            ".gemini/antigravity/mcp_config.json",
        ] {
            let p = home.join(hist);
            if p.is_file() {
                candidates.push(p);
            }
        }
        #[cfg(target_os = "windows")]
        if let Some(roaming) = dirs::config_dir() {
            for rel in [
                "Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
                "Claude/claude_desktop_config.json",
                "Code/User/mcp.json",
                "Cursor/User/mcp.json",
            ] {
                let p = roaming.join(rel);
                if p.is_file() {
                    candidates.push(p);
                }
            }
        }
    }

    for root in search_roots {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(root)
            .max_depth(3)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                name != "node_modules" && name != "target" && name != ".git"
            })
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
        {
            let fname = entry.file_name().to_string_lossy();
            if is_secret_target_filename(&fname) {
                candidates.push(entry.into_path());
            }
        }
    }

    candidates.sort();
    candidates.dedup();

    let patterns = compiled_patterns();
    let mut findings = Vec::new();
    for path in candidates {
        findings.extend(scan_file_for_secrets_with_patterns(&path, &patterns));
    }
    findings
}

fn is_secret_target_filename(fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    let is_agent_cfg = (lower.ends_with(".yaml") || lower.ends_with(".yml") || lower.ends_with(".json"))
        && (lower.contains("agent")
            || lower.contains("crew")
            || lower.contains("langgraph")
            || lower.contains("autogen"));

    fname == ".env"
        || fname.starts_with(".env.")
        || fname.ends_with("mcp.json")
        || fname == "claude_desktop_config.json"
        || fname == ".bash_history"
        || fname == ".zsh_history"
        || fname == "ConsoleHost_history.txt"
        || is_agent_cfg
}

pub fn scan_file_for_secrets(path: &Path) -> Vec<SecretFinding> {
    let patterns = compiled_patterns();
    scan_file_for_secrets_with_patterns(path, &patterns)
}

fn scan_file_for_secrets_with_patterns(
    path: &Path,
    patterns: &[SecretPattern],
) -> Vec<SecretFinding> {
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    scan_text_for_secrets(&path.to_string_lossy(), &content, patterns)
}

pub fn scan_text_for_secrets_default(file_path: &str, content: &str) -> Vec<SecretFinding> {
    let patterns = compiled_patterns();
    scan_text_for_secrets(file_path, content, &patterns)
}

fn scan_text_for_secrets(
    file_path: &str,
    content: &str,
    patterns: &[SecretPattern],
) -> Vec<SecretFinding> {
    let mut findings = Vec::new();
    let is_env_or_mcp = file_path.contains(".env") || file_path.ends_with(".json");

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let line_number = idx + 1;
        let mut matched_line = false;

        for pat in patterns {
            for m in pat.regex.find_iter(line) {
                let raw = m.as_str();
                matched_line = true;
                findings.push(SecretFinding {
                    provider: pat.name.to_string(),
                    file_path: file_path.to_string(),
                    line_number,
                    masked_preview: mask_secret(raw),
                    secret_sha256: hash_secret(raw),
                    detection_method: "REGEX".to_string(),
                    shannon_entropy: Some(shannon_entropy(raw)),
                    raw_secret_for_redaction_vault: raw.to_string(),
                });
            }
        }

        // High-entropy fallback for KEY=VALUE or JSON "KEY": "VALUE" assignments
        if !matched_line && is_env_or_mcp {
            if let Some((key, val)) = extract_assignment_value(trimmed) {
                let key_upper = key.to_ascii_uppercase();
                let looks_secret_key = key_upper.contains("KEY")
                    || key_upper.contains("TOKEN")
                    || key_upper.contains("SECRET")
                    || key_upper.contains("PASSWORD")
                    || key_upper.contains("AUTH");
                if looks_secret_key && val.len() >= 20 && !val.contains("${") {
                    let ent = shannon_entropy(&val);
                    if ent > 4.5 {
                        findings.push(SecretFinding {
                            provider: format!("High-Entropy Secret ({key})"),
                            file_path: file_path.to_string(),
                            line_number,
                            masked_preview: mask_secret(&val),
                            secret_sha256: hash_secret(&val),
                            detection_method: "SHANNON_ENTROPY".to_string(),
                            shannon_entropy: Some(ent),
                            raw_secret_for_redaction_vault: val,
                        });
                    }
                }
            }
        }
    }

    findings
}

fn extract_assignment_value(line: &str) -> Option<(String, String)> {
    if let Some((k, v)) = line.split_once('=') {
        let key = k.trim().trim_start_matches("export ").trim();
        let val = v.trim().trim_matches('"').trim_matches('\'');
        if !key.is_empty() && !val.is_empty() && !val.contains(' ') {
            return Some((key.to_string(), val.to_string()));
        }
    }
    if let Some((k, v)) = line.split_once(':') {
        let key = k.trim().trim_matches('"');
        let val = v.trim().trim_end_matches(',').trim().trim_matches('"');
        if !key.is_empty() && !val.is_empty() && !val.contains(' ') {
            return Some((key.to_string(), val.to_string()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_provider_secret_regex_and_masking() {
        let sample = format!(
            "OPENAI_API_KEY=sk-proj-{}\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nGEMINI_KEY=AIzaSy{}",
            "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6",
            "DaBcdEfGhIjKlMnOpQrStUvWxYz123456"
        );
        let findings = scan_text_for_secrets_default("/project/.env", &sample);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].provider, "OpenAI API Key");
        assert!(findings[0].masked_preview.contains("****"));
        assert!(!findings[0].masked_preview.contains("M3n4O5"));
        assert_eq!(findings[1].provider, "AWS Access Key ID");
        assert_eq!(findings[2].provider, "Google Gemini API Key");
    }

    #[test]
    fn test_shannon_entropy_fallback_detection() {
        let env_content = "CUSTOM_LLM_TOKEN=x9Kp2mQ7vR4wZ8nL1bT6yH3cF5jD0sA9eG\nAPP_MODE=development\n";
        let findings = scan_text_for_secrets_default("/app/.env.local", env_content);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detection_method, "SHANNON_ENTROPY");
        assert!(findings[0].shannon_entropy.unwrap_or(0.0) > 4.5);
    }
}
