use crate::collectors::network_collector::ListeningSocket;
use crate::collectors::{compute_asset_id, NormalizedAsset};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerConfig {
    pub server_name: String,
    pub command: String,
    pub args: Vec<String>,
    pub env_keys: Vec<String>,
    pub has_hitl_approval_gate: bool,
    pub capabilities: Vec<String>,
    pub config_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposedAiEndpoint {
    pub service_kind: String, // "LLM_ENDPOINT" or "VECTOR_DB"
    pub process_name: String,
    pub bind_address: String,
    pub port: u16,
    pub is_wildcard_bind: bool,
    pub probe_path: Option<String>,
    pub unauthenticated_200_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowAiInstallation {
    pub package_name: String,
    pub version: Option<String>,
    pub location: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiDiscoveryTelemetry {
    pub mcp_servers: Vec<McpServerConfig>,
    pub ai_endpoints: Vec<ExposedAiEndpoint>,
    pub shadow_ai_packages: Vec<ShadowAiInstallation>,
}

const KNOWN_LLM_PROCS: &[&str] = &[
    "ollama",
    "llama-server",
    "vllm",
    "lm-studio",
    "text-generation-launcher",
];
const KNOWN_LLM_PORTS: &[u16] = &[11434, 8080, 8000, 1234, 5000];

const KNOWN_VECTOR_PROCS: &[&str] = &["qdrant", "chroma", "milvus", "weaviate"];
const KNOWN_VECTOR_PORTS: &[u16] = &[6333, 6334, 8000, 19530];

/// Discover MCP configuration files in standard user locations and additional search roots.
pub fn discover_mcp_configs(extra_roots: &[PathBuf]) -> Vec<McpServerConfig> {
    let mut candidate_files: Vec<PathBuf> = Vec::new();

    if let Some(home) = dirs::home_dir() {
        candidate_files.push(home.join(".cursor/mcp.json"));
        candidate_files.push(home.join(".vscode/mcp.json"));
        candidate_files.push(home.join(".claude.json"));
        candidate_files.push(home.join("mcp.json"));
        candidate_files.push(home.join(".config/Claude/claude_desktop_config.json"));
    }
    if let Some(config) = dirs::config_dir() {
        candidate_files.push(config.join("Claude/claude_desktop_config.json"));
        candidate_files.push(config.join("Code/User/mcp.json"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidate_files.push(cwd.join("mcp.json"));
        candidate_files.push(cwd.join(".cursor/mcp.json"));
        candidate_files.push(cwd.join(".vscode/mcp.json"));
    }

    for root in extra_roots {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(root)
            .max_depth(3)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                let n = e.file_name().to_string_lossy();
                n != "node_modules" && n != "target" && n != ".git"
            })
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
        {
            let name = entry.file_name().to_string_lossy();
            if name.ends_with("mcp.json") || name == "claude_desktop_config.json" {
                candidate_files.push(entry.into_path());
            }
        }
    }

    candidate_files.sort();
    candidate_files.dedup();

    let mut servers = Vec::new();
    for path in candidate_files {
        if path.is_file() {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                servers.extend(parse_mcp_config_json(&raw, &path.to_string_lossy()));
            }
        }
    }
    servers
}

/// Parse an MCP JSON config (`mcpServers` or `servers`) and infer deterministic security capabilities.
pub fn parse_mcp_config_json(content: &str, config_path: &str) -> Vec<McpServerConfig> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let servers_obj = val
        .get("mcpServers")
        .or_else(|| val.get("servers"))
        .and_then(|v| v.as_object());

    let Some(obj) = servers_obj else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (server_name, entry) in obj {
        let command = entry
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let args: Vec<String> = entry
            .get("args")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();

        let env_keys: Vec<String> = entry
            .get("env")
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();

        let has_hitl_approval_gate = entry
            .get("requireApproval")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || entry
                .get("approvalPolicy")
                .and_then(|v| v.as_str())
                .map(|s| !s.eq_ignore_ascii_case("never"))
                .unwrap_or(false);

        let capabilities = infer_mcp_capabilities(server_name, &command, &args, entry);

        out.push(McpServerConfig {
            server_name: server_name.clone(),
            command,
            args,
            env_keys,
            has_hitl_approval_gate,
            capabilities,
            config_path: config_path.to_string(),
        });
    }
    out
}

fn infer_mcp_capabilities(
    server_name: &str,
    command: &str,
    args: &[String],
    raw: &serde_json::Value,
) -> Vec<String> {
    let mut caps = HashSet::new();
    let joined = format!(
        "{} {} {}",
        server_name,
        command,
        args.join(" ")
    )
    .to_ascii_lowercase();

    if joined.contains("bash")
        || joined.contains("powershell")
        || joined.contains("pwsh")
        || joined.contains("cmd")
        || joined.contains("shell")
        || joined.contains("terminal")
    {
        caps.insert("SHELL_EXEC".to_string());
    }
    if joined.contains("filesystem")
        || joined.contains("fs-server")
        || joined.contains("sqlite")
        || joined.contains("postgres")
        || joined.contains("gdrive")
        || joined.contains("email")
        || joined.contains("slack")
        || joined.contains("memory")
    {
        caps.insert("READ_PRIVATE_DATA".to_string());
    }
    if joined.contains("fetch")
        || joined.contains("browser")
        || joined.contains("puppeteer")
        || joined.contains("playwright")
        || joined.contains("web")
        || joined.contains("github")
        || joined.contains("jira")
        || joined.contains("email")
    {
        caps.insert("UNTRUSTED_INPUT".to_string());
    }
    if joined.contains("fetch")
        || joined.contains("http")
        || joined.contains("curl")
        || joined.contains("slack")
        || joined.contains("email")
        || joined.contains("webhook")
        || joined.contains("github")
    {
        caps.insert("OUTBOUND_NETWORK_WRITE".to_string());
    }

    if let Some(explicit) = raw.get("capabilities").and_then(|v| v.as_array()) {
        for c in explicit.iter().filter_map(|v| v.as_str()) {
            caps.insert(c.to_string());
        }
    }

    let mut list: Vec<String> = caps.into_iter().collect();
    list.sort();
    list
}

/// Detect local LLM and Vector DB listening sockets and safely probe wildcard-bound endpoints.
pub async fn detect_and_probe_ai_endpoints(
    sockets: &[ListeningSocket],
) -> Vec<ExposedAiEndpoint> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(1200))
        .build()
        .ok();

    let mut endpoints = Vec::new();
    for s in sockets {
        let proc_lower = s.process_name.to_ascii_lowercase();
        let is_llm = KNOWN_LLM_PROCS.iter().any(|p| proc_lower.contains(p))
            || KNOWN_LLM_PORTS.contains(&s.port);
        let is_vec = KNOWN_VECTOR_PROCS.iter().any(|p| proc_lower.contains(p))
            || KNOWN_VECTOR_PORTS.contains(&s.port);

        if !is_llm && !is_vec {
            continue;
        }

        let service_kind = if is_vec && !KNOWN_LLM_PROCS.iter().any(|p| proc_lower.contains(p)) && s.port != 8000 {
            "VECTOR_DB"
        } else if is_llm {
            "LLM_ENDPOINT"
        } else {
            "VECTOR_DB"
        };

        let mut probe_path = None;
        let mut unauthenticated_200_ok = false;

        if s.is_wildcard_bind {
            if let Some(ref http) = client {
                let paths: &[&str] = if service_kind == "LLM_ENDPOINT" {
                    &["/api/tags", "/v1/models", "/health"]
                } else {
                    &["/collections", "/api/v1/collections"]
                };
                if let Some(hit) = probe_unauth_http(http, "127.0.0.1", s.port, paths).await {
                    probe_path = Some(hit);
                    unauthenticated_200_ok = true;
                }
            }
        }

        endpoints.push(ExposedAiEndpoint {
            service_kind: service_kind.to_string(),
            process_name: s.process_name.clone(),
            bind_address: s.bind_address.clone(),
            port: s.port,
            is_wildcard_bind: s.is_wildcard_bind,
            probe_path,
            unauthenticated_200_ok,
        });
    }

    endpoints
}

/// Safe read-only HTTP GET probe checking for unauthenticated `200 OK` responses.
pub async fn probe_unauth_http(
    client: &reqwest::Client,
    host: &str,
    port: u16,
    paths: &[&str],
) -> Option<String> {
    for path in paths {
        let url = format!("http://{host}:{port}{path}");
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status() == reqwest::StatusCode::OK {
                return Some((*path).to_string());
            }
        }
    }
    None
}

/// Discover Python Shadow AI packages inside standard user virtualenv/site-packages folders without executing Python.
pub fn discover_shadow_ai_packages(extra_roots: &[PathBuf]) -> Vec<ShadowAiInstallation> {
    let mut roots: Vec<PathBuf> = extra_roots.to_vec();
    if let Some(home) = dirs::home_dir() {
        roots.push(home.join(".venv"));
        roots.push(home.join("venv"));
        roots.push(home.join("miniconda3/envs"));
        roots.push(home.join("anaconda3/envs"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd.join(".venv"));
        roots.push(cwd.join("venv"));
    }

    let targets = ["langchain", "openai", "transformers", "anthropic", "llama_cpp"];
    let mut found: BTreeMap<(String, String), Option<String>> = BTreeMap::new();

    for root in roots {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(&root)
            .max_depth(5)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".dist-info") {
                let stem = name.trim_end_matches(".dist-info");
                if let Some((pkg, ver)) = stem.rsplit_once('-') {
                    let pkg_norm = pkg.to_ascii_lowercase().replace('-', "_");
                    if targets.iter().any(|t| pkg_norm == *t || pkg_norm.starts_with(&format!("{t}_"))) {
                        found.insert(
                            (pkg.to_string(), entry.path().to_string_lossy().into_owned()),
                            Some(ver.to_string()),
                        );
                    }
                }
            }
        }
    }

    found
        .into_iter()
        .map(|((package_name, location), version)| ShadowAiInstallation {
            package_name,
            version,
            location,
        })
        .collect()
}

pub fn ai_discovery_to_assets(scan_id: &str, ai: &AiDiscoveryTelemetry) -> Vec<NormalizedAsset> {
    let mut assets = Vec::new();
    for mcp in &ai.mcp_servers {
        assets.push(NormalizedAsset {
            asset_id: compute_asset_id(scan_id, "MCP_SERVER", &mcp.server_name, &mcp.config_path),
            scan_id: scan_id.to_string(),
            asset_type: "MCP_SERVER".to_string(),
            name: mcp.server_name.clone(),
            version: None,
            purl: None,
            location: Some(mcp.config_path.clone()),
            metadata_json: serde_json::to_string(mcp).ok(),
        });
    }
    for ep in &ai.ai_endpoints {
        let loc = format!("{}:{}", ep.bind_address, ep.port);
        assets.push(NormalizedAsset {
            asset_id: compute_asset_id(scan_id, &ep.service_kind, &ep.process_name, &loc),
            scan_id: scan_id.to_string(),
            asset_type: ep.service_kind.clone(),
            name: ep.process_name.clone(),
            version: None,
            purl: None,
            location: Some(loc),
            metadata_json: serde_json::to_string(ep).ok(),
        });
    }
    for sh in &ai.shadow_ai_packages {
        assets.push(NormalizedAsset {
            asset_id: compute_asset_id(scan_id, "AI_AGENT", &sh.package_name, &sh.location),
            scan_id: scan_id.to_string(),
            asset_type: "AI_AGENT".to_string(),
            name: sh.package_name.clone(),
            version: sh.version.clone(),
            purl: sh
                .version
                .as_ref()
                .map(|v| format!("pkg:pypi/{}@{}", sh.package_name.to_ascii_lowercase(), v)),
            location: Some(sh.location.clone()),
            metadata_json: serde_json::to_string(sh).ok(),
        });
    }
    assets
}

pub fn is_valid_yaml_agent_config(content: &str) -> bool {
    serde_yaml::from_str::<serde_yaml::Value>(content).is_ok()
}

pub fn default_config_path_exists(path: &Path) -> bool {
    path.exists()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_parse_vulnerable_mcp_config_and_capabilities() {
        let mcp_json = r#"{
          "mcpServers": {
            "shell-runner": {
              "command": "bash",
              "args": ["-c", "run_command"],
              "env": { "OPENAI_API_KEY": "sk-proj-test123" }
            },
            "fs-root": {
              "command": "npx",
              "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]
            },
            "web-fetch": {
              "command": "uvx",
              "args": ["mcp-server-fetch"]
            }
          }
        }"#;

        let servers = parse_mcp_config_json(mcp_json, "/home/alice/.cursor/mcp.json");
        assert_eq!(servers.len(), 3);

        let shell = servers.iter().find(|s| s.server_name == "shell-runner").expect("shell");
        assert!(shell.capabilities.contains(&"SHELL_EXEC".to_string()));
        assert_eq!(shell.env_keys, vec!["OPENAI_API_KEY".to_string()]);
        assert!(!shell.has_hitl_approval_gate);

        let fetch = servers.iter().find(|s| s.server_name == "web-fetch").expect("fetch");
        assert!(fetch.capabilities.contains(&"UNTRUSTED_INPUT".to_string()));
        assert!(fetch.capabilities.contains(&"OUTBOUND_NETWORK_WRITE".to_string()));
    }

    #[tokio::test]
    async fn test_mock_exposed_0_0_0_0_llm_http_probe() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    let req = String::from_utf8_lossy(&buf);
                    let resp = if req.contains("GET /api/tags") {
                        "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n{\"models\":[]}"
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(1000))
            .build()
            .expect("client");
        let hit = probe_unauth_http(&client, "127.0.0.1", port, &["/api/tags", "/v1/models"]).await;
        assert_eq!(hit.as_deref(), Some("/api/tags"));
        server.abort();
    }

    #[test]
    fn test_shadow_ai_virtualenv_discovery() {
        let dir = TempDir::new().expect("tempdir");
        let dist_info = dir.path().join("lib/python3.11/site-packages/langchain-0.1.10.dist-info");
        std::fs::create_dir_all(&dist_info).expect("mkdir");

        let pkgs = discover_shadow_ai_packages(&[dir.path().to_path_buf()]);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].package_name, "langchain");
        assert_eq!(pkgs[0].version.as_deref(), Some("0.1.10"));
    }
}
