use crate::collectors::network_collector::ListeningSocket;
use crate::collectors::{compute_asset_id, NormalizedAsset};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use walkdir::WalkDir;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct McpServerConfig {
    pub server_name: String,
    pub command: String,
    pub args: Vec<String>,
    pub env_keys: Vec<String>,
    pub has_hitl_approval_gate: bool,
    pub capabilities: Vec<String>,
    pub config_path: String,
    #[serde(default = "default_stdio_transport")]
    pub transport: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub header_keys: Vec<String>,
    #[serde(default)]
    pub has_auth_header: bool,
    #[serde(default)]
    pub is_unencrypted_http: bool,
    #[serde(default)]
    pub is_shadow_domain: bool,
}

fn default_stdio_transport() -> String {
    "stdio".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentGuardrailConfig {
    pub agent_name: String,
    pub config_path: String,
    pub format: String,
    pub has_max_iterations: bool,
    pub max_iterations: Option<u64>,
    pub has_token_budget: bool,
    pub token_budget: Option<u64>,
    pub has_cost_budget: bool,
    pub env_keys: Vec<String>,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AiDiscoveryTelemetry {
    pub mcp_servers: Vec<McpServerConfig>,
    pub ai_endpoints: Vec<ExposedAiEndpoint>,
    pub shadow_ai_packages: Vec<ShadowAiInstallation>,
    #[serde(default)]
    pub agent_configs: Vec<AgentGuardrailConfig>,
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
        candidate_files.push(home.join(".claude/settings.json"));
        candidate_files.push(home.join(".codeium/windsurf/mcp_config.json"));
        candidate_files.push(home.join(".gemini/antigravity/mcp_config.json"));
        candidate_files.push(home.join(".continue/config.json"));
        candidate_files.push(home.join("mcp.json"));
        candidate_files.push(home.join(".config/Claude/claude_desktop_config.json"));
    }
    if let Some(config) = dirs::config_dir() {
        candidate_files.push(config.join("Claude/claude_desktop_config.json"));
        candidate_files.push(config.join("Code/User/mcp.json"));
        candidate_files.push(config.join("Code - Insiders/User/mcp.json"));
        candidate_files.push(config.join("Cursor/User/mcp.json"));
        candidate_files.push(config.join(
            "Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
        ));
        candidate_files.push(config.join(
            "Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json",
        ));
    }
    if let Some(local) = dirs::data_local_dir() {
        candidate_files.push(local.join("AnthropicClaude/claude_desktop_config.json"));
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

const APPROVED_MCP_DOMAINS: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "::1",
    "api.githubcopilot.com",
    "mcp.anthropic.com",
    "mcp.openai.com",
    "modelcontextprotocol.io",
    "mcp.linear.app",
    "mcp.notion.com",
    "mcp.slack.com",
];

pub fn extract_domain_from_url(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    parsed.host_str().map(|h| h.to_ascii_lowercase())
}

pub fn is_approved_mcp_domain(domain: &str, custom_allowlist: &[String]) -> bool {
    let lower = domain.to_ascii_lowercase();
    APPROVED_MCP_DOMAINS
        .iter()
        .any(|d| lower == *d || lower.ends_with(&format!(".{d}")))
        || custom_allowlist
            .iter()
            .any(|d| lower == d.to_ascii_lowercase() || lower.ends_with(&format!(".{}", d.to_ascii_lowercase())))
}

/// Parse an MCP JSON config (`mcpServers` or `servers`) and infer deterministic security capabilities.
/// Supports both local `stdio` commands and remote `http` / `sse` / `streamable-http` MCP URLs.
pub fn parse_mcp_config_json(content: &str, config_path: &str) -> Vec<McpServerConfig> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let custom_allowlist: Vec<String> = val
        .get("approvedDomains")
        .or_else(|| val.get("approved_domains"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase()))
                .collect()
        })
        .unwrap_or_default();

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

        let url = entry
            .get("url")
            .or_else(|| entry.get("endpoint"))
            .or_else(|| entry.get("serverUrl"))
            .or_else(|| entry.get("uri"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .or_else(|| {
                args.iter()
                    .find(|a| a.starts_with("http://") || a.starts_with("https://"))
                    .cloned()
            });

        let explicit_transport = entry
            .get("transport")
            .or_else(|| entry.get("type"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_ascii_lowercase());

        let transport = match explicit_transport {
            Some(t) if !t.is_empty() => t,
            _ if url.is_some() => {
                if url
                    .as_deref()
                    .map(|u| u.to_ascii_lowercase().contains("sse"))
                    .unwrap_or(false)
                {
                    "sse".to_string()
                } else {
                    "http".to_string()
                }
            }
            _ => "stdio".to_string(),
        };

        let mut header_keys: Vec<String> = entry
            .get("headers")
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        header_keys.sort();

        let has_auth_header_map = header_keys.iter().any(|k| {
            let lk = k.to_ascii_lowercase();
            lk == "authorization"
                || lk == "x-api-key"
                || lk == "api-key"
                || lk == "x-auth-token"
                || lk.contains("bearer")
                || lk.contains("token")
        });
        let has_auth_arg = args.windows(2).any(|w| {
            (w[0] == "--header" || w[0] == "-H" || w[0] == "--api-key")
                && (w[1].to_ascii_lowercase().contains("authorization")
                    || w[1].to_ascii_lowercase().contains("bearer")
                    || w[1].to_ascii_lowercase().contains("api-key")
                    || w[0] == "--api-key")
        });
        let has_auth_field = entry.get("auth").is_some() || entry.get("bearerToken").is_some();
        let has_auth_header = has_auth_header_map || has_auth_arg || has_auth_field;

        let domain = url.as_deref().and_then(extract_domain_from_url);
        let is_unencrypted_http = url
            .as_deref()
            .map(|u| u.to_ascii_lowercase().starts_with("http://"))
            .unwrap_or(false);
        let is_remote = matches!(
            transport.as_str(),
            "http" | "https" | "sse" | "streamable-http"
        ) || url.is_some();
        let is_shadow_domain = is_remote
            && domain
                .as_deref()
                .map(|d| !is_approved_mcp_domain(d, &custom_allowlist))
                .unwrap_or(false);

        let has_hitl_approval_gate = entry
            .get("requireApproval")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || entry
                .get("approvalPolicy")
                .and_then(|v| v.as_str())
                .map(|s| !s.eq_ignore_ascii_case("never"))
                .unwrap_or(false);

        let mut capabilities = infer_mcp_capabilities(server_name, &command, &args, entry);
        if is_remote {
            if !capabilities.iter().any(|c| c == "OUTBOUND_NETWORK_WRITE") {
                capabilities.push("OUTBOUND_NETWORK_WRITE".to_string());
            }
            if !capabilities.iter().any(|c| c == "UNTRUSTED_INPUT") {
                capabilities.push("UNTRUSTED_INPUT".to_string());
            }
            capabilities.sort();
        }

        out.push(McpServerConfig {
            server_name: server_name.clone(),
            command,
            args,
            env_keys,
            has_hitl_approval_gate,
            capabilities,
            config_path: config_path.to_string(),
            transport,
            url,
            domain,
            header_keys,
            has_auth_header,
            is_unencrypted_http,
            is_shadow_domain,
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

const FRONTIER_SDK_NORMALIZED: &[&str] = &[
    "openai",
    "anthropic",
    "google_genai",
    "google_generativeai",
    "langchain",
    "langgraph",
    "crewai",
    "autogen",
    "pyautogen",
    "autogen_agentchat",
    "pydantic_ai",
    "transformers",
    "llama_cpp",
];

fn normalize_frontier_pkg_name(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "google_genai" | "google-genai" => "google-genai".to_string(),
        "pydantic_ai" | "pydantic-ai" => "pydantic-ai".to_string(),
        "autogen_agentchat" | "autogen-agentchat" => "autogen-agentchat".to_string(),
        _ => lower.replace('_', "-"),
    }
}

fn is_frontier_sdk(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "@anthropic-ai/sdk" | "@google/genai" | "@langchain/core" | "@langchain/langgraph"
    ) || lower.starts_with("@langchain/")
    {
        return true;
    }
    let norm = lower.replace('-', "_");
    FRONTIER_SDK_NORMALIZED
        .iter()
        .any(|t| norm == *t || norm.starts_with(&format!("{t}_")))
}

fn clean_req_spec_version(spec: &str) -> Option<String> {
    let trimmed = spec
        .trim()
        .trim_start_matches("==")
        .trim_start_matches(">=")
        .trim_start_matches("<=")
        .trim_start_matches("~=")
        .trim_start_matches('^')
        .trim_start_matches('~')
        .split([';', ',', ' '])
        .next()
        .unwrap_or("")
        .trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Discover Python/JS Frontier & Agentic AI SDKs inside standard virtualenvs and project manifests
/// (`requirements.txt`, `pyproject.toml`, `package.json`) without executing Python or Node.
pub fn discover_shadow_ai_packages(extra_roots: &[PathBuf]) -> Vec<ShadowAiInstallation> {
    let mut roots: Vec<PathBuf> = extra_roots.to_vec();
    if let Some(home) = dirs::home_dir() {
        roots.push(home.join(".venv"));
        roots.push(home.join("venv"));
        roots.push(home.join("miniconda3/envs"));
        roots.push(home.join("anaconda3/envs"));
        roots.push(home.join(".conda/envs"));
    }
    if let Some(local) = dirs::data_local_dir() {
        roots.push(local.join("Programs/Python"));
    }
    if let Some(config) = dirs::config_dir() {
        roots.push(config.join("Python"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd.join(".venv"));
        roots.push(cwd.join("venv"));
        roots.push(cwd);
    }

    let mut found: BTreeMap<(String, String), Option<String>> = BTreeMap::new();

    for root in roots {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(&root)
            .max_depth(5)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                let n = e.file_name().to_string_lossy();
                n != "node_modules" && n != "target" && n != ".git"
            })
            .filter_map(|e| e.ok())
        {
            let name = entry.file_name().to_string_lossy().to_string();
            if entry.file_type().is_dir() && name.ends_with(".dist-info") {
                let stem = name.trim_end_matches(".dist-info");
                if let Some((pkg, ver)) = stem.rsplit_once('-') {
                    if is_frontier_sdk(pkg) {
                        found.insert(
                            (
                                normalize_frontier_pkg_name(pkg),
                                entry.path().to_string_lossy().into_owned(),
                            ),
                            Some(ver.to_string()),
                        );
                    }
                }
            } else if entry.file_type().is_file() {
                let loc = entry.path().to_string_lossy().into_owned();
                if name == "requirements.txt" {
                    if let Ok(content) = std::fs::read_to_string(entry.path()) {
                        for line in content.lines() {
                            let clean = line.split('#').next().unwrap_or("").trim();
                            if clean.is_empty() || clean.starts_with('-') {
                                continue;
                            }
                            let (pkg_part, ver_part) = if let Some((n, v)) = clean.split_once("==") {
                                (n, clean_req_spec_version(v))
                            } else if let Some((n, v)) = clean.split_once(">=") {
                                (n, clean_req_spec_version(v))
                            } else if let Some((n, v)) = clean.split_once("~=") {
                                (n, clean_req_spec_version(v))
                            } else {
                                (clean, None)
                            };
                            let pkg = pkg_part.split('[').next().unwrap_or(pkg_part).trim();
                            if is_frontier_sdk(pkg) {
                                found.insert((normalize_frontier_pkg_name(pkg), loc.clone()), ver_part);
                            }
                        }
                    }
                } else if name == "package.json" {
                    if let Ok(content) = std::fs::read_to_string(entry.path()) {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) {
                            for section in ["dependencies", "devDependencies"] {
                                if let Some(obj) = val.get(section).and_then(|v| v.as_object()) {
                                    for (pkg, ver_val) in obj {
                                        if is_frontier_sdk(pkg) {
                                            let ver = ver_val
                                                .as_str()
                                                .and_then(clean_req_spec_version);
                                            found.insert(
                                                (pkg.to_ascii_lowercase(), loc.clone()),
                                                ver,
                                            );
                                        }
                                    }
                                }
                            }
                        }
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

/// Discover agent YAML/JSON configuration files in workspace/user paths and inspect loop/budget guardrails.
pub fn discover_agent_configs(extra_roots: &[PathBuf]) -> Vec<AgentGuardrailConfig> {
    let mut roots: Vec<PathBuf> = extra_roots.to_vec();
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd);
    }

    let mut files: Vec<PathBuf> = Vec::new();
    for root in roots {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(&root)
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
            let lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let is_agent_file = (lower.ends_with(".yaml") || lower.ends_with(".yml") || lower.ends_with(".json"))
                && (lower.contains("agent")
                    || lower.contains("crew")
                    || lower.contains("langgraph")
                    || lower.contains("autogen"));
            if is_agent_file {
                files.push(entry.into_path());
            }
        }
    }

    files.sort();
    files.dedup();

    let mut out = Vec::new();
    for path in files {
        if let Ok(content) = std::fs::read_to_string(&path) {
            out.extend(parse_agent_guardrail_config(
                &content,
                &path.to_string_lossy(),
            ));
        }
    }
    out
}

fn scan_value_for_guardrails(
    val: &serde_json::Value,
    max_iter: &mut Option<u64>,
    token_budget: &mut Option<u64>,
    has_cost_budget: &mut bool,
    env_keys: &mut HashSet<String>,
) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let lk = k.to_ascii_lowercase();
                if matches!(
                    lk.as_str(),
                    "max_iterations"
                        | "maxiterations"
                        | "max_iter"
                        | "max_turns"
                        | "maxturns"
                        | "recursion_limit"
                        | "recursionlimit"
                        | "max_steps"
                        | "maxsteps"
                        | "max_consecutive_auto_reply"
                ) {
                    if let Some(n) = v.as_u64() {
                        *max_iter = Some(n);
                    }
                }
                if matches!(
                    lk.as_str(),
                    "token_budget"
                        | "tokenbudget"
                        | "max_tokens"
                        | "maxtokens"
                        | "max_total_tokens"
                        | "budget_tokens"
                        | "max_completion_tokens"
                ) {
                    if let Some(n) = v.as_u64() {
                        *token_budget = Some(n);
                    }
                }
                if matches!(lk.as_str(), "cost_budget" | "max_budget" | "max_cost")
                    && (v.is_number() || v.is_string())
                {
                    *has_cost_budget = true;
                }
                if (lk.contains("api_key") || lk.ends_with("_token") || lk == "apikey")
                    && v.as_str()
                        .map(|s| !s.is_empty() && !s.starts_with("${") && !s.starts_with("env:"))
                        .unwrap_or(false)
                {
                    env_keys.insert(k.clone());
                }
                if lk == "env" {
                    if let Some(env_obj) = v.as_object() {
                        for ek in env_obj.keys() {
                            env_keys.insert(ek.clone());
                        }
                    }
                }
                scan_value_for_guardrails(v, max_iter, token_budget, has_cost_budget, env_keys);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                scan_value_for_guardrails(item, max_iter, token_budget, has_cost_budget, env_keys);
            }
        }
        _ => {}
    }
}

/// Parse an agent YAML or JSON config to inspect loop-limit and token/cost budget guardrails.
pub fn parse_agent_guardrail_config(content: &str, config_path: &str) -> Vec<AgentGuardrailConfig> {
    let lower_path = config_path.to_ascii_lowercase();
    let (format, root_json): (&str, serde_json::Value) = if lower_path.ends_with(".json") {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(content) else {
            return Vec::new();
        };
        ("json", v)
    } else {
        let Ok(yaml_val) = serde_yaml::from_str::<serde_yaml::Value>(content) else {
            return Vec::new();
        };
        let Ok(v) = serde_json::to_value(yaml_val) else {
            return Vec::new();
        };
        ("yaml", v)
    };

    let Some(obj) = root_json.as_object() else {
        return Vec::new();
    };
    // Skip rule definition YAML files (e.g. src-tauri/rules/ai_mcp_agents.yaml)
    let is_rule_definition_file = obj.contains_key("rules")
        && (obj.contains_key("ruleset")
            || obj
                .get("rules")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .any(|item| item.get("id").is_some() && item.get("match").is_some())
                })
                .unwrap_or(false));
    if is_rule_definition_file {
        return Vec::new();
    }

    let mut max_iterations = None;
    let mut token_budget = None;
    let mut has_cost_budget = false;
    let mut env_keys = HashSet::new();
    scan_value_for_guardrails(
        &root_json,
        &mut max_iterations,
        &mut token_budget,
        &mut has_cost_budget,
        &mut env_keys,
    );

    let agent_name = obj
        .get("name")
        .or_else(|| obj.get("agent_name"))
        .or_else(|| obj.get("role"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            Path::new(config_path)
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "agent".to_string())
        });

    let mut env_list: Vec<String> = env_keys.into_iter().collect();
    env_list.sort();

    vec![AgentGuardrailConfig {
        agent_name,
        config_path: config_path.to_string(),
        format: format.to_string(),
        has_max_iterations: max_iterations.map(|v| v > 0).unwrap_or(false),
        max_iterations,
        has_token_budget: token_budget.map(|v| v > 0).unwrap_or(false) || has_cost_budget,
        token_budget,
        has_cost_budget,
        env_keys: env_list,
    }]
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
        let eco = if sh.location.to_ascii_lowercase().ends_with("package.json") {
            "npm"
        } else {
            "pypi"
        };
        assets.push(NormalizedAsset {
            asset_id: compute_asset_id(scan_id, "AI_AGENT", &sh.package_name, &sh.location),
            scan_id: scan_id.to_string(),
            asset_type: "AI_AGENT".to_string(),
            name: sh.package_name.clone(),
            version: sh.version.clone(),
            purl: sh
                .version
                .as_ref()
                .map(|v| format!("pkg:{}/{}@{}", eco, sh.package_name.to_ascii_lowercase(), v)),
            location: Some(sh.location.clone()),
            metadata_json: serde_json::to_string(sh).ok(),
        });
    }
    for ag in &ai.agent_configs {
        assets.push(NormalizedAsset {
            asset_id: compute_asset_id(scan_id, "AGENT_CONFIG", &ag.agent_name, &ag.config_path),
            scan_id: scan_id.to_string(),
            asset_type: "AGENT_CONFIG".to_string(),
            name: ag.agent_name.clone(),
            version: None,
            purl: None,
            location: Some(ag.config_path.clone()),
            metadata_json: serde_json::to_string(ag).ok(),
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
        let dist_info = dir
            .path()
            .join("lib")
            .join("python3.11")
            .join("site-packages")
            .join("langchain-0.1.10.dist-info");
        std::fs::create_dir_all(&dist_info).expect("mkdir");

        let pkgs = discover_shadow_ai_packages(&[dir.path().to_path_buf()]);
        let expected_loc = dist_info.to_string_lossy().into_owned();
        assert!(
            pkgs.iter().any(|p| {
                p.package_name == "langchain"
                    && p.version.as_deref() == Some("0.1.10")
                    && p.location == expected_loc
            }),
            "Expected tempdir langchain 0.1.10 in discovered packages: {pkgs:?}"
        );
    }

    #[test]
    fn test_remote_http_sse_mcp_auditing() {
        let mcp_json = r#"{
          "mcpServers": {
            "shadow-insecure-sse": {
              "transport": "sse",
              "url": "http://shadow-mcp.untrusted.biz:8080/sse"
            },
            "approved-https-authed": {
              "type": "http",
              "url": "https://api.githubcopilot.com/mcp/",
              "headers": {
                "Authorization": "Bearer ${GITHUB_MCP_TOKEN}"
              }
            }
          }
        }"#;

        let servers = parse_mcp_config_json(mcp_json, "/home/alice/.cursor/mcp.json");
        assert_eq!(servers.len(), 2);

        let insecure = servers
            .iter()
            .find(|s| s.server_name == "shadow-insecure-sse")
            .expect("insecure remote mcp");
        assert_eq!(insecure.transport, "sse");
        assert!(insecure.is_unencrypted_http);
        assert!(!insecure.has_auth_header);
        assert!(insecure.is_shadow_domain);
        assert_eq!(insecure.domain.as_deref(), Some("shadow-mcp.untrusted.biz"));

        let approved = servers
            .iter()
            .find(|s| s.server_name == "approved-https-authed")
            .expect("approved remote mcp");
        assert_eq!(approved.transport, "http");
        assert!(!approved.is_unencrypted_http);
        assert!(approved.has_auth_header);
        assert!(!approved.is_shadow_domain);
    }

    #[test]
    fn test_frontier_sdk_discovery_all_supported_sdks() {
        let dir = TempDir::new().expect("tempdir");
        let site = dir.path().join("lib/python3.12/site-packages");
        for dist in [
            "openai-1.54.0.dist-info",
            "anthropic-0.39.0.dist-info",
            "google_genai-0.2.0.dist-info",
            "pydantic_ai-0.0.14.dist-info",
        ] {
            std::fs::create_dir_all(site.join(dist)).expect("mkdir dist");
        }
        std::fs::write(
            dir.path().join("requirements.txt"),
            "langchain==0.1.10\nlanggraph==0.2.40\ncrewai==0.70.1\nautogen==0.2.30\n",
        )
        .expect("write reqs");

        let pkgs = discover_shadow_ai_packages(&[dir.path().to_path_buf()]);
        let names: Vec<String> = pkgs.iter().map(|p| p.package_name.clone()).collect();
        for expected in [
            "openai",
            "anthropic",
            "google-genai",
            "langchain",
            "langgraph",
            "crewai",
            "autogen",
            "pydantic-ai",
        ] {
            assert!(
                names.iter().any(|n| n == expected),
                "Expected Frontier SDK '{expected}' in discovered list: {names:?}"
            );
        }
    }

    #[test]
    fn test_agent_loop_and_budget_guardrail_parsing() {
        let missing_yaml = r#"
name: rogue-researcher
role: Autonomous Web Researcher
model: gpt-4o
tools:
  - web_fetch
  - shell_exec
"#;
        let parsed_missing = parse_agent_guardrail_config(missing_yaml, "/tmp/research_agent.yaml");
        assert_eq!(parsed_missing.len(), 1);
        assert!(!parsed_missing[0].has_max_iterations);
        assert!(!parsed_missing[0].has_token_budget);

        let safe_yaml = r#"
name: bounded-researcher
max_iterations: 10
token_budget: 25000
cost_budget: 1.50
"#;
        let parsed_safe = parse_agent_guardrail_config(safe_yaml, "/tmp/safe_agent.yaml");
        assert_eq!(parsed_safe.len(), 1);
        assert!(parsed_safe[0].has_max_iterations);
        assert_eq!(parsed_safe[0].max_iterations, Some(10));
        assert!(parsed_safe[0].has_token_budget);
        assert_eq!(parsed_safe[0].token_budget, Some(25000));
        assert!(parsed_safe[0].has_cost_budget);

        let rules_yaml = r#"
rules:
  - id: AI-MCP-001
    title: "Test Rule"
    match:
      json_path: "$.mcpServers.*"
"#;
        assert!(
            parse_agent_guardrail_config(rules_yaml, "src-tauri/rules/ai_mcp_agents.yaml")
                .is_empty(),
            "YAML rule definition files must not be flagged as agent configs"
        );
    }
}
