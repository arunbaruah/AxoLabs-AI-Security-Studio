use crate::ai::command_linter::filter_safe_command;
use crate::ai::redactor::{FourStageRedactor, RedactionContext, TokenVault};
use crate::db::FindingRecord;
use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LlmProviderMode {
    LocalSidecar,
    Gemini,
    OpenAi,
    Anthropic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuredRemediation {
    pub finding_id: String,
    pub plain_english_risk: String,
    pub impact_summary: String,
    pub safe_command: Option<String>,
    pub dry_run_command: Option<String>,
    pub manual_steps: Vec<String>,
    pub provider_used: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutiveBrief {
    pub summary: String,
    pub top_priorities: Vec<String>,
    pub provider_used: String,
    pub redacted_payload_verified: bool,
}

#[derive(Debug, Deserialize)]
struct RawRemediationSchema {
    plain_english_risk: String,
    impact_summary: String,
    safe_command: Option<String>,
    dry_run_command: Option<String>,
    #[serde(default)]
    manual_steps: Vec<String>,
}

/// JSON Schema passed to local `llama-server` GBNF `response_format`.
pub fn remediation_json_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "json_schema",
        "json_schema": {
            "name": "remediation_response",
            "strict": true,
            "schema": {
                "type": "object",
                "properties": {
                    "plain_english_risk": { "type": "string" },
                    "impact_summary": { "type": "string" },
                    "safe_command": { "type": ["string", "null"] },
                    "dry_run_command": { "type": ["string", "null"] },
                    "manual_steps": {
                        "type": "array",
                        "items": { "type": "string" }
                    }
                },
                "required": ["plain_english_risk", "impact_summary", "manual_steps"],
                "additionalProperties": false
            }
        }
    })
}

/// Enrich a batch of 1–3 findings via local `llama-server` (`127.0.0.1`), falling back cleanly to deterministic synthesis if unavailable.
pub async fn explain_findings_local(
    local_endpoint: Option<&str>,
    findings: &[FindingRecord],
    ctx: &RedactionContext,
) -> AppResult<Vec<StructuredRemediation>> {
    let mut results = Vec::new();

    for chunk in findings.chunks(3) {
        for finding in chunk {
            let mut vault = TokenVault::new();
            let redacted_evidence =
                FourStageRedactor::redact(&finding.evidence_json, ctx, &mut vault);
            let redacted_title = FourStageRedactor::redact(&finding.title, ctx, &mut vault);

            let parsed = if let Some(base_url) = local_endpoint {
                query_local_llama_server(base_url, &redacted_title, finding, &redacted_evidence)
                    .await
                    .ok()
            } else {
                None
            };

            let raw = parsed.unwrap_or_else(|| deterministic_fallback_remediation(finding));

            // Lint LLM-generated commands BEFORE rehydration and display
            let safe_command = filter_safe_command(raw.safe_command).map(|c| vault.rehydrate(&c));
            let dry_run_command =
                filter_safe_command(raw.dry_run_command).map(|c| vault.rehydrate(&c));

            let out = StructuredRemediation {
                finding_id: finding.finding_id.clone(),
                plain_english_risk: vault.rehydrate(&raw.plain_english_risk),
                impact_summary: vault.rehydrate(&raw.impact_summary),
                safe_command,
                dry_run_command,
                manual_steps: raw
                    .manual_steps
                    .into_iter()
                    .map(|s| vault.rehydrate(&s))
                    .collect(),
                provider_used: if local_endpoint.is_some() {
                    "local-llama-server".to_string()
                } else {
                    "deterministic-offline".to_string()
                },
            };

            vault.wipe();
            results.push(out);
        }
    }

    Ok(results)
}

async fn query_local_llama_server(
    base_url: &str,
    redacted_title: &str,
    finding: &FindingRecord,
    redacted_evidence: &str,
) -> AppResult<RawRemediationSchema> {
    if !base_url.starts_with("http://127.0.0.1") && !base_url.starts_with("http://localhost") {
        return Err(AppError::Validation(
            "Local LLM endpoint must be loopback-bound (127.0.0.1)".to_string(),
        ));
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;

    let payload = serde_json::json!({
        "model": "local-model",
        "temperature": 0.1,
        "response_format": remediation_json_schema(),
        "messages": [
            {
                "role": "system",
                "content": "You are a defensive security engineer. Explain the verified finding concisely and propose a safe, non-destructive remediation command and dry-run check in valid JSON."
            },
            {
                "role": "user",
                "content": format!(
                    "Rule: {}\nSeverity: {}\nTitle: {}\nEvidence: {}",
                    finding.rule_id, finding.severity, redacted_title, redacted_evidence
                )
            }
        ]
    });

    let url = format!("{}/v1/chat/completions", base_url.trim_end_matches('/'));
    let resp = client.post(&url).json(&payload).send().await?;
    if !resp.status().is_success() {
        return Err(AppError::Validation(format!(
            "Local llama-server returned HTTP {}",
            resp.status()
        )));
    }
    let body: serde_json::Value = resp.json().await?;
    let content = body
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::Validation("Missing completion content".to_string()))?;

    let parsed: RawRemediationSchema = serde_json::from_str(content)?;
    Ok(parsed)
}

/// Synthesize an executive brief via BYOK cloud LLM after passing the 4-stage redactor + Zero-Leak Assertion.
/// Automatically falls back to deterministic local synthesis if Zero-Leak Assertion triggers or cloud call fails.
pub async fn synthesize_executive_brief_byok(
    provider: &LlmProviderMode,
    api_key: &str,
    score: i64,
    findings: &[FindingRecord],
    ctx: &RedactionContext,
) -> AppResult<ExecutiveBrief> {
    let mut vault = TokenVault::new();
    let redacted_lines: Vec<String> = findings
        .iter()
        .take(25)
        .map(|f| {
            let t = FourStageRedactor::redact(&f.title, ctx, &mut vault);
            format!("- [{}] {} ({})", f.severity, t, f.rule_id)
        })
        .collect();

    let summary_prompt = format!(
        "Host Security Score: {score}/100.\nVerified Findings ({} total):\n{}\nProvide a concise executive risk summary and 3 prioritized remediation actions.",
        findings.len(),
        redacted_lines.join("\n")
    );

    // Zero-Leak Assertion Gate BEFORE any outbound BYOK HTTP request
    if FourStageRedactor::assert_zero_leak(&summary_prompt, ctx).is_err() {
        vault.wipe();
        return Ok(deterministic_executive_brief(
            score,
            findings,
            "local-fallback (zero-leak-gate-triggered)",
            false,
        ));
    }

    let cloud_res = match provider {
        LlmProviderMode::Gemini => call_gemini_byok(api_key, &summary_prompt).await,
        LlmProviderMode::OpenAi => call_openai_byok(api_key, &summary_prompt).await,
        LlmProviderMode::Anthropic => call_anthropic_byok(api_key, &summary_prompt).await,
        LlmProviderMode::LocalSidecar => Err(AppError::Validation("Local mode".to_string())),
    };

    let out = match cloud_res {
        Ok(text) => {
            let rehydrated = vault.rehydrate(&text);
            ExecutiveBrief {
                summary: rehydrated,
                top_priorities: findings
                    .iter()
                    .take(3)
                    .map(|f| format!("[{}] {}", f.severity, f.title))
                    .collect(),
                provider_used: format!("{provider:?}"),
                redacted_payload_verified: true,
            }
        }
        Err(_) => deterministic_executive_brief(score, findings, "local-fallback", true),
    };

    vault.wipe();
    Ok(out)
}

async fn call_gemini_byok(api_key: &str, prompt: &str) -> AppResult<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;
    let url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={api_key}"
    );
    let body = serde_json::json!({
        "contents": [{ "parts": [{ "text": prompt }] }],
        "generationConfig": { "temperature": 0.1 }
    });
    let resp = client.post(&url).json(&body).send().await?;
    if !resp.status().is_success() {
        return Err(AppError::Validation("Gemini API request failed".to_string()));
    }
    let val: serde_json::Value = resp.json().await?;
    val.pointer("/candidates/0/content/parts/0/text")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .ok_or_else(|| AppError::Validation("Empty Gemini response".to_string()))
}

async fn call_openai_byok(api_key: &str, prompt: &str) -> AppResult<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;
    let body = serde_json::json!({
        "model": "gpt-4o-mini",
        "temperature": 0.1,
        "messages": [
            { "role": "system", "content": "You are an executive cybersecurity advisor." },
            { "role": "user", "content": prompt }
        ]
    });
    let resp = client
        .post("https://api.openai.com/v1/chat/completions")
        .bearer_auth(api_key)
        .json(&body)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(AppError::Validation("OpenAI API request failed".to_string()));
    }
    let val: serde_json::Value = resp.json().await?;
    val.pointer("/choices/0/message/content")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .ok_or_else(|| AppError::Validation("Empty OpenAI response".to_string()))
}

async fn call_anthropic_byok(api_key: &str, prompt: &str) -> AppResult<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;
    let body = serde_json::json!({
        "model": "claude-3-5-haiku-latest",
        "max_tokens": 512,
        "messages": [{ "role": "user", "content": prompt }]
    });
    let resp = client
        .post("https://api.anthropic.com/v1/messages")
        .header("x-api-key", api_key)
        .header("anthropic-version", "2023-06-01")
        .json(&body)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(AppError::Validation("Anthropic API request failed".to_string()));
    }
    let val: serde_json::Value = resp.json().await?;
    val.pointer("/content/0/text")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .ok_or_else(|| AppError::Validation("Empty Anthropic response".to_string()))
}

fn deterministic_fallback_remediation(finding: &FindingRecord) -> RawRemediationSchema {
    RawRemediationSchema {
        plain_english_risk: format!(
            "Rule {} ({}) detected: {}.",
            finding.rule_id, finding.severity, finding.title
        ),
        impact_summary: if finding.is_kev {
            "This vulnerability is listed in the CISA Known Exploited Vulnerabilities (KEV) catalog and poses active exploitation risk.".to_string()
        } else {
            "Unmitigated exposure increases local privilege escalation, secret leakage, or agentic prompt-injection risk.".to_string()
        },
        safe_command: None,
        dry_run_command: None,
        manual_steps: vec![
            finding
                .remediation_cmd
                .clone()
                .unwrap_or_else(|| "Review the finding evidence and apply least-privilege controls.".to_string()),
            "Re-run the audit scan after applying the configuration change to verify resolution via Drift View.".to_string(),
        ],
    }
}

fn deterministic_executive_brief(
    score: i64,
    findings: &[FindingRecord],
    provider_used: &str,
    verified: bool,
) -> ExecutiveBrief {
    let crit = findings.iter().filter(|f| f.severity == "CRITICAL").count();
    let high = findings.iter().filter(|f| f.severity == "HIGH").count();
    let kev = findings.iter().filter(|f| f.is_kev).count();
    ExecutiveBrief {
        summary: format!(
            "Host security score is {score}/100 across {} verified findings ({crit} Critical, {high} High, {kev} CISA KEV). Prioritize resolving Critical agentic/network exposures and rotating any exposed plaintext secrets.",
            findings.len()
        ),
        top_priorities: findings
            .iter()
            .take(3)
            .map(|f| format!("[{}] {}", f.severity, f.title))
            .collect(),
        provider_used: provider_used.to_string(),
        redacted_payload_verified: verified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_local_llama_server_structured_json_and_command_linter() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let inner_json = serde_json::json!({
                    "plain_english_risk": "Ollama is exposed on 0.0.0.0 for [USER_1] on [HOST_1].",
                    "impact_summary": "Any LAN peer can send unauthenticated prompts.",
                    "safe_command": "OLLAMA_HOST=127.0.0.1:11434 ollama serve",
                    "dry_run_command": "rm -rf /",
                    "manual_steps": ["Bind Ollama to 127.0.0.1"]
                });
                let chat_resp = serde_json::json!({
                    "choices": [{
                        "message": {
                            "content": inner_json.to_string()
                        }
                    }]
                })
                .to_string();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    chat_resp.len(),
                    chat_resp
                );
                let _ = sock.write_all(http.as_bytes()).await;
            }
        });

        let finding = FindingRecord {
            finding_id: "f1".to_string(),
            scan_id: "s1".to_string(),
            asset_id: None,
            fingerprint: "fp1".to_string(),
            rule_id: "AI-LLM-001".to_string(),
            category: "NETWORK".to_string(),
            title: "Exposed Ollama for alice_sec on ws-1".to_string(),
            severity: "CRITICAL".to_string(),
            cvss_score: Some(9.4),
            epss_score: Some(0.45),
            is_kev: false,
            evidence_json: r#"{"host":"ws-1","bind":"0.0.0.0"}"#.to_string(),
            compliance_tags: vec![],
            remediation_cmd: None,
            ai_explanation: None,
        };
        let ctx = RedactionContext {
            username: "alice_sec".to_string(),
            hostname: "ws-1".to_string(),
            home_dir: "/home/alice_sec".to_string(),
            extra_secrets: vec![],
        };

        let endpoint = format!("http://127.0.0.1:{port}");
        let res = explain_findings_local(Some(&endpoint), &[finding], &ctx)
            .await
            .expect("explain");
        assert_eq!(res.len(), 1);
        // Reversible tokens rehydrated for local display
        assert!(res[0].plain_english_risk.contains("alice_sec"));
        assert!(res[0].plain_english_risk.contains("ws-1"));
        // Safe command preserved; destructive dry_run_command blocked by linter
        assert_eq!(
            res[0].safe_command.as_deref(),
            Some("OLLAMA_HOST=127.0.0.1:11434 ollama serve")
        );
        assert!(res[0].dry_run_command.is_none());

        server.abort();
    }
}
