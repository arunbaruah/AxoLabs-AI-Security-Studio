use crate::ai::redactor::{FourStageRedactor, RedactionContext, TokenVault};
use crate::collectors::model_provenance::ProvenanceCheckOutcome;
use crate::collectors::weight_inspector::{
    ModelWeightDiffResult, ModelWeightInspectionResult, ShardScanSummary,
};
use crate::engine::rule_evaluator::PreflightCheckResult;
use crate::error::AppResult;
use crate::reporting::pdf_html::{escape_html, pretty_evidence_json, wrap_html_with_sha256_footer};
use crate::reporting::{compute_sha256, ExportedReport, ReportFormat};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use std::path::Path;

const SHARED_PRINT_CSS: &str = r#"
  body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #0f172a; background: #fff; }
  h1, h2 { color: #0f172a; border-bottom: 1px solid #cbd5e1; padding-bottom: 0.4rem; }
  .meta { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 1rem; margin: 1rem 0 1.5rem; }
  .stat { border: 1px solid #e2e8f0; border-radius: 8px; padding: 0.9rem; background: #f8fafc; }
  .stat span { font-size: 0.75rem; color: #475569; }
  .stat h2, .stat h3 { border-bottom: none; padding-bottom: 0; margin: 0.25rem 0 0; }
  .banner { border-radius: 8px; padding: 0.85rem 1rem; margin-bottom: 1.25rem; font-size: 0.85rem; }
  .banner-safe { border: 1px solid #86efac; background: #f0fdf4; color: #166534; }
  .banner-caution { border: 1px solid #fcd34d; background: #fffbeb; color: #92400e; }
  .banner-danger { border: 1px solid #fca5a5; background: #fef2f2; color: #991b1b; }
  table { width: 100%; border-collapse: collapse; font-size: 0.84rem; margin-bottom: 1.5rem; }
  th, td { border: 1px solid #e2e8f0; padding: 0.5rem; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; }
  pre { white-space: pre-wrap; word-break: break-word; margin: 0; font-size: 0.75rem; background: #f8fafc; padding: 0.45rem; border-radius: 4px; border: 1px solid #e2e8f0; }
  .badge { padding: 0.15rem 0.45rem; border-radius: 4px; font-weight: 700; font-size: 0.75rem; display: inline-block; }
  .sev-critical, .status-bad { background: #fee2e2; color: #991b1b; }
  .sev-high { background: #ffedd5; color: #9a3412; }
  .sev-medium { background: #fef3c7; color: #92400e; }
  .sev-low, .status-ok { background: #dcfce7; color: #166534; }
  .status-info { background: #e2e8f0; color: #334155; }
  @media print { body { margin: 0.5in; } }
"#;

fn redact_always(input: &str, ctx: &RedactionContext) -> String {
    let mut vault = TokenVault::new();
    let out = FourStageRedactor::redact(input, ctx, &mut vault);
    vault.wipe();
    out
}

pub fn slugify_target(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| raw.to_string());
    let mut slug = String::new();
    let mut prev_sep = false;
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep && !slug.is_empty() {
            slug.push('_');
            prev_sep = true;
        }
        if slug.len() >= 32 {
            break;
        }
    }
    let trimmed = slug.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "target".to_string()
    } else {
        trimmed
    }
}

fn format_utc_ts(ts: i64) -> String {
    let valid_ts = if ts > 0 {
        ts
    } else {
        chrono::Utc::now().timestamp()
    };
    DateTime::from_timestamp(valid_ts, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| valid_ts.to_string())
}

fn preflight_verdict(res: &PreflightCheckResult) -> &'static str {
    if res.passed {
        "SAFE"
    } else if res.risk_level.eq_ignore_ascii_case("CRITICAL") {
        "DANGEROUS"
    } else {
        "CAUTION"
    }
}

fn extract_location_and_line(evidence_json: &str, ctx: &RedactionContext) -> String {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(evidence_json) else {
        return "—".to_string();
    };
    let path_str = val
        .get("file_path")
        .or_else(|| val.get("file"))
        .and_then(|v| v.as_str())
        .map(|s| redact_always(s, ctx));
    let line_num = val
        .get("line_number")
        .or_else(|| val.get("line"))
        .and_then(|v| v.as_u64());

    match (path_str, line_num) {
        (Some(p), Some(ln)) => format!("{p}:{ln}"),
        (Some(p), None) => p,
        (None, Some(ln)) => format!("line {ln}"),
        (None, None) => "—".to_string(),
    }
}

fn sanitize_preflight_result(
    raw: &PreflightCheckResult,
    ctx: &RedactionContext,
) -> PreflightCheckResult {
    let mut sanitized = raw.clone();
    sanitized.file_name = redact_always(&raw.file_name, ctx);
    sanitized.detected_frameworks = raw
        .detected_frameworks
        .iter()
        .map(|f| redact_always(f, ctx))
        .collect();
    if sanitized.files_scanned == 0 {
        sanitized.files_scanned = 1;
    }
    if sanitized.scanned_at <= 0 {
        sanitized.scanned_at = chrono::Utc::now().timestamp();
    }
    for m in &mut sanitized.mcp_servers {
        m.server_name = redact_always(&m.server_name, ctx);
        m.command = redact_always(&m.command, ctx);
        m.args = m.args.iter().map(|a| redact_always(a, ctx)).collect();
        m.config_path = redact_always(&m.config_path, ctx);
        m.url = m.url.as_ref().map(|u| redact_always(u, ctx));
        m.domain = m.domain.as_ref().map(|d| redact_always(d, ctx));
    }
    for f in &mut sanitized.findings {
        f.title = redact_always(&f.title, ctx);
        f.evidence_json = redact_always(&f.evidence_json, ctx);
        f.remediation_cmd = f
            .remediation_cmd
            .as_ref()
            .map(|r| redact_always(r, ctx));
    }
    sanitized
}

/// Export a tamper-evident, strictly sanitized HTML or JSON Pre-Flight report for a dropped config or Agentic App folder.
pub fn export_preflight_report(
    result: &PreflightCheckResult,
    format: ReportFormat,
    ctx: &RedactionContext,
) -> AppResult<ExportedReport> {
    let sanitized = sanitize_preflight_result(result, ctx);
    let ts = sanitized.scanned_at;
    let slug = slugify_target(&sanitized.file_name);
    let verdict = preflight_verdict(&sanitized);

    match format {
        ReportFormat::Json => {
            let payload_body = serde_json::json!({
                "tool": "AxoLabs AI Security Studio",
                "report_type": "PREFLIGHT_AUDIT",
                "verdict": verdict,
                "scanned_at": ts,
                "scanned_at_utc": format_utc_ts(ts),
                "target": sanitized.file_name,
                "files_scanned": sanitized.files_scanned,
                "mcp_servers_parsed": sanitized.mcp_servers.len(),
                "detected_frameworks": sanitized.detected_frameworks,
                "risk_level": sanitized.risk_level,
                "passed": sanitized.passed,
                "findings": sanitized.findings,
                "mcp_servers": sanitized.mcp_servers,
            });
            let prelim = serde_json::to_string_pretty(&payload_body)?;
            let body_sha = compute_sha256(&prelim);
            let final_json = serde_json::json!({
                "tool": payload_body["tool"],
                "report_type": payload_body["report_type"],
                "verdict": payload_body["verdict"],
                "scanned_at": payload_body["scanned_at"],
                "scanned_at_utc": payload_body["scanned_at_utc"],
                "target": payload_body["target"],
                "files_scanned": payload_body["files_scanned"],
                "mcp_servers_parsed": payload_body["mcp_servers_parsed"],
                "detected_frameworks": payload_body["detected_frameworks"],
                "risk_level": payload_body["risk_level"],
                "passed": payload_body["passed"],
                "findings": payload_body["findings"],
                "mcp_servers": payload_body["mcp_servers"],
                "report_content_sha256": body_sha,
            });
            let serialized = serde_json::to_string_pretty(&final_json)?;
            let sha = compute_sha256(&serialized);
            Ok(ExportedReport {
                format: ReportFormat::Json,
                content: serialized,
                sha256: sha,
                sanitized: true,
                suggested_filename: format!("axolabs_preflight_{slug}_{ts}.json"),
            })
        }
        ReportFormat::Html => {
            let banner_cls = match verdict {
                "SAFE" => "banner-safe",
                "DANGEROUS" => "banner-danger",
                _ => "banner-caution",
            };
            let frameworks = if sanitized.detected_frameworks.is_empty() {
                "Generic / Config File".to_string()
            } else {
                sanitized.detected_frameworks.join(", ")
            };

            let mut rows = String::new();
            for f in &sanitized.findings {
                let sev_cls = match f.severity.as_str() {
                    "CRITICAL" => "sev-critical",
                    "HIGH" => "sev-high",
                    "MEDIUM" => "sev-medium",
                    _ => "sev-low",
                };
                let loc = extract_location_and_line(&f.evidence_json, ctx);
                let ev_pretty = pretty_evidence_json(&f.evidence_json);
                let rem = f.remediation_cmd.as_deref().unwrap_or("Review policy finding");
                rows.push_str(&format!(
                    "<tr><td><span class='badge {sev_cls}'>{}</span></td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td><pre>{}</pre></td><td>{}</td></tr>",
                    escape_html(&f.severity),
                    escape_html(&f.rule_id),
                    escape_html(&f.title),
                    escape_html(&loc),
                    escape_html(&ev_pretty),
                    escape_html(rem),
                ));
            }
            if rows.is_empty() {
                rows = "<tr><td colspan='6'>Zero deterministic policy violations detected.</td></tr>".to_string();
            }

            let body = format!(
                r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AxoLabs AI Security Studio — Pre-Flight Security Report</title>
<style>{SHARED_PRINT_CSS}</style>
</head>
<body>
  <h1>AxoLabs AI Security Studio — Pre-Flight Policy &amp; App Folder Report</h1>
  <p><strong>Target:</strong> <code>{target}</code> &bull; <strong>Scan Date:</strong> {scan_date} &bull; <strong>Sanitized:</strong> YES (Zero-Leak Redacted)</p>
  <div class="banner {banner_cls}">
    <strong>Overall Verdict: {verdict}</strong> (Risk Level: {risk_level}) &bull; <strong>Detected Frameworks:</strong> {frameworks}
  </div>
  <div class="meta">
    <div class="stat"><span>Verdict</span><h3>{verdict}</h3></div>
    <div class="stat"><span>Files Scanned</span><h3>{files}</h3></div>
    <div class="stat"><span>MCP Servers Parsed</span><h3>{mcps}</h3></div>
    <div class="stat"><span>Findings</span><h3>{f_count}</h3></div>
  </div>
  <h2>Itemized Policy Findings ({f_count})</h2>
  <table>
    <thead>
      <tr>
        <th>Severity</th>
        <th>Rule ID</th>
        <th>Title</th>
        <th>Location</th>
        <th>Redacted Evidence</th>
        <th>Remediation</th>
      </tr>
    </thead>
    <tbody>{rows}</tbody>
  </table>
</body>
</html>"#,
                target = escape_html(&sanitized.file_name),
                scan_date = escape_html(&format_utc_ts(ts)),
                verdict = verdict,
                risk_level = escape_html(&sanitized.risk_level),
                frameworks = escape_html(&frameworks),
                files = sanitized.files_scanned,
                mcps = sanitized.mcp_servers.len(),
                f_count = sanitized.findings.len(),
                rows = rows,
            );

            let (content, sha256) = wrap_html_with_sha256_footer(&body);
            Ok(ExportedReport {
                format: ReportFormat::Html,
                content,
                sha256,
                sanitized: true,
                suggested_filename: format!("axolabs_preflight_{slug}_{ts}.html"),
            })
        }
        _ => Err(crate::error::AppError::Validation(
            "Pre-Flight export supports HTML (and Print/PDF) or JSON formats".to_string(),
        )),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum LazarusReportInput {
    Single(ModelWeightInspectionResult),
    Diff(ModelWeightDiffResult),
}

fn format_provenance_label(p: &ProvenanceCheckOutcome) -> (String, &'static str) {
    match p {
        ProvenanceCheckOutcome::VerifiedMatch { model_id, .. } => {
            (format!("VerifiedMatch ({model_id})"), "status-ok")
        }
        ProvenanceCheckOutcome::HashMismatch {
            model_id,
            expected_sha256,
            ..
        } => (
            format!(
                "AI-MOD-003 HashMismatch vs {model_id} (expected {})",
                expected_sha256.chars().take(12).collect::<String>()
            ),
            "status-bad",
        ),
        ProvenanceCheckOutcome::Unregistered => ("Unregistered".to_string(), "status-info"),
    }
}

fn sanitize_shards(shards: &[ShardScanSummary], ctx: &RedactionContext) -> Vec<ShardScanSummary> {
    shards
        .iter()
        .map(|s| {
            let mut copy = s.clone();
            copy.file_name = redact_always(&s.file_name, ctx);
            copy.file_path = redact_always(&s.file_path, ctx);
            copy
        })
        .collect()
}

fn render_shard_provenance_rows(shards: &[ShardScanSummary]) -> String {
    if shards.is_empty() {
        return "<tr><td colspan='5'>No shard digest metadata captured.</td></tr>".to_string();
    }
    shards
        .iter()
        .map(|s| {
            let (prov_text, prov_cls) = format_provenance_label(&s.provenance_status);
            format!(
                "<tr><td><code>{}</code></td><td>{} bytes</td><td><code>{}</code></td><td><span class='badge {prov_cls}'>{}</span></td><td>{}</td></tr>",
                escape_html(&s.file_name),
                s.file_size_bytes,
                escape_html(&s.sha256),
                escape_html(&prov_text),
                if s.contains_final_layer { "YES" } else { "No" }
            )
        })
        .collect()
}

/// Export a tamper-evident, sanitized HTML or JSON Model Weight (Lazarus Check) report for either
/// Reference-Free or Clean vs. Suspect Diff mode.
pub fn export_lazarus_report(
    input: &LazarusReportInput,
    format: ReportFormat,
    ctx: &RedactionContext,
) -> AppResult<ExportedReport> {
    let ts = chrono::Utc::now().timestamp();

    match input {
        LazarusReportInput::Single(raw) => {
            let mut clean_res = raw.clone();
            clean_res.file_path = redact_always(&raw.file_path, ctx);
            clean_res.shards = sanitize_shards(&raw.shards, ctx);
            clean_res.warnings = raw.warnings.iter().map(|w| redact_always(w, ctx)).collect();

            let has_hash_mismatch = matches!(
                clean_res.provenance_status,
                Some(ProvenanceCheckOutcome::HashMismatch { .. })
            );
            let overall_status = if clean_res.flagged_anomalous || has_hash_mismatch {
                "SUSPECTED BACKDOOR"
            } else {
                "CLEAN"
            };
            let slug = slugify_target(&clean_res.file_path);

            match format {
                ReportFormat::Json => {
                    let body = serde_json::json!({
                        "tool": "AxoLabs AI Security Studio",
                        "report_type": "LAZARUS_WEIGHT_INSPECTION",
                        "mode": "Reference-Free",
                        "overall_status": overall_status,
                        "scanned_at": ts,
                        "scanned_at_utc": format_utc_ts(ts),
                        "result": clean_res,
                    });
                    let prelim = serde_json::to_string_pretty(&body)?;
                    let body_sha = compute_sha256(&prelim);
                    let final_json = serde_json::json!({
                        "tool": body["tool"],
                        "report_type": body["report_type"],
                        "mode": body["mode"],
                        "overall_status": body["overall_status"],
                        "scanned_at": body["scanned_at"],
                        "scanned_at_utc": body["scanned_at_utc"],
                        "result": body["result"],
                        "report_content_sha256": body_sha,
                    });
                    let serialized = serde_json::to_string_pretty(&final_json)?;
                    let sha = compute_sha256(&serialized);
                    Ok(ExportedReport {
                        format: ReportFormat::Json,
                        content: serialized,
                        sha256: sha,
                        sanitized: true,
                        suggested_filename: format!("axolabs_lazarus_audit_{slug}_{ts}.json"),
                    })
                }
                ReportFormat::Html => {
                    let banner_cls = if overall_status == "CLEAN" {
                        "banner-safe"
                    } else {
                        "banner-danger"
                    };
                    let shard_rows = render_shard_provenance_rows(&clean_res.shards);
                    let mut tensor_rows = String::new();
                    for t in &clean_res.inspected_tensors {
                        let status_cls = if t.anomalous { "sev-critical" } else { "status-ok" };
                        let status_txt = if t.anomalous {
                            t.recommended_severity.as_str()
                        } else {
                            "CLEAN"
                        };
                        let idx_list = if t.top_outlier_indices.is_empty() {
                            "—".to_string()
                        } else {
                            t.top_outlier_indices
                                .iter()
                                .map(usize::to_string)
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        tensor_rows.push_str(&format!(
                            "<tr><td><code>{}</code></td><td>{:?}</td><td>{}</td><td>{}</td><td>{:.2}</td><td><code>{}</code></td><td><span class='badge {status_cls}'>{}</span></td></tr>",
                            escape_html(&t.tensor_name),
                            t.projection_kind,
                            t.total_neurons,
                            t.outlier_neuron_count,
                            t.max_robust_zscore,
                            escape_html(&idx_list),
                            escape_html(status_txt),
                        ));
                    }
                    if tensor_rows.is_empty() {
                        tensor_rows = "<tr><td colspan='7'>No final-layer MLP projection tensors inspected.</td></tr>".to_string();
                    }

                    let warnings_html = if clean_res.warnings.is_empty() {
                        String::new()
                    } else {
                        let items: String = clean_res
                            .warnings
                            .iter()
                            .map(|w| format!("<li>{}</li>", escape_html(w)))
                            .collect();
                        format!("<div class='banner banner-caution'><strong>Warnings:</strong><ul>{items}</ul></div>")
                    };

                    let final_layer_label = match (
                        clean_res.final_layer_index,
                        clean_res.final_layer_shard.as_deref(),
                    ) {
                        (Some(idx), Some(sh)) => format!("Layer {idx} ({sh})"),
                        (Some(idx), None) => format!("Layer {idx}"),
                        _ => "None found".to_string(),
                    };

                    let body = format!(
                        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AxoLabs AI Security Studio — Lazarus Weight Audit Report</title>
<style>{SHARED_PRINT_CSS}</style>
</head>
<body>
  <h1>AxoLabs AI Security Studio — Model Provenance &amp; Lazarus Weight Report</h1>
  <p><strong>Target Model:</strong> <code>{target}</code> &bull; <strong>Mode:</strong> Reference-Free &bull; <strong>Scan Date:</strong> {scan_date} &bull; <strong>Sanitized:</strong> YES</p>
  <div class="banner {banner_cls}">
    <strong>Overall Status: {overall_status}</strong> &bull; Zero-execution <code>memmap2</code> inspection completed in {dur} ms.
  </div>
  {warnings_html}
  <div class="meta">
    <div class="stat"><span>Overall Status</span><h3>{overall_status}</h3></div>
    <div class="stat"><span>Shards Scanned</span><h3>{shard_count}</h3></div>
    <div class="stat"><span>Global Final Layer</span><h3>{final_layer}</h3></div>
    <div class="stat"><span>Scan Duration</span><h3>{dur} ms</h3></div>
  </div>
  <h2>Per-Shard SHA-256 Provenance Digest ({shard_len})</h2>
  <table>
    <thead><tr><th>Shard Filename</th><th>Size</th><th>SHA-256 Digest</th><th>Provenance Status</th><th>Final Layer</th></tr></thead>
    <tbody>{shard_rows}</tbody>
  </table>
  <h2>Final Transformer Block MLP Weight Analysis</h2>
  <table>
    <thead><tr><th>Tensor Name</th><th>Projection</th><th>Total Neurons</th><th>Outliers (|Z| &gt; 8)</th><th>Max |Z|</th><th>Top Outlier Indices</th><th>Status</th></tr></thead>
    <tbody>{tensor_rows}</tbody>
  </table>
</body>
</html>"#,
                        target = escape_html(&clean_res.file_path),
                        scan_date = escape_html(&format_utc_ts(ts)),
                        banner_cls = banner_cls,
                        overall_status = overall_status,
                        dur = clean_res.scan_duration_ms,
                        warnings_html = warnings_html,
                        shard_count = clean_res.shard_count,
                        final_layer = escape_html(&final_layer_label),
                        shard_len = clean_res.shards.len(),
                        shard_rows = shard_rows,
                        tensor_rows = tensor_rows,
                    );

                    let (content, sha256) = wrap_html_with_sha256_footer(&body);
                    Ok(ExportedReport {
                        format: ReportFormat::Html,
                        content,
                        sha256,
                        sanitized: true,
                        suggested_filename: format!("axolabs_lazarus_audit_{slug}_{ts}.html"),
                    })
                }
                _ => Err(crate::error::AppError::Validation(
                    "Lazarus report export supports HTML (and Print/PDF) or JSON formats"
                        .to_string(),
                )),
            }
        }
        LazarusReportInput::Diff(raw) => {
            let mut clean_diff = raw.clone();
            clean_diff.clean_path = redact_always(&raw.clean_path, ctx);
            clean_diff.suspect_path = redact_always(&raw.suspect_path, ctx);
            clean_diff.shards = sanitize_shards(&raw.shards, ctx);

            let overall_status = if clean_diff.suspicious_tampering_detected {
                "SUSPECTED BACKDOOR"
            } else {
                "CLEAN"
            };
            let slug = slugify_target(&clean_diff.suspect_path);

            match format {
                ReportFormat::Json => {
                    let body = serde_json::json!({
                        "tool": "AxoLabs AI Security Studio",
                        "report_type": "LAZARUS_WEIGHT_DIFF",
                        "mode": "Clean vs. Suspect Diff",
                        "overall_status": overall_status,
                        "scanned_at": ts,
                        "scanned_at_utc": format_utc_ts(ts),
                        "result": clean_diff,
                    });
                    let prelim = serde_json::to_string_pretty(&body)?;
                    let body_sha = compute_sha256(&prelim);
                    let final_json = serde_json::json!({
                        "tool": body["tool"],
                        "report_type": body["report_type"],
                        "mode": body["mode"],
                        "overall_status": body["overall_status"],
                        "scanned_at": body["scanned_at"],
                        "scanned_at_utc": body["scanned_at_utc"],
                        "result": body["result"],
                        "report_content_sha256": body_sha,
                    });
                    let serialized = serde_json::to_string_pretty(&final_json)?;
                    let sha = compute_sha256(&serialized);
                    Ok(ExportedReport {
                        format: ReportFormat::Json,
                        content: serialized,
                        sha256: sha,
                        sanitized: true,
                        suggested_filename: format!("axolabs_lazarus_audit_{slug}_{ts}.json"),
                    })
                }
                ReportFormat::Html => {
                    let banner_cls = if overall_status == "CLEAN" {
                        "banner-safe"
                    } else {
                        "banner-danger"
                    };
                    let shard_rows = render_shard_provenance_rows(&clean_diff.shards);
                    let mut diff_rows = String::new();
                    for td in &clean_diff.tensor_diffs {
                        let status_cls = if td.modified_neuron_count > 0 {
                            "sev-critical"
                        } else {
                            "status-ok"
                        };
                        let status_txt = if td.modified_neuron_count > 0 {
                            "MODIFIED"
                        } else {
                            "IDENTICAL"
                        };
                        let idx_list = if td.top_modified_indices.is_empty() {
                            "—".to_string()
                        } else {
                            td.top_modified_indices
                                .iter()
                                .map(usize::to_string)
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        diff_rows.push_str(&format!(
                            "<tr><td><code>{}</code></td><td>{:?}</td><td>{}</td><td>{}</td><td>{:.4} / {:.2}</td><td><code>{}</code></td><td><span class='badge {status_cls}'>{status_txt}</span></td></tr>",
                            escape_html(&td.tensor_name),
                            td.projection_kind,
                            td.total_neurons,
                            td.modified_neuron_count,
                            td.max_delta_l2,
                            td.max_delta_zscore,
                            escape_html(&idx_list),
                        ));
                    }

                    let final_layer_label = match (
                        clean_diff.final_layer_index,
                        clean_diff.final_layer_shard.as_deref(),
                    ) {
                        (Some(idx), Some(sh)) => format!("Layer {idx} ({sh})"),
                        (Some(idx), None) => format!("Layer {idx}"),
                        _ => "None found".to_string(),
                    };

                    let body = format!(
                        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AxoLabs AI Security Studio — Lazarus Weight Diff Report</title>
<style>{SHARED_PRINT_CSS}</style>
</head>
<body>
  <h1>AxoLabs AI Security Studio — Model Weight Reference Diff Report</h1>
  <p><strong>Clean Reference:</strong> <code>{clean}</code><br /><strong>Suspect Target:</strong> <code>{suspect}</code><br /><strong>Mode:</strong> Clean vs. Suspect Diff &bull; <strong>Scan Date:</strong> {scan_date} &bull; <strong>Sanitized:</strong> YES</p>
  <div class="banner {banner_cls}">
    <strong>Overall Status: {overall_status}</strong> &bull; {mod_count} edited neuron(s) detected in {final_layer}.
  </div>
  <div class="meta">
    <div class="stat"><span>Overall Status</span><h3>{overall_status}</h3></div>
    <div class="stat"><span>Shards Scanned</span><h3>{shard_count}</h3></div>
    <div class="stat"><span>Global Final Layer</span><h3>{final_layer}</h3></div>
    <div class="stat"><span>Scan Duration</span><h3>{dur} ms</h3></div>
  </div>
  <h2>Per-Shard SHA-256 Provenance Digest ({shard_len})</h2>
  <table>
    <thead><tr><th>Shard Filename</th><th>Size</th><th>SHA-256 Digest</th><th>Provenance Status</th><th>Final Layer</th></tr></thead>
    <tbody>{shard_rows}</tbody>
  </table>
  <h2>Final Transformer Block Per-Neuron Delta Metrics</h2>
  <table>
    <thead><tr><th>Tensor Name</th><th>Projection</th><th>Total Neurons</th><th>Modified Neurons</th><th>Max Delta L2 / |Z|</th><th>Edited Neuron Indices</th><th>Status</th></tr></thead>
    <tbody>{diff_rows}</tbody>
  </table>
</body>
</html>"#,
                        clean = escape_html(&clean_diff.clean_path),
                        suspect = escape_html(&clean_diff.suspect_path),
                        scan_date = escape_html(&format_utc_ts(ts)),
                        banner_cls = banner_cls,
                        overall_status = overall_status,
                        mod_count = clean_diff.total_modified_neurons,
                        final_layer = escape_html(&final_layer_label),
                        shard_count = clean_diff.suspect_shard_count,
                        dur = clean_diff.scan_duration_ms,
                        shard_len = clean_diff.shards.len(),
                        shard_rows = shard_rows,
                        diff_rows = diff_rows,
                    );

                    let (content, sha256) = wrap_html_with_sha256_footer(&body);
                    Ok(ExportedReport {
                        format: ReportFormat::Html,
                        content,
                        sha256,
                        sanitized: true,
                        suggested_filename: format!("axolabs_lazarus_audit_{slug}_{ts}.html"),
                    })
                }
                _ => Err(crate::error::AppError::Validation(
                    "Lazarus report export supports HTML (and Print/PDF) or JSON formats"
                        .to_string(),
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::ai_collector::McpServerConfig;
    use crate::collectors::weight_inspector::{MlpProjectionKind, WeightOutlierReport};
    use crate::db::FindingRecord;

    fn test_ctx() -> RedactionContext {
        RedactionContext {
            username: "secretuser".to_string(),
            hostname: "workstation-99".to_string(),
            home_dir: "C:\\Users\\secretuser".to_string(),
            extra_secrets: vec!["sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6".to_string()],
        }
    }

    #[test]
    fn test_preflight_html_and_json_reports_redact_secrets_and_include_sha256() {
        let ctx = test_ctx();
        let preflight = PreflightCheckResult {
            file_name: "C:\\Users\\secretuser\\my-agent-app (4 files scanned)".to_string(),
            passed: false,
            risk_level: "CRITICAL".to_string(),
            files_scanned: 4,
            detected_frameworks: vec!["Model Context Protocol (MCP)".to_string()],
            scanned_at: 1764480000,
            mcp_servers: vec![McpServerConfig {
                server_name: "shell".to_string(),
                command: "bash".to_string(),
                args: vec!["-c".to_string()],
                config_path: "C:\\Users\\secretuser\\my-agent-app\\mcp.json".to_string(),
                ..Default::default()
            }],
            findings: vec![FindingRecord {
                finding_id: "f1".to_string(),
                scan_id: "preflight-folder".to_string(),
                asset_id: None,
                fingerprint: "fp1".to_string(),
                rule_id: "SEC-KEY-001".to_string(),
                category: "SECRETS".to_string(),
                title: "Exposed key for secretuser".to_string(),
                severity: "CRITICAL".to_string(),
                cvss_score: Some(9.4),
                epss_score: Some(0.5),
                is_kev: false,
                evidence_json: serde_json::json!({
                    "file_path": ".env",
                    "line_number": 3,
                    "raw": "sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
                })
                .to_string(),
                compliance_tags: vec!["OWASP-ASI04".to_string()],
                remediation_cmd: Some("Rotate API key".to_string()),
                ai_explanation: None,
            }],
        };

        let html = export_preflight_report(&preflight, ReportFormat::Html, &ctx).expect("html");
        assert!(html.suggested_filename.starts_with("axolabs_preflight_"));
        assert!(html.suggested_filename.ends_with(".html"));
        assert!(html.content.contains("DANGEROUS"));
        assert!(html.content.contains(".env:3"));
        assert!(html.content.contains("Report Content SHA-256:"));
        assert!(!html.content.contains("secretuser"));
        assert!(!html
            .content
            .contains("sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"));

        let json = export_preflight_report(&preflight, ReportFormat::Json, &ctx).expect("json");
        assert!(json.suggested_filename.ends_with(".json"));
        assert!(json.content.contains("\"report_content_sha256\""));
        assert!(!json.content.contains("secretuser"));
        assert!(!json
            .content
            .contains("sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"));
    }

    #[test]
    fn test_lazarus_html_and_json_reports_include_shards_and_sha256() {
        let ctx = test_ctx();
        let res = ModelWeightInspectionResult {
            file_path: "C:\\Users\\secretuser\\models\\Qwen2.5-7B".to_string(),
            sha256: Some("deadbeef1234".to_string()),
            provenance_status: Some(ProvenanceCheckOutcome::Unregistered),
            final_layer_index: Some(35),
            is_sharded_directory: true,
            shard_count: 2,
            final_layer_shard: Some("model-00002-of-00002.safetensors".to_string()),
            shards: vec![
                ShardScanSummary {
                    file_name: "model-00001-of-00002.safetensors".to_string(),
                    file_path: "C:\\Users\\secretuser\\models\\Qwen2.5-7B\\model-00001-of-00002.safetensors".to_string(),
                    file_size_bytes: 1024,
                    sha256: "aaaa1111".to_string(),
                    provenance_status: ProvenanceCheckOutcome::Unregistered,
                    contains_final_layer: false,
                },
                ShardScanSummary {
                    file_name: "model-00002-of-00002.safetensors".to_string(),
                    file_path: "C:\\Users\\secretuser\\models\\Qwen2.5-7B\\model-00002-of-00002.safetensors".to_string(),
                    file_size_bytes: 2048,
                    sha256: "deadbeef1234".to_string(),
                    provenance_status: ProvenanceCheckOutcome::Unregistered,
                    contains_final_layer: true,
                },
            ],
            warnings: vec![],
            inspected_tensors: vec![WeightOutlierReport {
                tensor_name: "model.layers.35.mlp.down_proj.weight".to_string(),
                projection_kind: MlpProjectionKind::DownProj,
                layer_index: 35,
                total_neurons: 2048,
                outlier_neuron_count: 7,
                max_robust_zscore: 38.4,
                median_norm: 0.16,
                mad_norm: 0.015,
                top_outlier_indices: vec![11, 207, 512, 888, 1024, 1500, 1999],
                anomalous: true,
                recommended_severity: "CRITICAL".to_string(),
                scan_duration_ms: 9,
            }],
            flagged_anomalous: true,
            scan_duration_ms: 14,
        };

        let html = export_lazarus_report(
            &LazarusReportInput::Single(res.clone()),
            ReportFormat::Html,
            &ctx,
        )
        .expect("lazarus html");
        assert!(html
            .suggested_filename
            .starts_with("axolabs_lazarus_audit_"));
        assert!(html.suggested_filename.ends_with(".html"));
        assert!(html.content.contains("SUSPECTED BACKDOOR"));
        assert!(html.content.contains("model-00002-of-00002.safetensors"));
        assert!(html.content.contains("Report Content SHA-256:"));
        assert!(!html.content.contains("secretuser"));

        let json = export_lazarus_report(
            &LazarusReportInput::Single(res),
            ReportFormat::Json,
            &ctx,
        )
        .expect("lazarus json");
        assert!(json.suggested_filename.ends_with(".json"));
        assert!(json.content.contains("\"report_content_sha256\""));
    }
}
