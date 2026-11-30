use crate::ai::redactor::{FourStageRedactor, RedactionContext, TokenVault};
use crate::db::{AttackPathRecord, FindingRecord, ScanRecord};
use crate::reporting::compute_sha256;

fn maybe_redact(input: &str, sanitize: bool, ctx: &RedactionContext) -> String {
    if !sanitize {
        return input.to_string();
    }
    let mut vault = TokenVault::new();
    let out = FourStageRedactor::redact(input, ctx, &mut vault);
    vault.wipe();
    out
}

fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Generate a standalone Executive & Technical HTML report (print-to-PDF ready) with optional redaction.
pub fn generate_html_report(
    scan: &ScanRecord,
    findings: &[FindingRecord],
    attack_paths: &[AttackPathRecord],
    sanitize: bool,
    ctx: &RedactionContext,
) -> (String, String) {
    let score = scan.overall_score.unwrap_or(100);
    let host_line = format!("{} ({} / {})", scan.host_os, scan.os_version, scan.kernel_version);
    let safe_host = escape_html(&maybe_redact(&host_line, sanitize, ctx));

    let mut finding_rows = String::new();
    for f in findings {
        let title = escape_html(&maybe_redact(&f.title, sanitize, ctx));
        let evidence = escape_html(&maybe_redact(&f.evidence_json, sanitize, ctx));
        let tags = escape_html(&f.compliance_tags.join(", "));
        let rem = escape_html(&maybe_redact(
            f.remediation_cmd.as_deref().unwrap_or("Review evidence"),
            sanitize,
            ctx,
        ));
        finding_rows.push_str(&format!(
            "<tr>
                <td><span class='badge sev-{}'>{}</span></td>
                <td><code>{}</code></td>
                <td>{}</td>
                <td>{}</td>
                <td><pre>{}</pre></td>
                <td>{}</td>
            </tr>\n",
            escape_html(&f.severity.to_ascii_lowercase()),
            escape_html(&f.severity),
            escape_html(&f.rule_id),
            title,
            tags,
            evidence,
            rem
        ));
    }

    let mut path_cards = String::new();
    for p in attack_paths {
        let title = escape_html(&maybe_redact(&p.title, sanitize, ctx));
        let narrative = escape_html(&maybe_redact(&p.narrative, sanitize, ctx));
        path_cards.push_str(&format!(
            "<div class='card'><strong>{}</strong> <span class='badge sev-critical'>{}</span><p>{}</p></div>\n",
            title,
            escape_html(&p.combined_severity),
            narrative
        ));
    }

    let body = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>AegisAI Security Audit Report — {scan_id}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #0f172a; background: #fff; }}
  h1, h2 {{ color: #0f172a; border-bottom: 1px solid #cbd5e1; padding-bottom: 0.4rem; }}
  .meta {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 1rem; margin: 1rem 0 2rem; }}
  .stat {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 0.9rem; background: #f8fafc; }}
  .card {{ border: 1px solid #fecaca; border-radius: 8px; padding: 1rem; margin-bottom: 0.75rem; background: #fef2f2; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 0.5rem; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  pre {{ white-space: pre-wrap; word-break: break-word; margin: 0; font-size: 0.75rem; }}
  .badge {{ padding: 0.15rem 0.45rem; border-radius: 4px; font-weight: 700; font-size: 0.75rem; }}
  .sev-critical {{ background: #fee2e2; color: #991b1b; }}
  .sev-high {{ background: #ffedd5; color: #9a3412; }}
  .sev-medium {{ background: #fef3c7; color: #92400e; }}
  .sev-low {{ background: #e0f2fe; color: #075985; }}
  @media print {{ body {{ margin: 0.5in; }} }}
</style>
</head>
<body>
  <h1>AegisAI Security Audit Report</h1>
  <p><strong>Scan ID:</strong> <code>{scan_id}</code> &bull; <strong>Host:</strong> {safe_host} &bull; <strong>Sanitized:</strong> {sanitized}</p>
  <div class="meta">
    <div class="stat"><div>Security Score</div><h2>{score}/100</h2></div>
    <div class="stat"><div>Critical</div><h2>{crit}</h2></div>
    <div class="stat"><div>High</div><h2>{high}</h2></div>
    <div class="stat"><div>Medium / Low</div><h2>{med} / {low}</h2></div>
  </div>
  <h2>Attack Paths ({ap_count})</h2>
  {paths_section}
  <h2>Verified Findings ({f_count})</h2>
  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Title</th><th>Compliance</th><th>Evidence</th><th>Remediation</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>
</body>
</html>"#,
        scan_id = escape_html(&scan.scan_id),
        safe_host = safe_host,
        sanitized = if sanitize { "YES (Redacted)" } else { "NO (Local Raw)" },
        score = score,
        crit = scan.critical_count,
        high = scan.high_count,
        med = scan.medium_count,
        low = scan.low_count,
        ap_count = attack_paths.len(),
        paths_section = if path_cards.is_empty() {
            "<p>No toxic attack paths detected.</p>".to_string()
        } else {
            path_cards
        },
        f_count = findings.len(),
        finding_rows = finding_rows,
    );

    let body_sha256 = compute_sha256(&body);
    let with_footer = body.replace(
        "</body>",
        &format!(
            "<footer style='margin-top:2rem;font-size:0.75rem;color:#475569;'>Report Content SHA-256: <code>{body_sha256}</code></footer></body>"
        ),
    );
    let final_sha = compute_sha256(&with_footer);
    (with_footer, final_sha)
}
