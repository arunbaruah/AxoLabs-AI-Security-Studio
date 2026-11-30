use crate::ai::redactor::{FourStageRedactor, RedactionContext, TokenVault};
use crate::db::{AttackPathRecord, FindingRecord, ScanRecord};
use crate::error::AppResult;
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

fn sarif_level(severity: &str) -> &'static str {
    match severity {
        "CRITICAL" | "HIGH" => "error",
        "MEDIUM" => "warning",
        _ => "note",
    }
}

/// Generate a SARIF 2.1.0 compliant JSON report.
pub fn generate_sarif_2_1_0(
    findings: &[FindingRecord],
    sanitize: bool,
    ctx: &RedactionContext,
) -> AppResult<(String, String)> {
    let mut rules_seen = std::collections::HashSet::new();
    let mut rules = Vec::new();
    let mut results = Vec::new();

    for f in findings {
        let title = maybe_redact(&f.title, sanitize, ctx);
        let evidence = maybe_redact(&f.evidence_json, sanitize, ctx);

        if rules_seen.insert(f.rule_id.clone()) {
            rules.push(serde_json::json!({
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": { "text": title },
                "properties": {
                    "tags": f.compliance_tags,
                    "category": f.category,
                }
            }));
        }

        results.push(serde_json::json!({
            "ruleId": f.rule_id,
            "level": sarif_level(&f.severity),
            "message": { "text": format!("{} | Evidence: {}", title, evidence) },
            "fingerprints": {
                "axolabsFingerprint/v1": f.fingerprint,
            },
            "properties": {
                "severity": f.severity,
                "cvss": f.cvss_score,
                "epss": f.epss_score,
                "is_kev": f.is_kev,
                "compliance": f.compliance_tags,
            }
        }));
    }

    let sarif = serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "AxoLabs AI Security Studio",
                    "version": "0.1.0",
                    "informationUri": "https://axolabs.in",
                    "rules": rules,
                }
            },
            "results": results,
        }]
    });

    let serialized = serde_json::to_string_pretty(&sarif)?;
    let sha = compute_sha256(&serialized);
    Ok((serialized, sha))
}

/// Generate a full structured JSON export with optional redaction.
pub fn generate_json_report(
    scan: &ScanRecord,
    findings: &[FindingRecord],
    attack_paths: &[AttackPathRecord],
    sanitize: bool,
    ctx: &RedactionContext,
) -> AppResult<(String, String)> {
    let mut out_findings = findings.to_vec();
    let mut out_paths = attack_paths.to_vec();
    if sanitize {
        for f in &mut out_findings {
            f.title = maybe_redact(&f.title, true, ctx);
            f.evidence_json = maybe_redact(&f.evidence_json, true, ctx);
            if let Some(ref rem) = f.remediation_cmd {
                f.remediation_cmd = Some(maybe_redact(rem, true, ctx));
            }
            if let Some(ref ai) = f.ai_explanation {
                f.ai_explanation = Some(maybe_redact(ai, true, ctx));
            }
        }
        for p in &mut out_paths {
            p.title = maybe_redact(&p.title, true, ctx);
            p.narrative = maybe_redact(&p.narrative, true, ctx);
        }
    }

    let payload = serde_json::json!({
        "tool": "AxoLabs AI Security Studio",
        "title": "AxoLabs AI Security Studio — Security Audit Report",
        "sanitized": sanitize,
        "scan": scan,
        "findings": out_findings,
        "attack_paths": out_paths,
    });
    let serialized = serde_json::to_string_pretty(&payload)?;
    let sha = compute_sha256(&serialized);
    Ok((serialized, sha))
}
