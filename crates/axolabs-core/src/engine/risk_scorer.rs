use crate::db::{AttackPathRecord, FindingRecord, SuppressionRecord};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskSummary {
    pub overall_score: i64,
    pub critical_count: i64,
    pub high_count: i64,
    pub medium_count: i64,
    pub low_count: i64,
    pub kev_count: i64,
    pub suppressed_count: i64,
}

/// Compute contextual 0–100 Host Security Score using CVSS, EPSS, KEV, exposure, and suppressions.
pub fn compute_risk_summary(
    findings: &[FindingRecord],
    attack_paths: &[AttackPathRecord],
    suppressions: &[SuppressionRecord],
    now_ts: i64,
) -> RiskSummary {
    let active_suppressed: HashSet<&str> = suppressions
        .iter()
        .filter(|s| s.expires_at.map(|exp| exp > now_ts).unwrap_or(true))
        .map(|s| s.fingerprint.as_str())
        .collect();

    let mut critical = 0i64;
    let mut high = 0i64;
    let mut medium = 0i64;
    let mut low = 0i64;
    let mut kev_count = 0i64;
    let mut suppressed_count = 0i64;
    let mut penalty = 0.0_f64;
    let mut rule_seen_counts: HashMap<&str, u32> = HashMap::new();

    for f in findings {
        if active_suppressed.contains(f.fingerprint.as_str()) {
            suppressed_count += 1;
            continue;
        }

        let base_weight = match f.severity.as_str() {
            "CRITICAL" => {
                critical += 1;
                18.0
            }
            "HIGH" => {
                high += 1;
                10.0
            }
            "MEDIUM" => {
                medium += 1;
                4.5
            }
            "LOW" => {
                low += 1;
                1.5
            }
            _ => 0.0,
        };

        let epss_mult = 1.0 + f.epss_score.unwrap_or(0.0) * 0.35;
        let kev_bonus = if f.is_kev {
            kev_count += 1;
            6.0
        } else {
            0.0
        };

        // Boost penalty when service is actively exposed on wildcard 0.0.0.0/::
        let exposure_mult = if f.evidence_json.contains("0.0.0.0") || f.evidence_json.contains("\"::\"") {
            1.25
        } else {
            1.0
        };

        // Diminishing weight for repeated non-CRITICAL/non-KEV occurrences of the same rule
        // (e.g. many browser extensions matching OS-EXT-001), while keeping CRITICAL/KEV full weight.
        let seen = rule_seen_counts.entry(f.rule_id.as_str()).or_insert(0);
        let repeat_mult = if f.severity == "CRITICAL" || f.is_kev {
            1.0
        } else {
            match *seen {
                0 => 1.0,
                1 => 0.5,
                2 => 0.25,
                _ => 0.125,
            }
        };
        *seen += 1;

        penalty += base_weight * epss_mult * exposure_mult * repeat_mult + kev_bonus;
    }

    // Attack paths compound risk significantly
    penalty += (attack_paths.len() as f64) * 14.0;

    let raw_score = (100.0 - penalty).clamp(0.0, 100.0).round() as i64;

    RiskSummary {
        overall_score: raw_score,
        critical_count: critical,
        high_count: high,
        medium_count: medium,
        low_count: low,
        kev_count,
        suppressed_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding(fp: &str, sev: &str, is_kev: bool) -> FindingRecord {
        FindingRecord {
            finding_id: fp.to_string(),
            scan_id: "s1".to_string(),
            asset_id: None,
            fingerprint: fp.to_string(),
            rule_id: "R1".to_string(),
            category: "AI_AGENT".to_string(),
            title: "Test".to_string(),
            severity: sev.to_string(),
            cvss_score: Some(9.0),
            epss_score: Some(0.5),
            is_kev,
            evidence_json: "{}".to_string(),
            compliance_tags: vec![],
            remediation_cmd: None,
            ai_explanation: None,
        }
    }

    #[test]
    fn test_risk_score_respects_active_suppressions_and_kev_boost() {
        let findings = vec![
            sample_finding("fp1", "CRITICAL", true),
            sample_finding("fp2", "HIGH", false),
        ];
        let active_sup = vec![SuppressionRecord {
            fingerprint: "fp2".to_string(),
            status: "ACCEPTED_RISK".to_string(),
            justification: "Dev sandbox".to_string(),
            created_at: 100,
            expires_at: Some(2000),
        }];
        let summary = compute_risk_summary(&findings, &[], &active_sup, 500);
        assert_eq!(summary.suppressed_count, 1);
        assert_eq!(summary.critical_count, 1);
        assert_eq!(summary.high_count, 0);
        assert_eq!(summary.kev_count, 1);
        assert!(summary.overall_score < 80);
    }

    #[test]
    fn test_repeated_medium_hygiene_rule_applies_diminishing_weight() {
        let mut findings = Vec::new();
        for i in 0..14 {
            let mut f = sample_finding(&format!("ext-{i}"), "MEDIUM", false);
            f.rule_id = "OS-EXT-001".to_string();
            f.epss_score = Some(0.12);
            findings.push(f);
        }
        let summary = compute_risk_summary(&findings, &[], &[], 500);
        assert_eq!(summary.medium_count, 14);
        assert!(
            summary.overall_score >= 80,
            "14 Medium browser extension findings alone should not drop score below 80, got {}",
            summary.overall_score
        );
    }
}
