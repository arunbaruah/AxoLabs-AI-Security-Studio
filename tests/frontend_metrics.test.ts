import test from "node:test";
import assert from "node:assert/strict";
import {
  buildOwaspAsiMatrix,
  buildAttackPathFlow,
  severityBadgeClass,
} from "../src/utils/auditMetrics.ts";

test("buildOwaspAsiMatrix maps findings to ASI01-ASI10 rows with highest severity", () => {
  const findings = [
    {
      finding_id: "f1",
      scan_id: "s1",
      asset_id: null,
      fingerprint: "fp1",
      rule_id: "AI-MCP-001",
      category: "AI_AGENT",
      title: "Shell MCP",
      severity: "CRITICAL",
      cvss_score: 9.4,
      epss_score: 0.2,
      is_kev: false,
      evidence_json: "{}",
      compliance_tags: ["OWASP-ASI02", "OWASP-LLM06"],
      remediation_cmd: null,
      ai_explanation: null,
    },
    {
      finding_id: "f2",
      scan_id: "s1",
      asset_id: null,
      fingerprint: "fp2",
      rule_id: "AI-MCP-003",
      category: "AI_AGENT",
      title: "Unpinned npx",
      severity: "MEDIUM",
      cvss_score: 5.5,
      epss_score: 0.1,
      is_kev: false,
      evidence_json: "{}",
      compliance_tags: ["OWASP-ASI02"],
      remediation_cmd: null,
      ai_explanation: null,
    },
  ];

  const matrix = buildOwaspAsiMatrix(findings);
  assert.equal(matrix.length, 10);
  const asi02 = matrix.find((r) => r.id === "OWASP-ASI02");
  assert.ok(asi02);
  assert.equal(asi02.count, 2);
  assert.equal(asi02.maxSeverity, "CRITICAL");
  const asi01 = matrix.find((r) => r.id === "OWASP-ASI01");
  assert.equal(asi01?.maxSeverity, "PASS");
});

test("buildAttackPathFlow generates 3 nodes and 2 animated edges per attack path", () => {
  const { nodes, edges } = buildAttackPathFlow(
    [
      {
        path_id: "ap1",
        scan_id: "s1",
        title: "[AP-001] RCE",
        combined_severity: "CRITICAL",
        linked_finding_ids: ["f1"],
        narrative: "RCE chain",
      },
    ],
    []
  );
  assert.equal(nodes.length, 3);
  assert.equal(edges.length, 2);
  assert.equal(edges[0].animated, true);
});

test("severityBadgeClass returns distinct Tailwind classes per severity", () => {
  assert.match(severityBadgeClass("CRITICAL"), /rose/);
  assert.match(severityBadgeClass("HIGH"), /orange/);
  assert.match(severityBadgeClass("PASS"), /emerald/);
});
