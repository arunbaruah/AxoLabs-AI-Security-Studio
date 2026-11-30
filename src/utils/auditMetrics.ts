import type { Edge, Node } from "@xyflow/react";
import type { AttackPathRecord, FindingRecord } from "../types/audit";

export interface OwaspAsiRow {
  id: string;
  name: string;
  count: number;
  maxSeverity: "PASS" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
}

const OWASP_ASI_LIST: Array<[string, string]> = [
  ["OWASP-ASI01", "Agent Goal Hijack / Prompt Injection"],
  ["OWASP-ASI02", "Tool Misuse & Excessive Execution"],
  ["OWASP-ASI03", "Identity & Privilege Abuse"],
  ["OWASP-ASI04", "Supply Chain & Untrusted Models"],
  ["OWASP-ASI05", "Unexpected RCE & Network Exposure"],
  ["OWASP-ASI06", "Memory & Vector DB Poisoning"],
  ["OWASP-ASI07", "Insecure Inter-Agent Communication"],
  ["OWASP-ASI08", "Cascading Failures"],
  ["OWASP-ASI09", "Human-Agent Trust Exploitation"],
  ["OWASP-ASI10", "Rogue Agents & Shadow AI"],
];

const OWASP_MCP_LIST: Array<[string, string]> = [
  ["OWASP-MCP01", "Token Mismanagement & Secret Exposure"],
  ["OWASP-MCP02", "Privilege Escalation via Scope Creep"],
  ["OWASP-MCP03", "Tool Poisoning & Rug Pulls"],
  ["OWASP-MCP04", "Software Supply Chain & Dependency Attacks"],
  ["OWASP-MCP05", "Command Injection & Arbitrary Execution"],
  ["OWASP-MCP06", "Prompt Injection via Contextual Data"],
  ["OWASP-MCP07", "Insufficient Authentication & Encryption"],
  ["OWASP-MCP08", "Lack of Audit & Telemetry Logging"],
  ["OWASP-MCP09", "Shadow MCP Servers & Unapproved Domains"],
  ["OWASP-MCP10", "Context Over-Sharing & Unbounded Loops"],
];

const SEV_RANK: Record<string, number> = {
  PASS: 0,
  INFO: 1,
  LOW: 2,
  MEDIUM: 3,
  HIGH: 4,
  CRITICAL: 5,
};

function buildComplianceMatrix(
  findings: FindingRecord[],
  entries: Array<[string, string]>
): OwaspAsiRow[] {
  return entries.map(([id, name]) => {
    const matched = findings.filter((f) =>
      f.compliance_tags.some((t) => t.toUpperCase().includes(id))
    );
    let maxRank = 0;
    let maxSeverity: OwaspAsiRow["maxSeverity"] = "PASS";
    for (const f of matched) {
      const rank = SEV_RANK[f.severity.toUpperCase()] ?? 1;
      if (rank > maxRank) {
        maxRank = rank;
        maxSeverity = (
          ["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(f.severity.toUpperCase())
            ? f.severity.toUpperCase()
            : "LOW"
        ) as OwaspAsiRow["maxSeverity"];
      }
    }
    return { id, name, count: matched.length, maxSeverity };
  });
}

export function buildOwaspAsiMatrix(findings: FindingRecord[]): OwaspAsiRow[] {
  return buildComplianceMatrix(findings, OWASP_ASI_LIST);
}

export function buildOwaspMcpMatrix(findings: FindingRecord[]): OwaspAsiRow[] {
  return buildComplianceMatrix(findings, OWASP_MCP_LIST);
}

export function buildAttackPathFlow(
  attackPaths: AttackPathRecord[],
  findings: FindingRecord[]
): { nodes: Node[]; edges: Edge[] } {
  const nodes: Node[] = [];
  const edges: Edge[] = [];

  attackPaths.forEach((ap, idx) => {
    const yBase = idx * 170;
    const entryId = `${ap.path_id}-entry`;
    const pivotId = `${ap.path_id}-pivot`;
    const impactId = `${ap.path_id}-impact`;

    const isAp001 = ap.title.includes("AP-001");
    const linked = findings.filter((f) => ap.linked_finding_ids.includes(f.finding_id));

    nodes.push({
      id: entryId,
      position: { x: 40, y: yBase + 30 },
      data: {
        label: isAp001
          ? "Entry: Exposed LLM (0.0.0.0)"
          : "Entry: Untrusted External Input",
      },
      style: {
        background: "#1e293b",
        color: "#f8fafc",
        border: "1px solid #f59e0b",
        borderRadius: 10,
        padding: 10,
        width: 220,
        fontSize: 12,
      },
    });

    nodes.push({
      id: pivotId,
      position: { x: 330, y: yBase + 30 },
      data: {
        label: isAp001
          ? "Pivot: Unsandboxed MCP Shell"
          : "Pivot: Private Data Read + No HITL",
      },
      style: {
        background: "#1e293b",
        color: "#f8fafc",
        border: "1px solid #fb923c",
        borderRadius: 10,
        padding: 10,
        width: 230,
        fontSize: 12,
      },
    });

    nodes.push({
      id: impactId,
      position: { x: 640, y: yBase + 30 },
      data: {
        label: `${ap.combined_severity}: ${ap.title} (${linked.length} signals)`,
      },
      style: {
        background: "#450a0a",
        color: "#fecaca",
        border: "2px solid #ef4444",
        borderRadius: 10,
        padding: 10,
        width: 270,
        fontSize: 12,
        fontWeight: 600,
      },
    });

    edges.push({
      id: `${entryId}->${pivotId}`,
      source: entryId,
      target: pivotId,
      animated: true,
      style: { stroke: "#f59e0b", strokeWidth: 2 },
    });
    edges.push({
      id: `${pivotId}->${impactId}`,
      source: pivotId,
      target: impactId,
      animated: true,
      style: { stroke: "#ef4444", strokeWidth: 2.5 },
    });
  });

  return { nodes, edges };
}

export function severityBadgeClass(severity: string): string {
  switch (severity.toUpperCase()) {
    case "CRITICAL":
      return "bg-rose-500/15 text-rose-300 border-rose-500/40";
    case "HIGH":
      return "bg-orange-500/15 text-orange-300 border-orange-500/40";
    case "MEDIUM":
      return "bg-amber-500/15 text-amber-300 border-amber-500/40";
    case "LOW":
      return "bg-sky-500/15 text-sky-300 border-sky-500/40";
    default:
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/40";
  }
}

export function triggerTextDownload(filename: string, content: string, mime = "text/plain") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
