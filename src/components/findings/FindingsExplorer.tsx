import { useMemo, useState } from "react";
import {
  Search,
  Sparkles,
  Copy,
  Check,
  ShieldOff,
  X,
  Eye,
} from "lucide-react";
import type {
  FindingRecord,
  StructuredRemediation,
  SuppressionRecord,
} from "../../types/audit";
import { severityBadgeClass } from "../../utils/auditMetrics";
import {
  invokeDeleteSuppression,
  invokeExplainScanFindings,
  invokeRedactPreview,
  invokeUpsertSuppression,
} from "../../hooks/useTauri";

interface Props {
  scanId: string | null;
  findings: FindingRecord[];
  suppressions: SuppressionRecord[];
  onRefreshSuppressions: () => void;
}

export function FindingsExplorer({
  scanId,
  findings,
  suppressions,
  onRefreshSuppressions,
}: Props) {
  const [query, setQuery] = useState("");
  const [sevFilter, setSevFilter] = useState<string>("ALL");
  const [catFilter, setCatFilter] = useState<string>("ALL");
  const [kevOnly, setKevOnly] = useState(false);
  const [hideSuppressed, setHideSuppressed] = useState(false);
  const [selected, setSelected] = useState<FindingRecord | null>(null);
  const [redactedEvidence, setRedactedEvidence] = useState<string | null>(null);
  const [remediation, setRemediation] = useState<StructuredRemediation | null>(null);
  const [explaining, setExplaining] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Suppression modal state
  const [suppressTarget, setSuppressTarget] = useState<FindingRecord | null>(null);
  const [supStatus, setSupStatus] = useState<"FALSE_POSITIVE" | "ACCEPTED_RISK">(
    "ACCEPTED_RISK"
  );
  const [supJustification, setSupJustification] = useState("");
  const [supExpiry, setSupExpiry] = useState("");
  const [supError, setSupError] = useState<string | null>(null);

  const supMap = useMemo(() => {
    const map = new Map<string, SuppressionRecord>();
    for (const s of suppressions) map.set(s.fingerprint, s);
    return map;
  }, [suppressions]);

  const categories = useMemo(
    () => ["ALL", ...Array.from(new Set(findings.map((f) => f.category)))],
    [findings]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (sevFilter !== "ALL" && f.severity.toUpperCase() !== sevFilter) return false;
      if (catFilter !== "ALL" && f.category !== catFilter) return false;
      if (kevOnly && !f.is_kev) return false;
      if (hideSuppressed && supMap.has(f.fingerprint)) return false;
      if (
        q &&
        !f.title.toLowerCase().includes(q) &&
        !f.rule_id.toLowerCase().includes(q) &&
        !f.evidence_json.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [findings, query, sevFilter, catFilter, kevOnly, hideSuppressed, supMap]);

  const handleSelectFinding = async (f: FindingRecord) => {
    setSelected(f);
    setRemediation(null);
    setRedactedEvidence(null);
    try {
      const r = await invokeRedactPreview(f.evidence_json);
      setRedactedEvidence(r);
    } catch {
      setRedactedEvidence(f.evidence_json);
    }
  };

  const handleExplain = async (f: FindingRecord) => {
    if (!scanId) return;
    setExplaining(true);
    try {
      const list = await invokeExplainScanFindings(scanId, [f.finding_id]);
      setRemediation(list[0] ?? null);
    } finally {
      setExplaining(false);
    }
  };

  const handleCopy = (label: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(label);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const handleSaveSuppression = async () => {
    if (!suppressTarget) return;
    if (!supJustification.trim()) {
      setSupError("Justification is mandatory.");
      return;
    }
    const expiresAt = supExpiry
      ? Math.floor(new Date(supExpiry).getTime() / 1000)
      : null;
    try {
      await invokeUpsertSuppression(
        suppressTarget.fingerprint,
        supStatus,
        supJustification.trim(),
        expiresAt
      );
      setSuppressTarget(null);
      setSupJustification("");
      setSupExpiry("");
      setSupError(null);
      onRefreshSuppressions();
    } catch (err) {
      setSupError(String(err));
    }
  };

  return (
    <div className="space-y-4">
      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by rule ID, title, or evidence..."
            className="w-full pl-9 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
          />
        </div>
        <select
          value={sevFilter}
          onChange={(e) => setSevFilter(e.target.value)}
          className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
        >
          {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
            <option key={s} value={s}>
              Severity: {s}
            </option>
          ))}
        </select>
        <select
          value={catFilter}
          onChange={(e) => setCatFilter(e.target.value)}
          className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
        >
          {categories.map((c) => (
            <option key={c} value={c}>
              Category: {c}
            </option>
          ))}
        </select>
        <label className="inline-flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer">
          <input
            type="checkbox"
            checked={kevOnly}
            onChange={(e) => setKevOnly(e.target.checked)}
            className="accent-rose-500"
          />
          CISA KEV only
        </label>
        <label className="inline-flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer">
          <input
            type="checkbox"
            checked={hideSuppressed}
            onChange={(e) => setHideSuppressed(e.target.checked)}
            className="accent-emerald-500"
          />
          Hide suppressed
        </label>
      </div>

      {/* Table + Drawer Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
          <div className="overflow-x-auto max-h-[540px]">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/90 text-slate-400 border-b border-slate-800 sticky top-0">
                <tr>
                  <th className="p-3">Severity</th>
                  <th className="p-3">Rule / CVE</th>
                  <th className="p-3">Title</th>
                  <th className="p-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="p-8 text-center text-slate-400">
                      No findings match current filters.
                    </td>
                  </tr>
                ) : (
                  filtered.map((f) => {
                    const sup = supMap.get(f.fingerprint);
                    const isActive = selected?.finding_id === f.finding_id;
                    return (
                      <tr
                        key={f.finding_id}
                        onClick={() => handleSelectFinding(f)}
                        className={`cursor-pointer hover:bg-slate-800/50 ${
                          isActive ? "bg-slate-800/80" : ""
                        }`}
                      >
                        <td className="p-3 whitespace-nowrap">
                          <span
                            className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${severityBadgeClass(
                              f.severity
                            )}`}
                          >
                            {f.severity}
                          </span>
                          {f.is_kev && (
                            <span className="ml-1 px-1.5 py-0.5 rounded bg-rose-600 text-white text-[10px] font-bold">
                              KEV
                            </span>
                          )}
                        </td>
                        <td className="p-3 font-mono text-slate-300 whitespace-nowrap">
                          {f.rule_id}
                        </td>
                        <td className="p-3 text-slate-200">{f.title}</td>
                        <td className="p-3 whitespace-nowrap">
                          {sup ? (
                            <span className="text-[10px] px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                              {sup.status}
                            </span>
                          ) : (
                            <span className="text-[10px] text-slate-400">OPEN</span>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Evidence & Remediation Drawer */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
          {!selected ? (
            <div className="text-center py-16 text-xs text-slate-400 space-y-2">
              <Eye className="w-8 h-8 mx-auto text-slate-600" />
              <p>Select a finding to inspect redacted evidence and remediation guidance.</p>
            </div>
          ) : (
            <>
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs text-emerald-400">
                    {selected.rule_id}
                  </span>
                  <span
                    className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${severityBadgeClass(
                      selected.severity
                    )}`}
                  >
                    {selected.severity}
                  </span>
                </div>
                <h3 className="text-sm font-semibold text-slate-100">{selected.title}</h3>
                <div className="flex flex-wrap gap-1 pt-1">
                  {selected.compliance_tags.map((t) => (
                    <span
                      key={t}
                      className="text-[10px] px-1.5 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-300"
                    >
                      {t}
                    </span>
                  ))}
                </div>
              </div>

              <div>
                <div className="text-[11px] font-medium text-slate-400 mb-1">
                  Redacted Evidence (Safe Preview)
                </div>
                <pre className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] text-slate-300 overflow-x-auto max-h-40 whitespace-pre-wrap">
                  {redactedEvidence ?? selected.evidence_json}
                </pre>
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  onClick={() => handleExplain(selected)}
                  disabled={explaining}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  {explaining ? "Synthesizing..." : "AI Remediation Explain"}
                </button>
                {supMap.has(selected.fingerprint) ? (
                  <button
                    onClick={async () => {
                      await invokeDeleteSuppression(selected.fingerprint);
                      onRefreshSuppressions();
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer"
                  >
                    Reopen Finding
                  </button>
                ) : (
                  <button
                    onClick={() => setSuppressTarget(selected)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer"
                  >
                    <ShieldOff className="w-3.5 h-3.5 text-amber-400" />
                    Suppress / Accept Risk
                  </button>
                )}
              </div>

              {(remediation || selected.remediation_cmd) && (
                <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-2 text-xs">
                  {remediation && (
                    <>
                      <p className="text-slate-200">{remediation.plain_english_risk}</p>
                      <p className="text-slate-400">{remediation.impact_summary}</p>
                    </>
                  )}
                  {(remediation?.safe_command || selected.remediation_cmd) && (
                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-[11px] text-slate-400">
                        <span>Copy-Only Remediation (No Auto-Exec)</span>
                        <button
                          onClick={() =>
                            handleCopy(
                              "rem",
                              remediation?.safe_command ?? selected.remediation_cmd ?? ""
                            )
                          }
                          className="inline-flex items-center gap-1 text-emerald-400 cursor-pointer"
                        >
                          {copiedKey === "rem" ? (
                            <Check className="w-3 h-3" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                          Copy
                        </button>
                      </div>
                      <code className="block p-2 rounded bg-slate-900 text-emerald-300 text-[11px] break-all">
                        {remediation?.safe_command ?? selected.remediation_cmd}
                      </code>
                    </div>
                  )}
                  {remediation?.dry_run_command && (
                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-[11px] text-slate-400">
                        <span>Dry-Run Preview Command</span>
                        <button
                          onClick={() =>
                            handleCopy("dry", remediation.dry_run_command ?? "")
                          }
                          className="inline-flex items-center gap-1 text-sky-400 cursor-pointer"
                        >
                          {copiedKey === "dry" ? (
                            <Check className="w-3 h-3" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                          Copy
                        </button>
                      </div>
                      <code className="block p-2 rounded bg-slate-900 text-sky-300 text-[11px] break-all">
                        {remediation.dry_run_command}
                      </code>
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {/* Suppression Modal */}
      {suppressTarget && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-100">
                Suppress Finding ({suppressTarget.rule_id})
              </h3>
              <button
                onClick={() => setSuppressTarget(null)}
                className="text-slate-400 hover:text-slate-200 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Disposition</label>
                <select
                  value={supStatus}
                  onChange={(e) =>
                    setSupStatus(e.target.value as "FALSE_POSITIVE" | "ACCEPTED_RISK")
                  }
                  className="w-full p-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
                >
                  <option value="ACCEPTED_RISK">ACCEPTED_RISK</option>
                  <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">
                  Mandatory Justification
                </label>
                <textarea
                  rows={3}
                  value={supJustification}
                  onChange={(e) => setSupJustification(e.target.value)}
                  placeholder="Document compensating controls or false-positive reasoning..."
                  className="w-full p-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">
                  Optional Expiry Date
                </label>
                <input
                  type="date"
                  value={supExpiry}
                  onChange={(e) => setSupExpiry(e.target.value)}
                  className="w-full p-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
                />
              </div>
              {supError && <p className="text-rose-400">{supError}</p>}
            </div>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setSuppressTarget(null)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 text-xs text-slate-300 cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleSaveSuppression}
                className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white cursor-pointer"
              >
                Save Suppression
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
