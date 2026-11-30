import { useMemo, useState } from "react";
import {
  Search,
  Sparkles,
  Copy,
  Check,
  ShieldOff,
  X,
  Eye,
  ExternalLink,
  Archive,
  FileDiff,
  CheckCircle2,
  Terminal,
} from "lucide-react";
import type {
  ConfigPatchPreview,
  FindingRecord,
  LicenseStatus,
  ScanRecord,
  StructuredRemediation,
  SuppressionRecord,
  VerifyFixResult,
} from "../../types/audit";
import { severityBadgeClass } from "../../utils/auditMetrics";
import {
  invokeApplyConfigPatch,
  invokeBulkUpsertSuppressions,
  invokeDeleteSuppression,
  invokeExplainScanFindings,
  invokeOpenBrowserExtensionSettings,
  invokePreviewConfigPatch,
  invokeQuarantineFile,
  invokeRedactPreview,
  invokeUpsertSuppression,
  invokeVerifyFindingFix,
} from "../../hooks/useTauri";
import { Spinner } from "../common/Spinner";

interface Props {
  scanId: string | null;
  findings: FindingRecord[];
  suppressions: SuppressionRecord[];
  licenseStatus: LicenseStatus | null;
  onRefreshSuppressions: (updatedScan?: ScanRecord | null) => void;
}

function parseEvidence(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

function getExtensionUrl(browser: string, extId: string): string {
  const b = browser.toLowerCase();
  const scheme = b.includes("edge") ? "edge://extensions" : "chrome://extensions";
  return `${scheme}/?id=${extId}`;
}

function getOsSpecificNetworkFixCommand(ruleId: string, ev: Record<string, unknown>): string {
  const port = typeof ev.port === "number" ? ev.port : 11434;
  if (ruleId === "AI-LLM-001") {
    return `# Bind Ollama / LLM endpoint strictly to loopback\n$env:OLLAMA_HOST="127.0.0.1:${port}"  # PowerShell\n# OR Linux/macOS: OLLAMA_HOST=127.0.0.1:${port} ollama serve`;
  }
  return `# Restrict port ${port} to loopback or block inbound LAN exposure\nnetsh advfirewall firewall add rule name="Block-Port-${port}" dir=in action=block protocol=TCP localport=${port}`;
}

export function FindingsExplorer({
  scanId,
  findings,
  suppressions,
  licenseStatus,
  onRefreshSuppressions,
}: Props) {
  const canAutoPatch =
    Boolean(licenseStatus?.is_enterprise && licenseStatus.valid) &&
    (licenseStatus?.features.includes("*") || licenseStatus?.features.includes("auto_patch"));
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
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  // Bulk row selection state (by fingerprint)
  const [checkedFingerprints, setCheckedFingerprints] = useState<Set<string>>(new Set());

  // Suppression modal state (single OR bulk)
  const [suppressTargets, setSuppressTargets] = useState<{
    label: string;
    fingerprints: string[];
  } | null>(null);
  const [supStatus, setSupStatus] = useState<"FALSE_POSITIVE" | "ACCEPTED_RISK">(
    "ACCEPTED_RISK"
  );
  const [supJustification, setSupJustification] = useState("");
  const [supExpiry, setSupExpiry] = useState("");
  const [supError, setSupError] = useState<string | null>(null);
  const [suppressBusy, setSuppressBusy] = useState(false);
  const [reopeningId, setReopeningId] = useState<string | null>(null);

  // Quarantine modal state
  const [quarantineTarget, setQuarantineTarget] = useState<{
    title: string;
    filePath: string;
  } | null>(null);
  const [quarantineBusy, setQuarantineBusy] = useState(false);

  // Config diff preview modal state
  const [diffPreview, setDiffPreview] = useState<ConfigPatchPreview | null>(null);
  const [diffBusy, setDiffBusy] = useState(false);
  const [previewBusyId, setPreviewBusyId] = useState<string | null>(null);
  const [openingExtId, setOpeningExtId] = useState<string | null>(null);

  // Live network fix verification results keyed by finding_id
  const [verifyResults, setVerifyResults] = useState<Record<string, VerifyFixResult>>({});
  const [verifyingId, setVerifyingId] = useState<string | null>(null);

  const supMap = useMemo(() => {
    const map = new Map<string, SuppressionRecord>();
    for (const s of suppressions) map.set(s.fingerprint, s);
    return map;
  }, [suppressions]);

  const sevCounts = useMemo(() => {
    const counts: Record<string, number> = {
      ALL: findings.length,
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
    };
    for (const f of findings) {
      const s = f.severity.toUpperCase();
      if (s in counts) counts[s] += 1;
    }
    return counts;
  }, [findings]);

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

  const allFilteredChecked =
    filtered.length > 0 && filtered.every((f) => checkedFingerprints.has(f.fingerprint));

  const toggleRowCheck = (fp: string) => {
    setCheckedFingerprints((prev) => {
      const next = new Set(prev);
      if (next.has(fp)) next.delete(fp);
      else next.add(fp);
      return next;
    });
  };

  const toggleAllFiltered = () => {
    setCheckedFingerprints((prev) => {
      const next = new Set(prev);
      if (allFilteredChecked) {
        for (const f of filtered) next.delete(f.fingerprint);
      } else {
        for (const f of filtered) next.add(f.fingerprint);
      }
      return next;
    });
  };

  const applyExpiryPresetDays = (days: number | null) => {
    if (days === null) {
      setSupExpiry("");
      return;
    }
    const dt = new Date(Date.now() + days * 86400 * 1000);
    setSupExpiry(dt.toISOString().slice(0, 10));
  };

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
    } catch (err) {
      setActionMsg(`AI explanation error: ${String(err)}`);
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
    if (!suppressTargets || suppressTargets.fingerprints.length === 0) return;
    if (!supJustification.trim()) {
      setSupError("Justification is mandatory.");
      return;
    }
    const expiresAt = supExpiry
      ? Math.floor(new Date(supExpiry).getTime() / 1000)
      : null;
    setSuppressBusy(true);
    setSupError(null);
    try {
      const updatedScan =
        suppressTargets.fingerprints.length === 1
          ? await invokeUpsertSuppression(
              suppressTargets.fingerprints[0],
              supStatus,
              supJustification.trim(),
              expiresAt,
              scanId
            )
          : await invokeBulkUpsertSuppressions(
              suppressTargets.fingerprints,
              supStatus,
              supJustification.trim(),
              expiresAt,
              scanId
            );
      setActionMsg(
        `Suppressed ${suppressTargets.fingerprints.length} finding(s)${
          updatedScan?.overall_score != null
            ? ` • Updated Score: ${updatedScan.overall_score}/100`
            : ""
        }`
      );
      setSuppressTargets(null);
      setCheckedFingerprints(new Set());
      setSupJustification("");
      setSupExpiry("");
      setSupError(null);
      onRefreshSuppressions(updatedScan);
    } catch (err) {
      setSupError(String(err));
    } finally {
      setSuppressBusy(false);
    }
  };

  const handleOpenExtension = async (
    findingId: string,
    browser: string,
    extensionId: string
  ) => {
    setOpeningExtId(findingId);
    try {
      const url = await invokeOpenBrowserExtensionSettings(browser, extensionId);
      setActionMsg(`Launched browser settings: ${url}`);
    } catch (err) {
      setActionMsg(`Browser launch failed (${String(err)}); use Copy URL instead.`);
    } finally {
      setOpeningExtId(null);
    }
  };

  const handleConfirmQuarantine = async () => {
    if (!quarantineTarget) return;
    setQuarantineBusy(true);
    try {
      const res = await invokeQuarantineFile(quarantineTarget.filePath);
      setActionMsg(
        `Quarantined ${res.file_name} (ID: ${res.quarantine_id.slice(0, 8)}..., SHA-256: ${res.sha256.slice(0, 12)}...). Restore anytime in AI & Vault -> Quarantine Vault.`
      );
      setQuarantineTarget(null);
    } catch (err) {
      setActionMsg(`Quarantine error: ${String(err)}`);
    } finally {
      setQuarantineBusy(false);
    }
  };

  const handleOpenDiffPreview = async (f: FindingRecord) => {
    setActionMsg(null);
    setPreviewBusyId(f.finding_id);
    try {
      const preview = await invokePreviewConfigPatch(f.finding_id);
      setDiffPreview(preview);
    } catch (err) {
      setActionMsg(`Preview diff unavailable: ${String(err)}`);
    } finally {
      setPreviewBusyId(null);
    }
  };

  const handleApplyDiffPatch = async () => {
    if (!diffPreview) return;
    setDiffBusy(true);
    try {
      const applied = await invokeApplyConfigPatch(diffPreview.finding_id);
      setActionMsg(
        `Applied patch cleanly. Backup saved at: ${applied.backup_path ?? "N/A"}`
      );
      setDiffPreview(null);
    } catch (err) {
      setActionMsg(`Patch error: ${String(err)}`);
    } finally {
      setDiffBusy(false);
    }
  };

  const handleVerifyFix = async (f: FindingRecord) => {
    setVerifyingId(f.finding_id);
    try {
      const res = await invokeVerifyFindingFix(f.finding_id);
      setVerifyResults((prev) => ({ ...prev, [f.finding_id]: res }));
      setActionMsg(res.detail);
    } catch (err) {
      setActionMsg(`Verify check error: ${String(err)}`);
    } finally {
      setVerifyingId(null);
    }
  };

  const selectedEv = selected ? parseEvidence(selected.evidence_json) : {};

  return (
    <div className="space-y-4">
      {/* Severity Filter Chips + Search Bar */}
      <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-4 space-y-3 shadow-xs dark:shadow-none">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((sev) => {
              const active = sevFilter === sev;
              return (
                <button
                  key={sev}
                  onClick={() => setSevFilter(sev)}
                  className={`px-2.5 py-1 rounded-full text-[11px] font-semibold border transition-colors cursor-pointer ${
                    active
                      ? "bg-emerald-50 text-emerald-700 border-emerald-300 dark:bg-emerald-500/20 dark:text-emerald-300 dark:border-emerald-500/50"
                      : "bg-slate-50 text-slate-600 border-slate-300 hover:text-slate-900 dark:bg-slate-950 dark:text-slate-400 dark:border-slate-800 dark:hover:text-slate-200"
                  }`}
                >
                  {sev} ({sevCounts[sev] ?? 0})
                </button>
              );
            })}
          </div>

          {checkedFingerprints.size > 0 && (
            <button
              onClick={() =>
                setSuppressTargets({
                  label: `${checkedFingerprints.size} Selected Findings`,
                  fingerprints: Array.from(checkedFingerprints),
                })
              }
              title={
                canAutoPatch
                  ? "Suppress all selected findings"
                  : "Enterprise Feature — individual suppressions are free; bulk suppress requires Enterprise"
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-xs font-medium text-white cursor-pointer"
            >
              <ShieldOff className="w-3.5 h-3.5" />
              Bulk Suppress Selected ({checkedFingerprints.size})
              {!canAutoPatch && (
                <span className="px-1.5 py-0.5 rounded bg-black/30 text-amber-100 text-[10px]">
                  Enterprise Feature
                </span>
              )}
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by rule ID, title, or evidence..."
              className="w-full pl-9 pr-3 py-1.5 rounded-lg bg-slate-50 border border-slate-300 text-xs text-slate-900 dark:bg-slate-950 dark:border-slate-700 dark:text-slate-100"
            />
          </div>
          <select
            value={catFilter}
            onChange={(e) => setCatFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-slate-50 border border-slate-300 text-xs text-slate-800 dark:bg-slate-950 dark:border-slate-700 dark:text-slate-200"
          >
            {categories.map((c) => (
              <option key={c} value={c}>
                Category: {c}
              </option>
            ))}
          </select>
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={kevOnly}
              onChange={(e) => setKevOnly(e.target.checked)}
              className="accent-rose-500"
            />
            CISA KEV only
          </label>
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={hideSuppressed}
              onChange={(e) => setHideSuppressed(e.target.checked)}
              className="accent-emerald-500"
            />
            Hide suppressed
          </label>
        </div>

        {actionMsg && (
          <div className="rounded-lg border border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-950/30 px-3 py-1.5 text-xs dark:text-emerald-200">
            {actionMsg}
          </div>
        )}
      </div>

      {/* Table + Drawer Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 overflow-hidden shadow-xs dark:shadow-none">
          <div className="overflow-x-auto max-h-[560px]">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-100 text-slate-600 border-b border-slate-200 dark:bg-slate-950/90 dark:text-slate-400 dark:border-slate-800 sticky top-0 z-10">
                <tr>
                  <th className="p-3 w-8">
                    <input
                      type="checkbox"
                      checked={allFilteredChecked}
                      onChange={toggleAllFiltered}
                      title="Select all visible findings"
                      className="accent-emerald-500 cursor-pointer"
                    />
                  </th>
                  <th className="p-3">Severity</th>
                  <th className="p-3">Rule / CVE</th>
                  <th className="p-3">Title &amp; Quick Actions</th>
                  <th className="p-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="p-8 text-center text-slate-500 dark:text-slate-400">
                      No findings match current filters.
                    </td>
                  </tr>
                ) : (
                  filtered.map((f) => {
                    const sup = supMap.get(f.fingerprint);
                    const isActive = selected?.finding_id === f.finding_id;
                    const ev = parseEvidence(f.evidence_json);
                    const isExt =
                      f.rule_id === "OS-EXT-001" &&
                      typeof ev.browser === "string" &&
                      typeof ev.extension_id === "string";
                    const isMod = f.rule_id === "AI-MOD-001" && typeof ev.path === "string";
                    const isPatchable =
                      f.rule_id.startsWith("AI-AGT-") ||
                      f.rule_id === "AI-MCP-002" ||
                      f.rule_id === "AI-MCP-004" ||
                      f.rule_id === "AI-MCP-005";
                    const isNetExpose =
                      f.rule_id === "AI-LLM-001" ||
                      f.rule_id === "AI-LLM-002" ||
                      typeof ev.port === "number";
                    const verify = verifyResults[f.finding_id];

                    return (
                      <tr
                        key={f.finding_id}
                        onClick={() => handleSelectFinding(f)}
                        className={`cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50 ${
                          isActive ? "bg-slate-100 dark:bg-slate-800/80" : ""
                        }`}
                      >
                        <td className="p-3" onClick={(e) => e.stopPropagation()}>
                          <input
                            type="checkbox"
                            checked={checkedFingerprints.has(f.fingerprint)}
                            onChange={() => toggleRowCheck(f.fingerprint)}
                            className="accent-emerald-500 cursor-pointer"
                          />
                        </td>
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
                        <td className="p-3 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {f.rule_id}
                        </td>
                        <td className="p-3 text-slate-900 dark:text-slate-200 space-y-1.5">
                          <div>{f.title}</div>
                          <div
                            className="flex flex-wrap gap-1.5"
                            onClick={(e) => e.stopPropagation()}
                          >
                            {isExt && (
                              <>
                                <button
                                  onClick={() =>
                                    void handleOpenExtension(
                                      f.finding_id,
                                      String(ev.browser),
                                      String(ev.extension_id)
                                    )
                                  }
                                  disabled={openingExtId === f.finding_id}
                                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-sky-50 hover:bg-sky-100 border border-sky-300 text-sky-700 dark:bg-sky-600/20 dark:hover:bg-sky-600/35 disabled:opacity-50 dark:border-sky-500/40 text-[10px] dark:text-sky-300 cursor-pointer"
                                >
                                  {openingExtId === f.finding_id ? (
                                    <Spinner className="w-3 h-3" />
                                  ) : (
                                    <ExternalLink className="w-3 h-3" />
                                  )}
                                  {openingExtId === f.finding_id
                                    ? "Opening..."
                                    : "Manage in Browser"}
                                </button>
                                <button
                                  onClick={() =>
                                    handleCopy(
                                      `ext-${f.finding_id}`,
                                      getExtensionUrl(String(ev.browser), String(ev.extension_id))
                                    )
                                  }
                                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 dark:border-slate-700 text-[10px] dark:text-slate-300 cursor-pointer"
                                >
                                  {copiedKey === `ext-${f.finding_id}` ? (
                                    <Check className="w-3 h-3 text-emerald-600 dark:text-emerald-400" />
                                  ) : (
                                    <Copy className="w-3 h-3" />
                                  )}
                                  Copy URL
                                </button>
                              </>
                            )}
                            {isMod && (
                              <button
                                onClick={() =>
                                  setQuarantineTarget({
                                    title: f.title,
                                    filePath: String(ev.path),
                                  })
                                }
                                className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-50 hover:bg-rose-100 border border-rose-300 text-rose-700 dark:bg-rose-600/20 dark:hover:bg-rose-600/35 dark:border-rose-500/40 text-[10px] dark:text-rose-300 cursor-pointer"
                              >
                                <Archive className="w-3 h-3" />
                                Quarantine File
                              </button>
                            )}
                            {isPatchable && (
                              <button
                                onClick={() => void handleOpenDiffPreview(f)}
                                disabled={previewBusyId === f.finding_id}
                                className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-50 hover:bg-amber-100 border border-amber-300 text-amber-800 dark:bg-amber-600/20 dark:hover:bg-amber-600/35 disabled:opacity-50 dark:border-amber-500/40 text-[10px] dark:text-amber-300 cursor-pointer"
                              >
                                {previewBusyId === f.finding_id ? (
                                  <Spinner className="w-3 h-3" />
                                ) : (
                                  <FileDiff className="w-3 h-3" />
                                )}
                                {previewBusyId === f.finding_id
                                  ? "Previewing..."
                                  : "Preview Fix Diff"}
                              </button>
                            )}
                            {isNetExpose && (
                              <button
                                onClick={() => void handleVerifyFix(f)}
                                disabled={verifyingId === f.finding_id}
                                className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-50 hover:bg-emerald-100 border border-emerald-300 text-emerald-700 dark:bg-emerald-600/20 dark:hover:bg-emerald-600/35 disabled:opacity-50 dark:border-emerald-500/40 text-[10px] dark:text-emerald-300 cursor-pointer"
                              >
                                {verifyingId === f.finding_id ? (
                                  <Spinner className="w-3 h-3" />
                                ) : (
                                  <CheckCircle2 className="w-3 h-3" />
                                )}
                                {verifyingId === f.finding_id
                                  ? "Verifying..."
                                  : verify
                                  ? verify.verified_closed
                                    ? "Verified Closed"
                                    : "Still Exposed"
                                  : "Verify Fix"}
                              </button>
                            )}
                          </div>
                        </td>
                        <td className="p-3 whitespace-nowrap">
                          {sup ? (
                            <span className="text-[10px] px-2 py-0.5 rounded bg-slate-100 text-slate-700 border border-slate-300 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700">
                              {sup.status}
                            </span>
                          ) : (
                            <span className="text-[10px] text-slate-500 dark:text-slate-400">
                              OPEN
                            </span>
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
        <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/70 p-4 space-y-4 shadow-xs dark:shadow-none">
          {!selected ? (
            <div className="text-center py-16 text-xs text-slate-500 dark:text-slate-400 space-y-2">
              <Eye className="w-8 h-8 mx-auto text-slate-400 dark:text-slate-600" />
              <p>Select a finding to inspect redacted evidence and guided remediation.</p>
            </div>
          ) : (
            <>
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs text-emerald-700 dark:text-emerald-400">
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
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {selected.title}
                </h3>
                <div className="flex flex-wrap gap-1 pt-1">
                  {selected.compliance_tags.map((t) => (
                    <span
                      key={t}
                      className="text-[10px] px-1.5 py-0.5 rounded bg-slate-100 border border-slate-300 text-slate-700 dark:bg-slate-950 dark:border-slate-800 dark:text-slate-300"
                    >
                      {t}
                    </span>
                  ))}
                </div>
              </div>

              <div>
                <div className="text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Redacted Evidence (Safe Preview)
                </div>
                <pre className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 text-[11px] text-slate-800 dark:bg-slate-950 dark:border-slate-800 dark:text-slate-300 overflow-x-auto max-h-40 whitespace-pre-wrap">
                  {redactedEvidence ?? selected.evidence_json}
                </pre>
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  onClick={() => handleExplain(selected)}
                  disabled={explaining}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
                >
                  {explaining ? (
                    <Spinner className="w-3.5 h-3.5" />
                  ) : (
                    <Sparkles className="w-3.5 h-3.5" />
                  )}
                  {explaining ? "Synthesizing..." : "AI Remediation Explain"}
                </button>
                {supMap.has(selected.fingerprint) ? (
                  <button
                    disabled={reopeningId === selected.finding_id}
                    onClick={async () => {
                      setReopeningId(selected.finding_id);
                      try {
                        const updated = await invokeDeleteSuppression(selected.fingerprint, scanId);
                        onRefreshSuppressions(updated);
                      } catch (err) {
                        setActionMsg(`Reopen failed: ${String(err)}`);
                      } finally {
                        setReopeningId(null);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-50 text-xs dark:text-slate-200 cursor-pointer"
                  >
                    {reopeningId === selected.finding_id && <Spinner className="w-3.5 h-3.5" />}
                    {reopeningId === selected.finding_id ? "Reopening..." : "Reopen Finding"}
                  </button>
                ) : (
                  <button
                    onClick={() =>
                      setSuppressTargets({
                        label: selected.rule_id,
                        fingerprints: [selected.fingerprint],
                      })
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 text-xs dark:text-slate-200 cursor-pointer"
                  >
                    <ShieldOff className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />
                    Suppress / Accept Risk
                  </button>
                )}
              </div>

              {(selected.rule_id === "AI-LLM-001" ||
                selected.rule_id === "AI-LLM-002" ||
                typeof selectedEv.port === "number") && (
                <div className="rounded-lg border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/80 p-3 space-y-2 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-1 text-slate-800 dark:text-slate-300 font-medium">
                      <Terminal className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                      OS Fix Command &amp; Live Port Check
                    </span>
                    <div className="flex items-center gap-2">
                      <button
                        onClick={() =>
                          handleCopy(
                            "os-fix",
                            getOsSpecificNetworkFixCommand(selected.rule_id, selectedEv)
                          )
                        }
                        className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 cursor-pointer"
                      >
                        {copiedKey === "os-fix" ? (
                          <Check className="w-3 h-3" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        Copy Command
                      </button>
                      <button
                        onClick={() => void handleVerifyFix(selected)}
                        disabled={verifyingId === selected.finding_id}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-50 hover:bg-emerald-100 border border-emerald-300 text-emerald-700 dark:bg-emerald-600/20 dark:hover:bg-emerald-600/35 disabled:opacity-50 dark:border-emerald-500/40 dark:text-emerald-300 cursor-pointer"
                      >
                        {verifyingId === selected.finding_id && <Spinner className="w-3 h-3" />}
                        {verifyingId === selected.finding_id ? "Verifying..." : "Verify Fix"}
                      </button>
                    </div>
                  </div>
                  <pre className="p-2 rounded bg-white border border-slate-200 text-emerald-800 dark:border-slate-800 dark:bg-slate-900 dark:text-emerald-300 text-[11px] whitespace-pre-wrap">
                    {getOsSpecificNetworkFixCommand(selected.rule_id, selectedEv)}
                  </pre>
                  {verifyResults[selected.finding_id] && (
                    <div
                      className={`text-[11px] font-medium ${
                        verifyResults[selected.finding_id].verified_closed
                          ? "text-emerald-700 dark:text-emerald-300"
                          : "text-rose-700 dark:text-rose-300"
                      }`}
                    >
                      {verifyResults[selected.finding_id].detail}
                    </div>
                  )}
                </div>
              )}

              {(remediation || selected.remediation_cmd) && (
                <div className="rounded-lg border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/70 p-3 space-y-2 text-xs">
                  {remediation && (
                    <>
                      <p className="text-slate-800 dark:text-slate-200">
                        {remediation.plain_english_risk}
                      </p>
                      <p className="text-slate-600 dark:text-slate-400">
                        {remediation.impact_summary}
                      </p>
                    </>
                  )}
                  {(remediation?.safe_command || selected.remediation_cmd) && (
                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-[11px] text-slate-600 dark:text-slate-400">
                        <span>Copy-Only Remediation (No Auto-Exec)</span>
                        <button
                          onClick={() =>
                            handleCopy(
                              "rem",
                              remediation?.safe_command ?? selected.remediation_cmd ?? ""
                            )
                          }
                          className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 cursor-pointer"
                        >
                          {copiedKey === "rem" ? (
                            <Check className="w-3 h-3" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                          Copy Command
                        </button>
                      </div>
                      <code className="block p-2 rounded bg-white border border-slate-200 text-emerald-800 dark:border-slate-800 dark:bg-slate-900 dark:text-emerald-300 text-[11px] break-all">
                        {remediation?.safe_command ?? selected.remediation_cmd}
                      </code>
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {/* Single / Bulk Suppression Modal */}
      {suppressTargets && (
        <div className="fixed inset-0 bg-slate-950/60 dark:bg-black/70 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white dark:border-slate-700 dark:bg-slate-900 p-5 space-y-4 shadow-xl">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Suppress ({suppressTargets.label})
              </h3>
              <button
                onClick={() => setSuppressTargets(null)}
                className="text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-600 dark:text-slate-400 mb-1">
                  Disposition
                </label>
                <select
                  value={supStatus}
                  onChange={(e) =>
                    setSupStatus(e.target.value as "FALSE_POSITIVE" | "ACCEPTED_RISK")
                  }
                  className="w-full p-2 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 dark:bg-slate-950 dark:border-slate-700 dark:text-slate-100"
                >
                  <option value="ACCEPTED_RISK">ACCEPTED_RISK</option>
                  <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-400 mb-1">
                  Mandatory Justification
                </label>
                <textarea
                  rows={3}
                  value={supJustification}
                  onChange={(e) => setSupJustification(e.target.value)}
                  placeholder="Document compensating controls or false-positive reasoning..."
                  className="w-full p-2 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 dark:bg-slate-950 dark:border-slate-700 dark:text-slate-100"
                />
              </div>
              <div className="space-y-1.5">
                <label className="block text-slate-600 dark:text-slate-400">
                  Optional Expiry Date
                </label>
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={() => applyExpiryPresetDays(null)}
                    className="px-2 py-1 rounded bg-slate-100 hover:bg-slate-200 text-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 text-[11px] dark:text-slate-200 cursor-pointer"
                  >
                    Never
                  </button>
                  <button
                    type="button"
                    onClick={() => applyExpiryPresetDays(30)}
                    className="px-2 py-1 rounded bg-slate-100 hover:bg-slate-200 text-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 text-[11px] dark:text-slate-200 cursor-pointer"
                  >
                    +30 Days
                  </button>
                  <button
                    type="button"
                    onClick={() => applyExpiryPresetDays(90)}
                    className="px-2 py-1 rounded bg-slate-100 hover:bg-slate-200 text-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 text-[11px] dark:text-slate-200 cursor-pointer"
                  >
                    +90 Days
                  </button>
                </div>
                <input
                  type="date"
                  value={supExpiry}
                  onChange={(e) => setSupExpiry(e.target.value)}
                  className="w-full p-2 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 dark:bg-slate-950 dark:border-slate-700 dark:text-slate-100"
                />
              </div>
              {supError && <p className="text-rose-600 dark:text-rose-400">{supError}</p>}
            </div>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setSuppressTargets(null)}
                className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-xs text-slate-700 dark:bg-slate-800 dark:text-slate-300 cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleSaveSuppression}
                disabled={suppressBusy}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
              >
                {suppressBusy && <Spinner className="w-3.5 h-3.5" />}
                {suppressBusy ? "Saving..." : "Save & Recalculate Score"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Quarantine Confirmation Modal */}
      {quarantineTarget && (
        <div className="fixed inset-0 bg-slate-950/60 dark:bg-black/70 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-md rounded-xl border border-rose-300 bg-white dark:border-rose-500/40 dark:bg-slate-900 p-5 space-y-4 shadow-xl">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Confirm Safe File Quarantine
            </h3>
            <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
              This will move the suspicious artifact into <code>~/.axolabs/quarantine/</code>{" "}
              with non-executable read-only permissions and record its SHA-256 manifest. The file
              is <strong>never permanently deleted</strong> and can be restored anytime from the{" "}
              <strong>AI &amp; Vault</strong> tab.
            </p>
            <div className="rounded bg-slate-50 border border-slate-200 text-rose-700 dark:bg-slate-950 dark:border-slate-800 p-2.5 text-[11px] font-mono dark:text-rose-300 break-all">
              {quarantineTarget.filePath}
            </div>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setQuarantineTarget(null)}
                className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-xs text-slate-700 dark:bg-slate-800 dark:text-slate-300 cursor-pointer"
              >
                Cancel
              </button>
              <button
                disabled={quarantineBusy}
                onClick={() => void handleConfirmQuarantine()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
              >
                {quarantineBusy && <Spinner className="w-3.5 h-3.5" />}
                {quarantineBusy ? "Moving..." : "Move to Quarantine"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Guided Config Diff Preview Modal */}
      {diffPreview && (
        <div className="fixed inset-0 bg-slate-950/60 dark:bg-black/75 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-2xl rounded-xl border border-amber-300 bg-white dark:border-amber-500/40 dark:bg-slate-900 p-5 space-y-4 shadow-xl">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Config Patch Diff ({diffPreview.rule_id})
              </h3>
              <button
                onClick={() => setDiffPreview(null)}
                className="text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="text-xs text-slate-700 dark:text-slate-300 space-y-1">
              <div>{diffPreview.summary}</div>
              <div className="font-mono text-[11px] text-slate-600 dark:text-slate-400 break-all">
                Target: {diffPreview.file_path}
              </div>
            </div>
            <pre className="p-3 rounded-lg bg-slate-50 border border-slate-200 text-slate-800 dark:bg-slate-950 dark:border-slate-800 text-[11px] font-mono dark:text-slate-200 overflow-auto max-h-72 whitespace-pre">
              {diffPreview.unified_diff}
            </pre>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setDiffPreview(null)}
                className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-xs text-slate-700 dark:bg-slate-800 dark:text-slate-300 cursor-pointer"
              >
                Cancel
              </button>
              <button
                disabled={diffBusy || !diffPreview.has_changes}
                onClick={() => void handleApplyDiffPatch()}
                title={
                  canAutoPatch
                    ? "Create .bak backup and apply patch"
                    : "Enterprise Feature — diff preview is unlocked; auto-apply requires Enterprise"
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
              >
                {diffBusy && <Spinner className="w-3.5 h-3.5" />}
                {diffBusy ? "Applying..." : "Backup & Apply Fix"}
                {!canAutoPatch && (
                  <span className="px-1.5 py-0.5 rounded bg-black/30 text-amber-100 text-[10px]">
                    Enterprise Feature
                  </span>
                )}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
