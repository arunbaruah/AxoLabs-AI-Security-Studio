import { useState } from "react";
import {
  Play,
  ShieldAlert,
  ShieldCheck,
  FileDown,
  Sparkles,
  Flame,
  Lock,
} from "lucide-react";
import type {
  AttackPathRecord,
  ExecutiveBrief,
  FindingRecord,
  LicenseStatus,
  MinReportSeverity,
  ReportFormat,
  ScanProgressEvent,
  ScanRecord,
} from "../../types/audit";
import {
  buildOwaspAsiMatrix,
  buildOwaspMcpMatrix,
  severityBadgeClass,
  triggerTextDownload,
} from "../../utils/auditMetrics";
import { invokeExportReport } from "../../hooks/useTauri";
import { Spinner } from "../common/Spinner";

interface Props {
  scan: ScanRecord | null;
  findings: FindingRecord[];
  attackPaths: AttackPathRecord[];
  assetCount: number;
  scanning: boolean;
  synthesizingBrief: boolean;
  progress: ScanProgressEvent | null;
  executiveBrief: ExecutiveBrief | null;
  licenseStatus: LicenseStatus | null;
  onRunAudit: () => void;
  onGenerateBrief: () => void;
}

export function ExecutiveDashboard({
  scan,
  findings,
  attackPaths,
  assetCount,
  scanning,
  synthesizingBrief,
  progress,
  executiveBrief,
  licenseStatus,
  onRunAudit,
  onGenerateBrief,
}: Props) {
  const isEnterprise = Boolean(licenseStatus?.is_enterprise && licenseStatus.valid);
  const hasFeature = (feat: string) =>
    isEnterprise && (licenseStatus?.features.includes("*") || licenseStatus?.features.includes(feat));
  const [sanitizeExport, setSanitizeExport] = useState(true);
  const [minSeverity, setMinSeverity] = useState<MinReportSeverity>("ALL");
  const [exportNote, setExportNote] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exportingTarget, setExportingTarget] = useState<ReportFormat | "pdf" | null>(null);

  const score = scan?.overall_score ?? 100;
  const asiMatrix = buildOwaspAsiMatrix(findings);
  const mcpMatrix = buildOwaspMcpMatrix(findings);
  const kevCount = findings.filter((f) => f.is_kev).length;

  const handleExport = async (format: ReportFormat) => {
    if (!scan) return;
    setExportingTarget(format);
    setExportError(null);
    try {
      const res = await invokeExportReport(scan.scan_id, format, sanitizeExport, minSeverity);
      const mime = format === "html" ? "text/html" : "application/json";
      triggerTextDownload(res.suggested_filename, res.content, mime);
      setExportNote(
        `Exported ${res.suggested_filename} (${res.sanitized ? "Sanitized" : "Raw"}, Min: ${minSeverity}) • SHA-256: ${res.sha256.slice(0, 16)}...`
      );
    } catch (err) {
      setExportError(`Export error: ${String(err)}`);
    } finally {
      setExportingTarget(null);
    }
  };

  const handlePrintPdf = async () => {
    if (!scan) return;
    setExportingTarget("pdf");
    setExportError(null);
    try {
      const res = await invokeExportReport(scan.scan_id, "html", sanitizeExport, minSeverity);
      const win = window.open("", "_blank");
      if (win) {
        win.document.write(res.content);
        win.document.close();
        win.focus();
        win.print();
      } else {
        triggerTextDownload(res.suggested_filename, res.content, "text/html");
      }
      setExportNote(`Prepared print-to-PDF report • SHA-256: ${res.sha256.slice(0, 16)}...`);
    } catch (err) {
      setExportError(`PDF print error: ${String(err)}`);
    } finally {
      setExportingTarget(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Action & Score Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/70 p-5 flex items-center justify-between shadow-xs dark:shadow-none">
          <div>
            <p className="text-xs uppercase tracking-wider text-slate-600 dark:text-slate-400">
              Host Security Score
            </p>
            <div className="flex items-baseline gap-2 mt-1">
              <span
                className={`text-4xl font-bold ${
                  score >= 80
                    ? "text-emerald-600 dark:text-emerald-400"
                    : score >= 50
                      ? "text-amber-600 dark:text-amber-400"
                      : "text-rose-600 dark:text-rose-400"
                }`}
              >
                {scan ? score : "—"}
              </span>
              <span className="text-sm text-slate-600 dark:text-slate-400">/ 100</span>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
              {scan
                ? `${scan.host_os} ${scan.os_version} • ${assetCount} assets audited`
                : "Run an audit to baseline host & AI posture"}
            </p>
          </div>
          {score >= 80 ? (
            <ShieldCheck className="w-12 h-12 text-emerald-600/80 dark:text-emerald-400/80" />
          ) : (
            <ShieldAlert className="w-12 h-12 text-rose-600/80 dark:text-rose-400/80" />
          )}
        </div>

        <div className="lg:col-span-2 rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/70 p-5 flex flex-col justify-between gap-3 shadow-xs dark:shadow-none">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-200">
                Deterministic Host & AI Security Audit
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                100% deterministic Rust collectors + YAML/CVE/KEV + Attack-Path correlation.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={onRunAudit}
                disabled={scanning}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-sm font-medium text-white cursor-pointer"
              >
                {scanning ? <Spinner className="w-4 h-4" /> : <Play className="w-4 h-4" />}
                {scanning ? "Auditing..." : "Run Full Audit"}
              </button>
              {scan && (
                <button
                  onClick={onGenerateBrief}
                  disabled={synthesizingBrief}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-800 border border-slate-300 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-50 dark:border-slate-700 text-xs font-medium dark:text-slate-200 cursor-pointer"
                >
                  {synthesizingBrief ? (
                    <Spinner className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400" />
                  ) : (
                    <Sparkles className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400" />
                  )}
                  {synthesizingBrief ? "Synthesizing..." : "Executive Brief"}
                </button>
              )}
            </div>
          </div>

          {progress && (
            <div className="space-y-1.5">
              <div className="flex justify-between text-xs text-slate-700 dark:text-slate-300">
                <span>
                  [{progress.phase}] {progress.message}
                </span>
                <span>{progress.percent}%</span>
              </div>
              <div className="w-full h-2 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                <div
                  className="h-full bg-emerald-500 transition-all duration-300"
                  style={{ width: `${progress.percent}%` }}
                />
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Severity & KEV Breakdown */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        {[
          { label: "Critical", val: scan?.critical_count ?? 0, cls: "text-rose-600 dark:text-rose-400" },
          { label: "High", val: scan?.high_count ?? 0, cls: "text-orange-600 dark:text-orange-400" },
          { label: "Medium", val: scan?.medium_count ?? 0, cls: "text-amber-600 dark:text-amber-400" },
          { label: "Low", val: scan?.low_count ?? 0, cls: "text-sky-600 dark:text-sky-400" },
          {
            label: "CISA KEV / Paths",
            val: `${kevCount} / ${attackPaths.length}`,
            cls: "text-violet-600 dark:text-violet-400",
          },
        ].map((card) => (
          <div
            key={card.label}
            className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-4 shadow-xs dark:shadow-none"
          >
            <div className="text-xs text-slate-600 dark:text-slate-400">{card.label}</div>
            <div className={`text-2xl font-bold mt-1 ${card.cls}`}>{card.val}</div>
          </div>
        ))}
      </div>

      {/* Executive AI Brief (if synthesized) */}
      {executiveBrief && (
        <section className="rounded-xl border border-violet-200 bg-violet-50/70 dark:border-violet-500/30 dark:bg-violet-950/20 p-5 space-y-2">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-violet-900 dark:text-violet-200">
              <Sparkles className="w-4 h-4 text-violet-600 dark:text-violet-400" />
              Executive Brief ({executiveBrief.provider_used})
            </div>
            <span className="text-xs text-emerald-700 dark:text-emerald-300 font-medium">
              {executiveBrief.redacted_payload_verified
                ? "Zero-Leak Gate Verified"
                : "Local Fallback"}
            </span>
          </div>
          <p className="text-sm text-slate-800 dark:text-slate-200 leading-relaxed">
            {executiveBrief.summary}
          </p>
        </section>
      )}

      {/* OWASP Agentic Top 10 (ASI01-ASI10) Heatmap */}
      <section className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-5 shadow-xs dark:shadow-none">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <Flame className="w-4 h-4 text-amber-600 dark:text-amber-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-200">
              OWASP Top 10 for Agentic Applications 2026 (ASI01–ASI10) Matrix
            </h3>
          </div>
          <span className="text-xs text-slate-600 dark:text-slate-400">
            Deterministic rule mapping
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3">
          {asiMatrix.map((row) => (
            <div
              key={row.id}
              className="rounded-lg border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/60 p-3 space-y-1.5"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono font-semibold text-slate-800 dark:text-slate-300">
                  {row.id.replace("OWASP-", "")}
                </span>
                <span
                  className={`text-[10px] font-semibold px-2 py-0.5 rounded border ${severityBadgeClass(
                    row.maxSeverity
                  )}`}
                >
                  {row.maxSeverity} ({row.count})
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-snug">{row.name}</p>
            </div>
          ))}
        </div>
      </section>

      {/* OWASP MCP Top 10 (MCP01-MCP10) Heatmap */}
      <section className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-5 shadow-xs dark:shadow-none">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-sky-600 dark:text-sky-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-200">
              OWASP MCP Top 10 (MCP01–MCP10) Matrix
            </h3>
          </div>
          <span className="text-xs text-slate-600 dark:text-slate-400">
            Frontier &amp; Remote MCP controls
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3">
          {mcpMatrix.map((row) => (
            <div
              key={row.id}
              className="rounded-lg border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/60 p-3 space-y-1.5"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono font-semibold text-slate-800 dark:text-slate-300">
                  {row.id.replace("OWASP-", "")}
                </span>
                <span
                  className={`text-[10px] font-semibold px-2 py-0.5 rounded border ${severityBadgeClass(
                    row.maxSeverity
                  )}`}
                >
                  {row.maxSeverity} ({row.count})
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-snug">{row.name}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Export Engine Controls */}
      <section className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-5 space-y-3 shadow-xs dark:shadow-none">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-200 flex items-center gap-2">
              <FileDown className="w-4 h-4 text-sky-600 dark:text-sky-400" />
              Export & Reporting Engine
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Tamper-evident SHA-256 reports in PDF/HTML, SARIF 2.1.0, JSON, and CycloneDX SBOM.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 px-2.5 py-1.5 rounded-lg border border-slate-300 bg-slate-50 dark:border-slate-700 dark:bg-slate-950">
              <span>Minimum Severity:</span>
              <select
                value={minSeverity}
                onChange={(e) => setMinSeverity(e.target.value as MinReportSeverity)}
                className="bg-transparent text-slate-900 dark:text-slate-100 outline-none cursor-pointer"
              >
                <option value="ALL">All Findings</option>
                <option value="MEDIUM">Medium &amp; Above</option>
                <option value="HIGH">Critical &amp; High Only</option>
                <option value="CRITICAL">Critical Only</option>
              </select>
            </label>
            <label className="inline-flex items-center gap-2 text-xs text-slate-800 dark:text-slate-200 cursor-pointer select-none px-3 py-1.5 rounded-lg border border-slate-300 bg-slate-50 dark:border-slate-700 dark:bg-slate-950">
              <input
                type="checkbox"
                checked={sanitizeExport}
                onChange={(e) => setSanitizeExport(e.target.checked)}
                className="accent-emerald-600 dark:accent-emerald-500"
              />
              <Lock className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
              Sanitize Report (keep redaction tokens)
            </label>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            disabled={!scan || exportingTarget !== null}
            onClick={handlePrintPdf}
            title={
              hasFeature("pdf_sarif")
                ? "Export formatted Print/PDF report"
                : "Enterprise Feature — activate an AXO1 license in AI & Vault"
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-40 text-xs font-medium dark:text-slate-100 cursor-pointer"
          >
            {exportingTarget === "pdf" && <Spinner className="w-3.5 h-3.5" />}
            {exportingTarget === "pdf" ? "Preparing PDF..." : "Print / Save PDF"}
            {!hasFeature("pdf_sarif") && (
              <span className="px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300 text-[10px]">
                Enterprise Feature
              </span>
            )}
          </button>
          <button
            disabled={!scan || exportingTarget !== null}
            onClick={() => handleExport("html")}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-40 text-xs font-medium dark:text-slate-100 cursor-pointer"
          >
            {exportingTarget === "html" && <Spinner className="w-3.5 h-3.5" />}
            {exportingTarget === "html" ? "Exporting..." : "Export HTML"}
          </button>
          <button
            disabled={!scan || exportingTarget !== null}
            onClick={() => handleExport("sarif")}
            title={
              hasFeature("pdf_sarif")
                ? "Export SARIF 2.1.0"
                : "Enterprise Feature — activate an AXO1 license in AI & Vault"
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-40 text-xs font-medium dark:text-slate-100 cursor-pointer"
          >
            {exportingTarget === "sarif" && <Spinner className="w-3.5 h-3.5" />}
            {exportingTarget === "sarif" ? "Exporting..." : "Export SARIF 2.1.0"}
            {!hasFeature("pdf_sarif") && (
              <span className="px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300 text-[10px]">
                Enterprise Feature
              </span>
            )}
          </button>
          <button
            disabled={!scan || exportingTarget !== null}
            onClick={() => handleExport("json")}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-40 text-xs font-medium dark:text-slate-100 cursor-pointer"
          >
            {exportingTarget === "json" && <Spinner className="w-3.5 h-3.5" />}
            {exportingTarget === "json" ? "Exporting..." : "Export JSON"}
          </button>
          <button
            disabled={!scan || exportingTarget !== null}
            onClick={() => handleExport("cyclonedx")}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-40 text-xs font-medium dark:text-slate-100 cursor-pointer"
          >
            {exportingTarget === "cyclonedx" && <Spinner className="w-3.5 h-3.5" />}
            {exportingTarget === "cyclonedx" ? "Exporting..." : "Export CycloneDX SBOM"}
          </button>
          <button
            disabled={!scan || exportingTarget !== null}
            onClick={() => handleExport("aibom")}
            title={
              hasFeature("aibom")
                ? "Export CycloneDX 1.6 AI-BOM with model SHA-256 & MCP/SDK lineage"
                : "Enterprise Feature — activate an AXO1 license in AI & Vault"
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-500 dark:bg-violet-700/80 dark:hover:bg-violet-600 disabled:opacity-40 text-xs font-medium text-white cursor-pointer"
          >
            {exportingTarget === "aibom" && <Spinner className="w-3.5 h-3.5" />}
            {exportingTarget === "aibom" ? "Generating AI-BOM..." : "Export AI-BOM (CycloneDX 1.6)"}
            {!hasFeature("aibom") && (
              <span className="px-1.5 py-0.5 rounded bg-amber-400/25 text-amber-100 text-[10px]">
                Enterprise Feature
              </span>
            )}
          </button>
        </div>
        {exportError && <p className="text-xs text-rose-600 dark:text-rose-400 font-mono">{exportError}</p>}
        {exportNote && <p className="text-xs text-emerald-700 dark:text-emerald-300 font-mono">{exportNote}</p>}
      </section>
    </div>
  );
}
