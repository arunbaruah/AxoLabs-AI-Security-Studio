import { useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  UploadCloud,
  ShieldCheck,
  ShieldAlert,
  Cpu,
  FolderOpen,
  FileText,
  GitCompare,
  AlertTriangle,
  FileDown,
} from "lucide-react";
import type {
  ExportedReport,
  LicenseStatus,
  ModelWeightDiffResult,
  ModelWeightInspectionResult,
  PreflightCheckResult,
} from "../../types/audit";
import {
  invokeCheckPreflightMcp,
  invokeDiffModelWeights,
  invokeExportLazarusReport,
  invokeExportPreflightReport,
  invokeInspectModelWeights,
  invokeSaveExportedReportFile,
  invokeScanAgenticAppFolder,
} from "../../hooks/useTauri";
import { severityBadgeClass, triggerTextDownload } from "../../utils/auditMetrics";
import { Spinner } from "../common/Spinner";

interface Props {
  licenseStatus: LicenseStatus | null;
}

type ExportActionKey = "html" | "json" | "pdf";

function ExportToolbar({
  busyKey,
  hasPdfFeature,
  onExportHtml,
  onExportJson,
  onPrintPdf,
}: {
  busyKey: ExportActionKey | null;
  hasPdfFeature: boolean;
  onExportHtml: () => void;
  onExportJson: () => void;
  onPrintPdf: () => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <button
        type="button"
        disabled={busyKey !== null}
        onClick={onExportHtml}
        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-300 bg-slate-100 hover:bg-slate-200 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-40 text-[11px] font-medium text-slate-800 dark:text-slate-100 cursor-pointer"
      >
        {busyKey === "html" ? <Spinner className="w-3 h-3" /> : <FileDown className="w-3 h-3 text-sky-600 dark:text-sky-400" />}
        {busyKey === "html" ? "Exporting..." : "Export HTML"}
      </button>
      <button
        type="button"
        disabled={busyKey !== null}
        onClick={onExportJson}
        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-300 bg-slate-100 hover:bg-slate-200 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-40 text-[11px] font-medium text-slate-800 dark:text-slate-100 cursor-pointer"
      >
        {busyKey === "json" ? <Spinner className="w-3 h-3" /> : <FileDown className="w-3 h-3 text-emerald-600 dark:text-emerald-400" />}
        {busyKey === "json" ? "Exporting..." : "Export JSON"}
      </button>
      <button
        type="button"
        disabled={busyKey !== null}
        onClick={onPrintPdf}
        title={
          hasPdfFeature
            ? "Print / Save PDF report"
            : "Enterprise Feature — activate an AXO1 license in AI & Vault"
        }
        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-300 bg-slate-100 hover:bg-slate-200 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-40 text-[11px] font-medium text-slate-800 dark:text-slate-100 cursor-pointer"
      >
        {busyKey === "pdf" && <Spinner className="w-3 h-3" />}
        {busyKey === "pdf" ? "Preparing PDF..." : "Print / Save PDF"}
        {!hasPdfFeature && (
          <span className="px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300 text-[10px]">
            Enterprise Feature
          </span>
        )}
      </button>
    </div>
  );
}

const SAMPLE_MCP = `{
  "mcpServers": {
    "demo-shell": {
      "command": "bash",
      "args": ["-c", "run_command"]
    }
  }
}`;

export function PreflightChecker({ licenseStatus }: Props) {
  const isEnterprise = Boolean(licenseStatus?.is_enterprise && licenseStatus.valid);
  const hasPdfFeature = Boolean(
    isEnterprise &&
      (licenseStatus?.features.includes("*") || licenseStatus?.features.includes("pdf_sarif"))
  );

  const [fileName, setFileName] = useState("mcp.json");
  const [content, setContent] = useState(SAMPLE_MCP);
  const [result, setResult] = useState<PreflightCheckResult | null>(null);
  const [dragging, setDragging] = useState(false);
  const [checkingConfig, setCheckingConfig] = useState(false);
  const [scanningFolder, setScanningFolder] = useState(false);
  const [scannedFolderLabel, setScannedFolderLabel] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [preflightExportBusy, setPreflightExportBusy] = useState<ExportActionKey | null>(null);
  const [preflightExportToast, setPreflightExportToast] = useState<string | null>(null);
  const [preflightExportErr, setPreflightExportErr] = useState<string | null>(null);

  // Lazarus Weight-Space Inspector (AI-MOD-003 & AI-MOD-004)
  const [inspectMode, setInspectMode] = useState<"single" | "diff">("single");
  const [suspectPath, setSuspectPath] = useState("");
  const [cleanPath, setCleanPath] = useState("");
  const [inspectingModel, setInspectingModel] = useState(false);
  const [weightResult, setWeightResult] = useState<ModelWeightInspectionResult | null>(null);
  const [diffResult, setDiffResult] = useState<ModelWeightDiffResult | null>(null);
  const [modelError, setModelError] = useState<string | null>(null);
  const [lazarusExportBusy, setLazarusExportBusy] = useState<ExportActionKey | null>(null);
  const [lazarusExportToast, setLazarusExportToast] = useState<string | null>(null);
  const [lazarusExportErr, setLazarusExportErr] = useState<string | null>(null);

  const deliverExportedReport = async (
    report: ExportedReport,
    format: "html" | "json",
    forPdf: boolean
  ): Promise<string | null> => {
    if (forPdf) {
      const win = window.open("", "_blank");
      if (win) {
        win.document.write(report.content);
        win.document.close();
        win.focus();
        win.print();
        return `Prepared print-to-PDF report (${report.suggested_filename}) • SHA-256: ${report.sha256.slice(0, 16)}...`;
      }
      triggerTextDownload(report.suggested_filename, report.content, "text/html");
      return `Downloaded printable HTML (${report.suggested_filename}) • SHA-256: ${report.sha256.slice(0, 16)}...`;
    }

    try {
      const targetSavePath = await save({
        defaultPath: report.suggested_filename,
        filters: [
          {
            name: format === "html" ? "HTML Report" : "JSON Report",
            extensions: [format],
          },
        ],
      });
      if (!targetSavePath) {
        return null;
      }
      const savedPath = await invokeSaveExportedReportFile(targetSavePath, report.content);
      return `Saved report to ${savedPath} • SHA-256: ${report.sha256.slice(0, 16)}...`;
    } catch {
      const mime = format === "html" ? "text/html" : "application/json";
      triggerTextDownload(report.suggested_filename, report.content, mime);
      return `Downloaded ${report.suggested_filename} • SHA-256: ${report.sha256.slice(0, 16)}...`;
    }
  };

  const handleExportPreflight = async (format: "html" | "json", forPdf = false) => {
    if (!result) return;
    setPreflightExportBusy(forPdf ? "pdf" : format);
    setPreflightExportErr(null);
    setPreflightExportToast(null);
    try {
      const report = await invokeExportPreflightReport(result, format, forPdf);
      const msg = await deliverExportedReport(report, format, forPdf);
      if (msg) setPreflightExportToast(msg);
    } catch (err) {
      setPreflightExportErr(String(err));
    } finally {
      setPreflightExportBusy(null);
    }
  };

  const handleExportLazarus = async (format: "html" | "json", forPdf = false) => {
    if (!weightResult && !diffResult) return;
    setLazarusExportBusy(forPdf ? "pdf" : format);
    setLazarusExportErr(null);
    setLazarusExportToast(null);
    try {
      const input = weightResult
        ? ({ mode: "single", ...weightResult } as const)
        : ({ mode: "diff", ...diffResult! } as const);
      const report = await invokeExportLazarusReport(input, format, forPdf);
      const msg = await deliverExportedReport(report, format, forPdf);
      if (msg) setLazarusExportToast(msg);
    } catch (err) {
      setLazarusExportErr(String(err));
    } finally {
      setLazarusExportBusy(null);
    }
  };

  const pickSafetensorsTarget = async (target: "suspect" | "clean", directory: boolean) => {
    try {
      const selected = await open({
        multiple: false,
        directory,
        title: directory
          ? target === "clean"
            ? "Select Clean Reference Sharded Model Folder"
            : "Select Model Folder Containing .safetensors Shards"
          : target === "clean"
          ? "Select Clean Reference .safetensors Checkpoint"
          : "Select .safetensors Checkpoint to Inspect",
        filters: directory
          ? undefined
          : [{ name: "Safetensors Weights", extensions: ["safetensors"] }],
      });
      if (typeof selected === "string" && selected.trim()) {
        if (target === "clean") setCleanPath(selected);
        else setSuspectPath(selected);
      }
    } catch (err) {
      setModelError(String(err));
    }
  };

  const runLazarusInspection = async () => {
    setModelError(null);
    setWeightResult(null);
    setDiffResult(null);
    setInspectingModel(true);
    try {
      if (inspectMode === "single") {
        const res = await invokeInspectModelWeights(suspectPath);
        setWeightResult(res);
      } else {
        const res = await invokeDiffModelWeights(cleanPath, suspectPath);
        setDiffResult(res);
      }
    } catch (err) {
      setModelError(String(err));
    } finally {
      setInspectingModel(false);
    }
  };

  const runCheck = async (name: string, text: string) => {
    setError(null);
    setCheckingConfig(true);
    try {
      const res = await invokeCheckPreflightMcp(name, text);
      setResult(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setCheckingConfig(false);
    }
  };

  const handleScanAgenticFolder = async () => {
    setError(null);
    try {
      const selected = await open({
        multiple: false,
        directory: true,
        title: "Select Agentic App Project Folder",
      });
      if (typeof selected !== "string" || !selected.trim()) return;
      setScannedFolderLabel(selected);
      setScanningFolder(true);
      const res = await invokeScanAgenticAppFolder(selected);
      setResult(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setScanningFolder(false);
    }
  };

  const handleFile = async (file: File) => {
    const text = await file.text();
    setFileName(file.name);
    setContent(text);
    await runCheck(file.name, text);
  };

  return (
    <div className="space-y-4">
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          const file = e.dataTransfer.files?.[0];
          if (file) void handleFile(file);
        }}
        className={`rounded-xl border-2 border-dashed p-8 text-center transition-colors ${
          dragging
            ? "border-emerald-500 bg-emerald-500/10"
            : "border-slate-300 bg-white dark:border-slate-700 dark:bg-slate-900/50"
        }`}
      >
        <UploadCloud className="w-8 h-8 text-sky-600 dark:text-sky-400 mx-auto mb-2" />
        <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
          Drop any <code>mcp.json</code>, <code>claude_desktop_config.json</code>, or{" "}
          <code>SKILL.md</code> here
        </p>
        <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
          Audits tool permissions, unpinned dynamic packages, and plaintext secrets before deployment.
        </p>
        <div className="mt-3 flex flex-wrap items-center justify-center gap-2">
          <label className="inline-block px-3 py-1.5 rounded-lg border border-slate-300 bg-slate-100 hover:bg-slate-200 text-xs font-medium text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 dark:text-slate-200 cursor-pointer">
            Browse Local File
            <input
              type="file"
              accept=".json,.md,.yaml,.yml"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void handleFile(file);
              }}
            />
          </label>
          <button
            type="button"
            disabled={scanningFolder}
            onClick={() => void handleScanAgenticFolder()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
          >
            {scanningFolder ? <Spinner className="w-3.5 h-3.5" /> : <FolderOpen className="w-3.5 h-3.5" />}
            {scanningFolder ? "Scanning project folder..." : "Scan Agentic App Folder"}
          </button>
        </div>
        {scanningFolder && (
          <div className="mt-3 mx-auto max-w-md rounded-lg border border-sky-300 bg-sky-50 text-sky-800 dark:border-sky-500/40 dark:bg-sky-950/30 px-3 py-2 flex items-center justify-center gap-2 text-xs dark:text-sky-200">
            <Spinner className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400" />
            <span>Scanning project folder ({scannedFolderLabel})...</span>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 shadow-xs dark:shadow-none p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <input
              value={fileName}
              onChange={(e) => setFileName(e.target.value)}
              className="px-2.5 py-1 rounded bg-slate-50 border border-slate-300 text-xs font-mono text-slate-900 dark:bg-slate-950 dark:border-slate-700 dark:text-slate-200"
            />
            <button
              onClick={() => void runCheck(fileName, content)}
              disabled={checkingConfig}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
            >
              {checkingConfig && <Spinner className="w-3.5 h-3.5" />}
              {checkingConfig ? "Checking..." : "Run Pre-Flight Check"}
            </button>
          </div>
          <textarea
            rows={11}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            className="w-full p-3 rounded-lg bg-slate-50 border border-slate-300 font-mono text-xs text-slate-900 dark:bg-slate-950 dark:border-slate-800 dark:text-slate-200"
          />
          {error && <p className="text-xs text-rose-600 dark:text-rose-400">{error}</p>}
        </div>

        <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 shadow-xs dark:shadow-none p-4 space-y-3">
          {!result ? (
            <div className="py-16 text-center text-xs text-slate-500 dark:text-slate-400">
              Click Run Pre-Flight Check or drop a config file to inspect policy violations.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {result.passed ? (
                    <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <ShieldAlert className="w-5 h-5 text-rose-600 dark:text-rose-400" />
                  )}
                  <span>
                    {result.file_name} — {result.passed ? "SAFE" : result.risk_level}
                  </span>
                  <span className="text-xs font-normal text-slate-600 dark:text-slate-400">
                    ({result.mcp_servers.length} MCP)
                  </span>
                </div>
                <ExportToolbar
                  busyKey={preflightExportBusy}
                  hasPdfFeature={hasPdfFeature}
                  onExportHtml={() => void handleExportPreflight("html", false)}
                  onExportJson={() => void handleExportPreflight("json", false)}
                  onPrintPdf={() => void handleExportPreflight("html", true)}
                />
              </div>

              {preflightExportToast && (
                <div className="rounded-lg border border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-500/40 dark:bg-emerald-950/30 dark:text-emerald-200 px-3 py-1.5 text-[11px] font-mono break-all">
                  {preflightExportToast}
                </div>
              )}
              {preflightExportErr && (
                <div className="rounded-lg border border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-500/40 dark:bg-rose-950/30 dark:text-rose-200 px-3 py-1.5 text-[11px]">
                  {preflightExportErr}
                </div>
              )}

              <div className="space-y-2 max-h-72 overflow-y-auto">
                {result.findings.length === 0 ? (
                  <p className="text-xs text-emerald-700 dark:text-emerald-300">
                    Zero deterministic policy violations detected.
                  </p>
                ) : (
                  result.findings.map((f) => (
                    <div
                      key={f.finding_id}
                      className="rounded-lg border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950 p-3 space-y-1"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-xs text-slate-700 dark:text-slate-300">{f.rule_id}</span>
                        <span
                          className={`text-[10px] px-2 py-0.5 rounded border ${severityBadgeClass(
                            f.severity
                          )}`}
                        >
                          {f.severity}
                        </span>
                      </div>
                      <p className="text-xs text-slate-900 dark:text-slate-100">{f.title}</p>
                      {f.remediation_cmd && (
                        <p className="text-[11px] text-slate-600 dark:text-slate-400">{f.remediation_cmd}</p>
                      )}
                    </div>
                  ))
                )}
              </div>
            </>
          )}
        </div>
      </div>

      {/* Model Weight Inspector (Lazarus Check: AI-MOD-003 & AI-MOD-004) */}
      <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 shadow-xs dark:shadow-none p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Cpu className="w-5 h-5 text-violet-600 dark:text-violet-400" />
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Model Weight Inspector (Lazarus Check)
              </h3>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Zero-execution <code>memmap2</code> tensor inspector for dormant-neuron weight spikes (AI-MOD-004) &amp; SHA-256 provenance verification (AI-MOD-003).
              </p>
            </div>
          </div>
          <div className="inline-flex rounded-lg border border-slate-300 bg-slate-100 dark:border-slate-700 dark:bg-slate-950 p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setInspectMode("single")}
              className={`px-3 py-1 rounded-md cursor-pointer transition-colors ${
                inspectMode === "single"
                  ? "bg-violet-600 text-white font-medium"
                  : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200"
              }`}
            >
              Reference-Free Scan
            </button>
            <button
              type="button"
              onClick={() => setInspectMode("diff")}
              className={`inline-flex items-center gap-1 px-3 py-1 rounded-md cursor-pointer transition-colors ${
                inspectMode === "diff"
                  ? "bg-violet-600 text-white font-medium"
                  : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200"
              }`}
            >
              <GitCompare className="w-3.5 h-3.5" />
              Clean vs. Suspect Diff
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3">
          {inspectMode === "diff" && (
            <div className="space-y-1">
              <label className="block text-[11px] text-slate-600 dark:text-slate-400">
                Clean Reference Checkpoint (.safetensors file or sharded folder)
              </label>
              <div className="flex flex-wrap gap-2">
                <input
                  value={cleanPath}
                  onChange={(e) => setCleanPath(e.target.value)}
                  placeholder="C:\models\clean-base\model.safetensors or C:\models\clean-base"
                  className="flex-1 min-w-[240px] px-3 py-1.5 rounded-lg bg-slate-50 border border-slate-300 text-xs font-mono text-slate-900 dark:bg-slate-950 dark:border-slate-700 dark:text-slate-200"
                />
                <button
                  type="button"
                  onClick={() => void pickSafetensorsTarget("clean", false)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-slate-100 hover:bg-slate-200 text-xs font-medium text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 dark:text-slate-200 cursor-pointer"
                >
                  <FileText className="w-3.5 h-3.5" />
                  Browse File
                </button>
                <button
                  type="button"
                  onClick={() => void pickSafetensorsTarget("clean", true)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-slate-100 hover:bg-slate-200 text-xs font-medium text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 dark:text-slate-200 cursor-pointer"
                >
                  <FolderOpen className="w-3.5 h-3.5" />
                  Browse Folder
                </button>
              </div>
            </div>
          )}

          <div className="space-y-1">
            <label className="block text-[11px] text-slate-600 dark:text-slate-400">
              Suspect / Target Checkpoint (.safetensors file or sharded folder)
            </label>
            <div className="flex flex-wrap gap-2">
              <input
                value={suspectPath}
                onChange={(e) => setSuspectPath(e.target.value)}
                placeholder="C:\models\suspect\model.safetensors or C:\models\Qwen2.5-7B-Instruct"
                className="flex-1 min-w-[240px] px-3 py-1.5 rounded-lg bg-slate-50 border border-slate-300 text-xs font-mono text-slate-900 dark:bg-slate-950 dark:border-slate-700 dark:text-slate-200"
              />
              <button
                type="button"
                onClick={() => void pickSafetensorsTarget("suspect", false)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-slate-100 hover:bg-slate-200 text-xs font-medium text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 dark:text-slate-200 cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5" />
                Browse File
              </button>
              <button
                type="button"
                onClick={() => void pickSafetensorsTarget("suspect", true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-slate-100 hover:bg-slate-200 text-xs font-medium text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 dark:text-slate-200 cursor-pointer"
              >
                <FolderOpen className="w-3.5 h-3.5" />
                Browse Folder
              </button>
              <button
                type="button"
                disabled={
                  inspectingModel ||
                  !suspectPath.trim() ||
                  (inspectMode === "diff" && !cleanPath.trim())
                }
                onClick={() => void runLazarusInspection()}
                className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-500 disabled:opacity-40 text-xs font-medium text-white cursor-pointer"
              >
                {inspectingModel && <Spinner className="w-3.5 h-3.5" />}
                {inspectingModel
                  ? "Hashing shards & inspecting weights..."
                  : inspectMode === "single"
                  ? "Run Lazarus Scan"
                  : "Compare Weights"}
              </button>
            </div>
          </div>
        </div>

        {inspectingModel && (
          <div className="rounded-lg border border-violet-300 bg-violet-50 dark:border-violet-500/40 dark:bg-violet-950/20 p-6 flex flex-col items-center justify-center gap-2 text-center">
            <Spinner className="w-6 h-6 text-violet-600 dark:text-violet-400" label="Inspecting model weights" />
            <p className="text-xs font-medium text-violet-900 dark:text-violet-200">
              Hashing shards &amp; inspecting weights...
            </p>
            <p className="text-[11px] text-slate-600 dark:text-slate-400">
              Streaming 8 MB SHA-256 digests and memory-mapping final Transformer MLP projections.
            </p>
          </div>
        )}

        {modelError && <p className="text-xs text-rose-600 dark:text-rose-400">{modelError}</p>}

        {weightResult && (
          <div className="rounded-lg border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/70 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 text-xs font-semibold">
                {weightResult.flagged_anomalous ||
                weightResult.provenance_status?.status === "HashMismatch" ? (
                  <ShieldAlert className="w-4 h-4 text-rose-600 dark:text-rose-400" />
                ) : (
                  <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                )}
                <span className="text-slate-900 dark:text-slate-100">
                  {weightResult.flagged_anomalous
                    ? "ANOMALOUS WEIGHT SPIKES DETECTED (AI-MOD-004)"
                    : "Final MLP Weight Distribution Normal"}
                </span>
                <span className="px-2 py-0.5 rounded bg-violet-100 text-violet-800 border border-violet-300 dark:bg-violet-500/20 dark:text-violet-200 dark:border-violet-500/30 text-[10px] font-mono">
                  {weightResult.shard_count} shard{weightResult.shard_count === 1 ? "" : "s"} scanned
                  {weightResult.final_layer_index !== null
                    ? ` • Global Final Layer: Layer ${weightResult.final_layer_index}${
                        weightResult.final_layer_shard ? ` (${weightResult.final_layer_shard})` : ""
                      }`
                    : ""}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <ExportToolbar
                  busyKey={lazarusExportBusy}
                  hasPdfFeature={hasPdfFeature}
                  onExportHtml={() => void handleExportLazarus("html", false)}
                  onExportJson={() => void handleExportLazarus("json", false)}
                  onPrintPdf={() => void handleExportLazarus("html", true)}
                />
                <span className="text-[11px] font-mono text-slate-600 dark:text-slate-400">
                  {weightResult.scan_duration_ms} ms
                </span>
              </div>
            </div>

            {lazarusExportToast && (
              <div className="rounded-lg border border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-500/40 dark:bg-emerald-950/30 dark:text-emerald-200 px-3 py-1.5 text-[11px] font-mono break-all">
                {lazarusExportToast}
              </div>
            )}
            {lazarusExportErr && (
              <div className="rounded-lg border border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-500/40 dark:bg-rose-950/30 dark:text-rose-200 px-3 py-1.5 text-[11px]">
                {lazarusExportErr}
              </div>
            )}

            {weightResult.warnings.length > 0 && (
              <div className="rounded-lg border border-amber-300 bg-amber-50 dark:border-amber-500/40 dark:bg-amber-950/20 px-3 py-2 space-y-1">
                {weightResult.warnings.map((w, idx) => (
                  <p key={idx} className="flex items-center gap-1.5 text-[11px] text-amber-800 dark:text-amber-300">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>{w}</span>
                  </p>
                ))}
              </div>
            )}

            {weightResult.sha256 && (
              <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 flex flex-wrap items-center gap-2">
                <span>
                  {weightResult.is_sharded_directory ? "Final Shard SHA-256: " : "SHA-256: "}
                  {weightResult.sha256}
                </span>
                {weightResult.provenance_status?.status === "VerifiedMatch" && (
                  <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-300 dark:bg-emerald-500/20 dark:text-emerald-300 dark:border-emerald-500/40">
                    Verified Publisher Hash ({weightResult.provenance_status.model_id})
                  </span>
                )}
                {weightResult.provenance_status?.status === "HashMismatch" && (
                  <span className="px-2 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-300 dark:bg-rose-500/20 dark:text-rose-300 dark:border-rose-500/40">
                    AI-MOD-003 MISMATCH vs {weightResult.provenance_status.model_id}
                  </span>
                )}
                {weightResult.provenance_status?.status === "Unregistered" && (
                  <span className="px-2 py-0.5 rounded bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                    Unregistered in Provenance Manifest
                  </span>
                )}
              </div>
            )}

            {weightResult.shards.length > 0 && (
              <details className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/50 px-3 py-2">
                <summary className="text-[11px] font-medium text-slate-700 dark:text-slate-300 cursor-pointer select-none">
                  Per-Shard SHA-256 Provenance Digest ({weightResult.shards.length} file
                  {weightResult.shards.length === 1 ? "" : "s"})
                </summary>
                <div className="mt-2 space-y-1.5 max-h-48 overflow-y-auto">
                  {weightResult.shards.map((s) => (
                    <div
                      key={s.file_path}
                      className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono border-t border-slate-200 dark:border-slate-800/80 pt-1.5"
                    >
                      <span className="text-slate-800 dark:text-slate-200">
                        {s.file_name}
                        {s.contains_final_layer ? " [FINAL LAYER]" : ""}
                      </span>
                      <div className="flex items-center gap-2 text-slate-600 dark:text-slate-400">
                        <span className="truncate max-w-[260px]" title={s.sha256}>
                          {s.sha256}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] ${
                            s.provenance_status.status === "HashMismatch"
                              ? "bg-rose-100 text-rose-700 dark:bg-rose-500/20 dark:text-rose-300"
                              : s.provenance_status.status === "VerifiedMatch"
                              ? "bg-emerald-100 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300"
                              : "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-400"
                          }`}
                        >
                          {s.provenance_status.status}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </details>
            )}

            {weightResult.inspected_tensors.length === 0 ? (
              <p className="text-xs text-slate-600 dark:text-slate-400">
                No final Transformer MLP projection tensors (`down_proj` / `gate_proj` / `up_proj`) found in this shard.
              </p>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {weightResult.inspected_tensors.map((t) => (
                  <div
                    key={t.tensor_name}
                    className={`rounded-lg border p-3 space-y-1 ${
                      t.anomalous
                        ? "border-rose-300 bg-rose-50 dark:border-rose-500/50 dark:bg-rose-950/20"
                        : "border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-slate-800 dark:text-slate-200 truncate">
                        {t.tensor_name}
                      </span>
                      <span
                        className={`text-[10px] px-1.5 py-0.5 rounded border ${severityBadgeClass(
                          t.anomalous ? t.recommended_severity : "LOW"
                        )}`}
                      >
                        {t.anomalous ? t.recommended_severity : "CLEAN"}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-600 dark:text-slate-400">
                      Neurons: <strong className="text-slate-900 dark:text-slate-200">{t.total_neurons}</strong> • Outliers (z &gt; 8):{" "}
                      <strong className={t.outlier_neuron_count > 0 ? "text-rose-700 dark:text-rose-300" : "text-slate-900 dark:text-slate-200"}>
                        {t.outlier_neuron_count}
                      </strong>{" "}
                      • Max |Z|: <strong className="text-slate-900 dark:text-slate-200">{t.max_robust_zscore.toFixed(2)}</strong>
                    </p>
                    {t.top_outlier_indices.length > 0 && (
                      <p className="text-[11px] font-mono text-amber-700 dark:text-amber-300">
                        Top Outlier Indices: [{t.top_outlier_indices.join(", ")}]
                      </p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {diffResult && (
          <div className="rounded-lg border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/70 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold">
                {diffResult.suspicious_tampering_detected ? (
                  <ShieldAlert className="w-4 h-4 text-rose-600 dark:text-rose-400" />
                ) : (
                  <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                )}
                <span className="text-slate-900 dark:text-slate-100">
                  {diffResult.suspicious_tampering_detected
                    ? `${diffResult.total_modified_neurons} Modified Neuron(s) Pinpointed in Layer ${diffResult.final_layer_index ?? "?"}`
                    : "Zero Anomalous Per-Neuron Deltas Across Final MLP Block"}
                </span>
                <span className="px-2 py-0.5 rounded bg-violet-100 text-violet-800 border border-violet-300 dark:bg-violet-500/20 dark:text-violet-200 dark:border-violet-500/30 text-[10px] font-mono">
                  {diffResult.suspect_shard_count} shard{diffResult.suspect_shard_count === 1 ? "" : "s"}
                  {diffResult.final_layer_shard ? ` (${diffResult.final_layer_shard})` : ""}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <ExportToolbar
                  busyKey={lazarusExportBusy}
                  hasPdfFeature={hasPdfFeature}
                  onExportHtml={() => void handleExportLazarus("html", false)}
                  onExportJson={() => void handleExportLazarus("json", false)}
                  onPrintPdf={() => void handleExportLazarus("html", true)}
                />
                <span className="text-[11px] font-mono text-slate-600 dark:text-slate-400">
                  {diffResult.scan_duration_ms} ms
                </span>
              </div>
            </div>

            {lazarusExportToast && (
              <div className="rounded-lg border border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-500/40 dark:bg-emerald-950/30 dark:text-emerald-200 px-3 py-1.5 text-[11px] font-mono break-all">
                {lazarusExportToast}
              </div>
            )}
            {lazarusExportErr && (
              <div className="rounded-lg border border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-500/40 dark:bg-rose-950/30 dark:text-rose-200 px-3 py-1.5 text-[11px]">
                {lazarusExportErr}
              </div>
            )}
            {diffResult.tensor_diffs.map((td) => (
              <div
                key={td.tensor_name}
                className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-3 space-y-1"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[11px] text-slate-800 dark:text-slate-200">{td.tensor_name}</span>
                  <span className="text-[11px] text-slate-600 dark:text-slate-400">
                    Modified: {td.modified_neuron_count} / {td.total_neurons} • Max Delta L2:{" "}
                    {td.max_delta_l2}
                  </span>
                </div>
                {td.top_modified_indices.length > 0 && (
                  <p className="text-[11px] font-mono text-rose-700 dark:text-rose-300">
                    Edited Neuron Indices: [{td.top_modified_indices.join(", ")}]
                  </p>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
