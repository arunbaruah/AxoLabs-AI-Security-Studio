import { useEffect, useState } from "react";
import { GitCompare, PlusCircle, CheckCircle2, MinusCircle } from "lucide-react";
import type { DriftDiff, FindingRecord, ScanRecord } from "../../types/audit";
import { invokeGetScanDiff } from "../../hooks/useTauri";
import { severityBadgeClass } from "../../utils/auditMetrics";
import { Spinner } from "../common/Spinner";

interface Props {
  scans: ScanRecord[];
}

export function DriftView({ scans }: Props) {
  const [baselineId, setBaselineId] = useState<string>("");
  const [currentId, setCurrentId] = useState<string>("");
  const [diff, setDiff] = useState<DriftDiff | null>(null);
  const [comparing, setComparing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (scans.length >= 2) {
      setCurrentId((prev) => prev || scans[0].scan_id);
      setBaselineId((prev) => prev || scans[1].scan_id);
    } else if (scans.length === 1) {
      setCurrentId(scans[0].scan_id);
      setBaselineId(scans[0].scan_id);
    }
  }, [scans]);

  const handleCompare = async () => {
    if (!baselineId || !currentId) return;
    setComparing(true);
    setError(null);
    try {
      const d = await invokeGetScanDiff(baselineId, currentId);
      setDiff(d);
    } catch (err) {
      setError(String(err));
    } finally {
      setComparing(false);
    }
  };

  const renderBucket = (
    title: string,
    items: FindingRecord[],
    icon: React.ReactNode,
    borderCls: string
  ) => (
    <div
      className={`rounded-xl border ${borderCls} bg-white dark:bg-slate-900/60 p-4 space-y-3 shadow-xs dark:shadow-none`}
    >
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-200">
          {icon}
          {title}
        </div>
        <span className="text-xs font-mono text-slate-600 dark:text-slate-400">{items.length}</span>
      </div>
      <div className="space-y-2 max-h-96 overflow-y-auto">
        {items.length === 0 ? (
          <p className="text-xs text-slate-500">None in this category.</p>
        ) : (
          items.map((f) => (
            <div
              key={f.finding_id}
              className="rounded-lg border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/70 p-2.5 space-y-1"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] text-slate-600 dark:text-slate-400">
                  {f.rule_id}
                </span>
                <span
                  className={`text-[10px] px-1.5 py-0.5 rounded border ${severityBadgeClass(
                    f.severity
                  )}`}
                >
                  {f.severity}
                </span>
              </div>
              <p className="text-xs text-slate-800 dark:text-slate-200">{f.title}</p>
            </div>
          ))
        )}
      </div>
    </div>
  );

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-4 flex flex-wrap items-end gap-3 shadow-xs dark:shadow-none">
        <div className="flex-1 min-w-[200px]">
          <label className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
            Baseline Scan
          </label>
          <select
            value={baselineId}
            onChange={(e) => setBaselineId(e.target.value)}
            className="w-full p-2 rounded-lg bg-slate-50 border border-slate-300 text-xs text-slate-900 dark:bg-slate-950 dark:border-slate-700 dark:text-slate-100"
          >
            {scans.map((s) => (
              <option key={s.scan_id} value={s.scan_id}>
                {new Date(s.started_at * 1000).toLocaleString()} • Score{" "}
                {s.overall_score ?? "—"}
              </option>
            ))}
          </select>
        </div>
        <div className="flex-1 min-w-[200px]">
          <label className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
            Current Scan
          </label>
          <select
            value={currentId}
            onChange={(e) => setCurrentId(e.target.value)}
            className="w-full p-2 rounded-lg bg-slate-50 border border-slate-300 text-xs text-slate-900 dark:bg-slate-950 dark:border-slate-700 dark:text-slate-100"
          >
            {scans.map((s) => (
              <option key={s.scan_id} value={s.scan_id}>
                {new Date(s.started_at * 1000).toLocaleString()} • Score{" "}
                {s.overall_score ?? "—"}
              </option>
            ))}
          </select>
        </div>
        <button
          onClick={handleCompare}
          disabled={scans.length === 0 || comparing}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-xs font-medium text-white cursor-pointer"
        >
          {comparing ? <Spinner className="w-4 h-4" /> : <GitCompare className="w-4 h-4" />}
          {comparing ? "Comparing..." : "Compare Scans"}
        </button>
      </div>

      {error && <p className="text-xs text-rose-600 dark:text-rose-400">{error}</p>}

      {diff ? (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {renderBucket(
            "New Findings",
            diff.new_findings,
            <PlusCircle className="w-4 h-4 text-rose-600 dark:text-rose-400" />,
            "border-rose-300 dark:border-rose-500/30"
          )}
          {renderBucket(
            "Resolved Findings",
            diff.resolved_findings,
            <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />,
            "border-emerald-300 dark:border-emerald-500/30"
          )}
          {renderBucket(
            "Persisting Findings",
            diff.persisting_findings,
            <MinusCircle className="w-4 h-4 text-amber-600 dark:text-amber-400" />,
            "border-slate-200 dark:border-slate-800"
          )}
        </div>
      ) : (
        <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/40 p-10 text-center text-xs text-slate-600 dark:text-slate-400 shadow-xs dark:shadow-none">
          Select two scans above and click Compare Scans to inspect configuration and CVE drift.
        </div>
      )}
    </div>
  );
}
