import { Background, Controls, MiniMap, ReactFlow } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { GitBranch, ShieldCheck } from "lucide-react";
import type { AttackPathRecord, FindingRecord } from "../../types/audit";
import { buildAttackPathFlow, severityBadgeClass } from "../../utils/auditMetrics";
import { useTheme } from "../../context/ThemeContext";

interface Props {
  attackPaths: AttackPathRecord[];
  findings: FindingRecord[];
}

export function AttackPathGraph({ attackPaths, findings }: Props) {
  const { theme } = useTheme();
  const { nodes, edges } = buildAttackPathFlow(attackPaths, findings, theme);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <GitBranch className="w-4 h-4 text-rose-600 dark:text-rose-400" />
            Toxic Attack-Path Visualizer
          </h2>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Interactive graph chaining entry points, agentic tool pivots, and high-impact risks.
          </p>
        </div>
        <span className="text-xs text-slate-600 dark:text-slate-400">
          {attackPaths.length} correlated path(s)
        </span>
      </div>

      {attackPaths.length === 0 ? (
        <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-10 text-center space-y-2 shadow-xs dark:shadow-none">
          <ShieldCheck className="w-10 h-10 text-emerald-600 dark:text-emerald-400 mx-auto" />
          <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
            No Toxic Attack Paths Detected
          </p>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Neither AP-001 (Exposed LLM + MCP Shell), AP-002 (Lethal Trifecta), nor AP-003 (Sleeper Agent RCE) triggered in this scan.
          </p>
        </div>
      ) : (
        <>
          <div className="h-[420px] rounded-xl border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950 overflow-hidden">
            <ReactFlow nodes={nodes} edges={edges} fitView colorMode={theme}>
              <Background />
              <Controls />
              <MiniMap />
            </ReactFlow>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {attackPaths.map((ap) => (
              <div
                key={ap.path_id}
                className="rounded-xl border border-rose-200 bg-rose-50/70 dark:border-rose-500/30 dark:bg-rose-950/15 p-4 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-rose-900 dark:text-rose-200">
                    {ap.title}
                  </h3>
                  <span
                    className={`text-[11px] px-2 py-0.5 rounded border ${severityBadgeClass(
                      ap.combined_severity
                    )}`}
                  >
                    {ap.combined_severity}
                  </span>
                </div>
                <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                  {ap.narrative}
                </p>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
