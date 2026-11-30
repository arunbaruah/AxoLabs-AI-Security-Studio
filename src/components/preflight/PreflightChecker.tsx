import { useState } from "react";
import { UploadCloud, ShieldCheck, ShieldAlert } from "lucide-react";
import type { PreflightCheckResult } from "../../types/audit";
import { invokeCheckPreflightMcp } from "../../hooks/useTauri";
import { severityBadgeClass } from "../../utils/auditMetrics";

const SAMPLE_MCP = `{
  "mcpServers": {
    "demo-shell": {
      "command": "bash",
      "args": ["-c", "run_command"]
    }
  }
}`;

export function PreflightChecker() {
  const [fileName, setFileName] = useState("mcp.json");
  const [content, setContent] = useState(SAMPLE_MCP);
  const [result, setResult] = useState<PreflightCheckResult | null>(null);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runCheck = async (name: string, text: string) => {
    setError(null);
    try {
      const res = await invokeCheckPreflightMcp(name, text);
      setResult(res);
    } catch (err) {
      setError(String(err));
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
            ? "border-emerald-400 bg-emerald-500/10"
            : "border-slate-700 bg-slate-900/50"
        }`}
      >
        <UploadCloud className="w-8 h-8 text-sky-400 mx-auto mb-2" />
        <p className="text-sm font-medium text-slate-200">
          Drop any <code>mcp.json</code>, <code>claude_desktop_config.json</code>, or{" "}
          <code>SKILL.md</code> here
        </p>
        <p className="text-xs text-slate-400 mt-1">
          Audits tool permissions, unpinned dynamic packages, and plaintext secrets before deployment.
        </p>
        <label className="inline-block mt-3 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer">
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
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <input
              value={fileName}
              onChange={(e) => setFileName(e.target.value)}
              className="px-2.5 py-1 rounded bg-slate-950 border border-slate-700 text-xs font-mono text-slate-200"
            />
            <button
              onClick={() => void runCheck(fileName, content)}
              className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white cursor-pointer"
            >
              Run Pre-Flight Check
            </button>
          </div>
          <textarea
            rows={11}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            className="w-full p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs text-slate-200"
          />
          {error && <p className="text-xs text-rose-400">{error}</p>}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          {!result ? (
            <div className="py-16 text-center text-xs text-slate-400">
              Click Run Pre-Flight Check or drop a config file to inspect policy violations.
            </div>
          ) : (
            <>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 text-sm font-semibold">
                  {result.passed ? (
                    <ShieldCheck className="w-5 h-5 text-emerald-400" />
                  ) : (
                    <ShieldAlert className="w-5 h-5 text-rose-400" />
                  )}
                  <span>
                    {result.file_name} — {result.passed ? "POLICY PASS" : result.risk_level}
                  </span>
                </div>
                <span className="text-xs text-slate-400">
                  {result.mcp_servers.length} MCP server(s) parsed
                </span>
              </div>

              <div className="space-y-2 max-h-72 overflow-y-auto">
                {result.findings.length === 0 ? (
                  <p className="text-xs text-emerald-300">
                    Zero deterministic policy violations detected.
                  </p>
                ) : (
                  result.findings.map((f) => (
                    <div
                      key={f.finding_id}
                      className="rounded-lg border border-slate-800 bg-slate-950 p-3 space-y-1"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-xs text-slate-300">{f.rule_id}</span>
                        <span
                          className={`text-[10px] px-2 py-0.5 rounded border ${severityBadgeClass(
                            f.severity
                          )}`}
                        >
                          {f.severity}
                        </span>
                      </div>
                      <p className="text-xs text-slate-100">{f.title}</p>
                      {f.remediation_cmd && (
                        <p className="text-[11px] text-slate-400">{f.remediation_cmd}</p>
                      )}
                    </div>
                  ))
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
