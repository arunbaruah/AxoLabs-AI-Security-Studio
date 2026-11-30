import { useEffect, useState } from "react";
import { Shield, Database, Lock, CheckCircle2, AlertTriangle } from "lucide-react";
import { invokeHealthCheck } from "./hooks/useTauri";
import type { HealthCheckResponse } from "./types/audit";

export function App() {
  const [health, setHealth] = useState<HealthCheckResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    invokeHealthCheck()
      .then(setHealth)
      .catch((err) => {
        setError(typeof err === "string" ? err : JSON.stringify(err));
      });
  }, []);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6">
      <header className="max-w-6xl mx-auto flex items-center justify-between border-b border-slate-800 pb-4 mb-6">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30">
            <Shield className="w-6 h-6 text-emerald-400" />
          </div>
          <div>
            <h1 className="text-xl font-semibold tracking-tight">AegisAI Security Auditor</h1>
            <p className="text-xs text-slate-400">
              Local-First AI & Agentic Security Platform
            </p>
          </div>
        </div>
        <span className="px-2.5 py-1 text-xs font-medium rounded-full bg-slate-900 border border-slate-700 text-slate-300">
          {health ? `v${health.app_version} • ${health.host_os}` : "Connecting IPC..."}
        </span>
      </header>

      <main className="max-w-6xl mx-auto grid grid-cols-1 md:grid-cols-3 gap-4">
        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex items-center gap-2 text-sm font-medium text-slate-300 mb-2">
            {health ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            ) : (
              <AlertTriangle className="w-4 h-4 text-amber-400" />
            )}
            Tauri IPC Boundary
          </div>
          <p className="text-xs text-slate-400">
            {health
              ? `IPC healthy (unprivileged=${String(!health.privileged)})`
              : error
                ? `Browser preview mode (${error})`
                : "Checking backend health..."}
          </p>
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex items-center gap-2 text-sm font-medium text-slate-300 mb-2">
            <Database className="w-4 h-4 text-sky-400" />
            SQLite WAL Persistence
          </div>
          <p className="text-xs text-slate-400">
            {health
              ? `audit=${health.db_status.audit_wal_mode}, intel=${health.db_status.threat_wal_mode}, CVEs=${health.db_status.cve_record_count}`
              : "Awaiting Tauri runtime"}
          </p>
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex items-center gap-2 text-sm font-medium text-slate-300 mb-2">
            <Lock className="w-4 h-4 text-violet-400" />
            Stronghold BYOK Vault
          </div>
          <p className="text-xs text-slate-400">
            Argon2 encrypted local vault ready for optional Gemini, OpenAI, and Anthropic keys.
          </p>
        </section>
      </main>
    </div>
  );
}

export default App;
