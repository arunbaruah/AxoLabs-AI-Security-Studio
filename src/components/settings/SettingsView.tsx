import { useEffect, useState } from "react";
import { Archive, Cpu, KeyRound, RotateCcw, Shield, Play, Square } from "lucide-react";
import type { ByokProvider, QuarantineManifest, SidecarStatus } from "../../types/audit";
import {
  StrongholdKeyVault,
  invokeEnsureVaultReady,
  invokeGetSidecarStatus,
  invokeListQuarantinedFiles,
  invokeRedactPreview,
  invokeRestoreQuarantinedFile,
  invokeStartLocalSidecar,
  invokeStopLocalSidecar,
} from "../../hooks/useTauri";

export function SettingsView() {
  const [sidecar, setSidecar] = useState<SidecarStatus | null>(null);
  const [binaryPath, setBinaryPath] = useState("src-tauri/binaries/llama-server");
  const [modelPath, setModelPath] = useState("models/qwen2.5-3b-instruct-q4_k_m.gguf");
  const [useGpu, setUseGpu] = useState(true);
  const [sidecarMsg, setSidecarMsg] = useState<string | null>(null);

  // Stronghold BYOK Vault
  const [vaultPassphrase, setVaultPassphrase] = useState("");
  const [vaultUnlocked, setVaultUnlocked] = useState(false);
  const [vault] = useState(() => new StrongholdKeyVault());
  const [provider, setProvider] = useState<ByokProvider>("gemini");
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [vaultMsg, setVaultMsg] = useState<string | null>(null);

  // Redactor live test
  const [redactInput, setRedactInput] = useState(
    "User test on LAN 192.168.1.25 with sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6 and 127.0.0.1"
  );
  const [redactOut, setRedactOut] = useState("");

  // Quarantine Vault
  const [quarantined, setQuarantined] = useState<QuarantineManifest[]>([]);
  const [quarantineMsg, setQuarantineMsg] = useState<string | null>(null);

  useEffect(() => {
    invokeEnsureVaultReady().catch(() => {});
    invokeGetSidecarStatus()
      .then(setSidecar)
      .catch(() => {});
    invokeListQuarantinedFiles()
      .then(setQuarantined)
      .catch(() => {});
  }, []);

  const handleRestoreQuarantined = async (item: QuarantineManifest) => {
    setQuarantineMsg(null);
    try {
      const restored = await invokeRestoreQuarantinedFile(item.quarantine_id);
      setQuarantineMsg(`Restored ${restored.file_name} to ${restored.original_path}`);
      const list = await invokeListQuarantinedFiles();
      setQuarantined(list);
    } catch (err) {
      setQuarantineMsg(`Restore error: ${String(err)}`);
    }
  };

  const handleStartSidecar = async () => {
    setSidecarMsg(null);
    try {
      const s = await invokeStartLocalSidecar(binaryPath, modelPath, useGpu);
      setSidecar(s);
      setSidecarMsg(`Sidecar running at http://${s.host}:${s.port ?? "?"}`);
    } catch (err) {
      setSidecarMsg(String(err));
    }
  };

  const handleStopSidecar = async () => {
    const s = await invokeStopLocalSidecar();
    setSidecar(s);
    setSidecarMsg("Sidecar stopped.");
  };

  const handleUnlockVault = async () => {
    setVaultMsg(null);
    try {
      await vault.open(vaultPassphrase);
      setVaultUnlocked(true);
      setVaultMsg("Stronghold vault unlocked.");
    } catch (err) {
      setVaultMsg(`Unlock error: ${String(err)}`);
    }
  };

  const handleSaveKey = async () => {
    if (!apiKeyInput.trim()) return;
    try {
      await vault.setApiKey(provider, apiKeyInput.trim());
      setApiKeyInput("");
      setVaultMsg(`Stored encrypted ${provider} key in Stronghold vault.`);
    } catch (err) {
      setVaultMsg(String(err));
    }
  };

  const handleTestRedact = async () => {
    try {
      const res = await invokeRedactPreview(redactInput);
      setRedactOut(res);
    } catch (err) {
      setRedactOut(String(err));
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {/* Local llama-server Sidecar Manager */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-emerald-400" />
            Local LLM Sidecar (127.0.0.1 Only)
          </h3>
          <span className="text-xs px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-slate-300">
            {sidecar?.running ? `RUNNING :${sidecar.port}` : "STOPPED"}
          </span>
        </div>
        <p className="text-xs text-slate-400">
          Backend: {sidecar?.backend ?? "Vulkan / Metal (CPU fallback)"} • Strictly bound to
          127.0.0.1.
        </p>
        <div className="space-y-2 text-xs">
          <input
            value={binaryPath}
            onChange={(e) => setBinaryPath(e.target.value)}
            placeholder="Path to llama-server binary"
            className="w-full p-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-200 font-mono"
          />
          <input
            value={modelPath}
            onChange={(e) => setModelPath(e.target.value)}
            placeholder="Path to local GGUF model"
            className="w-full p-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-200 font-mono"
          />
          <label className="inline-flex items-center gap-2 text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={useGpu}
              onChange={(e) => setUseGpu(e.target.checked)}
              className="accent-emerald-500"
            />
            Enable GPU Acceleration (Vulkan / Metal)
          </label>
        </div>
        <div className="flex gap-2">
          <button
            onClick={handleStartSidecar}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            Start Sidecar
          </button>
          <button
            onClick={handleStopSidecar}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer"
          >
            <Square className="w-3.5 h-3.5" />
            Stop
          </button>
        </div>
        {sidecarMsg && <p className="text-xs text-slate-300 font-mono">{sidecarMsg}</p>}
      </section>

      {/* Stronghold BYOK Vault */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
        <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-violet-400" />
          Stronghold BYOK Key Vault (Argon2 Encrypted)
        </h3>
        <p className="text-xs text-slate-400">
          Optional cloud keys for executive briefs. Outbound payloads are gated by the 4-stage
          Zero-Leak Redactor.
        </p>
        <div className="flex gap-2">
          <input
            type="password"
            value={vaultPassphrase}
            onChange={(e) => setVaultPassphrase(e.target.value)}
            placeholder="Vault passphrase"
            className="flex-1 p-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
          />
          <button
            onClick={handleUnlockVault}
            className="px-3 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-500 text-xs font-medium text-white cursor-pointer"
          >
            {vaultUnlocked ? "Unlocked" : "Unlock Vault"}
          </button>
        </div>
        <div className="flex gap-2">
          <select
            value={provider}
            onChange={(e) => setProvider(e.target.value as ByokProvider)}
            className="p-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
          >
            <option value="gemini">Google Gemini</option>
            <option value="openai">OpenAI</option>
            <option value="anthropic">Anthropic</option>
          </select>
          <input
            type="password"
            value={apiKeyInput}
            onChange={(e) => setApiKeyInput(e.target.value)}
            placeholder="Paste API key..."
            className="flex-1 p-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
          />
          <button
            disabled={!vaultUnlocked}
            onClick={handleSaveKey}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs text-slate-200 cursor-pointer"
          >
            Save
          </button>
        </div>
        {vaultMsg && <p className="text-xs text-emerald-300">{vaultMsg}</p>}
      </section>

      {/* 4-Stage Redaction Sandbox Tester */}
      <section className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Shield className="w-4 h-4 text-sky-400" />
            4-Stage Redaction Pipeline Live Verification
          </h3>
          <button
            onClick={handleTestRedact}
            className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs font-medium text-white cursor-pointer"
          >
            Test Redactor
          </button>
        </div>
        <textarea
          rows={2}
          value={redactInput}
          onChange={(e) => setRedactInput(e.target.value)}
          className="w-full p-2.5 rounded-lg bg-slate-950 border border-slate-700 font-mono text-xs text-slate-200"
        />
        {redactOut && (
          <pre className="p-2.5 rounded-lg bg-slate-950 border border-emerald-500/30 font-mono text-xs text-emerald-300 whitespace-pre-wrap">
            {redactOut}
          </pre>
        )}
      </section>

      {/* Safe File Quarantine Vault */}
      <section className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Archive className="w-4 h-4 text-rose-400" />
            Safe Quarantine Vault (~/.axolabs/quarantine/)
          </h3>
          <span className="text-xs text-slate-400">
            {quarantined.length} quarantined artifact(s)
          </span>
        </div>
        {quarantineMsg && <p className="text-xs text-emerald-300">{quarantineMsg}</p>}
        {quarantined.length === 0 ? (
          <p className="text-xs text-slate-400">
            No files are currently quarantined. Malicious Pickle/PyTorch files moved via{" "}
            <strong>Quarantine File</strong> can be restored here anytime.
          </p>
        ) : (
          <div className="space-y-2">
            {quarantined.map((q) => (
              <div
                key={q.quarantine_id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="font-semibold text-slate-200">{q.file_name}</div>
                  <div className="font-mono text-[11px] text-slate-400 truncate">
                    Original: {q.original_path}
                  </div>
                  <div className="font-mono text-[10px] text-slate-500">
                    SHA-256: {q.sha256} • {q.size_bytes} bytes
                  </div>
                </div>
                <button
                  onClick={() => void handleRestoreQuarantined(q)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 cursor-pointer shrink-0"
                >
                  <RotateCcw className="w-3.5 h-3.5 text-emerald-400" />
                  Restore File
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
