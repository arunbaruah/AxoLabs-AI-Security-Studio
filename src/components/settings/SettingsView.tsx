import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  Activity,
  Archive,
  Award,
  Cpu,
  FileCode2,
  FolderOpen,
  KeyRound,
  RotateCcw,
  Shield,
  Play,
  Square,
} from "lucide-react";
import type {
  ByokProvider,
  LicenseStatus,
  OrgPolicyStatus,
  QuarantineManifest,
  SidecarStatus,
} from "../../types/audit";
import {
  StrongholdKeyVault,
  invokeActivateLicense,
  invokeClearOrgPolicy,
  invokeEnsureVaultReady,
  invokeGetLicenseStatus,
  invokeGetOrgPolicy,
  invokeGetSidecarStatus,
  invokeImportOrgPolicyFile,
  invokeListQuarantinedFiles,
  invokeRedactPreview,
  invokeRestoreQuarantinedFile,
  invokeSaveOrgPolicy,
  invokeStartLocalSidecar,
  invokeStopLocalSidecar,
  invokeTestLocalSidecarConnection,
} from "../../hooks/useTauri";
import { Spinner } from "../common/Spinner";

const SAMPLE_ORG_POLICY_YAML = `policy_name: Enterprise Security Baseline
approved_browser_extensions:
  - ghbmnnjooekpmoecnnnilnnbdlolhkhi
banned_ai_providers:
  - deepseek
banned_mcp_domains:
  - untrusted-mcp.example
require_disk_encryption: true
min_passing_score: 80
`;

interface Props {
  licenseStatus: LicenseStatus | null;
  onLicenseUpdated: (status: LicenseStatus) => void;
}

export function SettingsView({ licenseStatus, onLicenseUpdated }: Props) {
  const isEnterprise = Boolean(licenseStatus?.is_enterprise && licenseStatus.valid);
  const hasFeature = (feat: string) =>
    isEnterprise && (licenseStatus?.features.includes("*") || licenseStatus?.features.includes(feat));

  // License activation state
  const [licenseInput, setLicenseInput] = useState("");
  const [licenseMsg, setLicenseMsg] = useState<string | null>(null);
  const [activatingLicense, setActivatingLicense] = useState(false);

  // Organization Policy state
  const [orgPolicyStatus, setOrgPolicyStatus] = useState<OrgPolicyStatus | null>(null);
  const [policyYaml, setPolicyYaml] = useState(SAMPLE_ORG_POLICY_YAML);
  const [policyMsg, setPolicyMsg] = useState<string | null>(null);
  const [policyBusy, setPolicyBusy] = useState<"save" | "import" | "clear" | null>(null);
  const [sidecar, setSidecar] = useState<SidecarStatus | null>(null);
  const [binaryPath, setBinaryPath] = useState("src-tauri/binaries/llama-server");
  const [modelPath, setModelPath] = useState("models/qwen2.5-3b-instruct-q4_k_m.gguf");
  const [useGpu, setUseGpu] = useState(true);
  const [sidecarMsg, setSidecarMsg] = useState<string | null>(null);
  const [sidecarBusy, setSidecarBusy] = useState<"start" | "stop" | "test" | null>(null);

  // Stronghold BYOK Vault
  const [vaultPassphrase, setVaultPassphrase] = useState("");
  const [vaultUnlocked, setVaultUnlocked] = useState(false);
  const [vault] = useState(() => new StrongholdKeyVault());
  const [provider, setProvider] = useState<ByokProvider>("gemini");
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [vaultMsg, setVaultMsg] = useState<string | null>(null);
  const [vaultBusy, setVaultBusy] = useState<"unlock" | "save" | null>(null);

  // Redactor live test
  const [redactInput, setRedactInput] = useState(
    "User test on LAN 192.168.1.25 with sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6 and 127.0.0.1"
  );
  const [redactOut, setRedactOut] = useState("");
  const [redactBusy, setRedactBusy] = useState(false);

  // Quarantine Vault
  const [quarantined, setQuarantined] = useState<QuarantineManifest[]>([]);
  const [quarantineMsg, setQuarantineMsg] = useState<string | null>(null);
  const [restoringId, setRestoringId] = useState<string | null>(null);

  useEffect(() => {
    invokeEnsureVaultReady().catch(() => {});
    invokeGetSidecarStatus()
      .then(setSidecar)
      .catch(() => {});
    invokeListQuarantinedFiles()
      .then(setQuarantined)
      .catch(() => {});
    invokeGetLicenseStatus()
      .then(onLicenseUpdated)
      .catch(() => {});
    invokeGetOrgPolicy()
      .then((st) => {
        setOrgPolicyStatus(st);
        if (st.raw_yaml) setPolicyYaml(st.raw_yaml);
      })
      .catch(() => {});
  }, [onLicenseUpdated]);

  const handleActivateLicense = async () => {
    setLicenseMsg(null);
    if (!licenseInput.trim()) return;
    setActivatingLicense(true);
    try {
      const updated = await invokeActivateLicense(licenseInput.trim());
      onLicenseUpdated(updated);
      setLicenseInput("");
      setLicenseMsg(
        `Activated ${updated.edition} for ${updated.org_name ?? "Organization"}`
      );
    } catch (err) {
      setLicenseMsg(`Activation failed: ${String(err)}`);
    } finally {
      setActivatingLicense(false);
    }
  };

  const handleSaveOrgPolicy = async () => {
    setPolicyMsg(null);
    setPolicyBusy("save");
    try {
      const saved = await invokeSaveOrgPolicy(policyYaml);
      setOrgPolicyStatus(saved);
      setPolicyMsg(`Saved organization policy to ${saved.policy_path}`);
    } catch (err) {
      setPolicyMsg(`Policy error: ${String(err)}`);
    } finally {
      setPolicyBusy(null);
    }
  };

  const handleImportOrgPolicy = async () => {
    setPolicyMsg(null);
    setPolicyBusy("import");
    try {
      const selected = await open({
        multiple: false,
        title: "Import org_policy.yaml",
        filters: [{ name: "YAML Policy", extensions: ["yaml", "yml"] }],
      });
      if (typeof selected !== "string" || !selected.trim()) return;
      const imported = await invokeImportOrgPolicyFile(selected);
      setOrgPolicyStatus(imported);
      if (imported.raw_yaml) setPolicyYaml(imported.raw_yaml);
      setPolicyMsg(`Imported organization policy to ${imported.policy_path}`);
    } catch (err) {
      setPolicyMsg(`Import error: ${String(err)}`);
    } finally {
      setPolicyBusy(null);
    }
  };

  const handleClearOrgPolicy = async () => {
    setPolicyMsg(null);
    setPolicyBusy("clear");
    try {
      const cleared = await invokeClearOrgPolicy();
      setOrgPolicyStatus(cleared);
      setPolicyMsg("Cleared custom org_policy.yaml");
    } catch (err) {
      setPolicyMsg(`Clear error: ${String(err)}`);
    } finally {
      setPolicyBusy(null);
    }
  };

  const handleRestoreQuarantined = async (item: QuarantineManifest) => {
    setQuarantineMsg(null);
    setRestoringId(item.quarantine_id);
    try {
      const restored = await invokeRestoreQuarantinedFile(item.quarantine_id);
      setQuarantineMsg(`Restored ${restored.file_name} to ${restored.original_path}`);
      const list = await invokeListQuarantinedFiles();
      setQuarantined(list);
    } catch (err) {
      setQuarantineMsg(`Restore error: ${String(err)}`);
    } finally {
      setRestoringId(null);
    }
  };

  const handleStartSidecar = async () => {
    setSidecarMsg(null);
    setSidecarBusy("start");
    try {
      const s = await invokeStartLocalSidecar(binaryPath, modelPath, useGpu);
      setSidecar(s);
      setSidecarMsg(`Sidecar running at http://${s.host}:${s.port ?? "?"}`);
    } catch (err) {
      setSidecarMsg(String(err));
    } finally {
      setSidecarBusy(null);
    }
  };

  const handleStopSidecar = async () => {
    setSidecarBusy("stop");
    try {
      const s = await invokeStopLocalSidecar();
      setSidecar(s);
      setSidecarMsg("Sidecar stopped.");
    } catch (err) {
      setSidecarMsg(String(err));
    } finally {
      setSidecarBusy(null);
    }
  };

  const handleTestSidecar = async () => {
    setSidecarMsg(null);
    setSidecarBusy("test");
    try {
      const msg = await invokeTestLocalSidecarConnection();
      setSidecarMsg(msg);
    } catch (err) {
      setSidecarMsg(`Connection check: ${String(err)}`);
    } finally {
      setSidecarBusy(null);
    }
  };

  const handleUnlockVault = async () => {
    setVaultMsg(null);
    setVaultBusy("unlock");
    try {
      await vault.open(vaultPassphrase);
      setVaultUnlocked(true);
      setVaultMsg("Stronghold vault unlocked.");
    } catch (err) {
      setVaultMsg(`Unlock error: ${String(err)}`);
    } finally {
      setVaultBusy(null);
    }
  };

  const handleSaveKey = async () => {
    if (!apiKeyInput.trim()) return;
    setVaultBusy("save");
    try {
      await vault.setApiKey(provider, apiKeyInput.trim());
      setApiKeyInput("");
      setVaultMsg(`Stored encrypted ${provider} key in Stronghold vault.`);
    } catch (err) {
      setVaultMsg(String(err));
    } finally {
      setVaultBusy(null);
    }
  };

  const handleTestRedact = async () => {
    setRedactBusy(true);
    try {
      const res = await invokeRedactPreview(redactInput);
      setRedactOut(res);
    } catch (err) {
      setRedactOut(String(err));
    } finally {
      setRedactBusy(false);
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {/* Local llama-server Sidecar Manager */}
      <section className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-5 space-y-3 shadow-xs dark:shadow-none">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
            Local LLM Sidecar (127.0.0.1 Only)
          </h3>
          <span className="text-xs px-2 py-0.5 rounded bg-slate-100 border border-slate-300 text-slate-700 dark:bg-slate-950 dark:border-slate-700 dark:text-slate-300">
            {sidecar?.running ? `RUNNING :${sidecar.port}` : "STOPPED"}
          </span>
        </div>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Backend: {sidecar?.backend ?? "Vulkan / Metal (CPU fallback)"} • Strictly bound to
          127.0.0.1.
        </p>
        <div className="space-y-2 text-xs">
          <input
            value={binaryPath}
            onChange={(e) => setBinaryPath(e.target.value)}
            placeholder="Path to llama-server binary"
            className="w-full p-2 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 dark:bg-slate-950 dark:border-slate-700 dark:text-slate-200 font-mono"
          />
          <input
            value={modelPath}
            onChange={(e) => setModelPath(e.target.value)}
            placeholder="Path to local GGUF model"
            className="w-full p-2 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 dark:bg-slate-950 dark:border-slate-700 dark:text-slate-200 font-mono"
          />
          <label className="inline-flex items-center gap-2 text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={useGpu}
              onChange={(e) => setUseGpu(e.target.checked)}
              className="accent-emerald-600 dark:accent-emerald-500"
            />
            Enable GPU Acceleration (Vulkan / Metal)
          </label>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={handleStartSidecar}
            disabled={sidecarBusy !== null}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
          >
            {sidecarBusy === "start" ? <Spinner className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            {sidecarBusy === "start" ? "Starting..." : "Start Sidecar"}
          </button>
          <button
            onClick={handleStopSidecar}
            disabled={sidecarBusy !== null}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-50 text-xs dark:text-slate-200 cursor-pointer"
          >
            {sidecarBusy === "stop" ? <Spinner className="w-3.5 h-3.5" /> : <Square className="w-3.5 h-3.5" />}
            {sidecarBusy === "stop" ? "Stopping..." : "Stop"}
          </button>
          <button
            onClick={handleTestSidecar}
            disabled={sidecarBusy !== null}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-50 text-xs dark:text-slate-200 cursor-pointer"
          >
            {sidecarBusy === "test" ? (
              <Spinner className="w-3.5 h-3.5" />
            ) : (
              <Activity className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400" />
            )}
            {sidecarBusy === "test" ? "Testing..." : "Test Connection"}
          </button>
        </div>
        {sidecarMsg && (
          <p className="text-xs text-slate-700 dark:text-slate-300 font-mono">{sidecarMsg}</p>
        )}
      </section>

      {/* Stronghold BYOK Vault */}
      <section className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-5 space-y-3 shadow-xs dark:shadow-none">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-violet-600 dark:text-violet-400" />
            Stronghold BYOK Key Vault (Argon2 Encrypted)
          </h3>
          {!hasFeature("byok_cloud") && (
            <span
              title="Enterprise Feature — cloud BYOK brief synthesis requires Enterprise license; local llama-server is free"
              className="px-2 py-0.5 rounded bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300 text-[10px] font-medium"
            >
              Enterprise Feature
            </span>
          )}
        </div>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Optional cloud keys for executive briefs. Outbound payloads are gated by the 4-stage
          Zero-Leak Redactor.
        </p>
        <div className="flex gap-2">
          <input
            type="password"
            value={vaultPassphrase}
            onChange={(e) => setVaultPassphrase(e.target.value)}
            placeholder="Vault passphrase"
            className="flex-1 p-2 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 dark:bg-slate-950 dark:border-slate-700 text-xs dark:text-slate-200"
          />
          <button
            onClick={handleUnlockVault}
            disabled={vaultBusy !== null}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
          >
            {vaultBusy === "unlock" && <Spinner className="w-3.5 h-3.5" />}
            {vaultBusy === "unlock"
              ? "Unlocking..."
              : vaultUnlocked
              ? "Unlocked"
              : "Unlock Vault"}
          </button>
        </div>
        <div className="flex gap-2">
          <select
            value={provider}
            onChange={(e) => setProvider(e.target.value as ByokProvider)}
            className="p-2 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 dark:bg-slate-950 dark:border-slate-700 text-xs dark:text-slate-200"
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
            className="flex-1 p-2 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 dark:bg-slate-950 dark:border-slate-700 text-xs dark:text-slate-200"
          />
          <button
            disabled={!vaultUnlocked || vaultBusy !== null}
            onClick={handleSaveKey}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-40 text-xs dark:text-slate-200 cursor-pointer"
          >
            {vaultBusy === "save" && <Spinner className="w-3.5 h-3.5" />}
            {vaultBusy === "save" ? "Saving..." : "Save"}
          </button>
        </div>
        {vaultMsg && <p className="text-xs text-emerald-700 dark:text-emerald-300">{vaultMsg}</p>}
      </section>

      {/* 4-Stage Redaction Sandbox Tester */}
      <section className="lg:col-span-2 rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-5 space-y-3 shadow-xs dark:shadow-none">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Shield className="w-4 h-4 text-sky-600 dark:text-sky-400" />
            4-Stage Redaction Pipeline Live Verification
          </h3>
          <button
            onClick={handleTestRedact}
            disabled={redactBusy}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
          >
            {redactBusy && <Spinner className="w-3.5 h-3.5" />}
            {redactBusy ? "Testing..." : "Test Redactor"}
          </button>
        </div>
        <textarea
          rows={2}
          value={redactInput}
          onChange={(e) => setRedactInput(e.target.value)}
          className="w-full p-2.5 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 dark:bg-slate-950 dark:border-slate-700 font-mono text-xs dark:text-slate-200"
        />
        {redactOut && (
          <pre className="p-2.5 rounded-lg bg-emerald-50 border border-emerald-300 text-emerald-800 dark:bg-slate-950 dark:border-emerald-500/30 font-mono text-xs dark:text-emerald-300 whitespace-pre-wrap">
            {redactOut}
          </pre>
        )}
      </section>

      {/* License & Edition Card */}
      <section className="lg:col-span-2 rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-5 space-y-3 shadow-xs dark:shadow-none">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Award className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
            License &amp; Edition
          </h3>
          <span
            className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
              isEnterprise
                ? "bg-emerald-50 text-emerald-700 border-emerald-300 dark:bg-emerald-500/20 dark:text-emerald-300 dark:border-emerald-500/40"
                : "bg-slate-100 text-slate-700 border-slate-300 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700"
            }`}
          >
            {isEnterprise
              ? `Enterprise Edition (Licensed to ${licenseStatus?.org_name ?? "Org"})`
              : "Community Edition (AGPLv3)"}
          </span>
        </div>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          100% offline Ed25519 verification (`~/.axolabs/license.key`) — zero telemetry or phone-home
          checks. Community Edition includes all core host/CVE/MCP/Model scans, quarantine, and
          HTML/JSON reports.
        </p>
        {isEnterprise && licenseStatus && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-xs bg-slate-50 border border-slate-200 dark:bg-slate-950/70 dark:border-slate-800 rounded-lg p-3">
            <div>
              <span className="text-slate-600 dark:text-slate-400">Organization:</span>{" "}
              <strong className="text-slate-900 dark:text-slate-200">{licenseStatus.org_name}</strong>
            </div>
            <div>
              <span className="text-slate-600 dark:text-slate-400">Seats:</span>{" "}
              <strong className="text-slate-900 dark:text-slate-200">{licenseStatus.seats ?? "—"}</strong>
            </div>
            <div>
              <span className="text-slate-600 dark:text-slate-400">Expires:</span>{" "}
              <strong className="text-slate-900 dark:text-slate-200">
                {licenseStatus.expires_at
                  ? new Date(licenseStatus.expires_at * 1000).toLocaleDateString()
                  : "—"}
              </strong>
            </div>
            <div className="md:col-span-3 text-[11px] text-emerald-700 dark:text-emerald-300 font-mono">
              Features: {licenseStatus.features.join(", ")}
            </div>
          </div>
        )}
        <div className="flex flex-wrap gap-2">
          <input
            value={licenseInput}
            onChange={(e) => setLicenseInput(e.target.value)}
            placeholder="Paste offline AXO1.<payload>.<signature> Enterprise key..."
            className="flex-1 min-w-[260px] p-2 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 dark:bg-slate-950 dark:border-slate-700 font-mono text-xs dark:text-slate-200"
          />
          <button
            onClick={() => void handleActivateLicense()}
            disabled={activatingLicense || !licenseInput.trim()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
          >
            {activatingLicense && <Spinner className="w-3.5 h-3.5" />}
            {activatingLicense ? "Activating..." : "Activate Offline Key"}
          </button>
        </div>
        {licenseMsg && (
          <p className="text-xs text-emerald-700 dark:text-emerald-300">{licenseMsg}</p>
        )}
      </section>

      {/* Organization Policy Profile (org_policy.yaml) */}
      <section className="lg:col-span-2 rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-5 space-y-3 shadow-xs dark:shadow-none">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <FileCode2 className="w-4 h-4 text-amber-600 dark:text-amber-400" />
            Custom Organization Policy Profile (org_policy.yaml)
          </h3>
          <div className="flex items-center gap-2">
            {!hasFeature("org_policy") && (
              <span
                title="Enterprise Feature — org_policy.yaml enforcement requires Enterprise license"
                className="px-2 py-0.5 rounded bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300 text-[10px] font-medium"
              >
                Enterprise Feature
              </span>
            )}
            <span className="text-xs text-slate-600 dark:text-slate-400">
              {orgPolicyStatus?.policy_loaded ? "Active Policy Loaded" : "No Custom Policy"}
            </span>
          </div>
        </div>
        <textarea
          rows={8}
          value={policyYaml}
          onChange={(e) => setPolicyYaml(e.target.value)}
          className="w-full p-2.5 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 dark:bg-slate-950 dark:border-slate-700 font-mono text-xs dark:text-slate-200"
        />
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => void handleSaveOrgPolicy()}
            disabled={policyBusy !== null}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
          >
            {policyBusy === "save" && <Spinner className="w-3.5 h-3.5" />}
            {policyBusy === "save" ? "Saving..." : "Save Policy YAML"}
          </button>
          <button
            onClick={() => void handleImportOrgPolicy()}
            disabled={policyBusy !== null}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-50 text-xs dark:text-slate-200 cursor-pointer"
          >
            {policyBusy === "import" ? (
              <Spinner className="w-3.5 h-3.5" />
            ) : (
              <FolderOpen className="w-3.5 h-3.5" />
            )}
            {policyBusy === "import" ? "Importing..." : "Import org_policy.yaml"}
          </button>
          <button
            onClick={() => setPolicyYaml(SAMPLE_ORG_POLICY_YAML)}
            disabled={policyBusy !== null}
            className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-50 text-xs dark:text-slate-200 cursor-pointer"
          >
            Reset to Template
          </button>
          <button
            onClick={() => void handleClearOrgPolicy()}
            disabled={policyBusy !== null}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-50 text-xs dark:text-slate-300 cursor-pointer"
          >
            {policyBusy === "clear" && <Spinner className="w-3.5 h-3.5" />}
            {policyBusy === "clear" ? "Clearing..." : "Clear Policy"}
          </button>
        </div>
        {policyMsg && <p className="text-xs text-amber-800 dark:text-amber-200">{policyMsg}</p>}
      </section>

      {/* Safe File Quarantine Vault */}
      <section className="lg:col-span-2 rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-5 space-y-3 shadow-xs dark:shadow-none">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Archive className="w-4 h-4 text-rose-600 dark:text-rose-400" />
            Safe Quarantine Vault (~/.axolabs/quarantine/)
          </h3>
          <span className="text-xs text-slate-600 dark:text-slate-400">
            {quarantined.length} quarantined artifact(s)
          </span>
        </div>
        {quarantineMsg && (
          <p className="text-xs text-emerald-700 dark:text-emerald-300">{quarantineMsg}</p>
        )}
        {quarantined.length === 0 ? (
          <p className="text-xs text-slate-600 dark:text-slate-400">
            No files are currently quarantined. Malicious Pickle/PyTorch files moved via{" "}
            <strong>Quarantine File</strong> can be restored here anytime.
          </p>
        ) : (
          <div className="space-y-2">
            {quarantined.map((q) => (
              <div
                key={q.quarantine_id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/70 p-3 text-xs"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="font-semibold text-slate-900 dark:text-slate-200">
                    {q.file_name}
                  </div>
                  <div className="font-mono text-[11px] text-slate-600 dark:text-slate-400 truncate">
                    Original: {q.original_path}
                  </div>
                  <div className="font-mono text-[10px] text-slate-500">
                    SHA-256: {q.sha256} • {q.size_bytes} bytes
                  </div>
                </div>
                <button
                  onClick={() => void handleRestoreQuarantined(q)}
                  disabled={restoringId === q.quarantine_id}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-800 dark:bg-slate-800 dark:hover:bg-slate-700 disabled:opacity-50 dark:border-slate-700 text-xs dark:text-slate-200 cursor-pointer shrink-0"
                >
                  {restoringId === q.quarantine_id ? (
                    <Spinner className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <RotateCcw className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                  )}
                  {restoringId === q.quarantine_id ? "Restoring..." : "Restore File"}
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
