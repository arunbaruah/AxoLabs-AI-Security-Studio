import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import {
  Shield,
  LayoutDashboard,
  GitBranch,
  ListChecks,
  GitCompare,
  UploadCloud,
  Settings,
  Sun,
  Moon,
} from "lucide-react";
import { useTheme } from "./context/ThemeContext";
import {
  invokeGetLicenseStatus,
  invokeGetScanDetails,
  invokeGetScanHistory,
  invokeHealthCheck,
  invokeListSuppressions,
  invokeStartFullAudit,
  invokeSynthesizeExecutiveBrief,
  listenScanProgress,
} from "./hooks/useTauri";
import type {
  AttackPathRecord,
  ExecutiveBrief,
  FindingRecord,
  HealthCheckResponse,
  LicenseStatus,
  ScanProgressEvent,
  ScanRecord,
  SuppressionRecord,
} from "./types/audit";
import { ExecutiveDashboard } from "./components/dashboard/ExecutiveDashboard";
import { Spinner } from "./components/common/Spinner";

const AttackPathGraph = lazy(() =>
  import("./components/attack-paths/AttackPathGraph").then((m) => ({
    default: m.AttackPathGraph,
  }))
);
const FindingsExplorer = lazy(() =>
  import("./components/findings/FindingsExplorer").then((m) => ({
    default: m.FindingsExplorer,
  }))
);
const DriftView = lazy(() =>
  import("./components/drift/DriftView").then((m) => ({
    default: m.DriftView,
  }))
);
const PreflightChecker = lazy(() =>
  import("./components/preflight/PreflightChecker").then((m) => ({
    default: m.PreflightChecker,
  }))
);
const SettingsView = lazy(() =>
  import("./components/settings/SettingsView").then((m) => ({
    default: m.SettingsView,
  }))
);

type TabId =
  | "dashboard"
  | "attack-paths"
  | "findings"
  | "drift"
  | "preflight"
  | "settings";

export function App() {
  const { theme, toggleTheme } = useTheme();
  const [tab, setTab] = useState<TabId>("dashboard");
  const [health, setHealth] = useState<HealthCheckResponse | null>(null);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [activeScan, setActiveScan] = useState<ScanRecord | null>(null);
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [attackPaths, setAttackPaths] = useState<AttackPathRecord[]>([]);
  const [assetCount, setAssetCount] = useState(0);
  const [suppressions, setSuppressions] = useState<SuppressionRecord[]>([]);
  const [licenseStatus, setLicenseStatus] = useState<LicenseStatus | null>(null);
  const [scanning, setScanning] = useState(false);
  const [synthesizingBrief, setSynthesizingBrief] = useState(false);
  const [loadingScan, setLoadingScan] = useState(false);
  const [progress, setProgress] = useState<ScanProgressEvent | null>(null);
  const [executiveBrief, setExecutiveBrief] = useState<ExecutiveBrief | null>(null);
  const [bannerError, setBannerError] = useState<string | null>(null);

  const loadScanDetails = useCallback(async (scanId: string) => {
    setLoadingScan(true);
    setBannerError(null);
    try {
      const details = await invokeGetScanDetails(scanId);
      setActiveScan(details.scan);
      setFindings(details.findings);
      setAttackPaths(details.attack_paths);
      setAssetCount(details.assets.length);
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setLoadingScan(false);
    }
  }, []);

  const refreshHistory = useCallback(async () => {
    const t0 = performance.now();
    try {
      const [history, sups] = await Promise.all([
        invokeGetScanHistory(),
        invokeListSuppressions(),
      ]);
      setScans(history);
      setSuppressions(sups);
      console.info(
        `[startup-timing] React background history loaded (${history.length} scans) in ${(
          performance.now() - t0
        ).toFixed(1)}ms`
      );
    } catch {
      // Browser preview mode without Tauri runtime
    }
  }, []);

  useEffect(() => {
    const mountT0 = performance.now();
    console.info("[startup-timing] React App mounted Dashboard shell immediately");

    // Non-blocking background initialization: UI shell is already interactive.
    void invokeHealthCheck()
      .then((res) => {
        setHealth(res);
        console.info(
          `[startup-timing] React background health_check resolved in ${(
            performance.now() - mountT0
          ).toFixed(1)}ms`
        );
      })
      .catch(() => {});
    void invokeGetLicenseStatus()
      .then(setLicenseStatus)
      .catch(() => {});
    void refreshHistory();

    let unlisten: (() => void) | undefined;
    listenScanProgress((evt) => setProgress(evt))
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      if (unlisten) unlisten();
    };
  }, [refreshHistory]);

  const handleRunAudit = async () => {
    setScanning(true);
    setBannerError(null);
    setExecutiveBrief(null);
    try {
      const res = await invokeStartFullAudit();
      setActiveScan(res.scan);
      setFindings(res.findings);
      setAttackPaths(res.attack_paths);
      setAssetCount(res.asset_count);
      const history = await invokeGetScanHistory();
      setScans(history);
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setScanning(false);
    }
  };

  const handleGenerateBrief = async () => {
    if (!activeScan) return;
    setSynthesizingBrief(true);
    setBannerError(null);
    try {
      const brief = await invokeSynthesizeExecutiveBrief(
        activeScan.scan_id,
        "localsidecar",
        ""
      );
      setExecutiveBrief(brief);
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setSynthesizingBrief(false);
    }
  };

  const navItems: Array<{ id: TabId; label: string; icon: React.ReactNode }> = [
    { id: "dashboard", label: "Dashboard", icon: <LayoutDashboard className="w-4 h-4" /> },
    {
      id: "attack-paths",
      label: `Attack Paths (${attackPaths.length})`,
      icon: <GitBranch className="w-4 h-4" />,
    },
    {
      id: "findings",
      label: `Findings (${findings.length})`,
      icon: <ListChecks className="w-4 h-4" />,
    },
    { id: "drift", label: "Drift View", icon: <GitCompare className="w-4 h-4" /> },
    { id: "preflight", label: "Pre-Flight Check", icon: <UploadCloud className="w-4 h-4" /> },
    { id: "settings", label: "AI & Vault", icon: <Settings className="w-4 h-4" /> },
  ];

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 flex transition-colors duration-150">
      {/* Sidebar */}
      <aside className="w-64 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950/90 p-4 flex flex-col justify-between shrink-0">
        <div className="space-y-6">
          <div className="flex items-center gap-2.5 px-1">
            <div className="p-2 rounded-lg bg-emerald-50 border border-emerald-200 dark:bg-emerald-500/10 dark:border-emerald-500/30 shrink-0">
              <Shield className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
            </div>
            <div className="min-w-0">
              <h1 className="text-sm font-bold leading-tight tracking-tight text-slate-900 dark:text-slate-100">
                AxoLabs AI Security Studio
              </h1>
              <p className="text-[11px] text-slate-600 dark:text-slate-400 mt-0.5">
                {licenseStatus?.is_enterprise && licenseStatus.valid
                  ? `Enterprise (${licenseStatus.org_name ?? "Licensed"})`
                  : "Community Edition (AGPLv3)"}
              </p>
            </div>
          </div>

          <nav className="space-y-1">
            {navItems.map((item) => (
              <button
                key={item.id}
                onClick={() => setTab(item.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                  tab === item.id
                    ? "bg-emerald-50 text-emerald-700 border border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30"
                    : "text-slate-600 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-200 dark:hover:bg-slate-900"
                }`}
              >
                {item.icon}
                {item.label}
              </button>
            ))}
          </nav>
        </div>

        <div className="rounded-lg border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-900/60 p-3 space-y-1 text-[11px] text-slate-600 dark:text-slate-400">
          <div className="font-medium text-slate-800 dark:text-slate-300">
            {health ? `v${health.app_version} • ${health.host_os}` : "Desktop IPC Ready"}
          </div>
          <div>
            {health
              ? `WAL: ${health.db_status.audit_wal_mode} • CVEs: ${health.db_status.cve_record_count}`
              : "Unprivileged WebView"}
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="border-b border-slate-200 dark:border-slate-800 px-6 py-3 flex items-center justify-between gap-4 bg-white/90 dark:bg-slate-950/80">
          <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">
            {navItems.find((n) => n.id === tab)?.label}
          </div>
          <div className="flex items-center gap-2.5">
            {scans.length > 0 && (
              <div className="flex items-center gap-2">
                {loadingScan && (
                  <span className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400">
                    <Spinner
                      className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400"
                      label="Loading scan"
                    />
                    Loading scan...
                  </span>
                )}
                <select
                  value={activeScan?.scan_id ?? ""}
                  disabled={loadingScan}
                  onChange={(e) => {
                    if (e.target.value) {
                      void loadScanDetails(e.target.value);
                    }
                  }}
                  className="px-3 py-1.5 rounded-lg bg-white border border-slate-300 text-xs text-slate-800 dark:bg-slate-900 dark:border-slate-700 dark:text-slate-200 disabled:opacity-60"
                >
                  <option value="" disabled>
                    Load saved scan ({scans.length} available)...
                  </option>
                  {scans.map((s) => (
                    <option key={s.scan_id} value={s.scan_id}>
                      Scan {new Date(s.started_at * 1000).toLocaleString()} (Score:{" "}
                      {s.overall_score ?? "—"})
                    </option>
                  ))}
                </select>
              </div>
            )}
            <button
              type="button"
              onClick={toggleTheme}
              title={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
              aria-label={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-300 bg-slate-100 hover:bg-slate-200 text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800 dark:text-slate-200 text-xs font-medium cursor-pointer transition-colors"
            >
              {theme === "dark" ? (
                <>
                  <Sun className="w-3.5 h-3.5 text-amber-400" />
                  <span>Light</span>
                </>
              ) : (
                <>
                  <Moon className="w-3.5 h-3.5 text-indigo-600" />
                  <span>Dark</span>
                </>
              )}
            </button>
          </div>
        </header>

        <main className="flex-1 p-6 overflow-y-auto">
          {bannerError && (
            <div className="mb-4 rounded-lg border border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-500/40 dark:bg-rose-950/30 px-4 py-2 text-xs dark:text-rose-200">
              {bannerError}
            </div>
          )}

          <Suspense
            fallback={
              <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/60 p-8 text-xs text-slate-600 dark:text-slate-400">
                Loading view...
              </div>
            }
          >
            {tab === "dashboard" && (
              <ExecutiveDashboard
                scan={activeScan}
                findings={findings}
                attackPaths={attackPaths}
                assetCount={assetCount}
                scanning={scanning}
                synthesizingBrief={synthesizingBrief}
                progress={progress}
                executiveBrief={executiveBrief}
                licenseStatus={licenseStatus}
                onRunAudit={() => void handleRunAudit()}
                onGenerateBrief={() => void handleGenerateBrief()}
              />
            )}
            {tab === "attack-paths" && (
              <AttackPathGraph attackPaths={attackPaths} findings={findings} />
            )}
            {tab === "findings" && (
              <FindingsExplorer
                scanId={activeScan?.scan_id ?? null}
                findings={findings}
                suppressions={suppressions}
                licenseStatus={licenseStatus}
                onRefreshSuppressions={(updatedScan) => {
                  void invokeListSuppressions().then(setSuppressions);
                  if (updatedScan) {
                    setActiveScan(updatedScan);
                    setScans((prev) =>
                      prev.map((s) => (s.scan_id === updatedScan.scan_id ? updatedScan : s))
                    );
                  }
                }}
              />
            )}
            {tab === "drift" && <DriftView scans={scans} />}
            {tab === "preflight" && <PreflightChecker licenseStatus={licenseStatus} />}
            {tab === "settings" && (
              <SettingsView
                licenseStatus={licenseStatus}
                onLicenseUpdated={setLicenseStatus}
              />
            )}
          </Suspense>
        </main>
      </div>
    </div>
  );
}

export default App;
