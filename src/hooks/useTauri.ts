import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { Stronghold } from "@tauri-apps/plugin-stronghold";
import type {
  AssetRecord,
  ByokProvider,
  ConfigPatchPreview,
  DbStatus,
  DriftDiff,
  ExecutiveBrief,
  FullAuditResult,
  HealthCheckResponse,
  LicenseStatus,
  LlmProviderMode,
  MinReportSeverity,
  ModelWeightDiffResult,
  ModelWeightInspectionResult,
  OrgPolicyStatus,
  Phase1Telemetry,
  PreflightCheckResult,
  QuarantineManifest,
  ReportFormat,
  ExportedReport,
  ScanDetailsResponse,
  ScanProgressEvent,
  ScanRecord,
  SidecarStatus,
  StructuredRemediation,
  SuppressionRecord,
  VerifyFixResult,
} from "../types/audit";

export async function invokeHealthCheck(): Promise<HealthCheckResponse> {
  return invoke<HealthCheckResponse>("health_check");
}

export async function invokeGetDbStatus(): Promise<DbStatus> {
  return invoke<DbStatus>("get_db_status");
}

export async function invokeEnsureVaultReady(): Promise<void> {
  return invoke<void>("ensure_vault_ready");
}

export async function invokeGetVaultSaltInfo(): Promise<string> {
  return invoke<string>("get_vault_salt_info");
}

export async function invokeCollectCoreTelemetry(): Promise<Phase1Telemetry> {
  return invoke<Phase1Telemetry>("collect_core_telemetry");
}

export async function invokeStartFullAudit(): Promise<FullAuditResult> {
  return invoke<FullAuditResult>("start_full_audit");
}

export async function invokeGetScanHistory(): Promise<ScanRecord[]> {
  return invoke<ScanRecord[]>("get_scan_history");
}

export async function invokeGetScanDetails(scanId: string): Promise<ScanDetailsResponse> {
  return invoke<ScanDetailsResponse>("get_scan_details", { scanId });
}

export async function invokeGetScanDiff(
  baselineScanId: string,
  currentScanId: string
): Promise<DriftDiff> {
  return invoke<DriftDiff>("get_scan_diff", { baselineScanId, currentScanId });
}

export async function invokeCheckPreflightMcp(
  fileName: string,
  content: string
): Promise<PreflightCheckResult> {
  return invoke<PreflightCheckResult>("check_preflight_mcp", { fileName, content });
}

export async function invokeScanAgenticAppFolder(
  folderPath: string
): Promise<PreflightCheckResult> {
  return invoke<PreflightCheckResult>("scan_agentic_app_folder", { folderPath });
}

export async function invokeInspectModelWeights(
  targetPath: string
): Promise<ModelWeightInspectionResult> {
  return invoke<ModelWeightInspectionResult>("inspect_model_weights", { targetPath });
}

export async function invokeDiffModelWeights(
  cleanPath: string,
  suspectPath: string
): Promise<ModelWeightDiffResult> {
  return invoke<ModelWeightDiffResult>("diff_model_weights", { cleanPath, suspectPath });
}

export async function invokeUpsertSuppression(
  fingerprint: string,
  status: string,
  justification: string,
  expiresAt: number | null,
  scanId?: string | null
): Promise<ScanRecord | null> {
  return invoke<ScanRecord | null>("upsert_suppression", {
    fingerprint,
    status,
    justification,
    expiresAt,
    scanId: scanId ?? null,
  });
}

export async function invokeBulkUpsertSuppressions(
  fingerprints: string[],
  status: string,
  justification: string,
  expiresAt: number | null,
  scanId?: string | null
): Promise<ScanRecord | null> {
  return invoke<ScanRecord | null>("bulk_upsert_suppressions", {
    fingerprints,
    status,
    justification,
    expiresAt,
    scanId: scanId ?? null,
  });
}

export async function invokeDeleteSuppression(
  fingerprint: string,
  scanId?: string | null
): Promise<ScanRecord | null> {
  return invoke<ScanRecord | null>("delete_suppression", {
    fingerprint,
    scanId: scanId ?? null,
  });
}

export async function invokeListSuppressions(): Promise<SuppressionRecord[]> {
  return invoke<SuppressionRecord[]>("list_suppressions");
}

export async function invokeGetSidecarStatus(): Promise<SidecarStatus> {
  return invoke<SidecarStatus>("get_sidecar_status");
}

export async function invokeStartLocalSidecar(
  binaryPath: string,
  modelPath: string,
  useGpu: boolean
): Promise<SidecarStatus> {
  return invoke<SidecarStatus>("start_local_sidecar", {
    binaryPath,
    modelPath,
    useGpu,
  });
}

export async function invokeStopLocalSidecar(): Promise<SidecarStatus> {
  return invoke<SidecarStatus>("stop_local_sidecar");
}

export async function invokeTestLocalSidecarConnection(): Promise<string> {
  return invoke<string>("test_local_sidecar_connection");
}

export async function invokeExplainScanFindings(
  scanId: string,
  findingIds?: string[]
): Promise<StructuredRemediation[]> {
  return invoke<StructuredRemediation[]>("explain_scan_findings", {
    scanId,
    findingIds: findingIds ?? null,
  });
}

export async function invokeSynthesizeExecutiveBrief(
  scanId: string,
  provider: LlmProviderMode,
  apiKey: string
): Promise<ExecutiveBrief> {
  return invoke<ExecutiveBrief>("synthesize_executive_brief", {
    scanId,
    provider,
    apiKey,
  });
}

export async function invokeRedactPreview(input: string): Promise<string> {
  return invoke<string>("redact_preview", { input });
}

export async function invokeExportReport(
  scanId: string,
  format: ReportFormat,
  sanitize: boolean,
  minSeverity: MinReportSeverity = "ALL"
): Promise<ExportedReport> {
  return invoke<ExportedReport>("export_report", {
    scanId,
    format,
    sanitize,
    minSeverity: minSeverity === "ALL" ? null : minSeverity,
  });
}

export async function invokeExportPreflightReport(
  result: PreflightCheckResult,
  format: "html" | "json",
  forPdf = false
): Promise<ExportedReport> {
  return invoke<ExportedReport>("export_preflight_report", {
    result,
    format,
    forPdf,
  });
}

export async function invokeExportLazarusReport(
  input:
    | ({ mode: "single" } & ModelWeightInspectionResult)
    | ({ mode: "diff" } & ModelWeightDiffResult),
  format: "html" | "json",
  forPdf = false
): Promise<ExportedReport> {
  return invoke<ExportedReport>("export_lazarus_report", {
    input,
    format,
    forPdf,
  });
}

export async function invokeSaveExportedReportFile(
  filePath: string,
  content: string
): Promise<string> {
  return invoke<string>("save_exported_report_file", { filePath, content });
}

export async function invokeOpenBrowserExtensionSettings(
  browser: string,
  extensionId: string
): Promise<string> {
  return invoke<string>("open_browser_extension_settings", { browser, extensionId });
}

export async function invokeQuarantineFile(filePath: string): Promise<QuarantineManifest> {
  return invoke<QuarantineManifest>("quarantine_file", { filePath });
}

export async function invokeRestoreQuarantinedFile(
  quarantineId: string
): Promise<QuarantineManifest> {
  return invoke<QuarantineManifest>("restore_quarantined_file", { quarantineId });
}

export async function invokeListQuarantinedFiles(): Promise<QuarantineManifest[]> {
  return invoke<QuarantineManifest[]>("list_quarantined_files");
}

export async function invokePreviewConfigPatch(
  findingId: string
): Promise<ConfigPatchPreview> {
  return invoke<ConfigPatchPreview>("preview_config_patch", { findingId });
}

export async function invokeApplyConfigPatch(findingId: string): Promise<ConfigPatchPreview> {
  return invoke<ConfigPatchPreview>("apply_config_patch", { findingId });
}

export async function invokeVerifyFindingFix(findingId: string): Promise<VerifyFixResult> {
  return invoke<VerifyFixResult>("verify_finding_fix", { findingId });
}

export async function invokeGetLicenseStatus(): Promise<LicenseStatus> {
  return invoke<LicenseStatus>("get_license_status");
}

export async function invokeActivateLicense(licenseKey: string): Promise<LicenseStatus> {
  return invoke<LicenseStatus>("activate_license", { licenseKey });
}

export async function invokeGetOrgPolicy(): Promise<OrgPolicyStatus> {
  return invoke<OrgPolicyStatus>("get_org_policy");
}

export async function invokeSaveOrgPolicy(yamlContent: string): Promise<OrgPolicyStatus> {
  return invoke<OrgPolicyStatus>("save_org_policy", { yamlContent });
}

export async function invokeImportOrgPolicyFile(filePath: string): Promise<OrgPolicyStatus> {
  return invoke<OrgPolicyStatus>("import_org_policy_file", { filePath });
}

export async function invokeClearOrgPolicy(): Promise<OrgPolicyStatus> {
  return invoke<OrgPolicyStatus>("clear_org_policy");
}

export async function invokeListScanAssets(scanId: string): Promise<AssetRecord[]> {
  return invoke<AssetRecord[]>("list_scan_assets", { scanId });
}

export function listenScanProgress(
  handler: (event: ScanProgressEvent) => void
): Promise<UnlistenFn> {
  return listen<ScanProgressEvent>("scan:progress", (e) => handler(e.payload));
}

/**
 * Stronghold encrypted vault wrapper for optional BYOK API keys.
 * Keys remain strictly encrypted on disk and are never stored in SQLite or plaintext JSON.
 */
export class StrongholdKeyVault {
  private stronghold: Stronghold | null = null;
  private readonly clientName = "axolabs-byok-client";

  async open(passphrase: string): Promise<void> {
    const [{ Stronghold }, vaultPath] = await Promise.all([
      import("@tauri-apps/plugin-stronghold"),
      invokeGetVaultSaltInfo(),
    ]);
    this.stronghold = await Stronghold.load(vaultPath, passphrase);
  }

  async setApiKey(provider: ByokProvider, apiKey: string): Promise<void> {
    if (!this.stronghold) {
      throw new Error("Stronghold vault is not unlocked");
    }
    const client = await this.getOrCreateClient();
    const store = client.getStore();
    const data = Array.from(new TextEncoder().encode(apiKey));
    await store.insert(`byok_${provider}`, data);
    await this.stronghold.save();
  }

  async getApiKey(provider: ByokProvider): Promise<string | null> {
    if (!this.stronghold) {
      throw new Error("Stronghold vault is not unlocked");
    }
    const client = await this.getOrCreateClient();
    const store = client.getStore();
    const bytes = await store.get(`byok_${provider}`);
    if (!bytes) return null;
    return new TextDecoder().decode(new Uint8Array(bytes));
  }

  async removeApiKey(provider: ByokProvider): Promise<void> {
    if (!this.stronghold) {
      throw new Error("Stronghold vault is not unlocked");
    }
    const client = await this.getOrCreateClient();
    const store = client.getStore();
    await store.remove(`byok_${provider}`);
    await this.stronghold.save();
  }

  private async getOrCreateClient() {
    if (!this.stronghold) {
      throw new Error("Stronghold vault is not unlocked");
    }
    try {
      return await this.stronghold.loadClient(this.clientName);
    } catch {
      return await this.stronghold.createClient(this.clientName);
    }
  }
}
