import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { Stronghold } from "@tauri-apps/plugin-stronghold";
import type {
  AssetRecord,
  ByokProvider,
  DbStatus,
  FullTelemetry,
  HealthCheckResponse,
  Phase1Telemetry,
  ScanProgressEvent,
} from "../types/audit";

export async function invokeHealthCheck(): Promise<HealthCheckResponse> {
  return invoke<HealthCheckResponse>("health_check");
}

export async function invokeGetDbStatus(): Promise<DbStatus> {
  return invoke<DbStatus>("get_db_status");
}

export async function invokeGetVaultSaltInfo(): Promise<string> {
  return invoke<string>("get_vault_salt_info");
}

export async function invokeCollectCoreTelemetry(): Promise<Phase1Telemetry> {
  return invoke<Phase1Telemetry>("collect_core_telemetry");
}

export async function invokeCollectFullTelemetry(): Promise<FullTelemetry> {
  return invoke<FullTelemetry>("collect_full_telemetry");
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
  private readonly clientName = "aegisai-byok-client";

  async open(passphrase: string): Promise<void> {
    const vaultPath = await invokeGetVaultSaltInfo();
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
