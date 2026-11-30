export interface DbStatus {
  audit_db_path: string;
  threat_intel_db_path: string;
  audit_wal_mode: string;
  threat_wal_mode: string;
  foreign_keys_enabled: boolean;
  scan_count: number;
  cve_record_count: number;
}

export interface HealthCheckResponse {
  status: string;
  app_version: string;
  host_os: string;
  privileged: boolean;
  db_status: DbStatus;
}

export interface ScanProgressEvent {
  phase: string;
  percent: number;
  message: string;
}

export interface AssetRecord {
  asset_id: string;
  scan_id: string;
  asset_type: string;
  name: string;
  version: string | null;
  purl: string | null;
  location: string | null;
  metadata_json: string | null;
}

export interface OsTelemetry {
  host_os: string;
  os_name: string;
  os_version: string;
  kernel_version: string;
  hostname: string;
  current_user: string;
  home_dir: string;
  local_users: string[];
  admin_users: string[];
  disk_encryption: "Enabled" | "Disabled" | "RequiresElevation" | "Unknown";
  disk_encryption_detail: string;
  firewall_status:
    | "Enabled"
    | "PartiallyDisabled"
    | "Disabled"
    | "RequiresElevation"
    | "Unknown";
  firewall_detail: string;
  sudoers_nopasswd_entries: string[];
}

export interface ListeningSocket {
  protocol: string;
  bind_address: string;
  port: number;
  pid: number | null;
  process_name: string;
  is_wildcard_bind: boolean;
}

export interface PackageAsset {
  ecosystem: string;
  name: string;
  version: string;
  purl: string;
  location: string;
}

export interface BrowserExtension {
  browser: string;
  extension_id: string;
  name: string;
  version: string;
  permissions: string[];
  host_permissions: string[];
  has_broad_host_access: boolean;
  manifest_path: string;
}

export interface Phase1Telemetry {
  scan_id: string;
  os: OsTelemetry;
  sockets: ListeningSocket[];
  packages: PackageAsset[];
  browser_extensions: BrowserExtension[];
  assets: AssetRecord[];
}

export interface McpServerConfig {
  server_name: string;
  command: string;
  args: string[];
  env_keys: string[];
  has_hitl_approval_gate: boolean;
  capabilities: string[];
  config_path: string;
}

export interface ExposedAiEndpoint {
  service_kind: string;
  process_name: string;
  bind_address: string;
  port: number;
  is_wildcard_bind: boolean;
  probe_path: string | null;
  unauthenticated_200_ok: boolean;
}

export interface ShadowAiInstallation {
  package_name: string;
  version: string | null;
  location: string;
}

export interface AiDiscoveryTelemetry {
  mcp_servers: McpServerConfig[];
  ai_endpoints: ExposedAiEndpoint[];
  shadow_ai_packages: ShadowAiInstallation[];
}

export interface ModelScanResult {
  path: string;
  file_name: string;
  format: "Pickle" | "PyTorchZip" | "Gguf" | "Safetensors" | "Unknown";
  file_size_bytes: number;
  dangerous_opcodes: string[];
  chat_template_ssti_matches: string[];
  chat_template_excerpt: string | null;
  is_malicious_or_suspicious: boolean;
}

export interface SecretFinding {
  provider: string;
  file_path: string;
  line_number: number;
  masked_preview: string;
  secret_sha256: string;
  detection_method: string;
  shannon_entropy: number | null;
}

export interface FullTelemetry extends Phase1Telemetry {
  ai: AiDiscoveryTelemetry;
  models: ModelScanResult[];
  secrets: SecretFinding[];
}

export type ByokProvider = "gemini" | "openai" | "anthropic";
