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

export interface ScanRecord {
  scan_id: string;
  started_at: number;
  completed_at: number | null;
  status: string;
  host_os: string;
  os_version: string;
  kernel_version: string;
  overall_score: number | null;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  report_sha256: string | null;
}

export interface FindingRecord {
  finding_id: string;
  scan_id: string;
  asset_id: string | null;
  fingerprint: string;
  rule_id: string;
  category: string;
  title: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" | string;
  cvss_score: number | null;
  epss_score: number | null;
  is_kev: boolean;
  evidence_json: string;
  compliance_tags: string[];
  remediation_cmd: string | null;
  ai_explanation: string | null;
}

export interface AttackPathRecord {
  path_id: string;
  scan_id: string;
  title: string;
  combined_severity: string;
  linked_finding_ids: string[];
  narrative: string;
}

export interface SuppressionRecord {
  fingerprint: string;
  status: "FALSE_POSITIVE" | "ACCEPTED_RISK" | string;
  justification: string;
  created_at: number;
  expires_at: number | null;
}

export interface RiskSummary {
  overall_score: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  kev_count: number;
  suppressed_count: number;
}

export interface FullAuditResult {
  scan: ScanRecord;
  risk_summary: RiskSummary;
  findings: FindingRecord[];
  attack_paths: AttackPathRecord[];
  asset_count: number;
}

export interface ScanDetailsResponse {
  scan: ScanRecord;
  assets: AssetRecord[];
  findings: FindingRecord[];
  attack_paths: AttackPathRecord[];
}

export interface DriftDiff {
  baseline_scan_id: string;
  current_scan_id: string;
  new_findings: FindingRecord[];
  resolved_findings: FindingRecord[];
  persisting_findings: FindingRecord[];
}

export interface PreflightCheckResult {
  file_name: string;
  passed: boolean;
  risk_level: string;
  findings: FindingRecord[];
  mcp_servers: McpServerConfig[];
  files_scanned?: number;
  detected_frameworks?: string[];
  scanned_at?: number;
}

export type ByokProvider = "gemini" | "openai" | "anthropic";

export type LlmProviderMode = "localsidecar" | "gemini" | "openai" | "anthropic";

export interface SidecarStatus {
  running: boolean;
  host: string;
  port: number | null;
  backend: string;
  binary_path: string | null;
  model_path: string | null;
}

export interface StructuredRemediation {
  finding_id: string;
  plain_english_risk: string;
  impact_summary: string;
  safe_command: string | null;
  dry_run_command: string | null;
  manual_steps: string[];
  provider_used: string;
}

export interface ExecutiveBrief {
  summary: string;
  top_priorities: string[];
  provider_used: string;
  redacted_payload_verified: boolean;
}

export type ReportFormat = "html" | "sarif" | "json" | "cyclonedx" | "aibom";

export type MinReportSeverity = "ALL" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface LicenseStatus {
  edition: string;
  is_enterprise: boolean;
  valid: boolean;
  license_id: string | null;
  org_name: string | null;
  tier: string | null;
  seats: number | null;
  issued_at: number | null;
  expires_at: number | null;
  features: string[];
  license_path: string;
  error: string | null;
}

export interface OrgPolicy {
  policy_name?: string | null;
  approved_browser_extensions: string[];
  banned_ai_providers: string[];
  banned_mcp_domains: string[];
  require_disk_encryption: boolean;
  min_passing_score?: number | null;
}

export interface OrgPolicyStatus {
  policy_loaded: boolean;
  policy_path: string;
  policy: OrgPolicy | null;
  raw_yaml: string | null;
}

export interface ExportedReport {
  format: ReportFormat;
  content: string;
  sha256: string;
  sanitized: boolean;
  suggested_filename: string;
}

export interface QuarantineManifest {
  quarantine_id: string;
  original_path: string;
  quarantined_file_path: string;
  file_name: string;
  sha256: string;
  size_bytes: number;
  quarantined_at: number;
  restored: boolean;
}

export interface ConfigPatchPreview {
  finding_id: string;
  rule_id: string;
  file_path: string;
  summary: string;
  unified_diff: string;
  has_changes: boolean;
  backup_path: string | null;
}

export interface VerifyFixResult {
  finding_id: string;
  port: number;
  bind_address: string;
  verified_closed: boolean;
  detail: string;
}

export type ProvenanceCheckOutcome =
  | {
      status: "VerifiedMatch";
      model_id: string;
      family: string;
      publisher: string;
      expected_sha256: string;
      actual_sha256: string;
    }
  | {
      status: "HashMismatch";
      model_id: string;
      family: string;
      publisher: string;
      expected_sha256: string;
      actual_sha256: string;
    }
  | {
      status: "Unregistered";
    };

export interface WeightOutlierReport {
  tensor_name: string;
  projection_kind: "DownProj" | "GateProj" | "UpProj" | string;
  layer_index: number;
  total_neurons: number;
  outlier_neuron_count: number;
  max_robust_zscore: number;
  median_norm: number;
  mad_norm: number;
  top_outlier_indices: number[];
  anomalous: boolean;
  recommended_severity: string;
  scan_duration_ms: number;
}

export interface ShardScanSummary {
  file_name: string;
  file_path: string;
  file_size_bytes: number;
  sha256: string;
  provenance_status: ProvenanceCheckOutcome;
  contains_final_layer: boolean;
}

export interface ModelWeightInspectionResult {
  file_path: string;
  sha256: string | null;
  provenance_status: ProvenanceCheckOutcome | null;
  final_layer_index: number | null;
  is_sharded_directory: boolean;
  shard_count: number;
  final_layer_shard: string | null;
  shards: ShardScanSummary[];
  warnings: string[];
  inspected_tensors: WeightOutlierReport[];
  flagged_anomalous: boolean;
  scan_duration_ms: number;
}

export interface TensorWeightDiff {
  tensor_name: string;
  projection_kind: string;
  layer_index: number;
  total_neurons: number;
  modified_neuron_count: number;
  max_delta_l2: number;
  max_delta_zscore: number;
  top_modified_indices: number[];
}

export interface ModelWeightDiffResult {
  clean_path: string;
  suspect_path: string;
  final_layer_index: number | null;
  clean_shard_count: number;
  suspect_shard_count: number;
  final_layer_shard: string | null;
  shards: ShardScanSummary[];
  tensor_diffs: TensorWeightDiff[];
  total_modified_neurons: number;
  primary_modified_indices: number[];
  suspicious_tampering_detected: boolean;
  scan_duration_ms: number;
}
