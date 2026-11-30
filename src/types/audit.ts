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

export type ByokProvider = "gemini" | "openai" | "anthropic";
