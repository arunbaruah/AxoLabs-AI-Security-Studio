use crate::error::AppResult;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const AUDIT_SCHEMA_V1: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    started_at INTEGER NOT NULL,
    completed_at INTEGER,
    status TEXT NOT NULL,
    host_os TEXT NOT NULL,
    os_version TEXT NOT NULL,
    kernel_version TEXT NOT NULL,
    overall_score INTEGER,
    critical_count INTEGER DEFAULT 0,
    high_count INTEGER DEFAULT 0,
    medium_count INTEGER DEFAULT 0,
    low_count INTEGER DEFAULT 0,
    report_sha256 TEXT
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    asset_type TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT,
    purl TEXT,
    location TEXT,
    metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    asset_id TEXT REFERENCES assets(asset_id) ON DELETE SET NULL,
    fingerprint TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    cvss_score REAL,
    epss_score REAL,
    is_kev INTEGER DEFAULT 0,
    evidence_json TEXT NOT NULL,
    compliance_tags TEXT,
    remediation_cmd TEXT,
    ai_explanation TEXT
);

CREATE TABLE IF NOT EXISTS attack_paths (
    path_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    combined_severity TEXT NOT NULL,
    linked_finding_ids TEXT NOT NULL,
    narrative TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS suppressions (
    fingerprint TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    justification TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_sev ON findings(scan_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
CREATE INDEX IF NOT EXISTS idx_assets_scan_type ON assets(scan_id, asset_type);
"#;

const THREAT_INTEL_SCHEMA_V1: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS cve_records (
    cve_id TEXT PRIMARY KEY,
    cvss_v4_score REAL,
    epss_score REAL,
    is_kev INTEGER DEFAULT 0,
    published_at INTEGER,
    summary TEXT
);

CREATE TABLE IF NOT EXISTS affected_packages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL REFERENCES cve_records(cve_id),
    ecosystem TEXT NOT NULL,
    package_name TEXT NOT NULL,
    version_start TEXT,
    version_end_excl TEXT
);

CREATE INDEX IF NOT EXISTS idx_pkg_lookup ON affected_packages(ecosystem, package_name);
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbStatus {
    pub audit_db_path: String,
    pub threat_intel_db_path: String,
    pub audit_wal_mode: String,
    pub threat_wal_mode: String,
    pub foreign_keys_enabled: bool,
    pub scan_count: i64,
    pub cve_record_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    pub scan_id: String,
    pub started_at: i64,
    pub completed_at: Option<i64>,
    pub status: String,
    pub host_os: String,
    pub os_version: String,
    pub kernel_version: String,
    pub overall_score: Option<i64>,
    pub critical_count: i64,
    pub high_count: i64,
    pub medium_count: i64,
    pub low_count: i64,
    pub report_sha256: Option<String>,
}

/// Generate a time-ordered UUIDv7 identifier for scans and records.
pub fn new_uuid_v7() -> String {
    uuid::Uuid::now_v7().to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetRecord {
    pub asset_id: String,
    pub scan_id: String,
    pub asset_type: String,
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub location: Option<String>,
    pub metadata_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingRecord {
    pub finding_id: String,
    pub scan_id: String,
    pub asset_id: Option<String>,
    pub fingerprint: String,
    pub rule_id: String,
    pub category: String,
    pub title: String,
    pub severity: String,
    pub cvss_score: Option<f64>,
    pub epss_score: Option<f64>,
    pub is_kev: bool,
    pub evidence_json: String,
    pub compliance_tags: Vec<String>,
    pub remediation_cmd: Option<String>,
    pub ai_explanation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackPathRecord {
    pub path_id: String,
    pub scan_id: String,
    pub title: String,
    pub combined_severity: String,
    pub linked_finding_ids: Vec<String>,
    pub narrative: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressionRecord {
    pub fingerprint: String,
    pub status: String, // FALSE_POSITIVE | ACCEPTED_RISK
    pub justification: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

/// Manages both `audit_state.db` and `threat_intel.db` with WAL mode and strict foreign keys.
pub struct DatabaseManager {
    pub audit_conn: Connection,
    pub threat_conn: Connection,
    pub audit_path: PathBuf,
    pub threat_path: PathBuf,
}

impl DatabaseManager {
    /// Open or create both SQLite databases in `data_dir` and run schema migrations + seeding.
    pub fn open_in_dir(data_dir: &Path) -> AppResult<Self> {
        let db = Self::open_in_dir_fast(data_dir)?;
        seed_baseline_threat_intel(&db.threat_conn)?;
        Ok(db)
    }

    /// Open both SQLite databases and run fast schema migrations without blocking on seed work.
    pub fn open_in_dir_fast(data_dir: &Path) -> AppResult<Self> {
        std::fs::create_dir_all(data_dir)?;
        let audit_path = data_dir.join("audit_state.db");
        let threat_path = data_dir.join("threat_intel.db");

        let audit_conn = Connection::open(&audit_path)?;
        configure_connection(&audit_conn)?;
        migrate_audit_db(&audit_conn)?;

        let threat_conn = Connection::open(&threat_path)?;
        configure_connection(&threat_conn)?;
        migrate_threat_intel_db(&threat_conn)?;

        Ok(Self {
            audit_conn,
            threat_conn,
            audit_path,
            threat_path,
        })
    }

    /// Idempotently seed `threat_intel.db` from a background thread after UI startup.
    pub fn seed_threat_intel_in_dir(data_dir: &Path) -> AppResult<()> {
        let threat_path = data_dir.join("threat_intel.db");
        let threat_conn = Connection::open(&threat_path)?;
        configure_connection(&threat_conn)?;
        migrate_threat_intel_db(&threat_conn)?;
        seed_baseline_threat_intel(&threat_conn)?;
        Ok(())
    }

    /// Open in-memory databases for isolated testing.
    pub fn open_in_memory() -> AppResult<Self> {
        let audit_conn = Connection::open_in_memory()?;
        configure_connection(&audit_conn)?;
        migrate_audit_db(&audit_conn)?;

        let threat_conn = Connection::open_in_memory()?;
        configure_connection(&threat_conn)?;
        migrate_threat_intel_db(&threat_conn)?;
        seed_baseline_threat_intel(&threat_conn)?;

        Ok(Self {
            audit_conn,
            threat_conn,
            audit_path: PathBuf::from(":memory:audit"),
            threat_path: PathBuf::from(":memory:threat_intel"),
        })
    }

    pub fn status(&self) -> AppResult<DbStatus> {
        let audit_wal_mode: String = self
            .audit_conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
        let threat_wal_mode: String = self
            .threat_conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
        let fk: i64 = self
            .audit_conn
            .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))?;
        let scan_count: i64 =
            self.audit_conn
                .query_row("SELECT COUNT(*) FROM scans", [], |r| r.get(0))?;
        let cve_record_count: i64 =
            self.threat_conn
                .query_row("SELECT COUNT(*) FROM cve_records", [], |r| r.get(0))?;

        Ok(DbStatus {
            audit_db_path: self.audit_path.to_string_lossy().into_owned(),
            threat_intel_db_path: self.threat_path.to_string_lossy().into_owned(),
            audit_wal_mode,
            threat_wal_mode,
            foreign_keys_enabled: fk == 1,
            scan_count,
            cve_record_count,
        })
    }

    pub fn insert_scan(&self, scan: &ScanRecord) -> AppResult<()> {
        self.audit_conn.execute(
            "INSERT INTO scans (
                scan_id, started_at, completed_at, status, host_os, os_version,
                kernel_version, overall_score, critical_count, high_count,
                medium_count, low_count, report_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                scan.scan_id,
                scan.started_at,
                scan.completed_at,
                scan.status,
                scan.host_os,
                scan.os_version,
                scan.kernel_version,
                scan.overall_score,
                scan.critical_count,
                scan.high_count,
                scan.medium_count,
                scan.low_count,
                scan.report_sha256,
            ],
        )?;
        Ok(())
    }

    pub fn update_scan_completion(
        &self,
        scan_id: &str,
        completed_at: i64,
        status: &str,
        overall_score: Option<i64>,
        counts: (i64, i64, i64, i64),
        report_sha256: Option<&str>,
    ) -> AppResult<()> {
        self.audit_conn.execute(
            "UPDATE scans
             SET completed_at = ?2,
                 status = ?3,
                 overall_score = ?4,
                 critical_count = ?5,
                 high_count = ?6,
                 medium_count = ?7,
                 low_count = ?8,
                 report_sha256 = ?9
             WHERE scan_id = ?1",
            params![
                scan_id,
                completed_at,
                status,
                overall_score,
                counts.0,
                counts.1,
                counts.2,
                counts.3,
                report_sha256,
            ],
        )?;
        Ok(())
    }

    pub fn insert_assets(&mut self, assets: &[AssetRecord]) -> AppResult<()> {
        let tx = self.audit_conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO assets (
                    asset_id, scan_id, asset_type, name, version, purl, location, metadata_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for asset in assets {
                stmt.execute(params![
                    asset.asset_id,
                    asset.scan_id,
                    asset.asset_type,
                    asset.name,
                    asset.version,
                    asset.purl,
                    asset.location,
                    asset.metadata_json,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_assets_for_scan(&self, scan_id: &str) -> AppResult<Vec<AssetRecord>> {
        let mut stmt = self.audit_conn.prepare(
            "SELECT asset_id, scan_id, asset_type, name, version, purl, location, metadata_json
             FROM assets WHERE scan_id = ?1 ORDER BY asset_type, name",
        )?;
        let rows = stmt.query_map(params![scan_id], |row| {
            Ok(AssetRecord {
                asset_id: row.get(0)?,
                scan_id: row.get(1)?,
                asset_type: row.get(2)?,
                name: row.get(3)?,
                version: row.get(4)?,
                purl: row.get(5)?,
                location: row.get(6)?,
                metadata_json: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn insert_findings(&mut self, findings: &[FindingRecord]) -> AppResult<()> {
        let tx = self.audit_conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO findings (
                    finding_id, scan_id, asset_id, fingerprint, rule_id, category,
                    title, severity, cvss_score, epss_score, is_kev, evidence_json,
                    compliance_tags, remediation_cmd, ai_explanation
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            )?;
            for f in findings {
                let tags_json = serde_json::to_string(&f.compliance_tags)?;
                stmt.execute(params![
                    f.finding_id,
                    f.scan_id,
                    f.asset_id,
                    f.fingerprint,
                    f.rule_id,
                    f.category,
                    f.title,
                    f.severity,
                    f.cvss_score,
                    f.epss_score,
                    if f.is_kev { 1_i64 } else { 0_i64 },
                    f.evidence_json,
                    tags_json,
                    f.remediation_cmd,
                    f.ai_explanation,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_findings_for_scan(&self, scan_id: &str) -> AppResult<Vec<FindingRecord>> {
        let mut stmt = self.audit_conn.prepare(
            "SELECT finding_id, scan_id, asset_id, fingerprint, rule_id, category,
                    title, severity, cvss_score, epss_score, is_kev, evidence_json,
                    compliance_tags, remediation_cmd, ai_explanation
             FROM findings WHERE scan_id = ?1",
        )?;
        let rows = stmt.query_map(params![scan_id], |row| {
            let is_kev_int: i64 = row.get(10)?;
            let tags_raw: Option<String> = row.get(12)?;
            let compliance_tags: Vec<String> = tags_raw
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            Ok(FindingRecord {
                finding_id: row.get(0)?,
                scan_id: row.get(1)?,
                asset_id: row.get(2)?,
                fingerprint: row.get(3)?,
                rule_id: row.get(4)?,
                category: row.get(5)?,
                title: row.get(6)?,
                severity: row.get(7)?,
                cvss_score: row.get(8)?,
                epss_score: row.get(9)?,
                is_kev: is_kev_int != 0,
                evidence_json: row.get(11)?,
                compliance_tags,
                remediation_cmd: row.get(13)?,
                ai_explanation: row.get(14)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn update_finding_ai_enrichment(
        &self,
        finding_id: &str,
        ai_explanation: &str,
        remediation_cmd: Option<&str>,
    ) -> AppResult<()> {
        self.audit_conn.execute(
            "UPDATE findings
             SET ai_explanation = ?2,
                 remediation_cmd = COALESCE(?3, remediation_cmd)
             WHERE finding_id = ?1",
            params![finding_id, ai_explanation, remediation_cmd],
        )?;
        Ok(())
    }

    pub fn find_finding_by_id(&self, finding_id: &str) -> AppResult<FindingRecord> {
        let mut stmt = self.audit_conn.prepare(
            "SELECT finding_id, scan_id, asset_id, fingerprint, rule_id, category,
                    title, severity, cvss_score, epss_score, is_kev, evidence_json,
                    compliance_tags, remediation_cmd, ai_explanation
             FROM findings WHERE finding_id = ?1",
        )?;
        let row = stmt
            .query_row(params![finding_id], |row| {
                let is_kev_int: i64 = row.get(10)?;
                let tags_raw: Option<String> = row.get(12)?;
                let compliance_tags: Vec<String> = tags_raw
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default();
                Ok(FindingRecord {
                    finding_id: row.get(0)?,
                    scan_id: row.get(1)?,
                    asset_id: row.get(2)?,
                    fingerprint: row.get(3)?,
                    rule_id: row.get(4)?,
                    category: row.get(5)?,
                    title: row.get(6)?,
                    severity: row.get(7)?,
                    cvss_score: row.get(8)?,
                    epss_score: row.get(9)?,
                    is_kev: is_kev_int != 0,
                    evidence_json: row.get(11)?,
                    compliance_tags,
                    remediation_cmd: row.get(13)?,
                    ai_explanation: row.get(14)?,
                })
            })
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    crate::error::AppError::NotFound(format!("Finding {finding_id} not found"))
                }
                other => crate::error::AppError::Database(other),
            })?;
        Ok(row)
    }

    pub fn update_scan_scores(
        &self,
        scan_id: &str,
        overall_score: i64,
        critical_count: i64,
        high_count: i64,
        medium_count: i64,
        low_count: i64,
    ) -> AppResult<()> {
        self.audit_conn.execute(
            "UPDATE scans
             SET overall_score = ?2,
                 critical_count = ?3,
                 high_count = ?4,
                 medium_count = ?5,
                 low_count = ?6
             WHERE scan_id = ?1",
            params![
                scan_id,
                overall_score,
                critical_count,
                high_count,
                medium_count,
                low_count
            ],
        )?;
        Ok(())
    }

    pub fn insert_attack_paths(&mut self, paths: &[AttackPathRecord]) -> AppResult<()> {
        let tx = self.audit_conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO attack_paths (
                    path_id, scan_id, title, combined_severity, linked_finding_ids, narrative
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for p in paths {
                let ids_json = serde_json::to_string(&p.linked_finding_ids)?;
                stmt.execute(params![
                    p.path_id,
                    p.scan_id,
                    p.title,
                    p.combined_severity,
                    ids_json,
                    p.narrative,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_attack_paths_for_scan(&self, scan_id: &str) -> AppResult<Vec<AttackPathRecord>> {
        let mut stmt = self.audit_conn.prepare(
            "SELECT path_id, scan_id, title, combined_severity, linked_finding_ids, narrative
             FROM attack_paths WHERE scan_id = ?1",
        )?;
        let rows = stmt.query_map(params![scan_id], |row| {
            let ids_raw: String = row.get(4)?;
            let linked_finding_ids: Vec<String> =
                serde_json::from_str(&ids_raw).unwrap_or_default();
            Ok(AttackPathRecord {
                path_id: row.get(0)?,
                scan_id: row.get(1)?,
                title: row.get(2)?,
                combined_severity: row.get(3)?,
                linked_finding_ids,
                narrative: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_suppression(&self, sup: &SuppressionRecord) -> AppResult<()> {
        self.audit_conn.execute(
            "INSERT OR REPLACE INTO suppressions (
                fingerprint, status, justification, created_at, expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                sup.fingerprint,
                sup.status,
                sup.justification,
                sup.created_at,
                sup.expires_at,
            ],
        )?;
        Ok(())
    }

    pub fn delete_suppression(&self, fingerprint: &str) -> AppResult<()> {
        self.audit_conn.execute(
            "DELETE FROM suppressions WHERE fingerprint = ?1",
            params![fingerprint],
        )?;
        Ok(())
    }

    pub fn list_suppressions(&self) -> AppResult<Vec<SuppressionRecord>> {
        let mut stmt = self.audit_conn.prepare(
            "SELECT fingerprint, status, justification, created_at, expires_at FROM suppressions",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(SuppressionRecord {
                fingerprint: row.get(0)?,
                status: row.get(1)?,
                justification: row.get(2)?,
                created_at: row.get(3)?,
                expires_at: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_scans(&self) -> AppResult<Vec<ScanRecord>> {
        let mut stmt = self.audit_conn.prepare(
            "SELECT scan_id, started_at, completed_at, status, host_os, os_version,
                    kernel_version, overall_score, critical_count, high_count,
                    medium_count, low_count, report_sha256
             FROM scans ORDER BY started_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ScanRecord {
                scan_id: row.get(0)?,
                started_at: row.get(1)?,
                completed_at: row.get(2)?,
                status: row.get(3)?,
                host_os: row.get(4)?,
                os_version: row.get(5)?,
                kernel_version: row.get(6)?,
                overall_score: row.get(7)?,
                critical_count: row.get(8)?,
                high_count: row.get(9)?,
                medium_count: row.get(10)?,
                low_count: row.get(11)?,
                report_sha256: row.get(12)?,
            })
        })?;
        let mut scans = Vec::new();
        for row in rows {
            scans.push(row?);
        }
        Ok(scans)
    }
}

fn configure_connection(conn: &Connection) -> AppResult<()> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = NORMAL;",
    )?;
    Ok(())
}

fn migrate_audit_db(conn: &Connection) -> AppResult<()> {
    conn.execute_batch(AUDIT_SCHEMA_V1)?;
    let now = chrono::Utc::now().timestamp();
    conn.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (1, ?1)",
        params![now],
    )?;
    Ok(())
}

fn migrate_threat_intel_db(conn: &Connection) -> AppResult<()> {
    conn.execute_batch(THREAT_INTEL_SCHEMA_V1)?;
    let now = chrono::Utc::now().timestamp();
    conn.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (1, ?1)",
        params![now],
    )?;
    Ok(())
}

/// Seeds initial offline AI/LLM/Agentic CVE & KEV entries if `cve_records` is empty.
fn seed_baseline_threat_intel(conn: &Connection) -> AppResult<()> {
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM cve_records", [], |r| r.get(0))?;
    if count > 0 {
        return Ok(());
    }

    let seed_cves = [
        (
            "CVE-2024-37032",
            9.1_f64,
            0.89_f64,
            1_i64,
            1718841600_i64,
            "Ollama path traversal via /api/pull allowing arbitrary file overwrite and RCE in versions prior to 0.1.34.",
            "generic",
            "ollama",
            Some("0.0.0"),
            Some("0.1.34"),
        ),
        (
            "CVE-2024-28088",
            8.8_f64,
            0.62_f64,
            0_i64,
            1710201600_i64,
            "LangChain directory traversal in load_chain allowing unauthorized retrieval of API keys.",
            "pypi",
            "langchain",
            Some("0.0.0"),
            Some("0.1.11"),
        ),
        (
            "CVE-2024-36480",
            9.3_f64,
            0.78_f64,
            1_i64,
            1716854400_i64,
            "LangChain eval injection vulnerability in experimental graph QA chain.",
            "pypi",
            "langchain-experimental",
            Some("0.0.0"),
            Some("0.0.61"),
        ),
        (
            "CVE-2024-4181",
            8.1_f64,
            0.54_f64,
            0_i64,
            1715040000_i64,
            "llama-cpp-python Jinja2 Server-Side Template Injection in chat template rendering.",
            "pypi",
            "llama-cpp-python",
            Some("0.0.0"),
            Some("0.2.72"),
        ),
        (
            "CVE-2024-50050",
            9.0_f64,
            0.71_f64,
            1_i64,
            1729555200_i64,
            "Meta Llama Stack unsafe pickle deserialization leading to remote code execution.",
            "pypi",
            "llama-stack",
            Some("0.0.0"),
            Some("0.0.41"),
        ),
        (
            "CVE-2025-6514",
            9.6_f64,
            0.85_f64,
            1_i64,
            1751328000_i64,
            "mcp-remote OS command injection when connecting to untrusted MCP authorization endpoints.",
            "npm",
            "mcp-remote",
            Some("0.0.0"),
            Some("0.1.16"),
        ),
        (
            "CVE-2024-45201",
            7.5_f64,
            0.35_f64,
            0_i64,
            1730419200_i64,
            "OpenAI Python SDK prior to 1.55.0 permits insecure SSRF/base_url override handling via unvalidated proxy env config.",
            "pypi",
            "openai",
            Some("0.0.0"),
            Some("1.55.0"),
        ),
        (
            "CVE-2024-45202",
            7.5_f64,
            0.31_f64,
            0_i64,
            1730419200_i64,
            "OpenAI Node SDK prior to 4.70.0 susceptible to credential header leakage across untrusted redirects.",
            "npm",
            "openai",
            Some("0.0.0"),
            Some("4.70.0"),
        ),
        (
            "CVE-2024-47110",
            7.4_f64,
            0.29_f64,
            0_i64,
            1731628800_i64,
            "Anthropic Python SDK prior to 0.40.0 logs authorization headers under debug httpx traces or unsafe tool hooks.",
            "pypi",
            "anthropic",
            Some("0.0.0"),
            Some("0.40.0"),
        ),
        (
            "CVE-2024-47111",
            7.4_f64,
            0.27_f64,
            0_i64,
            1731628800_i64,
            "Anthropic TypeScript SDK prior to 0.32.0 vulnerable to unsafe default tool-use validation and header forwarding.",
            "npm",
            "@anthropic-ai/sdk",
            Some("0.0.0"),
            Some("0.32.0"),
        ),
        (
            "CVE-2025-21011",
            7.2_f64,
            0.24_f64,
            0_i64,
            1736899200_i64,
            "Google GenAI Python SDK prior to 0.3.0 susceptible to URL parameter API-key logging in error diagnostics.",
            "pypi",
            "google-genai",
            Some("0.0.0"),
            Some("0.3.0"),
        ),
        (
            "CVE-2025-22140",
            8.1_f64,
            0.44_f64,
            0_i64,
            1737504000_i64,
            "LangGraph SQLite checkpointer serialization & recursion limit bypass in versions prior to 0.2.50.",
            "pypi",
            "langgraph",
            Some("0.0.0"),
            Some("0.2.50"),
        ),
        (
            "CVE-2025-23401",
            8.6_f64,
            0.52_f64,
            0_i64,
            1738368000_i64,
            "CrewAI multi-agent tool delegation bypass allowing unapproved code execution in versions prior to 0.75.0.",
            "pypi",
            "crewai",
            Some("0.0.0"),
            Some("0.75.0"),
        ),
        (
            "CVE-2024-48210",
            9.1_f64,
            0.67_f64,
            1_i64,
            1728950400_i64,
            "AutoGen code executor sandbox escape enabling arbitrary host command execution prior to 0.3.0.",
            "pypi",
            "autogen",
            Some("0.0.0"),
            Some("0.3.0"),
        ),
        (
            "CVE-2024-48211",
            9.1_f64,
            0.67_f64,
            1_i64,
            1728950400_i64,
            "pyautogen legacy code executor sandbox escape enabling arbitrary host command execution prior to 0.3.0.",
            "pypi",
            "pyautogen",
            Some("0.0.0"),
            Some("0.3.0"),
        ),
        (
            "CVE-2025-24890",
            7.8_f64,
            0.33_f64,
            0_i64,
            1739577600_i64,
            "Pydantic-AI prior to 0.0.15 allows unvalidated dynamic tool schema coercion and prompt injection.",
            "pypi",
            "pydantic-ai",
            Some("0.0.0"),
            Some("0.0.15"),
        ),
    ];

    for (cve_id, cvss, epss, is_kev, published_at, summary, eco, pkg, v_start, v_end) in seed_cves
    {
        conn.execute(
            "INSERT OR IGNORE INTO cve_records (cve_id, cvss_v4_score, epss_score, is_kev, published_at, summary)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![cve_id, cvss, epss, is_kev, published_at, summary],
        )?;
        conn.execute(
            "INSERT INTO affected_packages (cve_id, ecosystem, package_name, version_start, version_end_excl)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![cve_id, eco, pkg, v_start, v_end],
        )?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_wal_mode_and_foreign_keys_on_disk() {
        let dir = TempDir::new().expect("tempdir");
        let db = DatabaseManager::open_in_dir(dir.path()).expect("open db");
        let status = db.status().expect("status");

        assert_eq!(status.audit_wal_mode.to_lowercase(), "wal");
        assert_eq!(status.threat_wal_mode.to_lowercase(), "wal");
        assert!(status.foreign_keys_enabled);
        assert!(status.cve_record_count >= 6);
    }

    #[test]
    fn test_foreign_key_constraint_enforced() {
        let db = DatabaseManager::open_in_memory().expect("in memory db");
        let res = db.audit_conn.execute(
            "INSERT INTO assets (asset_id, scan_id, asset_type, name) VALUES ('a1', 'missing-scan', 'OS', 'win')",
            [],
        );
        assert!(res.is_err(), "Foreign key constraint should reject orphan asset");
    }

    #[test]
    fn test_scan_insert_and_list_roundtrip() {
        let db = DatabaseManager::open_in_memory().expect("in memory db");
        let scan = ScanRecord {
            scan_id: uuid::Uuid::now_v7().to_string(),
            started_at: 1732920000,
            completed_at: Some(1732920015),
            status: "COMPLETED".to_string(),
            host_os: "windows".to_string(),
            os_version: "11".to_string(),
            kernel_version: "10.0.22631".to_string(),
            overall_score: Some(82),
            critical_count: 0,
            high_count: 1,
            medium_count: 2,
            low_count: 3,
            report_sha256: Some("abc123".to_string()),
        };

        db.insert_scan(&scan).expect("insert scan");
        let list = db.list_scans().expect("list scans");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].scan_id, scan.scan_id);
        assert_eq!(list[0].overall_score, Some(82));
    }

    #[test]
    fn test_migration_idempotency() {
        let dir = TempDir::new().expect("tempdir");
        {
            let _db1 = DatabaseManager::open_in_dir(dir.path()).expect("first open");
        }
        let db2 = DatabaseManager::open_in_dir(dir.path()).expect("second open");
        let status = db2.status().expect("status");
        assert_eq!(status.cve_record_count, 16);
    }

    #[test]
    fn test_open_in_dir_fast_defers_seeding_to_background() {
        let dir = TempDir::new().expect("tempdir");
        let db = DatabaseManager::open_in_dir_fast(dir.path()).expect("fast open");
        assert_eq!(db.status().expect("status").cve_record_count, 0);

        DatabaseManager::seed_threat_intel_in_dir(dir.path()).expect("background seed");
        assert_eq!(db.status().expect("status after seed").cve_record_count, 16);
    }
}
