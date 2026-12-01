# Build Progress — Local-First AI Security Audit Platform

## Phase Checklist
- [x] Phase 0: Project Scaffolding, Security Boundaries & Persistence
- [x] Phase 1: Core Read-Only Telemetry Collectors (OS, Network & Software)
- [x] Phase 2: AI Agent, MCP, Local LLM & Safe Model Scanners
- [x] Phase 3: Deterministic Rule Engine, Threat Intel & Attack Path Correlation
- [x] Phase 4: Pre-Flight Redaction Pipeline & Hybrid AI Reasoning Layer
- [x] Phase 5: Production React UI, Pre-Flight Checker & Export Engine
- [x] Phase 6: Frontier AI & Remote MCP Coverage
- [x] Phase 7: Guided Remediation Pack, Quarantine & Severity Filtering
- [x] Phase 8: Open-Core Dual Licensing, Offline Ed25519 Gate, CLI, AI-BOM & Org Policies
- [x] Phase 10: Model Provenance & Lazarus Weight-Space Backdoor Detection (AI-MOD-003 & AI-MOD-004)

## Phase Logs

### Phase 0: Project Scaffolding, Security Boundaries & Persistence — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T06:55:10+05:30
- **Verification:** `cargo check --workspace`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace` (4/4 passed), `npm.cmd run typecheck`, `npm.cmd run build`.

### Phase 1: Core Read-Only Telemetry Collectors (OS, Network & Software) — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T07:01:30+05:30
- **Verification:** `cargo check --workspace`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace` (13/13 passed), `npm.cmd run typecheck`, `npm.cmd run build`.

### Phase 2: AI Agent, MCP, Local LLM & Safe Model Scanners — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T07:06:30+05:30
- **Verification:** `cargo check --workspace`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace` (21/21 passed), `npm.cmd run typecheck`, `npm.cmd run build`.

### Phase 3: Deterministic Rule Engine, Threat Intel & Attack Path Correlation — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T07:15:30+05:30
- **Verification:** `cargo check --workspace`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace` (28/28 passed), `npm.cmd run typecheck`, `npm.cmd run build`.

### Phase 4: Pre-Flight Redaction Pipeline & Hybrid AI Reasoning Layer — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T07:20:00+05:30
- **Verification:** `cargo check --workspace`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace` (33/33 passed), `npm.cmd run typecheck`, `npm.cmd run build`.

### Phase 5: Production React UI, Pre-Flight Checker & Export Engine — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T07:26:00+05:30
- **Files Created/Modified:**
  - `crates/aegis-core/src/reporting/mod.rs`, `pdf_html.rs`, `sarif_json.rs`, `sbom.rs`
  - `crates/aegis-core/src/lib.rs`, `src-tauri/src/lib.rs` (`export_report`)
  - `src/types/audit.ts`, `src/hooks/useTauri.ts`, `src/utils/auditMetrics.ts`
  - `src/components/dashboard/ExecutiveDashboard.tsx`, `attack-paths/AttackPathGraph.tsx`, `findings/FindingsExplorer.tsx`, `drift/DriftView.tsx`, `preflight/PreflightChecker.tsx`, `settings/SettingsView.tsx`, `src/App.tsx`
  - `tests/frontend_metrics.test.ts`
- **Verification:**
  - `cargo check --workspace`: passed (0 errors)
  - `cargo clippy --workspace -- -D warnings`: passed (0 warnings)
  - `cargo test --workspace`: 36/36 Rust tests passed (3 new Phase 5 tests covering HTML/PDF Sanitize toggle + zero-leak + SHA-256, SARIF 2.1.0 schema compliance, CycloneDX 1.5 SBOM PURL components)
  - `npm.cmd run typecheck` & `npm.cmd run build`: passed (0 errors)
  - `node --test tests/frontend_metrics.test.ts`: 3/3 TypeScript tests passed

### Phase 6: Frontier AI & Remote MCP Coverage — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T07:48:45+05:30
- **Files Modified:**
  - `crates/aegis-core/src/collectors/ai_collector.rs` (remote `http`/`sse` MCP parsing, unencrypted `http://`, auth-header checks, shadow-domain detection, Frontier SDK discovery, agent loop/budget YAML/JSON parsing)
  - `crates/aegis-core/src/collectors/software_collector.rs` (`package.json` & `pyproject.toml` dependency/PURL parsing)
  - `crates/aegis-core/src/collectors/secrets_scanner.rs` (agent YAML/JSON config scanning for plaintext API keys)
  - `crates/aegis-core/src/collectors/mod.rs` (parallel `discover_agent_configs` collection)
  - `crates/aegis-core/src/db/mod.rs` (16 offline baseline CVE/KEV records covering `openai`, `anthropic`, `google-genai`, `langchain`, `langgraph`, `crewai`, `autogen`, `pydantic-ai`)
  - `crates/aegis-core/src/engine/cve_matcher.rs`, `attack_path.rs`, `rule_evaluator.rs` (`AI-MCP-004`, `AI-MCP-005`, `AI-MCP-006`, `AI-MCP-007`, `AI-AGT-001`, preflight checks, OWASP ASI01–ASI10 & MCP01–MCP10 mapping)
  - `src-tauri/rules/ai_mcp_agents.yaml`
  - `src/utils/auditMetrics.ts`, `src/components/dashboard/ExecutiveDashboard.tsx`, `tests/frontend_metrics.test.ts` (OWASP MCP01–MCP10 dashboard matrix)
- **Verification:**
  - `cargo check --workspace`: passed (0 errors)
  - `cargo clippy --workspace -- -D warnings`: passed (0 warnings)
  - `cargo test --workspace`: 41/41 Rust tests passed (5 new Phase 6 unit tests covering remote `http`/`sse` MCP auditing, Frontier SDK discovery & CVE matching, `.env`/agent plaintext API key cross-check, and agent `max_iterations`/token-budget guardrails)
  - `npm.cmd run typecheck` & `npm.cmd run build`: passed (0 errors)
  - `node --test tests/frontend_metrics.test.ts`: 4/4 TypeScript tests passed

### Phase 7: Guided Remediation Pack, Quarantine & Severity Filtering — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T14:12:15+05:30
- **Files Created/Modified:**
  - `crates/aegis-core/src/remediation/mod.rs` (validated Chrome/Edge extension deep-links, non-destructive `~/.axolabs/quarantine/<uuid>/` file quarantine + `manifest.json` + restore, deterministic unified diff preview + timestamped `.bak` config patching, targeted live socket exposure verification)
  - `crates/aegis-core/src/lib.rs`, `crates/aegis-core/src/db/mod.rs` (`find_finding_by_id`, `update_scan_scores`)
  - `crates/aegis-core/src/reporting/mod.rs` (`filter_findings_by_min_severity`, severity-filtered HTML/SARIF/JSON export)
  - `src-tauri/src/lib.rs` (`bulk_upsert_suppressions`, live score recalculation on suppression changes, `open_browser_extension_settings`, `quarantine_file`, `restore_quarantined_file`, `list_quarantined_files`, `preview_config_patch`, `apply_config_patch`, `verify_finding_fix`, severity-filtered `export_report`)
  - `src/types/audit.ts`, `src/hooks/useTauri.ts`, `src/App.tsx`, `src/components/dashboard/ExecutiveDashboard.tsx`, `src/components/findings/FindingsExplorer.tsx`, `src/components/settings/SettingsView.tsx`
- **Verification:**
  - `cargo clippy --workspace -- -D warnings`: passed (0 warnings)
  - `cargo test --workspace`: 51/51 Rust tests passed (including `extension_id` injection validation, quarantine + restore round-trip, diff preview + `.bak` backup creation, and severity-filtered report generation)
  - `npx.cmd tsc --noEmit` & `npm.cmd run build`: passed (0 errors)
  - `node --test tests/frontend_metrics.test.ts`: 4/4 TypeScript tests passed

### Phase 8: Open-Core Dual Licensing, Offline Ed25519 Gate, CLI, AI-BOM & Org Policies — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T14:38:30+05:30
- **Files Created/Modified:**
  - `LICENSE`, `COMMERCIAL_LICENSE.md`, `.gitignore`, `Cargo.toml`, `package.json`, `README.md` (AGPL-3.0-only dual-licensing documentation & private key exclusions)
  - `crates/license/Cargo.toml`, `crates/license/src/lib.rs`, `crates/license/src/bin/axolabs-keygen.rs` (100% offline Ed25519 `AXO1.<payload>.<sig>` verifier, `DEV_PLACEHOLDER_PUBKEY_B64` / `AXOLABS_LICENSE_PUBKEY` build env var support, `~/.axolabs/license.key` storage, standalone developer keygen/signer binary)
  - `crates/aegis-core/src/collectors/model_scanner.rs`, `crates/aegis-core/src/reporting/sbom.rs`, `crates/aegis-core/src/reporting/mod.rs` (streaming SHA-256 model hashing and CycloneDX 1.6 AI-BOM generator `axolabs_security_audit_<id>.aibom.cdx.json`)
  - `crates/aegis-core/src/engine/org_policy.rs`, `crates/aegis-core/src/engine/mod.rs` (`~/.axolabs/org_policy.yaml` schema, approved extension allowlists, banned AI providers/MCP domains, disk encryption enforcement, `ORG-POL-001` / `ORG-POL-002` evaluation)
  - `crates/axolabs-cli/Cargo.toml`, `crates/axolabs-cli/src/main.rs` (headless `axolabs-audit` CLI with `scan`, `--format json|sarif|html|aibom`, `--fail-on`, `--policy`, `--sanitize`, and `license status|activate`)
  - `src-tauri/src/lib.rs`, `src/types/audit.ts`, `src/hooks/useTauri.ts`, `src/App.tsx`, `src/components/dashboard/ExecutiveDashboard.tsx`, `src/components/findings/FindingsExplorer.tsx`, `src/components/settings/SettingsView.tsx` (Enterprise feature IPC gates, non-intrusive `"Enterprise Feature"` UI badges, CycloneDX 1.6 AI-BOM export, License & Edition card, Custom Organization Policy Profile editor)
- **Verification:**
  - `cargo clippy --workspace -- -D warnings`: passed (0 warnings)
  - `cargo test --workspace`: 56/56 Rust tests passed (`aegis-core` 53, `license` 2, `axolabs-cli` 1)
  - `npx.cmd tsc --noEmit` & `npm.cmd run build`: passed (0 errors)
  - `node --test tests/frontend_metrics.test.ts`: 4/4 TypeScript tests passed
  - `axolabs-keygen --help` and `axolabs-audit license status`: verified working

### Phase 10: Model Provenance & Lazarus Weight-Space Backdoor Detection (`AI-MOD-003` & `AI-MOD-004`) — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T14:57:00+05:30
- **Files Created/Modified:**
  - `src-tauri/rules/model_provenance.json`, `crates/aegis-core/src/collectors/model_provenance.rs` (bundled official publisher SHA-256 manifest for Gemma/Qwen/Llama/Nemotron + `~/.axolabs/model_provenance.json` user override loader + verifier)
  - `crates/aegis-core/Cargo.toml`, `crates/aegis-core/src/collectors/weight_inspector.rs` (zero-execution `memmap2` `.safetensors` inspector for F32/F16/BF16 final Transformer MLP layers, streaming neuron L2 norm MAD modified z-score outlier scanner `AI-MOD-004`, and `diff_model_weights` reference comparator)
  - `crates/aegis-core/src/collectors/model_scanner.rs`, `crates/aegis-core/src/reporting/sbom.rs` (shared 8 MB buffered streaming SHA-256 hashing across model scans and AI-BOM generation)
  - `src-tauri/rules/ai_endpoints_models.yaml`, `src-tauri/rules/attack_paths.yaml`, `crates/aegis-core/src/engine/rule_evaluator.rs`, `crates/aegis-core/src/engine/drift_engine.rs`, `crates/aegis-core/src/engine/attack_path.rs` (`AI-MOD-003` provenance mismatch, `AI-MOD-004` weight outlier spikes, post-deployment `MODEL_FILE` SHA-256 drift detection, and `AP-003` Sleeper Agent RCE chaining)
  - `src-tauri/src/lib.rs`, `crates/axolabs-cli/src/main.rs`, `src/types/audit.ts`, `src/hooks/useTauri.ts`, `src/components/preflight/PreflightChecker.tsx`, `src/components/attack-paths/AttackPathGraph.tsx` (`inspect_model_weights` / `diff_model_weights` IPC commands, Pre-Flight **Model Weight Inspector (Lazarus Check)** UI, and `axolabs-audit inspect-model` CLI command)
- **Verification:**
  - `cargo clippy --workspace -- -D warnings`: passed (0 warnings)
  - `cargo test --workspace`: 61/61 Rust tests passed (`aegis-core` 58 including clean/Lazarus/diff/F16-BF16/provenance/drift/`AP-003` tests, `license` 2, `axolabs-cli` 1)
  - `npx.cmd tsc --noEmit` & `npm.cmd run build`: passed (0 errors)
  - `node --test tests/frontend_metrics.test.ts`: 4/4 TypeScript tests passed
  - `axolabs-audit inspect-model --help`: verified working

### Phase 10b: Sharded Model Folder Support (`AI-MOD-003` & `AI-MOD-004`) — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T15:23:00+05:30
- **Files Modified:**
  - `crates/aegis-core/src/collectors/weight_inspector.rs` (directory `.safetensors` discovery, `model.safetensors.index.json` `weight_map` completeness + global final-layer shard lookup, lightweight JSON-header fallback, per-shard 8 MB streaming SHA-256 provenance digest list, sharded folder support in `diff_model_weights`, and synthetic 2-shard folder inspection & diff unit test)
  - `src-tauri/src/lib.rs`, `crates/axolabs-cli/src/main.rs` (`inspect_model_weights(target_path)` and `axolabs-audit inspect-model <FILE_OR_FOLDER> [--reference <CLEAN_FILE_OR_FOLDER>]`)
  - `src/types/audit.ts`, `src/hooks/useTauri.ts`, `src/components/preflight/PreflightChecker.tsx` (**Browse File** + **Browse Folder** buttons via `@tauri-apps/plugin-dialog`, **Shards Scanned** badge, missing-shard warnings, and collapsible per-shard SHA-256 provenance digest panel)
- **Verification:**
  - `cargo clippy --workspace -- -D warnings`: passed (0 warnings)
  - `cargo test --workspace`: 62/62 Rust tests passed (`aegis-core` 59 including `test_sharded_model_folder_inspection_and_diff_across_shards`, `license` 2, `axolabs-cli` 1)
  - `npx.cmd tsc --noEmit` & `npm.cmd run build`: passed (0 errors)
  - `node --test tests/frontend_metrics.test.ts`: 4/4 TypeScript tests passed
  - `axolabs-audit inspect-model --help`: verified `<FILE_OR_FOLDER>` and `--reference <CLEAN_FILE_OR_FOLDER>`

### Core Crate Rename & UI Busy States Refactor — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T15:47:00+05:30
- **Files Created/Modified:**
  - Renamed `crates/aegis-core` -> `crates/axolabs-core` (`axolabs_core::`) across `Cargo.toml`, `crates/axolabs-core/Cargo.toml`, `crates/axolabs-cli/Cargo.toml`, `crates/axolabs-cli/src/main.rs`, `src-tauri/Cargo.toml`, and `src-tauri/src/lib.rs`
  - Added `scan_agentic_project_folder`, `test_local_sidecar_connection`, and `import_org_policy_file` IPC/core support
  - Created `src/components/common/Spinner.tsx` and wired `<Spinner />` + `try / finally` busy states across `App.tsx`, `ExecutiveDashboard.tsx`, `DriftView.tsx`, `PreflightChecker.tsx`, `FindingsExplorer.tsx`, and `SettingsView.tsx`
- **Verification:**
  - `cargo clippy --workspace -- -D warnings`: passed (0 warnings)
  - `cargo test --workspace`: 62/62 Rust tests passed (`axolabs-core` 59, `license` 2, `axolabs-cli` 1)
  - `npx.cmd tsc --noEmit` & `npm.cmd run build`: passed (0 errors)
  - `node --test tests/frontend_metrics.test.ts`: 4/4 TypeScript tests passed
  - `cargo run --bin axolabs-audit -- --help`: verified clean execution against `axolabs-core`

### Pre-Flight & Lazarus Standalone Report Export — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T16:15:00+05:30
- **Files Created/Modified:**
  - `crates/axolabs-core/src/reporting/preflight_lazarus.rs`, `crates/axolabs-core/src/reporting/mod.rs`, `crates/axolabs-core/src/reporting/pdf_html.rs` (print-ready `@media print` HTML & structured JSON generators with mandatory 4-stage redaction, `SAFE / CAUTION / DANGEROUS` and `CLEAN / SUSPECTED BACKDOOR` verdicts, per-shard SHA-256 provenance digest table, `axolabs_preflight_<slug>_<ts>` & `axolabs_lazarus_audit_<slug>_<ts>` filenames, and `Report Content SHA-256` footers)
  - `crates/axolabs-core/src/engine/rule_evaluator.rs`, `crates/axolabs-core/src/collectors/weight_inspector.rs` (`files_scanned`, `detected_frameworks`, `scanned_at`, and diff-mode `shards` provenance digests)
  - `src-tauri/src/lib.rs`, `src/hooks/useTauri.ts`, `src/types/audit.ts`, `src/App.tsx`, `src/components/preflight/PreflightChecker.tsx` (`export_preflight_report`, `export_lazarus_report`, `save_exported_report_file`, Enterprise `pdf_sarif` gating on Print/Save PDF, `<Spinner />` states, native Save dialog + saved path toast)
- **Verification:**
  - `cargo clippy --workspace -- -D warnings`: passed (0 warnings)
  - `cargo test --workspace`: 64/64 Rust tests passed (`axolabs-core` 61 including Pre-Flight & Lazarus HTML/JSON redaction + SHA-256 tests, `license` 2, `axolabs-cli` 1)
  - `npx.cmd tsc --noEmit` & `npm.cmd run build`: passed (0 errors)
  - `node --test tests/frontend_metrics.test.ts`: 4/4 TypeScript tests passed

### Light & Dark Mode Theme Support — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T16:23:30+05:30
- **Files Created/Modified:**
  - `src/index.css`, `index.html`, `src/context/ThemeContext.tsx`, `src/main.tsx` (Tailwind v4 `@custom-variant dark (&:where(.dark, .dark *));`, blocking `<head>` startup theme script preventing flash-of-wrong-theme, `ThemeProvider` & `useTheme()` persisting `axolabs_theme` with `"dark"` default)
  - `src/App.tsx`, `src/utils/auditMetrics.ts`, `src/components/dashboard/ExecutiveDashboard.tsx`, `src/components/findings/FindingsExplorer.tsx`, `src/components/preflight/PreflightChecker.tsx`, `src/components/attack-paths/AttackPathGraph.tsx`, `src/components/drift/DriftView.tsx`, `src/components/settings/SettingsView.tsx` (header Sun/Moon toggle, dual-theme badges/cards/tables/modals/code-blocks, theme-aware `<ReactFlow colorMode={theme}>` & edge/node colors)
- **Verification:**
  - `npx.cmd tsc --noEmit` & `npm.cmd run build`: passed (0 errors, 2.99s)
  - `node --test tests/frontend_metrics.test.ts`: 4/4 TypeScript tests passed

### User Guide & Interactive Testing Manual — `[x] COMPLETED`
- **Timestamp:** 2026-11-30T16:40:30+05:30
- **Files Created/Modified:**
  - `docs/USER_GUIDE.md` (9-section walkthrough covering Community vs. Enterprise editions, Host Security Score & OWASP `ASI01–ASI10` / `MCP01–MCP10` matrices, Findings Guided Remediation, Attack Paths & Drift View, Pre-Flight Config/Agentic App & Sharded Lazarus Inspector, AI Vault / `org_policy.yaml` / `AXO1` Licensing, Export Engine & AI-BOM, `axolabs-audit` CLI reference, and 10-minute QA verification checklist)
  - `docs/screenshots/01-dashboard-overview.png` through `docs/screenshots/09-export-dialog-and-report.png` (9 sanitized 1440px Retina dark-mode screenshots captured from the live React UI using synthetic fixtures)
  - `README.md` (added top link to `docs/USER_GUIDE.md`)
- **Verification:**
  - Verified all 9 PNG screenshots in `docs/USER_GUIDE.md` exist, carry valid PNG headers, and show zero private keys/personal files/real hostnames
  - Verified `README.md` link target exists
  - Rendered formatted PDF edition (`docs/USER_GUIDE.pdf`, 16 A4 pages, ~2.96 MB) with embedded screenshots, TOC anchors, and wrapped code blocks; linked from `README.md`.
