# AxoLabs AI Security Studio — User Guide & Interactive Testing Manual

Welcome to **AxoLabs AI Security Studio**, a 100% local-first, zero-telemetry Host & AI Security Audit Platform built in Rust, Tauri v2, and React.

Everything in this guide walks you step-by-step through auditing workstations, MCP servers, autonomous AI agents, browser extensions, CVE/KEV software supply chains, and `.safetensors` model checkpoints — ending with a **10-Minute Hands-On Verification Checklist** using safe synthetic inputs.

---

## Table of Contents

1. [Introduction & Editions](#1-introduction--editions)
2. [Getting Started & Running Your First Audit](#2-getting-started--running-your-first-audit)
3. [Exploring Findings & Guided Remediation](#3-exploring-findings--guided-remediation)
4. [Attack Paths & Drift Detection](#4-attack-paths--drift-detection)
5. [Pre-Flight Check: Configs, Agentic Apps & Lazarus Model Weights](#5-pre-flight-check-configs-agentic-apps--lazarus-model-weights)
6. [AI Enrichment, Vault, Custom Policies & Licensing](#6-ai-enrichment-vault-custom-policies--licensing)
7. [Exporting Audit Reports & CycloneDX 1.6 AI-BOM](#7-exporting-audit-reports--cyclonedx-16-ai-bom)
8. [Enterprise Headless CLI Reference (`axolabs-audit`)](#8-enterprise-headless-cli-reference-axolabs-audit)
9. [10-Minute Hands-On Feature Verification Checklist](#9-10-minute-hands-on-feature-verification-checklist)

---

## 1. Introduction & Editions

AxoLabs AI Security Studio inspects your workstation **deterministically and offline**:
- **Zero telemetry:** Scan data, SQLite databases (`~/.axolabs/` or OS app data), and Stronghold key vaults stay strictly on your machine.
- **No silent auto-execution:** Remediation follows strict **Human-in-the-Loop (HITL)** guardrails — files are never deleted or modified without explicit preview and confirmation.
- **Light & Dark Mode:** Switch anytime using the **Sun / Light** or **Moon / Dark** button in the top-right header (`axolabs_theme` in browser storage, defaulting to Dark Mode).

### Community Edition vs. Enterprise Edition

| Capability | Community Edition (`AGPL-3.0-only`) | Enterprise Edition (Offline `AXO1` License) |
|---|---|---|
| Full Host, Socket, Extension & Software CVE/KEV Audit | Unlocked | Unlocked |
| MCP, Shadow AI, Secret & Pickle/PyTorch/GGUF Collectors | Unlocked | Unlocked |
| OWASP Agentic (`ASI01–ASI10`) & MCP (`MCP01–MCP10`) Matrices | Unlocked | Unlocked |
| Attack-Path Correlation (`AP-001`–`AP-003`) & Drift View | Unlocked | Unlocked |
| Pre-Flight Config / Folder Dropzone & Lazarus Weight Inspector | Unlocked | Unlocked |
| Single-Finding Suppression, File Quarantine Vault & Browser Deep-Links | Unlocked | Unlocked |
| Standalone HTML & JSON Exports (Dashboard, Pre-Flight, Lazarus) | Unlocked | Unlocked |
| Local `llama-server` Sidecar + 4-Stage Redactor | Unlocked | Unlocked |
| **Print / Save PDF** & **SARIF 2.1.0** Exports | Locked | Unlocked (`pdf_sarif`) |
| **CycloneDX 1.6 AI-BOM** Export (`axolabs-audit --format aibom`) | Locked | Unlocked (`aibom`) |
| **Bulk Suppress Selected** & **Guided Config Auto-Patcher** | Locked | Unlocked (`auto_patch`) |
| **BYOK Frontier LLMs** (Gemini, OpenAI, Anthropic via Stronghold Vault) | Locked | Unlocked (`byok_llm`) |
| **Custom Organization Policy** (`org_policy.yaml`) | Locked | Unlocked (`org_policy`) |
| **Headless CI/CD CLI** (`axolabs-audit`) | Locked | Unlocked (`cli`) |

---

## 2. Getting Started & Running Your First Audit

![Dashboard Overview](screenshots/01-dashboard-overview.png)

### Running an Audit
1. Launch **AxoLabs AI Security Studio**. The dashboard opens immediately without blocking on background vault or LLM checks.
2. To inspect past runs without rescanning, use the **Load saved scan** selector in the top header bar.
3. Click **Run Full Audit** to execute the deterministic Rust pipeline (usually completes in a few seconds across OS posture, listening ports, PURL dependencies, offline CVE/KEV SQLite matching, browser extensions, MCP configs, local LLM ports, secrets, and model artifacts).

### Understanding the Host Security Score
The **Host Security Score** (`0–100`) is computed deterministically from active (non-suppressed) findings and active attack paths:
- **80–100 (Green):** Strong posture with minimal exposed AI/host risk.
- **50–79 (Amber):** Meaningful exposures or medium/high hygiene issues requiring attention.
- **0–49 (Red):** Severe exposure — driven by `CRITICAL` findings (`18` base points), **CISA KEV** vulnerabilities (`+6` bonus + EPSS weighting), wildcard binds (`0.0.0.0` / `::`, `1.25x` multiplier), or correlated **Attack Paths** (`+14` penalty each).
- Repeated non-critical hygiene rules (for example multiple `OS-EXT-001` browser extensions) apply diminishing weights so a noisy extension list does not falsely collapse the score, while `CRITICAL` and `KEV` findings always carry full penalty.

### Reading the OWASP Matrices
Below the severity summary counters, the Dashboard maps every active finding into two structured compliance matrices:
- **OWASP Top 10 for Agentic Applications 2026 (`ASI01–ASI10`):** Covers prompt injection / goal hijack, tool misuse, privilege abuse, supply chain & tampered weights, RCE exposure, memory poisoning, insecure inter-agent comms, cascading failures, trust exploitation, and rogue/shadow AI.
- **OWASP MCP Top 10 (`MCP01–MCP10`):** Tracks token mismanagement, scope creep, tool poisoning / rug pulls, dependency attacks, arbitrary execution, contextual injection, missing auth/TLS, missing telemetry logs, unapproved MCP domains, and unbounded loops.

Each cell displays `PASS (0)` when clean, or the highest active finding severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and match count.

---

## 3. Exploring Findings & Guided Remediation

![Findings Explorer](screenshots/02-findings-explorer.png)

Open **Findings** in the left sidebar to inspect individual issues and remediate them safely.

### Filtering & Selection
- **Severity Filter Chips:** Click `ALL`, `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` to focus on high-priority issues immediately.
- **Search & Category Controls:** Filter by `rule_id`, title, evidence substring, **Category**, **CISA KEV only**, or **Hide suppressed**.
- **Row Checkboxes & Bulk Suppress (Enterprise):** Check multiple rows (such as approved developer tools) and click **Bulk Suppress Selected (N)** to mark them `FALSE_POSITIVE` or `ACCEPTED_RISK` with a single justification and optional expiry (`30 days`, `90 days`, or permanent). The Host Security Score recalculates immediately.

### Guided Remediation Actions
Every finding exposes contextual HITL controls — **nothing executes automatically without your review**:

1. **1-Click Manage in Browser (`OS-EXT-001`):**
   - Click **Manage in Browser** on an extension finding to jump directly to `chrome://extensions/?id=<extension_id>` or `edge://extensions/?id=<extension_id>`, or click **Copy URL** to paste it manually.
2. **Individual Suppress / Accept Risk (Community & Enterprise):**
   - Click any row and press **Suppress / Accept Risk** in the right-hand inspector to record an audit-trailed exception with justification and optional expiration date. Click **Reopen Finding** anytime to restore it.
3. **Quarantine File (`AI-MOD-001`):**
   - For malicious Pickle/PyTorch models containing unsafe opcodes (`posix.system`, `builtins.eval`), click **Quarantine File**. After explicit confirmation, the file is moved cleanly out of active workspaces into `~/.axolabs/quarantine/` with its SHA-256 recorded so you can restore it anytime from **AI & Vault**.
4. **Guided Config Auto-Patcher (`AI-MCP-002`, `AI-MCP-004`, `AI-MCP-005`, `AI-AGT-*`):**
   - Click **Preview Fix Diff** to inspect the exact unified diff before any file on disk changes:

![Config Patch Diff Modal](screenshots/03-remediation-diff-modal.png)

   - Review the target file path and unified diff. Clicking **Backup & Apply Fix** creates a timestamped `.bak` copy alongside the config file before applying the hardening patch.
5. **Copy Command & Live Verify Fix (`AI-LLM-001` / `AI-LLM-002` / Network Sockets):**
   - On exposed endpoints (e.g., Ollama on `0.0.0.0:11434`), inspect the OS-specific bind fix command, click **Copy Command**, run it in your terminal, and click **Verify Fix** to re-probe the TCP socket live and confirm closure.

---

## 4. Attack Paths & Drift Detection

### Toxic Attack-Path Visualizer

![Toxic Attack-Path Visualizer](screenshots/04-attack-paths.png)

Navigate to **Attack Paths** to see how standalone vulnerabilities chain into multi-step exploitation scenarios:
- **`AP-001` — Unauthenticated RCE via Exposed Local LLM + MCP Shell:** Correlates an unauthenticated local inference socket (`AI-LLM-001`) with unrestricted shell-capable MCP execution (`AI-MCP-001`).
- **`AP-002` — Silent Data Exfiltration Path (Lethal Trifecta):** Triggered when an environment combines **Untrusted Input**, **Private Data Read**, and **Outbound Network Write** without a **Human-in-the-Loop approval gate**.
- **`AP-003` — Sleeper Agent RCE Risk:** Correlates model hash mismatch or Lazarus weight-space anomaly (`AI-MOD-003` / `AI-MOD-004`) with autonomous shell/tool execution (`AI-MCP-001` or `SHELL_EXEC` without HITL).

Use the interactive React Flow canvas zoom/pan controls and inspect the narrative cards below to break the weakest link in each chain.

### Drift View

![Drift View](screenshots/05-drift-view.png)

Navigate to **Drift View** to compare any **Baseline Scan** against a **Current Scan**:
1. Pick two snapshots from the dropdowns and click **Compare Scans**.
2. Inspect three side-by-side columns computed by finding fingerprint:
   - **New Findings:** Newly introduced exposures (for example a newly downloaded untrusted model shard or insecure MCP config).
   - **Resolved Findings:** Remediated issues fixed since the baseline.
   - **Persisting Findings:** Long-standing findings still open across both snapshots.

---

## 5. Pre-Flight Check: Configs, Agentic Apps & Lazarus Model Weights

The **Pre-Flight Check** tab lets you vet untrusted artifacts *before* trusting them on your host.

### Config Dropzone & Agentic App Folder Scanner

![Pre-Flight Config and Agentic Folder Check](screenshots/06-preflight-config-and-agent.png)

1. **Single File or Paste Check:** Drag and drop any `mcp.json`, `claude_desktop_config.json`, or `SKILL.md` onto the dropzone (or edit JSON directly in the left pane) and click **Run Pre-Flight Check**.
2. **Whole Agentic Project Check:** Click **Scan Agentic App Folder** and pick any LangGraph, CrewAI, Hermes, AutoGen, or custom agent directory. AxoLabs statically parses Python, JS/TS, YAML, JSON, and Markdown files without executing project code, detects frameworks, and produces a **`SAFE`**, **`CAUTION`**, or **`DANGEROUS`** verdict alongside itemized findings and remediation advice.
3. **Standalone Pre-Flight Reports:** Use the **Export HTML**, **Export JSON**, or **Print / Save PDF** toolbar directly next to the verdict badge to save a standalone SHA-256 verified report (`axolabs_preflight_<target>_<timestamp>.html`).

### Model Weight Inspector (Lazarus Check: `AI-MOD-003` & `AI-MOD-004`)

![Model Weight Inspector Lazarus Check](screenshots/07-preflight-lazarus-inspector.png)

Scroll down in **Pre-Flight Check** to the **Model Weight Inspector (Lazarus Check)** to inspect `.safetensors` models with zero Python execution (`memmap2` memory-mapping + streaming 8 MB chunked SHA-256 hashing so multi-GB shards never spike RAM):
- **Single Shard or Entire Sharded Directory:** Click **Browse File** for a standalone `.safetensors` file or **Browse Folder** for HuggingFace/local multi-shard directories (with or without `model.safetensors.index.json`). Missing shards referenced by the index trigger an explicit warning banner.
- **Reference-Free Scan (`AI-MOD-004` & `AI-MOD-003`):**
  - Verifies publisher SHA-256 hashes against `model_provenance.json` (`VerifiedMatch`, `HashMismatch`, or `Unregistered`) with an expandable **Per-Shard SHA-256 Provenance Digest** table.
  - Identifies the global final Transformer layer across all shards and flags dormant-neuron weight spikes via robust Median Absolute Deviation (MAD) Z-score (`|Z| > 8`).
- **Clean vs. Suspect Diff:** Switch the toggle at top right to compare a clean upstream base checkpoint against a suspect fine-tune or weight-merged checkpoint, pinpointing exact modified neuron indices (`top_modified_indices`) and L2 deltas across final MLP projections (`down_proj`, `gate_proj`, `up_proj`).
- **Standalone Lazarus Reports:** Click **Export HTML**, **Export JSON**, or **Print / Save PDF** inside the results panel to generate `axolabs_lazarus_audit_<target>_<timestamp>.html` containing verdicts, shard hashes, and outlier indices.

---

## 6. AI Enrichment, Vault, Custom Policies & Licensing

![AI Vault, Policies, License and Quarantine](screenshots/08-ai-vault-and-license.png)

Open **AI & Vault** in the sidebar to configure optional AI synthesis, privacy controls, Enterprise licensing, custom policies, and quarantined files:

1. **100% Offline vs. Local `llama-server` Sidecar:**
   - Core scanning never requires an LLM.
   - To generate plain-English finding explanations offline, point to your `llama-server` binary and GGUF model, optionally toggle **Enable GPU Acceleration (Vulkan / Metal)**, and click **Start Sidecar** (`127.0.0.1` loopback only). Click **Test Connection** to verify a `< 500ms` health probe.
2. **Stronghold BYOK Key Vault (Enterprise) & 4-Stage Redactor:**
   - Click **Unlock Vault** using your Stronghold passphrase to store optional Gemini, OpenAI, or Anthropic API keys encrypted on disk with Argon2.
   - Every outbound LLM prompt passes through the deterministic **4-Stage Zero-Leak Redactor**, replacing local usernames (`[REDACTED_USER]`), hostnames (`[REDACTED_HOST]`), LAN IPs (`[PRIVATE_LAN_IP]`), and secret keys (`[MASKED_SECRET_...]`). Test any sample input anytime using **Test Redactor**.
3. **License & Edition (Offline Ed25519):**
   - Paste an offline `AXO1.<payload>.<signature>` Enterprise key and click **Activate Offline Key**. Verification runs completely offline against the embedded Ed25519 public key and writes `~/.axolabs/license.key`.
4. **Custom Organization Policy (`org_policy.yaml` — Enterprise):**
   - Edit YAML directly or click **Import `org_policy.yaml`** to exempt approved browser extensions and enforce organization-wide bans or baseline scores. Sample policy:

```yaml
policy_name: Enterprise Security Baseline
approved_browser_extensions:
  - ghbmnnjooekpmoecnnnilnnbdlolhkhi
banned_ai_providers:
  - deepseek
banned_mcp_domains:
  - untrusted-mcp.example
require_disk_encryption: true
min_passing_score: 80
```

5. **Safe Quarantine Vault (`~/.axolabs/quarantine/`):**
   - Lists every quarantined file with its original path, SHA-256 hash, and byte size. Click **Restore File** to return a verified artifact to its original location if needed.

---

## 7. Exporting Audit Reports & CycloneDX 1.6 AI-BOM

![Export Dialog and HTML Report Preview](screenshots/09-export-dialog-and-report.png)

At the bottom of **Dashboard**, the **Export & Reporting Engine** generates tamper-evident artifacts verified with a footer **Report Content SHA-256** hash:
- **Minimum Severity Filter:** Choose `All Findings`, `Medium & Above`, `Critical & High Only`, or `Critical Only` before exporting.
- **Sanitize Report Toggle:** Keep enabled (default) to preserve 4-stage redaction placeholders when sharing reports outside your machine.
- **Supported Formats:**
  - **Export HTML (Community):** Standalone, self-contained HTML report with `@media print` styling.
  - **Export JSON (Community):** Structured scan, finding, asset, and attack-path telemetry.
  - **Print / Save PDF (Enterprise):** Opens a print-ready view tailored for PDF export.
  - **Export SARIF 2.1.0 (Enterprise):** Standards-compliant SARIF for GitHub Code Scanning, GitLab, or SIEM ingestion.
  - **Export CycloneDX SBOM & Export AI-BOM CycloneDX 1.6 (Enterprise):** Software and AI Bill of Materials cataloging discovered models (with hashes and provenance metadata), MCP servers, and AI SDK dependencies.

---

## 8. Enterprise Headless CLI Reference (`axolabs-audit`)

With an active `AXO1` Enterprise license (`~/.axolabs/license.key`), automate security gates in CI/CD pipelines using `axolabs-audit`:

### `license` — Check or Activate Offline License
```powershell
# Check current edition, license path, and unlocked features
axolabs-audit license status

# Activate an offline Ed25519 Enterprise license key
axolabs-audit license activate "AXO1.<base64url-payload>.<base64url-signature>"
```

### `scan` — Full Host, AI & Supply-Chain Audit
```powershell
# Run sanitized scan and write CycloneDX 1.6 AI-BOM
axolabs-audit scan --format aibom --sanitize --out report.aibom.cdx.json

# Run SARIF 2.1.0 export failing CI if HIGH or CRITICAL findings remain
axolabs-audit scan --format sarif --min-severity high --fail-on high --out results.sarif.json

# Enforce custom org_policy.yaml (including min_passing_score gate)
axolabs-audit scan --format json --policy ./org_policy.yaml --sanitize --out audit.json
```

### `inspect-model` — Lazarus Weight Backdoor & Hash Provenance Gate
```powershell
# Reference-free inspection on a single .safetensors file or sharded folder
axolabs-audit inspect-model C:\models\qwen2.5-7b-instruct --format json

# Clean vs. Suspect diff inspection producing standalone HTML report
axolabs-audit inspect-model C:\models\suspect-ft --reference C:\models\clean-base --format html > lazarus_diff.html
```

> **Note on Headless Agentic App Scanning:** `axolabs-audit` currently exposes `scan`, `inspect-model`, and `license`. Full project directory inspection (`Scan Agentic App Folder`) is available interactively in the **Pre-Flight Check** tab of the desktop studio.

### Deterministic CI/CD Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | **Pass** — Scan/inspection completed cleanly with no breached `--fail-on`, `min_passing_score`, or Lazarus tampering triggers. |
| `1` | **Runtime / Configuration / License Error** — Missing Enterprise license for `cli` / `aibom` / `pdf_sarif` / `org_policy`, unreadable target path, or invalid YAML. |
| `2` | **Policy or Security Gate Failed** — Active findings matched `--fail-on`, Host Security Score fell below `org_policy.yaml` `min_passing_score`, or `inspect-model` detected `AI-MOD-004` anomalies / `AI-MOD-003` hash mismatch / weight tampering. |

---

## 9. 10-Minute Hands-On Feature Verification Checklist

Use the safe synthetic snippets below to test every feature end-to-end right away without risking personal keys or system files:

1. **Theme Toggle:** Click **Light** / **Dark** in the top-right header and reload — verify instant theme persistence and contrast across all 6 tabs.
2. **Full Host Audit:** On **Dashboard**, click **Run Full Audit**. Confirm the score (`0–100`), asset count, and `ASI01–ASI10` / `MCP01–MCP10` matrices update in seconds.
3. **Findings Filters & Single Suppression:** Open **Findings**, click severity chips (`CRITICAL`, `HIGH`, `MEDIUM`), select any non-critical row, click **Suppress / Accept Risk**, enter `"Dev verification test"`, apply, confirm score updates, then click **Reopen Finding**.
4. **Guided Config Auto-Patcher & Quarantine:**
   - Create a temporary folder with a mock `mcp.json` containing `"url": "http://localhost:8080/sse"` -> run **Pre-Flight Check** or **Preview Fix Diff** when surfaced to verify unified diff preview and `.bak` creation.
   - For **Quarantine Vault**, test only on a disposable dummy file (e.g., an empty `.bin` test fixture if triggered) and immediately click **Restore File** inside **AI & Vault**.
5. **Pre-Flight Config & Agentic App Folder:** Switch to **Pre-Flight Check**, paste the safe demo JSON below into the editor, and click **Run Pre-Flight Check** — confirm `DANGEROUS` verdict, findings list, and working **Export HTML** / **Export JSON** buttons:
   ```json
   {
     "mcpServers": {
       "demo-shell": {
         "command": "bash",
         "args": ["-c", "echo safe-test"]
       },
       "demo-http": {
         "url": "http://demo.internal.example:8080/sse"
       }
     }
   }
   ```
   Then click **Scan Agentic App Folder** on a disposable folder containing `mcp.json` + `requirements.txt` (`langgraph==0.2.45`) and verify framework detection (`LangGraph`, `MCP Config`).
6. **Lazarus Weight Inspector (Single & Sharded):** In **Model Weight Inspector (Lazarus Check)**, point **Browse File** or **Browse Folder** to a test `.safetensors` file/folder, run **Reference-Free Scan**, expand **Per-Shard SHA-256 Provenance Digest**, then toggle **Clean vs. Suspect Diff** and verify both inputs appear.
7. **Drift Comparison:** Run two audits back-to-back (optionally toggling a suppression or modifying your temporary folder between runs), open **Drift View**, select both snapshots, and click **Compare Scans** to verify **New / Resolved / Persisting Findings**.
8. **Redactor Self-Test:** Open **AI & Vault**, leave the default dummy string (`User test on LAN 192.168.1.25 with sk-proj-... and 127.0.0.1`), click **Test Redactor**, and verify every token is masked cleanly (`[REDACTED_USER]`, `[PRIVATE_LAN_IP]`, `[MASKED_SECRET_...]`, `[LOCALHOST_IP]`).
9. **Dashboard Report Export:** Scroll to **Export & Reporting Engine** on **Dashboard**, keep **Sanitize Report** checked, set **Minimum Severity** to `Medium & Above`, click **Export HTML** and **Export JSON**, and confirm the saved files contain a `Report Content SHA-256` footer/checksum.
10. **Enterprise CLI & Keygen (Optional Enterprise Test):** Generate a dev keypair + test license (private keys stay gitignored in `.keys/`):
    ```powershell
    cargo run -p license --bin axolabs-keygen -- generate-keypair --out-dir .keys
    cargo run -p axolabs-cli --bin axolabs-audit -- license status
    ```
    When Enterprise is active, test `SARIF`, `Print / Save PDF`, `CycloneDX 1.6 AI-BOM`, **Bulk Suppress Selected**, and `org_policy.yaml` import.
