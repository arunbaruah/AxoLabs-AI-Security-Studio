# AxoLabs AI Security Studio

**Local-First Host, Agentic AI, MCP, CVE/KEV & Model Weight Security Auditor** (Rust + Tauri v2 + React/TypeScript).

AxoLabs AI Security Studio is an open-source desktop application and CLI toolkit that audits developer workstations, autonomous AI agents, Model Context Protocol (MCP) servers, software dependencies, browser extensions, secrets, and `.safetensors` / PyTorch / GGUF model checkpoints — **100% locally with zero telemetry**.

> **Complete Visual Documentation:** Read the full [**User Guide (`docs/USER_GUIDE.pdf`)**](docs/USER_GUIDE.pdf) (16-page printable PDF with step-by-step screenshots and a 10-minute QA self-test checklist) or browse the [**Markdown User Guide (`docs/USER_GUIDE.md`)**](docs/USER_GUIDE.md).

![AxoLabs AI Security Studio Dashboard](docs/screenshots/01-dashboard-overview.png)

---

## Why AxoLabs AI Security Studio?

Modern AI development exposes workstations to risks traditional antivirus tools miss: unauthenticated local LLM ports (`0.0.0.0:11434`), MCP configs with silent shell execution, malicious Pickle opcodes inside weights, dormant-neuron weight-space backdoors, and CISA Known Exploited Vulnerabilities (KEVs) hiding in Python/Node lockfiles.

- **100% Local & Zero Telemetry:** Every collector, rule engine, SQLite database, and encrypted Argon2 Stronghold vault runs strictly on your machine.
- **Human-in-the-Loop (HITL) Safety:** AxoLabs never silently deletes files, edits system configs, or sends raw credentials off-host. All file patches preview unified diffs with `.bak` backups, and unsafe models move reversibly to a local quarantine vault (`~/.axolabs/quarantine/`).
- **Zero-Leak 4-Stage Redactor:** Optional AI enrichment masks usernames, hostnames, LAN IPs, and secret tokens before any prompt leaves your system.
- **Light & Dark Mode:** Instant header theme switcher persisted locally across restarts.

---

## Key Capabilities

- **Host, Network, Dependency & Browser Collectors:**
  - Unprivileged OS posture checks (BitLocker / FileVault / LUKS disk encryption, OS firewall, privilege/sudoers posture).
  - Listening TCP/UDP socket enumeration flagging wildcard (`0.0.0.0` / `::`) LLM and inference endpoints.
  - Software & lockfile PURL inventory (`Cargo.lock`, `package-lock.json`, `package.json`, `requirements.txt`, `pyproject.toml`) matched offline against SQLite `threat_intel.db` (CVE, CVSS, EPSS, and CISA KEV).
  - Chrome, Edge, and Firefox browser extension auditing (`OS-EXT-001`) with `_locales` i18n name resolution and broad-host-access checks.
- **Agentic AI, MCP & Secret Scanning:**
  - Local `stdio` and remote `http`/`sse` MCP config checks (plaintext HTTP, missing auth/HITL approval gates, unpinned dynamic execution).
  - Frontier SDK & Shadow AI discovery (`openai`, `anthropic`, `google-genai`, `langchain`, `langgraph`, `crewai`, `autogen`, `pydantic-ai`).
  - Autonomous agent loop & budget guardrails (`max_iterations`, `token_budget`, `cost_budget`).
  - Pure-Rust static secret entropy/pattern scanning and safe model inspection (Pickle opcodes, PyTorch ZIP archives, GGUF Jinja2 SSTI templates).
- **Model Weight Inspector (Lazarus Check: `AI-MOD-003` & `AI-MOD-004`):**
  - Zero-execution `memmap2` inspector + streaming 8 MB SHA-256 provenance verification across single `.safetensors` files or full multi-shard directories (`model.safetensors.index.json`).
  - Reference-free robust MAD Z-score outlier scan on final Transformer MLP projections (`down_proj`, `gate_proj`, `up_proj`) plus **Clean vs. Suspect Diff** mode.
- **Compliance Matrices, Attack Paths & Drift:**
  - Deterministic YAML rules mapped to **OWASP Top 10 for Agentic Applications (`ASI01–ASI10`)**, **OWASP MCP Top 10 (`MCP01–MCP10`)**, and **MITRE ATLAS**.
  - Interactive React Flow **Toxic Attack-Path Visualizer** (`AP-001`, `AP-002`, `AP-003`) and snapshot-to-snapshot **Drift View**.
- **Tamper-Evident Reporting:**
  - Sanitized HTML, JSON, Print/PDF, SARIF 2.1.0, CycloneDX SBOM, and CycloneDX 1.6 AI-BOM exports with footer SHA-256 verification and Minimum Severity filters.

---

## Download & Installation

### Option 1: Pre-Built Desktop Releases (Recommended for End Users)
Download the latest desktop installer for your operating system from the [**GitHub Releases**](https://github.com/arunbaruah/AxoLabs-AI-Security-Studio/releases) page once published:
- **Windows:** `.msi` or `.exe` (NSIS) installer
- **macOS:** `.dmg` (Apple Silicon / Intel)
- **Linux:** `.AppImage` or `.deb`

### Option 2: Build & Run from Source

#### Prerequisites
1. **Rust Toolchain (`1.77+`):** Install via [rustup.rs](https://rustup.rs/).
2. **Node.js (`20+`):** Install LTS from [nodejs.org](https://nodejs.org/).
3. **Tauri v2 OS Dependencies:**
   - **Windows:** Microsoft C++ Build Tools (Desktop development with C++) & Edge WebView2 (pre-installed on Windows 10/11).
   - **macOS:** Xcode Command Line Tools (`xcode-select --install`).
   - **Linux (Debian/Ubuntu):** `sudo apt install libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev`.

#### Clone, Run & Build

```bash
# 1. Clone the repository
git clone https://github.com/arunbaruah/AxoLabs-AI-Security-Studio.git
cd AxoLabs-AI-Security-Studio

# 2. Install frontend dependencies
npm install

# 3. Launch the desktop app in development mode
npm run tauri dev

# 4. (Optional) Build a native production installer bundle
npm run tauri build
```

> **Windows PowerShell users:** Use `npm.cmd run tauri dev` or `npm.cmd run tauri build` if script execution policy blocks `npm.ps1`.

---

## How to Use AxoLabs AI Security Studio

For full visual walkthroughs of every screen, refer to [**`docs/USER_GUIDE.pdf`**](docs/USER_GUIDE.pdf). Below is the end-to-end workflow:

### 1. Run Your First Audit (**Dashboard**)
1. Launch **AxoLabs AI Security Studio** (the UI opens immediately with no blocking startup splash).
2. Click **Run Full Audit** to run all deterministic host, network, dependency, extension, MCP, secret, and model collectors (~5 seconds).
3. Review your **Host Security Score** (`80–100` Green, `50–79` Amber, `0–49` Red) alongside severity counters, CISA KEV flags, and the **OWASP `ASI01–ASI10`** & **OWASP `MCP01–MCP10`** compliance matrices.

### 2. Inspect Findings & Apply Guided Remediation (**Findings**)
- Filter findings using interactive severity chips (`ALL`, `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), category filters, CISA KEV toggle, or text search.
- Use human-confirmed remediation actions directly from any finding row:
  - **Manage in Browser / Copy URL (`OS-EXT-001`):** Jump straight to `chrome://extensions/?id=...` or `edge://extensions/?id=...`.
  - **Suppress / Accept Risk:** Mark approved developer tools as `FALSE_POSITIVE` or `ACCEPTED_RISK` with justification and optional 30/90-day expiry (Enterprise adds **Bulk Suppress Selected**).
  - **Quarantine File (`AI-MOD-001`):** Safely isolate untrusted Pickle/PyTorch files into `~/.axolabs/quarantine/` and restore anytime from **AI & Vault**.
  - **Preview Fix Diff:** Inspect unified diffs and click **Backup & Apply Fix** to create a `.bak` backup before hardening MCP/agent configs.
  - **Verify Fix (`AI-LLM-001` / exposed ports):** Copy the OS-specific bind fix command, apply it, and probe the live socket to confirm closure.

### 3. Correlate Attack Paths & Track Drift (**Attack Paths** & **Drift View**)
- Open **Attack Paths** to inspect chained risks such as **`AP-001`** (Exposed LLM + MCP Shell RCE), **`AP-002`** (Silent Data Exfiltration Lethal Trifecta), and **`AP-003`** (Sleeper Agent Weight Tampering + Shell Access).
- Open **Drift View**, choose any Baseline and Current snapshot, and click **Compare Scans** to review **New**, **Resolved**, and **Persisting** findings.

### 4. Vet Artifacts Before Deployment (**Pre-Flight Check**)
- Drag and drop `mcp.json`, `claude_desktop_config.json`, or `SKILL.md` onto the dropzone, or click **Scan Agentic App Folder** to audit a whole LangGraph/CrewAI/custom project statically (`SAFE`, `CAUTION`, or `DANGEROUS` verdict).
- Scroll to **Model Weight Inspector (Lazarus Check)** to inspect single `.safetensors` files or sharded model directories (**Reference-Free Scan** + **Clean vs. Suspect Diff**), complete with Per-Shard SHA-256 provenance digests and standalone HTML/JSON/PDF report exports.

### 5. Configure Local AI, Vault, Policies & Exports (**AI & Vault**)
- Stay 100% offline or attach a local `llama-server` GGUF sidecar on `127.0.0.1` for plain-English explanations (Enterprise also unlocks Stronghold Argon2 BYOK Cloud API keys, custom `org_policy.yaml` profiles, `axolabs-audit` CLI, SARIF, PDF, and CycloneDX 1.6 AI-BOM).
- Test outbound sanitization anytime using the **4-Stage Redaction Pipeline Live Verification** tool.

> **Step-by-step hands-on testing:** Follow **Section 9 (10-Minute Hands-On Feature Verification Checklist)** in [**`docs/USER_GUIDE.pdf`**](docs/USER_GUIDE.pdf) for safe copy-paste test configs you can run immediately.

---

## Headless Enterprise CLI (`axolabs-audit`)

```powershell
# Inspect license edition & unlocked features
cargo run -p axolabs-cli --bin axolabs-audit -- license status

# Run sanitized audit & output CycloneDX 1.6 AI-BOM
cargo run -p axolabs-cli --bin axolabs-audit -- scan --format aibom --sanitize --out report.aibom.cdx.json

# Run CI gate failing with exit code 2 if HIGH/CRITICAL findings remain
cargo run -p axolabs-cli --bin axolabs-audit -- scan --format sarif --min-severity high --fail-on high --out results.sarif.json

# Inspect a single .safetensors file or sharded directory for Lazarus weight spikes
cargo run -p axolabs-cli --bin axolabs-audit -- inspect-model /path/to/model-folder --format html > lazarus_report.html
```

---

## Repository Structure

```text
├── crates/
│   ├── axolabs-core/      # Deterministic collectors, YAML rule engine, scorer, redactor, reporting & Lazarus inspector
│   ├── axolabs-cli/       # Headless `axolabs-audit` CLI sharing axolabs-core directly
│   └── license/           # Offline Ed25519 AXO1 verifier & dev `axolabs-keygen` tool
├── src-tauri/             # Tauri v2 desktop backend, IPC commands, Stronghold vault & embedded YAML rules
├── src/                   # React + TypeScript + Tailwind CSS v4 frontend (Light & Dark Mode)
├── docs/
│   ├── USER_GUIDE.pdf     # Printable 16-page User Guide & Interactive Testing Manual
│   ├── USER_GUIDE.md      # Markdown source of the User Guide
│   └── screenshots/       # Sanitized 1440px UI screenshots
└── tests/                 # Frontend unit tests
```

---

## Development & Test Verification

```powershell
# Rust formatting, strict Clippy lints, and full workspace unit/integration tests
cargo clippy --workspace -- -D warnings
cargo test --workspace

# Frontend TypeScript check, production build, and unit tests
npx tsc --noEmit
npm.cmd run build
node --test tests/frontend_metrics.test.ts
```

---

## Open-Source Dual Licensing & Contributing

AxoLabs AI Security Studio is open source under a dual-licensing model:

- **Community Edition (`AGPL-3.0-only` — [LICENSE](LICENSE)):**
  Free and open-source for individuals, security researchers, and AGPLv3-compatible deployments. All core host, socket, dependency/CVE/KEV, browser extension, MCP, Agentic, secret, Pre-Flight, Lazarus Weight Inspector, Quarantine Vault, single suppression, local `llama-server`, and HTML/JSON reporting capabilities are **100% unlocked**.
- **Commercial Enterprise Edition ([COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)):**
  Offered by **AxoLabs AI** (`https://axolabs.in`) for organizations requiring proprietary internal distribution without AGPLv3 obligations, headless CI/CD CLI (`axolabs-audit`), CycloneDX 1.6 AI-BOM, SARIF/PDF reporting, custom `org_policy.yaml` enforcement, BYOK Frontier Cloud LLMs, Bulk Suppressions, and Guided Auto-Patching via offline Ed25519 verification (`AXOLABS_LICENSE_PUBKEY` build override supported).

Contributions, bug reports, and new deterministic security rules are welcome — please open an issue or pull request in this repository!
