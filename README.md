# AxoLabs AI Security Studio

Local-First Host & AI Security Audit Platform (Rust + Tauri v2 + React/TypeScript).

> **New to AxoLabs AI Security Studio?** Read the complete [**User Guide & Interactive Testing Manual**](docs/USER_GUIDE.md) ([PDF Edition](docs/USER_GUIDE.pdf)) for walkthroughs, annotated screenshots, and a 10-minute QA self-test checklist.

## Key Capabilities
- **Host, Network & Software Collectors:** Unprivileged OS posture checks (BitLocker/FileVault/LUKS, Firewall, Admin/Sudoers), listening TCP/UDP socket enumeration, PURL software & lockfile inventory (`Cargo.lock`, `package-lock.json`, `package.json`, `requirements.txt`, `pyproject.toml`), and Chrome/Edge/Firefox browser extension auditing with WebExtension `_locales` i18n resolution.
- **Frontier AI & MCP Coverage:**
  - Local `stdio` and remote `http`/`sse` MCP config auditing (unencrypted `http://`, missing auth headers, unapproved/shadow domains).
  - Frontier SDK & Shadow AI discovery (`openai`, `anthropic`, `google-genai`, `langchain`, `langgraph`, `crewai`, `autogen`, `pydantic-ai`), offline CVE/KEV/EPSS matching via SQLite `threat_intel.db`, and plaintext API key cross-checks across `.env` and agent configs.
  - Autonomous agent YAML/JSON loop & token-budget guardrail checks (`max_iterations`, `token_budget`, `cost_budget`).
  - Pure-Rust safe model scanning (Pickle opcodes, PyTorch ZIP archives, GGUF Jinja2 SSTI templates).
- **Compliance & Correlation:** Deterministic YAML rule evaluation mapped to **OWASP Agentic Top 10 (ASI01–ASI10)** and **OWASP MCP Top 10 (MCP01–MCP10)**, multi-hop attack-path visualization, scan drift diffing, and Stronghold Argon2-encrypted BYOK / local `llama-server` support with a Zero-Leak 4-stage redaction pipeline.
- **Tamper-Evident Exports:** HTML / Print-to-PDF, SARIF 2.1.0, JSON, and CycloneDX 1.5 SBOM with SHA-256 verification and Sanitized export toggle.

## Development & Testing

```powershell
# Launch desktop app in dev mode (Windows PowerShell)
npm.cmd run tauri dev

# Run headless Enterprise CLI
cargo run -p axolabs-cli --bin axolabs-audit -- license status
cargo run -p axolabs-cli --bin axolabs-audit -- scan --format aibom --sanitize --out report.aibom.cdx.json

# Generate dev Ed25519 keypair & signed Enterprise test license (private keys are gitignored)
cargo run -p license --bin axolabs-keygen -- generate-keypair --out-dir .keys

# Run Rust checks, strict Clippy lints, and full unit/integration tests
cargo clippy --workspace -- -D warnings
cargo test --workspace

# Run frontend TypeScript check, production build, and unit tests
npx tsc --noEmit
npm.cmd run build
node --test tests/frontend_metrics.test.ts
```

## Licensing

AxoLabs AI Security Studio is dual-licensed:
- **Community Edition:** `AGPL-3.0-only` ([LICENSE](LICENSE)) — all core host, software, CVE/KEV, OWASP ASI/MCP matrices, browser deep-links, file quarantine, single suppressions, local `llama-server`, and HTML/JSON exports remain unlocked.
- **Commercial Enterprise Edition:** Proprietary commercial license from AxoLabs AI (`https://axolabs.in`, [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)) — unlocks `axolabs-audit` CLI, CycloneDX 1.6 AI-BOM, SARIF & PDF reporting, custom `org_policy.yaml` profiles, BYOK cloud LLMs, and bulk/auto-patching via offline Ed25519 verification (`AXOLABS_LICENSE_PUBKEY` build override supported).

