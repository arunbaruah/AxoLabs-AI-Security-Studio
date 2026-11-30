# AxoLabs AI Security Studio — Commercial Enterprise License

AxoLabs AI Security Studio is dual-licensed by **AxoLabs AI** (`https://axolabs.in`):

1. **Community Edition (`AGPL-3.0-only`)**
   - Licensed under the GNU Affero General Public License v3.0 (see [LICENSE](LICENSE)).
   - Ideal for individual researchers, open-source projects, and internal evaluation.
   - Core host/OS posture checks, software/CVE/KEV matching, browser extension deep-links, safe file quarantine, local `llama-server` analysis, and HTML/JSON reporting remain free and open under AGPLv3.

2. **Commercial Enterprise Edition**
   - Available for organizations requiring proprietary internal deployments without AGPLv3 source-disclosure obligations, fleet CI/CD automation, or Enterprise features:
     - **Headless CI/CD CLI (`axolabs-audit`)** with deterministic policy thresholds (`--fail-on`, `--min-severity`)
     - **CycloneDX 1.6 AI-BOM (`export_aibom`)** with model SHA-256 provenance and SARIF / Executive PDF exports
     - **Custom Organization Policy Profiles (`org_policy.yaml`)** (approved extension allowlists, banned AI SDKs/MCP domains, mandatory disk encryption & passing score gates)
     - **BYOK Frontier Cloud LLM Enrichment**, **Bulk Suppressions**, and **Guided Auto-Patching**

## Offline Activation
Enterprise license keys use the signed offline format `AXO1.<base64url(payload)>.<base64url(ed25519_sig)>` and are verified locally using the embedded Ed25519 public key with zero network telemetry:
- **Desktop App:** Open **AI & Vault → License & Edition** and paste your `AXO1...` key.
- **Headless CLI:** Run `axolabs-audit license activate <KEY>` (stores locally at `~/.axolabs/license.key`).

For Enterprise licensing inquiries, contact **AxoLabs AI** at `https://axolabs.in`.
