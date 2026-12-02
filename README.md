# MCP Sentinel — MCP Server Security Assessment Platform

> **Repository:** `VIKRAM-1318/mcp-server-security-scanner-v2`  
> **Stack:** Python 3.10+ · FastAPI · React + TypeScript · SQLite · ReportLab · OASIS SARIF 2.1.0  
> **Interfaces:** CLI (`mcp-sentinel`) · Web Dashboard · REST API (`/api/v1`) · STDIO MCP Server (`mcp-sentinel mcp-serve`)

MCP Sentinel assesses Model Context Protocol (MCP) servers across source code, MCP JSON-RPC 2.0 protocol implementations, tool definitions, permissions, authentication, supply-chain dependencies, data privacy, AI-specific risks, and opt-in dynamic behavior.

---

## Architecture

```mermaid
flowchart LR
    Target["MCP Target\n(Local / GitHub / ZIP / Config / Endpoint / STDIO)"]
    subgraph Core["Security Assessment Pipeline"]
        Disc["Discovery & Protocol\n(AST + JSON-RPC 2.0)"]
        Eng["Analyzers\nAI · Permissions · SAST · Secrets\nAuth · Privacy · OSV · Dynamic"]
        Score["Deterministic Scorer\n0-100 + INSUFFICIENT EVIDENCE Gate"]
        Rem["Remediation + Live Retest"]
    end
    subgraph Delivery["Outputs & Interfaces"]
        Rep["JSON · SARIF 2.1.0 · HTML · PDF · CSV · CycloneDX"]
        UI["FastAPI + React/TS Dashboard (24 Views)"]
        MCP["STDIO MCP Tool Server"]
    end

    Target --> Disc --> Eng --> Score --> Rem
    Rem --> Rep
    Rem --> UI
    Rem --> MCP
```

---

## Dashboard Preview

```text
+-----------------------------------------------------------------------------+
| MCP SENTINEL 2.0        Verdict: BLOCK | Score: 27.6/100 (F) | Coverage: 73% |
+-----------------------------------------------------------------------------+
| Navigation               | Security Overview & Vulnerability Explorer       |
|  - Main Dashboard        |  ai_security     [====------] 41.0/100           |
|  - New Scan / ZIP Upload |  authentication  [=======---] 70.0/100           |
|  - Vulnerability Explorer|  data_protection [==--------] 22.0/100           |
|  - MCP Tool Inventory    |                                                  |
|  - Permission Graph      |  CRITICAL  SAST-PY-CMDI-001   server.py:21       |
|  - AI Security / OSV     |  CRITICAL  AI-POISON-003      shell_exec         |
|  - Reports (PDF/SARIF)   |  HIGH      DEP-CVE-2020-14343 requirements.txt   |
+-----------------------------------------------------------------------------+
```

---

## Implemented Capabilities

- **Server Discovery & Safe Intake:** Detects Python, TypeScript/JavaScript, Go, Rust, Java, Dockerfile, GitHub Actions, and single/multi-server MCP configurations (`mcp.json`, `@mcp.tool`, `FastMCP`, `@modelcontextprotocol/sdk`). Supports HTTPS GitHub repos and Zip-Slip/zip-bomb-protected ZIP uploads.
- **MCP Protocol Intelligence:** JSON-RPC 2.0 STDIO and Streamable HTTP/SSE probe client (`initialize`, capabilities, `tools/list`, `resources/list`, `prompts/list`) plus schema constraints and resource URI validation.
- **AI Security Engine:** Detects invisible zero-width/bidi characters, `<IMPORTANT>` / HTML comment tool poisoning, covert behavioral directives, cross-tool shadowing, SHA-256 tool-definition rug-pull drift, dynamic prompt f-strings, and data-read + network-egress exfiltration chains.
- **Tool Permission Analyzer:** Classifies 11 capability domains, constructs a tool capability/exfiltration graph, and emits least-privilege recommendations.
- **Static & Secrets Engines:** Python AST SAST (CMDi, `eval`/`exec`, SQLi, unsafe `pickle`/`yaml.load`, weak crypto, insecure temp files, TLS `verify=False`, tool path traversal, tool SSRF), multi-language SAST, custom YAML rules (`rules/default_rules.yaml`), redacted secret scanning, and optional CLI adapters for Semgrep/Gitleaks/OSV-Scanner.
- **Authentication, Privacy & Supply Chain:** Distinguishes public read-only vs unauthenticated privileged servers, flags JWT signature bypasses, inspects PII/log leakage and `PRIVACY.md`, parses Python/npm/Go/Rust manifests, generates CycloneDX 1.5 SBOMs, and checks bundled CVE advisories or optional live OSV.dev queries.
- **Isolated Dynamic Sandbox:** Opt-in (`--allow-dynamic`) non-destructive boundary probing for malformed JSON-RPC tracebacks, path traversal rejection, and HTTP auth enforcement.
- **Scoring & Remediation:** Deterministic 0–100 composite score across 8 weighted categories (`INSUFFICIENT EVIDENCE` gate when source and live probes are missing), unified diff patch previews, risk exceptions, and live retest verification (`verify_finding_remediated`).
- **Enterprise Backend, CLI, Web UI & MCP Server:** Argon2id passwords, HS256 JWT tokens, SHA-256 API keys, multi-tenant `org_id` isolation, RBAC (`admin`/`analyst`/`viewer`), sliding-window rate limiting, audit logs, 5 report formats (`json`, `sarif`, `html`, `pdf`, `csv`), 24-view React/TypeScript dashboard, Typer CLI, and path-jailed STDIO MCP server.

---

## Installation & Quick Start

```bash
git clone https://github.com/VIKRAM-1318/mcp-server-security-scanner-v2.git
cd mcp-server-security-scanner-v2
python -m pip install -e ".[dev]"
```

### Run CLI Scan
```bash
# Scan a local MCP server directory
mcp-sentinel scan examples/vulnerable_mcp_server --format table --verbose

# Export SARIF 2.1.0 + CycloneDX SBOM
mcp-sentinel scan examples/clean_mcp_server --format sarif -o clean.sarif --sbom-out sbom.json

# Run preserved showcase JSON validator
python examples/validate_mcp_config.py --input examples/sample_mcp_config.json
```

### Launch Web Dashboard & API
```bash
cd frontend && npm install && npm run build && cd ..
mcp-sentinel serve --host 127.0.0.1 --port 8080
# Dashboard: http://127.0.0.1:8080 | OpenAPI Docs: http://127.0.0.1:8080/api/docs
```

### Run as STDIO MCP Server
```bash
mcp-sentinel mcp-serve --workspace .
```

### Run Test Suite
```bash
python -m pytest -v
```

---

## Documentation Index

- [`ARCHITECTURE.md`](./ARCHITECTURE.md) — System design and module boundaries
- [`IMPLEMENTATION_STATUS.md`](./IMPLEMENTATION_STATUS.md) — Verified feature status & honest gaps
- [`SECURITY.md`](./SECURITY.md) — Self-security controls and disclosure
- [`PRIVACY.md`](./PRIVACY.md) — Data handling, redaction, and retention
- [`THREAT_MODEL.md`](./THREAT_MODEL.md) — Trust boundaries and mitigations
- [`SCANNER_RULES.md`](./SCANNER_RULES.md) — Built-in & YAML rule catalog
- [`API_DOCUMENTATION.md`](./API_DOCUMENTATION.md) — REST endpoints reference
- [`DEPLOYMENT.md`](./DEPLOYMENT.md) — Production and Docker configuration
- [`TESTING.md`](./TESTING.md) — Test suites and verification commands
- [`CONTRIBUTING.md`](./CONTRIBUTING.md) & [`CHANGELOG.md`](./CHANGELOG.md)

---

## Honest Limitations

- Static analysis cannot guarantee runtime safety for dynamically constructed code paths without `--allow-dynamic` runtime testing.
- External binaries (`semgrep`, `gitleaks`, `osv-scanner`) only run if installed on `PATH`; otherwise those checks explicitly report `NOT ASSESSED` in `unavailable_checks`.
- Offline CVE checks use pinned verified baseline advisories unless `--network-intel` is enabled to query OSV.dev.
- `PASS` means assessed rules did not trigger; it is not a formal mathematical proof of security.

---

**Author:** Vikram R — [GitHub](https://github.com/VIKRAM-1318) · [LinkedIn](https://www.linkedin.com/in/vikram1318)
