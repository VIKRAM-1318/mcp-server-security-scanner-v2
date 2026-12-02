# Architecture — MCP Sentinel

## Layered System Architecture

```mermaid
flowchart TD
    UI["Web Dashboard (React + TypeScript)\n24 Security Views"]
    CLI["CLI (mcp-sentinel)\nJSON / SARIF / HTML / PDF / CSV"]
    MCP["STDIO MCP Server\n(SentinelMCPServer)"]

    subgraph API["FastAPI Backend Layer"]
        MW["Security Headers + CORS + Rate Limiter"]
        Auth["Argon2id + HS256 JWT + SHA-256 API Keys + RBAC"]
        Routes["/api/v1 REST Endpoints"]
    end

    subgraph Orchestrator["Scan Orchestrator (monitoring/scheduler.py)"]
        Intake["Intake: Local / ZIP (SafeZip) / GitHub / Endpoint / STDIO"]
        Engines["Discovery + Protocol + AI + Permissions + AST + Multi-Lang + Secrets + Auth + Privacy + SupplyChain + Dynamic"]
        Intel["Intelligence (CWE/OWASP/CVSS) + Deduplication"]
        Score["Deterministic Scorer (0-100, A-F, INSUFFICIENT EVIDENCE Gate)"]
        Rem["Remediation + Diff Previews + Live Retest"]
        Report["Reporters (JSON, SARIF 2.1.0, HTML, PDF, CSV, CycloneDX)"]
    end

    DB[("SQLite Persistence\n(Orgs, Users, Projects, Servers, Scans, Findings, Exceptions, Alerts, Audit)")]

    UI --> MW
    MW --> Auth --> Routes
    Routes --> Orchestrator
    CLI --> Orchestrator
    MCP --> Orchestrator
    Routes --> DB
    Orchestrator --> Intake --> Engines --> Intel --> Score --> Rem --> Report
```

## Module Boundaries
- `mcp_sentinel.core`: Pydantic models, settings, self-security invariants (`SafeZip`, SSRF, secret redaction, path jail), YAML rule loader, SQLite persistence.
- `mcp_sentinel.discovery`: Technology detector, Python AST / TypeScript regex tool/resource/prompt extractors, safe GitHub archive fetcher.
- `mcp_sentinel.protocol`: Spec-compliant JSON-RPC 2.0 STDIO and Streamable HTTP/SSE client + schema/capability inspector.
- `mcp_sentinel.scanners`: Domain-isolated security analyzers (`ai_security`, `permissions`, `static_ast`, `multi_lang`, `secrets`, `auth_authz`, `privacy`, `supply_chain`, `external_tools`, `dynamic`).
- `mcp_sentinel.intelligence`: CWE/OWASP/CVSS catalog, offline pinned vulnerability baseline, and deterministic finding fingerprinting.
- `mcp_sentinel.scoring`: Weighted category scorer enforcing `INSUFFICIENT EVIDENCE` gating and critical/high caps.
- `mcp_sentinel.remediation`: Secure patterns, unified diff generator, and re-scan verification (`verify_finding_remediated`).
- `mcp_sentinel.reporting`: Format-safe exporters (Jinja2 autoescaped HTML, formula-neutralized CSV, ReportLab PDF, OASIS SARIF 2.1.0, JSON).
- `mcp_sentinel.monitoring`: Tool definition SHA-256 drift detector, GitHub PR formatter + HMAC webhook validator, and scan orchestrator.
- `mcp_sentinel.api` & `mcp_sentinel.cli` & `mcp_sentinel.mcp_server`: Delivery interfaces.
