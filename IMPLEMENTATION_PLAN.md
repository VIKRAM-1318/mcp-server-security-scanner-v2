# Implementation Plan — MCP Sentinel Security Assessment Platform

**Target Repository:** `VIKRAM-1318/mcp-server-security-scanner`  
**Branch:** `feat/security-assessment-platform`  
**Execution Principle:** Build modular, verified phases. Keep `examples/validate_mcp_config.py` and existing tests green. No fake metrics, placeholder detections, or unverified security claims.

---

## Architecture Overview

```text
+-----------------------------------------------------------------------------+
|                         CLI (mcp-sentinel) & MCP Server                     |
|           Web Dashboard (React/TS + FastAPI Static UI, 24 Views)            |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                        FastAPI Application & Auth Layer                     |
|   Argon2id + HMAC Tokens + API Keys | RBAC | Rate Limiter | Security Hdrs   |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                    Scan Orchestrator & Async Job Queue                      |
|           Project/Org State (SQLite Dev / Postgres Prod) | Audit Log        |
+---+---------------+---------------+---------------+----------------+--------+
    |               |               |               |                |
    v               v               v               v                v
Discovery &     Static / AST   AI Security &    Supply Chain    Dynamic Sandbox
Protocol (A,B)  & Secrets (E)  Permissions(C,D) & Privacy(G,H)  & Auth Tests(F,I)
    |               |               |               |                |
    +---------------+---------------+---------------+----------------+
                                    |
                                    v
+-----------------------------------------------------------------------------+
|     Finding Normalizer (K) -> Deterministic Scorer (J) -> Remediation (L)   |
|         Exporters: JSON | SARIF 2.1.0 | HTML | PDF | CSV (Module M)         |
|         Integrations: GitHub PR/Webhook + Tool Drift Monitor (N, O)         |
+-----------------------------------------------------------------------------+
```

---

## Directory Layout

```text
mcp-server-security-scanner/
├── src/mcp_sentinel/
│   ├── __init__.py
│   ├── core/
│   │   ├── models.py          # Standardized Finding, ScanResult, ToolInfo, Coverage, enums
│   │   ├── config.py          # Settings, safe env loading, security bounds
│   │   ├── security.py        # SSRF guard, SafeZip extractor, secret redactor, path guard
│   │   ├── persistence.py     # Async/sync SQLite schema, orgs, projects, scans, findings, audit, exceptions
│   │   └── rules_loader.py    # Custom YAML security rule loader + validator
│   ├── discovery/
│   │   ├── detector.py        # Tech stack, multi-server discovery, manifest/config finder
│   │   └── github_fetcher.py  # Safe public/authorized GitHub & ZIP intake
│   ├── protocol/
│   │   ├── client.py          # Spec-compliant JSON-RPC 2.0 STDIO / Streamable HTTP / SSE client
│   │   ├── sdk_adapter.py     # Optional official `mcp` Python SDK bridge
│   │   └── inspector.py       # Protocol version, capabilities, tool/resource/prompt schema validator
│   ├── scanners/
│   │   ├── static_ast.py      # Python AST SAST (SQLi, CMDi, traversal, SSRF, pickle/yaml, crypto, TLS)
│   │   ├── multi_lang.py      # JS/TS, Go, Rust, Java, Dockerfile, GitHub Actions SAST rules
│   │   ├── secrets.py         # Prefix + Shannon entropy secret scanner (redacted evidence)
│   │   ├── ai_security.py     # Prompt injection, tool poisoning, shadowing, confused deputy, exfil chains
│   │   ├── permissions.py     # Tool capability matrix, dependency graph, least-privilege engine
│   │   ├── auth_authz.py      # Transport auth, OAuth/JWT, RBAC, intentional public vs unprotected
│   │   ├── privacy.py         # PII/financial/log leakage, encryption, egress data flow builder
│   │   ├── supply_chain.py    # Manifest parser, CycloneDX SBOM, license scan, OSV cache/API + adapter
│   │   ├── external_tools.py  # Optional Semgrep, Gitleaks, OSV-Scanner wrappers (honest availability)
│   │   └── dynamic.py         # Isolated opt-in dynamic probing & boundary tests
│   ├── intelligence/
│   │   ├── catalog.py         # CWE, OWASP LLM/MCP, CVSS v3.1 vector parser, cached advisory lookup
│   │   └── dedup.py           # Deterministic finding fingerprints & cross-scan diffing
│   ├── scoring/
│   │   └── engine.py          # Deterministic 0-100 score, A-F grade, category breakdown, INSUFFICIENT EVIDENCE
│   ├── remediation/
│   │   └── engine.py          # Explanations, code fixes, unified diff patches, retest verifier
│   ├── reporting/
│   │   ├── json_sarif.py      # JSON + SARIF v2.1.0 exporters
│   │   ├── html_csv.py        # Jinja2 auto-escaped HTML + CSV exporters
│   │   └── pdf.py             # ReportLab PDF exporter
│   ├── monitoring/
│   │   ├── fingerprint.py     # SHA-256 tool-definition baseline & drift/rug-pull detector
│   │   ├── github.py          # PR comment builder, webhook HMAC verifier, repo/commit metadata
│   │   └── scheduler.py       # Background scan queue, cancellation, timeouts, alerts
│   ├── api/
│   │   ├── app.py             # FastAPI app, lifespan, security headers, rate limiter, CORS, dashboard mount
│   │   ├── auth.py            # Argon2id passwords, HMAC tokens, API keys, CSRF, RBAC dependencies
│   │   └── routes.py          # All REST endpoints for projects, servers, scans, findings, reports, orgs, admin
│   ├── cli/
│   │   └── main.py            # Typer + Rich CLI (`scan`, `server-probe`, `remediate`, `serve`, `mcp-serve`, `rules`)
│   └── mcp_server.py          # Authenticated real MCP tool server exposing scanner workflows (STDIO JSON-RPC)
├── rules/
│   └── default_rules.yaml     # Declarative YAML rule definitions
├── frontend/                  # React + TypeScript + Tailwind SPA + static fallback bundle
├── examples/
│   ├── sample_mcp_config.json # Existing showcase fixture (preserved)
│   ├── validate_mcp_config.py # Existing showcase structural validator (preserved)
│   ├── clean_mcp_server/      # Clean synthetic MCP server fixture (should pass cleanly)
│   └── vulnerable_mcp_server/ # Intentionally vulnerable MCP fixtures for test suite
├── tests/                     # Unit, integration, security, E2E, performance test suites
├── .github/workflows/ci.yml   # Automated test + security self-scan workflow
├── pyproject.toml
├── Dockerfile
├── docker-compose.yml
└── [Docs: README.md, ARCHITECTURE.md, SECURITY.md, PRIVACY.md, THREAT_MODEL.md, ...]
```

---

## Execution Phases & Gates

1. **Core Models, Security Controls, Discovery & Persistence (Modules A, K, Config)**
   - Gate: Unit tests for Finding normalization, SSRF guard, SafeZip, secret redaction, SQLite persistence, custom YAML rules.
2. **Protocol Client, Static/AST/Multi-Lang, Secrets, AI Security, Permissions, Auth, Privacy, Supply Chain, Dynamic Engine (Modules B–I)**
   - Gate: Clean vs vulnerable fixture tests verifying zero false-positive sweep on clean fixture and exact expected findings on vulnerable fixtures.
3. **Scoring, Remediation, Reporting & Monitoring (Modules J, L, M, N, O)**
   - Gate: Deterministic score + `INSUFFICIENT EVIDENCE` gating tests, patch retest verification tests, valid SARIF/JSON/HTML/PDF/CSV outputs.
4. **FastAPI Backend, RBAC, Rate Limiting, Enterprise Flows, CLI & MCP Server (Modules P, Q, R)**
   - Gate: API integration + security tests (auth bypass, tenant isolation, SSRF, ZIP slip, rate limits), E2E scan->report->retest flow, CLI tests.
5. **Web Dashboard UI (24 Views)**
   - Gate: TypeScript/Vite build or static dashboard verification + API wiring check across all views.
6. **Hardening, 5 Independent Reviews & Full Documentation**
   - Gate: Complete `pytest` suite passing, security self-scan of `mcp-server-security-scanner` itself, honest `IMPLEMENTATION_STATUS.md`.
