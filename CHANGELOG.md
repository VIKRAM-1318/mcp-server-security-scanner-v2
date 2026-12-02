# Changelog

## 2.0.0 — 2026-12-02 (Branch: `feat/security-assessment-platform`)
- Built full modular `mcp_sentinel` security assessment package (`src/mcp_sentinel/`):
  - Multi-target intake & discovery (`local`, `mcp_config`, `zip`, `github`, `endpoint`, `stdio`) with Zip-Slip/bomb and SSRF defenses.
  - Spec-compliant JSON-RPC 2.0 MCP client and schema/protocol inspector.
  - AI Security Engine (tool poisoning, hidden tags, bidi characters, cross-tool shadowing, tool drift, prompt f-strings, exfiltration pairs).
  - Tool Permission Analyzer, Python AST SAST, Multi-Language & Dockerfile/GHA rules, custom YAML rules, redacted Secret Scanner.
  - Auth/AuthZ analyzer, Data Privacy engine, Supply Chain CycloneDX SBOM + offline/live OSV checker, optional Semgrep/Gitleaks/OSV-Scanner adapters.
  - Isolated opt-in Dynamic Testing Engine, deterministic 0-100 Scoring Engine with `INSUFFICIENT EVIDENCE` gating, Remediation & live Retest verification.
  - JSON, SARIF 2.1.0, HTML, PDF (ReportLab), CSV exporters.
  - FastAPI enterprise backend (Argon2id, HS256 JWT, SHA-256 API keys, RBAC, org tenant isolation, rate limits, audit logs) + React/TS 24-view Web Dashboard + Typer CLI + STDIO `SentinelMCPServer`.
  - Complete test suite and technical/governance documentation.

## 1.0.0 — Showcase Baseline
- Showcase README, commercial notice (`LICENSE.md`), and minimal JSON config validator (`examples/validate_mcp_config.py`).
