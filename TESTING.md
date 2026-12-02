# Testing Guide — MCP Sentinel

## Automated Test Suite
Run all unit, integration, security, dynamic STDIO sandbox, multi-tenant RBAC, reporting, CLI, and performance tests:
```bash
python -m pytest -v
```

### Test Modules
- `tests/test_showcase_validator.py` — Preserved structural MCP config JSON validator checks.
- `tests/test_core_security.py` — Secret redaction, SSRF IP/metadata blocking, path traversal containment, Zip-Slip & size-limit rejection, `INSUFFICIENT EVIDENCE` scoring gate, deduplication, and SHA-256 tool-drift alerts.
- `tests/test_scanners_and_scoring.py` — Clean vs intentionally vulnerable MCP server fixtures (`examples/clean_mcp_server` vs `examples/vulnerable_mcp_server`) and live remediation retest verification.
- `tests/test_dynamic_and_mcp_server.py` — Opt-in live STDIO probing against the clean fixture plus `SentinelMCPServer` JSON-RPC 2.0 tool execution and workspace jail enforcement.
- `tests/test_api_and_e2e.py` — FastAPI end-to-end flow: registration, security headers, RBAC (`viewer` vs `admin`), SSRF rejection, scan execution, JSON/SARIF/HTML/CSV/PDF/SBOM exports, risk exception marking, Zip-Slip upload blocking, and sliding-window rate limiting.
- `tests/test_performance_and_tenant_isolation.py` — Multi-tenant isolation across independent organizations, `X-API-Key` auth, JS/TS/Go/GitHub Actions rules, and 120-file benchmark.
- `tests/test_reporting_and_cli.py` — SARIF 2.1.0 schema output, XSS escaping in HTML, CSV formula-injection neutralization, ReportLab PDF generation, GitHub webhook HMAC-SHA256 verification, and CLI exit codes.

## Frontend Build Verification
```bash
cd frontend
npm run build
```
Runs `tsc --noEmit` followed by `vite build` into `frontend/dist/`.
