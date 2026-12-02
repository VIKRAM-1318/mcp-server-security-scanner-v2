# Contributing to MCP Sentinel

## Engineering Standards
- All scanner inputs (source files, tool descriptions, JSON configs, archives, HTTP responses) must be treated strictly as untrusted data. Never dynamically import or execute scanned targets.
- Every finding emitted by a scanner module must use `mcp_sentinel.core.models.Finding` with accurate file/line citations or `None` when evidence is unavailable.
- Never fabricate scores or silent passes: checks that cannot execute must emit `UnavailableCheck(..., status="NOT ASSESSED")`.
- Add unit/integration tests using synthetic clean and vulnerable fixtures in `tests/` before submitting changes.
- Verify the full suite (`python -m pytest -v`) and frontend build (`cd frontend && npm run build`) pass locally.
