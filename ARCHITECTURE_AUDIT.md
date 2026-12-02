# Architecture Audit — `VIKRAM-1318/mcp-server-security-scanner`

**Audit Date:** 2026-12-02  
**Inspected Repository:** `VIKRAM-1318/mcp-server-security-scanner`  
**Inspected Branches:** `main` (`05fadac`), `origin/upgrade/2026-11-30-engineering-pass` (`00ac48a`)  
**Audited Working Branch:** `feat/security-assessment-platform` (branched from `origin/upgrade/2026-11-30-engineering-pass`)

---

## 1. Repository Inventory

### 1.1 Files on `main` (`05fadac`)
- `LICENSE.md` — Commercial-restricted showcase notice referencing an external Agensi package (`https://agensi.io/skills/mcp-server-security-scanner`).
- `README.md` — Showcase description of an offline 5-stage MCP config scanner (`R1-R9`), sample output snippet, and links to external distribution. No runnable source code exists on `main`.

### 1.2 Files on `origin/upgrade/2026-11-30-engineering-pass` (`00ac48a`)
- `.gitignore` — Basic Python ignores (`__pycache__/`, `.pytest_cache/`, `.venv/`, `.env`).
- `LICENSE.md` — Same commercial showcase notice.
- `README.md` — Expanded showcase README with Mermaid diagram and usage for the showcase helper.
- `examples/sample_mcp_config.json` — Minimal valid 1-tool MCP config fixture (`sample-filesystem-mcp`, `read_docs`).
- `examples/validate_mcp_config.py` — 68-line stdlib structural JSON validator checking `server.name`, `server.transport`, `server.env`, and `tools[].{name, description, inputSchema}`.
- `tests/test_showcase_validator.py` — 3 pytest unit tests (`test_sample_config_is_valid`, `test_rejects_missing_server_and_empty_tools`, `test_rejects_invalid_tool_fields`). Verified passing (`3 passed in 0.06s`) under Python 3.10.11 / pytest 9.0.2.

### 1.3 Missing Operational Artifacts
- No `pyproject.toml`, dependency lock/manifest, or installable package.
- No `.github/workflows/` CI/CD pipeline.
- No `SECURITY.md`, `PRIVACY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `THREAT_MODEL.md`.
- No scanner engines (static, dynamic, protocol, AI security, permissions, supply chain, privacy).
- No MCP protocol client or MCP server tool implementation.
- No scoring engine, remediation engine, or SARIF/HTML/PDF/CSV report exporters.
- No backend API, authentication, database persistence, rate limiting, or web dashboard.
- No CLI beyond the showcase structural validator (`examples/validate_mcp_config.py`).

---

## 2. Classification of Existing Components

| Component | Status | Assessment & Disposition |
|---|---|---|
| `examples/validate_mcp_config.py` | **Works** | Pure stdlib structural JSON validator; cleanly rejects malformed root/server/tool shapes without executing input. **Preserve** and integrate/test alongside the full platform. |
| `examples/sample_mcp_config.json` | **Works** | Clean minimal JSON fixture. **Preserve** and expand `examples/` with clean & intentionally vulnerable MCP fixtures. |
| `tests/test_showcase_validator.py` | **Works** | 3 passing unit tests covering the structural validator. **Preserve** and keep green throughout refactoring. |
| `.gitignore` | **Partially works** | Covers Python basics, misses Node/dist artifacts, SQLite DBs, build outputs, generated scan reports, IDE directories. **Extend**. |
| `README.md` | **Needs replacement** | Currently describes showcase-only status and claims external features not present in repo. **Rewrite** once platform is implemented so every claim maps directly to tested code. |
| `LICENSE.md` | **Preserve pending owner decision** | Contains explicit commercial notice (`All rights reserved` for external Agensi skill). Left untouched on this branch; noted in open decisions for repo owner (`VIKRAM-1318`) before merging/releasing public source. |
| Scanner Core / Backend / UI / Protocol / CI | **Missing** | Must be designed and implemented cleanly from the ground up. |

---

## 3. M8ven Trust Index Observations Analysis

Evaluating the M8ven findings against actual repository evidence:

| Observation | Root Cause in Current Repo | Verdict |
|---|---|---|
| Source code not accessible | `main` contains only `README.md` and `LICENSE.md`; even `upgrade/` contains only a 68-line validator. | **Accurate repository gap** — full platform source must live in this repo. |
| Zero tools detected | Repo contains no MCP server implementation or discoverable tool manifests. | **Accurate** — expose real MCP tools (`mcp_sentinel.mcp_server`) only where backed by actual scanner operations. |
| No test suite detected | `main` has no `tests/` directory (`upgrade/` has 3 showcase tests). | **Accurate on `main`** — comprehensive unit, integration, security, and E2E tests required. |
| Privacy policy missing | No `PRIVACY.md` file exists. | **Accurate documentation gap** — create honest `PRIVACY.md` + data-privacy analyzer. |
| Anonymous access only / No rate limiting | No HTTP service or API exists yet. | **N/A for CLI-only, Applicable once API added** — web API must enforce Argon2 password hashing, token/API-key auth, RBAC, and rate limiting. |
| No hardcoded API keys detected | Confirmed clean on existing files (`main` and `upgrade/`). | **Accurate** — maintain strict secrets hygiene and secret scanning in CI. |
| README & License present | Both exist on `main`. | **Accurate**. |

---

## 4. Environment Capabilities & Constraints Observed

Verified on local workstation (`win32`, Python `3.10.11`, Node `v24.22.1`, npm `12.2.3`):
- **Available Python packages:** `fastapi` (0.128.3), `uvicorn` (0.40.0), `pydantic` (2.12.5), `httpx` (0.28.1), `aiosqlite` (0.22.1), `cryptography` (46.0.4), `argon2-cffi` (25.1.0), `reportlab` (4.4.9), `Jinja2` (3.1.6), `PyYAML` (6.0.3), `jsonschema` (4.25.1), `rich` (14.2.0), `typer` (0.21.1), `pytest` (9.0.2), `defusedxml` (0.7.1), `bleach` (6.3.0).
- **Unavailable local tools on PATH:** `docker`, `semgrep`, `gitleaks`, `osv-scanner`, and the `mcp` PyPI package is not currently installed.
- **Architectural Implication:**
  - All core scanning, AST analysis, secret detection, MCP JSON-RPC 2.0 protocol client/server, dependency manifest parsing, scoring, remediation, FastAPI API, and HTML/JSON/SARIF/CSV/PDF reporting can run natively with installed dependencies without placeholders.
  - External scanners (`semgrep`, `gitleaks`, `osv-scanner`) and remote APIs (OSV.dev, GitHub API) must be integrated through optional adapters that check availability at runtime and record `NOT ASSESSED` in `unavailable_checks` when absent/offline — never fabricating results.
