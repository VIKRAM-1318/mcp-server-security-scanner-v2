# Threat Model — MCP Sentinel

## Assets Protected
- Host OS executing MCP Sentinel CLI/API
- Organization workspace data, findings, and audit logs in SQLite
- Authentication credentials (Argon2id hashes, HMAC signing key, API keys, optional GitHub tokens)
- Integrity of security reports (SARIF, HTML, PDF, CSV)

## Trust Boundaries & Mitigations
| Boundary | Threat | Mitigation Implemented |
|---|---|---|
| Untrusted Source Repo | Arbitrary code execution during AST/YAML parsing | Strict `ast.parse`, `yaml.safe_load`, no dynamic imports (`static_ast.py`) |
| ZIP Archive Upload | Zip-Slip traversal, symlink escape, zip bombs | Path normalization + `relative_to()`, symlink blocking, size/count caps (`safe_extract_zip`) |
| HTTP Endpoint / Repo URL | Server-Side Request Forgery to LAN or `169.254.169.254` | Hostname DNS resolution check + private/loopback/metadata IP blocking (`validate_outbound_url`) |
| Untrusted Tool Descriptions | Prompt injection / XSS in reports & dashboard | Jinja2 `autoescape=True` for HTML (`html_csv.py`), React text escaping, CSV formula prefixing |
| Multi-Tenant API | Cross-organization data access or privilege escalation | `org_id` scoped SQL queries + `require_roles` RBAC (`api/auth.py`, `api/routes.py`) |
| Auth Endpoints | Brute-force credential guessing, forged `alg=none` JWT | Per-IP sliding-window rate limiter (`SlidingWindowRateLimiter`) + strict HS256 verification |
| STDIO Dynamic Probing | Secret leakage to target process, hung subprocess | Stripped environment (`build_sanitized_subprocess_env`) + asyncio timeout termination |
