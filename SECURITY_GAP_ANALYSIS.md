# Security Gap Analysis — Existing Repository & Target Platform

**Audit Target:** `VIKRAM-1318/mcp-server-security-scanner`  
**Date:** 2026-12-02

---

## 1. Current Repository Gaps

| Area | Current State | Security / Reliability Risk | Required Remediation |
|---|---|---|---|
| **Source Code Availability** | No scanner source code in repository (`README` + `LICENSE` on `main`; 1 JSON validator on `upgrade/`). | Cannot verify security behavior, run audits, or satisfy trust-index transparency. | Implement complete modular package `mcp_sentinel` with open tests and architecture docs. |
| **MCP Protocol Inspection** | None. | Cannot connect to live STDIO/HTTP/SSE MCP servers, verify protocol versions, inspect declared tools/resources/prompts, or detect runtime capability drift. | Build JSON-RPC 2.0 MCP client + capability/schema auditor + SHA-256 tool-definition fingerprinting. |
| **AI Security Risks** | None implemented in repo. | Prompt injection, hidden `<IMPORTANT>`/comment instructions in tool descriptions, tool poisoning, tool shadowing, and unsafe cross-tool exfiltration chains go undetected. | Implement AI security ruleset with multi-signal pattern & AST parameter-flow correlation plus evidence extraction. |
| **Static & Secrets Analysis** | None implemented in repo. | Hardcoded keys, SQLi, CMDi, path traversal, SSRF, `pickle`/`yaml.load` deserialization, weak TLS (`verify=False`), and auth bypasses remain unflagged. | Implement Python AST SAST engine + multi-language rule engine + Shannon-entropy & prefix secret detector (with strict redaction) + optional Semgrep/Gitleaks integration. |
| **Supply Chain & Dependencies** | None implemented in repo. | Vulnerable packages, unpinned actions (`uses: owner/repo@main`), risky container configs (`USER root`), and license/SBOM blindness. | Build manifest parsers, Dockerfile/GHA rules, CycloneDX SBOM builder, OSV API + offline advisory cache + `osv-scanner` integration. |
| **Scanner Self-Security** | No API, auth, rate limiting, or archive extraction controls exist yet. | Adding an API/ZIP/GitHub scanner introduces SSRF, Zip-Slip, zip bombs, command injection via git/STDIO args, XSS in HTML reports, and auth bypass risks if carelessly built. | Enforce strict security controls from day one (see Section 2). |
| **Privacy & Governance** | `PRIVACY.md`, `SECURITY.md`, `THREAT_MODEL.md` missing. | Unclear data handling, retention, token redaction guarantees, and vulnerability disclosure path. | Publish comprehensive governance docs and implement automated secret/PII redaction in logs and reports. |

---

## 2. Threat Model for the Scanner Platform Itself

Because `mcp-sentinel` ingests untrusted source code, archives, tool descriptions, and server responses, it must defend against these attack surfaces:

1. **Untrusted Code Execution:** Scanners NEVER `import`, `exec`, `eval`, or `subprocess`-execute arbitrary code from scanned repositories. Python code is parsed strictly via `ast.parse`; config files via `json.loads` / `yaml.safe_load`.
2. **Untrusted STDIO / Dynamic Probing:** STDIO MCP execution runs only with explicit `--allow-dynamic` / API authorization, validated command allowlists/sanitized environment (`env -i` style stripped host secrets so scanner API keys/tokens never leak to the target MCP process!), bounded timeouts, and stdout/stderr byte caps.
3. **SSRF on Endpoint / GitHub / Webhook URLs:** Validate schemes (`https://` or `http://` only when explicitly permitted), resolve hostnames, and block RFC1918 private networks, loopback (`127.0.0.0/8`, `::1`), link-local / cloud metadata (`169.254.0.0/16`), and multicast ranges unless `--allow-local-targets` is explicitly opted in for local dev/dynamic test sandboxes.
4. **ZIP Extraction (Zip-Slip & Zip Bombs):** Reject paths with `..`, drive letters, or symlinks; cap entry count, max uncompressed single-file size, and total uncompressed archive size + compression ratio.
5. **Prompt Injection in Tool Metadata:** Tool names, descriptions, and resources displayed in web UI/reports/logs are treated strictly as untrusted data — HTML-escaped in Jinja2/React and delimited cleanly in reports.
6. **API Auth, Session, and Tenant Isolation:**
   - Passwords hashed with Argon2id (`argon2-cffi`).
   - Sessions/JWTs signed with HMAC-SHA256 using runtime-configured secret (generated securely for ephemeral dev if unset, required in production mode).
   - API keys stored as SHA-256 digests (`key_prefix` + `key_hash`), never plaintext.
   - Sliding-window rate limiting on auth & scan endpoints + security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, `Referrer-Policy`).
   - Parameterized SQL only — zero string-interpolated queries.
   - Multi-tenant RBAC checks (`organization_id`, `role` in `admin`/`analyst`/`viewer`) on every project/scan/finding/exception endpoint.
7. **Token & Secret Redaction:** Secret detector matches never print raw secret material into findings, DB rows, logs, or reports; values are masked (`abcd****wxyz`).
