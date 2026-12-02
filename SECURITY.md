# Security Policy — MCP Sentinel

## Security Architecture Commitments
MCP Sentinel processes untrusted source repositories, MCP configuration manifests, tool descriptions, archives, and network endpoints. It enforces strict defensive boundaries:

- **Zero Arbitrary Execution:** Static analysis uses Python `ast.parse`, `json.loads`, and `yaml.safe_load`. Target source files are never imported or executed.
- **Sandboxed Subprocesses:** Dynamic STDIO checks are strictly opt-in (`allow_dynamic=True`), use a stripped environment (`build_sanitized_subprocess_env`) so scanner credentials never leak to targets, and enforce strict timeouts.
- **SSRF Controls:** Outbound HTTP probing rejects `file://`, RFC1918 private networks, loopback addresses, and cloud metadata IPs (`169.254.169.254`) unless local targets are explicitly authorized (`allow_local_targets=True`).
- **Archive Safety:** ZIP uploads reject Zip-Slip (`..` traversal, absolute paths, symlinks) and cap entry count (`2000`), entry size (`10 MiB`), and total extracted bytes (`100 MiB`).
- **Secret Redaction:** Detected credentials are masked (`abcd****wxyz`) before storage or reporting.
- **Authentication & Isolation:** Passwords use Argon2id; tokens use HS256 with strict signature validation; API keys are stored only as SHA-256 hashes; all database operations use parameterized SQLite queries scoped by `org_id`.

## Reporting a Vulnerability
Do not file public GitHub issues for unpatched security vulnerabilities in MCP Sentinel itself. Contact the repository maintainer (`VIKRAM-1318`) privately with reproduction steps and impact details.
