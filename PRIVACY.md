# Privacy Policy — MCP Sentinel

## Scope
This policy explains what data MCP Sentinel processes when run locally via CLI, executed as a STDIO MCP server, or self-hosted via the FastAPI web dashboard.

## Data Processed
1. **Local CLI Scans:** Source files, configs, and dependency manifests are inspected locally in memory. Reports (`json`, `sarif`, `html`, `csv`, `pdf`) are written only to paths explicitly requested by the user. No telemetry or usage analytics are transmitted externally unless `--network-intel` is explicitly enabled to query `api.osv.dev` with dependency package names/versions.
2. **Self-Hosted Web Dashboard:** Stores user account emails, Argon2id password hashes, organization identifiers, project metadata, scan results, audit logs, and risk exceptions in the configured SQLite database (`MCP_SENTINEL_DATA_DIR/mcp_sentinel.db`).
3. **GitHub Integration:** Optional `github_token` values are forwarded strictly to `api.github.com` / `github.com` in memory for repository retrieval and are never logged, stored in scan outputs, or printed in exceptions.

## Secret & PII Redaction
Detected API keys and bearer tokens are masked (`prefix****suffix`) in findings and logs. Sensitive environment values are omitted when spawning child processes.

## Data Retention & Deletion
Operators control local SQLite database files and temporary archive directories. Temporary extraction directories created for ZIP or GitHub scans are automatically deleted upon scan completion or failure.
