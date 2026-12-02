# API Documentation — MCP Sentinel v2.0 (`/api/v1`)

Interactive Swagger/OpenAPI docs are available at `/api/docs` when running the FastAPI server (`mcp-sentinel serve`).

## Authentication
All protected routes accept either:
- `Authorization: Bearer <HS256 access_token>`
- `X-API-Key: mcps_<key>`

## Endpoints Summary
| Method | Path | Role | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/health` | Public | Liveness probe |
| `POST` | `/api/v1/auth/register` | Public | Create isolated workspace organization & admin user |
| `POST` | `/api/v1/auth/login` | Public | Verify Argon2id password & issue bearer token |
| `GET` | `/api/v1/auth/me` | Auth | Current user profile & org context |
| `POST` | `/api/v1/api-keys` | Admin, Analyst | Issue SHA-256 hashed scoped API key |
| `GET` | `/api/v1/admin/users` | Admin | List organization users |
| `POST` | `/api/v1/admin/users` | Admin | Provision team user (`admin`/`analyst`/`viewer`) inside org |
| `GET` | `/api/v1/admin/audit-logs` | Admin | Inspect security audit log |
| `POST` | `/api/v1/projects` | Admin, Analyst | Create assessment project |
| `GET` | `/api/v1/projects` | Auth | List organization projects |
| `POST` | `/api/v1/servers` | Admin, Analyst | Register MCP server + monitoring settings |
| `GET` | `/api/v1/servers` | Auth | List organization MCP servers |
| `POST` | `/api/v1/servers/{id}/approve-baseline` | Admin, Analyst | Pin approved SHA-256 tool fingerprints |
| `POST` | `/api/v1/scans` | Admin, Analyst | Execute sync/async scan (`local`, `github`, `endpoint`, `mcp_config`) |
| `POST` | `/api/v1/scans/upload-zip` | Admin, Analyst | SafeZip scan upload |
| `GET` | `/api/v1/scans` | Auth | List scan history |
| `GET` | `/api/v1/scans/compare` | Auth | Diff baseline vs current findings |
| `GET` | `/api/v1/scans/{scan_id}` | Auth | Full `ScanResult` JSON |
| `GET` | `/api/v1/scans/{scan_id}/report?fmt=...` | Auth | Export `json`, `sarif`, `html`, `csv`, or `pdf` |
| `GET` | `/api/v1/scans/{scan_id}/sbom` | Auth | Export CycloneDX 1.5 SBOM |
| `GET` | `/api/v1/scans/{scan_id}/pr-comment` | Auth | Render Markdown PR security summary |
| `GET` | `/api/v1/findings/{finding_id}` | Auth | Retrieve finding details & patch diff |
| `POST` | `/api/v1/findings/{finding_id}/exception` | Admin, Analyst | Mark `false_positive` or `accepted_risk` |
| `POST` | `/api/v1/findings/{finding_id}/retest` | Admin, Analyst | Re-run rules to verify code remediation |
| `GET` | `/api/v1/alerts` | Auth | View tool-drift monitoring alerts |
| `GET` | `/api/v1/rules` | Auth | List active YAML security rules |
| `POST` | `/api/v1/webhooks/github` | HMAC-SHA256 | Receive signed GitHub repository webhook events |
