# Deployment Guide — MCP Sentinel

## 1. Local Development Setup
```bash
python -m pip install -e ".[dev]"
cd frontend && npm install && npm run build && cd ..
```

Start API + compiled dashboard (loopback only):
```bash
mcp-sentinel serve --host 127.0.0.1 --port 8080
```
Open `http://127.0.0.1:8080`.

## 2. Production Environment Variables
When `MCP_SENTINEL_ENV=production`, `MCP_SENTINEL_SECRET_KEY` **must** be set to a random 32+ byte secret (startup refuses to run without it):
```bash
export MCP_SENTINEL_ENV=production
export MCP_SENTINEL_SECRET_KEY="<openssl rand -hex 32>"
export MCP_SENTINEL_DATA_DIR="/var/lib/mcp-sentinel"
export MCP_SENTINEL_CORS_ORIGINS="https://sentinel.example.com"
export MCP_SENTINEL_GITHUB_WEBHOOK_SECRET="<webhook-hmac-secret>"
```

## 3. Docker Compose Deployment
```bash
MCP_SENTINEL_SECRET_KEY=$(openssl rand -hex 32) docker compose up --build -d
```
The provided `Dockerfile` runs as non-root UID `10001` (`sentinel`) and `docker-compose.yml` drops all Linux capabilities (`cap_drop: [ALL]`) with `no-new-privileges: true`.

## 4. Optional External Scanners
Installing `semgrep`, `gitleaks`, and `osv-scanner` on the host PATH automatically activates them during directory scans. If omitted, MCP Sentinel runs its built-in AST, secret, and offline advisory engines and marks missing external scanners explicitly as `NOT ASSESSED`.
