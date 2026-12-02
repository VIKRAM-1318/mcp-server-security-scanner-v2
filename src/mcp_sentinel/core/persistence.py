"""SQLite persistence layer with parameterized queries, RBAC entities, and audit logging."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any
from uuid import uuid4

from mcp_sentinel.core.models import Finding, ScanResult, utc_now_iso

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS organizations (
    org_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin', 'analyst', 'viewer')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    key_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS projects (
    project_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT,
    repo_url TEXT,
    created_by TEXT REFERENCES users(user_id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_servers (
    server_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    target_locator TEXT NOT NULL,
    transport TEXT DEFAULT 'auto',
    approved_tool_hashes_json TEXT NOT NULL DEFAULT '{}',
    monitoring_enabled INTEGER NOT NULL DEFAULT 0,
    schedule_cron TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
    project_id TEXT REFERENCES projects(project_id) ON DELETE SET NULL,
    server_id TEXT REFERENCES mcp_servers(server_id) ON DELETE SET NULL,
    triggered_by TEXT REFERENCES users(user_id),
    status TEXT NOT NULL,
    profile TEXT NOT NULL,
    overall_score REAL,
    letter_grade TEXT NOT NULL,
    verdict TEXT NOT NULL,
    scan_coverage REAL NOT NULL,
    result_json TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    org_id TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    category TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    affected_file TEXT,
    line_start INTEGER,
    data_json TEXT NOT NULL,
    first_detected TEXT NOT NULL,
    last_detected TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_fp ON findings(org_id, fingerprint);

CREATE TABLE IF NOT EXISTS vulnerability_exceptions (
    exception_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    decision TEXT NOT NULL CHECK(decision IN ('false_positive', 'accepted_risk')),
    reason TEXT NOT NULL,
    created_by TEXT NOT NULL REFERENCES users(user_id),
    expires_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(org_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS monitoring_alerts (
    alert_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
    server_id TEXT REFERENCES mcp_servers(server_id) ON DELETE CASCADE,
    scan_id TEXT REFERENCES scans(scan_id) ON DELETE SET NULL,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    log_id TEXT PRIMARY KEY,
    org_id TEXT,
    user_id TEXT,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


class Database:
    """Thread-safe parameterized SQLite persistence store."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)
            conn.commit()

    def create_organization(self, name: str) -> str:
        org_id = f"ORG-{uuid4().hex[:10].upper()}"
        unique_name = name.strip() or f"Workspace {org_id}"
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT org_id FROM organizations WHERE name = ?", (unique_name,)
            ).fetchone()
            if existing:
                unique_name = f"{unique_name} ({org_id[-6:]})"
            conn.execute(
                "INSERT INTO organizations (org_id, name, created_at) VALUES (?, ?, ?)",
                (org_id, unique_name, utc_now_iso()),
            )
            conn.commit()
        return org_id

    def ensure_default_org(self, name: str = "Default Organization") -> str:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT org_id FROM organizations ORDER BY created_at ASC LIMIT 1"
            ).fetchone()
            if row:
                return str(row["org_id"])
            org_id = f"ORG-{uuid4().hex[:10].upper()}"
            conn.execute(
                "INSERT INTO organizations (org_id, name, created_at) VALUES (?, ?, ?)",
                (org_id, name, utc_now_iso()),
            )
            conn.commit()
            return org_id

    def count_users(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
            return int(row["c"]) if row else 0

    def create_user(
        self,
        *,
        org_id: str,
        email: str,
        full_name: str,
        password_hash: str,
        role: str = "analyst",
    ) -> dict[str, Any]:
        user_id = f"USR-{uuid4().hex[:10].upper()}"
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO users (user_id, org_id, email, full_name, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (user_id, org_id, email.lower().strip(), full_name.strip(), password_hash, role, now),
            )
            conn.commit()
        return {
            "user_id": user_id,
            "org_id": org_id,
            "email": email.lower().strip(),
            "full_name": full_name.strip(),
            "role": role,
            "created_at": now,
        }

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE email = ?", (email.lower().strip(),)
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT user_id, org_id, email, full_name, role, is_active, created_at FROM users WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            return dict(row) if row else None

    def list_users(self, org_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT user_id, org_id, email, full_name, role, is_active, created_at FROM users WHERE org_id = ? ORDER BY created_at DESC",
                (org_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def create_api_key(
        self, *, org_id: str, user_id: str, name: str, raw_token: str, scopes: list[str]
    ) -> dict[str, Any]:
        key_id = f"KEY-{uuid4().hex[:10].upper()}"
        key_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        prefix = raw_token[:10]
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO api_keys (key_id, org_id, user_id, name, key_prefix, key_hash, scopes_json, revoked, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (key_id, org_id, user_id, name, prefix, key_hash, json.dumps(scopes), now),
            )
            conn.commit()
        return {"key_id": key_id, "name": name, "key_prefix": prefix, "scopes": scopes, "created_at": now}

    def lookup_api_key(self, raw_token: str) -> dict[str, Any] | None:
        key_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT k.key_id, k.org_id, k.user_id, k.scopes_json, k.revoked, u.email, u.full_name, u.role, u.is_active
                FROM api_keys k
                JOIN users u ON u.user_id = k.user_id
                WHERE k.key_hash = ? AND k.revoked = 0 AND u.is_active = 1
                """,
                (key_hash,),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE api_keys SET last_used_at = ? WHERE key_id = ?",
                (utc_now_iso(), row["key_id"]),
            )
            conn.commit()
            return dict(row)

    def create_project(
        self,
        *,
        org_id: str,
        name: str,
        description: str | None = None,
        repo_url: str | None = None,
        created_by: str | None = None,
    ) -> dict[str, Any]:
        project_id = f"PRJ-{uuid4().hex[:10].upper()}"
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO projects (project_id, org_id, name, description, repo_url, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (project_id, org_id, name.strip(), description, repo_url, created_by, now),
            )
            conn.commit()
        return {
            "project_id": project_id,
            "org_id": org_id,
            "name": name.strip(),
            "description": description,
            "repo_url": repo_url,
            "created_at": now,
        }

    def list_projects(self, org_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM projects WHERE org_id = ? ORDER BY created_at DESC",
                (org_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_project(self, org_id: str, project_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM projects WHERE org_id = ? AND project_id = ?",
                (org_id, project_id),
            ).fetchone()
            return dict(row) if row else None

    def register_server(
        self,
        *,
        org_id: str,
        project_id: str,
        name: str,
        source_type: str,
        target_locator: str,
        transport: str = "auto",
        monitoring_enabled: bool = False,
        schedule_cron: str | None = None,
    ) -> dict[str, Any]:
        server_id = f"SRV-{uuid4().hex[:10].upper()}"
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO mcp_servers (
                    server_id, org_id, project_id, name, source_type, target_locator,
                    transport, approved_tool_hashes_json, monitoring_enabled, schedule_cron, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, '{}', ?, ?, ?, ?)
                """,
                (
                    server_id,
                    org_id,
                    project_id,
                    name.strip(),
                    source_type,
                    target_locator,
                    transport,
                    1 if monitoring_enabled else 0,
                    schedule_cron,
                    now,
                    now,
                ),
            )
            conn.commit()
        return {
            "server_id": server_id,
            "org_id": org_id,
            "project_id": project_id,
            "name": name.strip(),
            "source_type": source_type,
            "target_locator": target_locator,
            "transport": transport,
            "approved_tool_hashes": {},
            "monitoring_enabled": monitoring_enabled,
            "schedule_cron": schedule_cron,
            "created_at": now,
        }

    def list_servers(self, org_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM mcp_servers WHERE org_id = ? ORDER BY created_at DESC",
                (org_id,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["approved_tool_hashes"] = json.loads(d.pop("approved_tool_hashes_json", "{}"))
                d["monitoring_enabled"] = bool(d["monitoring_enabled"])
                out.append(d)
            return out

    def get_server(self, org_id: str, server_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM mcp_servers WHERE org_id = ? AND server_id = ?",
                (org_id, server_id),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["approved_tool_hashes"] = json.loads(d.pop("approved_tool_hashes_json", "{}"))
            d["monitoring_enabled"] = bool(d["monitoring_enabled"])
            return d

    def update_approved_tool_hashes(
        self, org_id: str, server_id: str, hashes: dict[str, str]
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE mcp_servers SET approved_tool_hashes_json = ?, updated_at = ? WHERE org_id = ? AND server_id = ?",
                (json.dumps(hashes, sort_keys=True), utc_now_iso(), org_id, server_id),
            )
            conn.commit()

    def save_scan_result(
        self, *, org_id: str, result: ScanResult, triggered_by: str | None = None
    ) -> None:
        exceptions = self.list_exceptions_map(org_id)
        for finding in result.findings:
            fp = finding.fingerprint or finding.finding_id
            if fp in exceptions:
                finding.verification_status = exceptions[fp]["decision"]  # type: ignore[assignment]

        result_payload = result.model_dump_json()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans (
                    scan_id, org_id, project_id, server_id, triggered_by, status, profile,
                    overall_score, letter_grade, verdict, scan_coverage, result_json, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.scan_id,
                    org_id,
                    result.project_id,
                    result.server_id,
                    triggered_by,
                    result.status,
                    result.profile,
                    result.score.overall_score,
                    result.score.letter_grade,
                    result.score.verdict,
                    result.score.scan_coverage,
                    result_payload,
                    result.started_at,
                    result.completed_at,
                ),
            )
            conn.execute("DELETE FROM findings WHERE scan_id = ?", (result.scan_id,))
            for f in result.findings:
                conn.execute(
                    """
                    INSERT INTO findings (
                        finding_id, scan_id, org_id, fingerprint, rule_id, title, severity, confidence,
                        category, verification_status, affected_file, line_start, data_json, first_detected, last_detected
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f.finding_id,
                        result.scan_id,
                        org_id,
                        f.fingerprint or f.finding_id,
                        f.rule_id,
                        f.title,
                        f.severity.value,
                        f.confidence.value,
                        f.category.value,
                        f.verification_status.value,
                        f.affected_file,
                        f.line_start,
                        f.model_dump_json(),
                        f.first_detected,
                        f.last_detected,
                    ),
                )
            conn.commit()

    def list_scans(self, org_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT scan_id, org_id, project_id, server_id, status, profile,
                       overall_score, letter_grade, verdict, scan_coverage, started_at, completed_at
                FROM scans WHERE org_id = ? ORDER BY started_at DESC LIMIT ?
                """,
                (org_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_scan(self, org_id: str, scan_id: str) -> ScanResult | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT result_json FROM scans WHERE org_id = ? AND scan_id = ?",
                (org_id, scan_id),
            ).fetchone()
            if not row:
                return None
            return ScanResult.model_validate_json(row["result_json"])

    def get_finding(self, org_id: str, finding_id: str) -> Finding | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT data_json FROM findings WHERE org_id = ? AND finding_id = ?",
                (org_id, finding_id),
            ).fetchone()
            if not row:
                return None
            return Finding.model_validate_json(row["data_json"])

    def save_exception(
        self,
        *,
        org_id: str,
        fingerprint: str,
        decision: str,
        reason: str,
        created_by: str,
        expires_at: str | None = None,
    ) -> dict[str, Any]:
        exception_id = f"EXC-{uuid4().hex[:10].upper()}"
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO vulnerability_exceptions (
                    exception_id, org_id, fingerprint, decision, reason, created_by, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(org_id, fingerprint) DO UPDATE SET
                    decision = excluded.decision,
                    reason = excluded.reason,
                    created_by = excluded.created_by,
                    expires_at = excluded.expires_at
                """,
                (exception_id, org_id, fingerprint, decision, reason, created_by, expires_at, now),
            )
            conn.execute(
                "UPDATE findings SET verification_status = ? WHERE org_id = ? AND fingerprint = ?",
                (decision, org_id, fingerprint),
            )
            conn.commit()
        return {
            "exception_id": exception_id,
            "fingerprint": fingerprint,
            "decision": decision,
            "reason": reason,
            "created_at": now,
        }

    def list_exceptions_map(self, org_id: str) -> dict[str, dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM vulnerability_exceptions WHERE org_id = ?", (org_id,)
            ).fetchall()
            return {r["fingerprint"]: dict(r) for r in rows}

    def add_alert(
        self,
        *,
        org_id: str,
        server_id: str | None,
        scan_id: str | None,
        alert_type: str,
        severity: str,
        message: str,
    ) -> str:
        alert_id = f"ALT-{uuid4().hex[:10].upper()}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO monitoring_alerts (alert_id, org_id, server_id, scan_id, alert_type, severity, message, acknowledged, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (alert_id, org_id, server_id, scan_id, alert_type, severity, message, utc_now_iso()),
            )
            conn.commit()
        return alert_id

    def list_alerts(self, org_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM monitoring_alerts WHERE org_id = ? ORDER BY created_at DESC LIMIT 100",
                (org_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def write_audit_log(
        self,
        *,
        org_id: str | None,
        user_id: str | None,
        action: str,
        resource_type: str,
        resource_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        log_id = f"AUD-{uuid4().hex[:10].upper()}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (log_id, org_id, user_id, action, resource_type, resource_id, details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    log_id,
                    org_id,
                    user_id,
                    action,
                    resource_type,
                    resource_id,
                    json.dumps(details or {}),
                    utc_now_iso(),
                ),
            )
            conn.commit()

    def list_audit_logs(self, org_id: str, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE org_id = ? ORDER BY created_at DESC LIMIT ?",
                (org_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]
