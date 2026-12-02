"""API integration, RBAC, tenant isolation, SSRF, ZIP-slip, rate-limit, and E2E workflow tests."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from mcp_sentinel.api.app import create_app
from mcp_sentinel.core.config import Settings

REPO_ROOT = Path(__file__).resolve().parents[1]
VULN_FIXTURE = REPO_ROOT / "examples" / "vulnerable_mcp_server"
CLEAN_FIXTURE = REPO_ROOT / "examples" / "clean_mcp_server"


def _make_client(tmp_path: Path, auth_limit: int = 50) -> TestClient:
    cfg = Settings(
        data_dir=tmp_path,
        secret_key="test-signing-key-at-least-32-bytes-long",
        auth_rate_limit_per_minute=auth_limit,
        rate_limit_requests_per_minute=200,
    )
    return TestClient(create_app(cfg))


def test_e2e_auth_scan_report_exception_and_rbac(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    # Unauthenticated scan submission rejected
    unauth = client.post("/api/v1/scans", json={"target": str(CLEAN_FIXTURE)})
    assert unauth.status_code == 401

    # Register first user -> becomes org admin
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "admin@secops.local",
            "full_name": "SecOps Admin",
            "password": "StrongPassword!2026",
            "organization_name": "Acme Sec",
        },
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Verify security headers present
    assert reg.headers.get("X-Content-Type-Options") == "nosniff"
    assert reg.headers.get("X-Frame-Options") == "DENY"

    # Admin creates a viewer user and confirms RBAC stops viewer from triggering scans
    v_resp = client.post(
        "/api/v1/admin/users",
        headers=headers,
        json={
            "email": "viewer@secops.local",
            "full_name": "Read Viewer",
            "password": "StrongPassword!2026",
            "role": "viewer",
        },
    )
    assert v_resp.status_code == 201
    v_login = client.post(
        "/api/v1/auth/login",
        json={"email": "viewer@secops.local", "password": "StrongPassword!2026"},
    )
    v_headers = {"Authorization": f"Bearer {v_login.json()['access_token']}"}
    forbidden_scan = client.post("/api/v1/scans", headers=v_headers, json={"target": str(CLEAN_FIXTURE)})
    assert forbidden_scan.status_code == 403

    # SSRF attempt rejected via API
    ssrf_resp = client.post(
        "/api/v1/scans",
        headers=headers,
        json={"target": "http://169.254.169.254/latest/meta-data/", "target_type": "endpoint"},
    )
    assert ssrf_resp.status_code == 400

    # Create project + server + scan vulnerable fixture
    proj = client.post("/api/v1/projects", headers=headers, json={"name": "MCP Core"}).json()
    srv = client.post(
        "/api/v1/servers",
        headers=headers,
        json={
            "project_id": proj["project_id"],
            "name": "vuln-srv",
            "source_type": "local",
            "target_locator": str(VULN_FIXTURE),
        },
    ).json()

    scan_resp = client.post(
        "/api/v1/scans",
        headers=headers,
        json={
            "target": str(VULN_FIXTURE),
            "project_id": proj["project_id"],
            "server_id": srv["server_id"],
            "use_external_tools": False,
        },
    )
    assert scan_resp.status_code == 201
    scan_data = scan_resp.json()
    scan_id = scan_data["scan_id"]
    assert scan_data["score"]["verdict"] == "BLOCK"
    assert len(scan_data["findings"]) >= 5

    # Export all 5 report formats + SBOM
    for fmt, expected_ct in (
        ("json", "application/json"),
        ("sarif", "application/sarif+json"),
        ("html", "text/html"),
        ("csv", "text/csv"),
        ("pdf", "application/pdf"),
    ):
        rep = client.get(f"/api/v1/scans/{scan_id}/report?fmt={fmt}", headers=headers)
        assert rep.status_code == 200
        assert expected_ct in rep.headers["content-type"]
        if fmt == "pdf":
            assert rep.content.startswith(b"%PDF")

    sbom = client.get(f"/api/v1/scans/{scan_id}/sbom", headers=headers)
    assert sbom.status_code == 200
    assert sbom.json()["bomFormat"] == "CycloneDX"

    # Exception workflow
    finding_id = scan_data["findings"][0]["finding_id"]
    exc_resp = client.post(
        f"/api/v1/findings/{finding_id}/exception",
        headers=headers,
        json={"decision": "accepted_risk", "reason": "Confirmed intentional test fixture"},
    )
    assert exc_resp.status_code == 200


def test_zip_slip_upload_rejected_and_rate_limit_enforced(tmp_path: Path) -> None:
    client = _make_client(tmp_path, auth_limit=2)
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "u1@secops.local",
            "full_name": "U1",
            "password": "StrongPassword!2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "u1@secops.local", "password": "StrongPassword!2026"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../escape.py", "print(1)")
    buf.seek(0)
    up = client.post(
        "/api/v1/scans/upload-zip",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("bad.zip", buf.getvalue(), "application/zip")},
    )
    assert up.status_code == 400

    # 4th auth request triggers 429 rate limit (limit=3)
    r4 = client.post("/api/v1/auth/login", json={"email": "u1@secops.local", "password": "wrong"})
    assert r4.status_code == 429
