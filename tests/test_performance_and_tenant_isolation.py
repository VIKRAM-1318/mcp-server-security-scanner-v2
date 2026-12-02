"""Multi-tenant isolation, API key auth, multi-language SAST, tool drift, and performance tests."""

from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from mcp_sentinel.api.app import create_app
from mcp_sentinel.core.config import Settings
from mcp_sentinel.core.models import ScanRequest
from mcp_sentinel.monitoring.scheduler import run_assessment

REPO_ROOT = Path(__file__).resolve().parents[1]
CLEAN_FIXTURE = REPO_ROOT / "examples" / "clean_mcp_server"


def test_multi_tenant_isolation_and_api_key_auth(tmp_path: Path) -> None:
    cfg = Settings(
        data_dir=tmp_path,
        secret_key="tenant-test-secret-key-at-least-32-bytes",
        rate_limit_requests_per_minute=200,
    )
    client = TestClient(create_app(cfg))

    # Org A registers and creates a scan
    r_a = client.post(
        "/api/v1/auth/register",
        json={
            "email": "alice@org-a.local",
            "full_name": "Alice A",
            "password": "StrongPassword!2026",
            "organization_name": "Org Alpha",
        },
    )
    assert r_a.status_code == 201
    tok_a = r_a.json()["access_token"]
    h_a = {"Authorization": f"Bearer {tok_a}"}

    scan_a = client.post(
        "/api/v1/scans",
        headers=h_a,
        json={"target": str(CLEAN_FIXTURE), "use_external_tools": False},
    ).json()
    scan_id_a = scan_a["scan_id"]

    # Org A issues API key and accesses scan via X-API-Key
    key_resp = client.post(
        "/api/v1/api-keys",
        headers=h_a,
        json={"name": "ci-key"},
    )
    assert key_resp.status_code == 201
    raw_api_key = key_resp.json()["api_key"]
    assert client.get(f"/api/v1/scans/{scan_id_a}", headers={"X-API-Key": raw_api_key}).status_code == 200

    # Org B registers independently -> gets isolated org_id
    r_b = client.post(
        "/api/v1/auth/register",
        json={
            "email": "bob@org-b.local",
            "full_name": "Bob B",
            "password": "StrongPassword!2026",
            "organization_name": "Org Beta",
        },
    )
    assert r_b.status_code == 201
    h_b = {"Authorization": f"Bearer {r_b.json()['access_token']}"}
    assert r_b.json()["user"]["org_id"] != r_a.json()["user"]["org_id"]

    # Org B CANNOT access Org A's scan
    assert client.get(f"/api/v1/scans/{scan_id_a}", headers=h_b).status_code == 404
    assert client.get("/api/v1/scans", headers=h_b).json()["scans"] == []


def test_multi_language_and_gha_rules(tmp_path: Path) -> None:
    (tmp_path / "index.ts").write_text(
        "import { execSync } from 'child_process';\nexecSync(userInput);\n",
        encoding="utf-8",
    )
    (tmp_path / "main.go").write_text(
        'package main\nimport "os/exec"\nfunc f() { exec.Command("sh", "-c", input) }\n',
        encoding="utf-8",
    )
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "pr.yml").write_text(
        "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo ${{ github.event.issue.title }}\n",
        encoding="utf-8",
    )

    res = run_assessment(ScanRequest(target=str(tmp_path), use_external_tools=False))
    rule_ids = {f.rule_id for f in res.findings}
    assert "SAST-JS-CMDI-001" in rule_ids
    assert "SAST-GO-CMDI-001" in rule_ids
    assert "INFRA-GHA-001" in rule_ids
    assert "DEP-GHA-001" in rule_ids


def test_large_repo_scan_performance(tmp_path: Path) -> None:
    for i in range(120):
        (tmp_path / f"mod_{i}.py").write_text(
            f"def fn_{i}(x: int) -> int:\n    return x + {i}\n", encoding="utf-8"
        )
    t0 = time.monotonic()
    res = run_assessment(ScanRequest(target=str(tmp_path), use_external_tools=False))
    elapsed = time.monotonic() - t0
    assert res.discovery.files_scanned == 120
    assert elapsed < 10.0
