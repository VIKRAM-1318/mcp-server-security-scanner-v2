"""Reporting, GitHub webhook HMAC, SARIF validation, CSV formula injection, and CLI tests."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from typer.testing import CliRunner

from mcp_sentinel.cli.main import app as cli_app
from mcp_sentinel.core.models import ScanRequest
from mcp_sentinel.monitoring.github import verify_github_webhook_signature
from mcp_sentinel.monitoring.scheduler import run_assessment
from mcp_sentinel.reporting import export_csv, export_html, export_pdf_bytes, export_sarif

REPO_ROOT = Path(__file__).resolve().parents[1]
VULN_FIXTURE = REPO_ROOT / "examples" / "vulnerable_mcp_server"
CLEAN_FIXTURE = REPO_ROOT / "examples" / "clean_mcp_server"


def test_sarif_html_xss_pdf_csv_formula_mitigation() -> None:
    result = run_assessment(ScanRequest(target=str(VULN_FIXTURE), use_external_tools=False))
    # Inject synthetic XSS and CSV formula string in an informational finding title/evidence to test exporters
    if result.findings:
        result.findings[0].evidence = "=CMD|'/C calc'!A0 <script>alert(1)</script>"

    sarif_obj = json.loads(export_sarif(result))
    assert sarif_obj["version"] == "2.1.0"
    assert sarif_obj["runs"][0]["tool"]["driver"]["name"] == "mcp-sentinel"
    assert len(sarif_obj["runs"][0]["results"]) == len(result.findings)

    html = export_html(result)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html

    csv_text = export_csv(result)
    assert "'=CMD" in csv_text

    pdf_bytes = export_pdf_bytes(result)
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 1000


def test_github_hmac_signature_verification() -> None:
    body = b'{"ref":"refs/heads/main"}'
    secret = "webhook_secret_123"
    sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert verify_github_webhook_signature(payload_body=body, signature_header=sig, webhook_secret=secret)
    assert not verify_github_webhook_signature(payload_body=body, signature_header="sha256=bad", webhook_secret=secret)


def test_cli_scan_clean_and_vulnerable_exit_codes(tmp_path: Path) -> None:
    runner = CliRunner()
    res_clean = runner.invoke(
        cli_app,
        ["scan", str(CLEAN_FIXTURE), "--no-external-tools", "--format", "json"],
    )
    assert res_clean.exit_code == 0
    assert '"verdict": "PASS"' in res_clean.stdout

    sarif_out = tmp_path / "out.sarif"
    res_vuln = runner.invoke(
        cli_app,
        [
            "scan",
            str(VULN_FIXTURE),
            "--no-external-tools",
            "--format",
            "sarif",
            "--output",
            str(sarif_out),
            "--fail-on",
            "critical",
        ],
    )
    assert res_vuln.exit_code == 2
    assert sarif_out.exists()
    assert '"version": "2.1.0"' in sarif_out.read_text(encoding="utf-8")
