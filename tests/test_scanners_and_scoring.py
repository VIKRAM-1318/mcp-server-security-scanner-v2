"""Integration tests verifying scanners distinguish clean vs vulnerable MCP fixtures."""

from __future__ import annotations

from pathlib import Path

from mcp_sentinel.core.models import ScanRequest, Severity
from mcp_sentinel.monitoring.scheduler import run_assessment
from mcp_sentinel.remediation.engine import verify_finding_remediated

REPO_ROOT = Path(__file__).resolve().parents[1]
CLEAN_FIXTURE = REPO_ROOT / "examples" / "clean_mcp_server"
VULN_FIXTURE = REPO_ROOT / "examples" / "vulnerable_mcp_server"


def test_clean_fixture_passes_without_false_high_or_critical() -> None:
    result = run_assessment(
        ScanRequest(target=str(CLEAN_FIXTURE), use_external_tools=False, use_network_intel=False)
    )
    assert result.discovery.source_accessible is True
    assert len(result.discovery.tools) >= 1
    assert result.score.critical == 0
    assert result.score.high == 0
    assert result.score.verdict == "PASS"
    assert result.score.overall_score is not None
    assert result.score.overall_score >= 90.0
    assert result.score.letter_grade == "A"


def test_vulnerable_fixture_detects_all_major_risk_domains() -> None:
    result = run_assessment(
        ScanRequest(target=str(VULN_FIXTURE), use_external_tools=False, use_network_intel=False)
    )
    assert result.score.verdict == "BLOCK"
    assert result.score.critical >= 3
    assert result.score.overall_score is not None
    assert result.score.overall_score <= 54.0

    rule_ids = {f.rule_id for f in result.findings}
    # AI tool poisoning (<IMPORTANT> + covert directive)
    assert "AI-POISON-002" in rule_ids or "AI-POISON-003" in rule_ids
    # SAST: command injection, SQL injection, unsafe yaml, TLS disabled, traversal, SSRF
    assert "SAST-PY-CMDI-001" in rule_ids
    assert "SAST-PY-SQLI-001" in rule_ids
    assert "SAST-PY-DESER-002" in rule_ids
    assert "SAST-PY-TLS-001" in rule_ids
    # Secrets (always redacted)
    secret_findings = [f for f in result.findings if f.rule_id.startswith("SEC-")]
    assert len(secret_findings) >= 2
    for sf in secret_findings:
        assert "syntheticTestTokenValue" not in (sf.evidence or "")
        assert "syntheticTestSecretKey" not in (sf.evidence or "")
    # Supply chain CVE baseline (pyyaml==5.3.1, requests==2.28.0)
    assert any(f.cve == "CVE-2020-14343" for f in result.findings)
    # Dockerfile root user
    assert "INFRA-DOCKER-001" in rule_ids or "INFRA-DOCKER-002" in rule_ids
    # Patch diff preview generated on yaml.load finding
    yaml_f = next(f for f in result.findings if f.rule_id == "SAST-PY-DESER-002")
    assert yaml_f.patch_diff is not None and "yaml.safe_load(" in yaml_f.patch_diff


def test_remediation_verification_requires_actual_code_fix(tmp_path: Path) -> None:
    target_dir = tmp_path / "srv"
    target_dir.mkdir()
    src = target_dir / "app.py"
    src.write_text("import yaml\nx = yaml.load('a: 1', Loader=yaml.Loader)\n", encoding="utf-8")

    initial = run_assessment(ScanRequest(target=str(target_dir), use_external_tools=False))
    yaml_finding = next(f for f in initial.findings if f.rule_id == "SAST-PY-DESER-002")

    # Still vulnerable -> retest must fail
    ok_before, msg_before = verify_finding_remediated(finding=yaml_finding, target_path=target_dir)
    assert ok_before is False
    assert "FAILED" in msg_before

    # Apply actual fix -> retest must pass
    src.write_text("import yaml\nx = yaml.safe_load('a: 1')\n", encoding="utf-8")
    ok_after, msg_after = verify_finding_remediated(finding=yaml_finding, target_path=target_dir)
    assert ok_after is True
    assert "PASSED" in msg_after
