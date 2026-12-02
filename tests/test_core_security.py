"""Unit & security tests for self-security controls, scoring, and discovery."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from mcp_sentinel.core.models import (
    DiscoverySummary,
    Finding,
    FindingCategory,
    Severity,
    UnavailableCheck,
)
from mcp_sentinel.core.security import (
    SecurityViolationError,
    redact_secret,
    redact_text,
    safe_extract_zip,
    safe_resolve_under,
    validate_outbound_url,
)
from mcp_sentinel.intelligence.dedup import compute_finding_fingerprint, deduplicate_findings
from mcp_sentinel.monitoring.fingerprint import detect_tool_definition_drift
from mcp_sentinel.scoring.engine import compute_scan_score


def test_secret_redaction_masks_sensitive_material() -> None:
    raw = "sk-proj-secretValue1234567890abcd"
    masked = redact_secret(raw)
    assert "secretValue" not in masked
    assert masked.startswith("sk-p")
    assert masked.endswith("abcd")

    log_line = "Authorization: Bearer super_secret_token_99999999 failed"
    redacted_line = redact_text(log_line)
    assert "super_secret_token" not in redacted_line


def test_ssrf_blocks_metadata_and_loopback_unless_allowed() -> None:
    with pytest.raises(SecurityViolationError):
        validate_outbound_url("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(SecurityViolationError):
        validate_outbound_url("http://127.0.0.1:8080/mcp")
    with pytest.raises(SecurityViolationError):
        validate_outbound_url("file:///etc/passwd")

    assert validate_outbound_url("http://127.0.0.1:8080/mcp", allow_local=True).startswith("http://127.0.0.1")
    assert validate_outbound_url("https://github.com/VIKRAM-1318/mcp-server-security-scanner").startswith("https://")


def test_path_traversal_blocked(tmp_path: Path) -> None:
    with pytest.raises(SecurityViolationError):
        safe_resolve_under(tmp_path, "../../etc/passwd")
    with pytest.raises(SecurityViolationError):
        safe_resolve_under(tmp_path, str(tmp_path / "abs.txt"))
    ok = safe_resolve_under(tmp_path, "sub/file.txt")
    assert ok.parent.name == "sub"


def test_zip_slip_and_size_limit_blocked(tmp_path: Path) -> None:
    malicious_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(malicious_zip, "w") as zf:
        zf.writestr("../../outside.txt", "pwned")

    with pytest.raises(SecurityViolationError, match="Zip-Slip"):
        safe_extract_zip(malicious_zip, tmp_path / "out")

    huge_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(huge_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", "A" * 5000)

    with pytest.raises(SecurityViolationError):
        safe_extract_zip(huge_zip, tmp_path / "out2", max_entry_bytes=1024)


def test_scoring_enforces_insufficient_evidence_gate() -> None:
    score = compute_scan_score(
        discovery=DiscoverySummary(target_type="endpoint", target_path="http://example.com", source_accessible=False),
        findings=[],
        assessed_checks=["protocol_schema_inspection"],
        unavailable_checks=[UnavailableCheck(check="static_source_code", reason="no source")],
    )
    assert score.insufficient_evidence is True
    assert score.overall_score is None
    assert score.letter_grade == "INSUFFICIENT EVIDENCE"


def test_dedup_and_tool_drift_detection() -> None:
    f1 = Finding(
        scan_id="SCN-1",
        rule_id="R1",
        title="Issue",
        description="desc",
        severity=Severity.HIGH,
        confidence="high",
        category=FindingCategory.AI_SECURITY,
        affected_file="server.py",
        line_start=10,
    )
    f2 = f1.model_copy()
    assert compute_finding_fingerprint(f1) == compute_finding_fingerprint(f2)
    assert len(deduplicate_findings([f1, f2])) == 1

    alerts = detect_tool_definition_drift(
        approved_hashes={"read_docs": "aaa111"},
        observed_hashes={"read_docs": "bbb222", "new_tool": "ccc333"},
    )
    types = {a["alert_type"] for a in alerts}
    assert types == {"TOOL_DEFINITION_DRIFT", "NEW_TOOL_ADDED"}
