"""Deterministic finding fingerprinting, deduplication, and cross-scan comparison."""

from __future__ import annotations

import hashlib

from mcp_sentinel.core.models import SEVERITY_ORDER, Finding


def compute_finding_fingerprint(finding: Finding) -> str:
    """Compute a stable SHA-256 fingerprint independent of scan_id or finding_id."""
    normalized_file = (finding.affected_file or "").replace("\\", "/").lower()
    raw = "|".join(
        [
            finding.rule_id,
            finding.category.value,
            normalized_file,
            str(finding.affected_component or ""),
            str(finding.line_start or ""),
            str(finding.cve or ""),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate identical findings within a scan and sort deterministically by severity."""
    seen: dict[str, Finding] = {}
    for item in findings:
        fp = item.fingerprint or compute_finding_fingerprint(item)
        item.fingerprint = fp
        if fp not in seen:
            seen[fp] = item
    return sorted(
        seen.values(),
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 99),
            f.rule_id,
            f.affected_file or "",
            f.line_start or 0,
        ),
    )


def diff_scan_findings(
    baseline_findings: list[Finding], current_findings: list[Finding]
) -> dict[str, list[Finding]]:
    """Compare baseline vs current findings by fingerprint into fixed, new, and persistent."""
    base_map = {
        (f.fingerprint or compute_finding_fingerprint(f)): f for f in baseline_findings
    }
    cur_map = {
        (f.fingerprint or compute_finding_fingerprint(f)): f for f in current_findings
    }
    fixed = [f for fp, f in base_map.items() if fp not in cur_map]
    new = [f for fp, f in cur_map.items() if fp not in base_map]
    persistent = [f for fp, f in cur_map.items() if fp in base_map]
    return {"new": new, "fixed": fixed, "persistent": persistent}
