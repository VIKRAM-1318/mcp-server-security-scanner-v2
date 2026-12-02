"""JSON and SARIF v2.1.0 report exporters."""

from __future__ import annotations

import json
from typing import Any

from mcp_sentinel import __version__
from mcp_sentinel.core.models import ScanResult, Severity

_SARIF_LEVEL_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def export_json(result: ScanResult) -> str:
    """Export complete ScanResult as deterministic formatted JSON."""
    return result.model_dump_json(indent=2)


def build_sarif_dict(result: ScanResult) -> dict[str, Any]:
    """Build an OASIS SARIF v2.1.0 compliant structure."""
    rules_seen: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for f in result.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation or "Review finding remediation details."},
                "properties": {
                    "category": f.category.value,
                    "cwe": f.cwe,
                    "owasp": f.owasp,
                },
            }

        loc: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": (f.affected_file or "mcp-config").replace("\\", "/")},
            }
        }
        if f.line_start and f.line_start >= 1:
            loc["physicalLocation"]["region"] = {
                "startLine": f.line_start,
                "endLine": max(f.line_start, f.line_end or f.line_start),
            }

        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL_MAP.get(f.severity, "warning"),
                "message": {
                    "text": f"[{f.severity.value.upper()}] {f.title} ({f.verification_status.value}). Evidence: {f.evidence or 'N/A'}"
                },
                "locations": [loc],
                "partialFingerprints": {"primaryLocationLineHash": f.fingerprint or f.finding_id},
                "properties": {
                    "finding_id": f.finding_id,
                    "confidence": f.confidence.value,
                    "verification_status": f.verification_status.value,
                    "cvss": f.cvss,
                },
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-sentinel",
                        "version": __version__,
                        "informationUri": "https://github.com/VIKRAM-1318/mcp-server-security-scanner-v2",
                        "rules": list(rules_seen.values()),
                    }
                },
                "automationDetails": {"id": f"mcp-sentinel/{result.scan_id}"},
                "results": sarif_results,
            }
        ],
    }


def export_sarif(result: ScanResult) -> str:
    """Serialize SARIF v2.1.0 report JSON string."""
    return json.dumps(build_sarif_dict(result), indent=2)
