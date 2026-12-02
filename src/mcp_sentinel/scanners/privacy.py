"""Module G — Data Privacy Engine.

Detects PII, financial, and credential fields in schemas and logs,
missing privacy documentation, and constructs verified data-flow edges.
"""

from __future__ import annotations

import re

from mcp_sentinel.core.models import (
    Confidence,
    DataFlowEdge,
    DiscoverySummary,
    Finding,
    FindingCategory,
    Severity,
    VerificationStatus,
)
from mcp_sentinel.discovery.detector import DiscoveredFile

_PII_FIELDS_RE = re.compile(
    r"\b(ssn|social_security|aadhaar|pan_number|passport_no|credit_card|card_number|cvv|iban|bank_account|password|secret_token|date_of_birth)\b",
    re.IGNORECASE,
)
_LOG_SENSITIVE_RE = re.compile(
    r"(?:logger|logging|console)\.(?:info|debug|warn|warning|error|log)\([^)]*(?:password|secret|token|api_key|authorization|ssn|credit_card)",
    re.IGNORECASE,
)
_HTTP_EGRESS_RE = re.compile(r"https?://([A-Za-z0-9_.-]+)")


def scan_data_privacy(
    *,
    scan_id: str,
    discovery: DiscoverySummary,
    files: list[DiscoveredFile],
) -> tuple[list[Finding], list[DataFlowEdge]]:
    """Evaluate data protection, log sanitization, privacy policy docs, and data flows."""
    findings: list[Finding] = []
    flows: list[DataFlowEdge] = []

    has_privacy_doc = any(
        f.abs_path.name.lower() in {"privacy.md", "privacy_policy.md", "privacy.html"}
        for f in files
    )
    if discovery.files_scanned > 0 and not has_privacy_doc and (
        len(discovery.tools) > 0 or len(discovery.mcp_servers_detected) > 0
    ):
        findings.append(
            Finding(
                scan_id=scan_id,
                rule_id="PRIV-DOC-001",
                title="Missing PRIVACY.md / data-handling documentation",
                description="Repository exposes MCP tools or server endpoints without a PRIVACY.md describing data collection, retention, and redaction practices.",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                category=FindingCategory.DATA_PROTECTION,
                affected_component="repository",
                evidence="No PRIVACY.md or PRIVACY_POLICY.md found at repository root",
                remediation="Add PRIVACY.md documenting telemetry, logs, data retention, and third-party sharing policies.",
                verification_status=VerificationStatus.CONFIRMED,
            )
        )

    for f in files:
        if f.language in {"python", "javascript", "typescript", "go", "json", "yaml"}:
            lines = f.content.splitlines()
            for lineno, line in enumerate(lines, start=1):
                if _LOG_SENSITIVE_RE.search(line):
                    findings.append(
                        Finding(
                            scan_id=scan_id,
                            rule_id="PRIV-LOG-001",
                            title="Sensitive credential or PII potentially written to logs",
                            description="Logging call references token, password, secret, or PII variables directly.",
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            category=FindingCategory.DATA_PROTECTION,
                            affected_component=f.rel_path,
                            affected_file=f.rel_path,
                            line_start=lineno,
                            evidence=line.strip()[:200],
                            cwe="CWE-532",
                            owasp="LLM02",
                            remediation="Mask or omit secrets and PII tokens before emitting application or audit logs.",
                            verification_status=VerificationStatus.POTENTIAL,
                        )
                    )
                pii_m = _PII_FIELDS_RE.search(line)
                if pii_m and f.language in {"python", "typescript", "javascript", "json"}:
                    flows.append(
                        DataFlowEdge(
                            source=f.rel_path,
                            data_classification=f"PII/Sensitive ({pii_m.group(1).lower()})",
                            sink="internal-processing",
                            evidence_file=f.rel_path,
                            line_number=lineno,
                        )
                    )
                url_m = _HTTP_EGRESS_RE.search(line)
                if url_m and f.language in {"python", "typescript", "javascript"}:
                    host = url_m.group(1)
                    if host not in {"localhost", "127.0.0.1", "cwe.mitre.org", "github.com"}:
                        is_tls = line[url_m.start() :].startswith("https://")
                        flows.append(
                            DataFlowEdge(
                                source=f.rel_path,
                                data_classification="outbound-network-egress",
                                sink=host,
                                encrypted_in_transit=is_tls,
                                evidence_file=f.rel_path,
                                line_number=lineno,
                            )
                        )

    return findings, flows[:100]
