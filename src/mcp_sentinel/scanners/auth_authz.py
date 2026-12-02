"""Module F — Authentication & Authorization Analyzer.

Evaluates network transport authentication, JWT/OAuth validation pitfalls,
session/RBAC controls, and distinguishes intentionally public read-only servers
from unprotected privileged servers.
"""

from __future__ import annotations

import re

from mcp_sentinel.core.models import (
    Confidence,
    DiscoverySummary,
    Finding,
    FindingCategory,
    Severity,
    VerificationStatus,
)
from mcp_sentinel.discovery.detector import DiscoveredFile

_JWT_NO_VERIFY_RE = re.compile(
    r"jwt\.decode\([^)]*(?:verify_signature\s*=\s*False|verify\s*=\s*False|algorithms\s*=\s*\[['\"]none['\"]\])",
    re.IGNORECASE,
)
_AUTH_HINTS_RE = re.compile(
    r"\b(OAuth|JWT|Bearer|HTTPBearer|Depends\(|verify_token|Authorization|api_key|RBAC|has_role|is_admin)\b",
    re.IGNORECASE,
)
_HTTP_SERVER_RE = re.compile(
    r"^\s*(?:(?:[A-Za-z_]\w*\s*=\s*)?(?:FastAPI|APIRouter)\s*\(|@(?:app|router)\.(?:get|post|put|delete)\s*\(|new\s+SSEServerTransport\s*\()",
    re.MULTILINE,
)


def scan_auth_and_authz(
    *,
    scan_id: str,
    discovery: DiscoverySummary,
    files: list[DiscoveredFile],
) -> list[Finding]:
    """Evaluate authentication and authorization across source files and transports."""
    findings: list[Finding] = []
    has_network_transport = any(
        t in {"http", "streamable-http", "sse", "ws", "websocket"} for t in discovery.transports
    )
    has_privileged_tools = any(
        any(
            cap in tool.capabilities
            for cap in (
                "shell_exec",
                "process_exec",
                "filesystem_write",
                "filesystem_delete",
                "database_access",
                "credential_access",
                "admin_privilege",
            )
        )
        for tool in discovery.tools
    )

    any_auth_implemented = False

    for f in files:
        if f.language not in {"python", "javascript", "typescript", "go"}:
            continue
        lines = f.content.splitlines()
        if _AUTH_HINTS_RE.search(f.content):
            any_auth_implemented = True

        for lineno, line in enumerate(lines, start=1):
            if _JWT_NO_VERIFY_RE.search(line):
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id="AUTH-JWT-001",
                        title="JWT decoded without cryptographic signature verification",
                        description="Disabling JWT signature verification or permitting 'none' algorithm allows arbitrary token forgery.",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.AUTHENTICATION,
                        affected_component=f.rel_path,
                        affected_file=f.rel_path,
                        line_start=lineno,
                        evidence=line.strip()[:220],
                        cwe="CWE-347",
                        owasp="API02",
                        attack_scenario="Attacker crafts forged unsigned JWT claiming admin or arbitrary tenant identity.",
                        impact="Complete authentication bypass.",
                        remediation="Always enforce signature verification against explicit allowed algorithms (e.g., HS256/RS256) and check exp/aud/iss claims.",
                        verification_status=VerificationStatus.CONFIRMED,
                    )
                )

        # Check HTTP servers lacking visible auth checks
        if _HTTP_SERVER_RE.search(f.content) and not _AUTH_HINTS_RE.search(f.content):
            sev = Severity.HIGH if has_privileged_tools else Severity.INFO
            status = VerificationStatus.POTENTIAL if has_privileged_tools else VerificationStatus.INFORMATIONAL
            title = (
                "HTTP/network server code shows no authentication dependency or middleware"
                if has_privileged_tools
                else "Public/unauthenticated read-only HTTP server detected (review if intentionally public)"
            )
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="AUTH-NET-001",
                    title=title,
                    description=(
                        "HTTP routes or MCP network transport were found without visible authentication middleware. "
                        + (
                            "Because privileged tools exist in this server, anonymous access poses severe risk."
                            if has_privileged_tools
                            else "No privileged write/exec/credential tools were detected; confirm anonymous access matches intended public docs use."
                        )
                    ),
                    severity=sev,
                    confidence=Confidence.MEDIUM,
                    category=FindingCategory.AUTHENTICATION,
                    affected_component=f.rel_path,
                    affected_file=f.rel_path,
                    line_start=1,
                    evidence="HTTP server symbols present without Bearer/OAuth/API key verification",
                    cwe="CWE-306" if has_privileged_tools else None,
                    owasp="API02",
                    remediation="Add OAuth 2.1, signed bearer tokens, or scoped API keys plus RBAC checks on sensitive routes.",
                    verification_status=status,
                )
            )

    if has_network_transport and has_privileged_tools and not any_auth_implemented and not findings:
        findings.append(
            Finding(
                scan_id=scan_id,
                rule_id="AUTH-NET-002",
                title="Privileged MCP network transport lacks detectable authentication",
                description="Network-exposed MCP server declares privileged tools without OAuth/token enforcement.",
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                category=FindingCategory.AUTHENTICATION,
                affected_component="transport",
                evidence=f"transports={discovery.transports}",
                cwe="CWE-306",
                owasp="MCP-NET-01",
                remediation="Require strong authentication and per-tool authorization scopes before exposing network transports.",
                verification_status=VerificationStatus.POTENTIAL,
            )
        )

    return findings
