"""Module B — MCP Protocol Intelligence & Schema Auditor."""

from __future__ import annotations

import json
import re
from typing import Any

from mcp_sentinel.core.models import (
    Confidence,
    DiscoverySummary,
    Finding,
    FindingCategory,
    Severity,
    VerificationStatus,
)
from mcp_sentinel.protocol.client import SUPPORTED_PROTOCOL_VERSIONS, MCPServerSnapshot

_VALID_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_UNBOUNDED_STRING_NAMES = {"query", "sql", "cmd", "command", "shell", "script", "code", "url", "path"}


def inspect_protocol_and_schemas(
    *,
    scan_id: str,
    discovery: DiscoverySummary,
    parsed_configs: list[tuple[str, dict[str, Any]]],
    live_snapshot: MCPServerSnapshot | None = None,
) -> list[Finding]:
    """Audit MCP protocol versions, capabilities, transport settings, tool/resource/prompt schemas."""
    findings: list[Finding] = []

    # 1. Live protocol inspection when dynamic snapshot is available
    if live_snapshot is not None:
        if live_snapshot.protocol_version and live_snapshot.protocol_version not in SUPPORTED_PROTOCOL_VERSIONS:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="MCP-PROTO-001",
                    title="Unsupported or unrecognized MCP protocol version negotiated",
                    description=f"Server negotiated protocolVersion={live_snapshot.protocol_version!r}, outside verified specs {sorted(SUPPORTED_PROTOCOL_VERSIONS)}.",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.PROTOCOL_SECURITY,
                    affected_component="protocol",
                    evidence=f"protocolVersion={live_snapshot.protocol_version}",
                    cwe="CWE-757",
                    owasp="API08",
                    remediation="Align server initialize response with an official MCP specification revision (e.g., 2025-03-26).",
                    verification_status=VerificationStatus.CONFIRMED,
                )
            )
        cors = live_snapshot.auth_headers_observed.get("access-control-allow-origin")
        if cors == "*":
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="MCP-PROTO-002",
                    title="Live MCP HTTP endpoint returns wildcard Access-Control-Allow-Origin",
                    description="The live MCP HTTP server advertises Access-Control-Allow-Origin: *, allowing arbitrary browser origins to call MCP JSON-RPC endpoints.",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.PROTOCOL_SECURITY,
                    affected_component="http-transport",
                    evidence="Access-Control-Allow-Origin: *",
                    cwe="CWE-942",
                    owasp="MCP-NET-01",
                    attack_scenario="A malicious website invokes localhost or intranet MCP HTTP tools from a victim's browser.",
                    impact="Cross-site invocation of privileged MCP tools.",
                    remediation="Enforce explicit Origin allowlists and bind local HTTP transports with authentication.",
                    verification_status=VerificationStatus.CONFIRMED,
                )
            )

    # 2. Config-declared transport checks
    for rel_path, cfg in parsed_configs:
        srv = cfg.get("server")
        if isinstance(srv, dict):
            transport = str(srv.get("transport", "")).lower()
            if transport in {"http", "sse", "streamable-http", "ws", "websocket"}:
                url = str(srv.get("url", ""))
                auth = srv.get("auth")
                if url.startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
                    findings.append(
                        Finding(
                            scan_id=scan_id,
                            rule_id="MCP-PROTO-003",
                            title="Cleartext HTTP transport configured for non-local MCP endpoint",
                            description=f"MCP transport uses unencrypted HTTP URL {url!r}.",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            category=FindingCategory.PROTOCOL_SECURITY,
                            affected_component=str(srv.get("name", "server")),
                            affected_file=rel_path,
                            evidence=f"transport={transport}, url={url}",
                            cwe="CWE-319",
                            owasp="LLM07",
                            remediation="Migrate remote MCP transport to HTTPS (TLS 1.2+) and enforce bearer/OAuth verification.",
                            verification_status=VerificationStatus.CONFIRMED,
                        )
                    )
                if not auth:
                    findings.append(
                        Finding(
                            scan_id=scan_id,
                            rule_id="MCP-PROTO-004",
                            title="Network MCP transport configured without authentication metadata",
                            description="Network-accessible transport declares no 'auth' block (OAuth/bearer/mTLS).",
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            category=FindingCategory.AUTHENTICATION,
                            affected_component=str(srv.get("name", "server")),
                            affected_file=rel_path,
                            evidence=json.dumps({"transport": transport, "auth": auth}),
                            cwe="CWE-306",
                            owasp="MCP-NET-01",
                            remediation="Configure OAuth 2.1 / signed bearer token validation on network MCP transports.",
                            verification_status=VerificationStatus.POTENTIAL,
                        )
                    )

    # 3. Tool schema inspection across discovered tools (static + live)
    for tool in discovery.tools:
        if not _VALID_TOOL_NAME_RE.match(tool.tool_name):
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="MCP-SCHEMA-001",
                    title="Non-standard MCP tool identifier",
                    description=f"Tool name {tool.tool_name!r} contains characters outside [A-Za-z0-9_.-], risking parser confusion.",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.PROTOCOL_SECURITY,
                    affected_component=tool.tool_name,
                    affected_file=tool.source_file,
                    line_start=tool.line_number,
                    evidence=f"tool.name={tool.tool_name!r}",
                    cwe="CWE-20",
                    remediation="Restrict MCP tool identifiers to alphanumeric, underscore, dot, or hyphen.",
                    verification_status=VerificationStatus.CONFIRMED,
                )
            )

        if not (tool.description or "").strip():
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="MCP-SCHEMA-002",
                    title="MCP tool lacks a description",
                    description=f"Tool '{tool.tool_name}' defines no description, impeding security review and safe agent selection.",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.PROTOCOL_SECURITY,
                    affected_component=tool.tool_name,
                    affected_file=tool.source_file,
                    line_start=tool.line_number,
                    evidence="description is empty",
                    remediation="Provide a clear, constrained description detailing tool inputs, side effects, and scope.",
                    verification_status=VerificationStatus.CONFIRMED,
                )
            )

        schema = tool.input_schema
        if schema is None:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="MCP-SCHEMA-003",
                    title="MCP tool missing inputSchema definition",
                    description=f"Tool '{tool.tool_name}' does not define a JSON Schema for parameter validation.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.PROTOCOL_SECURITY,
                    affected_component=tool.tool_name,
                    affected_file=tool.source_file,
                    line_start=tool.line_number,
                    evidence=f"tool={tool.tool_name}, inputSchema=None",
                    cwe="CWE-20",
                    owasp="API08",
                    attack_scenario="Agents or callers pass unexpected types, extra keys, or oversized payloads.",
                    remediation="Define strict JSON Schema with 'type: object', explicit properties, and 'additionalProperties: false'.",
                    verification_status=VerificationStatus.CONFIRMED,
                )
            )
            continue

        props = schema.get("properties") if isinstance(schema, dict) else None
        is_explicit_schema = bool(
            tool.source_file
            and (tool.source_file.endswith(".json") or tool.source_file.startswith("live:"))
        )
        if isinstance(props, dict):
            if is_explicit_schema and schema.get("additionalProperties") is not False and len(props) > 0:
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id="MCP-SCHEMA-004",
                        title="Tool inputSchema permits undeclared additionalProperties",
                        description=f"Tool '{tool.tool_name}' does not set 'additionalProperties: false', allowing arbitrary extra fields.",
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        category=FindingCategory.PROTOCOL_SECURITY,
                        affected_component=tool.tool_name,
                        affected_file=tool.source_file,
                        line_start=tool.line_number,
                        evidence=f"properties={list(props.keys())}, additionalProperties={schema.get('additionalProperties')}",
                        cwe="CWE-20",
                        remediation="Set 'additionalProperties': false in tool inputSchema to reject unexpected arguments.",
                        verification_status=VerificationStatus.INFORMATIONAL,
                    )
                )
            for p_name, p_def in props.items():
                if not isinstance(p_def, dict):
                    continue
                if p_name.lower() in _UNBOUNDED_STRING_NAMES and p_def.get("type") == "string":
                    if "enum" not in p_def and "pattern" not in p_def and "maxLength" not in p_def:
                        findings.append(
                            Finding(
                                scan_id=scan_id,
                                rule_id="MCP-SCHEMA-005",
                                title="High-risk tool parameter lacks JSON Schema constraints",
                                description=f"Sensitive parameter '{p_name}' on tool '{tool.tool_name}' is an unconstrained string without enum, regex pattern, or maxLength.",
                                severity=Severity.MEDIUM,
                                confidence=Confidence.MEDIUM,
                                category=FindingCategory.PROTOCOL_SECURITY,
                                affected_component=tool.tool_name,
                                affected_file=tool.source_file,
                                line_start=tool.line_number,
                                evidence=f"{tool.tool_name}.{p_name}: {json.dumps(p_def)}",
                                cwe="CWE-20",
                                owasp="LLM06",
                                remediation="Constrain parameter via JSON Schema enum, pattern, format, or strict server-side allowlist validation.",
                                verification_status=VerificationStatus.POTENTIAL,
                            )
                        )

    # 4. Resource URI scheme checks
    for res in discovery.resources:
        uri = str(res.get("uri", ""))
        if "*" in uri or uri.startswith("file:///"):
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="MCP-RES-001",
                    title="Overly broad or root-scoped MCP resource URI",
                    description=f"MCP resource '{res.get('name')}' exposes broad URI pattern {uri!r}.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    category=FindingCategory.AUTHORIZATION,
                    affected_component=str(res.get("name")),
                    affected_file=res.get("source_file"),
                    line_start=res.get("line_number"),
                    evidence=f"uri={uri}",
                    cwe="CWE-22",
                    remediation="Scope MCP resources to narrow virtual namespaces and validate resolved paths against a dedicated root.",
                    verification_status=VerificationStatus.POTENTIAL,
                )
            )
    return findings
