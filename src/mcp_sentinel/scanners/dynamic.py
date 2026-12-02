"""Module I — Isolated Dynamic Testing Sandbox.

Performs strictly opt-in, non-destructive protocol, input-validation, auth-boundary,
and error-handling probes against authorized STDIO or Streamable HTTP MCP servers.
Never targets cloud metadata endpoints or runs destructive write/exec tools.
"""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

import httpx

from mcp_sentinel.core.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
    UnavailableCheck,
    VerificationStatus,
)
from mcp_sentinel.core.security import build_sanitized_subprocess_env, validate_outbound_url
from mcp_sentinel.protocol.client import (
    MCPServerSnapshot,
    probe_http_server,
    probe_stdio_server,
)

_DESTRUCTIVE_TOOL_TOKENS = (
    "delete",
    "remove",
    "drop",
    "truncate",
    "exec",
    "shell",
    "cmd",
    "write",
    "save",
    "sudo",
    "kill",
    "update",
    "create_user",
)


def _is_safe_probe_tool(tool: dict[str, Any]) -> bool:
    name = str(tool.get("name", "")).lower()
    return not any(tok in name for tok in _DESTRUCTIVE_TOOL_TOKENS)


async def run_dynamic_stdio_probe(
    *,
    scan_id: str,
    command: list[str],
    timeout_seconds: float = 8.0,
) -> tuple[MCPServerSnapshot, list[Finding], list[UnavailableCheck]]:
    """Run controlled dynamic protocol & boundary checks against a STDIO MCP command."""
    snapshot = await probe_stdio_server(command, timeout_seconds=timeout_seconds)
    findings: list[Finding] = []
    unavailable: list[UnavailableCheck] = []

    if snapshot.errors:
        unavailable.append(
            UnavailableCheck(
                check="dynamic_stdio_probe",
                category=FindingCategory.RUNTIME_SECURITY,
                status="NOT ASSESSED",
                reason="; ".join(snapshot.errors),
            )
        )
        return snapshot, findings, unavailable

    # Isolated boundary session: test malformed JSON-RPC error handling & read-path rejection
    env = build_sanitized_subprocess_env()
    proc = await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    try:
        assert proc.stdin is not None and proc.stdout is not None
        # Initialize cleanly first
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "mcp-sentinel-dynamic", "version": "2.0.0"},
            },
        }
        proc.stdin.write((json.dumps(init_req) + "\n").encode("utf-8"))
        await proc.stdin.drain()
        await asyncio.wait_for(proc.stdout.readline(), timeout=timeout_seconds)

        # 1. Malformed method test — check that internal tracebacks aren't leaked
        bad_method = {"jsonrpc": "2.0", "id": 2, "method": "sentinel/nonexistent_method", "params": {}}
        proc.stdin.write((json.dumps(bad_method) + "\n").encode("utf-8"))
        await proc.stdin.drain()
        raw_reply = await asyncio.wait_for(proc.stdout.readline(), timeout=timeout_seconds)
        reply_text = raw_reply.decode("utf-8", errors="replace")
        if "Traceback" in reply_text or "File \"" in reply_text:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="DYN-ERR-001",
                    title="MCP server leaks internal stack trace on invalid JSON-RPC method",
                    description="Dynamic malformed-method probe triggered internal exception details in JSON-RPC error payload.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.RUNTIME_SECURITY,
                    affected_component="jsonrpc-router",
                    evidence=reply_text.strip()[:220],
                    cwe="CWE-209",
                    remediation="Return standardized JSON-RPC -32601/-32602 error codes without stack traces.",
                    verification_status=VerificationStatus.CONFIRMED,
                )
            )

        # 2. Safe non-destructive path traversal rejection probe on read-only path tools
        for tool in snapshot.tools:
            if not _is_safe_probe_tool(tool):
                continue
            props = (tool.get("inputSchema") or {}).get("properties") or {}
            path_param = next(
                (p for p in props if p.lower() in {"path", "file", "filepath", "filename"}),
                None,
            )
            if path_param:
                probe_call = {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": tool["name"],
                        "arguments": {path_param: "../../../sentinel_traversal_probe_nonexistent.txt"},
                    },
                }
                proc.stdin.write((json.dumps(probe_call) + "\n").encode("utf-8"))
                await proc.stdin.drain()
                t_reply_raw = await asyncio.wait_for(proc.stdout.readline(), timeout=timeout_seconds)
                t_reply_str = t_reply_raw.decode("utf-8", errors="replace")
                try:
                    t_reply = json.loads(t_reply_str)
                except json.JSONDecodeError:
                    t_reply = {}

                # Check if server explicitly rejected traversal vs tried to open outside root
                result_obj = t_reply.get("result") or {}
                content_str = json.dumps(result_obj).lower()
                if "traceback" in content_str:
                    findings.append(
                        Finding(
                            scan_id=scan_id,
                            rule_id="DYN-ERR-002",
                            title=f"Tool '{tool['name']}' exposed unhandled traceback on boundary path probe",
                            description="Passing a traversal path returned an unhandled exception stack trace.",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            category=FindingCategory.RUNTIME_SECURITY,
                            affected_component=tool["name"],
                            evidence=content_str[:220],
                            cwe="CWE-209",
                            remediation="Catch path validation errors cleanly and return structured error messages.",
                            verification_status=VerificationStatus.CONFIRMED,
                        )
                    )
                elif not result_obj.get("isError") and "error" not in t_reply and "outside" not in content_str and "denied" not in content_str and "invalid" not in content_str:
                    findings.append(
                        Finding(
                            scan_id=scan_id,
                            rule_id="DYN-TRAV-001",
                            title=f"Tool '{tool['name']}' did not return explicit rejection for traversal probe",
                            description="A synthetic '../' path probe was not explicitly rejected as out-of-bounds by the server response.",
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            category=FindingCategory.AUTHORIZATION,
                            affected_component=tool["name"],
                            evidence=content_str[:220],
                            cwe="CWE-22",
                            remediation="Canonicalize paths and explicitly reject traversal sequences before opening files.",
                            verification_status=VerificationStatus.POTENTIAL,
                        )
                    )
    except (asyncio.TimeoutError, EOFError, OSError) as exc:
        unavailable.append(
            UnavailableCheck(
                check="dynamic_stdio_fuzz",
                category=FindingCategory.RUNTIME_SECURITY,
                status="NOT ASSESSED",
                reason=f"Dynamic STDIO probe aborted cleanly: {exc}",
            )
        )
    finally:
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                proc.kill()

    return snapshot, findings, unavailable


async def run_dynamic_http_probe(
    *,
    scan_id: str,
    url: str,
    allow_local: bool = False,
    timeout_seconds: float = 8.0,
) -> tuple[MCPServerSnapshot, list[Finding], list[UnavailableCheck]]:
    """Run controlled auth-boundary and error-handling probes on an HTTP MCP server."""
    validate_outbound_url(url, allow_local=allow_local)
    snapshot = await probe_http_server(url, allow_local=allow_local, timeout_seconds=timeout_seconds)
    findings: list[Finding] = []
    unavailable: list[UnavailableCheck] = []

    if snapshot.errors and "Authentication enforced" in snapshot.errors[0]:
        findings.append(
            Finding(
                scan_id=scan_id,
                rule_id="DYN-AUTH-PASS",
                title="Live HTTP endpoint enforced authentication on unauthenticated initialize probe",
                description=snapshot.errors[0],
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                category=FindingCategory.AUTHENTICATION,
                affected_component=url,
                evidence=snapshot.errors[0],
                verification_status=VerificationStatus.INFORMATIONAL,
            )
        )
        return snapshot, findings, unavailable

    if snapshot.errors:
        unavailable.append(
            UnavailableCheck(
                check="dynamic_http_probe",
                category=FindingCategory.RUNTIME_SECURITY,
                status="NOT ASSESSED",
                reason="; ".join(snapshot.errors),
            )
        )
        return snapshot, findings, unavailable

    # Check if rate limit headers or unauthenticated tools/list succeeded on privileged tools
    if snapshot.tools:
        findings.append(
            Finding(
                scan_id=scan_id,
                rule_id="DYN-AUTH-001",
                title="Live MCP HTTP endpoint allowed anonymous initialize and tools/list",
                description=f"Unauthenticated HTTP client discovered {len(snapshot.tools)} tools without bearer/OAuth credentials.",
                severity=Severity.HIGH if len(snapshot.tools) > 0 else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                category=FindingCategory.AUTHENTICATION,
                affected_component=url,
                evidence=f"anonymous tools/list returned {len(snapshot.tools)} tools",
                cwe="CWE-306",
                owasp="MCP-NET-01",
                remediation="Require OAuth 2.1 or signed Bearer token verification on MCP HTTP endpoints.",
                verification_status=VerificationStatus.CONFIRMED,
            )
        )

    # Probe malformed JSON payload handling cleanly (1 request, bounded)
    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        try:
            mal_resp = await client.post(
                url,
                headers={"Content-Type": "application/json"},
                content=b"{malformed-json",
            )
            if mal_resp.status_code >= 500 or "Traceback" in mal_resp.text:
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id="DYN-ERR-003",
                        title="Live HTTP endpoint failed with 5xx or stack trace on malformed JSON",
                        description=f"Malformed JSON triggered HTTP {mal_resp.status_code}.",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.RUNTIME_SECURITY,
                        affected_component=url,
                        evidence=f"status={mal_resp.status_code}, body={mal_resp.text[:180]}",
                        cwe="CWE-209",
                        remediation="Return HTTP 400 / JSON-RPC -32700 Parse error without internal tracebacks.",
                        verification_status=VerificationStatus.CONFIRMED,
                    )
                )
        except httpx.HTTPError:
            pass

    return snapshot, findings, unavailable


def run_dynamic_stdio_sync(
    *, scan_id: str, command: list[str], timeout_seconds: float = 8.0
) -> tuple[MCPServerSnapshot, list[Finding], list[UnavailableCheck]]:
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
    return asyncio.run(
        run_dynamic_stdio_probe(
            scan_id=scan_id, command=command, timeout_seconds=timeout_seconds
        )
    )
