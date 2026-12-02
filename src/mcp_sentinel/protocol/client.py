"""Spec-compliant MCP JSON-RPC 2.0 client supporting STDIO, Streamable HTTP, and Legacy SSE."""

from __future__ import annotations

import asyncio
import json
import sys
from dataclasses import dataclass, field
from typing import Any

import httpx

from mcp_sentinel.core.security import (
    SecurityViolationError,
    build_sanitized_subprocess_env,
    validate_outbound_url,
)

SUPPORTED_PROTOCOL_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}


@dataclass
class MCPServerSnapshot:
    transport: str
    protocol_version: str | None = None
    server_info: dict[str, Any] = field(default_factory=dict)
    capabilities: dict[str, Any] = field(default_factory=dict)
    tools: list[dict[str, Any]] = field(default_factory=list)
    resources: list[dict[str, Any]] = field(default_factory=list)
    prompts: list[dict[str, Any]] = field(default_factory=list)
    auth_headers_observed: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def has_official_mcp_sdk() -> bool:
    """Check whether the optional official `mcp` Python SDK is available."""
    try:
        import mcp  # noqa: F401
        return True
    except ImportError:
        return False


def _rpc_request(req_id: int, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    return payload


def _rpc_notification(method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        payload["params"] = params
    return payload


async def probe_stdio_server(
    command: list[str],
    *,
    timeout_seconds: float = 8.0,
    extra_env: dict[str, str] | None = None,
) -> MCPServerSnapshot:
    """Connect to an MCP server over STDIO (newline-delimited JSON-RPC 2.0) in a sanitized env."""
    if not command or not command[0].strip():
        raise SecurityViolationError("STDIO command must not be empty")

    snapshot = MCPServerSnapshot(transport="stdio")
    env = build_sanitized_subprocess_env(extra_env)

    proc = await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )

    req_counter = 0

    async def send_and_recv(payload: dict[str, Any], expect_reply: bool = True) -> dict[str, Any] | None:
        assert proc.stdin is not None and proc.stdout is not None
        raw = (json.dumps(payload) + "\n").encode("utf-8")
        proc.stdin.write(raw)
        await proc.stdin.drain()
        if not expect_reply:
            return None
        while True:
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=timeout_seconds)
            if not line:
                raise EOFError("MCP STDIO server closed stdout unexpectedly")
            text = line.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                msg = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict) and msg.get("id") == payload.get("id"):
                return msg

    try:
        req_counter += 1
        init_resp = await send_and_recv(
            _rpc_request(
                req_counter,
                "initialize",
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-sentinel", "version": "2.0.0"},
                },
            )
        )
        if not init_resp or "error" in init_resp:
            err = (init_resp or {}).get("error", {})
            snapshot.errors.append(f"initialize failed: {err}")
            return snapshot

        result = init_resp.get("result", {})
        snapshot.protocol_version = result.get("protocolVersion")
        snapshot.server_info = result.get("serverInfo") or {}
        snapshot.capabilities = result.get("capabilities") or {}

        await send_and_recv(_rpc_notification("notifications/initialized"), expect_reply=False)

        req_counter += 1
        tools_resp = await send_and_recv(_rpc_request(req_counter, "tools/list", {}))
        if tools_resp and "result" in tools_resp:
            snapshot.tools = tools_resp["result"].get("tools") or []

        if "resources" in snapshot.capabilities:
            req_counter += 1
            res_resp = await send_and_recv(_rpc_request(req_counter, "resources/list", {}))
            if res_resp and "result" in res_resp:
                snapshot.resources = res_resp["result"].get("resources") or []

        if "prompts" in snapshot.capabilities:
            req_counter += 1
            prompts_resp = await send_and_recv(_rpc_request(req_counter, "prompts/list", {}))
            if prompts_resp and "result" in prompts_resp:
                snapshot.prompts = prompts_resp["result"].get("prompts") or []

    except (asyncio.TimeoutError, EOFError, OSError) as exc:
        snapshot.errors.append(f"STDIO probe error: {exc}")
    finally:
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                proc.kill()
    return snapshot


async def probe_http_server(
    url: str,
    *,
    allow_local: bool = False,
    auth_token: str | None = None,
    timeout_seconds: float = 8.0,
) -> MCPServerSnapshot:
    """Probe an MCP Streamable HTTP endpoint (`POST` JSON-RPC 2.0) with SSRF checks."""
    validate_outbound_url(url, allow_local=allow_local)
    snapshot = MCPServerSnapshot(transport="streamable-http")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"

    async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=False) as client:
        try:
            init_resp = await client.post(
                url,
                headers=headers,
                json=_rpc_request(
                    1,
                    "initialize",
                    {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "mcp-sentinel", "version": "2.0.0"},
                    },
                ),
            )
            snapshot.auth_headers_observed = {
                k.lower(): v
                for k, v in init_resp.headers.items()
                if k.lower() in {"www-authenticate", "mcp-session-id", "access-control-allow-origin"}
            }
            if init_resp.status_code in {401, 403}:
                snapshot.errors.append(f"Authentication enforced by server (HTTP {init_resp.status_code})")
                return snapshot
            if init_resp.status_code >= 400:
                snapshot.errors.append(f"HTTP {init_resp.status_code}: {init_resp.text[:200]}")
                return snapshot

            data = _parse_http_or_sse_json(init_resp)
            result = (data or {}).get("result", {})
            snapshot.protocol_version = result.get("protocolVersion")
            snapshot.server_info = result.get("serverInfo") or {}
            snapshot.capabilities = result.get("capabilities") or {}

            session_id = init_resp.headers.get("Mcp-Session-Id")
            if session_id:
                headers["Mcp-Session-Id"] = session_id

            await client.post(url, headers=headers, json=_rpc_notification("notifications/initialized"))

            tools_resp = await client.post(url, headers=headers, json=_rpc_request(2, "tools/list", {}))
            tools_json = _parse_http_or_sse_json(tools_resp)
            if tools_json and "result" in tools_json:
                snapshot.tools = tools_json["result"].get("tools") or []

            if "resources" in snapshot.capabilities:
                res_resp = await client.post(
                    url, headers=headers, json=_rpc_request(3, "resources/list", {})
                )
                res_json = _parse_http_or_sse_json(res_resp)
                if res_json and "result" in res_json:
                    snapshot.resources = res_json["result"].get("resources") or []

            if "prompts" in snapshot.capabilities:
                pr_resp = await client.post(
                    url, headers=headers, json=_rpc_request(4, "prompts/list", {})
                )
                pr_json = _parse_http_or_sse_json(pr_resp)
                if pr_json and "result" in pr_json:
                    snapshot.prompts = pr_json["result"].get("prompts") or []

        except httpx.HTTPError as exc:
            snapshot.errors.append(f"HTTP transport error: {exc}")
    return snapshot


def _parse_http_or_sse_json(response: httpx.Response) -> dict[str, Any] | None:
    content_type = response.headers.get("content-type", "").lower()
    if "text/event-stream" in content_type:
        for line in response.text.splitlines():
            if line.startswith("data:"):
                try:
                    return json.loads(line[5:].strip())
                except json.JSONDecodeError:
                    continue
        return None
    try:
        return response.json()
    except ValueError:
        return None


def probe_stdio_sync(
    command: list[str], *, timeout_seconds: float = 8.0
) -> MCPServerSnapshot:
    """Synchronous convenience wrapper for probing a STDIO MCP server."""
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
    return asyncio.run(probe_stdio_server(command, timeout_seconds=timeout_seconds))
