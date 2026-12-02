"""Dynamic sandbox probing and MCP Sentinel STDIO server tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from mcp_sentinel.core.models import ScanRequest
from mcp_sentinel.mcp_server import SentinelMCPServer
from mcp_sentinel.monitoring.scheduler import run_assessment

REPO_ROOT = Path(__file__).resolve().parents[1]
CLEAN_FIXTURE = REPO_ROOT / "examples" / "clean_mcp_server"


def test_dynamic_stdio_probe_against_clean_fixture() -> None:
    result = run_assessment(
        ScanRequest(
            target=str(CLEAN_FIXTURE),
            allow_dynamic=True,
            stdio_command=[sys.executable, str(CLEAN_FIXTURE / "server.py")],
            use_external_tools=False,
        )
    )
    assert "dynamic_stdio_probe" in result.score.assessed_checks
    assert result.discovery.protocol_version == "2025-03-26"
    assert any(t.tool_name == "read_workspace_note" for t in result.discovery.tools)
    assert result.score.critical == 0


def test_sentinel_mcp_server_tools_and_workspace_jail() -> None:
    srv = SentinelMCPServer(workspace_root=REPO_ROOT)

    init_reply = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26"},
        }
    )
    assert init_reply is not None
    assert init_reply["result"]["serverInfo"]["name"] == "mcp-sentinel"

    tools_reply = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert tools_reply is not None
    tool_names = [t["name"] for t in tools_reply["result"]["tools"]]
    assert "scan_workspace_target" in tool_names

    # Valid workspace scan via MCP tool call
    call_ok = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "scan_workspace_target",
                "arguments": {"relative_path": "examples/clean_mcp_server"},
            },
        }
    )
    assert call_ok is not None
    assert call_ok["result"]["isError"] is False
    payload = json.loads(call_ok["result"]["content"][0]["text"])
    assert payload["verdict"] == "PASS"

    # Path escape blocked cleanly
    call_escape = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "scan_workspace_target",
                "arguments": {"relative_path": "../../outside"},
            },
        }
    )
    assert call_escape is not None
    assert call_escape["result"]["isError"] is True
