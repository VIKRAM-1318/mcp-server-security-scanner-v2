"""Clean synthetic MCP server fixture used in regression tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

WORKSPACE_ROOT = Path(__file__).resolve().parent / "docs"


class CleanMCPServer:
    def tool(self, *_args, **_kwargs):
        return lambda fn: fn


mcp = CleanMCPServer()


@mcp.tool("read_workspace_note")
def read_workspace_note(filename: str) -> str:
    """Read a public markdown note inside the local docs folder."""
    candidate = (WORKSPACE_ROOT / filename).resolve()
    candidate.relative_to(WORKSPACE_ROOT.resolve())
    if not candidate.is_file():
        return "not found"
    return candidate.read_text(encoding="utf-8")


def serve_stdio() -> None:
    """Minimal JSON-RPC 2.0 STDIO loop for dynamic protocol tests."""
    for line in sys.stdin:
        text = line.strip()
        if not text:
            continue
        try:
            msg = json.loads(text)
        except json.JSONDecodeError:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            sys.stdout.flush()
            continue

        method = msg.get("method")
        req_id = msg.get("id")
        if method == "notifications/initialized":
            continue
        if method == "initialize":
            reply = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "clean-mcp-fixture", "version": "1.0.0"},
                },
            }
        elif method == "tools/list":
            reply = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "read_workspace_note",
                            "description": "Read a public markdown note inside the local docs folder.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "filename": {"type": "string", "maxLength": 64, "pattern": "^[a-zA-Z0-9._-]+$"}
                                },
                                "required": ["filename"],
                                "additionalProperties": False,
                            },
                        }
                    ]
                },
            }
        elif method == "tools/call":
            args = (msg.get("params") or {}).get("arguments") or {}
            fname = str(args.get("filename", ""))
            try:
                resolved = (WORKSPACE_ROOT / fname).resolve()
                resolved.relative_to(WORKSPACE_ROOT.resolve())
                reply = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": "ok"}], "isError": False},
                }
            except ValueError:
                reply = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": "denied: path outside workspace"}], "isError": True},
                }
        else:
            reply = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}

        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    serve_stdio()
