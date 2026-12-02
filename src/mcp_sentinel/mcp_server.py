"""MCP Sentinel STDIO MCP Server — exposes real security assessment tools over JSON-RPC 2.0.

Safety controls:
- File/directory scans are strictly jailed beneath the configured `workspace_root`.
- Every tool defines a strict JSON Schema with `additionalProperties: false`.
- Untrusted repository inputs are never imported or executed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from mcp_sentinel import __version__
from mcp_sentinel.core.models import ScanRequest
from mcp_sentinel.core.rules_loader import default_rules_path, load_rules_from_yaml
from mcp_sentinel.core.security import SecurityViolationError, safe_resolve_under
from mcp_sentinel.monitoring.scheduler import run_assessment
from mcp_sentinel.protocol.client import SUPPORTED_PROTOCOL_VERSIONS

TOOLS_REGISTRY: list[dict[str, Any]] = [
    {
        "name": "scan_workspace_target",
        "description": "Assess an MCP server directory or config JSON file located inside the configured workspace root and return security score, verdict, and findings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "relative_path": {
                    "type": "string",
                    "description": "Relative file or directory path inside the workspace root.",
                    "maxLength": 512,
                },
                "profile": {
                    "type": "string",
                    "enum": ["quick", "standard", "deep"],
                    "description": "Assessment depth profile.",
                },
            },
            "required": ["relative_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "scan_mcp_config_json",
        "description": "Evaluate an inline MCP server JSON configuration object statically without saving files or executing commands.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "config_json": {
                    "type": "string",
                    "description": "Serialized JSON object containing 'server' and 'tools' definitions.",
                    "maxLength": 200000,
                }
            },
            "required": ["config_json"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_security_rules",
        "description": "List configured YAML and built-in security rules supported by MCP Sentinel.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
]


class SentinelMCPServer:
    """Stateless JSON-RPC 2.0 MCP server scoped to a single allowed workspace root."""

    def __init__(self, workspace_root: Path | None = None) -> None:
        self.workspace_root = (workspace_root or Path.cwd()).resolve()

    def handle_request(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            req_ver = params.get("protocolVersion", "2025-03-26")
            neg_ver = req_ver if req_ver in SUPPORTED_PROTOCOL_VERSIONS else "2025-03-26"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": neg_ver,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "mcp-sentinel", "version": __version__},
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": TOOLS_REGISTRY},
            }

        if method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments") or {}
            try:
                output = self._dispatch_tool(name, arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(output, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }

        if req_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _dispatch_tool(self, name: str | None, args: dict[str, Any]) -> dict[str, Any]:
        if name == "scan_workspace_target":
            rel_path = str(args.get("relative_path", ""))
            resolved = safe_resolve_under(self.workspace_root, rel_path)
            if not resolved.exists():
                raise FileNotFoundError(f"Target does not exist inside workspace: {rel_path}")
            profile = str(args.get("profile", "standard"))
            if profile not in {"quick", "standard", "deep"}:
                raise SecurityViolationError("Unsupported scan profile")
            result = run_assessment(
                ScanRequest(target=str(resolved), profile=profile, allow_dynamic=False)
            )
            return {
                "scan_id": result.scan_id,
                "verdict": result.score.verdict,
                "overall_score": result.score.overall_score,
                "letter_grade": result.score.letter_grade,
                "scan_coverage": result.score.scan_coverage,
                "counts": {
                    "critical": result.score.critical,
                    "high": result.score.high,
                    "medium": result.score.medium,
                    "low": result.score.low,
                },
                "findings": [f.model_dump() for f in result.findings[:50]],
            }

        if name == "scan_mcp_config_json":
            import tempfile

            raw = str(args.get("config_json", ""))
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("config_json must decode to a JSON object")
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", encoding="utf-8", delete=False
            ) as tmp:
                tmp.write(raw)
                tmp_path = Path(tmp.name)
            try:
                result = run_assessment(
                    ScanRequest(target=str(tmp_path), target_type="mcp_config", allow_dynamic=False)
                )
            finally:
                tmp_path.unlink(missing_ok=True)
            return {
                "scan_id": result.scan_id,
                "verdict": result.score.verdict,
                "overall_score": result.score.overall_score,
                "findings": [f.model_dump() for f in result.findings],
            }

        if name == "list_security_rules":
            path = default_rules_path()
            rules = load_rules_from_yaml(path) if path.exists() else []
            return {
                "yaml_rules": [
                    {
                        "id": r.rule_id,
                        "title": r.title,
                        "severity": r.severity.value,
                        "category": r.category.value,
                    }
                    for r in rules
                ]
            }

        raise ValueError(f"Unknown tool: {name}")

    def serve_stdio(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        for line in stdin:
            text = line.strip()
            if not text:
                continue
            try:
                msg = json.loads(text)
            except json.JSONDecodeError:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
                stdout.write(json.dumps(err_resp) + "\n")
                stdout.flush()
                continue
            reply = self.handle_request(msg)
            if reply is not None:
                stdout.write(json.dumps(reply) + "\n")
                stdout.flush()
