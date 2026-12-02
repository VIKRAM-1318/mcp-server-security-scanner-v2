"""Minimal public schema check for MCP server config + tool list JSON inputs.

This showcase helper validates structural JSON prerequisites before running
a full security audit. It never executes, imports, or evaluates tool code.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def validate_mcp_config_structure(payload: Any) -> list[str]:
    """Validate basic MCP config + tool list structure and return error messages."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["root payload must be a JSON object"]

    server = payload.get("server")
    if not isinstance(server, dict):
        errors.append("'server' must be a JSON object")
    else:
        if not isinstance(server.get("name"), str) or not server["name"].strip():
            errors.append("'server.name' must be a non-empty string")
        if not isinstance(server.get("transport"), str) or not server["transport"].strip():
            errors.append("'server.transport' must be a non-empty string")
        env = server.get("env")
        if env is not None and not isinstance(env, dict):
            errors.append("'server.env' must be a JSON object when provided")

    tools = payload.get("tools")
    if not isinstance(tools, list) or not tools:
        errors.append("'tools' must be a non-empty list")
    else:
        for idx, tool in enumerate(tools):
            if not isinstance(tool, dict):
                errors.append(f"tools[{idx}] must be a JSON object")
                continue
            if not isinstance(tool.get("name"), str) or not tool["name"].strip():
                errors.append(f"tools[{idx}].name must be a non-empty string")
            if not isinstance(tool.get("description"), str):
                errors.append(f"tools[{idx}].description must be a string")
            if "inputSchema" in tool and not isinstance(tool["inputSchema"], dict):
                errors.append(f"tools[{idx}].inputSchema must be a JSON object when provided")

    return errors


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description="Validate MCP config JSON structure.")
    parser.add_argument("--input", required=True, help="Path to MCP config JSON file.")
    args = parser.parse_args(argv)

    path = Path(args.input)
    if not path.exists():
        print(f"error: file not found: {path}", file=sys.stderr)
        return 2

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"error: invalid JSON: {exc}", file=sys.stderr)
        return 2

    errors = validate_mcp_config_structure(payload)
    if errors:
        print(f"INVALID: {len(errors)} error(s)")
        for err in errors:
            print(f"  - {err}")
        return 1

    print(f"VALID: server={payload['server']['name']} tools={len(payload['tools'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
