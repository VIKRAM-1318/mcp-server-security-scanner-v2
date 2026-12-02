"""Unit tests for the showcase MCP config structural validator."""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "examples"))

import validate_mcp_config


def test_sample_config_is_valid() -> None:
    exit_code = validate_mcp_config.main(
        ["--input", str(REPO_ROOT / "examples" / "sample_mcp_config.json")]
    )
    assert exit_code == 0


def test_rejects_missing_server_and_empty_tools() -> None:
    errors = validate_mcp_config.validate_mcp_config_structure({"tools": []})
    assert "'server' must be a JSON object" in errors
    assert "'tools' must be a non-empty list" in errors


def test_rejects_invalid_tool_fields() -> None:
    errors = validate_mcp_config.validate_mcp_config_structure(
        {
            "server": {"name": "s", "transport": "stdio"},
            "tools": [{"name": "", "description": 123, "inputSchema": "bad"}],
        }
    )
    assert len(errors) == 3
