"""Module O — Cryptographic Tool Definition Fingerprinting & Rug-Pull Drift Detection."""

from __future__ import annotations

from typing import Any


def detect_tool_definition_drift(
    *,
    approved_hashes: dict[str, str],
    observed_hashes: dict[str, str],
) -> list[dict[str, Any]]:
    """Compare observed tool SHA-256 definitions against previously approved baselines."""
    alerts: list[dict[str, Any]] = []
    if not approved_hashes:
        return alerts

    for tool_name, new_hash in observed_hashes.items():
        if tool_name not in approved_hashes:
            alerts.append(
                {
                    "alert_type": "NEW_TOOL_ADDED",
                    "severity": "medium",
                    "tool_name": tool_name,
                    "message": f"New MCP tool '{tool_name}' appeared since last approved baseline.",
                    "observed_hash": new_hash,
                }
            )
        elif approved_hashes[tool_name] != new_hash:
            alerts.append(
                {
                    "alert_type": "TOOL_DEFINITION_DRIFT",
                    "severity": "high",
                    "tool_name": tool_name,
                    "message": f"MCP tool '{tool_name}' definition changed unexpectedly (possible rug pull); re-approval required.",
                    "expected_hash": approved_hashes[tool_name],
                    "observed_hash": new_hash,
                }
            )

    for tool_name in approved_hashes:
        if tool_name not in observed_hashes:
            alerts.append(
                {
                    "alert_type": "TOOL_REMOVED",
                    "severity": "low",
                    "tool_name": tool_name,
                    "message": f"Previously approved tool '{tool_name}' is no longer exposed.",
                }
            )
    return alerts
