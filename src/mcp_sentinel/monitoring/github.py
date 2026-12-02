"""Module N — GitHub Integration Helpers: Webhook Signature Verification & PR Comments."""

from __future__ import annotations

import hashlib
import hmac

from mcp_sentinel.core.models import ScanResult


def verify_github_webhook_signature(
    *, payload_body: bytes, signature_header: str | None, webhook_secret: str
) -> bool:
    """Constant-time verification of GitHub X-Hub-Signature-256 HMAC header."""
    if not signature_header or not webhook_secret:
        return False
    if not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(
        webhook_secret.encode("utf-8"), payload_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


def format_pr_security_comment(result: ScanResult) -> str:
    """Render a clean Markdown PR comment summarizing MCP Sentinel findings."""
    score_str = (
        f"**{result.score.overall_score}/100 ({result.score.letter_grade})**"
        if result.score.overall_score is not None
        else "**INSUFFICIENT EVIDENCE**"
    )
    lines = [
        "## MCP Sentinel Security Assessment",
        "",
        f"- **Scan ID:** `{result.scan_id}`",
        f"- **Verdict:** `{result.score.verdict}`",
        f"- **Score:** {score_str} | **Coverage:** `{result.score.scan_coverage}%`",
        (
            f"- **Findings:** {result.score.critical} Critical | "
            f"{result.score.high} High | {result.score.medium} Medium | {result.score.low} Low"
        ),
        "",
    ]
    top = result.findings[:10]
    if top:
        lines.append("| Severity | Rule | Component / Location | Status |")
        lines.append("|---|---|---|---|")
        for f in top:
            loc = f.affected_file or f.affected_component or "N/A"
            if f.line_start:
                loc = f"{loc}:{f.line_start}"
            lines.append(
                f"| `{f.severity.value.upper()}` | `{f.rule_id}` | `{loc}` | `{f.verification_status.value}` |"
            )
    else:
        lines.append("No active vulnerabilities detected across assessed checks.")

    if result.score.unavailable_checks:
        lines.extend(["", "**Not Assessed:** " + ", ".join(u.check for u in result.score.unavailable_checks)])
    return "\n".join(lines)
