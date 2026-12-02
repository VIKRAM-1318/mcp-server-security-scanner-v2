"""Module E3 — Hardcoded Secrets & Entropy Scanner (always redacts captured evidence)."""

from __future__ import annotations

import math
import re
from typing import Any

from mcp_sentinel.core.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
    VerificationStatus,
)
from mcp_sentinel.core.security import redact_secret
from mcp_sentinel.discovery.detector import DiscoveredFile

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str], Severity]] = [
    (
        "SEC-KEY-AWS",
        "Hardcoded AWS Access Key ID",
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        Severity.CRITICAL,
    ),
    (
        "SEC-KEY-GITHUB",
        "Hardcoded GitHub Personal Access Token",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,})\b"),
        Severity.CRITICAL,
    ),
    (
        "SEC-KEY-OPENAI",
        "Hardcoded OpenAI / Anthropic-style API Secret Key",
        re.compile(r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,})\b"),
        Severity.CRITICAL,
    ),
    (
        "SEC-KEY-GOOGLE",
        "Hardcoded Google API Key",
        re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        Severity.HIGH,
    ),
    (
        "SEC-KEY-SLACK",
        "Hardcoded Slack Token",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
        Severity.HIGH,
    ),
    (
        "SEC-KEY-PEM",
        "Embedded Private Key Material (PEM)",
        re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)"),
        Severity.CRITICAL,
    ),
]

_ASSIGN_SECRET_RE = re.compile(
    r"""(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|PASSWORD|DB_PASS|CLIENT_SECRET)[A-Z0-9_]*)\b\s*[:=]\s*['"]([A-Za-z0-9_./+=-]{12,})['"]"""
)

_PLACEHOLDER_HINTS = (
    "example",
    "placeholder",
    "replace-with",
    "your-",
    "your_",
    "changeme",
    "dummy",
    "sample",
    "<insert",
    "xxxx",
    "test-only",
)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {ch: text.count(ch) / len(text) for ch in set(text)}
    return -sum(p * math.log2(p) for p in freq.values())


def _is_placeholder(val: str) -> bool:
    lower = val.lower()
    return any(hint in lower for hint in _PLACEHOLDER_HINTS) or len(set(val)) <= 3


def scan_secrets(
    *,
    scan_id: str,
    files: list[DiscoveredFile],
    parsed_configs: list[tuple[str, dict[str, Any]]],
) -> list[Finding]:
    """Detect exposed secrets across source files and MCP config env blocks with redacted evidence."""
    findings: list[Finding] = []

    for f in files:
        if f.abs_path.name.endswith(".example") or f.rel_path.startswith("tests/"):
            # Do not skip real tests unless purely mock fixtures, wait — let's still scan tests carefully?
            # Actually .env.example intentionally carries documentation placeholders; still check high-confidence keys!
            pass
        lines = f.content.splitlines()
        for lineno, line in enumerate(lines, start=1):
            for rule_id, title, pat, sev in SECRET_PATTERNS:
                m = pat.search(line)
                if m:
                    raw_val = m.group(1)
                    if _is_placeholder(raw_val):
                        continue
                    findings.append(
                        Finding(
                            scan_id=scan_id,
                            rule_id=rule_id,
                            title=title,
                            description="Credential or private key pattern detected in source or configuration.",
                            severity=sev,
                            confidence=Confidence.HIGH,
                            category=FindingCategory.DATA_PROTECTION,
                            affected_component=f.rel_path,
                            affected_file=f.rel_path,
                            line_start=lineno,
                            line_end=lineno,
                            evidence=f"matched={redact_secret(raw_val)}",
                            cwe="CWE-798",
                            owasp="LLM02",
                            remediation="Remove hardcoded secret from repository, rotate the exposed credential immediately, and load secrets via environment variables or secret manager.",
                            verification_status=VerificationStatus.CONFIRMED,
                        )
                    )

            assign_match = _ASSIGN_SECRET_RE.search(line)
            if assign_match:
                var_name, raw_val = assign_match.group(1), assign_match.group(2)
                if _is_placeholder(raw_val) or f.abs_path.name.endswith(".example"):
                    continue
                if shannon_entropy(raw_val) >= 3.0 or len(raw_val) >= 16:
                    findings.append(
                        Finding(
                            scan_id=scan_id,
                            rule_id="SEC-ENV-ASSIGN",
                            title=f"Hardcoded secret-shaped credential assigned to '{var_name}'",
                            description=f"High-entropy literal assigned to sensitive variable '{var_name}'.",
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            category=FindingCategory.DATA_PROTECTION,
                            affected_component=var_name,
                            affected_file=f.rel_path,
                            line_start=lineno,
                            line_end=lineno,
                            evidence=f"{var_name}={redact_secret(raw_val)}",
                            cwe="CWE-798",
                            remediation="Inject credential at runtime via OS environment or vault instead of literal assignment.",
                            verification_status=VerificationStatus.POTENTIAL,
                        )
                    )

    # Inspect MCP server config JSON env blocks explicitly
    for rel_path, cfg in parsed_configs:
        env_blocks: list[tuple[str, dict[str, Any]]] = []
        srv = cfg.get("server")
        if isinstance(srv, dict) and isinstance(srv.get("env"), dict):
            env_blocks.append((str(srv.get("name", "server")), srv["env"]))
        mcp_servers = cfg.get("mcpServers") or cfg.get("servers")
        if isinstance(mcp_servers, dict):
            for sname, sbody in mcp_servers.items():
                if isinstance(sbody, dict) and isinstance(sbody.get("env"), dict):
                    env_blocks.append((sname, sbody["env"]))

        for sname, env_dict in env_blocks:
            for k, v in env_dict.items():
                if not isinstance(v, str) or not v.strip() or _is_placeholder(v):
                    continue
                # Ignore env variable indirection syntax like ${MY_KEY} or $MY_KEY
                if v.strip().startswith("${") or v.strip().startswith("$"):
                    continue
                key_upper = k.upper()
                if any(tok in key_upper for tok in ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASS", "CREDENTIAL")):
                    findings.append(
                        Finding(
                            scan_id=scan_id,
                            rule_id="SEC-MCP-CONFIG-001",
                            title=f"Secret-shaped literal value committed in MCP server config env ('{k}')",
                            description=f"MCP config for '{sname}' contains a literal secret value under env key '{k}'.",
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            category=FindingCategory.DATA_PROTECTION,
                            affected_component=f"{sname}.env.{k}",
                            affected_file=rel_path,
                            evidence=f"{k}={redact_secret(v)}",
                            cwe="CWE-798",
                            owasp="LLM02",
                            remediation="Use secret reference syntax (e.g., ${ENV_VAR}) or runtime prompt injection rather than literal credentials in MCP JSON.",
                            verification_status=VerificationStatus.CONFIRMED,
                        )
                    )
    return findings
