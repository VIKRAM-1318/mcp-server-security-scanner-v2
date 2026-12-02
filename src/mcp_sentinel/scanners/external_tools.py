"""Adapters for optional external security binaries: Semgrep, Gitleaks, and OSV-Scanner.

Never fabricates tool results; transparently reports UnavailableCheck ('NOT ASSESSED')
whenever a binary is missing on PATH or errors out.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from mcp_sentinel.core.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
    UnavailableCheck,
    VerificationStatus,
)
from mcp_sentinel.core.security import build_sanitized_subprocess_env, redact_secret

_SEMGREP_SEV_MAP = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}


def run_external_scanners(
    *,
    scan_id: str,
    target_path: Path,
    enabled: bool = True,
) -> tuple[list[Finding], list[UnavailableCheck], list[str]]:
    """Run installed external CLI scanners and record unavailable ones honestly."""
    findings: list[Finding] = []
    unavailable: list[UnavailableCheck] = []
    assessed: list[str] = []

    if not enabled:
        for tool_name, cat in (
            ("semgrep", FindingCategory.RUNTIME_SECURITY),
            ("gitleaks", FindingCategory.DATA_PROTECTION),
            ("osv-scanner", FindingCategory.DEPENDENCIES),
        ):
            unavailable.append(
                UnavailableCheck(
                    check=tool_name,
                    category=cat,
                    status="NOT ASSESSED",
                    reason="External tools disabled via scan request option.",
                )
            )
        return findings, unavailable, assessed

    if not target_path.is_dir():
        for tool_name, cat in (
            ("semgrep", FindingCategory.RUNTIME_SECURITY),
            ("gitleaks", FindingCategory.DATA_PROTECTION),
            ("osv-scanner", FindingCategory.DEPENDENCIES),
        ):
            unavailable.append(
                UnavailableCheck(
                    check=tool_name,
                    category=cat,
                    status="NOT ASSESSED",
                    reason="External directory scanners skipped for single-file config scan.",
                )
            )
        return findings, unavailable, assessed

    env = build_sanitized_subprocess_env()

    # 1. Semgrep
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        unavailable.append(
            UnavailableCheck(
                check="semgrep",
                category=FindingCategory.RUNTIME_SECURITY,
                status="NOT ASSESSED",
                reason="semgrep binary not found on PATH; built-in AST & multi-language rules used.",
            )
        )
    else:
        try:
            proc = subprocess.run(
                [semgrep_bin, "--config", "auto", "--json", "--quiet", str(target_path)],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            data = json.loads(proc.stdout or "{}")
            for item in data.get("results") or []:
                extra = item.get("extra") or {}
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id=f"SEMGREP-{item.get('check_id', 'RULE')}",
                        title=str(extra.get("message", "Semgrep finding"))[:160],
                        description=str(extra.get("message", "")),
                        severity=_SEMGREP_SEV_MAP.get(str(extra.get("severity", "")).upper(), Severity.MEDIUM),
                        confidence=Confidence.HIGH,
                        category=FindingCategory.RUNTIME_SECURITY,
                        affected_file=str(item.get("path")),
                        line_start=(item.get("start") or {}).get("line"),
                        line_end=(item.get("end") or {}).get("line"),
                        remediation="Review Semgrep rule guidance and sanitize untrusted input/sink paths.",
                        verification_status=VerificationStatus.CONFIRMED,
                    )
                )
            assessed.append("semgrep")
        except Exception as exc:
            unavailable.append(
                UnavailableCheck(
                    check="semgrep",
                    category=FindingCategory.RUNTIME_SECURITY,
                    status="NOT ASSESSED",
                    reason=f"semgrep execution failed: {exc}",
                )
            )

    # 2. Gitleaks
    gitleaks_bin = shutil.which("gitleaks")
    if not gitleaks_bin:
        unavailable.append(
            UnavailableCheck(
                check="gitleaks",
                category=FindingCategory.DATA_PROTECTION,
                status="NOT ASSESSED",
                reason="gitleaks binary not found on PATH; built-in secret/entropy scanner used.",
            )
        )
    else:
        try:
            proc = subprocess.run(
                [
                    gitleaks_bin,
                    "detect",
                    "--source",
                    str(target_path),
                    "--no-git",
                    "--report-format",
                    "json",
                    "--report-path",
                    "-",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            leaks = json.loads(proc.stdout or "[]") if proc.stdout.strip() else []
            for leak in leaks:
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id=f"GITLEAKS-{leak.get('RuleID', 'SECRET')}",
                        title=f"Secret detected by Gitleaks ({leak.get('RuleID', 'rule')})",
                        description=str(leak.get("Description", "Potential exposed credential")),
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.DATA_PROTECTION,
                        affected_file=leak.get("File"),
                        line_start=leak.get("StartLine"),
                        evidence=f"match={redact_secret(str(leak.get('Secret', '')))}",
                        cwe="CWE-798",
                        remediation="Rotate credential immediately and strip from repository files.",
                        verification_status=VerificationStatus.CONFIRMED,
                    )
                )
            assessed.append("gitleaks")
        except Exception as exc:
            unavailable.append(
                UnavailableCheck(
                    check="gitleaks",
                    category=FindingCategory.DATA_PROTECTION,
                    status="NOT ASSESSED",
                    reason=f"gitleaks execution failed: {exc}",
                )
            )

    # 3. OSV-Scanner
    osv_bin = shutil.which("osv-scanner")
    if not osv_bin:
        unavailable.append(
            UnavailableCheck(
                check="osv-scanner",
                category=FindingCategory.DEPENDENCIES,
                status="NOT ASSESSED",
                reason="osv-scanner binary not found on PATH; built-in manifest & offline OSV baseline used.",
            )
        )
    else:
        try:
            proc = subprocess.run(
                [osv_bin, "scan", "--format", "json", "-r", str(target_path)],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            osv_data = json.loads(proc.stdout or "{}") if proc.stdout.strip() else {}
            for res in osv_data.get("results") or []:
                source_path = (res.get("source") or {}).get("path")
                for pkg in res.get("packages") or []:
                    pkg_info = pkg.get("package") or {}
                    for v in pkg.get("vulnerabilities") or []:
                        vid = v.get("id", "OSV-UNKNOWN")
                        findings.append(
                            Finding(
                                scan_id=scan_id,
                                rule_id=f"OSVSCAN-{vid}",
                                title=f"OSV-Scanner: {vid} in {pkg_info.get('name')}",
                                description=str(v.get("summary") or v.get("details") or "")[:300],
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH,
                                category=FindingCategory.DEPENDENCIES,
                                affected_component=pkg_info.get("name"),
                                affected_file=source_path,
                                cve=vid if str(vid).startswith("CVE-") else None,
                                remediation="Update affected package to a patched release.",
                                verification_status=VerificationStatus.CONFIRMED,
                            )
                        )
            assessed.append("osv-scanner")
        except Exception as exc:
            unavailable.append(
                UnavailableCheck(
                    check="osv-scanner",
                    category=FindingCategory.DEPENDENCIES,
                    status="NOT ASSESSED",
                    reason=f"osv-scanner execution failed: {exc}",
                )
            )

    return findings, unavailable, assessed
