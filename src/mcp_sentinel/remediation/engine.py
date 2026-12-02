"""Module L — Remediation Engine: Patch Previews, Secure Code Examples, and Retest Verification."""

from __future__ import annotations

import difflib
from pathlib import Path

from mcp_sentinel.core.models import Finding, VerificationStatus
from mcp_sentinel.discovery.detector import discover_target
from mcp_sentinel.scanners.multi_lang import scan_multi_language_file
from mcp_sentinel.scanners.secrets import scan_secrets
from mcp_sentinel.scanners.static_ast import scan_python_ast

_SECURE_EXAMPLES: dict[str, str] = {
    "SAST-PY-CMDI-001": (
        "import subprocess\n"
        "ALLOWED_COMMANDS = {'status': ['/usr/bin/git', 'status']}\n"
        "subprocess.run(ALLOWED_COMMANDS[action], shell=False, check=True, timeout=10)\n"
    ),
    "SAST-PY-SQLI-001": (
        "cursor.execute('SELECT id, name FROM records WHERE owner = ?', (owner_id,))\n"
    ),
    "SAST-PY-DESER-002": (
        "import yaml\n"
        "data = yaml.safe_load(raw_yaml)\n"
    ),
    "SAST-PY-TLS-001": (
        "import httpx\n"
        "resp = httpx.get(url, verify=True, timeout=10.0)\n"
    ),
    "SAST-PY-TRAV-001": (
        "from pathlib import Path\n"
        "resolved = (ALLOWED_ROOT / user_rel).resolve()\n"
        "resolved.relative_to(ALLOWED_ROOT.resolve())\n"
        "return resolved.read_text(encoding='utf-8')\n"
    ),
    "SEC-MCP-CONFIG-001": (
        '"env": {\n  "API_KEY": "${API_KEY}"\n}\n'
    ),
}

_SAFE_REPLACEMENTS: list[tuple[str, str, str]] = [
    ("SAST-PY-DESER-002", "yaml.load(", "yaml.safe_load("),
    ("SAST-PY-TLS-001", "verify=False", "verify=True"),
    ("YAML-TLS-001", "verify=False", "verify=True"),
    ("SAST-PY-TMP-001", "tempfile.mktemp(", "tempfile.NamedTemporaryFile("),
]


def attach_remediation_guidance(finding: Finding, repo_root: Path | None = None) -> Finding:
    """Attach secure code example and optional unified patch diff preview where safely computable."""
    if not finding.secure_example and finding.rule_id in _SECURE_EXAMPLES:
        finding.secure_example = _SECURE_EXAMPLES[finding.rule_id]

    if repo_root and finding.affected_file and finding.line_start and not finding.patch_diff:
        target = (repo_root / finding.affected_file).resolve()
        try:
            target.relative_to(repo_root.resolve())
        except ValueError:
            return finding
        if target.is_file():
            for rule_id, old_tok, new_tok in _SAFE_REPLACEMENTS:
                if finding.rule_id == rule_id:
                    orig_lines = target.read_text(encoding="utf-8", errors="replace").splitlines(
                        keepends=True
                    )
                    idx = finding.line_start - 1
                    if 0 <= idx < len(orig_lines) and old_tok in orig_lines[idx]:
                        new_lines = list(orig_lines)
                        new_lines[idx] = orig_lines[idx].replace(old_tok, new_tok)
                        diff = "".join(
                            difflib.unified_diff(
                                orig_lines,
                                new_lines,
                                fromfile=f"a/{finding.affected_file}",
                                tofile=f"b/{finding.affected_file}",
                            )
                        )
                        finding.patch_diff = diff
                        break
    return finding


def verify_finding_remediated(
    *,
    finding: Finding,
    target_path: Path,
) -> tuple[bool, str]:
    """Re-run actual targeted rules on the target path to verify a finding was resolved.

    Never claims a finding is fixed unless re-scanning confirms the rule no longer triggers.
    """
    bundle = discover_target(target_path)
    rel_target = finding.affected_file

    re_findings: list[Finding] = []
    for f in bundle.files:
        if rel_target and f.rel_path != rel_target:
            continue
        if f.language == "python":
            re_findings.extend(scan_python_ast(finding.scan_id, f))
        else:
            re_findings.extend(scan_multi_language_file(finding.scan_id, f))

    re_findings.extend(
        scan_secrets(
            scan_id=finding.scan_id,
            files=[f for f in bundle.files if not rel_target or f.rel_path == rel_target],
            parsed_configs=[
                c for c in bundle.parsed_configs if not rel_target or c[0] == rel_target
            ],
        )
    )

    still_present = [rf for rf in re_findings if rf.rule_id == finding.rule_id]
    if still_present:
        return (
            False,
            f"Retest FAILED: rule {finding.rule_id} still triggers {len(still_present)} time(s).",
        )

    finding.verification_status = VerificationStatus.VERIFIED_FIXED
    return (
        True,
        f"Retest PASSED: rule {finding.rule_id} no longer matches {rel_target or 'target'}.",
    )
