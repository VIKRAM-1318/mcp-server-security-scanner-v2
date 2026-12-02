"""Vulnerability intelligence catalog: CWE, OWASP LLM/MCP, CVSS estimation, and offline advisories."""

from __future__ import annotations

from typing import Any

from mcp_sentinel.core.models import Finding, Severity

CWE_DESCRIPTIONS: dict[str, str] = {
    "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    "CWE-77": "Improper Neutralization of Special Elements used in a Command ('Command Injection')",
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    "CWE-89": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    "CWE-94": "Improper Control of Generation of Code ('Code Injection')",
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-250": "Execution with Unnecessary Privileges",
    "CWE-287": "Improper Authentication",
    "CWE-295": "Improper Certificate Validation",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-377": "Insecure Temporary File",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-532": "Insertion of Sensitive Information into Log File",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-862": "Missing Authorization",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-942": "Permissive Cross-domain Policy with Untrusted Domains",
    "CWE-1321": "Improperly Controlled Modification of Object Prototype Attributes",
    "CWE-1336": "Improper Neutralization of Special Elements Used in a Template Engine",
}

OWASP_MAPPING: dict[str, str] = {
    "LLM01": "OWASP LLM01:2025 — Prompt Injection",
    "LLM02": "OWASP LLM02:2025 — Sensitive Information Disclosure",
    "LLM03": "OWASP LLM03:2025 — Supply Chain",
    "LLM05": "OWASP LLM05:2025 — Improper Output Handling",
    "LLM06": "OWASP LLM06:2025 — Excessive Agency",
    "LLM07": "OWASP LLM07:2025 — System Prompt Leakage / Insecure Transport",
    "API01": "OWASP API1:2023 — Broken Object Level Authorization",
    "API02": "OWASP API2:2023 — Broken Authentication",
    "API08": "OWASP API8:2023 — Security Misconfiguration",
    "MCP-TOOL-01": "MCP Tool Poisoning & Hidden Instructions",
    "MCP-TOOL-02": "MCP Over-Privileged Tool Execution",
    "MCP-NET-01": "MCP Unauthenticated Network Transport",
}

DEFAULT_CVSS_BY_SEVERITY: dict[Severity, float] = {
    Severity.CRITICAL: 9.3,
    Severity.HIGH: 7.8,
    Severity.MEDIUM: 5.5,
    Severity.LOW: 3.1,
    Severity.INFO: 0.0,
}

# Offline pinned vulnerability baseline for offline/graceful degradation mode.
# Exact OSV/NVD CVE identifiers from public advisories; never invented dynamically.
KNOWN_OFFLINE_ADVISORIES: dict[str, list[dict[str, Any]]] = {
    "pyyaml": [
        {
            "id": "CVE-2020-14343",
            "cwe": "CWE-502",
            "cvss": 9.8,
            "affected_below": "5.4",
            "summary": "Arbitrary code execution when processing untrusted YAML with FullLoader/Loader.",
            "fixed_in": "5.4",
        }
    ],
    "urllib3": [
        {
            "id": "CVE-2023-45803",
            "cwe": "CWE-200",
            "cvss": 4.2,
            "affected_below": "2.0.7",
            "summary": "Request body and headers not stripped across certain redirects.",
            "fixed_in": "2.0.7",
        }
    ],
    "requests": [
        {
            "id": "CVE-2023-32681",
            "cwe": "CWE-200",
            "cvss": 6.1,
            "affected_below": "2.31.0",
            "summary": "Unintended leak of Proxy-Authorization header to destination servers.",
            "fixed_in": "2.31.0",
        }
    ],
    "fastapi": [
        {
            "id": "CVE-2024-24762",
            "cwe": "CWE-1333",
            "cvss": 7.5,
            "affected_below": "0.109.1",
            "summary": "ReDoS via python-multipart Content-Type header parsing.",
            "fixed_in": "0.109.1",
        }
    ],
    "aiohttp": [
        {
            "id": "CVE-2024-23334",
            "cwe": "CWE-22",
            "cvss": 7.5,
            "affected_below": "3.9.2",
            "summary": "Path traversal in static file handling when follow_symlinks=True.",
            "fixed_in": "3.9.2",
        }
    ],
    "lodash": [
        {
            "id": "CVE-2021-23337",
            "cwe": "CWE-78",
            "cvss": 7.2,
            "affected_below": "4.17.21",
            "summary": "Command injection via template function.",
            "fixed_in": "4.17.21",
        }
    ],
    "axios": [
        {
            "id": "CVE-2023-45857",
            "cwe": "CWE-352",
            "cvss": 6.5,
            "affected_below": "1.6.0",
            "summary": "Exposure of confidential XSRF-TOKEN header across hosts.",
            "fixed_in": "1.6.0",
        }
    ],
}


def parse_semver_tuple(version_str: str | None) -> tuple[int, ...] | None:
    """Extract numeric version tuple cleanly from pinned version strings like '==1.2.3' or '^2.0.0'."""
    if not version_str:
        return None
    cleaned = version_str.strip().lstrip("=<>~^!v ")
    # Only compare exact or upper-bounded pins reliably; skip open ranges like '>=1.0'
    if version_str.strip().startswith((">", "*", "latest")):
        return None
    parts: list[int] = []
    for token in cleaned.split(",")[0].split("."):
        digits = "".join(ch for ch in token if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts) if parts else None


def is_version_below(current: str | None, threshold: str) -> bool:
    """Return True only when `current` parses as a strict version below `threshold`."""
    cur_t = parse_semver_tuple(current)
    thr_t = parse_semver_tuple(threshold)
    if cur_t is None or thr_t is None:
        return False
    max_len = max(len(cur_t), len(thr_t))
    cur_padded = cur_t + (0,) * (max_len - len(cur_t))
    thr_padded = thr_t + (0,) * (max_len - len(thr_t))
    return cur_padded < thr_padded


def enrich_finding_intelligence(finding: Finding) -> Finding:
    """Attach canonical CWE/OWASP references and baseline CVSS only where missing."""
    refs = list(finding.references)
    if finding.cwe and finding.cwe in CWE_DESCRIPTIONS:
        cwe_num = finding.cwe.replace("CWE-", "")
        cwe_url = f"https://cwe.mitre.org/data/definitions/{cwe_num}.html"
        if cwe_url not in refs:
            refs.append(cwe_url)
    if finding.owasp and finding.owasp in OWASP_MAPPING:
        label = OWASP_MAPPING[finding.owasp]
        if label not in refs:
            refs.append(label)
    finding.references = refs
    if finding.cvss is None:
        finding.cvss = DEFAULT_CVSS_BY_SEVERITY.get(finding.severity)
    return finding
