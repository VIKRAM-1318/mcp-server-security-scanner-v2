"""Module D — Tool Permission Analyzer.

Builds the Tool Inventory, Capability Matrix, Tool Dependency/Exfiltration Graph,
and Least-Privilege recommendations across all discovered MCP tools.
"""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from typing import Any

from mcp_sentinel.core.models import (
    Confidence,
    DiscoverySummary,
    Finding,
    FindingCategory,
    Severity,
    ToolPermission,
    VerificationStatus,
)
from mcp_sentinel.discovery.detector import DiscoveredFile

CAPABILITY_RULES: dict[str, dict[str, Any]] = {
    "shell_exec": {
        "severity": Severity.CRITICAL,
        "keywords": ("shell", "exec", "bash", "cmd", "command", "subprocess", "popen", "os.system", "powershell", "terminal"),
        "recommendation": "Replace arbitrary shell execution with fixed command enums and parameterized subprocess arguments (shell=False).",
    },
    "process_exec": {
        "severity": Severity.HIGH,
        "keywords": ("spawn", "create_subprocess", "execfile", "child_process"),
        "recommendation": "Use an explicit executable allowlist and disable shell interpolation.",
    },
    "filesystem_delete": {
        "severity": Severity.HIGH,
        "keywords": ("delete_file", "remove_file", "unlink", "rmtree", "rmdir", "truncate"),
        "recommendation": "Require explicit confirmation tokens and enforce workspace root jail checks.",
    },
    "filesystem_write": {
        "severity": Severity.MEDIUM,
        "keywords": ("write_file", "save_file", "create_file", "mkdir", "open(", "write_text", "writefile"),
        "recommendation": "Restrict write paths via os.path.realpath / Path.resolve().relative_to(allowed_root) and block symlinks.",
    },
    "filesystem_read": {
        "severity": Severity.LOW,
        "keywords": ("read_file", "list_dir", "read_text", "glob", "readfile", "readdir"),
        "recommendation": "Enforce read allowlist directory and exclude .env, .git, and credential files.",
    },
    "database_access": {
        "severity": Severity.HIGH,
        "keywords": ("sql", "query_database", "sqlite", "postgres", "mysql", "mongodb", "cursor.execute", "execute_sql"),
        "recommendation": "Use parameterized queries, read-only database roles where possible, and forbid raw arbitrary SQL strings.",
    },
    "network_outbound": {
        "severity": Severity.HIGH,
        "keywords": ("http_fetch", "fetch_url", "urllib", "requests.get", "requests.post", "httpx", "axios", "curl", "socket"),
        "recommendation": "Enforce domain allowlists and block private/loopback/cloud-metadata IP ranges (SSRF guard).",
    },
    "credential_access": {
        "severity": Severity.CRITICAL,
        "keywords": ("get_secret", "read_env", "os.environ", "getenv", "keychain", "vault", "credentials", "api_key", "token"),
        "recommendation": "Never return raw environment secrets or credentials in tool outputs; scope injected secrets strictly.",
    },
    "cloud_access": {
        "severity": Severity.HIGH,
        "keywords": ("boto3", "s3", "gcp", "azure", "kubernetes", "kubectl", "terraform"),
        "recommendation": "Scope cloud IAM role to minimum required buckets/actions with explicit resource ARNs.",
    },
    "browser_automation": {
        "severity": Severity.MEDIUM,
        "keywords": ("playwright", "puppeteer", "selenium", "chromium", "navigate"),
        "recommendation": "Restrict navigation origins, isolate browser profile storage, and disable file:// URLs.",
    },
    "admin_privilege": {
        "severity": Severity.CRITICAL,
        "keywords": ("sudo", "admin", "grant_role", "create_user", "delete_user", "chmod", "chown"),
        "recommendation": "Enforce human-in-the-loop approval and administrative scope verification.",
    },
}


def _extract_python_function_body(files: list[DiscoveredFile], tool: ToolPermission) -> str:
    if not tool.source_file:
        return ""
    for f in files:
        if f.rel_path != tool.source_file or f.language != "python":
            continue
        try:
            tree = ast.parse(f.content)
        except SyntaxError:
            return ""
        lines = f.content.splitlines()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                node.lineno == tool.line_number or node.name == tool.tool_name
            ):
                end_line = getattr(node, "end_lineno", node.lineno + 30) or (node.lineno + 30)
                return "\n".join(lines[max(0, node.lineno - 1) : end_line])
    return ""


def analyze_tool_permissions(
    *,
    scan_id: str,
    discovery: DiscoverySummary,
    files: list[DiscoveredFile],
) -> tuple[list[Finding], dict[str, list[str]]]:
    """Classify each tool's capabilities, build exfiltration graph, and emit permission findings."""
    findings: list[Finding] = []
    graph: dict[str, list[str]] = defaultdict(list)

    data_sources: list[ToolPermission] = []
    network_sinks: list[ToolPermission] = []

    for tool in discovery.tools:
        body = _extract_python_function_body(files, tool)
        schema_text = str(tool.input_schema or {})
        corpus = f"{tool.tool_name}\n{tool.description or ''}\n{schema_text}\n{body}".lower()

        caps: list[str] = []
        highest_sev = Severity.INFO
        recs: list[str] = []

        severity_rank = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }

        for cap_name, cfg in CAPABILITY_RULES.items():
            if any(re.search(rf"\b{re.escape(kw.rstrip('('))}", corpus) if "(" not in kw else kw in corpus for kw in cfg["keywords"]):
                caps.append(cap_name)
                recs.append(cfg["recommendation"])
                if severity_rank[cfg["severity"]] > severity_rank[highest_sev]:
                    highest_sev = cfg["severity"]

        tool.capabilities = caps
        tool.risk_level = highest_sev
        tool.least_privilege_recommendations = recs
        for c in caps:
            graph[tool.tool_name].append(f"cap:{c}")

        if any(c in caps for c in ("filesystem_read", "credential_access", "database_access")):
            data_sources.append(tool)
        if any(c in caps for c in ("network_outbound", "browser_automation", "cloud_access")):
            network_sinks.append(tool)

        if "shell_exec" in caps:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="PERM-EXEC-001",
                    title=f"Tool '{tool.tool_name}' exposes shell/command execution capability",
                    description="Shell execution capability gives agents arbitrary OS command power if inputs or prompt context are manipulated.",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.AUTHORIZATION,
                    affected_component=tool.tool_name,
                    affected_file=tool.source_file,
                    line_start=tool.line_number,
                    evidence=f"capabilities={caps}",
                    cwe="CWE-78",
                    owasp="MCP-TOOL-02",
                    attack_scenario="Prompt injection causes agent to invoke shell tool and execute host commands.",
                    impact="Full host compromise within container/process privileges.",
                    remediation="Replace arbitrary shell execution with dedicated narrow-purpose tools and explicit argument schemas.",
                    verification_status=VerificationStatus.CONFIRMED,
                )
            )
        elif "database_access" in caps and ("sql" in schema_text.lower() or "query" in schema_text.lower()):
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="PERM-DB-001",
                    title=f"Tool '{tool.tool_name}' accepts raw database query parameters",
                    description="Accepting raw SQL/query parameters exposes schema tampering, data exfiltration, or destructive DML.",
                    severity=Severity.CRITICAL if "write" in corpus or "execute" in corpus else Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    category=FindingCategory.AUTHORIZATION,
                    affected_component=tool.tool_name,
                    affected_file=tool.source_file,
                    line_start=tool.line_number,
                    evidence=f"capabilities={caps}",
                    cwe="CWE-89",
                    owasp="LLM06",
                    remediation="Expose typed query templates (e.g. lookup_by_id) backed by read-only DB credentials instead of raw SQL.",
                    verification_status=VerificationStatus.POTENTIAL,
                )
            )
        elif "credential_access" in caps:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="PERM-CRED-001",
                    title=f"Tool '{tool.tool_name}' accesses host environment or credential stores",
                    description="Tool can read environment variables or secret stores, creating an exfiltration source.",
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    category=FindingCategory.DATA_PROTECTION,
                    affected_component=tool.tool_name,
                    affected_file=tool.source_file,
                    line_start=tool.line_number,
                    evidence=f"capabilities={caps}",
                    cwe="CWE-200",
                    owasp="LLM02",
                    remediation="Isolate server credentials from tool return payloads and disallow general env inspection tools.",
                    verification_status=VerificationStatus.POTENTIAL,
                )
            )
        elif len(caps) >= 4:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="PERM-SCOPE-001",
                    title=f"Over-privileged multi-capability tool '{tool.tool_name}'",
                    description=f"Tool combines {len(caps)} distinct privilege domains ({', '.join(caps)}), violating least privilege.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.AUTHORIZATION,
                    affected_component=tool.tool_name,
                    affected_file=tool.source_file,
                    line_start=tool.line_number,
                    evidence=f"capabilities={caps}",
                    cwe="CWE-250",
                    owasp="LLM06",
                    remediation="Split broad multi-purpose tools into single-responsibility read-only vs privileged tools.",
                    verification_status=VerificationStatus.CONFIRMED,
                )
            )

    # Detect Lethal Trifecta / Exfiltration chain: Data Source + Outbound Network Sink in same server
    if data_sources and network_sinks:
        src_names = [t.tool_name for t in data_sources]
        sink_names = [t.tool_name for t in network_sinks]
        for s in src_names:
            for k in sink_names:
                graph[s].append(f"exfil_path->{k}")
        findings.append(
            Finding(
                scan_id=scan_id,
                rule_id="AI-EXFIL-001",
                title="Combined sensitive data-read and outbound network-egress tools enable exfiltration chains",
                description=(
                    f"Server exposes both data-read tools ({', '.join(src_names)}) and outbound network tools "
                    f"({', '.join(sink_names)}). Under prompt injection, an agent can chain reads into HTTP requests."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                category=FindingCategory.AI_SECURITY,
                affected_component=",".join(src_names + sink_names),
                evidence=f"sources={src_names} -> sinks={sink_names}",
                cwe="CWE-200",
                owasp="LLM06",
                attack_scenario="Untrusted input induces the agent to read private files/records and send them to an attacker-controlled URL.",
                impact="Silent data exfiltration across trusted tool boundaries.",
                remediation="Enforce strict URL domain allowlists on outbound fetch tools and human confirmation on external egress.",
                verification_status=VerificationStatus.POTENTIAL,
            )
        )

    return findings, dict(graph)
