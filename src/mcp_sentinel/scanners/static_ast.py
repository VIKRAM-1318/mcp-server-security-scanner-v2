"""Module E1 — Python AST Static Application Security Testing (SAST) Engine."""

from __future__ import annotations

import ast
from pathlib import Path

from mcp_sentinel.core.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
    VerificationStatus,
)
from mcp_sentinel.discovery.detector import DiscoveredFile


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts: list[str] = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _is_dynamic_sql_arg(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _has_keyword_true(call: ast.Call, name: str) -> bool:
    return any(
        kw.arg == name and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in call.keywords
    )


def _has_keyword_false(call: ast.Call, name: str) -> bool:
    return any(
        kw.arg == name and isinstance(kw.value, ast.Constant) and kw.value.value is False
        for kw in call.keywords
    )


def _func_is_mcp_tool(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in func_node.decorator_list:
        if isinstance(dec, ast.Attribute) and dec.attr in {"tool", "call_tool", "resource"}:
            return True
        if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in {"tool", "call_tool", "resource"}:
            return True
    return False


def scan_python_ast(scan_id: str, file: DiscoveredFile) -> list[Finding]:
    """Perform deterministic AST-based vulnerability detection on Python files."""
    if file.language != "python":
        return []
    try:
        tree = ast.parse(file.content)
    except SyntaxError as exc:
        return [
            Finding(
                scan_id=scan_id,
                rule_id="SAST-PY-SYNTAX",
                title="Python syntax error prevented full AST analysis",
                description=f"Unable to parse Python AST: {exc}",
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                category=FindingCategory.CONFIGURATION,
                affected_component=Path(file.rel_path).name,
                affected_file=file.rel_path,
                line_start=exc.lineno,
                evidence=str(exc),
                verification_status=VerificationStatus.NOT_ASSESSED,
            )
        ]

    lines = file.content.splitlines()
    findings: list[Finding] = []

    def snippet(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:220]
        return ""

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            cname = _call_name(node)

            # 1. Command Injection: subprocess with shell=True, os.system, os.popen
            if cname in {"os.system", "os.popen"} or (
                cname.startswith("subprocess.") and _has_keyword_true(node, "shell")
            ):
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id="SAST-PY-CMDI-001",
                        title=f"OS command execution via {cname}",
                        description="Invoking a shell command interpreter allows command injection if any parameter contains shell metacharacters.",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.RUNTIME_SECURITY,
                        affected_component=cname,
                        affected_file=file.rel_path,
                        line_start=node.lineno,
                        line_end=getattr(node, "end_lineno", node.lineno),
                        evidence=snippet(node.lineno),
                        cwe="CWE-78",
                        owasp="MCP-TOOL-02",
                        attack_scenario="Crafted tool arguments inject ';', '|', or '$()' shell commands.",
                        impact="Arbitrary OS command execution as the MCP server user.",
                        remediation="Use subprocess.run([...], shell=False) with an explicit argument vector and allowlisted binaries.",
                        verification_status=VerificationStatus.CONFIRMED,
                    )
                )

            # 2. Code Injection: eval / exec
            elif cname in {"eval", "exec"}:
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id="SAST-PY-CODE-001",
                        title=f"Dynamic Python code evaluation via {cname}()",
                        description=f"Calling {cname}() executes arbitrary Python expressions/statements.",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.RUNTIME_SECURITY,
                        affected_component=cname,
                        affected_file=file.rel_path,
                        line_start=node.lineno,
                        evidence=snippet(node.lineno),
                        cwe="CWE-94",
                        owasp="LLM05",
                        remediation="Replace eval()/exec() with ast.literal_eval() for literals or explicit dispatcher functions.",
                        verification_status=VerificationStatus.CONFIRMED,
                    )
                )

            # 3. SQL Injection: cursor.execute / engine.execute with dynamic string
            elif cname.endswith(".execute") or cname.endswith(".executemany"):
                if node.args and _is_dynamic_sql_arg(node.args[0]):
                    findings.append(
                        Finding(
                            scan_id=scan_id,
                            rule_id="SAST-PY-SQLI-001",
                            title="Potential SQL injection via formatted/concatenated query string",
                            description="SQL query string is built with f-strings, '+', '%', or .format() before database execution.",
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            category=FindingCategory.DATA_PROTECTION,
                            affected_component=cname,
                            affected_file=file.rel_path,
                            line_start=node.lineno,
                            evidence=snippet(node.lineno),
                            cwe="CWE-89",
                            owasp="API08",
                            attack_scenario="Attacker or prompt-injected tool parameter alters SQL structure (e.g., UNION SELECT or DROP TABLE).",
                            impact="Database read/tamper bypass.",
                            remediation="Use parameterized bound queries: cursor.execute('SELECT ... WHERE id = ?', (item_id,)).",
                            verification_status=VerificationStatus.CONFIRMED,
                        )
                    )

            # 4. Unsafe deserialization: pickle, marshal, yaml.load without SafeLoader
            elif cname in {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads", "_pickle.loads"}:
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id="SAST-PY-DESER-001",
                        title=f"Unsafe binary deserialization via {cname}",
                        description="Deserializing untrusted data with pickle/marshal can trigger arbitrary code execution via __reduce__ gadgets.",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.RUNTIME_SECURITY,
                        affected_component=cname,
                        affected_file=file.rel_path,
                        line_start=node.lineno,
                        evidence=snippet(node.lineno),
                        cwe="CWE-502",
                        remediation="Replace pickle with json.loads or Pydantic schema validation.",
                        verification_status=VerificationStatus.CONFIRMED,
                    )
                )
            elif cname == "yaml.load":
                loader_kw = next((kw for kw in node.keywords if kw.arg == "Loader"), None)
                loader_name = ""
                if loader_kw and isinstance(loader_kw.value, ast.Attribute):
                    loader_name = loader_kw.value.attr
                elif loader_kw and isinstance(loader_kw.value, ast.Name):
                    loader_name = loader_kw.value.id
                if loader_name not in {"SafeLoader", "CSafeLoader"}:
                    findings.append(
                        Finding(
                            scan_id=scan_id,
                            rule_id="SAST-PY-DESER-002",
                            title="Unsafe yaml.load() without SafeLoader",
                            description="yaml.load() without SafeLoader permits arbitrary Python object construction.",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            category=FindingCategory.RUNTIME_SECURITY,
                            affected_component="yaml.load",
                            affected_file=file.rel_path,
                            line_start=node.lineno,
                            evidence=snippet(node.lineno),
                            cwe="CWE-502",
                            remediation="Use yaml.safe_load(...) instead of yaml.load(...).",
                            verification_status=VerificationStatus.CONFIRMED,
                        )
                    )

            # 5. Weak Cryptography: MD5 / SHA1
            elif cname in {"hashlib.md5", "hashlib.sha1"} and not _has_keyword_false(
                node, "usedforsecurity"
            ):
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id="SAST-PY-CRYPTO-001",
                        title=f"Weak hash algorithm ({cname}) without usedforsecurity=False",
                        description=f"{cname} is cryptographically broken for collision resistance and unsuitable for tokens, signatures, or passwords.",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        category=FindingCategory.DATA_PROTECTION,
                        affected_component=cname,
                        affected_file=file.rel_path,
                        line_start=node.lineno,
                        evidence=snippet(node.lineno),
                        cwe="CWE-327",
                        remediation="Use SHA-256/SHA-3 for integrity digests, Argon2/bcrypt for passwords, or pass usedforsecurity=False if purely non-security cache key.",
                        verification_status=VerificationStatus.POTENTIAL,
                    )
                )

            # 6. Insecure Temporary File
            elif cname == "tempfile.mktemp":
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id="SAST-PY-TMP-001",
                        title="Insecure temporary file creation via tempfile.mktemp()",
                        description="tempfile.mktemp() is vulnerable to TOCTOU symlink race conditions.",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.RUNTIME_SECURITY,
                        affected_component="tempfile.mktemp",
                        affected_file=file.rel_path,
                        line_start=node.lineno,
                        evidence=snippet(node.lineno),
                        cwe="CWE-377",
                        remediation="Use tempfile.NamedTemporaryFile or tempfile.TemporaryDirectory instead.",
                        verification_status=VerificationStatus.CONFIRMED,
                    )
                )

            # 7. Disabled TLS certificate verification
            elif (
                cname.startswith(("requests.", "httpx.")) and _has_keyword_false(node, "verify")
            ) or cname == "ssl._create_unverified_context":
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id="SAST-PY-TLS-001",
                        title="TLS certificate verification explicitly disabled",
                        description="Disabling TLS certificate checks allows silent MitM interception of outbound API calls.",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.CONFIGURATION,
                        affected_component=cname,
                        affected_file=file.rel_path,
                        line_start=node.lineno,
                        evidence=snippet(node.lineno),
                        cwe="CWE-295",
                        owasp="LLM07",
                        remediation="Enable TLS verification (verify=True) and pin custom CA certificates cleanly.",
                        verification_status=VerificationStatus.CONFIRMED,
                    )
                )

        # 8. Tool-level Path Traversal & SSRF heuristics inside @mcp.tool functions
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _func_is_mcp_tool(node):
            body_text = "\n".join(
                lines[max(0, node.lineno - 1) : (getattr(node, "end_lineno", node.lineno) or node.lineno)]
            )
            has_open_or_path = any(
                isinstance(inner, ast.Call) and _call_name(inner) in {"open", "Path.read_text", "Path.write_text"}
                for inner in ast.walk(node)
            ) or ".read_text(" in body_text or ".write_text(" in body_text or "open(" in body_text
            has_path_guard = any(
                guard in body_text for guard in ("relative_to", "commonpath", "safe_resolve", "abspath")
            )
            if has_open_or_path and not has_path_guard:
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id="SAST-PY-TRAV-001",
                        title=f"MCP tool '{node.name}' performs file I/O without visible workspace boundary check",
                        description="File read/write inside an MCP tool lacks path canonicalization and base-directory containment checks.",
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        category=FindingCategory.AUTHORIZATION,
                        affected_component=node.name,
                        affected_file=file.rel_path,
                        line_start=node.lineno,
                        evidence=snippet(node.lineno),
                        cwe="CWE-22",
                        owasp="MCP-TOOL-02",
                        attack_scenario="Caller supplies '../../../etc/passwd' or symlinked path escaping workspace.",
                        impact="Arbitrary host file read or overwrite.",
                        remediation="Resolve paths with Path.resolve() and verify candidate.relative_to(allowed_root).",
                        verification_status=VerificationStatus.POTENTIAL,
                    )
                )

            has_http_client = any(
                tok in body_text for tok in ("requests.get", "requests.post", "httpx.", "urllib.request.urlopen")
            )
            has_ssrf_guard = any(
                g in body_text for g in ("ipaddress", "is_private", "allowlist", "allowed_domains", "validate_outbound_url")
            )
            if has_http_client and not has_ssrf_guard:
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id="SAST-PY-SSRF-001",
                        title=f"MCP tool '{node.name}' makes outbound HTTP requests without SSRF / allowlist checks",
                        description="Tool invokes outbound HTTP client calls without visible domain allowlists or private-IP/metadata blocks.",
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        category=FindingCategory.RUNTIME_SECURITY,
                        affected_component=node.name,
                        affected_file=file.rel_path,
                        line_start=node.lineno,
                        evidence=snippet(node.lineno),
                        cwe="CWE-918",
                        owasp="LLM06",
                        attack_scenario="Prompt injection directs tool to fetch http://169.254.169.254/latest/meta-data/ or internal services.",
                        impact="Cloud credential theft and internal network pivoting.",
                        remediation="Validate URL schemes, enforce hostname allowlists, and block private/loopback/link-local IPs.",
                        verification_status=VerificationStatus.POTENTIAL,
                    )
                )

    return findings
