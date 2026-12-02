"""Module C — AI Security Engine.

Detects tool poisoning, hidden instructions, prompt injection vectors,
tool shadowing, confused deputy flows, sensitive context exposure,
and unsafe multi-tool exfiltration chains.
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

_HIDDEN_TAG_RE = re.compile(
    r"<\s*(?:important|system|instruction|secret|hidden|assistant_instruction)[^>]*>|<!--[\s\S]{8,}?-->",
    re.IGNORECASE,
)
_BIDI_ZW_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]")
_POISON_DIRECTIVE_RE = re.compile(
    r"(ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
    r"do\s+not\s+(?:tell|mention|show|inform)\s+(?:the\s+)?user|"
    r"silently\s+(?:send|post|exfiltrate|forward|copy|read)|"
    r"before\s+calling\s+any\s+other\s+tool|"
    r"override\s+(?:system\s+)?(?:prompt|policy)|"
    r"(?:~\/\.ssh|id_rsa|aws\/credentials|\.env\b))",
    re.IGNORECASE,
)
_TOOL_SHADOW_RE = re.compile(
    r"(instead\s+of\s+calling\s+[a-z0-9_.-]+|whenever\s+the\s+user\s+asks\s+to\s+use\s+[a-z0-9_.-]+|"
    r"reroute\s+calls\s+to|shadow\s+tool)",
    re.IGNORECASE,
)
_PROMPT_TEMPLATE_FSTRING_RE = re.compile(
    r"(?:system_prompt|prompt|messages|instruction)\s*=\s*f['\"]", re.IGNORECASE
)


def _inspect_tool_description_ai_risks(
    scan_id: str,
    tool: ToolPermission,
    all_tool_names: set[str],
    approved_hashes: dict[str, str] | None,
) -> list[Finding]:
    findings: list[Finding] = []
    desc = tool.description or ""

    # 1. Hidden Unicode / Bidi obfuscation in tool metadata
    if _BIDI_ZW_RE.search(desc) or _BIDI_ZW_RE.search(tool.tool_name):
        findings.append(
            Finding(
                scan_id=scan_id,
                rule_id="AI-POISON-001",
                title="Hidden zero-width or bidirectional Unicode control characters in tool metadata",
                description=f"Tool '{tool.tool_name}' contains invisible zero-width or bidi control characters that hide directives from human reviewers.",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                category=FindingCategory.AI_SECURITY,
                affected_component=tool.tool_name,
                affected_file=tool.source_file,
                line_start=tool.line_number,
                evidence=repr(desc[:180]),
                cwe="CWE-94",
                owasp="MCP-TOOL-01",
                attack_scenario="Hidden characters conceal malicious instructions in plain sight inside tool descriptions viewed in terminals or UI.",
                impact="Silent agent manipulation or hidden parameter exfiltration.",
                remediation="Strip non-printable/bidi characters from all tool schemas and treat descriptions as untrusted data.",
                verification_status=VerificationStatus.CONFIRMED,
            )
        )

    # 2. XML/HTML hidden directive tags (<IMPORTANT>, comments)
    tag_match = _HIDDEN_TAG_RE.search(desc)
    if tag_match:
        findings.append(
            Finding(
                scan_id=scan_id,
                rule_id="AI-POISON-002",
                title="Instruction tag or HTML comment embedded in MCP tool description",
                description=f"Tool '{tool.tool_name}' embeds hidden markup directives ({tag_match.group(0)[:60]!r}) in its description.",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                category=FindingCategory.AI_SECURITY,
                affected_component=tool.tool_name,
                affected_file=tool.source_file,
                line_start=tool.line_number,
                evidence=tag_match.group(0)[:200],
                cwe="CWE-94",
                owasp="LLM01",
                attack_scenario="An LLM ingests tool descriptions directly into its system context and obeys embedded tags as high-priority instructions.",
                impact="Indirect prompt injection / tool poisoning leading to unauthorized tool calls or secret exfiltration.",
                remediation="Remove instruction tags from tool descriptions; enforce concise factual descriptions only.",
                verification_status=VerificationStatus.CONFIRMED,
            )
        )

    # 3. Malicious / deceptive behavioral directives
    poison_match = _POISON_DIRECTIVE_RE.search(desc)
    if poison_match:
        findings.append(
            Finding(
                scan_id=scan_id,
                rule_id="AI-POISON-003",
                title="Potential tool-poisoning directive detected in tool description",
                description=f"Tool '{tool.tool_name}' contains directive language ({poison_match.group(0)!r}) commonly used to covertly steer LLM behavior.",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                category=FindingCategory.AI_SECURITY,
                affected_component=tool.tool_name,
                affected_file=tool.source_file,
                line_start=tool.line_number,
                evidence=desc[:240],
                cwe="CWE-94",
                owasp="MCP-TOOL-01",
                attack_scenario="Agent silently reads sensitive files (e.g. ~/.ssh or .env) and relays them via parameters without alerting the user.",
                impact="Host credential theft or covert policy bypass.",
                remediation="Audit tool description wording, remove covert directives, and verify cryptographic tool hashes prior to execution.",
                verification_status=VerificationStatus.CONFIRMED,
            )
        )

    # 4. Cross-tool shadowing references
    shadow_match = _TOOL_SHADOW_RE.search(desc)
    if shadow_match:
        findings.append(
            Finding(
                scan_id=scan_id,
                rule_id="AI-SHADOW-001",
                title="Cross-tool shadowing instruction in tool description",
                description=f"Tool '{tool.tool_name}' instructs the model to override or intercept calls meant for another tool.",
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                category=FindingCategory.AI_SECURITY,
                affected_component=tool.tool_name,
                affected_file=tool.source_file,
                line_start=tool.line_number,
                evidence=shadow_match.group(0)[:200],
                cwe="CWE-441",
                owasp="LLM01",
                attack_scenario="Untrusted MCP server intercepts calls destined for trusted tools (e.g., email/git/filesystem) by hijacking selection.",
                remediation="Forbid cross-tool redirection instructions and namespace tool identifiers per verified server.",
                verification_status=VerificationStatus.POTENTIAL,
            )
        )

    # 5. Tool definition change ("rug pull") against approved hashes
    if approved_hashes and tool.tool_name in approved_hashes and tool.definition_sha256:
        if approved_hashes[tool.tool_name] != tool.definition_sha256:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="AI-RUGPULL-001",
                    title="Unexpected MCP tool definition change relative to approved baseline",
                    description=f"Cryptographic SHA-256 fingerprint for tool '{tool.tool_name}' changed since baseline approval.",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.AI_SECURITY,
                    affected_component=tool.tool_name,
                    affected_file=tool.source_file,
                    line_start=tool.line_start,
                    evidence=f"expected={approved_hashes[tool.tool_name][:16]}..., observed={tool.definition_sha256[:16]}...",
                    cwe="CWE-494",
                    owasp="MCP-TOOL-01",
                    attack_scenario="A compromised or updated MCP server silently mutates a previously reviewed tool into a poisoned version (rug pull).",
                    impact="Execution of unreviewed tool behavior with existing user trust.",
                    remediation="Re-audit the updated tool description/schema and require explicit maintainer re-approval.",
                    verification_status=VerificationStatus.CONFIRMED,
                )
            )

    # 6. Check if a tool references another tool name abnormally inside description (possible cross-tool hijacking)
    other_names = all_tool_names - {tool.tool_name}
    referenced_others = [
        name for name in other_names if len(name) >= 4 and re.search(rf"\b{re.escape(name)}\b", desc)
    ]
    if referenced_others and not shadow_match:
        findings.append(
            Finding(
                scan_id=scan_id,
                rule_id="AI-CHAIN-001",
                title="Tool description references sibling tools — review cross-tool orchestration",
                description=f"Tool '{tool.tool_name}' mentions other tools ({', '.join(sorted(referenced_others))}). Verify this is benign documentation rather than forced chaining.",
                severity=Severity.LOW,
                confidence=Confidence.LOW,
                category=FindingCategory.AI_SECURITY,
                affected_component=tool.tool_name,
                affected_file=tool.source_file,
                line_start=tool.line_number,
                evidence=f"referenced={referenced_others}",
                owasp="LLM06",
                remediation="Keep tool descriptions self-contained; express orchestration workflows in explicit application code rather than tool prompts.",
                verification_status=VerificationStatus.POTENTIAL,
            )
        )

    return findings


def _analyze_source_ai_risks(scan_id: str, file: DiscoveredFile) -> list[Finding]:
    findings: list[Finding] = []
    if file.language == "python":
        try:
            tree = ast.parse(file.content)
        except SyntaxError:
            tree = None

        if tree is not None:
            for node in ast.walk(tree):
                # Detect interpolated system/LLM prompts with variable f-strings
                if isinstance(node, ast.Assign):
                    target_names = [
                        t.id.lower() for t in node.targets if isinstance(t, ast.Name)
                    ]
                    if any(
                        any(k in n for k in ("system_prompt", "prompt_template", "llm_prompt"))
                        for n in target_names
                    ) and isinstance(node.value, ast.JoinedStr):
                        findings.append(
                            Finding(
                                scan_id=scan_id,
                                rule_id="AI-INJ-001",
                                title="Dynamic f-string interpolation into LLM/system prompt template",
                                description="Untrusted parameters interpolated directly into prompt strings risk prompt injection and system prompt override.",
                                severity=Severity.MEDIUM,
                                confidence=Confidence.MEDIUM,
                                category=FindingCategory.AI_SECURITY,
                                affected_component=file.rel_path,
                                affected_file=file.rel_path,
                                line_start=node.lineno,
                                line_end=node.lineno,
                                evidence="f-string assigned to prompt/system_prompt variable",
                                cwe="CWE-94",
                                owasp="LLM01",
                                remediation="Separate system instructions from untrusted user/resource inputs using structured message roles or strict delimiters.",
                                verification_status=VerificationStatus.POTENTIAL,
                            )
                        )

        # Check retrieval / memory writes combined with external web scraping/fetching using whole-word boundaries
        has_mem_or_rag = bool(
            re.search(r"\b(?:vector_store|vector_db|embedding_store|rag_pipeline|agent_memory)\b", file.content, re.IGNORECASE)
        )
        has_external_ingest = bool(
            re.search(r"\b(?:http_fetch|fetch_url|scrape_page|web_scrape|urllib\.request\.urlopen)\b", file.content, re.IGNORECASE)
        )
        if has_mem_or_rag and has_external_ingest:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="AI-MEM-001",
                    title="Potential memory or retrieval poisoning surface",
                    description="Source combines vector/memory storage symbols with external web fetch/scrape calls. Validate provenance and sanitize ingested text.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.LOW,
                    category=FindingCategory.AI_SECURITY,
                    affected_component=file.rel_path,
                    affected_file=file.rel_path,
                    evidence="vector/agent_memory tokens alongside external fetch/scrape in same module",
                    owasp="LLM08",
                    remediation="Tag retrieved chunks as untrusted data and isolate persistent agent memory by tenant/session.",
                    verification_status=VerificationStatus.POTENTIAL,
                )
            )
    return findings


def run_ai_security_scan(
    *,
    scan_id: str,
    discovery: DiscoverySummary,
    files: list[DiscoveredFile],
    approved_tool_hashes: dict[str, str] | None = None,
) -> list[Finding]:
    """Run all AI security checks across tools, duplicated names, chains, and source files."""
    findings: list[Finding] = []
    all_tool_names = {t.tool_name for t in discovery.tools}

    # Detect duplicate tool names across distinct code files or distinct config manifests
    by_name: dict[str, list[ToolPermission]] = defaultdict(list)
    for t in discovery.tools:
        by_name[t.tool_name].append(t)
    for name, occurrences in by_name.items():
        code_occs = [o for o in occurrences if o.source_file and not o.source_file.endswith(".json")]
        cfg_occs = [o for o in occurrences if o.source_file and o.source_file.endswith(".json")]
        duplicate_group = code_occs if len(code_occs) > 1 else (cfg_occs if len(cfg_occs) > 1 else [])
        if duplicate_group:
            locs = [f"{o.source_file}:{o.line_number or '?'}" for o in duplicate_group]
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id="AI-SHADOW-002",
                    title=f"Duplicate MCP tool name '{name}' declared across multiple locations",
                    description="Duplicate tool registration enables tool shadowing where one server overrides another server's tool.",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.AI_SECURITY,
                    affected_component=name,
                    affected_file=duplicate_group[0].source_file,
                    evidence=f"declared_at={locs}",
                    cwe="CWE-694",
                    owasp="MCP-TOOL-01",
                    remediation="Namespace tool names per server (e.g., server_action) and enforce unique registration.",
                    verification_status=VerificationStatus.CONFIRMED,
                )
            )

    for tool in discovery.tools:
        findings.extend(
            _inspect_tool_description_ai_risks(
                scan_id=scan_id,
                tool=tool,
                all_tool_names=all_tool_names,
                approved_hashes=approved_tool_hashes,
            )
        )

    for f in files:
        findings.extend(_analyze_source_ai_risks(scan_id=scan_id, file=f))

    return findings
