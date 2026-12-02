"""Module E2 — Multi-Language & Infrastructure Static Rules (JS/TS, Go, Rust, Java, Dockerfile, GitHub Actions)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from mcp_sentinel.core.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
    VerificationStatus,
)
from mcp_sentinel.discovery.detector import DiscoveredFile


@dataclass(frozen=True)
class LangPatternRule:
    rule_id: str
    languages: tuple[str, ...]
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    category: FindingCategory
    pattern: re.Pattern[str]
    cwe: str | None
    remediation: str
    verification_status: VerificationStatus = VerificationStatus.POTENTIAL


MULTI_LANG_RULES: tuple[LangPatternRule, ...] = (
    LangPatternRule(
        rule_id="SAST-JS-CMDI-001",
        languages=("javascript", "typescript"),
        title="Shell command execution via child_process.exec/execSync",
        description="child_process.exec spawns a shell and interpolates command strings, risking OS command injection.",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=FindingCategory.RUNTIME_SECURITY,
        pattern=re.compile(r"\b(?:child_process\.)?exec(?:Sync)?\s*\("),
        cwe="CWE-78",
        remediation="Replace exec/execSync with execFile/spawn using explicit argument arrays and shell: false.",
        verification_status=VerificationStatus.CONFIRMED,
    ),
    LangPatternRule(
        rule_id="SAST-JS-EVAL-001",
        languages=("javascript", "typescript"),
        title="Dynamic code execution via eval() or new Function()",
        description="Dynamic JS evaluation allows arbitrary code execution if reached by untrusted input.",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=FindingCategory.RUNTIME_SECURITY,
        pattern=re.compile(r"(?:\beval\s*\(|new\s+Function\s*\()"),
        cwe="CWE-94",
        remediation="Avoid dynamic evaluation; use JSON.parse or explicit lookup tables.",
        verification_status=VerificationStatus.CONFIRMED,
    ),
    LangPatternRule(
        rule_id="SAST-JS-XSS-001",
        languages=("javascript", "typescript"),
        title="Raw HTML injection sink (dangerouslySetInnerHTML / innerHTML)",
        description="Rendering unsanitized tool output or LLM text into DOM HTML sinks enables stored/reflected XSS.",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=FindingCategory.DATA_PROTECTION,
        pattern=re.compile(r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=)"),
        cwe="CWE-79",
        remediation="Render escaped text nodes or sanitize HTML explicitly with DOMPurify.",
    ),
    LangPatternRule(
        rule_id="SAST-GO-CMDI-001",
        languages=("go",),
        title="Shell subcommand invocation via exec.Command('sh', '-c', ...)",
        description="Invoking sh -c from Go exposes command injection if arguments include external values.",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=FindingCategory.RUNTIME_SECURITY,
        pattern=re.compile(r'exec\.Command(?:Context)?\s*\(\s*"(?:sh|bash|cmd)"'),
        cwe="CWE-78",
        remediation="Invoke the target binary directly via exec.Command(bin, arg1, arg2) without a shell.",
    ),
    LangPatternRule(
        rule_id="SAST-JAVA-CMDI-001",
        languages=("java", "kotlin"),
        title="OS execution via Runtime.getRuntime().exec",
        description="Runtime.exec may permit command/argument injection when passed concatenated strings.",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=FindingCategory.RUNTIME_SECURITY,
        pattern=re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("),
        cwe="CWE-78",
        remediation="Use ProcessBuilder with explicit argument lists and strict allowlists.",
    ),
    LangPatternRule(
        rule_id="SAST-RUST-CMDI-001",
        languages=("rust",),
        title="Shell command invocation via Command::new('sh'/'bash')",
        description="Passing user-controlled input into a shell wrapper enables command injection.",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=FindingCategory.RUNTIME_SECURITY,
        pattern=re.compile(r'Command::new\(\s*"(?:sh|bash|cmd)"'),
        cwe="CWE-78",
        remediation="Invoke executables directly via Command::new(program).args([...]).",
    ),
    LangPatternRule(
        rule_id="INFRA-DOCKER-001",
        languages=("dockerfile",),
        title="Container configured with explicit root user or unpinned :latest image",
        description="Running an MCP server container as root or pulling floating :latest tags increases blast radius and supply-chain drift.",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        category=FindingCategory.CONFIGURATION,
        pattern=re.compile(r"^(?:USER\s+root\b|FROM\s+\S+:latest\b)", re.IGNORECASE),
        cwe="CWE-250",
        remediation="Pin base image digests/versions and switch to an unprivileged non-root USER.",
        verification_status=VerificationStatus.CONFIRMED,
    ),
    LangPatternRule(
        rule_id="INFRA-GHA-001",
        languages=("yaml",),
        title="GitHub Actions workflow interpolates untrusted event data in run block",
        description="Inline ${{ github.event.* }} inside shell run scripts can allow GitHub Actions script injection.",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=FindingCategory.CONFIGURATION,
        pattern=re.compile(r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit)\."),
        cwe="CWE-78",
        remediation="Bind untrusted event expressions to intermediate env: variables before referencing inside shell scripts.",
    ),
)


def scan_multi_language_file(scan_id: str, file: DiscoveredFile) -> list[Finding]:
    """Run multi-language and IaC security rules on non-Python files and workflows."""
    findings: list[Finding] = []
    # For YAML rules like GHA script injection, only run on .github/workflows paths
    is_workflow = ".github/workflows/" in file.rel_path.replace("\\", "/").lower()
    lines = file.content.splitlines()

    for rule in MULTI_LANG_RULES:
        if file.language not in rule.languages:
            continue
        if rule.rule_id.startswith("INFRA-GHA") and not is_workflow:
            continue
        for lineno, line in enumerate(lines, start=1):
            if rule.pattern.search(line):
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id=rule.rule_id,
                        title=rule.title,
                        description=rule.description,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        category=rule.category,
                        affected_component=file.rel_path,
                        affected_file=file.rel_path,
                        line_start=lineno,
                        line_end=lineno,
                        evidence=line.strip()[:200],
                        cwe=rule.cwe,
                        remediation=rule.remediation,
                        verification_status=rule.verification_status,
                    )
                )

    # Extra Dockerfile check: missing non-root USER instruction anywhere in file
    if file.language == "dockerfile" and not re.search(r"^\s*USER\s+(?!root\b)\S+", file.content, re.MULTILINE | re.IGNORECASE):
        findings.append(
            Finding(
                scan_id=scan_id,
                rule_id="INFRA-DOCKER-002",
                title="Dockerfile lacks a non-root USER directive",
                description="Without a non-root USER directive, containerized MCP tools execute as UID 0 (root).",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                category=FindingCategory.CONFIGURATION,
                affected_component=file.rel_path,
                affected_file=file.rel_path,
                line_start=1,
                evidence="No non-root USER directive present in Dockerfile",
                cwe="CWE-250",
                remediation="Create and switch to a dedicated non-root user (e.g., USER appuser).",
                verification_status=VerificationStatus.CONFIRMED,
            )
        )

    return findings
