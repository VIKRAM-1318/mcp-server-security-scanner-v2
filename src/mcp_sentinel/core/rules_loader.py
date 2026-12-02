"""Declarative YAML security rule loader and evaluator."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from mcp_sentinel.core.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
    VerificationStatus,
)


@dataclass(frozen=True)
class CustomRule:
    rule_id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    category: FindingCategory
    languages: tuple[str, ...]
    pattern: re.Pattern[str]
    cwe: str | None
    owasp: str | None
    remediation: str
    attack_scenario: str | None = None
    impact: str | None = None


def load_rules_from_yaml(path: Path) -> list[CustomRule]:
    """Load and validate custom YAML security rules safely via yaml.safe_load."""
    if not path.exists():
        raise FileNotFoundError(f"Rules file not found: {path}")

    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list):
        raise ValueError("Rules YAML must contain a top-level 'rules' list")

    parsed: list[CustomRule] = []
    for item in raw["rules"]:
        if not isinstance(item, dict):
            continue
        languages = tuple(str(x).lower() for x in item.get("languages", ["*"]))
        parsed.append(
            CustomRule(
                rule_id=str(item["id"]),
                title=str(item["title"]),
                description=str(item["description"]),
                severity=Severity(str(item["severity"]).lower()),
                confidence=Confidence(str(item.get("confidence", "medium")).lower()),
                category=FindingCategory(str(item["category"]).lower()),
                languages=languages,
                pattern=re.compile(str(item["pattern"]), re.IGNORECASE),
                cwe=item.get("cwe"),
                owasp=item.get("owasp"),
                remediation=str(item["remediation"]),
                attack_scenario=item.get("attack_scenario"),
                impact=item.get("impact"),
            )
        )
    return parsed


def default_rules_path() -> Path:
    """Locate repository default_rules.yaml cleanly whether editable or packaged."""
    candidate = Path(__file__).resolve().parents[3] / "rules" / "default_rules.yaml"
    if candidate.exists():
        return candidate
    return Path.cwd() / "rules" / "default_rules.yaml"


def evaluate_custom_rules(
    *,
    scan_id: str,
    rel_path: str,
    language: str,
    content: str,
    rules: list[CustomRule],
) -> list[Finding]:
    """Run compiled YAML rules line-by-line against file contents."""
    findings: list[Finding] = []
    lang_lower = language.lower()
    lines = content.splitlines()

    for rule in rules:
        if "*" not in rule.languages and lang_lower not in rule.languages:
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
                        affected_component=Path(rel_path).name,
                        affected_file=rel_path,
                        line_start=lineno,
                        line_end=lineno,
                        evidence=line.strip()[:220],
                        attack_scenario=rule.attack_scenario,
                        impact=rule.impact,
                        remediation=rule.remediation,
                        cwe=rule.cwe,
                        owasp=rule.owasp,
                        verification_status=VerificationStatus.POTENTIAL,
                    )
                )
    return findings
