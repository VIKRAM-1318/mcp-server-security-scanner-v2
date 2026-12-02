"""Module J — Deterministic Security Scoring Engine."""

from __future__ import annotations

from mcp_sentinel.core.models import (
    CategoryScore,
    Confidence,
    DiscoverySummary,
    Finding,
    FindingCategory,
    ScanScore,
    Severity,
    UnavailableCheck,
    VerificationStatus,
)

# Severity point deductions per active (non-suppressed) finding
SEVERITY_DEDUCTIONS: dict[Severity, float] = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 12.0,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 1.5,
    Severity.INFO: 0.0,
}

# Category weighting in composite score (sums to 1.0)
CATEGORY_WEIGHTS: dict[FindingCategory, float] = {
    FindingCategory.AI_SECURITY: 0.20,
    FindingCategory.AUTHENTICATION: 0.15,
    FindingCategory.AUTHORIZATION: 0.15,
    FindingCategory.PROTOCOL_SECURITY: 0.10,
    FindingCategory.DATA_PROTECTION: 0.15,
    FindingCategory.DEPENDENCIES: 0.10,
    FindingCategory.CONFIGURATION: 0.05,
    FindingCategory.RUNTIME_SECURITY: 0.10,
}


def _score_to_grade(score: float) -> str:
    if score >= 90.0:
        return "A"
    if score >= 80.0:
        return "B"
    if score >= 70.0:
        return "C"
    if score >= 55.0:
        return "D"
    return "F"


def compute_scan_score(
    *,
    discovery: DiscoverySummary,
    findings: list[Finding],
    assessed_checks: list[str],
    unavailable_checks: list[UnavailableCheck],
) -> ScanScore:
    """Calculate a deterministic, explainable security score with INSUFFICIENT EVIDENCE gating."""
    active_findings = [
        f
        for f in findings
        if f.verification_status
        not in {VerificationStatus.FALSE_POSITIVE, VerificationStatus.VERIFIED_FIXED, VerificationStatus.ACCEPTED_RISK}
    ]

    counts = {sev: 0 for sev in Severity}
    for f in active_findings:
        counts[f.severity] += 1

    total_checks = len(assessed_checks) + len(unavailable_checks)
    coverage = round((len(assessed_checks) / total_checks) * 100.0, 1) if total_checks > 0 else 0.0

    # Gate: If source isn't accessible AND no live MCP tools/server protocol was probed,
    # never fabricate a passing grade.
    insufficient = (not discovery.source_accessible and len(discovery.tools) == 0) or len(assessed_checks) < 3

    category_scores: dict[str, CategoryScore] = {}
    weighted_sum = 0.0
    total_weight = 0.0

    for cat in FindingCategory:
        cat_findings = [f for f in active_findings if f.category == cat]
        if insufficient:
            category_scores[cat.value] = CategoryScore(
                category=cat,
                score=None,
                assessed=False,
                findings_count=len(cat_findings),
                critical_count=sum(1 for f in cat_findings if f.severity == Severity.CRITICAL),
                high_count=sum(1 for f in cat_findings if f.severity == Severity.HIGH),
                rationale="Insufficient scan evidence to assign a numeric category score.",
            )
            continue

        # Potential findings count at 0.7x weight; confirmed at 1.0x
        penalty = 0.0
        for f in cat_findings:
            factor = 0.7 if f.verification_status == VerificationStatus.POTENTIAL else 1.0
            penalty += SEVERITY_DEDUCTIONS[f.severity] * factor

        cat_score = max(0.0, round(100.0 - penalty, 1))
        crit_c = sum(1 for f in cat_findings if f.severity == Severity.CRITICAL)
        high_c = sum(1 for f in cat_findings if f.severity == Severity.HIGH)
        category_scores[cat.value] = CategoryScore(
            category=cat,
            score=cat_score,
            assessed=True,
            findings_count=len(cat_findings),
            critical_count=crit_c,
            high_count=high_c,
            rationale=f"{len(cat_findings)} active finding(s), penalty={penalty:.1f}",
        )
        weight = CATEGORY_WEIGHTS[cat]
        weighted_sum += cat_score * weight
        total_weight += weight

    explanation: list[str] = []
    if insufficient:
        overall_score = None
        letter_grade = "INSUFFICIENT EVIDENCE"
        verdict = "INSUFFICIENT EVIDENCE"
        confidence = Confidence.LOW
        explanation.append(
            "Source files and live MCP endpoints were insufficient to safely assign a numeric security grade."
        )
    else:
        overall_score = round(weighted_sum / total_weight, 1) if total_weight > 0 else 0.0
        # Hard cap: any confirmed Critical finding prevents A/B grades
        if counts[Severity.CRITICAL] > 0:
            overall_score = min(overall_score, 54.0)
            explanation.append("Overall score capped at 54.0 (F) due to active CRITICAL vulnerability.")
        elif counts[Severity.HIGH] > 0:
            overall_score = min(overall_score, 74.0)
            explanation.append("Overall score capped at 74.0 (C) due to active HIGH severity finding(s).")

        letter_grade = _score_to_grade(overall_score)
        if counts[Severity.CRITICAL] > 0:
            verdict = "BLOCK"
        elif counts[Severity.HIGH] > 0 or counts[Severity.MEDIUM] > 0:
            verdict = "REVIEW"
        else:
            verdict = "PASS"

        if coverage >= 75.0:
            confidence = Confidence.HIGH
        elif coverage >= 45.0:
            confidence = Confidence.MEDIUM
        else:
            confidence = Confidence.LOW

        explanation.append(
            f"Weighted composite across 8 categories = {overall_score}/100 ({letter_grade}); scan coverage = {coverage}% ({len(assessed_checks)}/{total_checks} checks)."
        )
        if unavailable_checks:
            explanation.append(
                f"{len(unavailable_checks)} check(s) marked NOT ASSESSED ({', '.join(u.check for u in unavailable_checks)})."
            )

    return ScanScore(
        overall_score=overall_score,
        letter_grade=letter_grade,
        insufficient_evidence=insufficient,
        verdict=verdict,
        critical=counts[Severity.CRITICAL],
        high=counts[Severity.HIGH],
        medium=counts[Severity.MEDIUM],
        low=counts[Severity.LOW],
        informational=counts[Severity.INFO],
        confidence=confidence,
        scan_coverage=coverage,
        assessed_checks=assessed_checks,
        unavailable_checks=unavailable_checks,
        category_scores=category_scores,
        explanation=explanation,
    )
