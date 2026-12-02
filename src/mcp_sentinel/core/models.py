"""Standardized domain models for MCP Sentinel scans, findings, scores, and assets."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat()


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class VerificationStatus(str, Enum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    INFORMATIONAL = "informational"
    UNVERIFIED_ASSUMPTION = "unverified_assumption"
    NOT_ASSESSED = "not_assessed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    VERIFIED_FIXED = "verified_fixed"


class FindingCategory(str, Enum):
    AI_SECURITY = "ai_security"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    PROTOCOL_SECURITY = "protocol_security"
    DATA_PROTECTION = "data_protection"
    DEPENDENCIES = "dependencies"
    CONFIGURATION = "configuration"
    RUNTIME_SECURITY = "runtime_security"


class Finding(BaseModel):
    """Standardized vulnerability or security observation across all scanners."""

    finding_id: str = Field(default_factory=lambda: f"FND-{uuid4().hex[:12].upper()}")
    scan_id: str
    rule_id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    category: FindingCategory
    affected_component: str | None = None
    affected_file: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    evidence: str | None = None
    attack_scenario: str | None = None
    impact: str | None = None
    remediation: str | None = None
    references: list[str] = Field(default_factory=list)
    cwe: str | None = None
    cve: str | None = None
    cvss: float | None = None
    owasp: str | None = None
    verification_status: VerificationStatus = VerificationStatus.CONFIRMED
    first_detected: str = Field(default_factory=utc_now_iso)
    last_detected: str = Field(default_factory=utc_now_iso)
    fingerprint: str | None = None
    patch_diff: str | None = None
    secure_example: str | None = None


class UnavailableCheck(BaseModel):
    """Explicit record of a check that could not run."""

    check: str
    category: FindingCategory | None = None
    status: str = "NOT ASSESSED"
    reason: str


class CategoryScore(BaseModel):
    """Deterministic score breakdown for a single security category."""

    category: FindingCategory
    score: float | None = None
    assessed: bool = True
    findings_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    rationale: str = ""


class ScanScore(BaseModel):
    """Explainable deterministic scan score with INSUFFICIENT EVIDENCE gating."""

    overall_score: float | None = None
    letter_grade: str = "INSUFFICIENT EVIDENCE"
    insufficient_evidence: bool = True
    verdict: str = "INSUFFICIENT EVIDENCE"
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0
    confidence: Confidence = Confidence.LOW
    scan_coverage: float = 0.0
    assessed_checks: list[str] = Field(default_factory=list)
    unavailable_checks: list[UnavailableCheck] = Field(default_factory=list)
    category_scores: dict[str, CategoryScore] = Field(default_factory=dict)
    explanation: list[str] = Field(default_factory=list)


class ToolPermission(BaseModel):
    """Granular capability classification for an MCP tool."""

    tool_name: str
    description: str | None = None
    source_file: str | None = None
    line_number: int | None = None
    capabilities: list[str] = Field(default_factory=list)
    risk_level: Severity = Severity.INFO
    definition_sha256: str | None = None
    input_schema: dict[str, Any] | None = None
    least_privilege_recommendations: list[str] = Field(default_factory=list)


class DependencyRecord(BaseModel):
    """Discovered package dependency or container/action artifact."""

    name: str
    version: str | None = None
    ecosystem: str
    source_file: str
    license_name: str | None = None
    pinned: bool = False
    vulnerabilities: list[dict[str, Any]] = Field(default_factory=list)


class DataFlowEdge(BaseModel):
    """Observed data sensitivity or egress relationship."""

    source: str
    data_classification: str
    sink: str
    encrypted_in_transit: bool | None = None
    evidence_file: str | None = None
    line_number: int | None = None


class DiscoverySummary(BaseModel):
    """Detected server technologies, transports, entrypoints, tools, resources, prompts."""

    target_type: str
    target_path: str
    languages: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    transports: list[str] = Field(default_factory=list)
    server_configs: list[str] = Field(default_factory=list)
    mcp_servers_detected: list[dict[str, Any]] = Field(default_factory=list)
    tools: list[ToolPermission] = Field(default_factory=list)
    resources: list[dict[str, Any]] = Field(default_factory=list)
    prompts: list[dict[str, Any]] = Field(default_factory=list)
    protocol_version: str | None = None
    files_scanned: int = 0
    source_accessible: bool = False


class ScanRequest(BaseModel):
    """Validated scan submission specification."""

    target: str
    target_type: str = "auto"  # local | mcp_config | github | zip | endpoint | stdio
    project_id: str | None = None
    server_id: str | None = None
    profile: str = "standard"  # quick | standard | deep | dynamic
    allow_dynamic: bool = False
    allow_local_targets: bool = False
    use_external_tools: bool = True
    use_network_intel: bool = False
    custom_rules_path: str | None = None
    stdio_command: list[str] | None = None
    github_token: str | None = None
    baseline_scan_id: str | None = None


class ScanResult(BaseModel):
    """Complete reproducible output of a security assessment run."""

    scan_id: str = Field(default_factory=lambda: f"SCN-{uuid4().hex[:12].upper()}")
    project_id: str | None = None
    server_id: str | None = None
    started_at: str = Field(default_factory=utc_now_iso)
    completed_at: str | None = None
    status: str = "completed"  # queued | running | completed | cancelled | failed
    profile: str = "standard"
    discovery: DiscoverySummary
    findings: list[Finding] = Field(default_factory=list)
    score: ScanScore
    dependencies: list[DependencyRecord] = Field(default_factory=list)
    data_flows: list[DataFlowEdge] = Field(default_factory=list)
    permission_graph: dict[str, list[str]] = Field(default_factory=dict)
    tool_fingerprints: dict[str, str] = Field(default_factory=dict)
    drift_alerts: list[dict[str, Any]] = Field(default_factory=list)
    compliance_summary: dict[str, Any] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)
    error: str | None = None
