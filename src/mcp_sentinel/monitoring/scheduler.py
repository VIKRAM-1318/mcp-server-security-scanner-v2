"""Scan Orchestrator — Coordinates Discovery, All Security Modules, Scoring, Remediation, and Drift Alerts."""

from __future__ import annotations

import asyncio
import sys
import tempfile
from pathlib import Path
from uuid import uuid4

from mcp_sentinel.core.config import Settings
from mcp_sentinel.core.models import (
    DiscoverySummary,
    Finding,
    FindingCategory,
    ScanRequest,
    ScanResult,
    Severity,
    ToolPermission,
    UnavailableCheck,
    utc_now_iso,
)
from mcp_sentinel.core.rules_loader import (
    default_rules_path,
    evaluate_custom_rules,
    load_rules_from_yaml,
)
from mcp_sentinel.core.security import safe_extract_zip
from mcp_sentinel.discovery.detector import (
    DiscoveryBundle,
    discover_target,
    tool_definition_sha256,
)
from mcp_sentinel.discovery.github_fetcher import fetch_github_repository
from mcp_sentinel.intelligence.catalog import enrich_finding_intelligence
from mcp_sentinel.intelligence.dedup import deduplicate_findings
from mcp_sentinel.monitoring.fingerprint import detect_tool_definition_drift
from mcp_sentinel.protocol.client import MCPServerSnapshot, probe_http_server, probe_stdio_sync
from mcp_sentinel.protocol.inspector import inspect_protocol_and_schemas
from mcp_sentinel.remediation.engine import attach_remediation_guidance
from mcp_sentinel.scanners.ai_security import run_ai_security_scan
from mcp_sentinel.scanners.auth_authz import scan_auth_and_authz
from mcp_sentinel.scanners.dynamic import run_dynamic_http_probe, run_dynamic_stdio_sync
from mcp_sentinel.scanners.external_tools import run_external_scanners
from mcp_sentinel.scanners.multi_lang import scan_multi_language_file
from mcp_sentinel.scanners.permissions import analyze_tool_permissions
from mcp_sentinel.scanners.privacy import scan_data_privacy
from mcp_sentinel.scanners.secrets import scan_secrets
from mcp_sentinel.scanners.static_ast import scan_python_ast
from mcp_sentinel.scanners.supply_chain import scan_supply_chain
from mcp_sentinel.scoring.engine import compute_scan_score


def _resolve_target_type(req: ScanRequest) -> str:
    if req.target_type != "auto":
        return req.target_type
    t = req.target.strip()
    if t.startswith("https://github.com/"):
        return "github"
    if t.startswith(("http://", "https://")):
        return "endpoint"
    if t.lower().endswith(".zip") and Path(t).is_file():
        return "zip"
    if req.stdio_command:
        return "stdio"
    p = Path(t)
    if p.is_file() and p.suffix.lower() == ".json":
        return "mcp_config"
    return "local"


def _merge_live_snapshot(discovery: DiscoverySummary, snapshot: MCPServerSnapshot) -> None:
    if snapshot.protocol_version:
        discovery.protocol_version = snapshot.protocol_version
    if snapshot.transport and snapshot.transport not in discovery.transports:
        discovery.transports.append(snapshot.transport)

    existing_names = {t.tool_name for t in discovery.tools}
    for raw_tool in snapshot.tools:
        if not isinstance(raw_tool, dict) or not raw_tool.get("name"):
            continue
        t_name = str(raw_tool["name"])
        if t_name in existing_names:
            continue
        discovery.tools.append(
            ToolPermission(
                tool_name=t_name,
                description=str(raw_tool.get("description", "")),
                source_file=f"live:{snapshot.transport}",
                definition_sha256=tool_definition_sha256(raw_tool),
                input_schema=raw_tool.get("inputSchema")
                if isinstance(raw_tool.get("inputSchema"), dict)
                else None,
            )
        )
    for res in snapshot.resources:
        if isinstance(res, dict):
            discovery.resources.append({**res, "source_file": f"live:{snapshot.transport}"})
    for pr in snapshot.prompts:
        if isinstance(pr, dict):
            discovery.prompts.append({**pr, "source_file": f"live:{snapshot.transport}"})


def run_assessment(
    request: ScanRequest,
    *,
    settings: Settings | None = None,
    approved_tool_hashes: dict[str, str] | None = None,
    scan_id: str | None = None,
) -> ScanResult:
    """Execute a complete, deterministic, non-placeholder MCP security assessment."""
    cfg = settings or Settings()
    sid = scan_id or f"SCN-{uuid4().hex[:12].upper()}"
    resolved_type = _resolve_target_type(request)

    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    scan_root: Path | None = None
    bundle: DiscoveryBundle | None = None
    live_snapshot: MCPServerSnapshot | None = None
    all_findings: list[Finding] = []
    assessed_checks: list[str] = []
    unavailable_checks: list[UnavailableCheck] = []
    limitations: list[str] = []

    try:
        # Step 1: Intake & Discovery
        if resolved_type == "github":
            tmp_ctx = tempfile.TemporaryDirectory(prefix="mcpsentinel_gh_")
            scan_root = fetch_github_repository(
                request.target,
                Path(tmp_ctx.name),
                github_token=request.github_token,
            )
            bundle = discover_target(
                scan_root, max_files=cfg.max_repo_files, max_file_bytes=cfg.max_file_bytes
            )
            bundle.summary.target_type = "github"
            assessed_checks.append("source_discovery")
        elif resolved_type == "zip":
            tmp_ctx = tempfile.TemporaryDirectory(prefix="mcpsentinel_zip_")
            safe_extract_zip(
                Path(request.target),
                Path(tmp_ctx.name),
                max_entries=cfg.max_zip_entries,
                max_entry_bytes=cfg.max_zip_entry_bytes,
                max_total_bytes=cfg.max_zip_uncompressed_bytes,
            )
            scan_root = Path(tmp_ctx.name)
            bundle = discover_target(
                scan_root, max_files=cfg.max_repo_files, max_file_bytes=cfg.max_file_bytes
            )
            bundle.summary.target_type = "zip"
            assessed_checks.append("source_discovery")
        elif resolved_type in {"local", "mcp_config"}:
            scan_root = Path(request.target)
            bundle = discover_target(
                scan_root, max_files=cfg.max_repo_files, max_file_bytes=cfg.max_file_bytes
            )
            assessed_checks.append("source_discovery")
        elif resolved_type in {"endpoint", "stdio"}:
            bundle = DiscoveryBundle(
                summary=DiscoverySummary(
                    target_type=resolved_type,
                    target_path=request.target,
                    source_accessible=False,
                )
            )
            unavailable_checks.append(
                UnavailableCheck(
                    check="static_source_code",
                    category=FindingCategory.RUNTIME_SECURITY,
                    status="NOT ASSESSED",
                    reason="Endpoint-only/STDIO-only target provided without source directory.",
                )
            )
            limitations.append(
                "Source code was not provided; SAST, AST analysis, and dependency manifests were not assessed."
            )
        else:
            raise ValueError(f"Unsupported target_type: {resolved_type}")

        # Step 2: Live Protocol & Dynamic Testing (opt-in only or endpoint target)
        if resolved_type == "endpoint":
            if request.allow_dynamic:
                if sys.platform == "win32":
                    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
                live_snapshot, dyn_f, dyn_u = asyncio.run(
                    run_dynamic_http_probe(
                        scan_id=sid,
                        url=request.target,
                        allow_local=request.allow_local_targets,
                        timeout_seconds=cfg.max_dynamic_timeout_seconds,
                    )
                )
                all_findings.extend(dyn_f)
                unavailable_checks.extend(dyn_u)
                if not dyn_u:
                    assessed_checks.append("dynamic_http_probe")
            else:
                if sys.platform == "win32":
                    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
                live_snapshot = asyncio.run(
                    probe_http_server(
                        request.target,
                        allow_local=request.allow_local_targets,
                        timeout_seconds=cfg.max_dynamic_timeout_seconds,
                    )
                )
                if live_snapshot.errors:
                    unavailable_checks.append(
                        UnavailableCheck(
                            check="mcp_protocol_http",
                            category=FindingCategory.PROTOCOL_SECURITY,
                            status="NOT ASSESSED",
                            reason="; ".join(live_snapshot.errors),
                        )
                    )
                else:
                    assessed_checks.append("mcp_protocol_http")
                unavailable_checks.append(
                    UnavailableCheck(
                        check="dynamic_boundary_probes",
                        category=FindingCategory.RUNTIME_SECURITY,
                        status="NOT ASSESSED",
                        reason="Dynamic boundary fuzzing disabled unless --allow-dynamic / allow_dynamic=True.",
                    )
                )
            if live_snapshot:
                _merge_live_snapshot(bundle.summary, live_snapshot)

        elif request.allow_dynamic and request.stdio_command:
            live_snapshot, dyn_f, dyn_u = run_dynamic_stdio_sync(
                scan_id=sid,
                command=request.stdio_command,
                timeout_seconds=cfg.max_dynamic_timeout_seconds,
            )
            all_findings.extend(dyn_f)
            unavailable_checks.extend(dyn_u)
            if not dyn_u:
                assessed_checks.append("dynamic_stdio_probe")
            _merge_live_snapshot(bundle.summary, live_snapshot)
        else:
            unavailable_checks.append(
                UnavailableCheck(
                    check="dynamic_runtime_probe",
                    category=FindingCategory.RUNTIME_SECURITY,
                    status="NOT ASSESSED",
                    reason="Dynamic execution requires explicit allow_dynamic=True opt-in.",
                )
            )
            limitations.append(
                "Runtime dynamic testing was skipped because allow_dynamic was not enabled."
            )

        # Step 3: Run Security Engines across discovered assets
        # 3a. Protocol & Tool Schemas
        all_findings.extend(
            inspect_protocol_and_schemas(
                scan_id=sid,
                discovery=bundle.summary,
                parsed_configs=bundle.parsed_configs,
                live_snapshot=live_snapshot,
            )
        )
        assessed_checks.append("protocol_schema_inspection")

        # 3b. Tool Permission Analyzer (must run before auth so capability flags are populated)
        perm_findings, perm_graph = analyze_tool_permissions(
            scan_id=sid, discovery=bundle.summary, files=bundle.files
        )
        all_findings.extend(perm_findings)
        assessed_checks.append("tool_permission_analysis")

        # 3c. AI Security Engine
        all_findings.extend(
            run_ai_security_scan(
                scan_id=sid,
                discovery=bundle.summary,
                files=bundle.files,
                approved_tool_hashes=approved_tool_hashes,
            )
        )
        assessed_checks.append("ai_security_analysis")

        # 3d. Static AST + Multi-Lang + Custom YAML rules (if files exist)
        dependencies = []
        data_flows = []
        if bundle.files:
            custom_rules_file = (
                Path(request.custom_rules_path)
                if request.custom_rules_path
                else default_rules_path()
            )
            custom_rules = (
                load_rules_from_yaml(custom_rules_file) if custom_rules_file.exists() else []
            )
            for f in bundle.files:
                if f.language == "python":
                    all_findings.extend(scan_python_ast(sid, f))
                all_findings.extend(scan_multi_language_file(sid, f))
                if custom_rules:
                    all_findings.extend(
                        evaluate_custom_rules(
                            scan_id=sid,
                            rel_path=f.rel_path,
                            language=f.language,
                            content=f.content,
                            rules=custom_rules,
                        )
                    )
            assessed_checks.extend(["static_ast_sast", "custom_yaml_rules"])

            all_findings.extend(
                scan_secrets(
                    scan_id=sid,
                    files=bundle.files,
                    parsed_configs=bundle.parsed_configs,
                )
            )
            assessed_checks.append("secrets_detection")

            all_findings.extend(
                scan_auth_and_authz(
                    scan_id=sid,
                    discovery=bundle.summary,
                    files=bundle.files,
                )
            )
            assessed_checks.append("authentication_authorization")

            priv_findings, data_flows = scan_data_privacy(
                scan_id=sid, discovery=bundle.summary, files=bundle.files
            )
            all_findings.extend(priv_findings)
            assessed_checks.append("data_privacy_analysis")

            dep_findings, dependencies, dep_unavail = scan_supply_chain(
                scan_id=sid,
                files=bundle.files,
                use_network_intel=request.use_network_intel,
            )
            all_findings.extend(dep_findings)
            unavailable_checks.extend(dep_unavail)
            assessed_checks.append("supply_chain_dependencies")

            if scan_root:
                ext_findings, ext_unavail, ext_assessed = run_external_scanners(
                    scan_id=sid,
                    target_path=scan_root,
                    enabled=request.use_external_tools,
                )
                all_findings.extend(ext_findings)
                unavailable_checks.extend(ext_unavail)
                assessed_checks.extend(ext_assessed)

        # Step 4: Tool fingerprints & drift alerts
        observed_hashes = {
            t.tool_name: t.definition_sha256
            for t in bundle.summary.tools
            if t.definition_sha256
        }
        drift_alerts = detect_tool_definition_drift(
            approved_hashes=approved_tool_hashes or {},
            observed_hashes=observed_hashes,
        )

        # Step 5: Normalize, enrich intelligence, attach remediation patches, deduplicate
        repo_base = scan_root if (scan_root and scan_root.is_dir()) else None
        enriched: list[Finding] = []
        for f in all_findings:
            enrich_finding_intelligence(f)
            attach_remediation_guidance(f, repo_root=repo_base)
            enriched.append(f)
        deduped = deduplicate_findings(enriched)

        # Step 6: Deterministic Scoring
        score = compute_scan_score(
            discovery=bundle.summary,
            findings=deduped,
            assessed_checks=assessed_checks,
            unavailable_checks=unavailable_checks,
        )

        compliance_summary = {
            "owasp_llm_categories_hit": sorted(
                {f.owasp for f in deduped if f.owasp and f.owasp.startswith("LLM")}
            ),
            "cwe_categories_hit": sorted({f.cwe for f in deduped if f.cwe}),
            "critical_blockers": score.critical,
        }

        return ScanResult(
            scan_id=sid,
            project_id=request.project_id,
            server_id=request.server_id,
            completed_at=utc_now_iso(),
            status="completed",
            profile=request.profile,
            discovery=bundle.summary,
            findings=deduped,
            score=score,
            dependencies=dependencies,
            data_flows=data_flows,
            permission_graph=perm_graph,
            tool_fingerprints=observed_hashes,
            drift_alerts=drift_alerts,
            compliance_summary=compliance_summary,
            limitations=limitations,
        )
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
