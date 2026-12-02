"""REST API routes for MCP Sentinel: auth, projects, servers, scans, findings, reports, GitHub, monitoring, admin."""

from __future__ import annotations

import os
import secrets
import tempfile
from pathlib import Path
from typing import Any

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)
from pydantic import BaseModel, Field

from mcp_sentinel.api.auth import (
    create_access_token,
    get_current_user,
    get_db,
    get_settings,
    hash_password,
    require_roles,
    verify_password,
)
from mcp_sentinel.core.config import Settings
from mcp_sentinel.core.models import ScanRequest, ScanResult, utc_now_iso
from mcp_sentinel.core.persistence import Database
from mcp_sentinel.core.rules_loader import default_rules_path, load_rules_from_yaml
from mcp_sentinel.core.security import SecurityViolationError, validate_outbound_url
from mcp_sentinel.intelligence.dedup import diff_scan_findings
from mcp_sentinel.monitoring.github import format_pr_security_comment, verify_github_webhook_signature
from mcp_sentinel.monitoring.scheduler import run_assessment
from mcp_sentinel.remediation.engine import verify_finding_remediated
from mcp_sentinel.reporting import (
    export_csv,
    export_html,
    export_json,
    export_pdf_bytes,
    export_sarif,
)
from mcp_sentinel.scanners.supply_chain import generate_cyclonedx_sbom

router = APIRouter(prefix="/api/v1")


# --- Request DTOs ---


class RegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=128)
    organization_name: str | None = None


class LoginRequest(BaseModel):
    email: str
    password: str


class CreateProjectRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str | None = None
    repo_url: str | None = None


class RegisterServerRequest(BaseModel):
    project_id: str
    name: str = Field(min_length=2, max_length=120)
    source_type: str = Field(pattern="^(local|github|endpoint|mcp_config|stdio)$")
    target_locator: str = Field(min_length=1, max_length=1024)
    transport: str = "auto"
    monitoring_enabled: bool = False
    schedule_cron: str | None = None


class CreateApiKeyRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    scopes: list[str] = Field(default_factory=lambda: ["scan:read", "scan:write"])


class ExceptionRequest(BaseModel):
    decision: str = Field(pattern="^(false_positive|accepted_risk)$")
    reason: str = Field(min_length=5, max_length=1000)
    expires_at: str | None = None


class RetestRequest(BaseModel):
    target_path: str


class CreateUserByAdminRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=128)
    role: str = Field(pattern="^(admin|analyst|viewer)$")


# --- Helpers ---


def _execute_scan_job(
    *,
    db: Database,
    settings: Settings,
    org_id: str,
    user_id: str,
    scan_id: str,
    req: ScanRequest,
    approved_hashes: dict[str, str] | None,
) -> None:
    try:
        result = run_assessment(
            req,
            settings=settings,
            approved_tool_hashes=approved_hashes,
            scan_id=scan_id,
        )
        db.save_scan_result(org_id=org_id, result=result, triggered_by=user_id)
        for alert in result.drift_alerts:
            db.add_alert(
                org_id=org_id,
                server_id=req.server_id,
                scan_id=result.scan_id,
                alert_type=str(alert["alert_type"]),
                severity=str(alert["severity"]),
                message=str(alert["message"]),
            )
    except Exception as exc:
        db.write_audit_log(
            org_id=org_id,
            user_id=user_id,
            action="scan.failed",
            resource_type="scan",
            resource_id=scan_id,
            details={"error": str(exc)},
        )


# --- Health & Auth ---


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "mcp-sentinel", "version": "2.0.0"}


@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(
    body: RegisterRequest,
    db: Database = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    if db.get_user_by_email(body.email):
        raise HTTPException(status_code=409, detail="Email already registered")

    is_first = db.count_users() == 0
    if is_first:
        org_id = db.ensure_default_org(body.organization_name or "Default Organization")
    else:
        org_id = db.create_organization(
            body.organization_name or f"{body.email.split('@')[0]}-workspace"
        )
    role = "admin"
    user = db.create_user(
        org_id=org_id,
        email=body.email,
        full_name=body.full_name,
        password_hash=hash_password(body.password),
        role=role,
    )
    db.write_audit_log(
        org_id=org_id,
        user_id=user["user_id"],
        action="auth.register",
        resource_type="user",
        resource_id=user["user_id"],
        details={"role": role},
    )
    token = create_access_token(
        user_id=user["user_id"],
        org_id=org_id,
        role=role,
        email=user["email"],
        secret_key=settings.secret_key,
        ttl_seconds=settings.token_ttl_seconds,
    )
    return {"access_token": token, "token_type": "bearer", "user": user}


@router.post("/auth/login")
def login(
    body: LoginRequest,
    db: Database = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    record = db.get_user_by_email(body.email)
    if not record or not verify_password(body.password, record["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if not record["is_active"]:
        raise HTTPException(status_code=403, detail="User account disabled")

    token = create_access_token(
        user_id=record["user_id"],
        org_id=record["org_id"],
        role=record["role"],
        email=record["email"],
        secret_key=settings.secret_key,
        ttl_seconds=settings.token_ttl_seconds,
    )
    db.write_audit_log(
        org_id=record["org_id"],
        user_id=record["user_id"],
        action="auth.login",
        resource_type="user",
        resource_id=record["user_id"],
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "user_id": record["user_id"],
            "org_id": record["org_id"],
            "email": record["email"],
            "full_name": record["full_name"],
            "role": record["role"],
        },
    }


@router.get("/auth/me")
def me(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return user


# --- API Keys & Enterprise Admin ---


@router.post("/api-keys", status_code=status.HTTP_201_CREATED)
def create_api_key(
    body: CreateApiKeyRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    raw_token = f"mcps_{secrets.token_urlsafe(32)}"
    meta = db.create_api_key(
        org_id=user["org_id"],
        user_id=user["user_id"],
        name=body.name,
        raw_token=raw_token,
        scopes=body.scopes,
    )
    db.write_audit_log(
        org_id=user["org_id"],
        user_id=user["user_id"],
        action="api_key.create",
        resource_type="api_key",
        resource_id=meta["key_id"],
    )
    return {**meta, "api_key": raw_token}


@router.get("/admin/users")
def admin_list_users(
    user: dict[str, Any] = Depends(require_roles("admin")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    return {"users": db.list_users(user["org_id"])}


@router.post("/admin/users", status_code=status.HTTP_201_CREATED)
def admin_create_user(
    body: CreateUserByAdminRequest,
    user: dict[str, Any] = Depends(require_roles("admin")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    if db.get_user_by_email(body.email):
        raise HTTPException(status_code=409, detail="Email already exists")
    created = db.create_user(
        org_id=user["org_id"],
        email=body.email,
        full_name=body.full_name,
        password_hash=hash_password(body.password),
        role=body.role,
    )
    db.write_audit_log(
        org_id=user["org_id"],
        user_id=user["user_id"],
        action="admin.user_create",
        resource_type="user",
        resource_id=created["user_id"],
        details={"role": body.role},
    )
    return created


@router.get("/admin/audit-logs")
def admin_audit_logs(
    user: dict[str, Any] = Depends(require_roles("admin")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    return {"audit_logs": db.list_audit_logs(user["org_id"])}


# --- Projects & MCP Servers ---


@router.post("/projects", status_code=status.HTTP_201_CREATED)
def create_project(
    body: CreateProjectRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    if body.repo_url:
        try:
            validate_outbound_url(body.repo_url, allow_local=False)
        except SecurityViolationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    proj = db.create_project(
        org_id=user["org_id"],
        name=body.name,
        description=body.description,
        repo_url=body.repo_url,
        created_by=user["user_id"],
    )
    db.write_audit_log(
        org_id=user["org_id"],
        user_id=user["user_id"],
        action="project.create",
        resource_type="project",
        resource_id=proj["project_id"],
    )
    return proj


@router.get("/projects")
def list_projects(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    return {"projects": db.list_projects(user["org_id"])}


@router.post("/servers", status_code=status.HTTP_201_CREATED)
def register_server(
    body: RegisterServerRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    if not db.get_project(user["org_id"], body.project_id):
        raise HTTPException(status_code=404, detail="Project not found")
    if body.source_type in {"github", "endpoint"}:
        try:
            validate_outbound_url(body.target_locator, allow_local=False)
        except SecurityViolationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    srv = db.register_server(
        org_id=user["org_id"],
        project_id=body.project_id,
        name=body.name,
        source_type=body.source_type,
        target_locator=body.target_locator,
        transport=body.transport,
        monitoring_enabled=body.monitoring_enabled,
        schedule_cron=body.schedule_cron,
    )
    return srv


@router.get("/servers")
def list_servers(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    return {"servers": db.list_servers(user["org_id"])}


@router.post("/servers/{server_id}/approve-baseline")
def approve_tool_baseline(
    server_id: str,
    scan_id: str,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    srv = db.get_server(user["org_id"], server_id)
    if not srv:
        raise HTTPException(status_code=404, detail="Server not found")
    scan = db.get_scan(user["org_id"], scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    db.update_approved_tool_hashes(user["org_id"], server_id, scan.tool_fingerprints)
    db.write_audit_log(
        org_id=user["org_id"],
        user_id=user["user_id"],
        action="server.approve_tool_hashes",
        resource_type="server",
        resource_id=server_id,
        details={"scan_id": scan_id, "tools": len(scan.tool_fingerprints)},
    )
    return {"server_id": server_id, "approved_tools": len(scan.tool_fingerprints)}


# --- Scans & Findings ---


@router.post("/scans", status_code=status.HTTP_201_CREATED)
def submit_scan(
    body: ScanRequest,
    background_tasks: BackgroundTasks,
    async_mode: bool = False,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: Database = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    if body.target_type in {"github", "endpoint"} or body.target.startswith(("http://", "https://")):
        try:
            validate_outbound_url(body.target, allow_local=body.allow_local_targets)
        except SecurityViolationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    approved_hashes: dict[str, str] | None = None
    if body.server_id:
        srv = db.get_server(user["org_id"], body.server_id)
        if not srv:
            raise HTTPException(status_code=404, detail="Server not found in organization")
        approved_hashes = srv.get("approved_tool_hashes") or {}

    if async_mode:
        queued = ScanResult(
            project_id=body.project_id,
            server_id=body.server_id,
            status="queued",
            profile=body.profile,
            discovery={
                "target_type": body.target_type,
                "target_path": body.target,
                "source_accessible": False,
            },
            score={"letter_grade": "INSUFFICIENT EVIDENCE", "verdict": "QUEUED"},
        )
        db.save_scan_result(org_id=user["org_id"], result=queued, triggered_by=user["user_id"])
        background_tasks.add_task(
            _execute_scan_job,
            db=db,
            settings=settings,
            org_id=user["org_id"],
            user_id=user["user_id"],
            scan_id=queued.scan_id,
            req=body,
            approved_hashes=approved_hashes,
        )
        return {"scan_id": queued.scan_id, "status": "queued"}

    try:
        result = run_assessment(
            body, settings=settings, approved_tool_hashes=approved_hashes
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SecurityViolationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db.save_scan_result(org_id=user["org_id"], result=result, triggered_by=user["user_id"])
    for alert in result.drift_alerts:
        db.add_alert(
            org_id=user["org_id"],
            server_id=body.server_id,
            scan_id=result.scan_id,
            alert_type=str(alert["alert_type"]),
            severity=str(alert["severity"]),
            message=str(alert["message"]),
        )
    db.write_audit_log(
        org_id=user["org_id"],
        user_id=user["user_id"],
        action="scan.completed",
        resource_type="scan",
        resource_id=result.scan_id,
        details={"verdict": result.score.verdict, "findings": len(result.findings)},
    )
    return result.model_dump()


@router.post("/scans/upload-zip", status_code=status.HTTP_201_CREATED)
async def upload_zip_scan(
    file: UploadFile = File(...),
    project_id: str | None = Form(default=None),
    profile: str = Form(default="standard"),
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: Database = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    raw_bytes = await file.read()
    if len(raw_bytes) > settings.max_zip_uncompressed_bytes:
        raise HTTPException(status_code=413, detail="Uploaded archive exceeds size limit")

    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
        tmp.write(raw_bytes)
        tmp_path = Path(tmp.name)

    try:
        req = ScanRequest(
            target=str(tmp_path),
            target_type="zip",
            project_id=project_id,
            profile=profile,
        )
        result = run_assessment(req, settings=settings)
    except SecurityViolationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        tmp_path.unlink(missing_ok=True)

    db.save_scan_result(org_id=user["org_id"], result=result, triggered_by=user["user_id"])
    return result.model_dump()


@router.get("/scans")
def list_scans(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    return {"scans": db.list_scans(user["org_id"])}


@router.get("/scans/compare")
def compare_scans(
    baseline_id: str,
    current_id: str,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    base = db.get_scan(user["org_id"], baseline_id)
    cur = db.get_scan(user["org_id"], current_id)
    if not base or not cur:
        raise HTTPException(status_code=404, detail="Baseline or current scan not found")
    diff = diff_scan_findings(base.findings, cur.findings)
    return {
        "baseline_scan_id": baseline_id,
        "current_scan_id": current_id,
        "baseline_score": base.score.overall_score,
        "current_score": cur.score.overall_score,
        "new_findings": [f.model_dump() for f in diff["new"]],
        "fixed_findings": [f.model_dump() for f in diff["fixed"]],
        "persistent_count": len(diff["persistent"]),
    }


@router.get("/scans/{scan_id}")
def get_scan(
    scan_id: str,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    scan = db.get_scan(user["org_id"], scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan.model_dump()


@router.get("/scans/{scan_id}/sbom")
def get_scan_sbom(
    scan_id: str,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    scan = db.get_scan(user["org_id"], scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return generate_cyclonedx_sbom(scan.dependencies, scan.discovery.target_path)


@router.get("/scans/{scan_id}/report")
def download_report(
    scan_id: str,
    fmt: str = "json",
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Response:
    scan = db.get_scan(user["org_id"], scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        return Response(content=export_json(scan), media_type="application/json")
    if fmt_lower == "sarif":
        return Response(
            content=export_sarif(scan),
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="{scan_id}.sarif.json"'},
        )
    if fmt_lower == "html":
        return Response(content=export_html(scan), media_type="text/html; charset=utf-8")
    if fmt_lower == "csv":
        return Response(
            content=export_csv(scan),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{scan_id}.csv"'},
        )
    if fmt_lower == "pdf":
        pdf_data = export_pdf_bytes(scan)
        return Response(
            content=pdf_data,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{scan_id}.pdf"'},
        )
    raise HTTPException(status_code=400, detail="Unsupported report format (use json|sarif|html|csv|pdf)")


@router.get("/findings/{finding_id}")
def get_finding(
    finding_id: str,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    finding = db.get_finding(user["org_id"], finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding.model_dump()


@router.post("/findings/{finding_id}/exception")
def record_finding_exception(
    finding_id: str,
    body: ExceptionRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    finding = db.get_finding(user["org_id"], finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    exc_rec = db.save_exception(
        org_id=user["org_id"],
        fingerprint=finding.fingerprint or finding.finding_id,
        decision=body.decision,
        reason=body.reason,
        created_by=user["user_id"],
        expires_at=body.expires_at,
    )
    db.write_audit_log(
        org_id=user["org_id"],
        user_id=user["user_id"],
        action=f"finding.{body.decision}",
        resource_type="finding",
        resource_id=finding_id,
        details={"reason": body.reason},
    )
    return exc_rec


@router.post("/findings/{finding_id}/retest")
def retest_finding(
    finding_id: str,
    body: RetestRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    finding = db.get_finding(user["org_id"], finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    target = Path(body.target_path)
    if not target.exists():
        raise HTTPException(status_code=404, detail="Retest target path not found")
    fixed, message = verify_finding_remediated(finding=finding, target_path=target)
    db.write_audit_log(
        org_id=user["org_id"],
        user_id=user["user_id"],
        action="finding.retest",
        resource_type="finding",
        resource_id=finding_id,
        details={"fixed": fixed, "message": message},
    )
    return {"finding_id": finding_id, "fixed": fixed, "message": message, "status": finding.verification_status.value}


# --- Rules, Alerts & GitHub Webhooks ---


@router.get("/rules")
def list_rules(_: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    rules_file = default_rules_path()
    rules = load_rules_from_yaml(rules_file) if rules_file.exists() else []
    return {
        "rules": [
            {
                "id": r.rule_id,
                "title": r.title,
                "severity": r.severity.value,
                "category": r.category.value,
                "languages": list(r.languages),
                "cwe": r.cwe,
            }
            for r in rules
        ]
    }


@router.get("/alerts")
def list_alerts(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    return {"alerts": db.list_alerts(user["org_id"])}


@router.get("/scans/{scan_id}/pr-comment")
def get_pr_comment_preview(
    scan_id: str,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, str]:
    scan = db.get_scan(user["org_id"], scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"markdown": format_pr_security_comment(scan)}


@router.post("/webhooks/github")
async def github_webhook(
    request: Request,
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    raw_body = await request.body()
    webhook_secret = os.environ.get("MCP_SENTINEL_GITHUB_WEBHOOK_SECRET", "")
    sig = request.headers.get("X-Hub-Signature-256")
    if not verify_github_webhook_signature(
        payload_body=raw_body, signature_header=sig, webhook_secret=webhook_secret
    ):
        raise HTTPException(status_code=401, detail="Invalid or missing GitHub webhook signature")

    event = request.headers.get("X-GitHub-Event", "ping")
    org_id = db.ensure_default_org()
    db.write_audit_log(
        org_id=org_id,
        user_id=None,
        action="github.webhook_received",
        resource_type="webhook",
        details={"event": event, "received_at": utc_now_iso()},
    )
    return {"accepted": True, "event": event}
