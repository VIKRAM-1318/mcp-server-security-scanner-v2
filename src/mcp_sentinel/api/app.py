"""FastAPI application assembly with security headers, rate limiting, CORS, and web dashboard serving."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from mcp_sentinel.api.routes import router as api_router
from mcp_sentinel.core.config import Settings
from mcp_sentinel.core.persistence import Database


class SlidingWindowRateLimiter:
    """In-memory thread-safe per-IP sliding-window rate limiter."""

    def __init__(self, general_limit: int = 120, auth_limit: int = 20, window_seconds: int = 60) -> None:
        self.general_limit = general_limit
        self.auth_limit = auth_limit
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, is_auth: bool = False) -> tuple[bool, int]:
        limit = self.auth_limit if is_auth else self.general_limit
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= limit:
                return False, 0
            dq.append(now)
            return True, max(0, limit - len(dq))


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings()
    cfg.validate_production_safety()
    db = Database(cfg.resolved_db_path())
    db.ensure_default_org()

    app = FastAPI(
        title="MCP Sentinel — Enterprise MCP Server Security Assessment Platform",
        version="2.0.0",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    app.state.settings = cfg
    app.state.db = db
    limiter = SlidingWindowRateLimiter(
        general_limit=cfg.rate_limit_requests_per_minute,
        auth_limit=cfg.auth_rate_limit_per_minute,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
    )

    @app.middleware("http")
    async def security_and_rate_limit_middleware(request: Request, call_next):
        client_ip = request.client.host if request.client else "unknown"
        path = request.url.path
        is_auth_route = path.startswith("/api/v1/auth/")
        allowed, remaining = limiter.allow(f"{client_ip}:{'auth' if is_auth_route else 'api'}", is_auth=is_auth_route)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Retry later."},
                headers={"Retry-After": "60"},
            )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;"
        )
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response

    app.include_router(api_router)

    # Mount compiled React SPA if present, else serve clean standalone web dashboard
    repo_root = Path(__file__).resolve().parents[3]
    dist_dir = repo_root / "frontend" / "dist"
    static_fallback = repo_root / "frontend" / "public"
    if dist_dir.is_dir() and (dist_dir / "index.html").is_file():
        assets_dir = dist_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str):
            if full_path.startswith("api/"):
                return JSONResponse(status_code=404, content={"detail": "Not found"})
            return FileResponse(dist_dir / "index.html")
    elif static_fallback.is_dir() and (static_fallback / "index.html").is_file():
        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_fallback_ui(full_path: str):
            if full_path.startswith("api/"):
                return JSONResponse(status_code=404, content={"detail": "Not found"})
            return FileResponse(static_fallback / "index.html")

    return app


app = create_app()
