"""Runtime configuration and security resource bounds for MCP Sentinel."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from pydantic import BaseModel, Field

_EPHEMERAL_DEV_SECRET: str | None = None


def _default_secret() -> str:
    global _EPHEMERAL_DEV_SECRET
    env_secret = os.environ.get("MCP_SENTINEL_SECRET_KEY", "").strip()
    if env_secret:
        return env_secret
    if _EPHEMERAL_DEV_SECRET is None:
        _EPHEMERAL_DEV_SECRET = secrets.token_hex(32)
    return _EPHEMERAL_DEV_SECRET


class Settings(BaseModel):
    """Application settings with safe defaults and resource caps."""

    environment: str = Field(
        default_factory=lambda: os.environ.get("MCP_SENTINEL_ENV", "development")
    )
    data_dir: Path = Field(
        default_factory=lambda: Path(
            os.environ.get("MCP_SENTINEL_DATA_DIR", ".mcp_sentinel_data")
        )
    )
    db_path: Path | None = None
    secret_key: str = Field(default_factory=_default_secret)
    token_ttl_seconds: int = 3600 * 12
    cors_origins: list[str] = Field(
        default_factory=lambda: [
            o.strip()
            for o in os.environ.get(
                "MCP_SENTINEL_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:8080"
            ).split(",")
            if o.strip()
        ]
    )
    max_file_bytes: int = 2 * 1024 * 1024
    max_repo_files: int = 2500
    max_zip_entries: int = 2000
    max_zip_uncompressed_bytes: int = 100 * 1024 * 1024
    max_zip_entry_bytes: int = 10 * 1024 * 1024
    max_dynamic_timeout_seconds: float = 8.0
    rate_limit_requests_per_minute: int = 120
    auth_rate_limit_per_minute: int = 20
    enable_anonymous_read: bool = False

    def resolved_db_path(self) -> Path:
        if self.db_path is not None:
            return self.db_path
        return self.data_dir / "mcp_sentinel.db"

    def validate_production_safety(self) -> None:
        if self.environment.lower() == "production" and not os.environ.get(
            "MCP_SENTINEL_SECRET_KEY", ""
        ).strip():
            raise RuntimeError(
                "MCP_SENTINEL_SECRET_KEY must be explicitly set when MCP_SENTINEL_ENV=production"
            )
