"""Authentication, Argon2id password hashing, HMAC bearer tokens, API keys, and RBAC guards."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from mcp_sentinel.core.config import Settings
from mcp_sentinel.core.persistence import Database

_HASHER = PasswordHasher()
_BEARER = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    return _HASHER.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _HASHER.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def create_access_token(
    *,
    user_id: str,
    org_id: str,
    role: str,
    email: str,
    secret_key: str,
    ttl_seconds: int = 43200,
) -> str:
    """Sign a compact HMAC-SHA256 bearer token with explicit expiry and jti."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user_id,
        "org_id": org_id,
        "role": role,
        "email": email,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": secrets.token_hex(8),
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def decode_access_token(token: str, secret_key: str) -> dict[str, Any]:
    """Verify HMAC-SHA256 signature and expiration strictly (rejects 'none' or tampered tokens)."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed token")
    h_b64, p_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(h_b64))
    except Exception as exc:
        raise ValueError("Invalid token header") from exc
    if header.get("alg") != "HS256":
        raise ValueError("Unsupported token algorithm")

    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    expected_sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    provided_sig = _b64url_decode(sig_b64)
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise ValueError("Invalid token signature")

    payload = json.loads(_b64url_decode(p_b64))
    if int(payload.get("exp", 0)) < int(time.time()):
        raise ValueError("Token expired")
    return payload


def get_db(request: Request) -> Database:
    return request.app.state.db


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_current_user(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_BEARER),
    db: Database = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Authenticate caller via Bearer JWT or X-API-Key header."""
    api_key = request.headers.get("X-API-Key")
    if api_key:
        record = db.lookup_api_key(api_key.strip())
        if not record:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked API key",
            )
        return {
            "user_id": record["user_id"],
            "org_id": record["org_id"],
            "role": record["role"],
            "email": record["email"],
            "full_name": record["full_name"],
            "auth_type": "api_key",
        }

    if creds is None or not creds.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_access_token(creds.credentials, settings.secret_key)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = db.get_user_by_id(str(payload["sub"]))
    if not user or not user.get("is_active"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account inactive or missing",
        )
    return {**user, "auth_type": "bearer"}


def require_roles(*allowed_roles: str):
    """Dependency enforcing role-based access control."""

    def _checker(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        if user.get("role") not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires role in {list(allowed_roles)}",
            )
        return user

    return _checker
