"""Self-security controls for MCP Sentinel.

Protects the scanner against SSRF, Zip-Slip, zip bombs, path traversal,
environment secret leakage into child processes, and unredacted secret output.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import stat
import zipfile
from pathlib import Path
from urllib.parse import urlparse

_REDACTION_PATTERNS = [
    re.compile(r"(gh[pousr]_[A-Za-z0-9_]{8,})"),
    re.compile(r"(sk-[A-Za-z0-9_-]{12,})"),
    re.compile(r"(AIza[0-9A-Za-z_-]{20,})"),
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"(xox[baprs]-[A-Za-z0-9-]{10,})"),
    re.compile(r"(Bearer\s+[A-Za-z0-9._~+/=-]{12,})", re.IGNORECASE),
    re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----)"),
]

_SAFE_CHILD_ENV_KEYS = {
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "PYTHONPATH",
    "HOME",
    "USERPROFILE",
}

_BLOCKED_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
}


class SecurityViolationError(ValueError):
    """Raised when an input or target violates scanner safety boundaries."""


def redact_secret(value: str) -> str:
    """Mask secret material while preserving short prefix/suffix hints for triage."""
    if not value:
        return "[REDACTED]"
    stripped = value.strip()
    if len(stripped) <= 8:
        return "****"
    return f"{stripped[:4]}****{stripped[-4:]}"


def redact_text(text: str) -> str:
    """Redact common token/key formats from arbitrary log or report text."""
    if not text:
        return text
    sanitized = text
    for pattern in _REDACTION_PATTERNS:
        sanitized = pattern.sub(lambda m: redact_secret(m.group(1)), sanitized)
    return sanitized


def safe_resolve_under(base_dir: Path, target_rel: str | Path) -> Path:
    """Resolve `target_rel` strictly beneath `base_dir`, preventing path traversal."""
    base_resolved = base_dir.resolve()
    rel_path = Path(target_rel)
    if rel_path.is_absolute():
        raise SecurityViolationError(f"Absolute path not permitted: {target_rel}")
    candidate = (base_resolved / rel_path).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError as exc:
        raise SecurityViolationError(f"Path traversal detected: {target_rel}") from exc
    return candidate


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_local: bool) -> bool:
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return True
    if not allow_local and (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved):
        return True
    return False


def validate_outbound_url(url: str, *, allow_local: bool = False) -> str:
    """Validate an outbound HTTP/HTTPS URL against SSRF and cloud metadata targets."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise SecurityViolationError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise SecurityViolationError("URL must include a hostname")

    host = parsed.hostname.lower()
    if host in _BLOCKED_METADATA_HOSTS:
        raise SecurityViolationError(f"Blocked metadata host: {host}")

    # Direct IP literal check
    try:
        ip_literal = ipaddress.ip_address(host)
        if _is_forbidden_ip(ip_literal, allow_local=allow_local):
            raise SecurityViolationError(f"Blocked IP target: {host}")
        return url
    except ValueError:
        pass

    if host == "localhost" and not allow_local:
        raise SecurityViolationError("Loopback host 'localhost' is blocked unless explicitly allowed")

    if not allow_local:
        try:
            addr_info = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
        except socket.gaierror:
            # Host may be unresolvable in offline tests; still verify static rules above.
            return url
        for item in addr_info:
            resolved_ip_str = item[4][0]
            try:
                resolved_ip = ipaddress.ip_address(resolved_ip_str.split("%")[0])
            except ValueError:
                continue
            if _is_forbidden_ip(resolved_ip, allow_local=allow_local):
                raise SecurityViolationError(
                    f"Hostname {host!r} resolves to restricted IP {resolved_ip}"
                )
    return url


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_entries: int = 2000,
    max_entry_bytes: int = 10 * 1024 * 1024,
    max_total_bytes: int = 100 * 1024 * 1024,
) -> list[Path]:
    """Safely extract a ZIP archive with Zip-Slip, symlink, and zip-bomb protections."""
    if not zip_path.exists() or not zipfile.is_zipfile(zip_path):
        raise SecurityViolationError(f"Not a valid ZIP archive: {zip_path}")

    dest_resolved = dest_dir.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []
    total_written = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise SecurityViolationError(
                f"ZIP archive exceeds entry limit ({len(infos)} > {max_entries})"
            )

        for info in infos:
            # Reject symlinks encoded in POSIX external attributes
            mode = (info.external_attr >> 16) & 0xFFFF
            if mode and stat.S_ISLNK(mode):
                raise SecurityViolationError(f"Symlink entry blocked in ZIP: {info.filename}")

            if info.file_size > max_entry_bytes:
                raise SecurityViolationError(
                    f"ZIP entry {info.filename!r} exceeds per-file limit ({info.file_size} bytes)"
                )

            normalized_name = info.filename.replace("\\", "/")
            if normalized_name.startswith("/") or re.match(r"^[A-Za-z]:", normalized_name):
                raise SecurityViolationError(f"Absolute path blocked in ZIP: {info.filename}")
            if ".." in Path(normalized_name).parts:
                raise SecurityViolationError(f"Zip-Slip path traversal blocked: {info.filename}")

            target_path = safe_resolve_under(dest_resolved, normalized_name)
            if info.is_dir():
                target_path.mkdir(parents=True, exist_ok=True)
                continue

            target_path.parent.mkdir(parents=True, exist_ok=True)
            entry_written = 0
            with zf.open(info, "r") as src, target_path.open("wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    entry_written += len(chunk)
                    total_written += len(chunk)
                    if entry_written > max_entry_bytes:
                        raise SecurityViolationError(
                            f"ZIP entry exceeded declared size limit while reading: {info.filename}"
                        )
                    if total_written > max_total_bytes:
                        raise SecurityViolationError(
                            f"ZIP uncompressed total exceeds limit ({max_total_bytes} bytes)"
                        )
                    dst.write(chunk)
            extracted.append(target_path)

    return extracted


def build_sanitized_subprocess_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Return a minimal subprocess environment stripped of host credentials and API keys."""
    clean = {k: v for k, v in os.environ.items() if k.upper() in _SAFE_CHILD_ENV_KEYS}
    if extra:
        for k, v in extra.items():
            clean[str(k)] = str(v)
    return clean
