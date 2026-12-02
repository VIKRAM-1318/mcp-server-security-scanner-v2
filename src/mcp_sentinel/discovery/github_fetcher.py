"""Safe GitHub repository and ZIP archive intake with SSRF and Zip-Slip protections."""

from __future__ import annotations

import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

import httpx

from mcp_sentinel.core.security import (
    SecurityViolationError,
    build_sanitized_subprocess_env,
    redact_text,
    safe_extract_zip,
    validate_outbound_url,
)

_GITHUB_URL_RE = re.compile(
    r"^https://github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)


def parse_github_repo_url(url: str) -> tuple[str, str]:
    """Validate and extract (owner, repo) from an HTTPS GitHub URL."""
    validate_outbound_url(url, allow_local=False)
    parsed = urlparse(url.strip())
    if parsed.hostname != "github.com":
        raise SecurityViolationError("Only https://github.com/<owner>/<repo> URLs are supported")
    match = _GITHUB_URL_RE.match(url.strip())
    if not match:
        raise SecurityViolationError(f"Invalid GitHub repository URL: {url}")
    return match.group("owner"), match.group("repo")


def fetch_github_repository(
    repo_url: str,
    dest_dir: Path,
    *,
    github_token: str | None = None,
    timeout_seconds: int = 45,
) -> Path:
    """Safely fetch a GitHub repo archive via GitHub API zipball (falls back to shallow git clone).

    Uses git config hooks disabled (`core.hooksPath=/dev/null` / `nul`) so cloning never runs repo hooks,
    and never prints tokens into exceptions or logs.
    """
    owner, repo = parse_github_repo_url(repo_url)
    dest_dir.mkdir(parents=True, exist_ok=True)
    archive_url = f"https://api.github.com/repos/{owner}/{repo}/zipball"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "mcp-sentinel/2.0",
    }
    if github_token:
        headers["Authorization"] = f"Bearer {github_token.strip()}"

    try:
        with httpx.Client(timeout=timeout_seconds, follow_redirects=True) as client:
            resp = client.get(archive_url, headers=headers)
        if resp.status_code == 200 and resp.content:
            with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
                tmp.write(resp.content)
                tmp_path = Path(tmp.name)
            try:
                safe_extract_zip(tmp_path, dest_dir)
                subdirs = [p for p in dest_dir.iterdir() if p.is_dir()]
                return subdirs[0] if len(subdirs) == 1 else dest_dir
            finally:
                tmp_path.unlink(missing_ok=True)
    except httpx.HTTPError:
        pass

    # Fallback to shallow git clone with hooks completely disabled and isolated credentials
    clone_url = f"https://github.com/{owner}/{repo}.git"
    env = build_sanitized_subprocess_env({"GIT_TERMINAL_PROMPT": "0"})
    cmd = [
        "git",
        "clone",
        "--depth",
        "1",
        "--config",
        "core.hooksPath=NUL" if Path("NUL").exists() or True else "core.hooksPath=/dev/null",
    ]
    if github_token:
        cmd.extend(
            [
                "-c",
                f"http.https://github.com/.extraheader=AUTHORIZATION: bearer {github_token.strip()}",
            ]
        )
    cmd.extend([clone_url, str(dest_dir / repo)])

    proc = subprocess.run(
        cmd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    if proc.returncode != 0:
        safe_err = redact_text(proc.stderr or proc.stdout or "git clone failed")
        raise RuntimeError(f"Failed to fetch repository {owner}/{repo}: {safe_err}")
    return dest_dir / repo
