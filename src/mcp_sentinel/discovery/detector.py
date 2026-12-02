"""Module A — Server Discovery: technology stack, multi-server configs, and tool/resource/prompt extraction."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_sentinel.core.models import DiscoverySummary, Severity, ToolPermission

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "target",
    ".next",
    ".mypy_cache",
}

EXTENSION_LANG_MAP: dict[str, str] = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".kt": "kotlin",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".toml": "toml",
    ".sh": "shell",
}

_TS_TOOL_RE = re.compile(
    r"""(?:server|mcp)\.tool\(\s*['"]([A-Za-z0-9_.:-]+)['"]\s*,\s*(?:['"]([^'"]*)['"]|\{)""",
    re.MULTILINE,
)
_TS_RESOURCE_RE = re.compile(
    r"""(?:server|mcp)\.resource\(\s*['"]([A-Za-z0-9_.:-]+)['"]\s*,\s*['"]([^'"]+)['"]""",
    re.MULTILINE,
)
_TS_PROMPT_RE = re.compile(
    r"""(?:server|mcp)\.prompt\(\s*['"]([A-Za-z0-9_.:-]+)['"]""",
    re.MULTILINE,
)


@dataclass
class DiscoveredFile:
    abs_path: Path
    rel_path: str
    language: str
    content: str


@dataclass
class DiscoveryBundle:
    summary: DiscoverySummary
    files: list[DiscoveredFile] = field(default_factory=list)
    parsed_configs: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    mcp_tool_hashes: dict[str, str] = field(default_factory=dict)


def tool_definition_sha256(tool_payload: dict[str, Any]) -> str:
    """Compute canonical cryptographic hash of a tool's name, description, and schema."""
    canonical = json.dumps(
        {
            "name": tool_payload.get("name", ""),
            "description": tool_payload.get("description", ""),
            "inputSchema": tool_payload.get("inputSchema") or {},
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _detect_frameworks(path: str, content: str, current: set[str]) -> None:
    lower = content.lower()
    if "fastmcp" in lower or "mcp.server" in lower:
        current.add("mcp-python-sdk")
    if "@modelcontextprotocol/sdk" in lower:
        current.add("mcp-typescript-sdk")
    if "fastapi" in lower:
        current.add("fastapi")
    if "express" in lower and ("require(" in lower or "from 'express'" in lower or 'from "express"' in lower):
        current.add("express")
    if path.lower().endswith("dockerfile"):
        current.add("docker")


def _extract_python_mcp_artifacts(
    rel_path: str, content: str
) -> tuple[list[ToolPermission], list[dict[str, Any]], list[dict[str, Any]], set[str]]:
    tools: list[ToolPermission] = []
    resources: list[dict[str, Any]] = []
    prompts: list[dict[str, Any]] = []
    transports: set[str] = set()

    lower = content.lower()
    if "stdio_server" in lower or "transport=\"stdio\"" in lower or "transport='stdio'" in lower or ".run()" in lower:
        if "fastmcp" in lower or "mcp.server" in lower:
            transports.add("stdio")
    if "streamable_http" in lower or "streamablehttp" in lower or "/mcp" in lower:
        transports.add("streamable-http")
    if "sse" in lower and ("mcp" in lower or "fastmcp" in lower):
        transports.add("sse")

    try:
        tree = ast.parse(content)
    except SyntaxError:
        return tools, resources, prompts, transports

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        docstring = ast.get_docstring(node) or ""
        arg_names = [a.arg for a in node.args.args if a.arg not in {"self", "ctx", "context"}]
        schema = {
            "type": "object",
            "properties": {arg: {"type": "string"} for arg in arg_names},
            "required": arg_names,
        }
        for dec in node.decorator_list:
            dec_name = ""
            dec_arg0: str | None = None
            if isinstance(dec, ast.Attribute):
                dec_name = dec.attr
            elif isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                dec_name = dec.func.attr
                if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                    dec_arg0 = dec.args[0].value
            elif isinstance(dec, ast.Call) and isinstance(dec.func, ast.Name):
                dec_name = dec.func.id

            if dec_name in {"tool", "call_tool"}:
                tool_name = dec_arg0 or node.name
                digest = tool_definition_sha256(
                    {"name": tool_name, "description": docstring, "inputSchema": schema}
                )
                tools.append(
                    ToolPermission(
                        tool_name=tool_name,
                        description=docstring,
                        source_file=rel_path,
                        line_number=node.lineno,
                        risk_level=Severity.INFO,
                        definition_sha256=digest,
                        input_schema=schema,
                    )
                )
            elif dec_name == "resource":
                resources.append(
                    {
                        "name": node.name,
                        "uri": dec_arg0 or f"resource://{node.name}",
                        "description": docstring,
                        "source_file": rel_path,
                        "line_number": node.lineno,
                    }
                )
            elif dec_name == "prompt":
                prompts.append(
                    {
                        "name": dec_arg0 or node.name,
                        "description": docstring,
                        "arguments": arg_names,
                        "source_file": rel_path,
                        "line_number": node.lineno,
                    }
                )
    return tools, resources, prompts, transports


def _extract_ts_mcp_artifacts(
    rel_path: str, content: str
) -> tuple[list[ToolPermission], list[dict[str, Any]], list[dict[str, Any]], set[str]]:
    tools: list[ToolPermission] = []
    resources: list[dict[str, Any]] = []
    prompts: list[dict[str, Any]] = []
    transports: set[str] = set()

    lower = content.lower()
    if "stdioservertransport" in lower:
        transports.add("stdio")
    if "streamablehttpservertransport" in lower:
        transports.add("streamable-http")
    if "sseservertransport" in lower:
        transports.add("sse")

    for match in _TS_TOOL_RE.finditer(content):
        line_no = content[: match.start()].count("\n") + 1
        t_name = match.group(1)
        desc = match.group(2) or ""
        tools.append(
            ToolPermission(
                tool_name=t_name,
                description=desc,
                source_file=rel_path,
                line_number=line_no,
                definition_sha256=tool_definition_sha256({"name": t_name, "description": desc}),
            )
        )
    for match in _TS_RESOURCE_RE.finditer(content):
        line_no = content[: match.start()].count("\n") + 1
        resources.append(
            {
                "name": match.group(1),
                "uri": match.group(2),
                "source_file": rel_path,
                "line_number": line_no,
            }
        )
    for match in _TS_PROMPT_RE.finditer(content):
        line_no = content[: match.start()].count("\n") + 1
        prompts.append(
            {
                "name": match.group(1),
                "source_file": rel_path,
                "line_number": line_no,
            }
        )
    return tools, resources, prompts, transports


def _inspect_json_mcp_config(
    rel_path: str,
    payload: dict[str, Any],
    summary_tools: list[ToolPermission],
    servers_detected: list[dict[str, Any]],
    transports: set[str],
) -> bool:
    matched = False
    # Format 1: Showcase / standard single server manifest { "server": {...}, "tools": [...] }
    if isinstance(payload.get("server"), dict) or isinstance(payload.get("tools"), list):
        matched = True
        srv = payload.get("server") or {}
        if isinstance(srv, dict) and srv:
            transport = str(srv.get("transport", "unknown")).lower()
            if transport:
                transports.add(transport)
            servers_detected.append(
                {
                    "name": srv.get("name", Path(rel_path).stem),
                    "transport": transport,
                    "source_file": rel_path,
                    "auth": srv.get("auth"),
                    "url": srv.get("url"),
                }
            )
        for tool in payload.get("tools") or []:
            if not isinstance(tool, dict) or not tool.get("name"):
                continue
            digest = tool_definition_sha256(tool)
            summary_tools.append(
                ToolPermission(
                    tool_name=str(tool["name"]),
                    description=str(tool.get("description", "")),
                    source_file=rel_path,
                    definition_sha256=digest,
                    input_schema=tool.get("inputSchema")
                    if isinstance(tool.get("inputSchema"), dict)
                    else None,
                )
            )

    # Format 2: Claude Desktop / Cursor / VSCode mcpServers config { "mcpServers": { "name": {...} } }
    mcp_servers = payload.get("mcpServers") or payload.get("servers")
    if isinstance(mcp_servers, dict):
        matched = True
        for name, cfg in mcp_servers.items():
            if not isinstance(cfg, dict):
                continue
            transport = str(
                cfg.get("transport") or ("streamable-http" if cfg.get("url") else "stdio")
            ).lower()
            transports.add(transport)
            servers_detected.append(
                {
                    "name": name,
                    "transport": transport,
                    "command": cfg.get("command"),
                    "url": cfg.get("url"),
                    "source_file": rel_path,
                    "env_keys": list((cfg.get("env") or {}).keys())
                    if isinstance(cfg.get("env"), dict)
                    else [],
                }
            )
    return matched


def discover_target(
    target_path: Path,
    *,
    max_files: int = 2500,
    max_file_bytes: int = 2 * 1024 * 1024,
) -> DiscoveryBundle:
    """Inspect a local directory or single MCP config file without executing target code."""
    resolved = target_path.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target_path}")

    languages: set[str] = set()
    frameworks: set[str] = set()
    transports: set[str] = set()
    server_configs: list[str] = []
    servers_detected: list[dict[str, Any]] = []
    tools: list[ToolPermission] = []
    resources: list[dict[str, Any]] = []
    prompts: list[dict[str, Any]] = []
    files: list[DiscoveredFile] = []
    parsed_configs: list[tuple[str, dict[str, Any]]] = []

    if resolved.is_file():
        candidate_paths = [(resolved, resolved.name)]
        base_dir = resolved.parent
        target_type = "mcp_config" if resolved.suffix.lower() == ".json" else "local_file"
    else:
        base_dir = resolved
        target_type = "local"
        candidate_paths = []
        for root, dirs, filenames in os.walk(resolved):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                full = Path(root) / fname
                rel = full.relative_to(base_dir).as_posix()
                candidate_paths.append((full, rel))
                if len(candidate_paths) >= max_files:
                    break
            if len(candidate_paths) >= max_files:
                break

    for full, rel in candidate_paths:
        try:
            size = full.stat().st_size
        except OSError:
            continue
        if size > max_file_bytes:
            continue
        try:
            raw_bytes = full.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw_bytes[:4096]:
            continue
        content = raw_bytes.decode("utf-8", errors="replace")

        name_lower = full.name.lower()
        if name_lower == "dockerfile" or name_lower.startswith("dockerfile."):
            lang = "dockerfile"
        else:
            lang = EXTENSION_LANG_MAP.get(full.suffix.lower(), "text")

        if lang not in {"text", "json", "yaml", "toml"}:
            languages.add(lang)
        _detect_frameworks(rel, content, frameworks)

        files.append(DiscoveredFile(abs_path=full, rel_path=rel, language=lang, content=content))

        if lang == "python":
            py_tools, py_res, py_prompts, py_transports = _extract_python_mcp_artifacts(rel, content)
            tools.extend(py_tools)
            resources.extend(py_res)
            prompts.extend(py_prompts)
            transports.update(py_transports)
            if (py_tools or py_res or py_prompts) and not any(
                s.get("source_file") == rel for s in servers_detected
            ):
                servers_detected.append(
                    {
                        "name": Path(rel).stem,
                        "transport": ",".join(sorted(py_transports)) or "unknown",
                        "source_file": rel,
                    }
                )
        elif lang in {"typescript", "javascript"}:
            ts_tools, ts_res, ts_prompts, ts_transports = _extract_ts_mcp_artifacts(rel, content)
            tools.extend(ts_tools)
            resources.extend(ts_res)
            prompts.extend(ts_prompts)
            transports.update(ts_transports)
            if (ts_tools or ts_res or ts_prompts) and not any(
                s.get("source_file") == rel for s in servers_detected
            ):
                servers_detected.append(
                    {
                        "name": Path(rel).stem,
                        "transport": ",".join(sorted(ts_transports)) or "unknown",
                        "source_file": rel,
                    }
                )
        elif lang == "json":
            try:
                payload = json.loads(content)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict) and _inspect_json_mcp_config(
                rel, payload, tools, servers_detected, transports
            ):
                server_configs.append(rel)
                parsed_configs.append((rel, payload))

    tool_hashes = {
        t.tool_name: t.definition_sha256
        for t in tools
        if t.definition_sha256 is not None
    }

    summary = DiscoverySummary(
        target_type=target_type,
        target_path=str(resolved),
        languages=sorted(languages),
        frameworks=sorted(frameworks),
        transports=sorted(transports),
        server_configs=server_configs,
        mcp_servers_detected=servers_detected,
        tools=tools,
        resources=resources,
        prompts=prompts,
        files_scanned=len(files),
        source_accessible=bool(files),
    )
    return DiscoveryBundle(
        summary=summary,
        files=files,
        parsed_configs=parsed_configs,
        mcp_tool_hashes=tool_hashes,
    )
