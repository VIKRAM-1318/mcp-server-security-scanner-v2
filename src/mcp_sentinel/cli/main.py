"""Module Q — MCP Sentinel Command-Line Interface & CI/CD Integration."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Optional

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from mcp_sentinel import __version__
from mcp_sentinel.core.models import ScanRequest, Severity
from mcp_sentinel.core.rules_loader import default_rules_path, load_rules_from_yaml
from mcp_sentinel.mcp_server import SentinelMCPServer
from mcp_sentinel.monitoring.scheduler import run_assessment
from mcp_sentinel.protocol.client import probe_http_server, probe_stdio_sync
from mcp_sentinel.reporting import (
    export_csv,
    export_html,
    export_json,
    export_pdf_bytes,
    export_sarif,
)
from mcp_sentinel.scanners.supply_chain import generate_cyclonedx_sbom

app = typer.Typer(
    name="mcp-sentinel",
    help="Enterprise MCP Server Security Assessment Platform CLI.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def version() -> None:
    """Display installed MCP Sentinel version."""
    console.print(f"mcp-sentinel v{__version__}")


@app.command()
def scan(
    target: str = typer.Argument(..., help="Local path, MCP config JSON, ZIP archive, GitHub URL, or HTTP MCP endpoint."),
    target_type: str = typer.Option("auto", "--type", help="auto|local|mcp_config|zip|github|endpoint|stdio"),
    profile: str = typer.Option("standard", "--profile", help="quick|standard|deep|dynamic"),
    fmt: str = typer.Option("table", "--format", "-f", help="table|json|sarif|html|csv|pdf"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write report output to file."),
    sbom_output: Optional[Path] = typer.Option(None, "--sbom-out", help="Write CycloneDX 1.5 SBOM JSON."),
    allow_dynamic: bool = typer.Option(False, "--allow-dynamic", help="Enable opt-in dynamic sandbox probes."),
    allow_local: bool = typer.Option(False, "--allow-local-targets", help="Allow loopback/private HTTP endpoint targets."),
    use_external_tools: bool = typer.Option(True, "--external-tools/--no-external-tools", help="Invoke Semgrep/Gitleaks/OSV-Scanner if on PATH."),
    use_network_intel: bool = typer.Option(False, "--network-intel", help="Enable live OSV.dev advisory lookup."),
    custom_rules: Optional[Path] = typer.Option(None, "--rules", help="Path to custom YAML security rules."),
    fail_on: str = typer.Option("critical", "--fail-on", help="CI exit-code gate: critical|high|medium|none."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show detailed category scores and unavailable checks."),
) -> None:
    """Assess an MCP server repository, config, archive, or endpoint."""
    req = ScanRequest(
        target=target,
        target_type=target_type,
        profile=profile,
        allow_dynamic=allow_dynamic,
        allow_local_targets=allow_local,
        use_external_tools=use_external_tools,
        use_network_intel=use_network_intel,
        custom_rules_path=str(custom_rules) if custom_rules else None,
    )
    result = run_assessment(req)

    if sbom_output is not None:
        sbom = generate_cyclonedx_sbom(result.dependencies, result.discovery.target_path)
        sbom_output.write_text(json.dumps(sbom, indent=2), encoding="utf-8")

    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        text = export_json(result)
        if output:
            output.write_text(text, encoding="utf-8")
        else:
            typer.echo(text)
    elif fmt_lower == "sarif":
        text = export_sarif(result)
        if output:
            output.write_text(text, encoding="utf-8")
        else:
            typer.echo(text)
    elif fmt_lower == "html":
        text = export_html(result)
        if output:
            output.write_text(text, encoding="utf-8")
        else:
            typer.echo(text)
    elif fmt_lower == "csv":
        text = export_csv(result)
        if output:
            output.write_text(text, encoding="utf-8")
        else:
            typer.echo(text)
    elif fmt_lower == "pdf":
        if not output:
            console.print("[red]Error:[/red] --output <file.pdf> is required for PDF format.")
            raise typer.Exit(code=2)
        output.write_bytes(export_pdf_bytes(result))
        console.print(f"PDF report written to {output}")
    else:
        score_label = (
            f"{result.score.overall_score}/100 ({result.score.letter_grade})"
            if result.score.overall_score is not None
            else "INSUFFICIENT EVIDENCE"
        )
        console.print(
            f"\n[bold]MCP Sentinel[/bold] | Scan: [cyan]{result.scan_id}[/cyan] | "
            f"Verdict: [bold]{result.score.verdict}[/bold] | Score: [bold]{score_label}[/bold] | "
            f"Coverage: {result.score.scan_coverage}%"
        )
        console.print(
            f"Findings: {result.score.critical} Critical | {result.score.high} High | "
            f"{result.score.medium} Medium | {result.score.low} Low | {result.score.informational} Info\n"
        )
        if result.findings:
            tbl = Table(title="Security Findings", show_lines=False)
            tbl.add_column("Sev", style="bold")
            tbl.add_column("Rule")
            tbl.add_column("Title")
            tbl.add_column("Location")
            tbl.add_column("Status")
            for f in result.findings[:40]:
                loc = f.affected_file or f.affected_component or "-"
                if f.line_start:
                    loc = f"{loc}:{f.line_start}"
                tbl.add_row(f.severity.value.upper(), f.rule_id, f.title, loc, f.verification_status.value)
            console.print(tbl)

        if verbose:
            cat_tbl = Table(title="Category Scores")
            cat_tbl.add_column("Category")
            cat_tbl.add_column("Score")
            cat_tbl.add_column("Findings")
            cat_tbl.add_column("Rationale")
            for cname, cdata in result.score.category_scores.items():
                cat_tbl.add_row(
                    cname,
                    str(cdata.score if cdata.score is not None else "N/A"),
                    str(cdata.findings_count),
                    cdata.rationale,
                )
            console.print(cat_tbl)
            if result.score.unavailable_checks:
                console.print("[yellow]Unavailable checks (NOT ASSESSED):[/yellow]")
                for u in result.score.unavailable_checks:
                    console.print(f"  - {u.check}: {u.reason}")

    # Deterministic CI/CD exit code handling
    gate = fail_on.lower()
    if gate == "critical" and result.score.critical > 0:
        raise typer.Exit(code=2)
    if gate == "high" and (result.score.critical > 0 or result.score.high > 0):
        raise typer.Exit(code=2)
    if gate == "medium" and (
        result.score.critical > 0 or result.score.high > 0 or result.score.medium > 0
    ):
        raise typer.Exit(code=1)


@app.command()
def probe(
    target: str = typer.Argument(..., help="HTTP MCP endpoint URL or STDIO command string."),
    transport: str = typer.Option("http", "--transport", help="http|stdio"),
    allow_local: bool = typer.Option(False, "--allow-local", help="Allow localhost/private URL targets."),
) -> None:
    """Connect to an MCP server (HTTP or STDIO) and inspect protocol capabilities, tools, resources, and prompts."""
    if transport == "stdio":
        snap = probe_stdio_sync(target.split())
    else:
        if sys.platform == "win32":
            asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
        snap = asyncio.run(probe_http_server(target, allow_local=allow_local))
    typer.echo(
        json.dumps(
            {
                "transport": snap.transport,
                "protocol_version": snap.protocol_version,
                "server_info": snap.server_info,
                "capabilities": snap.capabilities,
                "tools": snap.tools,
                "resources": snap.resources,
                "prompts": snap.prompts,
                "errors": snap.errors,
            },
            indent=2,
        )
    )


@app.command()
def rules(
    rules_file: Optional[Path] = typer.Option(None, "--rules", help="Custom YAML rules file."),
) -> None:
    """List declarative YAML security rules."""
    path = rules_file or default_rules_path()
    loaded = load_rules_from_yaml(path)
    tbl = Table(title=f"Rules ({path})")
    tbl.add_column("ID")
    tbl.add_column("Severity")
    tbl.add_column("Category")
    tbl.add_column("Title")
    for r in loaded:
        tbl.add_row(r.rule_id, r.severity.value.upper(), r.category.value, r.title)
    console.print(tbl)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host (default loopback 127.0.0.1)."),
    port: int = typer.Option(8080, "--port", help="HTTP listen port."),
) -> None:
    """Launch the MCP Sentinel FastAPI backend and Web Dashboard."""
    uvicorn.run("mcp_sentinel.api.app:app", host=host, port=port, reload=False)


@app.command("mcp-serve")
def mcp_serve(
    workspace: Path = typer.Option(Path("."), "--workspace", help="Root workspace directory for tool jail."),
) -> None:
    """Run MCP Sentinel as a STDIO JSON-RPC 2.0 MCP server exposing real assessment tools."""
    server = SentinelMCPServer(workspace_root=workspace)
    server.serve_stdio()


if __name__ == "__main__":
    app()
