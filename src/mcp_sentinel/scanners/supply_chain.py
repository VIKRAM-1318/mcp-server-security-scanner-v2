"""Module H — Supply Chain Security: Manifest Parsing, CycloneDX SBOM, License Audit, and OSV Lookup."""

from __future__ import annotations

import json
import re
from typing import Any
from uuid import uuid4

import httpx

from mcp_sentinel.core.models import (
    Confidence,
    DependencyRecord,
    Finding,
    FindingCategory,
    Severity,
    UnavailableCheck,
    VerificationStatus,
    utc_now_iso,
)
from mcp_sentinel.discovery.detector import DiscoveredFile
from mcp_sentinel.intelligence.catalog import KNOWN_OFFLINE_ADVISORIES, is_version_below

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:
    import tomli as tomllib  # Python 3.10 fallback (verified installed)

_REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*([=<>!~]=?[^;\s#]+)?")


def parse_dependencies(files: list[DiscoveredFile]) -> list[DependencyRecord]:
    """Extract dependencies across requirements.txt, pyproject.toml, package.json, go.mod, Cargo.toml."""
    deps: list[DependencyRecord] = []

    for f in files:
        fname = f.abs_path.name.lower()
        if fname == "requirements.txt" or (fname.startswith("requirements") and fname.endswith(".txt")):
            for raw_line in f.content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith(("#", "-r", "-e", "--")):
                    continue
                m = _REQ_LINE_RE.match(line)
                if m:
                    name = m.group(1)
                    spec = (m.group(2) or "").strip() or None
                    pinned = bool(spec and spec.startswith("=="))
                    deps.append(
                        DependencyRecord(
                            name=name,
                            version=spec,
                            ecosystem="PyPI",
                            source_file=f.rel_path,
                            pinned=pinned,
                        )
                    )

        elif fname == "pyproject.toml":
            try:
                data = tomllib.loads(f.content)
            except Exception:
                continue
            proj_deps = (data.get("project") or {}).get("dependencies") or []
            license_obj = (data.get("project") or {}).get("license")
            lic_name = license_obj.get("text") if isinstance(license_obj, dict) else license_obj
            for item in proj_deps:
                if isinstance(item, str):
                    m = _REQ_LINE_RE.match(item.strip())
                    if m:
                        spec = (m.group(2) or "").strip() or None
                        deps.append(
                            DependencyRecord(
                                name=m.group(1),
                                version=spec,
                                ecosystem="PyPI",
                                source_file=f.rel_path,
                                license_name=str(lic_name) if lic_name else None,
                                pinned=bool(spec and spec.startswith("==")),
                            )
                        )

        elif fname == "package.json":
            try:
                pkg = json.loads(f.content)
            except json.JSONDecodeError:
                continue
            pkg_lic = pkg.get("license")
            for section in ("dependencies", "devDependencies"):
                sec_map = pkg.get(section)
                if isinstance(sec_map, dict):
                    for pkg_name, ver in sec_map.items():
                        ver_str = str(ver)
                        pinned = not ver_str.startswith(("^", "~", "*", ">", "latest"))
                        deps.append(
                            DependencyRecord(
                                name=str(pkg_name),
                                version=ver_str,
                                ecosystem="npm",
                                source_file=f.rel_path,
                                license_name=str(pkg_lic) if pkg_lic else None,
                                pinned=pinned,
                            )
                        )

        elif fname == "go.mod":
            for raw_line in f.content.splitlines():
                parts = raw_line.strip().split()
                if len(parts) >= 2 and "/" in parts[0] and not parts[0].startswith(("module", "go", "//", "require", ")")):
                    deps.append(
                        DependencyRecord(
                            name=parts[0],
                            version=parts[1],
                            ecosystem="Go",
                            source_file=f.rel_path,
                            pinned=True,
                        )
                    )

        elif fname == "cargo.toml":
            try:
                cargo = tomllib.loads(f.content)
            except Exception:
                continue
            for name, ver in (cargo.get("dependencies") or {}).items():
                ver_str = ver.get("version") if isinstance(ver, dict) else str(ver)
                deps.append(
                    DependencyRecord(
                        name=name,
                        version=ver_str,
                        ecosystem="crates.io",
                        source_file=f.rel_path,
                        pinned=isinstance(ver_str, str) and ver_str.startswith("="),
                    )
                )

    return deps


def generate_cyclonedx_sbom(deps: list[DependencyRecord], target_name: str) -> dict[str, Any]:
    """Generate a CycloneDX 1.5 JSON SBOM from discovered dependency records."""
    components = []
    for d in deps:
        clean_ver = (d.version or "unknown").lstrip("=<>~^ ")
        eco = d.ecosystem.lower()
        components.append(
            {
                "type": "library",
                "name": d.name,
                "version": clean_ver,
                "purl": f"pkg:{'pypi' if eco == 'pypi' else eco}/{d.name}@{clean_ver}",
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_iso(),
            "component": {"type": "application", "name": target_name},
        },
        "components": components,
    }


def _query_osv_batch(deps: list[DependencyRecord]) -> dict[str, list[dict[str, Any]]] | None:
    """Query OSV.dev batch API for exact pinned dependencies. Returns None on network failure."""
    queries = []
    query_keys: list[tuple[str, str]] = []
    for d in deps:
        clean_ver = (d.version or "").lstrip("=<>~^ ").split(",")[0].strip()
        if not clean_ver or d.ecosystem not in {"PyPI", "npm", "Go", "crates.io"}:
            continue
        queries.append({"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": clean_ver})
        query_keys.append((d.name.lower(), d.source_file))

    if not queries:
        return {}
    try:
        with httpx.Client(timeout=6.0) as client:
            resp = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries[:100]})
            if resp.status_code != 200:
                return None
            results = resp.json().get("results") or []
    except httpx.HTTPError:
        return None

    matched: dict[str, list[dict[str, Any]]] = {}
    for idx, res in enumerate(results):
        vulns = res.get("vulns") or []
        if vulns and idx < len(query_keys):
            matched[query_keys[idx][0]] = vulns
    return matched


def scan_supply_chain(
    *,
    scan_id: str,
    files: list[DiscoveredFile],
    use_network_intel: bool = False,
) -> tuple[list[Finding], list[DependencyRecord], list[UnavailableCheck]]:
    """Audit dependency manifests, pinning hygiene, GitHub Action SHAs, and known CVEs."""
    deps = parse_dependencies(files)
    findings: list[Finding] = []
    unavailable: list[UnavailableCheck] = []

    live_osv: dict[str, list[dict[str, Any]]] | None = None
    if use_network_intel and deps:
        live_osv = _query_osv_batch(deps)
        if live_osv is None:
            unavailable.append(
                UnavailableCheck(
                    check="osv_live_api",
                    category=FindingCategory.DEPENDENCIES,
                    status="NOT ASSESSED",
                    reason="OSV.dev API unreachable or timed out; fell back to bundled offline baseline advisories.",
                )
            )
    elif deps:
        unavailable.append(
            UnavailableCheck(
                check="osv_live_api",
                category=FindingCategory.DEPENDENCIES,
                status="NOT ASSESSED",
                reason="Network intelligence disabled (--use-network-intel not set); offline advisory baseline used.",
            )
        )

    unpinned_count = 0
    for d in deps:
        if not d.pinned:
            unpinned_count += 1
        key = d.name.lower()

        # Check bundled verified advisories
        for adv in KNOWN_OFFLINE_ADVISORIES.get(key, []):
            if is_version_below(d.version, adv["affected_below"]):
                d.vulnerabilities.append(adv)
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id=f"DEP-CVE-{adv['id']}",
                        title=f"Vulnerable dependency {d.name} ({d.version}) — {adv['id']}",
                        description=adv["summary"],
                        severity=Severity.CRITICAL if adv["cvss"] >= 9.0 else Severity.HIGH,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.DEPENDENCIES,
                        affected_component=f"{d.name}=={d.version}",
                        affected_file=d.source_file,
                        evidence=f"declared={d.name}{d.version or ''}, fixed_in>={adv['fixed_in']}",
                        cwe=adv["cwe"],
                        cve=adv["id"],
                        cvss=adv["cvss"],
                        owasp="LLM03",
                        remediation=f"Upgrade {d.name} to version >= {adv['fixed_in']} and pin exact hashes.",
                        verification_status=VerificationStatus.CONFIRMED,
                    )
                )

        # Merge live OSV findings when queried
        if live_osv and key in live_osv:
            for v in live_osv[key]:
                vid = str(v.get("id", "OSV-UNKNOWN"))
                if any(existing.get("id") == vid for existing in d.vulnerabilities):
                    continue
                d.vulnerabilities.append({"id": vid})
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id=f"DEP-OSV-{vid}",
                        title=f"OSV advisory {vid} affects {d.name} ({d.version})",
                        description=f"Live OSV query reported vulnerability {vid} for {d.name} {d.version}.",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.DEPENDENCIES,
                        affected_component=d.name,
                        affected_file=d.source_file,
                        cve=vid if vid.startswith("CVE-") else None,
                        evidence=f"OSV ID={vid}, source={d.source_file}",
                        owasp="LLM03",
                        remediation=f"Consult https://osv.dev/vulnerability/{vid} and upgrade {d.name} to a patched release.",
                        verification_status=VerificationStatus.CONFIRMED,
                    )
                )

    if unpinned_count > 0:
        findings.append(
            Finding(
                scan_id=scan_id,
                rule_id="DEP-PIN-001",
                title=f"{unpinned_count} dependencies use unpinned or floating version ranges",
                description="Floating dependency ranges prevent reproducible builds and expose deployments to compromised transitive releases.",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                category=FindingCategory.DEPENDENCIES,
                affected_component="manifests",
                evidence=f"unpinned_dependencies={unpinned_count}/{len(deps)}",
                owasp="LLM03",
                remediation="Pin exact package versions or commit a lockfile (pip-compile, uv.lock, package-lock.json).",
                verification_status=VerificationStatus.CONFIRMED,
            )
        )

    # Check unpinned GitHub Actions (`uses: owner/repo@branch_or_tag` vs 40-char SHA)
    for f in files:
        if ".github/workflows/" not in f.rel_path.replace("\\", "/").lower():
            continue
        for lineno, line in enumerate(f.content.splitlines(), start=1):
            m = re.search(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([A-Za-z0-9_.-]+)", line)
            if m and not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        rule_id="DEP-GHA-001",
                        title=f"GitHub Action '{m.group(1)}@{m.group(2)}' is not pinned to a full commit SHA",
                        description="Mutable tags/branches in third-party GitHub Actions can be hijacked upstream.",
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.DEPENDENCIES,
                        affected_component=m.group(1),
                        affected_file=f.rel_path,
                        line_start=lineno,
                        evidence=line.strip()[:180],
                        cwe="CWE-829",
                        remediation="Pin external GitHub Actions to an immutable 40-character commit SHA.",
                        verification_status=VerificationStatus.CONFIRMED,
                    )
                )

    return findings, deps, unavailable
