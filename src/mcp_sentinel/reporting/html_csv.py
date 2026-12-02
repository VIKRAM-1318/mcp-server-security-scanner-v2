"""HTML (Jinja2 auto-escaped against XSS) and CSV (formula-injection safe) report exporters."""

from __future__ import annotations

import csv
import io

from jinja2 import Environment, select_autoescape

from mcp_sentinel.core.models import ScanResult

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>MCP Sentinel Security Report — {{ result.scan_id }}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 24px; line-height: 1.5; }
  .container { max-width: 1120px; margin: 0 auto; }
  h1, h2, h3 { color: #f8fafc; margin-top: 0; }
  .card { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 18px; margin-bottom: 18px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .stat { background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; padding: 12px; }
  .stat-val { font-size: 1.5rem; font-weight: 700; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; font-weight: 700; text-transform: uppercase; }
  .critical { background: #7f1d1d; color: #fecaca; }
  .high { background: #7c2d12; color: #fed7aa; }
  .medium { background: #713f12; color: #fef08a; }
  .low { background: #1e3a8a; color: #bfdbfe; }
  .info { background: #1f2937; color: #cbd5e1; }
  table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #1f2937; vertical-align: top; }
  th { color: #94a3b8; font-weight: 600; }
  code { background: #1e293b; padding: 2px 5px; border-radius: 4px; font-size: 0.85em; }
  .muted { color: #94a3b8; font-size: 0.88rem; }
</style>
</head>
<body>
<div class="container">
  <div class="card">
    <h1>MCP Sentinel Security Assessment Report</h1>
    <p class="muted">Scan ID: <code>{{ result.scan_id }}</code> | Target: <code>{{ result.discovery.target_path }}</code> | Profile: <code>{{ result.profile }}</code> | Completed: {{ result.completed_at or result.started_at }}</p>
  </div>

  <div class="grid">
    <div class="stat"><div class="muted">Verdict</div><div class="stat-val">{{ result.score.verdict }}</div></div>
    <div class="stat"><div class="muted">Security Score</div><div class="stat-val">{% if result.score.overall_score is not none %}{{ result.score.overall_score }}/100 ({{ result.score.letter_grade }}){% else %}INSUFFICIENT EVIDENCE{% endif %}</div></div>
    <div class="stat"><div class="muted">Scan Coverage</div><div class="stat-val">{{ result.score.scan_coverage }}%</div></div>
    <div class="stat"><div class="muted">Findings (C/H/M/L)</div><div class="stat-val">{{ result.score.critical }}/{{ result.score.high }}/{{ result.score.medium }}/{{ result.score.low }}</div></div>
  </div>

  <div class="card">
    <h2>Category Breakdown</h2>
    <table>
      <thead><tr><th>Category</th><th>Score</th><th>Assessed</th><th>Findings</th><th>Rationale</th></tr></thead>
      <tbody>
        {% for cname, cdata in result.score.category_scores.items() %}
        <tr>
          <td><code>{{ cname }}</code></td>
          <td>{{ cdata.score if cdata.score is not none else "N/A" }}</td>
          <td>{{ "Yes" if cdata.assessed else "No" }}</td>
          <td>{{ cdata.findings_count }}</td>
          <td class="muted">{{ cdata.rationale }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>Findings ({{ result.findings | length }})</h2>
    {% if not result.findings %}
      <p class="muted">No findings matched in assessed checks.</p>
    {% else %}
      <table>
        <thead><tr><th>Severity</th><th>Rule</th><th>Title &amp; Location</th><th>Status</th><th>Remediation</th></tr></thead>
        <tbody>
          {% for f in result.findings %}
          <tr>
            <td><span class="badge {{ f.severity.value }}">{{ f.severity.value }}</span></td>
            <td><code>{{ f.rule_id }}</code><br><span class="muted">{{ f.cwe or "" }}</span></td>
            <td>
              <strong>{{ f.title }}</strong><br>
              <span class="muted">{{ f.affected_file or f.affected_component or "N/A" }}{% if f.line_start %}:{{ f.line_start }}{% endif %}</span><br>
              {% if f.evidence %}<code>{{ f.evidence }}</code>{% endif %}
            </td>
            <td>{{ f.verification_status.value }}<br><span class="muted">conf: {{ f.confidence.value }}</span></td>
            <td>{{ f.remediation or "" }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    {% endif %}
  </div>

  <div class="card">
    <h2>Discovered MCP Tools ({{ result.discovery.tools | length }})</h2>
    {% if result.discovery.tools %}
      <table>
        <thead><tr><th>Tool</th><th>Risk</th><th>Capabilities</th><th>File</th></tr></thead>
        <tbody>
          {% for t in result.discovery.tools %}
          <tr>
            <td><code>{{ t.tool_name }}</code></td>
            <td><span class="badge {{ t.risk_level.value }}">{{ t.risk_level.value }}</span></td>
            <td>{{ t.capabilities | join(", ") }}</td>
            <td class="muted">{{ t.source_file or "" }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    {% else %}
      <p class="muted">No MCP tools discovered in scanned artifacts.</p>
    {% endif %}
  </div>

  <div class="card">
    <h2>Unavailable Checks &amp; Limitations</h2>
    {% if result.score.unavailable_checks %}
      <ul>
        {% for u in result.score.unavailable_checks %}
        <li><strong>{{ u.check }}</strong> [{{ u.status }}] — {{ u.reason }}</li>
        {% endfor %}
      </ul>
    {% endif %}
    {% if result.limitations %}
      <ul>
        {% for lim in result.limitations %}
        <li class="muted">{{ lim }}</li>
        {% endfor %}
      </ul>
    {% endif %}
  </div>
</div>
</body>
</html>
"""

_JINJA_ENV = Environment(autoescape=select_autoescape(["html", "xml"]))


def _safe_csv_cell(value: object) -> str:
    """Prevent spreadsheet formula injection (=, +, -, @, tab, CR) on CSV export."""
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def export_html(result: ScanResult) -> str:
    """Render an auto-escaped standalone HTML report."""
    template = _JINJA_ENV.from_string(_HTML_TEMPLATE)
    return template.render(result=result)


def export_csv(result: ScanResult) -> str:
    """Export findings to RFC-4180 CSV with spreadsheet formula injection mitigation."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "finding_id",
            "scan_id",
            "rule_id",
            "severity",
            "confidence",
            "verification_status",
            "category",
            "title",
            "affected_component",
            "affected_file",
            "line_start",
            "cwe",
            "cve",
            "cvss",
            "evidence",
            "remediation",
        ]
    )
    for f in result.findings:
        writer.writerow(
            [
                _safe_csv_cell(f.finding_id),
                _safe_csv_cell(f.scan_id),
                _safe_csv_cell(f.rule_id),
                _safe_csv_cell(f.severity.value),
                _safe_csv_cell(f.confidence.value),
                _safe_csv_cell(f.verification_status.value),
                _safe_csv_cell(f.category.value),
                _safe_csv_cell(f.title),
                _safe_csv_cell(f.affected_component),
                _safe_csv_cell(f.affected_file),
                _safe_csv_cell(f.line_start),
                _safe_csv_cell(f.cwe),
                _safe_csv_cell(f.cve),
                _safe_csv_cell(f.cvss),
                _safe_csv_cell(f.evidence),
                _safe_csv_cell(f.remediation),
            ]
        )
    return buf.getvalue()
