"""ReportLab PDF report exporter traceable to ScanResult.scan_id."""

from __future__ import annotations

import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from mcp_sentinel.core.models import ScanResult


def export_pdf_bytes(result: ScanResult) -> bytes:
    """Render an executive & technical PDF report using ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=40,
        leftMargin=40,
        topMargin=42,
        bottomMargin=42,
        title=f"MCP Sentinel Report {result.scan_id}",
    )
    styles = getSampleStyleSheet()
    body_style = ParagraphStyle(
        "SentinelBody",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
    )
    story = [
        Paragraph("<b>MCP Sentinel — Security Assessment Report</b>", styles["Title"]),
        Spacer(1, 8),
        Paragraph(
            f"<b>Scan ID:</b> {escape(result.scan_id)} &nbsp;|&nbsp; "
            f"<b>Profile:</b> {escape(result.profile)} &nbsp;|&nbsp; "
            f"<b>Completed:</b> {escape(result.completed_at or result.started_at)}",
            body_style,
        ),
        Paragraph(
            f"<b>Target:</b> {escape(result.discovery.target_path)}",
            body_style,
        ),
        Spacer(1, 10),
    ]

    score_text = (
        f"{result.score.overall_score}/100 ({result.score.letter_grade})"
        if result.score.overall_score is not None
        else "INSUFFICIENT EVIDENCE"
    )
    summary_data = [
        ["Verdict", "Overall Score", "Coverage", "Critical", "High", "Medium", "Low"],
        [
            result.score.verdict,
            score_text,
            f"{result.score.scan_coverage}%",
            str(result.score.critical),
            str(result.score.high),
            str(result.score.medium),
            str(result.score.low),
        ],
    ]
    summary_tbl = Table(summary_data, repeatRows=1)
    summary_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("ALIGN", (2, 0), (-1, -1), "CENTER"),
            ]
        )
    )
    story.extend([summary_tbl, Spacer(1, 14), Paragraph("<b>Technical Findings</b>", styles["Heading2"])])

    if not result.findings:
        story.append(Paragraph("No findings recorded.", body_style))
    else:
        rows = [["Severity", "Rule ID", "Finding & Location", "Status"]]
        for f in result.findings[:120]:
            loc = f.affected_file or f.affected_component or "N/A"
            if f.line_start:
                loc = f"{loc}:{f.line_start}"
            rows.append(
                [
                    Paragraph(escape(f.severity.value.upper()), body_style),
                    Paragraph(escape(f.rule_id), body_style),
                    Paragraph(
                        f"<b>{escape(f.title)}</b><br/><i>{escape(loc)}</i>",
                        body_style,
                    ),
                    Paragraph(escape(f.verification_status.value), body_style),
                ]
            )
        tbl = Table(rows, colWidths=[65, 95, 285, 85], repeatRows=1)
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(tbl)

    story.extend([Spacer(1, 12), Paragraph("<b>Unavailable Checks & Scan Limitations</b>", styles["Heading2"])])
    for u in result.score.unavailable_checks:
        story.append(
            Paragraph(f"• <b>{escape(u.check)}</b> [{escape(u.status)}]: {escape(u.reason)}", body_style)
        )
    for lim in result.limitations:
        story.append(Paragraph(f"• {escape(lim)}", body_style))

    doc.build(story)
    return buffer.getvalue()
