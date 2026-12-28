from __future__ import annotations

import csv
import html
import json
import os
import re
import time
from pathlib import Path
from typing import Any

from .command_engine import redact_output


GUIDED_SECTIONS = (
    "Executive Summary", "Engagement Overview", "Scope and Authorization",
    "Methodology", "Risk Summary", "Technical Findings",
    "Remediation Roadmap", "Appendix",
)
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


class ReportError(ValueError):
    pass


def _safe_csv_cell(value: Any) -> str:
    text = str(value if value is not None else "")
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def _markdown_safe(value: Any) -> str:
    """Escape user-supplied metadata before adding it to a Markdown report."""
    text = redact_output(str(value if value is not None else ""))
    for character in ("\\", chr(96), "*", "_", "[", "]", "|"):
        text = text.replace(character, "\\" + character)
    return text.replace("<", "&lt;").replace(">", "&gt;").replace("\r", " ").replace("\n", " ")


def _safe_evidence_attachments(rows: list[dict] | None) -> list[dict]:
    if rows is None:
        return []
    if not isinstance(rows, list) or len(rows) > 500:
        raise ReportError("Evidence attachment index must contain at most 500 rows.")
    safe = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        try:
            size_bytes = max(0, min(int(row.get("size_bytes", 0)), 5 * 1024 * 1024))
        except (TypeError, ValueError):
            size_bytes = 0
        digest = str(row.get("sha256") or "").lower()
        if digest and not re.fullmatch(r"[a-f0-9]{64}", digest):
            digest = ""
        safe.append({
            "id": str(row.get("id") or "")[:64],
            "asset_id": str(row.get("asset_id") or "")[:64],
            "finding_id": str(row.get("finding_id") or "")[:64],
            "filename": redact_output(str(row.get("filename") or "evidence"))[:160],
            "media_type": str(row.get("media_type") or "application/octet-stream")[:100],
            "size_bytes": size_bytes,
            "sha256": digest,
            "description": redact_output(str(row.get("description") or ""))[:1000],
            "created_at": str(row.get("created_at") or "")[:40],
        })
    return safe


def _finding_evidence(row: dict) -> str:
    raw = json.dumps(row.get("evidence", {}), ensure_ascii=False, indent=2, default=str)
    return redact_output(raw)[:12000]


def _summary_counts(findings: list[dict]) -> dict:
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for row in findings:
        severity = str(row.get("severity", "info")).lower()
        if severity in counts:
            counts[severity] += 1
    return counts


def _report_sections(findings: list[dict], summary: str, sections: dict | None) -> dict:
    supplied = sections if isinstance(sections, dict) else {}
    result = {name: str(supplied.get(name, "") or "")[:12000] for name in GUIDED_SECTIONS}
    if summary.strip():
        result["Executive Summary"] = summary.strip()[:12000]
    if not result["Risk Summary"]:
        counts = _summary_counts(findings)
        result["Risk Summary"] = " · ".join(f"{key.title()}: {counts[key]}" for key in SEVERITY_ORDER)
    return result


def export_report(
    findings: list[dict],
    output_dir: Path,
    format_name: str = "markdown",
    *,
    title: str = "VibeSec Security Assessment Report",
    executive_summary: str = "",
    sections: dict | None = None,
    include_unverified: bool = False,
    evidence_attachments: list[dict] | None = None,
) -> dict:
    if not isinstance(findings, list) or any(not isinstance(row, dict) for row in findings):
        raise ReportError("Findings must be a list of objects.")
    if len(findings) > 5000:
        raise ReportError("This report is limited to 5,000 findings.")
    all_findings = list(findings)
    # PenPeeper-style reporting behavior: only completed, researcher-verified
    # findings are included by default. Unverified rows remain in the database.
    reportable = {"confirmed", "resolved"}
    excluded_count = sum(
        1 for row in all_findings
        if str(row.get("status", "")).lower() not in reportable
    )
    findings = all_findings if include_unverified else [
        row for row in all_findings if str(row.get("status", "")).lower() in reportable
    ]
    safe_format = str(format_name or "").lower()
    if safe_format not in {"markdown", "json", "html", "csv", "pdf"}:
        raise ReportError("Supported report formats are Markdown, JSON, HTML, CSV, and PDF.")
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    suffix = {"markdown": "md", "json": "json", "html": "html", "csv": "csv", "pdf": "pdf"}[safe_format]
    path = output_dir / f"vibesec-assessment-{stamp}.{suffix}"
    clean_title = str(title or "VibeSec Security Assessment Report")[:160]
    report_sections = _report_sections(findings, str(executive_summary or ""), sections)
    counts = _summary_counts(findings)
    safe_attachments = _safe_evidence_attachments(evidence_attachments)
    document = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "title": clean_title,
        "sections": report_sections,
        "severity_counts": counts,
        "finding_count": len(findings),
        "excluded_unverified_count": 0 if include_unverified else excluded_count,
        "included_unverified": bool(include_unverified),
        "findings": findings,
        "evidence_attachments": safe_attachments,
        "review_note": (
            "AI-assisted content and assessment observations require researcher review before external distribution. "
            + ("This report includes unverified findings at the operator's request." if include_unverified
               else f"Only confirmed or resolved findings are included; {excluded_count} incomplete, unverified, or false-positive finding(s) were excluded.")
        ),
    }

    if safe_format == "json":
        path.write_text(json.dumps(document, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
    elif safe_format == "csv":
        fields = ("id", "title", "severity", "cvss", "confidence", "status", "cve_id",
                  "asset_id", "description", "recommendation", "tags", "created_at")
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for row in findings:
                item = dict(row)
                if isinstance(item.get("tags"), list):
                    item["tags"] = ", ".join(str(tag) for tag in item["tags"])
                for key in fields:
                    item[key] = _safe_csv_cell(item.get(key, ""))
                writer.writerow(item)
    elif safe_format == "markdown":
        lines = [f"# {clean_title}", "", f"Generated: {document['generated_at']}", "",
                 document["review_note"], ""]
        for name in GUIDED_SECTIONS:
            lines.extend([f"## {name}", "", report_sections.get(name, "") or "_Not completed._", ""])
            if name == "Technical Findings":
                for row in findings:
                    lines.extend([
                        f"### {row.get('title', 'Untitled finding')}", "",
                        f"- Severity: {row.get('severity', 'info')}",
                        f"- CVSS: {row.get('cvss', 'Not scored')}",
                        f"- Confidence: {row.get('confidence', 'Needs verification')}",
                        f"- Status: {row.get('status', 'Needs verification')}",
                        f"- CVE: {row.get('cve_id', '') or 'Not linked'}", "",
                        str(row.get("description", "")), "",
                        "Evidence JSON:", "", _finding_evidence(row), "",
                        "Recommendation:", "", str(row.get("recommendation", "")), "",
                    ])
        lines.extend(["## Evidence Attachments", ""])
        if safe_attachments:
            for item in safe_attachments:
                lines.extend([
                    f"- {_markdown_safe(item['filename'])} · {_markdown_safe(item['media_type'])} · {item['size_bytes']} bytes",
                    f"  - SHA-256: {item['sha256'] or 'Unavailable'}",
                    f"  - Finding: {_markdown_safe(item['finding_id'] or 'Engagement-level')} · Asset: {_markdown_safe(item['asset_id'] or 'Not linked')}",
                    f"  - Description: {_markdown_safe(item['description'] or 'Not supplied')}",
                ])
        else:
            lines.append("_No evidence attachments are linked to this engagement._")
        lines.append("")
        lines.append("_Attachment files remain in the local evidence store; this report contains metadata only._")
        path.write_text("\n".join(lines), encoding="utf-8")
    elif safe_format == "html":
        bars = []
        total = max(1, len(findings))
        for severity in SEVERITY_ORDER:
            width = round(counts[severity] * 100 / total)
            bars.append(
                f'<div class="bar-row"><span>{html.escape(severity.title())}</span>'
                f'<div class="bar"><i style="width:{width}%"></i></div><b>{counts[severity]}</b></div>'
            )
        sections_html = "".join(
            f"<section><h2>{html.escape(name)}</h2><p>{html.escape(report_sections.get(name, '') or 'Not completed.').replace(chr(10), '<br>')}</p></section>"
            for name in GUIDED_SECTIONS if name != "Technical Findings"
        )
        cards = []
        for row in findings:
            cards.append(
                '<article><p class="meta">' + html.escape(str(row.get("severity", "info")).upper()) +
                ' · CVSS ' + html.escape(str(row.get("cvss", "N/A"))) +
                ' · ' + html.escape(str(row.get("status", "needs verification"))) + '</p>'
                '<h3>' + html.escape(str(row.get("title", "Untitled finding"))) + '</h3>'
                '<p>' + html.escape(str(row.get("description", ""))) + '</p>'
                '<pre>' + html.escape(_finding_evidence(row)) + '</pre>'
                '<p><b>Recommendation:</b> ' + html.escape(str(row.get("recommendation", ""))) + '</p></article>'
            )
        attachment_items = []
        for item in safe_attachments:
            attachment_items.append(
                '<li><b>' + html.escape(item["filename"]) + '</b> · '
                + html.escape(item["media_type"]) + ' · '
                + str(item["size_bytes"]) + ' bytes<br><small>SHA-256: '
                + html.escape(item["sha256"] or "Unavailable") + ' · Finding: '
                + html.escape(item["finding_id"] or "Engagement-level") + ' · Asset: '
                + html.escape(item["asset_id"] or "Not linked") + '</small></li>'
            )
        attachment_section = (
            '<section><h2>Evidence Attachments</h2><ul>'
            + ("".join(attachment_items) if attachment_items else "<li>No attachments linked.</li>")
            + '</ul><p>Attachment files remain in the local evidence store; this report contains metadata only.</p></section>'
        )
        page = (
            '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>' + html.escape(clean_title) + '</title><style>'
            'body{font:15px/1.55 system-ui;background:#0a1220;color:#e6edf7;margin:0;padding:28px}'
            'main{max-width:1000px;margin:auto}header,section,article{background:#111f32;border:1px solid #29415c;border-radius:12px;padding:20px;margin:14px 0}'
            'h1,h2,h3{margin-top:0}p,pre{overflow-wrap:anywhere}pre{white-space:pre-wrap;background:#080e18;padding:12px;border-radius:8px}'
            '.meta{color:#9db2c9;font-size:12px;text-transform:uppercase}.bar-row{display:grid;grid-template-columns:90px 1fr 30px;gap:10px;align-items:center;margin:8px 0}'
            '.bar{height:9px;background:#26364b;border-radius:8px;overflow:hidden}.bar i{display:block;height:100%;background:#63a5df}'
            '</style></head><body><main><header><h1>' + html.escape(clean_title) + '</h1>'
            '<p>Generated: ' + html.escape(document["generated_at"]) + '</p><p>' + html.escape(document["review_note"]) + '</p>'
            + "".join(bars) + '</header>' + sections_html + '<section><h2>Technical Findings</h2>'
            + ("".join(cards) if cards else "<p>No findings recorded.</p>") + '</section>'
            + attachment_section + '</main></body></html>'
        )
        path.write_text(page, encoding="utf-8")
    else:
        _write_pdf(path, document)

    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return {"path": str(path), "format": safe_format, "count": len(findings), "sections": list(GUIDED_SECTIONS)}


def _write_pdf(path: Path, document: dict) -> None:
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
    except ImportError as exc:
        raise ReportError("PDF export needs ReportLab. Install the updated VibeSec requirements.") from exc

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], alignment=TA_CENTER, spaceAfter=10))
    styles.add(ParagraphStyle(name="FindingTitle", parent=styles["Heading3"], textColor=colors.HexColor("#17375e")))
    styles.add(ParagraphStyle(name="SmallBody", parent=styles["BodyText"], fontSize=8, leading=11))
    story = [
        Paragraph(html.escape(document["title"]), styles["ReportTitle"]),
        Paragraph("Generated: " + html.escape(document["generated_at"]), styles["Normal"]),
        Spacer(1, 8),
        Paragraph(html.escape(document["review_note"]), styles["SmallBody"]),
        Spacer(1, 12),
    ]
    counts = document["severity_counts"]
    chart_rows = [["Severity", "Count"]]
    chart_rows.extend([[key.title(), str(counts[key])] for key in SEVERITY_ORDER])
    chart = Table(chart_rows, colWidths=[55 * mm, 25 * mm])
    chart.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17375e")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#9fb3c8")),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.extend([chart, Spacer(1, 12)])
    for name in GUIDED_SECTIONS:
        story.append(Paragraph(html.escape(name), styles["Heading2"]))
        section_text = document["sections"].get(name, "") or "Not completed."
        story.append(Paragraph(html.escape(section_text).replace("\n", "<br/>"), styles["BodyText"]))
        story.append(Spacer(1, 8))
        if name == "Technical Findings":
            for row in document["findings"]:
                text = [
                    Paragraph(html.escape(str(row.get("title", "Untitled finding"))), styles["FindingTitle"]),
                    Paragraph(
                        "Severity: " + html.escape(str(row.get("severity", "info"))) +
                        " · CVSS: " + html.escape(str(row.get("cvss", "N/A"))) +
                        " · Status: " + html.escape(str(row.get("status", "needs verification"))),
                        styles["SmallBody"],
                    ),
                    Paragraph(html.escape(str(row.get("description", ""))), styles["BodyText"]),
                    Paragraph("Evidence: " + html.escape(_finding_evidence(row)).replace("\n", "<br/>"), styles["SmallBody"]),
                    Paragraph("<b>Recommendation:</b> " + html.escape(str(row.get("recommendation", ""))), styles["BodyText"]),
                    Spacer(1, 10),
                ]
                story.append(KeepTogether(text))
    story.append(Paragraph("Evidence Attachments", styles["Heading2"]))
    if document["evidence_attachments"]:
        for item in document["evidence_attachments"]:
            detail = (
                html.escape(item["filename"]) + " · " + html.escape(item["media_type"])
                + " · " + str(item["size_bytes"]) + " bytes<br/>SHA-256: "
                + html.escape(item["sha256"] or "Unavailable")
                + "<br/>Finding: " + html.escape(item["finding_id"] or "Engagement-level")
                + " · Asset: " + html.escape(item["asset_id"] or "Not linked")
            )
            story.append(Paragraph(detail, styles["SmallBody"]))
            story.append(Spacer(1, 5))
    else:
        story.append(Paragraph("No attachments linked.", styles["BodyText"]))
    story.append(Paragraph(
        "Attachment files remain in the local evidence store; this report contains metadata only.",
        styles["SmallBody"],
    ))
    doc = SimpleDocTemplate(str(path), pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm)
    doc.build(story)
