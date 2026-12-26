from __future__ import annotations

import html
import json
import time

from .config import EVIDENCE_DIR


def export_findings(findings: list[dict], format_name: str = "markdown") -> dict:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    safe_format = format_name.lower()
    if safe_format not in {"markdown", "json", "html"}:
        raise ValueError("Supported report formats are markdown, JSON, and HTML.")

    if safe_format == "json":
        path = EVIDENCE_DIR / ("findings-" + stamp + ".json")
        payload = {"generated_at": stamp, "findings": findings}
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")

    elif safe_format == "html":
        path = EVIDENCE_DIR / ("findings-" + stamp + ".html")
        cards = []
        for item in findings:
            evidence = html.escape(json.dumps(item.get("evidence", {}), indent=2, ensure_ascii=False, default=str))
            cards.append(
                '<article class="finding">'
                '<div class="meta">' + html.escape(str(item.get("severity", "info")).upper()) +
                ' · ' + html.escape(str(item.get("confidence", "needs verification"))) +
                ' · ' + html.escape(str(item.get("status", "needs verification"))) + '</div>'
                '<h2>' + html.escape(str(item.get("title", "Untitled finding"))) + '</h2>'
                '<p><b>URL:</b> ' + html.escape(str(item.get("url", ""))) + '</p>'
                '<p>' + html.escape(str(item.get("description", ""))).replace("\n", "<br>") + '</p>'
                '<h3>Evidence</h3><pre>' + evidence + '</pre>'
                '<h3>Recommendation</h3><p>' + html.escape(str(item.get("recommendation", ""))).replace("\n", "<br>") + '</p>'
                '<p class="meta">Created: ' + html.escape(str(item.get("created_at", ""))) + '</p>'
                '</article>'
            )
        document = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VibeSec Security Findings Report</title>
<style>
:root{color-scheme:dark}body{margin:0;padding:32px;background:#09111f;color:#e5eefb;font:15px/1.55 system-ui,sans-serif}
main{max-width:1000px;margin:auto}header{padding:24px;border:1px solid #25415e;border-radius:14px;background:#10243a;margin-bottom:18px}
h1{margin:0 0 8px}h2{font-size:20px}h3{font-size:14px;color:#93c5fd}
.finding{padding:20px;margin:16px 0;border:1px solid #263e59;border-radius:12px;background:#101b2b;overflow-wrap:anywhere}
.meta{font-size:11px;color:#93a9c4;text-transform:uppercase;letter-spacing:.08em}
pre{padding:12px;border:1px solid #263e59;border-radius:8px;background:#050b14;white-space:pre-wrap;overflow-wrap:anywhere}
p{overflow-wrap:anywhere}.note{color:#fcd34d}
</style></head><body><main><header><h1>VibeSec Security Findings Report</h1>
<p>Generated: """ + html.escape(stamp) + """</p>
<p class="note">Researcher-entered observations and evidence. Verify every item and confirm impact before submission.</p>
</header>""" + ("".join(cards) if cards else "<p>No findings have been recorded.</p>") + "</main></body></html>"
        path.write_text(document, encoding="utf-8")

    else:
        path = EVIDENCE_DIR / ("findings-" + stamp + ".md")
        lines = [
            "# VibeSec Security Findings Report", "",
            "Generated: " + stamp, "",
            "This report contains researcher-entered findings and evidence. Verify each item before submission.", "",
        ]
        if not findings:
            lines.append("No findings have been recorded.")
        for item in findings:
            lines.extend([
                "## " + str(item.get("title", "Untitled finding")), "",
                "- Severity: " + str(item.get("severity", "info")),
                "- Confidence: " + str(item.get("confidence", "needs verification")),
                "- Status: " + str(item.get("status", "needs verification")),
                "- URL: " + str(item.get("url", "")),
                "- Created: " + str(item.get("created_at", "")), "",
                str(item.get("description", "")), "",
                "### Evidence", "",
                json.dumps(item.get("evidence", {}), indent=2, ensure_ascii=False, default=str),
                "",
                "### Recommendation", "", str(item.get("recommendation", "")), "",
            ])
        path.write_text("\n".join(lines), encoding="utf-8")
    return {"path": str(path), "count": len(findings), "format": safe_format}
