from __future__ import annotations

import json
import time

from .config import EVIDENCE_DIR


def export_findings(findings: list[dict], format_name: str = "markdown") -> dict:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    safe_format = format_name.lower()
    if safe_format not in {"markdown", "json"}:
        raise ValueError("Supported report formats are markdown and json.")
    if safe_format == "json":
        path = EVIDENCE_DIR / ("findings-" + stamp + ".json")
        path.write_text(json.dumps({"generated_at": stamp, "findings": findings}, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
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
                json.dumps(item.get("evidence", {}), indent=2, ensure_ascii=False, default=str), "",
                "### Recommendation", "", str(item.get("recommendation", "")), "",
            ])
        path.write_text("\n".join(lines), encoding="utf-8")
    return {"path": str(path), "count": len(findings), "format": safe_format}
