#!/usr/bin/env python3
"""Static checks for the VibeSec public website."""
from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent


class PageAudit(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.fragments: list[str] = []
        self.local_paths: list[str] = []
        self.errors: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        element_id = values.get("id")
        if element_id:
            if element_id in self.ids:
                self.errors.append(f"duplicate id: {element_id}")
            self.ids.add(element_id)

        if tag == "a":
            href = values.get("href") or ""
            if href.startswith("#") and len(href) > 1:
                self.fragments.append(href[1:])
            elif href.startswith("./"):
                self.local_paths.append(href[2:].split("#", 1)[0])
            elif href.startswith("/") and not href.startswith("//"):
                self.local_paths.append(href.lstrip("/"))

            if values.get("target") == "_blank":
                rel = set((values.get("rel") or "").lower().split())
                if not {"noopener", "noreferrer"}.issubset(rel):
                    self.errors.append(f"target=_blank link missing noopener/noreferrer: {href}")


def audit_page(path: Path) -> list[str]:
    parser = PageAudit()
    parser.feed(path.read_text(encoding="utf-8"))
    errors = [f"{path.name}: {item}" for item in parser.errors]
    for fragment in parser.fragments:
        if fragment not in parser.ids:
            errors.append(f"{path.name}: missing in-page target #{fragment}")
    for local_path in parser.local_paths:
        if local_path and not (ROOT / local_path).is_file():
            errors.append(f"{path.name}: missing local file {local_path}")
    return errors


def main() -> int:
    required_files = [
        ROOT / "index.html",
        ROOT / "privacy.html",
        ROOT / "config.js",
        ROOT / "_headers",
        ROOT / "README.md",
        ROOT / "robots.txt",
        ROOT / "sitemap.xml",
    ]
    missing = [str(path.relative_to(REPO)) for path in required_files if not path.is_file()]
    if missing:
        print("Missing website files:", ", ".join(missing))
        return 1

    errors: list[str] = []
    for page in (ROOT / "index.html", ROOT / "privacy.html"):
        errors.extend(audit_page(page))

    html = (ROOT / "index.html").read_text(encoding="utf-8")
    config = (ROOT / "config.js").read_text(encoding="utf-8")
    expected_ids = {
        "ethicalads-slot", "direct-sponsor", "support-once", "support-monthly",
        "payment-notice", "sponsor-inquiry", "support", "features", "sponsors",
    }
    parsed = PageAudit()
    parsed.feed(html)
    absent = sorted(expected_ids - parsed.ids)
    if absent:
        errors.append("homepage missing required elements: " + ", ".join(absent))
    for key in (
        "stripeOneTimeUrl", "stripeMonthlyUrl", "ethicalAdsPublisher",
        "sponsorInquiryUrl", "sponsorName", "sponsorDescription", "sponsorUrl",
    ):
        if not re.search(r"\\b" + re.escape(key) + r"\\s*:", config):
            errors.append(f"public config missing key: {key}")
    if re.search(r"(?:sk_live_|sk_test_|whsec_|gh[pousr]_[A-Za-z0-9]{20,})", config):
        errors.append("secret-like credential found in public config.js")
    if "if (publisher)" not in html or "media.ethicalads.io/media/client/ethicalads.min.js" not in html:
        errors.append("EthicalAds must only be loaded through the opt-in publisher configuration")
    if "Stripe-hosted checkout" not in html:
        errors.append("homepage must disclose hosted checkout")

    node = shutil.which("node")
    if not node:
        errors.append("Node.js is required to validate the website JavaScript")
    else:
        result = subprocess.run([node, "--check", str(ROOT / "config.js")], capture_output=True, text=True)
        if result.returncode:
            errors.append("config.js syntax error: " + result.stderr.strip())
        script_blocks = re.findall(r"<script>([\\s\\S]*?)</script>", html)
        if not script_blocks:
            errors.append("homepage inline JavaScript block was not found")
        for index, script in enumerate(script_blocks):
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8") as temp:
                temp.write(script)
                temp.flush()
                result = subprocess.run([node, "--check", temp.name], capture_output=True, text=True)
            if result.returncode:
                errors.append(f"inline script {index + 1} syntax error: {result.stderr.strip()}")

    if errors:
        print("\\n".join("- " + error for error in errors))
        return 1

    print("Website validation passed.")
    print("Checked: required assets, links, fragments, security attributes, public config, and JavaScript syntax.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
