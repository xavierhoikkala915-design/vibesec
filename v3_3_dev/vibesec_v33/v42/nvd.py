from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


class NVDLookupError(RuntimeError):
    pass


class NVDClient:
    """Small NVD CVE API 2.0 client with bounded responses and request pacing."""

    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    MAX_RESPONSE_BYTES = 2 * 1024 * 1024

    def __init__(self, api_key: str | None = None, timeout: float = 10.0, min_interval: float = 1.5, opener=None):
        self.api_key = api_key or os.environ.get("NVD_API_KEY", "")
        self.timeout = max(2.0, min(float(timeout), 20.0))
        self.min_interval = max(1.0, min(float(min_interval), 30.0))
        self.opener = opener or urllib.request.urlopen
        self._lock = threading.Lock()
        self._last_request = 0.0

    @staticmethod
    def _cve_id(value: str) -> str:
        cve = str(value or "").upper().strip()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            raise ValueError("Enter a CVE identifier such as CVE-2024-12345.")
        return cve

    def _get(self, params: dict) -> dict:
        with self._lock:
            delay = self.min_interval - (time.monotonic() - self._last_request)
            if delay > 0:
                time.sleep(delay)
            query = urllib.parse.urlencode(params)
            request = urllib.request.Request(
                self.BASE_URL + "?" + query,
                headers={
                    "Accept": "application/json",
                    "User-Agent": "VibeSec-AI-Studio/4.2",
                    **({"apiKey": self.api_key} if self.api_key else {}),
                },
            )
            self._last_request = time.monotonic()
        try:
            with self.opener(request, timeout=self.timeout) as response:
                raw = response.read(self.MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                raise NVDLookupError("NVD rate limit reached. Wait before requesting another CVE.") from exc
            raise NVDLookupError(f"NVD returned HTTP {exc.code}.") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise NVDLookupError(f"Could not reach the NVD service: {exc}") from exc
        if len(raw) > self.MAX_RESPONSE_BYTES:
            raise NVDLookupError("NVD response exceeded the 2 MB safety limit.")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise NVDLookupError("NVD returned invalid JSON.") from exc
        if not isinstance(payload, dict):
            raise NVDLookupError("NVD returned an unexpected response.")
        return payload

    @staticmethod
    def _normalize_vulnerability(item: dict) -> dict:
        cve = item.get("cve", {}) if isinstance(item, dict) else {}
        descriptions = cve.get("descriptions", [])
        description = next(
            (str(row.get("value", "")) for row in descriptions if row.get("lang") == "en"),
            "",
        )
        metrics = cve.get("metrics", {})
        cvss = None
        cvss_version = ""
        for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            rows = metrics.get(metric_key, [])
            if rows:
                data = rows[0].get("cvssData", {})
                cvss = data.get("baseScore")
                cvss_version = str(data.get("version", ""))
                break
        weaknesses = []
        for weakness in cve.get("weaknesses", []):
            for description_row in weakness.get("description", []):
                value = str(description_row.get("value", ""))
                if value.startswith("CWE-"):
                    weaknesses.append(value)
        references = [
            str(row.get("url", ""))
            for row in cve.get("references", [])[:20]
            if row.get("url")
        ]
        return {
            "cve_id": str(cve.get("id", "")),
            "published": str(cve.get("published", "")),
            "last_modified": str(cve.get("lastModified", "")),
            "vuln_status": str(cve.get("vulnStatus", "")),
            "description": description[:8000],
            "cvss": cvss,
            "cvss_version": cvss_version,
            "weaknesses": sorted(set(weaknesses)),
            "references": references,
            "source": "NIST National Vulnerability Database",
            "requires_version_and_context_match": True,
        }

    def lookup(self, cve_id: str) -> dict:
        cve = self._cve_id(cve_id)
        payload = self._get({"cveId": cve})
        rows = payload.get("vulnerabilities", [])
        if not rows:
            raise NVDLookupError(f"{cve} was not found in the NVD response.")
        return self._normalize_vulnerability(rows[0])

    def search(self, keyword: str, limit: int = 10) -> list[dict]:
        keyword = str(keyword or "").strip()[:200]
        if not keyword:
            raise ValueError("Enter a product, version, or vulnerability keyword.")
        count = max(1, min(int(limit), 20))
        payload = self._get({"keywordSearch": keyword, "resultsPerPage": count})
        return [
            self._normalize_vulnerability(item)
            for item in payload.get("vulnerabilities", [])[:count]
        ]
