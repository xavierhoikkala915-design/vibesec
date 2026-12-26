from __future__ import annotations

from urllib.parse import urlsplit


def analyze_response_headers(snapshot: dict) -> dict:
    """Report passive header observations without declaring a vulnerability."""
    headers = snapshot.get("headers", {}) if isinstance(snapshot, dict) else {}
    headers = {str(k).lower(): str(v) for k, v in headers.items()} if isinstance(headers, dict) else {}
    url = str(snapshot.get("url", ""))
    status = snapshot.get("status")
    is_https = urlsplit(url).scheme.lower() == "https"
    checks = []

    def check(key: str, title: str, severity: str, detail: str, recommendation: str):
        value = headers.get(key, "")
        checks.append({
            "title": title,
            "severity": severity,
            "status": "observed" if value else "not_observed",
            "observed_value": value[:500],
            "detail": detail if value else "This header was not present in the captured main-document response.",
            "recommendation": recommendation,
            "confidence": "informational",
            "requires_manual_verification": True,
        })

    check("content-security-policy", "Content Security Policy", "low",
          "A Content-Security-Policy header was observed.",
          "Define a restrictive policy appropriate to the application and test it in report-only mode before enforcement.")
    check("x-content-type-options", "MIME sniffing protection", "low",
          "X-Content-Type-Options was observed.",
          "Consider sending X-Content-Type-Options: nosniff where appropriate.")
    check("referrer-policy", "Referrer policy", "info",
          "A Referrer-Policy header was observed.",
          "Choose a policy that limits unnecessary referrer data while preserving application behavior.")
    if is_https:
        check("strict-transport-security", "HTTP Strict Transport Security", "info",
              "Strict-Transport-Security was observed on an HTTPS document.",
              "Consider HSTS after confirming every covered subdomain supports HTTPS.")

    has_frame_policy = bool(headers.get("x-frame-options")) or "frame-ancestors" in headers.get("content-security-policy", "").lower()
    checks.append({
        "title": "Framing protection",
        "severity": "low" if not has_frame_policy else "info",
        "status": "observed" if has_frame_policy else "not_observed",
        "observed_value": headers.get("x-frame-options", "") or ("CSP frame-ancestors present" if has_frame_policy else ""),
        "detail": "A framing control was observed." if has_frame_policy else "No X-Frame-Options or CSP frame-ancestors directive was observed in the captured response.",
        "recommendation": "Define an appropriate framing policy and verify legitimate embedding requirements.",
        "confidence": "informational",
        "requires_manual_verification": True,
    })
    flags = set(snapshot.get("cookie_flags", []))
    checks.append({
        "title": "Cookie attribute visibility",
        "severity": "info",
        "status": "partial" if flags else "not_observed",
        "observed_value": ", ".join(sorted(flags)),
        "detail": "Only cookie attribute names were recorded; cookie values were never collected. Browser response APIs may not expose every Set-Cookie header.",
        "recommendation": "Review Secure, HttpOnly, and SameSite attributes in an authorized browser or server-side configuration review.",
        "confidence": "low",
        "requires_manual_verification": True,
    })

    not_observed = sum(1 for row in checks if row["status"] == "not_observed")
    return {
        "url": url,
        "http_status": status,
        "checks": checks,
        "summary": {
            "total_checks": len(checks),
            "not_observed": not_observed,
            "note": "Passive observations only. Missing headers are not automatically vulnerabilities; verify application context and impact."
        },
        "classification": "security_header_review",
    }
