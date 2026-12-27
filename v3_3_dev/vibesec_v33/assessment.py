from __future__ import annotations

from collections import Counter
from urllib.parse import urlsplit


class AssessmentError(ValueError):
    """Raised when a passive assessment snapshot is invalid."""


def _origin(url: str) -> str:
    parsed = urlsplit(str(url or ""))
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise AssessmentError("The active page must be an in-scope HTTP or HTTPS page.")
    host = parsed.hostname.lower()
    port = parsed.port
    default = 80 if parsed.scheme == "http" else 443
    suffix = f":{port}" if port and port != default else ""
    if ":" in host:
        host = f"[{host}]"
    return f"{parsed.scheme}://{host}{suffix}"


def analyze_snapshot(snapshot: dict) -> dict:
    """Turn read-only DOM and response-header observations into reviewable leads.

    This function never sends requests, submits forms, executes payloads, or
    classifies an observation as a confirmed vulnerability.
    """
    if not isinstance(snapshot, dict):
        raise AssessmentError("Assessment snapshot must be an object.")

    url = str(snapshot.get("url", ""))
    target_origin = _origin(url)
    scheme = urlsplit(url).scheme.lower()
    headers_raw = snapshot.get("headers", {})
    if not isinstance(headers_raw, dict):
        headers_raw = {}
    headers = {str(key).lower(): str(value)[:1000] for key, value in headers_raw.items()}

    forms = snapshot.get("forms", [])
    resources = snapshot.get("resources", [])
    unsafe_blank_links = snapshot.get("unsafe_blank_links", 0)
    if not isinstance(forms, list):
        forms = []
    if not isinstance(resources, list):
        resources = []
    try:
        unsafe_blank_links = max(0, min(int(unsafe_blank_links), 10000))
    except (TypeError, ValueError):
        unsafe_blank_links = 0

    findings: list[dict] = []

    def add(
        key: str,
        title: str,
        severity: str,
        description: str,
        recommendation: str,
        evidence: dict,
        confidence: str = "low",
    ) -> None:
        if any(row["rule_id"] == key for row in findings):
            return
        findings.append({
            "rule_id": key,
            "title": title,
            "severity": severity,
            "confidence": confidence,
            "status": "needs_verification",
            "classification": "security_observation",
            "description": description,
            "recommendation": recommendation,
            "evidence": evidence,
            "requires_manual_verification": True,
        })

    if scheme != "https":
        add(
            "transport.http",
            "Page is not using HTTPS",
            "medium",
            "The active page URL uses HTTP. Traffic between the browser and server may be observable or modifiable on an untrusted network.",
            "Enable HTTPS with a valid certificate, redirect HTTP to HTTPS, and review proxy/load-balancer configuration.",
            {"scheme": scheme},
            "medium",
        )

    if not headers.get("content-security-policy"):
        add(
            "headers.csp_missing",
            "Content-Security-Policy was not observed",
            "low",
            "The captured main-document response did not include a Content-Security-Policy header.",
            "Design a policy around the application's required origins and scripts. Start with report-only mode and test carefully before enforcing.",
            {"header": "Content-Security-Policy", "observed": False},
        )
    else:
        csp = headers["content-security-policy"].lower()
        weak_tokens = [token for token in ("unsafe-inline", "unsafe-eval", "*") if token in csp]
        if weak_tokens:
            add(
                "headers.csp_weak_directives",
                "CSP contains permissive directives",
                "low",
                "The observed Content-Security-Policy contains directives that can weaken browser restrictions. The impact depends on the complete policy and application behavior.",
                "Review whether broad source wildcards, unsafe-inline, or unsafe-eval can be removed. Prefer nonces or hashes for script execution.",
                {"permissive_tokens": weak_tokens},
            )

    if scheme == "https" and not headers.get("strict-transport-security"):
        add(
            "headers.hsts_missing",
            "Strict-Transport-Security was not observed",
            "low",
            "The captured HTTPS main-document response did not include an HSTS header.",
            "Consider HSTS after confirming all covered hosts and subdomains support HTTPS. Avoid preload until operational readiness is established.",
            {"header": "Strict-Transport-Security", "observed": False},
        )

    if not headers.get("x-content-type-options"):
        add(
            "headers.nosniff_missing",
            "MIME-sniffing protection was not observed",
            "low",
            "The captured response did not include X-Content-Type-Options.",
            "Consider sending X-Content-Type-Options: nosniff and ensure content types are set correctly.",
            {"header": "X-Content-Type-Options", "observed": False},
        )

    csp = headers.get("content-security-policy", "").lower()
    has_frame_policy = bool(headers.get("x-frame-options")) or "frame-ancestors" in csp
    if not has_frame_policy:
        add(
            "headers.framing_missing",
            "Framing protection was not observed",
            "low",
            "Neither X-Frame-Options nor a CSP frame-ancestors directive was observed in the captured response.",
            "Set an appropriate frame-ancestors policy or X-Frame-Options value, while preserving legitimate embedding requirements.",
            {"x_frame_options": bool(headers.get("x-frame-options")), "csp_frame_ancestors": "frame-ancestors" in csp},
        )

    cors_origin = headers.get("access-control-allow-origin", "").strip()
    cors_credentials = headers.get("access-control-allow-credentials", "").strip().lower()
    if cors_origin == "*":
        add(
            "headers.cors_wildcard",
            "Wildcard CORS origin was observed",
            "info",
            "The captured response advertises Access-Control-Allow-Origin: *. This can be appropriate for public resources, but should be reviewed on endpoints that return user-specific or sensitive data.",
            "Review CORS policies endpoint by endpoint. Use explicit trusted origins for authenticated or user-specific resources and verify credential behavior in a test environment.",
            {"wildcard_origin": True, "allow_credentials": cors_credentials == "true"},
        )

    cookie_flags = snapshot.get("cookie_flags", [])
    if isinstance(cookie_flags, (list, tuple, set)) and cookie_flags:
        observed_flags = sorted({str(flag).lower() for flag in cookie_flags if str(flag).lower() in {"secure", "httponly", "samesite"}})
        if observed_flags:
            add(
                "cookies.attribute_metadata",
                "Cookie attribute metadata captured",
                "info",
                "The browser exposed some Set-Cookie attribute names. This is partial metadata and does not prove that every cookie has these attributes; cookie values were not collected.",
                "Review each cookie in an authorized staging environment. Use Secure on HTTPS cookies, HttpOnly where JavaScript access is unnecessary, and an appropriate SameSite policy.",
                {"observed_attribute_names": observed_flags, "values_collected": False},
            )

    server_header = headers.get("server", "")
    powered_by = headers.get("x-powered-by", "")
    if server_header or powered_by:
        add(
            "headers.server_disclosure",
            "Server technology header is exposed",
            "info",
            "A Server or X-Powered-By response header was observed. Version disclosure can help technology fingerprinting, but is not a vulnerability by itself.",
            "Consider minimizing unnecessary product/version details in response headers and keep server components patched.",
            {"server_header_present": bool(server_header), "x_powered_by_present": bool(powered_by)},
        )

    for index, form in enumerate(forms[:50], 1):
        if not isinstance(form, dict):
            continue
        method = str(form.get("method", "GET")).upper()[:12]
        action_scheme = str(form.get("action_scheme", scheme)).lower()
        action_origin = str(form.get("action_origin", target_origin))[:300]
        has_password = bool(form.get("has_password"))
        if scheme == "https" and action_scheme == "http":
            add(
                f"forms.insecure_action.{index}",
                "Form submits to an HTTP endpoint",
                "medium",
                "A form on the HTTPS page has an action using HTTP. Form data could be exposed or modified in transit.",
                "Move the form endpoint to HTTPS and confirm redirects do not downgrade the request.",
                {"form_index": index, "method": method, "action_scheme": action_scheme, "contains_password_field": has_password},
                "medium",
            )
        if has_password and method == "GET":
            add(
                f"forms.password_get.{index}",
                "Password field is in a GET form",
                "medium",
                "A password input appears in a GET form. GET parameters can be recorded in URLs, browser history, server logs, and referrer data.",
                "Use POST over HTTPS for authentication and sensitive form submissions. Never test with a real password during assessment.",
                {"form_index": index, "method": method, "password_field_present": True},
                "medium",
            )
        if has_password and action_origin and action_origin != target_origin:
            add(
                f"forms.password_external.{index}",
                "Password form targets another origin",
                "high",
                "A password field appears in a form whose action origin differs from the page origin. This may be intentional federation, but the destination must be verified.",
                "Verify the external destination is the intended identity provider, document the trust relationship, and ensure the form posts only to an approved HTTPS endpoint.",
                {"form_index": index, "action_origin": action_origin, "target_origin": target_origin},
                "medium",
            )
        if has_password and bool(form.get("password_autocomplete_missing")):
            add(
                f"forms.password_autocomplete.{index}",
                "Password input has no explicit autocomplete hint",
                "info",
                "A password input was observed without an explicit autocomplete attribute. This is a usability and password-manager compatibility review item, not a vulnerability by itself.",
                "Use the appropriate autocomplete token, such as current-password or new-password, based on the form's purpose.",
                {"form_index": index},
            )

    mixed_active = []
    mixed_passive = []
    for item in resources[:200]:
        if not isinstance(item, dict):
            continue
        if str(item.get("scheme", "")).lower() != "http" or scheme != "https":
            continue
        kind = str(item.get("kind", "resource")).lower()
        summary = {"kind": kind, "host": str(item.get("host", ""))[:200]}
        if kind in {"script", "iframe", "stylesheet", "object"}:
            mixed_active.append(summary)
        else:
            mixed_passive.append(summary)

    if mixed_active:
        add(
            "content.mixed_active",
            "Mixed active content was observed",
            "medium",
            "The HTTPS page loaded one or more active resources over HTTP. Browsers may block some resources and insecure scripts or frames can undermine page integrity.",
            "Serve active resources over HTTPS, remove insecure fallbacks, and verify all redirects and CDN endpoints.",
            {"resource_count": len(mixed_active), "resource_examples": mixed_active[:10]},
            "medium",
        )
    if mixed_passive:
        add(
            "content.mixed_passive",
            "Mixed passive content was observed",
            "low",
            "The HTTPS page references passive resources over HTTP, such as images. Browser handling varies and the resources may be observable or replaceable.",
            "Serve all resources over HTTPS and check third-party asset configuration.",
            {"resource_count": len(mixed_passive), "resource_examples": mixed_passive[:10]},
        )

    if unsafe_blank_links:
        add(
            "dom.blank_target_rel",
            "New-tab links may lack opener isolation",
            "low",
            "Links using target=_blank without rel=noopener or rel=noreferrer were observed.",
            "Add rel=noopener to links opened in a new tab; use noreferrer where referrer suppression is also required.",
            {"affected_link_count": unsafe_blank_links},
        )

    links = snapshot.get("links", [])
    if not isinstance(links, list):
        links = []
    route_paths = set()
    same_origin_link_count = 0
    external_link_count = 0
    for link in links[:200]:
        if not isinstance(link, dict):
            continue
        link_origin = str(link.get("origin", ""))[:300]
        pathname = str(link.get("pathname", ""))[:500]
        if link_origin == target_origin and pathname.startswith("/"):
            same_origin_link_count += 1
            route_paths.add(pathname)
        elif link_origin and link_origin != target_origin:
            external_link_count += 1

    surface = {
        "mode": "current_page_dom_inventory_only",
        "same_origin_link_count": same_origin_link_count,
        "external_link_count": external_link_count,
        "discovered_same_origin_routes": sorted(route_paths)[:100],
        "discovered_route_count": len(route_paths),
        "forms_observed": min(len(forms), 50),
        "resources_observed": min(len(resources), 200),
        "additional_requests_sent": 0,
    }

    counts = Counter(row["severity"] for row in findings)
    return {
        "classification": "vibesec_passive_assessment",
        "target_origin": target_origin,
        "url": str(snapshot.get("safe_url") or url)[:1500],
        "title": str(snapshot.get("title", ""))[:250],
        "http_status": snapshot.get("http_status"),
        "cookie_flags_observed": sorted({str(flag).lower() for flag in snapshot.get("cookie_flags", []) if str(flag).lower() in {"secure", "httponly", "samesite"}}) if isinstance(snapshot.get("cookie_flags", []), (list, tuple, set)) else [],
        "generated_at": str(snapshot.get("generated_at", ""))[:80],
        "mode": "passive_read_only",
        "pages_tested": 1,
        "active_payloads_sent": 0,
        "forms_submitted": 0,
        "credential_values_collected": False,
        "out_of_scope_requests_initiated": 0,
        "findings": findings,
        "surface": surface,
        "summary": {
            "total_observations": len(findings),
            "by_severity": {key: counts.get(key, 0) for key in ("critical", "high", "medium", "low", "info")},
            "verified_vulnerabilities": 0,
            "requires_manual_verification": len(findings),
            "discovered_same_origin_routes": surface["discovered_route_count"],
            "note": "Read-only DOM and response-header observations only. These are leads, not confirmed vulnerabilities. No exploit payloads were sent and no forms were submitted.",
        },
    }
