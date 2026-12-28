from __future__ import annotations

import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Callable
from urllib.parse import urlsplit

from .command_engine import CommandPolicyError, normalize_target


class ReconError(RuntimeError):
    pass


def resolve_dns(target: str, scope_check: Callable[[str], bool]) -> dict:
    """Resolve a target with the host OS resolver; no custom DNS server is queried."""
    host, origin = normalize_target(target)
    if scope_check is None or scope_check(origin) is not True:
        raise CommandPolicyError("DNS recon is limited to exact origins in Scope Manager.")
    try:
        rows = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ReconError(f"System DNS lookup failed: {exc}") from exc
    addresses = sorted({row[4][0] for row in rows})
    return {
        "target": host,
        "origin": origin,
        "addresses": addresses,
        "reverse_name": socket.getfqdn(host),
        "observed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "classification": "system_resolver_observation",
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def inspect_http_headers(
    target: str,
    *,
    approved: bool,
    scope_check: Callable[[str], bool],
    timeout: float = 8.0,
) -> dict:
    """Issue one approved HEAD request and refuse redirects to other origins."""
    if approved is not True:
        raise CommandPolicyError("Review and approve the exact HTTP header request first.")
    _host, origin = normalize_target(target)
    if scope_check is None or scope_check(origin) is not True:
        raise CommandPolicyError("HTTP inspection is limited to exact origins in Scope Manager.")
    request = urllib.request.Request(origin + "/", method="HEAD", headers={"User-Agent": "VibeSec-4.2-Authorized-Assessment"})
    opener = urllib.request.build_opener(_NoRedirect)
    response = None
    try:
        response = opener.open(request, timeout=max(1.0, min(float(timeout), 20.0)))
    except urllib.error.HTTPError as exc:
        # HTTPError also carries the response status and headers, including 3xx.
        response = exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise ReconError(f"HTTP header request failed: {exc}") from exc
    try:
        headers = response.headers
        safe_headers = {}
        for key in (
            "content-security-policy", "strict-transport-security",
            "x-content-type-options", "x-frame-options", "referrer-policy",
            "permissions-policy", "content-type", "server", "date",
            "access-control-allow-origin", "access-control-allow-methods",
        ):
            value = headers.get(key)
            if value:
                safe_headers[key] = str(value)[:1000]
        # Cookie values are never recorded. Attribute names are a partial
        # observation only, because HEAD responses may omit Set-Cookie.
        cookie_attributes = []
        for cookie in headers.get_all("Set-Cookie", []) or []:
            cookie_attributes.extend(
                part.strip().split("=", 1)[0].lower()
                for part in str(cookie).split(";")[1:]
                if part.strip()
            )
        return {
            "url": origin + "/",
            "status": int(getattr(response, "code", getattr(response, "status", 0)) or 0),
            "headers": safe_headers,
            "cookie_attribute_names": sorted(set(cookie_attributes)),
            "redirects_followed": False,
            "observed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "classification": "approved_single_head_request",
        }
    finally:
        try:
            response.close()
        except Exception:
            pass


def inspect_tls_certificate(
    target: str,
    *,
    approved: bool,
    scope_check: Callable[[str], bool],
    timeout: float = 6.0,
) -> dict:
    """Read the peer certificate over one verified TLS handshake on port 443."""
    if approved is not True:
        raise CommandPolicyError("Review and approve the TLS certificate check first.")
    host, origin = normalize_target(target)
    if urlsplit(origin).scheme != "https":
        raise CommandPolicyError("TLS certificate inspection requires an HTTPS target origin.")
    if scope_check is None or scope_check(origin) is not True:
        raise CommandPolicyError("TLS inspection is limited to exact HTTPS origins in Scope Manager.")
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=max(1.0, min(float(timeout), 15.0))) as raw:
            with context.wrap_socket(raw, server_hostname=host) as wrapped:
                cert = wrapped.getpeercert()
                cipher = wrapped.cipher()
                return {
                    "target": host,
                    "origin": origin,
                    "tls_version": wrapped.version(),
                    "cipher": cipher[0] if cipher else "",
                    "cipher_bits": cipher[2] if cipher else 0,
                    "subject": cert.get("subject", ()),
                    "issuer": cert.get("issuer", ()),
                    "subject_alt_names": cert.get("subjectAltName", ()),
                    "not_before": cert.get("notBefore", ""),
                    "not_after": cert.get("notAfter", ""),
                    "verified_by_system_trust_store": True,
                    "observed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "classification": "approved_tls_handshake",
                }
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        raise ReconError(f"TLS certificate inspection failed: {exc}") from exc
