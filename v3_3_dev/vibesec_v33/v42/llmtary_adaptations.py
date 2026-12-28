"""Selected LLMtary analysis utilities adapted for VibeSec's Python backend.

Upstream: https://github.com/chetstriker/LLMtary
Adapted from LLMtary's device_classifier.dart, cvss_calculator.dart,
and subdomain_takeover_fingerprints.dart.

Copyright (c) 2026 sooryathejas. Licensed under the MIT License.
See third_party/licenses/LLMtary-MIT.txt and THIRD_PARTY_NOTICES.md.

These helpers classify observations and calculate risk metadata only. They do
not initiate network traffic or prove exploitability.
"""

from __future__ import annotations

import ipaddress
import re
from decimal import Decimal, ROUND_CEILING
from typing import Any


_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_IMPACT = {"N": 0.0, "L": 0.22, "H": 0.56}
_CVSS_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.50},
}


def calculate_cvss31(vector: str) -> float | None:
    """Calculate a CVSS v3.1 base score from a complete vector string."""
    parts = str(vector or "").strip().split("/")
    if not parts or parts[0] != "CVSS:3.1":
        return None
    metrics: dict[str, str] = {}
    for item in parts[1:]:
        if ":" not in item:
            return None
        key, value = item.split(":", 1)
        if key in metrics:
            return None
        metrics[key] = value
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if set(metrics) != required:
        return None
    scope = metrics["S"]
    if scope not in _CVSS_PR:
        return None
    try:
        av, ac = _CVSS_AV[metrics["AV"]], _CVSS_AC[metrics["AC"]]
        pr = _CVSS_PR[scope][metrics["PR"]]
        ui = _CVSS_UI[metrics["UI"]]
        c, i, a = (_CVSS_IMPACT[metrics[k]] for k in ("C", "I", "A"))
    except KeyError:
        return None

    iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a)
    if iss == 0:
        return 0.0
    if scope == "U":
        impact = 6.42 * iss
        raw = min(impact + 8.22 * av * ac * pr * ui, 10.0)
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        raw = min(1.08 * (impact + 8.22 * av * ac * pr * ui), 10.0)
    return float((Decimal(str(raw)) * 10).quantize(Decimal("1"), rounding=ROUND_CEILING) / 10)


def cvss31_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


_DEVICE_TYPES = (
    "router",
    "printer",
    "windows_workstation",
    "windows_server",
    "linux_server",
    "media_device",
    "api_server",
    "database_server",
    "network_appliance",
    "iot_device",
)

_DEVICE_TEXT_TERMS = {
    "router": ("router", "gateway", "linksys", "asus", "netgear", "cisco", "ubiquiti", "mikrotik", "openwrt"),
    "printer": ("brother", "hp", "canon", "zebra", "lexmark", "jetdirect", "printer", "ipp"),
    "windows": ("windows",),
    "linux": ("linux", "ubuntu", "debian", "centos", "fedora", "rhel", "alpine"),
    "media_device": ("google", "chromecast", "roku", "apple tv", "plex", "cast"),
    "api_server": ("swagger", "openapi", "uvicorn", "fastapi", "express", "flask", "api"),
    "network_appliance": ("cisco", "juniper", "fortinet", "palo alto", "aruba", "extreme networks"),
    "iot_device": ("embedded", "iot", "arduino", "esp8266", "esp32"),
}

_DATABASE_PORTS = {3306, 5432, 27017, 6379, 1433, 1521}
_API_PORTS = {3000, 8000, 8080, 8888}
_LINUX_OS_TERMS = ("linux", "ubuntu", "debian", "centos", "fedora", "rhel", "alpine")
_WINDOWS_SERVER_TERMS = (
    "windows server", "server 2016", "server 2019", "server 2022",
    "server 2012", "server 2008",
)


def _contains_observed_term(text: str, terms: tuple[str, ...]) -> bool:
    """Match a term as a token/phrase to avoid short substrings like 'hp' in 'https'."""
    lowered = text.lower()
    return any(
        re.search(r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])", lowered)
        for term in terms
    )


def _nested_observation_value(asset: dict[str, Any], key: str) -> Any:
    if key in asset:
        return asset[key]
    metadata = asset.get("metadata")
    if isinstance(metadata, dict) and key in metadata:
        return metadata[key]
    device = asset.get("device")
    if isinstance(device, dict) and key in device:
        return device[key]
    return None


def classify_device(asset: dict[str, Any]) -> dict[str, Any]:
    """Classify an observed asset using LLMtary-style weighted port/banner heuristics."""
    asset = asset if isinstance(asset, dict) else {}
    ports = _observed_ports(asset)
    text = " ".join(_collect_observation_strings(asset)).lower()
    device = asset.get("device") if isinstance(asset.get("device"), dict) else {}
    os_value = str(device.get("os") or asset.get("os") or "")
    os_text = os_value.lower()
    address = str(
        device.get("ip_address") or device.get("ip") or device.get("address")
        or asset.get("address") or asset.get("ip_address") or asset.get("ip") or ""
    )
    base_scores = {kind: 0 for kind in _DEVICE_TYPES}

    # Router
    router = 0
    if 80 in ports and 443 in ports:
        router += 3
    if 53 in ports:
        router += 2
    if 49152 in ports:
        router += 2
    router_text = _contains_observed_term(text, _DEVICE_TEXT_TERMS["router"])
    try:
        ip = ipaddress.ip_address(address.strip("[] "))
        if (
            isinstance(ip, ipaddress.IPv4Address)
            and str(ip).split(".")[-1] in {"1", "254"}
            and (ports.intersection({53, 80, 443, 49152}) or router_text)
        ):
            router += 3
    except ValueError:
        pass
    if router_text:
        router += 4
    base_scores["router"] = router

    # Printer
    printer = sum(weight for port, weight in ((515, 4), (631, 4), (9100, 4)) if port in ports)
    if _contains_observed_term(text, _DEVICE_TEXT_TERMS["printer"]):
        printer += 4
    base_scores["printer"] = printer

    # Windows workstation/server
    windows_base = 0
    smb_rows = _nested_observation_value(asset, "smb_findings")
    if 445 in ports:
        windows_base += 4
    if isinstance(smb_rows, list) and smb_rows:
        windows_base += 3
    if _contains_observed_term(text, _DEVICE_TEXT_TERMS["windows"]):
        windows_base += 3
    if _contains_observed_term(os_text, _DEVICE_TEXT_TERMS["windows"]):
        windows_base += 2
    is_windows_server = 3389 in ports or _contains_observed_term(text, _WINDOWS_SERVER_TERMS)
    if windows_base > 0:
        if is_windows_server:
            base_scores["windows_server"] = windows_base + 2
            base_scores["windows_workstation"] = windows_base
        else:
            base_scores["windows_workstation"] = windows_base + 1
            base_scores["windows_server"] = windows_base

    # Linux server
    linux = 0
    windows_observed = _contains_observed_term(text, _DEVICE_TEXT_TERMS["windows"])
    if 22 in ports:
        linux += 3
        if 445 not in ports and not windows_observed:
            linux += 1
    ttl = str(_nested_observation_value(asset, "ttl") or "")
    if "64" in ttl and (22 in ports or _contains_observed_term(os_text, _LINUX_OS_TERMS)):
        linux += 2
    if _contains_observed_term(os_text, _LINUX_OS_TERMS):
        linux += 3
    base_scores["linux_server"] = linux

    # Media device
    media = sum(weight for port, weight in ((8008, 3), (8009, 2), (10001, 2)) if port in ports)
    if _contains_observed_term(text, _DEVICE_TEXT_TERMS["media_device"]):
        media += 4
    base_scores["media_device"] = media

    # API server
    api_ports = ports.intersection(_API_PORTS)
    api = 2 * len(api_ports)
    if _contains_observed_term(text, _DEVICE_TEXT_TERMS["api_server"]):
        api += 4
    base_scores["api_server"] = api

    # Database server
    base_scores["database_server"] = 5 * len(ports.intersection(_DATABASE_PORTS))

    # Network appliance
    network = 4 if 161 in ports else 0
    if _contains_observed_term(text, _DEVICE_TEXT_TERMS["network_appliance"]):
        network += 4
    base_scores["network_appliance"] = network

    # IoT
    iot = 0
    if 23 in ports:
        iot += 3
        if 445 not in ports and 22 not in ports:
            iot += 2
    if _contains_observed_term(text, _DEVICE_TEXT_TERMS["iot_device"]):
        iot += 4
    base_scores["iot_device"] = iot

    # Preserve the deterministic priority order used by LLMtary for ties.
    winner = max(_DEVICE_TYPES, key=lambda kind: base_scores[kind])
    best_score = base_scores[winner]
    return {
        "device_type": winner if best_score > 0 else "unknown",
        "confidence": "low" if best_score < 5 else ("moderate" if best_score < 9 else "high"),
        "scores": base_scores,
        "observed_ports": sorted(ports),
        "basis": "Heuristic classification from imported or previously observed asset metadata; verify manually.",
    }


_DEVICE_REVIEW_FOCUS = {
    "router": [
        "Review the exposure and access controls of management interfaces.",
        "Inventory firmware and correlate exact model/version data with advisories.",
        "Review TLS, HTTP security headers, DNS, and recorded SNMP configuration.",
    ],
    "printer": [
        "Review IPP, LPD, and JetDirect exposure and whether each service is required.",
        "Check firmware support status and published security advisories.",
        "Review administrative interface access controls and network segmentation.",
    ],
    "windows_workstation": [
        "Review observed SMB/RDP exposure and intended network reachability.",
        "Correlate exact Windows edition/build observations with security advisories.",
        "Review endpoint hardening and domain-join evidence with the system owner.",
    ],
    "windows_server": [
        "Review observed SMB/RDP/LDAP/Kerberos exposure and intended reachability.",
        "Correlate exact Windows Server version/build observations with security advisories.",
        "Review directory-service role and administrative network segmentation.",
    ],
    "linux_server": [
        "Review observed SSH and application-service exposure.",
        "Correlate distribution/release and package versions with security advisories.",
        "Review local hardening evidence supplied by the system owner.",
    ],
    "media_device": [
        "Review media-control and discovery service exposure.",
        "Check firmware support status and vendor security advisories.",
        "Review device isolation from workstations and sensitive networks.",
    ],
    "api_server": [
        "Review API authentication, authorization, and documented endpoint inventory.",
        "Review CORS, JWT/OAuth configuration, rate limits, and error-data exposure.",
        "Review OpenAPI/Swagger publication and sensitive-data handling.",
    ],
    "database_server": [
        "Review database listener reachability and network segmentation.",
        "Check exact database product/version and security advisory applicability.",
        "Review authentication, TLS, backup, and audit configuration evidence.",
    ],
    "network_appliance": [
        "Review management-plane exposure and administrative access controls.",
        "Review recorded SNMP version/configuration and restrict management access.",
        "Correlate exact model/firmware data with vendor advisories.",
    ],
    "iot_device": [
        "Review embedded-device management service exposure and isolation.",
        "Check firmware support status and vendor security advisories.",
        "Review default-configuration risks with the system owner; do not attempt credentials.",
    ],
    "unknown": [
        "Improve service/version observations before choosing specialist review paths.",
        "Review all exposed listeners and whether they are required.",
        "Correlate exact product/version evidence with vendor advisories.",
    ],
}


def device_review_focus(asset: dict[str, Any]) -> dict[str, Any]:
    """Return safe, non-invasive review areas based on the heuristic device class."""
    classification = classify_device(asset)
    device_type = classification["device_type"]
    return {
        "device_type": device_type,
        "focus_areas": list(_DEVICE_REVIEW_FOCUS.get(device_type, _DEVICE_REVIEW_FOCUS["unknown"])),
        "automation": "manual_review_only",
        "basis": "Suggested review checklist only; no credential, exploit, or network actions are initiated.",
    }


_TAKEOVER_SIGNATURES = {
    "Azure App Service": ("azurewebsites.net", "404 Web Site not found"),
    "GitHub Pages": ("github.io", "There isn't a GitHub Pages site here"),
    "AWS S3": ("s3.amazonaws.com", "NoSuchBucket"),
    "Netlify": ("netlify.app", "Not Found - Request ID"),
    "Heroku": ("herokuapp.com", "No such app"),
    "Fastly": ("fastly.net", "Fastly error: unknown domain"),
    "Shopify": ("myshopify.com", "Sorry, this shop is currently unavailable"),
    "Tumblr": ("tumblr.com", "Whatever you were looking for doesn't currently exist"),
    "WP Engine": ("wpenginepowered.com", "The site you were looking for couldn't be found"),
    "Surge.sh": ("surge.sh", "project not found"),
    "ReadTheDocs": ("readthedocs.io", "unknown to Read the Docs"),
    "Vercel": ("vercel.app", "The deployment could not be found"),
}


def detect_subdomain_takeover_candidate(cname: str, response_body: str) -> dict[str, str] | None:
    """Match known unclaimed-host signatures in supplied evidence; no HTTP requests."""
    host = str(cname or "").lower()
    body = str(response_body or "").lower()
    for provider, (pattern, signature) in _TAKEOVER_SIGNATURES.items():
        if pattern in host and signature.lower() in body:
            return {
                "provider": provider,
                "confidence": "low",
                "status": "candidate_requires_manual_verification",
                "evidence": f"CNAME matched {pattern}; response body matched the known provider signature.",
                "verified_vulnerability": "false",
            }
    return None


def classify_target_ip(address: str) -> str:
    """Classify an IP literal only; does not resolve names or grant authorization."""
    try:
        ip = ipaddress.ip_address(str(address).strip("[] "))
    except ValueError:
        return "not_an_ip_literal"
    if ip.is_global:
        return "external_public"
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        return "internal_or_lab"
    return "special_purpose"


def _observed_ports(asset: dict[str, Any]) -> set[int]:
    """Extract bounded port observations from VibeSec or LLMtary-shaped assets."""
    if not isinstance(asset, dict):
        return set()
    metadata = asset.get("metadata", {})
    metadata = metadata if isinstance(metadata, dict) else {}
    rows: list[Any] = []
    for candidate in (metadata.get("ports"), asset.get("open_ports")):
        if isinstance(candidate, list):
            rows.extend(candidate[:500])
    ports: set[int] = set()
    for row in rows[:1000]:
        raw = row.get("port", 0) if isinstance(row, dict) else row
        try:
            port = int(raw)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            ports.add(port)
    return ports


def _collect_observation_strings(value: Any, *, limit: int = 2000) -> list[str]:
    """Collect bounded strings from nested scan/asset data without trusting its shape."""
    found: list[str] = []
    stack = [value]
    while stack and len(found) < limit:
        current = stack.pop()
        if isinstance(current, str):
            if current:
                found.append(current[:2000])
        elif isinstance(current, dict):
            stack.extend(list(current.values())[:500])
        elif isinstance(current, list):
            stack.extend(current[:500])
    return found


def has_active_directory_indicators(asset: dict[str, Any]) -> bool:
    """Return a low-confidence AD candidate signal from existing observations."""
    if not isinstance(asset, dict):
        return False
    ports = _observed_ports(asset)
    if ports.intersection({88, 389, 636, 3268, 3269}):
        return True
    smb_rows = asset.get("smb_findings")
    metadata = asset.get("metadata", {})
    if not isinstance(smb_rows, list) and isinstance(metadata, dict):
        smb_rows = metadata.get("smb_findings")
    if isinstance(smb_rows, list):
        for entry in smb_rows[:200]:
            if isinstance(entry, dict):
                domain = str(entry.get("domain") or entry.get("workgroup") or "").strip().upper()
                if domain and domain != "WORKGROUP":
                    return True
    text = " ".join(_collect_observation_strings(asset)).lower()
    if "windows" in text and isinstance(smb_rows, list) and bool(smb_rows):
        return True
    hostnames = [value.strip().lower().rstrip(".") for value in _collect_observation_strings(asset)]
    return any(
        not any(char in host for char in ("/", ":", " "))
        and host.endswith((".local", ".corp", ".internal", ".ad", ".lan"))
        for host in hostnames
    )


def has_ipv6_evidence(asset: dict[str, Any]) -> bool:
    """Detect syntactically valid IPv6 literals in existing asset observations."""
    if not isinstance(asset, dict):
        return False
    pattern = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f:]{0,4}(?![0-9A-Fa-f:])")
    for value in _collect_observation_strings(asset):
        for candidate in pattern.findall(value):
            try:
                if isinstance(ipaddress.ip_address(candidate), ipaddress.IPv6Address):
                    return True
            except ValueError:
                continue
    return False


def has_snmp_evidence(asset: dict[str, Any]) -> bool:
    """Detect SNMP port/banner observations; this does not query an SNMP service."""
    if not isinstance(asset, dict):
        return False
    if _observed_ports(asset).intersection({161, 162}):
        return True
    return any("snmp" in value.lower() for value in _collect_observation_strings(asset))


def has_ajp_evidence(asset: dict[str, Any]) -> bool:
    """Detect AJP port/banner observations; this does not contact the service."""
    if not isinstance(asset, dict):
        return False
    if 8009 in _observed_ports(asset):
        return True
    return any("ajp" in value.lower() for value in _collect_observation_strings(asset))


def device_evidence_indicators(asset: dict[str, Any]) -> dict[str, Any]:
    """Build low-confidence protocol/environment hints from pre-existing observations."""
    return {
        "active_directory_candidate": has_active_directory_indicators(asset),
        "ipv6_observed": has_ipv6_evidence(asset),
        "snmp_observed": has_snmp_evidence(asset),
        "ajp_observed": has_ajp_evidence(asset),
        "confidence": "low",
        "basis": "Heuristics over stored scan/import metadata only; no network requests are made.",
        "verified": False,
    }
