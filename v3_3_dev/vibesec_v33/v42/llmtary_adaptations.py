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


_DEVICE_PORTS = {
    "router": {53: 2, 49152: 2},
    "printer": {515: 4, 631: 4, 9100: 4},
    "windows": {445: 4, 3389: 2},
    "linux": {22: 3},
    "media": {8008: 3, 8009: 2, 10001: 2},
    "api": {3000: 2, 8000: 2, 8080: 2, 8888: 2},
    "database": {3306: 5, 5432: 5, 27017: 5, 6379: 5, 1433: 5, 1521: 5},
    "network_appliance": {161: 4},
    "iot": {23: 3},
}
_DEVICE_TERMS = {
    "router": ("router", "gateway", "linksys", "asus", "netgear", "cisco", "ubiquiti", "mikrotik", "openwrt"),
    "printer": ("brother", "hp", "canon", "zebra", "lexmark", "jetdirect", "printer"),
    "windows": ("windows", "smb"),
    "linux": ("linux", "ubuntu", "debian", "centos", "fedora", "rhel", "alpine"),
    "media": ("google", "chromecast", "roku", "apple tv", "plex", "cast"),
    "api": ("swagger", "openapi", "uvicorn", "fastapi", "express", "flask", "api"),
    "network_appliance": ("cisco", "juniper", "fortinet", "palo alto", "aruba", "extreme networks"),
    "iot": ("embedded", "iot", "arduino", "esp8266", "esp32"),
}


def classify_device(asset: dict[str, Any]) -> dict[str, Any]:
    """Classify an existing asset observation; scores are hints, not identity proof."""
    metadata = asset.get("metadata", {}) if isinstance(asset, dict) else {}
    metadata = metadata if isinstance(metadata, dict) else {}
    ports = _observed_ports(asset)
    text = " ".join(_collect_observation_strings(asset)).lower()
    scores = {name: sum(weight for port, weight in mapping.items() if port in ports)
              for name, mapping in _DEVICE_PORTS.items()}
    for kind, terms in _DEVICE_TERMS.items():
        if any(term in text for term in terms):
            scores[kind] += 4
    if 80 in ports and 443 in ports:
        scores["router"] += 3
    if 445 not in ports and 22 in ports and "windows" not in text:
        scores["linux"] += 1
    if 445 in ports and "windows" in text:
        scores["windows"] += 3
    if 3389 in ports and "windows" in text:
        scores["windows"] += 2
    if 23 in ports and 445 not in ports and 22 not in ports:
        scores["iot"] += 2
    best = max(scores, key=lambda key: scores[key])
    score = scores[best]
    return {
        "device_type": best if score > 0 else "unknown",
        "confidence": "low" if score < 5 else "moderate",
        "scores": scores,
        "observed_ports": sorted(ports),
        "basis": "Heuristic classification from imported or previously observed asset metadata; verify manually.",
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
    hostnames = [value.lower() for value in _collect_observation_strings(asset)]
    return any(
        re.search(r"(?:^|[.\\s])[^.\\s]+(?:\\.local|\\.corp|\\.internal|\\.ad|\\.lan)$", host)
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
    return any(re.search(r"\\bsnmp\\b", value, re.IGNORECASE)
               for value in _collect_observation_strings(asset))


def has_ajp_evidence(asset: dict[str, Any]) -> bool:
    """Detect AJP port/banner observations; this does not contact the service."""
    if not isinstance(asset, dict):
        return False
    if 8009 in _observed_ports(asset):
        return True
    return any(re.search(r"\\bajp(?:13)?\\b", value, re.IGNORECASE)
               for value in _collect_observation_strings(asset))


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
