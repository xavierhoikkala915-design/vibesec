from __future__ import annotations

import difflib
import ipaddress
import re
from urllib.parse import urlsplit

from .llmtary_adaptations import calculate_cvss31, classify_device, device_evidence_indicators, device_review_focus


SERVICE_PORTS = {
    21: ("ftp", "file-transfer"),
    22: ("ssh", "remote-administration"),
    23: ("telnet", "legacy-cleartext"),
    25: ("smtp", "mail"),
    53: ("dns", "name-service"),
    80: ("http", "web"),
    110: ("pop3", "mail"),
    143: ("imap", "mail"),
    161: ("snmp", "network-management"),
    389: ("ldap", "directory"),
    443: ("https", "web-tls"),
    445: ("smb", "file-sharing"),
    465: ("smtps", "mail-tls"),
    587: ("submission", "mail"),
    636: ("ldaps", "directory-tls"),
    993: ("imaps", "mail-tls"),
    995: ("pop3s", "mail-tls"),
    1433: ("mssql", "database"),
    1521: ("oracle", "database"),
    2049: ("nfs", "file-sharing"),
    2375: ("docker", "container-api"),
    2376: ("docker-tls", "container-api"),
    3306: ("mysql", "database"),
    3389: ("rdp", "remote-administration"),
    5432: ("postgresql", "database"),
    5900: ("vnc", "remote-administration"),
    6379: ("redis", "database"),
    8080: ("http-alt", "web"),
    8443: ("https-alt", "web-tls"),
    9200: ("elasticsearch", "search"),
    27017: ("mongodb", "database"),
}

RISK_PORT_TAGS = {
    "legacy-cleartext": ("medium", "Legacy clear-text remote service; verify necessity and access controls."),
    "remote-administration": ("medium", "Remote administration service exposed; review allowlists, MFA, and patching."),
    "database": ("medium", "Database service exposed; confirm network segmentation and authentication."),
    "container-api": ("high", "Container API exposure can grant substantial control; verify it is not publicly reachable."),
    "network-management": ("medium", "Network management protocol exposed; review version and community/authentication settings."),
    "directory": ("medium", "Directory service exposed; review intended reachability and access controls."),
}


def _asset_host(address: str) -> str:
    raw = str(address or "").strip()
    if "://" in raw:
        return urlsplit(raw).hostname or ""
    return raw.split("/", 1)[0].split(":", 1)[0].strip("[]")


def classify_target(address: str) -> dict:
    host = _asset_host(address)
    if not host:
        return {"classification": "unknown", "host": "", "basis": "No host could be extracted."}
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_global:
            label = "external-public"
        elif ip.is_private or ip.is_loopback or ip.is_link_local:
            label = "internal-or-lab"
        else:
            label = "special-purpose"
        return {"classification": label, "host": host, "basis": "IP address classification; does not grant authorization."}
    except ValueError:
        lowered = host.lower().rstrip(".")
        if lowered == "localhost" or lowered.endswith(".localhost") or lowered.endswith(".local"):
            label = "internal-or-lab"
        else:
            label = "external-or-unclassified-domain"
        return {"classification": label, "host": lowered, "basis": "Hostname suffix heuristic; DNS resolution and ownership are not proven."}


def fingerprint_assets(assets: list[dict]) -> dict:
    """Phase one: build structured service and technology inventory from observations."""
    observed = []
    technology_counts: dict[str, int] = {}
    risk_hints = []
    for asset in assets[:1000]:
        if not isinstance(asset, dict):
            continue
        metadata = asset.get("metadata", {})
        if not isinstance(metadata, dict):
            metadata = {}
        ports = metadata.get("ports", [])
        if not isinstance(ports, list):
            ports = []
        services = []
        for row in ports[:500]:
            if not isinstance(row, dict):
                continue
            try:
                number = int(row.get("port", 0))
            except (TypeError, ValueError):
                number = 0
            if not 1 <= number <= 65535:
                continue
            state = str(row.get("state", "unknown")).lower()[:20]
            name, category = SERVICE_PORTS.get(number, (str(row.get("service", "unknown"))[:80].lower(), "other"))
            product = str(row.get("product", "") or "")[:120]
            version = str(row.get("version", "") or "")[:120]
            extrainfo = str(row.get("extrainfo", "") or "")[:160]
            technology = " ".join(part for part in (product, version, extrainfo) if part).strip()
            if technology:
                technology_counts[technology] = technology_counts.get(technology, 0) + 1
            service = {
                "port": number,
                "protocol": str(row.get("protocol", "tcp"))[:8],
                "state": state,
                "service": name,
                "category": category,
                "product": product,
                "version": version,
                "technology": technology,
            }
            services.append(service)
            if state == "open" and category in RISK_PORT_TAGS:
                severity, note = RISK_PORT_TAGS[category]
                risk_hints.append({
                    "asset_id": asset.get("id"),
                    "asset": asset.get("address", ""),
                    "port": number,
                    "service": name,
                    "severity_hint": severity,
                    "confidence": "contextual",
                    "title": f"Review exposed {name} service on port {number}",
                    "description": note,
                    "verified_vulnerability": False,
                })
        observed.append({
            "asset_id": asset.get("id"),
            "label": asset.get("label", ""),
            "address": asset.get("address", ""),
            "asset_type": asset.get("asset_type", ""),
            "device_classification": classify_device(asset),
            "device_evidence": device_evidence_indicators(asset),
            "device_review_focus": device_review_focus(asset),
            "target_classification": classify_target(str(asset.get("address", ""))),
            "services": services,
            "hostnames": metadata.get("hostnames", [])[:50] if isinstance(metadata.get("hostnames", []), list) else [],
            "os_hints": metadata.get("os_matches", [])[:5] if isinstance(metadata.get("os_matches", []), list) else [],
            "observed_service_count": len(services),
            "source": "imported_scan_or_researcher_asset_metadata",
        })
    return {
        "phase": "service_inventory",
        "asset_count": len(observed),
        "open_service_count": sum(1 for item in observed for service in item["services"] if service["state"] == "open"),
        "technologies": [{"name": name, "observations": count} for name, count in sorted(technology_counts.items())],
        "assets": observed,
        "risk_hints": risk_hints,
        "caveat": "Service presence and port exposure are inventory observations, not proof of a vulnerability or internet reachability.",
    }


def detect_waf_hints(headers: dict) -> list[dict]:
    """Return provider hints from response headers; never claim certainty."""
    normalized = {str(key).lower(): str(value).lower() for key, value in (headers or {}).items()}
    combined = " ".join(normalized.values()) + " " + " ".join(normalized.keys())
    candidates = (
        ("cloudflare", r"cloudflare|cf-ray|cf-cache-status"),
        ("akamai", r"akamai|akamaighost|akamai-ghost"),
        ("imperva", r"imperva|incap_ses|visid_incap"),
        ("sucuri", r"sucuri|x-sucuri"),
        ("fastly", r"fastly|x-served-by"),
        ("aws-cloudfront-or-waf", r"cloudfront|awselb|x-amzn"),
    )
    result = []
    for provider, pattern in candidates:
        if re.search(pattern, combined):
            result.append({
                "provider_hint": provider,
                "confidence": "low",
                "basis": "Observed HTTP response headers",
                "verified_waf": False,
            })
    return result


def deduplicate_findings(findings: list[dict], threshold: float = 0.90) -> dict:
    """Group near-identical titles for review without deleting any evidence."""
    threshold = max(0.75, min(float(threshold), 0.99))
    groups: list[dict] = []
    for row in findings[:5000]:
        if not isinstance(row, dict):
            continue
        title = re.sub(r"\s+", " ", str(row.get("title", "")).lower()).strip()
        cve = str(row.get("cve_id", "")).upper().strip()
        asset = str(row.get("asset_id") or row.get("asset") or "").lower()
        chosen = None
        for group in groups:
            same_cve = cve and cve == group["cve_id"]
            same_asset = asset == group["asset_key"]
            ratio = difflib.SequenceMatcher(None, title, group["normalized_title"]).ratio()
            if (same_cve and (same_asset or not asset or not group["asset_key"])) or (same_asset and ratio >= threshold):
                chosen = group
                break
        if chosen is None:
            groups.append({
                "normalized_title": title,
                "asset_key": asset,
                "cve_id": cve,
                "primary": row,
                "duplicates": [],
            })
        else:
            chosen["duplicates"].append(row)
    return {
        "groups": groups,
        "unique_count": len(groups),
        "duplicate_count": sum(len(item["duplicates"]) for item in groups),
        "note": "Similarities are review suggestions only. Original findings and evidence are retained.",
    }


def prioritize_findings(findings: list[dict]) -> list[dict]:
    confidence_weight = {
        "confirmed": 1.0, "high": 0.85, "medium": 0.65,
        "low": 0.4, "needs verification": 0.35,
        "contextual": 0.25, "unknown": 0.2,
    }
    severity_weight = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    output = []
    for row in findings[:5000]:
        if not isinstance(row, dict):
            continue
        severity = str(row.get("severity", "info")).lower()
        confidence = str(row.get("confidence", "unknown")).lower()
        try:
            cvss = float(row.get("cvss") or 0)
        except (TypeError, ValueError):
            cvss = 0.0
        if not cvss and row.get("cvss_vector"):
            calculated = calculate_cvss31(str(row.get("cvss_vector")))
            if calculated is not None:
                cvss = calculated
        cvss = max(0.0, min(cvss, 10.0))
        # CVSS is a severity metric, not a probability; confidence remains a separate factor.
        score = round((cvss * 10 if cvss else severity_weight.get(severity, 1) * 12) * confidence_weight.get(confidence, 0.2), 2)
        output.append({
            **row,
            "risk_priority_score": score,
            "risk_priority_note": "Heuristic triage score; not a replacement for CVSS or researcher judgment.",
        })
    return sorted(output, key=lambda item: (item["risk_priority_score"], float(item.get("cvss") or 0)), reverse=True)


def build_attack_chains(findings: list[dict]) -> list[dict]:
    """Group findings sharing an asset or a CVE as reviewable relationships."""
    by_asset: dict[str, list[dict]] = {}
    by_cve: dict[str, list[dict]] = {}
    for row in findings[:5000]:
        if not isinstance(row, dict):
            continue
        asset_id = str(row.get("asset_id") or row.get("asset") or "")
        cve = str(row.get("cve_id") or "").upper()
        if asset_id:
            by_asset.setdefault(asset_id, []).append(row)
        if cve:
            by_cve.setdefault(cve, []).append(row)
    chains = []
    for key, rows in by_asset.items():
        if len(rows) > 1:
            chains.append({
                "chain_type": "shared-asset",
                "key": key,
                "finding_ids": [row.get("id") for row in rows],
                "finding_titles": [row.get("title", "") for row in rows],
                "relationship_confidence": "contextual",
            })
    for key, rows in by_cve.items():
        if len(rows) > 1:
            chains.append({
                "chain_type": "shared-cve",
                "key": key,
                "finding_ids": [row.get("id") for row in rows],
                "finding_titles": [row.get("title", "") for row in rows],
                "relationship_confidence": "contextual",
            })
    return chains


def phase_two_cve_candidates(phase_one: dict, nvd_client, max_queries: int = 3) -> dict:
    """Phase two: ask NVD for candidate records tied to detected product/version strings."""
    queries = []
    seen = set()
    for item in phase_one.get("technologies", []):
        name = str(item.get("name", "")).strip()
        if name and name.lower() not in seen:
            seen.add(name.lower())
            queries.append(name)
        if len(queries) >= max(1, min(int(max_queries), 5)):
            break
    matches = []
    errors = []
    for query in queries:
        try:
            results = nvd_client.search(query, limit=5)
            matches.append({
                "technology": query,
                "candidates": results,
                "requires_exact_version_and_configuration_review": True,
            })
        except Exception as exc:
            errors.append({"technology": query, "error": str(exc)[:300]})
    return {
        "phase": "cve_correlation",
        "queries": queries,
        "matches": matches,
        "errors": errors,
        "caveat": "NVD keyword matches are candidates only. A CVE is not applicable until product, version, configuration, and affected conditions are verified.",
    }


def analyze_engagement(assets: list[dict], findings: list[dict], nvd_client=None, include_nvd: bool = False) -> dict:
    phase_one = fingerprint_assets(assets)
    prioritized = prioritize_findings(findings)
    deduplicated = deduplicate_findings(findings)
    chains = build_attack_chains(findings)
    phase_two = phase_two_cve_candidates(phase_one, nvd_client) if include_nvd and nvd_client else {
        "phase": "cve_correlation",
        "status": "not_requested",
        "caveat": "Request NVD matching separately to avoid sending product/version queries without the operator's knowledge.",
    }
    return {
        "phase_one": phase_one,
        "phase_two": phase_two,
        "prioritized_findings": prioritized,
        "deduplication": deduplicated,
        "attack_chains": chains,
    }
