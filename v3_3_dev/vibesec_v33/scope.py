from __future__ import annotations

import ipaddress
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit


class ScopeError(ValueError):
    pass


def normalize_origin(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ScopeError("Enter a complete http:// or https:// origin.")
    parsed = urlsplit(value.strip())
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ScopeError("Scope entries must use a complete http:// or https:// URL.")
    if parsed.username or parsed.password:
        raise ScopeError("Do not put credentials in a target URL.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ScopeError("The target URL contains an invalid port.") from exc
    host = parsed.hostname.lower().rstrip(".")
    if not host:
        raise ScopeError("The target host is empty.")
    try:
        ipaddress.ip_address(host)
        display_host = f"[{host}]" if ":" in host else host
    except ValueError:
        if any(ch.isspace() for ch in host) or "/" in host or len(host) > 253:
            raise ScopeError("The target host is invalid.")
        display_host = host.encode("idna").decode("ascii")
    default_port = 80 if parsed.scheme.lower() == "http" else 443
    port_part = f":{port}" if port and port != default_port else ""
    return f"{parsed.scheme.lower()}://{display_host}{port_part}"


class ScopeManager:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.RLock()
        self._entries: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("Scope configuration must be a JSON object.")
            for row in payload.get("origins", []):
                origin = normalize_origin(row.get("origin", ""))
                self._entries[origin] = {
                    "origin": origin,
                    "label": str(row.get("label", ""))[:120],
                    "added_at": str(row.get("added_at", "")),
                    "active": bool(row.get("active", True)),
                }
        except FileNotFoundError:
            return
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            # A malformed scope file must not silently grant access.
            self._entries = {}

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "origins": list(self._entries.values())}
        fd, name = tempfile.mkstemp(prefix="scope-", suffix=".tmp", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2)
                handle.write("\n")
            os.chmod(name, 0o600)
            os.replace(name, self.path)
        finally:
            try:
                os.unlink(name)
            except FileNotFoundError:
                pass

    def add(self, value: str, label: str = "", authorized: bool = False) -> dict:
        if authorized is not True:
            raise ScopeError("Confirm that you own this target or have explicit written authorization.")
        origin = normalize_origin(value)
        with self._lock:
            row = {
                "origin": origin,
                "label": str(label or "")[:120],
                "added_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "active": True,
            }
            self._entries[origin] = row
            self._save()
            return dict(row)

    def remove(self, value: str) -> bool:
        origin = normalize_origin(value)
        with self._lock:
            existed = self._entries.pop(origin, None) is not None
            if existed:
                self._save()
            return existed

    def list(self) -> list[dict]:
        with self._lock:
            return [dict(row) for row in self._entries.values()]

    def is_allowed(self, value: str) -> bool:
        try:
            origin = normalize_origin(value)
        except ScopeError:
            return False
        with self._lock:
            return bool(self._entries.get(origin, {}).get("active"))

    def require(self, value: str) -> str:
        origin = normalize_origin(value)
        if not self.is_allowed(origin):
            raise ScopeError(f"Out of scope: {origin}. Add this exact origin to Scope Manager first.")
        return origin
