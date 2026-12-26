from __future__ import annotations
import json
import os
from pathlib import Path
from typing import Any

CONFIG_HOME = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config"))).expanduser()
SETTINGS_PATH = CONFIG_HOME / "vibesec-v4" / "settings.json"
DEFAULTS: dict[str, Any] = {
    "startup_mode": "ask",
    "cinematic_intro": True,
    "theme": "midnight",
    "accent": "cyan",
    "reduce_motion": False,
    "auto_start_ai": True,
}

class SettingsStore:
    """Stores only startup/display preferences; never API keys or project data."""
    ALLOWED = {
        "startup_mode": {"ask", "app", "browser"},
        "cinematic_intro": {True, False},
        "theme": {"midnight", "deep-space", "graphite"},
        "accent": {"cyan", "violet", "emerald", "amber"},
        "reduce_motion": {True, False},
        "auto_start_ai": {True, False},
    }

    def __init__(self, path: Path | None = None):
        self.path = path or SETTINGS_PATH

    def load(self) -> dict[str, Any]:
        result = dict(DEFAULTS)
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for key, value in raw.items():
                    allowed = self.ALLOWED.get(key)
                    if allowed is not None and value in allowed and type(value) is type(next(iter(allowed))):
                        result[key] = value
        except (OSError, ValueError, TypeError):
            pass
        return result

    def update(self, changes: dict[str, Any]) -> dict[str, Any]:
        result = self.load()
        for key, value in changes.items():
            allowed = self.ALLOWED.get(key)
            if allowed is not None and value in allowed and type(value) is type(next(iter(allowed))):
                result[key] = value
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        temporary.replace(self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        return result
