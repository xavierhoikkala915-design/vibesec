from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "VibeSec AI Studio v3.3 Preview"
HOST = os.environ.get("VIBESEC_V33_HOST", "127.0.0.1")
PORT = int(os.environ.get("VIBESEC_V33_PORT", "8890"))
HEADLESS = os.environ.get("VIBESEC_V33_HEADLESS", "0").lower() in {"1", "true", "yes"}
MAX_BODY_BYTES = 1024 * 1024
MAX_JS_CHARS = 24_000
MAX_WORKFLOW_STEPS = 25
MAX_WORKFLOW_SECONDS = 300
MAX_EVENTS = 400

CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config"))) / "vibesec-v33"
DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share"))) / "vibesec-v33"
EVIDENCE_DIR = Path(os.environ.get("VIBESEC_V33_EVIDENCE", str(Path.home() / "VibeSec_Evidence" / "v3.3"))).expanduser()
SCOPE_FILE = CONFIG_DIR / "scope.json"
TOKEN_FILE = CONFIG_DIR / "local.token"

V32_CHAT_URL = os.environ.get("VIBESEC_V32_CHAT_URL", "http://127.0.0.1:8888/chat")
