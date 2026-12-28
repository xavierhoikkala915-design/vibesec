#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
DESKTOP_DIR="$(cd "$HERE/.." && pwd)"
V3_ROOT="$(cd "$DESKTOP_DIR/.." && pwd)"
PYTHON="$V3_ROOT/.venv/bin/python"

if [[ ! -x "$PYTHON" ]]; then
  echo "VibeSec Python environment not found. Run setup.sh from $V3_ROOT" >&2
  exit 1
fi

if ! "$PYTHON" -c 'import importlib.util,sys; sys.exit(0 if importlib.util.find_spec("PySide6") else 1)' >/dev/null 2>&1; then
  echo "PySide6 is not installed. Run: bash $DESKTOP_DIR/setup-desktop.sh" >&2
  exit 1
fi

# Always enable diagnostics for every launch path that uses this script:
# Chromebook app menu, desktop shortcut, and terminal.
export VIBESEC_DEBUG=1
export PYTHONUNBUFFERED=1
export PYTHONFAULTHANDLER=1
export PYTHONWARNINGS=default
export PYTHONPATH="$DESKTOP_DIR"

# Chromebook's Linux desktop needs Qt's X11 backend for the app window.
# libxcb-cursor0 must be installed (the user has installed it).
export QT_QPA_PLATFORM=xcb

cd "$V3_ROOT"
PYTHON_ARGS=()
if [[ "${VIBESEC_PYTHON_DEV_MODE:-0}" == "1" ]]; then
  PYTHON_ARGS+=("-X" "dev")
fi
exec "$PYTHON" "${PYTHON_ARGS[@]}" "$HERE/launcher.py" "$@"
