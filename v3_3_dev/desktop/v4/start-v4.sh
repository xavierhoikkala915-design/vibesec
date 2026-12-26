#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DESKTOP_DIR="$(cd "$HERE/.." && pwd)"
V3_ROOT="$(cd "$DESKTOP_DIR/.." && pwd)"
PYTHON="$V3_ROOT/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
  echo "VibeSec Python environment not found. Run setup.sh from $V3_ROOT"
  exit 1
fi
if ! "$PYTHON" -c 'import PySide6' >/dev/null 2>&1; then
  echo "PySide6 is not installed. Run: bash $DESKTOP_DIR/setup-desktop.sh"
  exit 1
fi
export PYTHONPATH="$DESKTOP_DIR"
cd "$V3_ROOT"
exec "$PYTHON" "$HERE/launcher.py" "$@"
