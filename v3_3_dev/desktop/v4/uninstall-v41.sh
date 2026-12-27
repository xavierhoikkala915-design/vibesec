#!/usr/bin/env bash
set -euo pipefail
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
APP_DIR="$DATA_HOME/applications"
rm -f "$APP_DIR/vibesec-ai-studio-41.desktop"
rm -f "$APP_DIR/vibesec-ai-studio-41-logs.desktop"
rm -f "$DATA_HOME/icons/hicolor/scalable/apps/vibesec-ai-studio-41.svg"
rm -f "$HOME/Desktop/VibeSec AI Studio 4.1.desktop"
rm -f "$HOME/Desktop/VibeSec AI Studio 4.1 Logs.desktop"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
fi
echo "VibeSec 4.1 launcher entries removed. The 4.0 launcher, project files, virtual environments, keys, databases, workspace, and evidence were not touched."
