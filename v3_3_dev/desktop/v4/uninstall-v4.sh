#!/usr/bin/env bash
set -euo pipefail
DATA_HOME="$HOME/.local/share"
if command -v printenv >/dev/null 2>&1 && printenv XDG_DATA_HOME >/dev/null 2>&1; then DATA_HOME="$(printenv XDG_DATA_HOME)"; fi
rm -f "$DATA_HOME/applications/vibesec-ai-studio.desktop"
rm -f "$DATA_HOME/icons/hicolor/scalable/apps/vibesec-ai-studio.svg"
rm -f "$HOME/Desktop/VibeSec AI Studio 4.0.desktop"
if command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database "$DATA_HOME/applications" >/dev/null 2>&1 || true; fi
echo "VibeSec launcher entries removed. Project files, virtual environments, API keys, databases, workspace, and evidence were not touched."
