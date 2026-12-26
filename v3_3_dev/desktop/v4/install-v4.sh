#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
STARTER="$HERE/start-v4.sh"
ICON="$HERE/vibesec.svg"
DATA_HOME="$HOME/.local/share"
if command -v printenv >/dev/null 2>&1 && printenv XDG_DATA_HOME >/dev/null 2>&1; then DATA_HOME="$(printenv XDG_DATA_HOME)"; fi
APP_DIR="$DATA_HOME/applications"
ICON_DIR="$DATA_HOME/icons/hicolor/scalable/apps"
DESKTOP_FILE="$APP_DIR/vibesec-ai-studio.desktop"
if [[ ! -x "$STARTER" ]]; then echo "Launcher script is missing or not executable: $STARTER"; exit 1; fi
mkdir -p "$APP_DIR" "$ICON_DIR"
cp "$ICON" "$ICON_DIR/vibesec-ai-studio.svg"
chmod 644 "$ICON_DIR/vibesec-ai-studio.svg"
escape_desktop() { python3 -c 'import sys; print(sys.argv[1].replace(chr(92), chr(92)*2).replace(chr(34), chr(92)+chr(34)))' "$1"; }
EXEC_VALUE="$(escape_desktop "$STARTER")"
ICON_VALUE="$(escape_desktop "$ICON_DIR/vibesec-ai-studio.svg")"
cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=VibeSec AI Studio 4.0
GenericName=AI Security Workstation
Comment=Launch VibeSec Desktop or Web Studio
Exec="$EXEC_VALUE"
TryExec="$STARTER"
Icon="$ICON_VALUE"
Terminal=false
Categories=Development;Security;Utility;
Keywords=VibeSec;Security;Pentest;AI;Development;
StartupNotify=true
EOF
chmod 644 "$DESKTOP_FILE"
# Create a user Desktop folder if this Linux environment does not have one yet.
# On ChromeOS, the application-menu entry remains the primary supported launcher.
mkdir -p "$HOME/Desktop"
SHORTCUT="$HOME/Desktop/VibeSec AI Studio 4.0.desktop"
cp "$DESKTOP_FILE" "$SHORTCUT"
chmod 755 "$SHORTCUT"
if command -v gio >/dev/null 2>&1; then gio set "$SHORTCUT" metadata::trusted true 2>/dev/null || true; fi
echo "Desktop shortcut installed: $SHORTCUT"
echo "Application-menu entry installed: $DESKTOP_FILE"
if command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true; fi
echo "VibeSec 4.0 launcher installed for this Linux user."
echo "Find VibeSec AI Studio 4.0 in the application menu."
