#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
STARTER="$HERE/start-v4.sh"
APP_LAUNCHER="$HERE/launch-v4.sh"
LOG_VIEWER="$HERE/view-v4-logs.sh"
SOURCE_ICON="$HERE/vibesec.svg"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
APP_DIR="$DATA_HOME/applications"
ICON_DIR="$DATA_HOME/icons/hicolor/scalable/apps"
DESKTOP_FILE="$APP_DIR/vibesec-ai-studio-41.desktop"
LOG_DESKTOP_FILE="$APP_DIR/vibesec-ai-studio-41-logs.desktop"
ICON_FILE="$ICON_DIR/vibesec-ai-studio-41.svg"
DESKTOP_DIR="$HOME/Desktop"
SHORTCUT="$DESKTOP_DIR/VibeSec AI Studio 4.1.desktop"
LOG_SHORTCUT="$DESKTOP_DIR/VibeSec AI Studio 4.1 Logs.desktop"

for required in "$STARTER" "$APP_LAUNCHER" "$LOG_VIEWER" "$SOURCE_ICON"; do
  if [[ ! -f "$required" ]]; then
    echo "Required launcher file is missing: $required" >&2
    exit 1
  fi
done

# The app icon opens the graphical app directly. Logs are captured to a
# private file and can be viewed through the separate VibeSec Logs shortcut.
chmod 755 "$STARTER" "$APP_LAUNCHER" "$LOG_VIEWER"

mkdir -p "$APP_DIR" "$ICON_DIR"
cp "$SOURCE_ICON" "$ICON_FILE"
chmod 644 "$ICON_FILE"

cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=VibeSec AI Studio 4.1
GenericName=AI Security Workstation
Comment=Launch VibeSec Desktop or Web Studio
Exec="$APP_LAUNCHER"
TryExec=$APP_LAUNCHER
Icon=vibesec-ai-studio-41
Terminal=false
Categories=Development;Utility;
Keywords=VibeSec;Security;Pentest;AI;Development;
StartupNotify=true
EOF
chmod 644 "$DESKTOP_FILE"

cat > "$LOG_DESKTOP_FILE" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=VibeSec AI Studio 4.1 Logs
GenericName=VibeSec Debug Console
Comment=View live VibeSec desktop launcher logs
Exec="$LOG_VIEWER"
TryExec=$LOG_VIEWER
Icon=utilities-terminal
Terminal=true
Categories=Development;Utility;
Keywords=VibeSec;Logs;Debug;Development;
StartupNotify=false
EOF
chmod 644 "$LOG_DESKTOP_FILE"

# Keep the main desktop shortcut and install a separate log-viewer shortcut.
if [[ -d "$DESKTOP_DIR" ]] || mkdir -p "$DESKTOP_DIR" 2>/dev/null; then
  cp "$DESKTOP_FILE" "$SHORTCUT"
  cp "$LOG_DESKTOP_FILE" "$LOG_SHORTCUT"
  chmod 755 "$SHORTCUT" "$LOG_SHORTCUT"
  if command -v gio >/dev/null 2>&1; then
    gio set "$SHORTCUT" metadata::trusted true 2>/dev/null || true
    gio set "$LOG_SHORTCUT" metadata::trusted true 2>/dev/null || true
  fi
  echo "Desktop shortcut installed: $SHORTCUT"
  echo "Live logs shortcut installed: $LOG_SHORTCUT"
else
  echo "Desktop folder unavailable; keeping the application-menu launchers."
fi

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t "$DATA_HOME/icons/hicolor" >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
fi

echo "VibeSec 4.1 graphical launcher installed."
echo "Application-menu entry: $DESKTOP_FILE"
echo "Separate live logs entry: $LOG_DESKTOP_FILE"
echo "Launcher logs: ${XDG_STATE_HOME:-$HOME/.local/state}/vibesec/v4.1-launcher.log"
echo "Open Linux apps and click VibeSec AI Studio 4.1."
