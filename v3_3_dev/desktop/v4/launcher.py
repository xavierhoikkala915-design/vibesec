from __future__ import annotations
import logging
import math
import os
import sys
from pathlib import Path

DESKTOP_DIR = Path(__file__).resolve().parents[1]
V4_DIR = Path(__file__).resolve().parent
if str(DESKTOP_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_DIR))
if str(V4_DIR) not in sys.path:
    sys.path.insert(0, str(V4_DIR))

from PySide6.QtCore import QEasingCurve, QPointF, QPropertyAnimation, QTimer, Qt, QUrl, Signal
from PySide6.QtGui import QAction, QColor, QDesktopServices, QFont, QIcon, QPainter, QPen
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFormLayout,
    QFrame, QGraphicsOpacityEffect, QHBoxLayout, QLabel, QMainWindow, QMessageBox,
    QPushButton, QSystemTrayIcon, QVBoxLayout, QWidget, QMenu,
)
from app import APP_URL, HEALTH_URL, MainWindow, V32_HEALTH_URL, _request_json
from settings import SettingsStore

ICON_PATH = V4_DIR / "vibesec.svg"
_LOGGER = logging.getLogger("vibesec.launcher")

class OrbitMark(QWidget):
    """Original animated orbital mark for the 4.0 startup scene."""
    def __init__(self, reduce_motion: bool = False, parent=None):
        super().__init__(parent)
        self.setMinimumSize(112, 112)
        self.phase = 0
        self.reduce_motion = reduce_motion
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        if not reduce_motion:
            self.timer.start(32)

    def _tick(self):
        self.phase = (self.phase + 2) % 360
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        center = QPointF(self.width() / 2, self.height() / 2)
        radius = min(self.width(), self.height()) * 0.34
        for index, color in enumerate((QColor("#38bdf8"), QColor("#818cf8"), QColor("#a78bfa"))):
            pen = QPen(color)
            pen.setWidthF(2.0 if index == 0 else 1.1)
            painter.setPen(pen)
            painter.drawEllipse(center, radius + index * 9, radius + index * 9)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#0ea5e9"))
        painter.drawEllipse(center, 9, 9)
        radians = math.radians(0 if self.reduce_motion else self.phase)
        dot = QPointF(center.x() + math.cos(radians) * radius, center.y() + math.sin(radians) * radius)
        painter.setBrush(QColor("#a5f3fc"))
        painter.drawEllipse(dot, 5, 5)

class SettingsDialog(QDialog):
    def __init__(self, store: SettingsStore, parent=None):
        super().__init__(parent)
        self.store = store
        self.setWindowTitle("VibeSec 4.3 · Preferences")
        self.setMinimumWidth(470)
        values = store.load()
        root = QVBoxLayout(self)
        heading = QLabel("CONTROL ROOM SETTINGS")
        heading.setObjectName("dialogHeading")
        root.addWidget(heading)
        description = QLabel("Choose how VibeSec opens and tune the interface. API keys, project data, and evidence remain in their existing storage locations.")
        description.setWordWrap(True)
        description.setObjectName("muted")
        root.addWidget(description)
        form = QFormLayout()
        self.startup_mode = QComboBox()
        self.startup_mode.addItem("Ask me every time", "ask")
        self.startup_mode.addItem("Open Desktop App", "app")
        self.startup_mode.addItem("Open Web Browser", "browser")
        self.startup_mode.setCurrentIndex(max(0, self.startup_mode.findData(values["startup_mode"])))
        form.addRow("Startup destination", self.startup_mode)
        self.theme = QComboBox()
        for label, value in (("Midnight", "midnight"), ("Deep Space", "deep-space"), ("Graphite", "graphite")):
            self.theme.addItem(label, value)
        self.theme.setCurrentIndex(max(0, self.theme.findData(values["theme"])))
        form.addRow("Interface theme", self.theme)
        self.accent = QComboBox()
        for label, value in (("Cyber Cyan", "cyan"), ("Violet Core", "violet"), ("Emerald Ops", "emerald"), ("Amber Signal", "amber")):
            self.accent.addItem(label, value)
        self.accent.setCurrentIndex(max(0, self.accent.findData(values["accent"])))
        form.addRow("Accent color", self.accent)
        root.addLayout(form)
        self.animation = QCheckBox("Enable cinematic startup animations")
        self.animation.setChecked(bool(values["cinematic_intro"]))
        root.addWidget(self.animation)
        self.reduce_motion = QCheckBox("Reduce motion effects")
        self.reduce_motion.setChecked(bool(values["reduce_motion"]))
        root.addWidget(self.reduce_motion)
        self.auto_ai = QCheckBox("Start the AI bridge automatically")
        self.auto_ai.setChecked(bool(values["auto_start_ai"]))
        root.addWidget(self.auto_ai)
        note = QLabel("Loopback-only services and Scope Manager protections are always enforced and cannot be disabled here.")
        note.setObjectName("muted")
        note.setWordWrap(True)
        root.addWidget(note)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

    def _save(self):
        self.store.update({
            "startup_mode": str(self.startup_mode.currentData()),
            "theme": str(self.theme.currentData()),
            "accent": str(self.accent.currentData()),
            "cinematic_intro": self.animation.isChecked(),
            "reduce_motion": self.reduce_motion.isChecked(),
            "auto_start_ai": self.auto_ai.isChecked(),
        })
        self.accept()

class StartupWindow(QMainWindow):
    mode_chosen = Signal(str)
    def __init__(self, store: SettingsStore):
        super().__init__()
        self.store = store
        self.values = store.load()
        self.setWindowTitle("VibeSec 4.3 · Startup")
        self.setWindowIcon(QIcon(str(ICON_PATH)))
        self.setMinimumSize(880, 600)
        self._build()
        self._animate_intro()
        if self.values["startup_mode"] in {"app", "browser"}:
            QTimer.singleShot(1900, lambda: self.mode_chosen.emit(self.values["startup_mode"]))

    def _build(self):
        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setContentsMargins(34, 26, 34, 28)
        layout.setSpacing(16)
        top = QHBoxLayout()
        brand = QLabel("V I B E S E C   /   4 . 3   N O V A")
        brand.setObjectName("brand")
        top.addWidget(brand)
        top.addStretch(1)
        tag = QLabel("SYSTEM READY · LOCAL MODE")
        tag.setObjectName("statusTag")
        top.addWidget(tag)
        layout.addLayout(top)
        hero = QHBoxLayout()
        self.orbit = OrbitMark(self.values["reduce_motion"])
        hero.addWidget(self.orbit)
        copy = QVBoxLayout()
        kicker = QLabel("YOUR SECURITY WORKSTATION IS READY")
        kicker.setObjectName("kicker")
        title = QLabel("Think bigger.\nTest smarter.")
        title.setObjectName("heroTitle")
        subtitle = QLabel("One intelligence core. Two ways to work. Your AI Chat stays available even when the isolated Browser Lab is switched off.")
        subtitle.setObjectName("muted")
        subtitle.setWordWrap(True)
        copy.addWidget(kicker)
        copy.addWidget(title)
        copy.addWidget(subtitle)
        copy.addStretch(1)
        hero.addLayout(copy, 1)
        layout.addLayout(hero)
        divider = QFrame()
        divider.setFrameShape(QFrame.Shape.HLine)
        divider.setObjectName("separator")
        layout.addWidget(divider)
        question = QLabel("CHOOSE YOUR WORKSPACE")
        question.setObjectName("sectionHeading")
        layout.addWidget(question)
        cards = QHBoxLayout()
        self.app_button = QPushButton("▣   DESKTOP APP\n\nNative VibeSec control room\n\nChat · AI Council · Projects · Tools")
        self.app_button.setObjectName("modeCard")
        self.app_button.clicked.connect(lambda: self.mode_chosen.emit("app"))
        self.browser_button = QPushButton("◎   WEB BROWSER\n\nOpen VibeSec Web Studio\n\nChat · Workbench · Browser Lab (optional)")
        self.browser_button.setObjectName("modeCard")
        self.browser_button.clicked.connect(lambda: self.mode_chosen.emit("browser"))
        cards.addWidget(self.app_button, 1)
        cards.addWidget(self.browser_button, 1)
        layout.addLayout(cards)
        bottom = QHBoxLayout()
        self.remember = QCheckBox("Remember my choice on this device")
        bottom.addWidget(self.remember)
        bottom.addStretch(1)
        settings_button = QPushButton("⚙  Settings")
        settings_button.clicked.connect(self.open_settings)
        bottom.addWidget(settings_button)
        layout.addLayout(bottom)
        foot = QLabel("AI CORE · LOOPBACK ONLY · SCOPE-GATED SECURITY TOOLS · YOUR DATA STAYS LOCAL")
        foot.setObjectName("footnote")
        layout.addWidget(foot)
        self.setCentralWidget(root)
        self.setStyleSheet("""
            QMainWindow,QWidget{background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #07101c,stop:.52 #111b32,stop:1 #17112e);color:#e8f1ff;font-family:'Inter','Noto Sans',sans-serif}
            #brand{color:#8be9ff;font-size:13px;font-weight:900;letter-spacing:3px}
            #statusTag{color:#91f5ce;font-size:10px;border:1px solid #166b59;background:#082c2c;border-radius:14px;padding:6px 10px}
            #kicker{color:#60d7ff;font-size:11px;font-weight:850;letter-spacing:2px}
            #heroTitle{font-size:46px;font-weight:900;letter-spacing:-2px}
            #muted{color:#9aabc5;font-size:13px}
            #separator{color:#2c3e5d}
            #sectionHeading{color:#c2d5ed;font-size:12px;font-weight:900;letter-spacing:2px}
            #modeCard{text-align:left;white-space:pre-wrap;padding:22px;min-height:150px;border:1px solid #315274;border-radius:18px;background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #122b45,stop:1 #1b1a3c);font-size:15px;font-weight:850}
            #modeCard:hover{border:1px solid #54d8ff;background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #164261,stop:1 #29235a)}
            QPushButton{background:#1a2b43;border:1px solid #354e6d;border-radius:9px;padding:9px 14px;color:#eaf3ff;font-weight:750}
            QPushButton:hover{border-color:#56cfff}
            QCheckBox{color:#b9c9de}
            #footnote{color:#6d83a1;font-size:9px;letter-spacing:1px}
        """)

    def _animate_intro(self):
        if self.values["reduce_motion"] or not self.values["cinematic_intro"]:
            return
        effect = QGraphicsOpacityEffect(self.centralWidget())
        self.centralWidget().setGraphicsEffect(effect)
        animation = QPropertyAnimation(effect, b"opacity", self)
        animation.setDuration(1000)
        animation.setStartValue(0.12)
        animation.setEndValue(1.0)
        animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        animation.start()
        self._intro_animation = animation

    def open_settings(self):
        dialog = SettingsDialog(self.store, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.values = self.store.load()
            QMessageBox.information(self, "VibeSec Preferences", "Settings saved. Your startup choice applies the next time you launch VibeSec.")

class BrowserModeWindow(QMainWindow):
    def __init__(self, controller):
        super().__init__()
        self.controller = controller
        self.setWindowTitle("VibeSec 4.3 · Web Mode")
        self.setWindowIcon(QIcon(str(ICON_PATH)))
        self.setFixedSize(520, 300)
        body = QWidget()
        layout = QVBoxLayout(body)
        title = QLabel("WEB COCKPIT ACTIVE")
        title.setObjectName("title")
        detail = QLabel("The v3.3 local API and v3.2 AI bridge are managed in the background. The built-in Playwright browser stays stopped until you explicitly launch Browser Lab.")
        detail.setWordWrap(True)
        detail.setObjectName("muted")
        layout.addWidget(title)
        layout.addWidget(detail)
        self.status = QLabel("Starting services…")
        self.status.setObjectName("muted")
        layout.addWidget(self.status)
        row = QHBoxLayout()
        web = QPushButton("Open Web Studio")
        web.clicked.connect(controller.open_web)
        desktop = QPushButton("Open Desktop App")
        desktop.clicked.connect(controller.open_desktop)
        quit_button = QPushButton("Stop Services & Exit")
        quit_button.clicked.connect(controller.shutdown)
        row.addWidget(web)
        row.addWidget(desktop)
        row.addWidget(quit_button)
        layout.addLayout(row)
        self.setCentralWidget(body)
        self.setStyleSheet("QMainWindow,QWidget{background:#0b1220;color:#e5efff;font-family:'Inter','Noto Sans',sans-serif}#title{font-size:22px;font-weight:900;color:#7dd3fc}#muted{color:#9aabc5}QPushButton{background:#1c2c45;border:1px solid #395575;border-radius:8px;padding:10px;color:#e8f3ff}QPushButton:hover{border-color:#38bdf8}")

    def closeEvent(self, event):
        if self.controller.tray is not None and self.controller.tray.isVisible():
            event.ignore()
            self.hide()
        else:
            event.ignore()
            self.status.setText("Use Stop Services & Exit to close VibeSec safely.")

class LauncherController:
    def __init__(self, application: QApplication):
        self.application = application
        _LOGGER.info("Initializing VibeSec 4.3 launcher controller.")
        self.store = SettingsStore()
        self.startup = StartupWindow(self.store)
        _LOGGER.info("Startup screen configured (saved startup mode: %s).", self.startup.values["startup_mode"])
        self.main_window = None
        self.browser_window = None
        self.tray = None
        self.wait_started = 0
        self.web_timer = QTimer()
        self.web_timer.timeout.connect(self._wait_for_web)
        self.startup.mode_chosen.connect(self.select_mode)
        self.startup.show()

    def select_mode(self, mode: str):
        if self.main_window is not None:
            _LOGGER.debug("Ignoring duplicate workspace selection: %s", mode)
            return
        mode = mode if mode in {"app", "browser"} else "app"
        _LOGGER.info("Workspace selected: %s.", mode)
        if self.startup.remember.isChecked():
            self.store.update({"startup_mode": mode})
        self.startup.hide()
        _LOGGER.info("Creating the main VibeSec workspace window.")
        self.main_window = MainWindow()
        self.main_window.setWindowIcon(QIcon(str(ICON_PATH)))
        self._install_main_menu()
        self._apply_desktop_preferences()
        values = self.store.load()
        if mode == "app":
            self.application.setQuitOnLastWindowClosed(True)
            self.main_window.show()
            _LOGGER.info("Desktop workspace displayed.")
            _LOGGER.info("Starting the local API supervisor.")
            self.main_window.supervisor.start()
            if values["auto_start_ai"]:
                _LOGGER.info("Starting the AI bridge because auto-start is enabled.")
                self.main_window.ai_supervisor.start()
            else:
                _LOGGER.info("AI bridge auto-start is disabled in Preferences.")
            return
        self.application.setQuitOnLastWindowClosed(False)
        _LOGGER.info("Preparing Web Mode and its local services.")
        self.main_window.hide()
        self.browser_window = BrowserModeWindow(self)
        self.browser_window.show()
        _LOGGER.info("Web Mode window displayed; starting the local API supervisor.")
        self.main_window.supervisor.start()
        if values["auto_start_ai"]:
            _LOGGER.info("Starting the AI bridge because auto-start is enabled.")
            self.main_window.ai_supervisor.start()
        else:
            _LOGGER.info("AI bridge auto-start is disabled in Preferences.")
        self._install_tray()
        self.wait_started = 0
        self.web_timer.start(400)

    def _install_main_menu(self):
        menu = self.main_window.menuBar().addMenu("VibeSec")
        preferences = QAction("Preferences…", self.main_window)
        preferences.triggered.connect(self.open_preferences)
        menu.addAction(preferences)
        menu.addSeparator()
        web = QAction("Open Web Studio", self.main_window)
        web.triggered.connect(self.open_web)
        menu.addAction(web)
        exit_action = QAction("Stop Services & Exit", self.main_window)
        exit_action.triggered.connect(self.shutdown)
        menu.addAction(exit_action)

    def _apply_desktop_preferences(self):
        if self.main_window is None:
            return
        values = self.store.load()
        accents = {
            "cyan": ("#087e9c", "#159dbd"),
            "violet": ("#6d42b5", "#9870e8"),
            "emerald": ("#087c65", "#22b58f"),
            "amber": ("#9a6411", "#d69b2d"),
        }
        backgrounds = {
            "midnight": "#10141d",
            "deep-space": "#081322",
            "graphite": "#17191f",
        }
        accent, border = accents.get(values["accent"], accents["cyan"])
        background = backgrounds.get(values["theme"], backgrounds["midnight"])
        marker = "/* VibeSec 4.3 preferences */"
        current = self.main_window.styleSheet().split(marker)[0]
        extra = (
            marker
            + f" QMainWindow {{ background: {background}; }}"
            + f" QPushButton#primaryButton {{ background: {accent}; border-color: {border}; }}"
            + f" QListWidget#navigation::item:selected {{ background: {accent}; color: #ffffff; }}"
        )
        self.main_window.setStyleSheet(current + extra)

    def open_preferences(self):
        parent = self.main_window or self.browser_window or self.startup
        dialog = SettingsDialog(self.store, parent)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self._apply_desktop_preferences()
            if self.main_window is not None:
                self.main_window.append_log("VibeSec 4.3 preferences saved. Startup and AI auto-start changes apply on the next launch.")

    def _install_tray(self):
        if not QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = None
            return
        tray = QSystemTrayIcon(QIcon(str(ICON_PATH)), self.application)
        tray.setToolTip("VibeSec AI Studio 4.3 NOVA")
        menu = QMenu()
        web_action = QAction("Open Web Studio", menu)
        web_action.triggered.connect(self.open_web)
        app_action = QAction("Open Desktop App", menu)
        app_action.triggered.connect(self.open_desktop)
        quit_action = QAction("Stop Services & Exit", menu)
        quit_action.triggered.connect(self.shutdown)
        menu.addAction(web_action)
        menu.addAction(app_action)
        menu.addSeparator()
        menu.addAction(quit_action)
        tray.setContextMenu(menu)
        tray.show()
        self.tray = tray

    def _wait_for_web(self):
        self.wait_started += 1
        health = _request_json(HEALTH_URL, timeout=0.5)
        ai = _request_json(V32_HEALTH_URL, timeout=0.5)
        settings = self.store.load()
        api_ready = bool(health and health.get("status") == "ok")
        ai_ready = bool(ai and str(ai.get("version", "")).startswith("3.2"))
        if api_ready and (ai_ready or not settings["auto_start_ai"] or self.wait_started >= 75):
            self.web_timer.stop()
            self.browser_window.status.setText("Local API online. AI bridge " + ("online." if ai_ready else "can be started from Chat."))
            self.open_web()
            return
        if self.wait_started >= 90:
            self.web_timer.stop()
            self.browser_window.status.setText("The local API did not become ready. Open Desktop App to inspect the service activity log.")
            QMessageBox.warning(self.browser_window, "VibeSec startup", "The local web service did not become ready within 36 seconds. Open Desktop App to inspect the service log.")
            return
        self.browser_window.status.setText("Starting local API and AI bridge… " + str(self.wait_started) + "/90")

    def open_web(self):
        QDesktopServices.openUrl(QUrl(APP_URL + "/"))
        if self.browser_window:
            self.browser_window.status.setText("Web Studio opened. Chat does not require Browser Lab to be launched.")

    def open_desktop(self):
        if self.main_window is None:
            return
        if self.browser_window:
            self.browser_window.hide()
        self.application.setQuitOnLastWindowClosed(True)
        self.main_window.show()
        self.main_window.raise_()
        self.main_window.activateWindow()

    def shutdown(self):
        _LOGGER.info("Shutdown requested; stopping VibeSec services.")
        self.web_timer.stop()
        if self.tray is not None:
            self.tray.hide()
        if self.main_window is not None:
            self.main_window.close()
        self.application.quit()

def main():
    debug_enabled = os.environ.get("VIBESEC_DEBUG", "").strip().lower() in {"1", "true", "yes", "on"}
    logging.basicConfig(
        level=logging.DEBUG if debug_enabled else logging.INFO,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stdout,
    )
    _LOGGER.info("Starting VibeSec AI Studio 4.3 NOVA.")
    _LOGGER.info(
        "Python %s | Qt platform: %s | debug: %s",
        sys.version.split()[0],
        os.environ.get("QT_QPA_PLATFORM", "default"),
        "enabled" if debug_enabled else "disabled",
    )
    try:
        application = QApplication(sys.argv)
        application.setApplicationName("VibeSec AI Studio 4.3 NOVA")
        application.setOrganizationName("VibeSec")
        application.setWindowIcon(QIcon(str(ICON_PATH)))
        application.setFont(QFont("Inter", 10))
        application.setQuitOnLastWindowClosed(False)
        controller = LauncherController(application)
        _LOGGER.info("Startup window ready; entering the Qt event loop.")
        exit_code = application.exec()
        _LOGGER.info("VibeSec closed with exit code %s.", exit_code)
        return exit_code
    except Exception:
        _LOGGER.exception("VibeSec failed during startup.")
        raise

if __name__ == "__main__":
    raise SystemExit(main())
