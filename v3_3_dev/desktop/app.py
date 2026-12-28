from __future__ import annotations

import os
import signal
import subprocess
import sys
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

from PySide6.QtCore import QProcess, QTimer, Qt, Signal, QObject, QUrl, QThread, Slot
from PySide6.QtGui import QAction, QDesktopServices, QFont, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication, QComboBox, QDialog, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QMainWindow, QMessageBox, QPushButton, QPlainTextEdit, QScrollArea, QStackedWidget,
    QVBoxLayout, QWidget, QListWidget, QListWidgetItem,
)
from workspaces import (
    AIStudioPage, AutomationCenterPage, ChromeCompanionPage, EngagementStudioPage,
    FindingsPage, JavaScriptLabPage, ProjectsPage, ReportsPage,
    SecurityAnalyzerPage, SettingsPage, TerminalWorkspacePage, ToolsPlaybooksPage,
)

ROOT = Path(__file__).resolve().parents[1]
APP_URL = "http://127.0.0.1:8890"
HEALTH_URL = APP_URL + "/api/health"
V32_ROOT = ROOT.parent
V32_SCRIPT = V32_ROOT / "vibesec_studio_v3.py"
V32_UI = V32_ROOT / "v3_ui.html"
V32_HEALTH_URL = "http://127.0.0.1:8888/api/health"


def _local_token() -> str:
    config_home = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
    token_file = config_home / "vibesec-v33" / "local.token"
    try:
        token = token_file.read_text(encoding="utf-8").strip()
        return token if len(token) >= 32 else ""
    except OSError:
        return ""


def _request_json(url: str, timeout: float = 0.8) -> dict | None:
    headers = {"Accept": "application/json"}
    if url.startswith(APP_URL + "/api/"):
        token = _local_token()
        if token:
            headers["X-VibeSec-Token"] = token
    try:
        request = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(request, timeout=timeout) as response:
            import json
            value = json.loads(response.read(256_000).decode("utf-8"))
            return value if isinstance(value, dict) else None
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None


def _post_json(url: str, payload: dict, timeout: float = 2.0) -> dict:
    import json
    token = _local_token()
    if len(token) < 32:
        raise RuntimeError("The VibeSec local pairing token is missing. Start the backend once from VibeSec Desktop, then try again.")
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-VibeSec-Token": token,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            value = json.loads(response.read(64_000).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read(4000).decode("utf-8", errors="replace")
        raise RuntimeError(f"VibeSec API returned HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        raise RuntimeError(f"Could not contact the VibeSec shutdown endpoint: {exc}") from exc
    if not isinstance(value, dict):
        raise RuntimeError("VibeSec returned an invalid shutdown response.")
    return value


class BrowserApiWorker(QThread):
    """Perform one loopback Browser Lab API request without blocking the Qt UI."""

    completed = Signal(object, str)

    def __init__(self, method: str, endpoint: str, payload: dict | None = None,
                 timeout: float = 12.0, parent=None):
        super().__init__(parent)
        self.method = str(method).upper()
        self.endpoint = str(endpoint)
        self.payload = payload or {}
        self.timeout = float(timeout)

    def run(self) -> None:
        try:
            url = APP_URL + self.endpoint
            if self.method == "GET":
                result = _request_json(url, timeout=self.timeout)
                if result is None:
                    raise RuntimeError("VibeSec did not return a response. Check the local service and try again.")
            elif self.method == "POST":
                result = _post_json(url, self.payload, timeout=self.timeout)
            else:
                raise RuntimeError("Unsupported Browser Lab request method.")
            self.completed.emit(result, "")
        except Exception as exc:
            self.completed.emit(None, str(exc))


class DesktopHealthWorker(QThread):
    """Poll desktop service health off the GUI thread."""

    completed = Signal(object)

    def run(self) -> None:
        health = _request_json(HEALTH_URL, timeout=0.8)
        ai = _request_json(V32_HEALTH_URL, timeout=0.8)
        chrome = _request_json(APP_URL + "/api/extension/context", timeout=0.8) if health else None
        self.completed.emit({"health": health, "ai": ai, "chrome": chrome})


class BrowserLabPage(QWidget):
    """Native desktop controls for the existing isolated Playwright Browser Lab."""

    browser_dispatch = Signal(object, object, str, str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._api_workers: set[BrowserApiWorker] = set()
        self._pending_browser_requests: set[str] = set()
        self.browser_dispatch.connect(self._dispatch_browser_request)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        body = QWidget()
        root = QVBoxLayout(body)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(14)
        scroll.setWidget(body)
        outer.addWidget(scroll)

        intro = QLabel("VIBESEC BUILT-IN BROWSER · A separate, app-managed Chromium session with its own window, tabs, cookies, and storage. It never controls your normal Google Chrome.")
        intro.setObjectName("muted")
        intro.setWordWrap(True)
        root.addWidget(intro)
        scope_notice = QLabel(
            "SCOPE PROTECTION: requests to other origins are blocked until each origin is separately approved in Scope Manager. "
            "Sites that load scripts, styles, fonts, or images from external CDNs may look incomplete until those authorized origins are added."
        )
        scope_notice.setObjectName("muted")
        scope_notice.setWordWrap(True)
        root.addWidget(scope_notice)

        toolbar = QHBoxLayout()
        self.launch_button = QPushButton("Launch Built-in Browser")
        self.launch_button.setObjectName("primaryButton")
        self.launch_button.clicked.connect(self.launch_browser)
        self.new_button = QPushButton("+ New Tab")
        self.new_button.clicked.connect(self.new_tab)
        self.refresh_button = QPushButton("Refresh Tabs")
        self.refresh_button.clicked.connect(self.refresh_tabs)
        self.stop_button = QPushButton("Stop Browser")
        self.stop_button.clicked.connect(self.stop_browser)
        toolbar.addWidget(self.launch_button)
        toolbar.addWidget(self.new_button)
        toolbar.addWidget(self.refresh_button)
        toolbar.addStretch(1)
        toolbar.addWidget(self.stop_button)
        root.addLayout(toolbar)

        tabs_row = QHBoxLayout()
        tabs_label = QLabel("OPEN TABS")
        tabs_label.setObjectName("cardTitle")
        self.tab_select = QComboBox()
        self.tab_select.setMinimumWidth(280)
        self.tab_select.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.tab_select.setMinimumContentsLength(28)
        self.tab_select.currentIndexChanged.connect(self.switch_selected_tab)
        self.close_tab_button = QPushButton("Close Tab")
        self.close_tab_button.clicked.connect(self.close_selected_tab)
        tabs_row.addWidget(tabs_label)
        tabs_row.addWidget(self.tab_select, 1)
        tabs_row.addWidget(self.close_tab_button)
        root.addLayout(tabs_row)

        nav_label = QLabel("NAVIGATE ACTIVE TAB")
        nav_label.setObjectName("cardTitle")
        root.addWidget(nav_label)
        navigate_row = QHBoxLayout()
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("https://your-authorized-lab.example")
        self.url_input.returnPressed.connect(self.navigate_active_tab)
        self.navigate_button = QPushButton("Navigate")
        self.navigate_button.setObjectName("primaryButton")
        self.navigate_button.clicked.connect(self.navigate_active_tab)
        navigate_row.addWidget(self.url_input, 1)
        navigate_row.addWidget(self.navigate_button)
        root.addLayout(navigate_row)

        control_label = QLabel("BROWSER CONTROLS")
        control_label.setObjectName("cardTitle")
        root.addWidget(control_label)
        control_row = QHBoxLayout()
        self.back_button = QPushButton("← Back")
        self.back_button.clicked.connect(lambda: self.control_browser("back"))
        self.forward_button = QPushButton("Forward →")
        self.forward_button.clicked.connect(lambda: self.control_browser("forward"))
        self.reload_button = QPushButton("↻ Reload")
        self.reload_button.clicked.connect(lambda: self.control_browser("reload"))
        self.stop_loading_button = QPushButton("Stop Loading")
        self.stop_loading_button.clicked.connect(lambda: self.control_browser("stop"))
        for button in (self.back_button, self.forward_button, self.reload_button, self.stop_loading_button):
            control_row.addWidget(button)
        root.addLayout(control_row)

        tools_label = QLabel("PAGE TOOLS")
        tools_label.setObjectName("cardTitle")
        root.addWidget(tools_label)
        tools_row = QHBoxLayout()
        self.inspect_button = QPushButton("Inspect Page")
        self.inspect_button.clicked.connect(self.inspect_active_page)
        self.screenshot_button = QPushButton("Capture Screenshot")
        self.screenshot_button.clicked.connect(self.capture_screenshot)
        self.security_button = QPushButton("Security Headers")
        self.security_button.clicked.connect(self.review_security)
        self.events_button = QPushButton("Activity Events")
        self.events_button.clicked.connect(self.refresh_browser_events)
        for button in (self.inspect_button, self.screenshot_button, self.security_button, self.events_button):
            tools_row.addWidget(button)
        root.addLayout(tools_row)

        action_label = QLabel("PAGE ACTIONS · SELECTOR-BASED")
        action_label.setObjectName("cardTitle")
        root.addWidget(action_label)
        action_row = QHBoxLayout()
        self.selector_input = QLineEdit()
        self.selector_input.setPlaceholderText("CSS selector, e.g. #search or button.submit")
        self.fill_value_input = QLineEdit()
        self.fill_value_input.setPlaceholderText("Text to fill (optional)")
        self.click_selector_button = QPushButton("Click")
        self.click_selector_button.clicked.connect(lambda: self.run_page_action("click"))
        self.fill_selector_button = QPushButton("Fill")
        self.fill_selector_button.clicked.connect(lambda: self.run_page_action("fill"))
        action_row.addWidget(self.selector_input, 2)
        action_row.addWidget(self.fill_value_input, 2)
        action_row.addWidget(self.click_selector_button)
        action_row.addWidget(self.fill_selector_button)
        root.addLayout(action_row)

        pointer_label = QLabel("MOUSE & KEYBOARD · ISOLATED, IN-SCOPE BROWSER ONLY")
        pointer_label.setObjectName("cardTitle")
        root.addWidget(pointer_label)
        root.addWidget(QLabel("Pointer coordinates are relative to the built-in browser viewport. Clicks and key presses can change page state; every action requires confirmation."))
        pointer_row = QHBoxLayout()
        self.pointer_action = QComboBox()
        self.pointer_action.addItems(["click", "move", "scroll", "type", "press"])
        self.pointer_x = QLineEdit()
        self.pointer_x.setPlaceholderText("X")
        self.pointer_x.setMaximumWidth(80)
        self.pointer_y = QLineEdit()
        self.pointer_y.setPlaceholderText("Y")
        self.pointer_y.setMaximumWidth(80)
        self.pointer_value = QLineEdit()
        self.pointer_value.setPlaceholderText("Scroll pixels, text to type, or allowed key")
        self.pointer_button = QPushButton("Review & Execute")
        self.pointer_button.clicked.connect(self.run_mouse_control)
        pointer_row.addWidget(self.pointer_action)
        pointer_row.addWidget(self.pointer_x)
        pointer_row.addWidget(self.pointer_y)
        pointer_row.addWidget(self.pointer_value, 1)
        pointer_row.addWidget(self.pointer_button)
        root.addLayout(pointer_row)

        self.active_page = QLabel("No built-in browser tab is active. Click Launch Built-in Browser or + New Tab.")
        self.active_page.setObjectName("muted")
        self.active_page.setWordWrap(True)
        root.addWidget(self.active_page)
        self.results = QPlainTextEdit()
        self.results.setReadOnly(True)
        self.results.setPlaceholderText("Page inspection, screenshot path, security review, and browser activity will appear here.")
        self.results.setMaximumHeight(150)
        root.addWidget(self.results)

        self.status = QLabel("Built-in Browser is stopped.")
        self.status.setObjectName("muted")
        root.addWidget(self.status)
        root.addStretch(1)

        self._refresh_timer = QTimer(self)
        self._refresh_timer.setInterval(6000)
        self._refresh_timer.timeout.connect(self.refresh_tabs)

    def _request_async(self, request_key: str, method: str, endpoint: str,
                       payload: dict | None = None, timeout: float = 12.0,
                       success=None, failure=None) -> bool:
        """Submit a non-blocking Browser Lab request; duplicate polls are coalesced."""
        if request_key in self._pending_browser_requests:
            return False
        self._pending_browser_requests.add(request_key)
        worker = BrowserApiWorker(method, endpoint, payload, timeout, self)
        self._api_workers.add(worker)
        handlers = (success, failure)
        worker.completed.connect(
            lambda result, error, handlers=handlers, key=request_key:
                self.browser_dispatch.emit(handlers, result, error, key)
        )
        worker.finished.connect(lambda worker=worker: self._api_workers.discard(worker))
        worker.finished.connect(worker.deleteLater)
        worker.start()
        return True

    @Slot(object, object, str, str)
    def _dispatch_browser_request(self, handlers, result, error: str, request_key: str) -> None:
        self._pending_browser_requests.discard(request_key)
        success, failure = handlers
        if error:
            if callable(failure):
                failure(RuntimeError(error))
            else:
                self._show_error("Browser request", RuntimeError(error))
        elif callable(success):
            success(result)

    def _selected_tab_id(self) -> str:
        value = self.tab_select.currentData()
        return str(value) if value else ""

    def _show_error(self, action: str, error: Exception) -> None:
        detail = f"{action} failed: {error}"
        self.status.setText(detail)
        self.active_page.setText(detail)

    def refresh_tabs(self) -> None:
        self._request_async(
            "tabs", "GET", "/api/browser/tabs", timeout=2.5,
            success=self._apply_tabs, failure=self._tabs_unavailable,
        )

    def _tabs_unavailable(self, error: Exception) -> None:
        # Keep the last known tabs on temporary timeouts instead of clearing them.
        self.status.setText(f"Browser status temporarily unavailable · {error}")

    def _apply_tabs(self, result: dict) -> None:
        tabs = result.get("tabs", []) if isinstance(result, dict) else []
        if not isinstance(tabs, list):
            tabs = []
        active_id = str(result.get("active_tab_id") or "")
        self.tab_select.blockSignals(True)
        self.tab_select.clear()
        for tab in tabs:
            if not isinstance(tab, dict):
                continue
            tab_id = str(tab.get("id") or "")
            title = str(tab.get("title") or "(New tab)")[:100]
            url = str(tab.get("url") or "about:blank")[:180]
            prefix = "● " if tab.get("active") else ""
            self.tab_select.addItem(f"{prefix}{title} — {url}", tab_id)
            if tab_id == active_id:
                self.tab_select.setCurrentIndex(self.tab_select.count() - 1)
        self.tab_select.blockSignals(False)
        active = next(
            (tab for tab in tabs if isinstance(tab, dict) and str(tab.get("id")) == active_id),
            None,
        )
        if active:
            title = str(active.get("title") or "(New tab)")
            url = str(active.get("url") or "about:blank")
            self.active_page.setText(f"Active tab: {title}\n{url}")
            if url.startswith(("http://", "https://")):
                self.url_input.setText(url)
            self.status.setText(f"{len(tabs)} tab(s) open · Active tab selected")
        else:
            self.active_page.setText("No built-in browser tab is active. Click Launch Built-in Browser or + New Tab.")
            self.status.setText("Built-in browser ready · No tabs open")
        self.close_tab_button.setEnabled(bool(active))
        self.navigate_button.setEnabled(bool(active))
        for button in (
            self.back_button, self.forward_button, self.reload_button,
            self.stop_loading_button, self.inspect_button, self.screenshot_button,
            self.security_button, self.events_button, self.click_selector_button,
            self.fill_selector_button, self.pointer_button,
        ):
            button.setEnabled(bool(active))

    def control_browser(self, action: str) -> None:
        tab_id = self._selected_tab_id()
        if not tab_id:
            self.status.setText("Launch the built-in browser or select one of its tabs first.")
            return

        def completed(result):
            self.results.setPlainText(
                f"{action.capitalize()} request sent.\n\n"
                f"Title: {result.get('title', '')}\n"
                f"URL: {result.get('url', '')}\n"
                f"HTTP status: {result.get('http_status', 'n/a')}"
            )
            self.status.setText(f"Browser control sent: {action}.")
            self.refresh_tabs()

        self.status.setText(f"Sending browser control: {action}…")
        self._request_async(
            "control", "POST", "/api/browser/control",
            {"action": action, "tab_id": tab_id}, timeout=18.0,
            success=completed,
            failure=lambda error: self._show_error(f"Browser {action}", error),
        )

    def inspect_active_page(self) -> None:
        self.status.setText("Inspecting the active page…")
        self._request_async(
            "inspect", "GET", "/api/browser/inspect", timeout=12.0,
            success=lambda result: (
                self.results.setPlainText(json.dumps(result, indent=2, ensure_ascii=False)),
                self.status.setText("Page inspection completed."),
            ),
            failure=lambda error: self._show_error("Inspect page", error),
        )

    def capture_screenshot(self) -> None:
        def completed(result):
            screenshot_path = str(result.get("path") or "")
            self.results.setPlainText(
                f"Viewport screenshot saved to local evidence:\n{screenshot_path}\n\nPage: {result.get('url', '')}"
            )
            self.status.setText("Viewport screenshot saved to the VibeSec evidence folder.")
            if screenshot_path and QMessageBox.question(
                self, "Open Screenshot", "Screenshot captured. Open the image now?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            ) == QMessageBox.StandardButton.Yes:
                QDesktopServices.openUrl(QUrl.fromLocalFile(screenshot_path))

        self.status.setText("Capturing browser viewport…")
        self._request_async(
            "screenshot", "POST", "/api/browser/screenshot", timeout=14.0,
            success=completed,
            failure=lambda error: self._show_error("Capture screenshot", error),
        )

    def review_security(self) -> None:
        self.status.setText("Reviewing observed response headers…")
        self._request_async(
            "security", "GET", "/api/browser/security", timeout=8.0,
            success=lambda result: (
                self.results.setPlainText(json.dumps(result, indent=2, ensure_ascii=False)),
                self.status.setText("Passive security-header review complete. Verify findings manually."),
            ),
            failure=lambda error: self._show_error("Security review", error),
        )

    def refresh_browser_events(self) -> None:
        self.status.setText("Loading recent browser activity…")
        self._request_async(
            "events", "GET", "/api/browser/events?limit=30", timeout=6.0,
            success=lambda result: (
                self.results.setPlainText(json.dumps(result.get("events", []), indent=2, ensure_ascii=False)),
                self.status.setText("Browser activity refreshed."),
            ),
            failure=lambda error: self._show_error("Activity events", error),
        )

    def run_page_action(self, action: str) -> None:
        selector = self.selector_input.text().strip()
        value = self.fill_value_input.text()
        if not selector:
            self.status.setText("Enter a CSS selector first.")
            return
        if action == "fill" and not value:
            self.status.setText("Enter the text to fill first.")
            return
        description = f"Action: {action}\nSelector: {selector}"
        if action == "fill":
            description += f"\nValue: {value}"
        if QMessageBox.question(
            self, "Confirm Page Action",
            "Perform this exact action on the active in-scope page?\n\n" + description,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return

        def completed(result):
            self.results.setPlainText(json.dumps(result, indent=2, ensure_ascii=False))
            self.status.setText(f"Page action '{action}' completed.")
            self.refresh_tabs()

        self.status.setText(f"Running approved page action: {action}…")
        self._request_async(
            "page-action", "POST", "/api/browser/action",
            {"action": action, "selector": selector, "value": value if action == "fill" else "", "approved": True},
            timeout=12.0, success=completed,
            failure=lambda error: self._show_error(f"Page {action}", error),
        )

    def run_mouse_control(self) -> None:
        action = self.pointer_action.currentText()
        x = y = None
        value = self.pointer_value.text()
        if action in {"click", "move"}:
            try:
                x = int(self.pointer_x.text().strip())
                y = int(self.pointer_y.text().strip())
            except ValueError:
                QMessageBox.information(self, "Pointer Control", "Enter whole-number X and Y coordinates inside the browser viewport.")
                return
        if action == "scroll":
            try:
                delta = int(value.strip())
            except ValueError:
                QMessageBox.information(self, "Pointer Control", "Enter a vertical scroll amount in pixels, between -800 and 800.")
                return
            if delta == 0 or abs(delta) > 800:
                QMessageBox.information(self, "Pointer Control", "Scroll amount must be between -800 and 800 pixels, excluding zero.")
                return
        if action == "type" and (not value or len(value) > 200):
            QMessageBox.information(self, "Pointer Control", "Text input must contain 1–200 characters. Do not type passwords or secrets here.")
            return
        if action == "press" and value not in {
            "Tab", "Enter", "Escape", "ArrowDown", "ArrowUp", "ArrowLeft", "ArrowRight",
            "Home", "End", "PageDown", "PageUp", "Space", "Backspace", "Delete"
        }:
            QMessageBox.information(self, "Pointer Control", "Use an allowed navigation key: Tab, Enter, Escape, arrows, Home, End, PageDown, PageUp, Space, Backspace, or Delete.")
            return
        description = f"Action: {action}"
        if action in {"click", "move"}:
            description += f"\nViewport coordinates: X={x}, Y={y}"
        if value:
            description += f"\nInput: {value}"
        if QMessageBox.question(
            self, "Confirm Browser Pointer / Keyboard Action",
            "Perform this exact action inside the active in-scope VibeSec browser tab?\n\n"
            + description
            + "\n\nThis does not control your operating-system mouse or normal Chrome. A click or Enter can submit a page form.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return

        def completed(result):
            self.results.setPlainText(json.dumps(result, indent=2, ensure_ascii=False))
            self.status.setText(f"Approved in-browser {action} action completed.")
            self.refresh_tabs()

        self.status.setText(f"Running approved browser {action} action…")
        self._request_async(
            "pointer-action", "POST", "/api/browser/mouse",
            {"action": action, "x": x, "y": y, "value": value, "approved": True},
            timeout=16.0, success=completed,
            failure=lambda error: self._show_error("Browser pointer / keyboard action", error),
        )

    def launch_browser(self) -> None:
        self.status.setText("Launching isolated Chromium…")
        self._request_async(
            "launch", "POST", "/api/browser/launch", timeout=22.0,
            success=lambda _result: (
                self.status.setText("VibeSec built-in browser launched in its own window."),
                self.refresh_tabs(),
            ),
            failure=lambda error: self._show_error("Launch Built-in Browser", error),
        )

    def new_tab(self) -> None:
        self.status.setText("Creating an isolated browser tab…")
        self._request_async(
            "new-tab", "POST", "/api/browser/tabs/new", timeout=18.0,
            success=lambda _result: (
                self.status.setText("New isolated-browser tab created."),
                self.refresh_tabs(),
            ),
            failure=lambda error: self._show_error("New Tab", error),
        )

    def switch_selected_tab(self, index: int) -> None:
        if index < 0:
            return
        tab_id = self._selected_tab_id()
        if not tab_id:
            return
        self.status.setText("Switching browser tab…")
        self._request_async(
            "switch-tab", "POST", "/api/browser/tabs/activate",
            {"tab_id": tab_id}, timeout=8.0,
            success=lambda _result: (
                self.status.setText("Switched active Browser Lab tab."),
                self.refresh_tabs(),
            ),
            failure=lambda error: self._show_error("Switch tab", error),
        )

    def close_selected_tab(self) -> None:
        tab_id = self._selected_tab_id()
        if not tab_id:
            QMessageBox.information(self, "Built-in Browser", "There is no active tab to close.")
            return
        answer = QMessageBox.question(
            self, "Close Browser Tab", "Close the selected isolated-browser tab?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.status.setText("Closing browser tab…")
        self._request_async(
            "close-tab", "POST", "/api/browser/tabs/close",
            {"tab_id": tab_id}, timeout=10.0,
            success=lambda _result: (
                self.status.setText("Browser tab closed."),
                self.refresh_tabs(),
            ),
            failure=lambda error: self._show_error("Close tab", error),
        )

    def navigate_active_tab(self) -> None:
        url = self.url_input.text().strip()
        if not url:
            QMessageBox.information(self, "Built-in Browser", "Enter a URL first.")
            return
        tab_id = self._selected_tab_id()
        if not tab_id:
            QMessageBox.information(self, "Built-in Browser", "Launch the built-in browser or create one of its tabs first.")
            return
        answer = QMessageBox.question(
            self, "Confirm Navigation",
            f"Navigate the selected tab to this URL?\n\n{url}\n\nThe backend will only allow an origin already authorized in Scope Manager.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.status.setText("Starting navigation… the page can continue loading after the document opens.")
        self._request_async(
            "navigate", "POST", "/api/browser/navigate",
            {"url": url, "tab_id": tab_id, "approved": True}, timeout=18.0,
            success=lambda _result: (
                self.status.setText("Main document opened. Remaining page content may still be loading."),
                self.refresh_tabs(),
            ),
            failure=lambda error: self._show_error("Navigate", error),
        )

    def stop_browser(self) -> None:
        answer = QMessageBox.question(
            self, "Stop Built-in Browser",
            "Close only VibeSec’s separate built-in browser session and its tabs? Your regular Google Chrome will remain untouched.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.status.setText("Stopping the isolated browser session…")
        self._request_async(
            "stop-browser", "POST", "/api/browser/stop", timeout=14.0,
            success=lambda _result: (
                self.status.setText("VibeSec built-in browser stopped. Your regular Chrome was not affected."),
                self.refresh_tabs(),
            ),
            failure=lambda error: self._show_error("Stop Built-in Browser", error),
        )

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self._refresh_timer.start()
        self.refresh_tabs()

    def hideEvent(self, event) -> None:
        self._refresh_timer.stop()
        super().hideEvent(event)



class BackendSupervisor(QObject):
    output = Signal(str)
    state_changed = Signal(str, str)

    def __init__(self, parent: QObject | None = None):
        super().__init__(parent)
        self.process: QProcess | None = None
        self.last_health = "Unknown"
        self.last_error: str | None = None
        self._stopping = False

    def start(self) -> None:
        if self.process and self.process.state() != QProcess.ProcessState.NotRunning:
            self.output.emit("VibeSec backend is already running under this desktop session.")
            return
        python = ROOT / ".venv" / "bin" / "python"
        if not python.is_file():
            detail = f"VibeSec Python environment is missing: {python}. Run bash setup.sh in v3_3_dev first."
            self.last_error = detail
            self.state_changed.emit("Error", detail)
            self.output.emit(detail)
            return
        if not (ROOT / "vibesec_v33" / "__main__.py").is_file():
            detail = "The v3.3 backend package is missing. Update the v3.4 branch and check the v3_3_dev folder."
            self.last_error = detail
            self.state_changed.emit("Error", detail)
            self.output.emit(detail)
            return
        existing = _request_json(HEALTH_URL)
        if existing and existing.get("status") == "ok":
            self.last_error = None
            self.state_changed.emit("Running", "An existing VibeSec backend is already responding. Connected without launching a duplicate process.")
            return
        self.last_error = None
        process = QProcess(self)
        process.setWorkingDirectory(str(ROOT))
        env = process.processEnvironment()
        env.insert("VIBESEC_V33_HOST", "127.0.0.1")
        env.insert("VIBESEC_V33_PORT", "8890")
        env.insert("PYTHONUNBUFFERED", "1")
        env.insert("PYTHONIOENCODING", "utf-8")
        process.setProcessEnvironment(env)
        process.setProgram(str(python))
        process.setArguments(["-u", "-m", "vibesec_v33"])
        process.readyReadStandardOutput.connect(lambda: self._read(process, False))
        process.readyReadStandardError.connect(lambda: self._read(process, True))
        process.started.connect(lambda: self.state_changed.emit("Starting", "Backend process launched. Waiting for authenticated health check."))
        process.errorOccurred.connect(lambda error: self._on_process_error(process, error))
        process.finished.connect(self._on_finished)
        self.process = process
        self.state_changed.emit("Starting", "Launching the existing v3.3 backend...")
        process.start()

    def _read(self, process: QProcess, is_error: bool) -> None:
        data = process.readAllStandardError() if is_error else process.readAllStandardOutput()
        text = bytes(data).decode("utf-8", errors="replace").strip()
        if text:
            self.output.emit(text)

    def _on_process_error(self, process: QProcess, error) -> None:
        detail = process.errorString() or str(error)
        self.output.emit("Backend process error: " + detail)
        if self._stopping:
            self.output.emit("The backend reported a process error while shutting down; checking its final exit status.")
            return
        self.last_error = detail
        self.state_changed.emit("Error", "Could not start or manage the backend process: " + detail)

    def _on_finished(self, code: int, status: QProcess.ExitStatus) -> None:
        requested_stop = self._stopping
        self._stopping = False
        if code == 0 and status == QProcess.ExitStatus.NormalExit:
            self.last_error = None
            detail = "Backend shut down cleanly." if requested_stop else "Backend exited cleanly (code 0)."
            self.state_changed.emit("Stopped", detail)
        else:
            self.last_error = f"Backend exited unexpectedly (code {code}, status {status}). Check the activity log for the startup error."
            self.state_changed.emit("Failed", self.last_error)

    def stop(self) -> None:
        if not self.process or self.process.state() == QProcess.ProcessState.NotRunning:
            existing = _request_json(HEALTH_URL)
            if existing and existing.get("status") == "ok":
                self.state_changed.emit("Running", "This backend was started outside Desktop. It is left running; stop it from the terminal that launched it.")
            else:
                self.last_error = None
                self.state_changed.emit("Stopped", "Backend is not running.")
            return
        process = self.process
        self.last_error = None
        self._stopping = True
        self.state_changed.emit("Stopping", "Requesting authenticated graceful shutdown from VibeSec...")
        try:
            result = _post_json(APP_URL + "/api/shutdown", {})
            if result.get("status") != "shutting_down":
                raise RuntimeError("VibeSec did not confirm that shutdown was accepted.")
            self.output.emit("VibeSec accepted the graceful shutdown request; closing browser and workflow services...")
        except Exception as exc:
            self._stopping = False
            detail = "Graceful shutdown request failed; backend was left running: " + str(exc)
            self.last_error = detail
            self.output.emit(detail)
            self.state_changed.emit("Failed", detail)
            return

        # BrowserWorker cleanup can take several seconds; do not send SIGTERM
        # while it is closing. SIGTERM caused Qt to report CrashExit before.
        if not process.waitForFinished(15000):
            self._stopping = False
            detail = "VibeSec accepted shutdown but did not exit within 15 seconds. The process was left running rather than force-killed."
            self.last_error = detail
            self.output.emit(detail)
            self.state_changed.emit("Failed", detail)
            return
        if process.exitStatus() == QProcess.ExitStatus.NormalExit and process.exitCode() == 0:
            self.last_error = None
            self.state_changed.emit("Stopped", "VibeSec shut down cleanly.")
        else:
            detail = f"VibeSec exited abnormally during shutdown (code {process.exitCode()}, status {process.exitStatus()})."
            self.last_error = detail
            self.state_changed.emit("Failed", detail)

    def restart(self) -> None:
        if self.is_managed_running():
            self.output.emit("Restart requested. Stopping VibeSec gracefully before relaunch...")
            self.stop()
            if self.is_managed_running():
                self.output.emit("Restart cancelled because the backend did not finish stopping.")
                return
        QTimer.singleShot(250, self.start)

    def is_managed_running(self) -> bool:
        return bool(self.process and self.process.state() != QProcess.ProcessState.NotRunning)


class AIServiceSupervisor(QObject):
    output = Signal(str)
    state_changed = Signal(str, str)

    def __init__(self, parent: QObject | None = None):
        super().__init__(parent)
        self.process: QProcess | None = None
        self.last_error: str | None = None
        self._stopping = False

    def _health(self) -> dict | None:
        value = _request_json(V32_HEALTH_URL, timeout=1.0)
        if value and str(value.get("version", "")).startswith("3.2"):
            return value
        return None

    def start(self) -> None:
        if self.is_managed_running():
            self.output.emit("VibeSec v3.2 AI bridge is already running under this Desktop session.")
            self.state_changed.emit("Running", "Managed v3.2 AI bridge is running on 127.0.0.1:8888.")
            return

        existing = self._health()
        if existing:
            self.last_error = None
            detail = "Existing VibeSec v3.2 AI bridge detected. Connected without starting a duplicate process."
            if existing.get("status") != "ok":
                detail += " Health status: " + str(existing.get("status"))
            self.state_changed.emit("Running", detail)
            return

        if not V32_SCRIPT.is_file():
            detail = f"Original v3.2 server not found: {V32_SCRIPT}. Keep vibesec_studio_v3.py in the VibeSec repository root."
            self.last_error = detail
            self.output.emit(detail)
            self.state_changed.emit("Missing", detail)
            return
        if not V32_UI.is_file():
            detail = f"Original v3.2 UI not found: {V32_UI}. Keep v3_ui.html beside vibesec_studio_v3.py."
            self.last_error = detail
            self.output.emit(detail)
            self.state_changed.emit("Missing", detail)
            return

        python = ROOT / ".venv" / "bin" / "python"
        if not python.is_file():
            python = Path(sys.executable)
        if not python.is_file():
            detail = "Could not find a Python interpreter to launch the v3.2 AI bridge."
            self.last_error = detail
            self.output.emit(detail)
            self.state_changed.emit("Error", detail)
            return

        self.last_error = None
        self._stopping = False
        process = QProcess(self)
        process.setWorkingDirectory(str(V32_ROOT))
        env = process.processEnvironment()
        env.insert("VIBESEC_HOST", "127.0.0.1")
        env.insert("VIBESEC_PORT", "8888")
        env.insert("PYTHONUNBUFFERED", "1")
        env.insert("PYTHONIOENCODING", "utf-8")
        process.setProcessEnvironment(env)
        process.setProgram(str(python))
        process.setArguments(["-u", str(V32_SCRIPT)])
        process.readyReadStandardOutput.connect(lambda: self._read(process, False))
        process.readyReadStandardError.connect(lambda: self._read(process, True))
        process.started.connect(lambda: self.state_changed.emit("Starting", "Launching the original VibeSec v3.2 AI server on 127.0.0.1:8888."))
        process.errorOccurred.connect(lambda error: self._on_process_error(process, error))
        process.finished.connect(self._on_finished)
        self.process = process
        self.output.emit("Starting original v3.2 AI bridge from the repository root. Existing ~/ai-studio, ~/pentest-workspace, and ~/.local/share/opencode/auth.json locations are preserved.")
        self.state_changed.emit("Starting", "Starting VibeSec v3.2 AI bridge...")
        process.start()

    def _read(self, process: QProcess, is_error: bool) -> None:
        data = process.readAllStandardError() if is_error else process.readAllStandardOutput()
        value = bytes(data).decode("utf-8", errors="replace").strip()
        if value:
            self.output.emit("AI bridge: " + value)

    def _on_process_error(self, process: QProcess, error) -> None:
        detail = process.errorString() or str(error)
        self.output.emit("AI bridge process error: " + detail)
        if self._stopping:
            return
        self.last_error = detail
        self.state_changed.emit("Error", "Could not start or manage v3.2 AI bridge: " + detail)

    def _on_finished(self, code: int, status: QProcess.ExitStatus) -> None:
        requested_stop = self._stopping
        self._stopping = False
        if requested_stop and code == 0 and status == QProcess.ExitStatus.NormalExit:
            self.last_error = None
            self.state_changed.emit("Stopped", "VibeSec v3.2 AI bridge shut down cleanly.")
        elif code == 0 and status == QProcess.ExitStatus.NormalExit:
            self.state_changed.emit("Stopped", "VibeSec v3.2 AI bridge exited cleanly.")
        else:
            self.last_error = f"VibeSec v3.2 AI bridge exited unexpectedly (code {code}, status {status})."
            self.state_changed.emit("Failed", self.last_error)

    def stop(self) -> None:
        if not self.is_managed_running():
            if self._health():
                self.state_changed.emit("Running", "The v3.2 AI bridge was started outside Desktop. It is left running; stop it from the terminal that launched it.")
            else:
                self.last_error = None
                self.state_changed.emit("Stopped", "VibeSec v3.2 AI bridge is not running.")
            return

        process = self.process
        self._stopping = True
        self.last_error = None
        self.state_changed.emit("Stopping", "Sending Ctrl+C-equivalent SIGINT to the managed v3.2 server for graceful shutdown.")
        try:
            pid = int(process.processId())
            if pid > 0:
                os.kill(pid, signal.SIGINT)
            else:
                raise ProcessLookupError("The AI bridge process no longer has a valid PID.")
        except ProcessLookupError:
            pass
        except OSError as exc:
            self._stopping = False
            self.last_error = "Could not request graceful v3.2 shutdown: " + str(exc)
            self.output.emit(self.last_error)
            self.state_changed.emit("Failed", self.last_error)
            return

        if not process.waitForFinished(8000):
            self._stopping = False
            detail = "The v3.2 bridge did not exit after SIGINT within 8 seconds. It was left running; Desktop did not force-kill it."
            self.last_error = detail
            self.output.emit(detail)
            self.state_changed.emit("Failed", detail)
            return
        if process.exitStatus() == QProcess.ExitStatus.NormalExit and process.exitCode() == 0:
            self._stopping = False
            self.state_changed.emit("Stopped", "VibeSec v3.2 AI bridge shut down cleanly.")
        else:
            self._stopping = False
            detail = f"VibeSec v3.2 AI bridge exited abnormally (code {process.exitCode()}, status {process.exitStatus()})."
            self.last_error = detail
            self.state_changed.emit("Failed", detail)

    def restart(self) -> None:
        if self.is_managed_running():
            self.stop()
            if self.is_managed_running():
                self.output.emit("AI bridge restart cancelled because graceful shutdown did not complete.")
                return
            QTimer.singleShot(250, self.start)
            return
        if self._health():
            self.state_changed.emit("Running", "The v3.2 AI bridge is externally managed. Desktop will not restart or duplicate it.")
            return
        self.start()

    def is_managed_running(self) -> bool:
        return bool(self.process and self.process.state() != QProcess.ProcessState.NotRunning)


class DashboardCard(QFrame):
    def __init__(self, title: str, value: str = "Checking", detail: str = ""):
        super().__init__()
        self.setObjectName("dashboardCard")
        layout = QVBoxLayout(self)
        self.title = QLabel(title.upper())
        self.title.setObjectName("cardTitle")
        self.value = QLabel(value)
        self.value.setObjectName("cardValue")
        self.detail = QLabel(detail)
        self.detail.setObjectName("muted")
        self.detail.setWordWrap(True)
        layout.addWidget(self.title)
        layout.addWidget(self.value)
        layout.addWidget(self.detail)

    def update_value(self, value: str, detail: str = "") -> None:
        self.value.setText(value)
        self.detail.setText(detail)


class WorkspaceSwitcherDialog(QDialog):
    """Fast keyboard-driven switcher for all top-level VibeSec workspaces."""

    def __init__(self, workspace_names: list[str], parent=None):
        super().__init__(parent)
        self.setWindowTitle("Quick switch · VibeSec")
        self.setModal(True)
        self.setMinimumSize(500, 430)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(10)
        heading = QLabel("GO TO WORKSPACE")
        heading.setObjectName("switcherHeading")
        layout.addWidget(heading)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Type a workspace name…")
        self.search.setClearButtonEnabled(True)
        self.search.setObjectName("switcherSearch")
        layout.addWidget(self.search)
        self.results = QListWidget()
        self.results.setObjectName("switcherResults")
        for index, name in enumerate(workspace_names):
            item = QListWidgetItem(name)
            item.setData(Qt.ItemDataRole.UserRole, index)
            self.results.addItem(item)
        layout.addWidget(self.results, 1)
        hint = QLabel("Enter to open · Esc to close · Ctrl+1–9 also works")
        hint.setObjectName("switcherHint")
        layout.addWidget(hint)
        self.search.textChanged.connect(self.filter_workspaces)
        self.search.returnPressed.connect(self.accept_first_visible)
        self.results.itemActivated.connect(lambda _item: self.accept())
        self.search.setFocus()
        self.filter_workspaces("")

    def filter_workspaces(self, query: str) -> None:
        needle = str(query or "").strip().casefold()
        first_visible = -1
        for row in range(self.results.count()):
            item = self.results.item(row)
            matches = not needle or needle in item.text().casefold()
            item.setHidden(not matches)
            if matches and first_visible < 0:
                first_visible = row
        self.results.setCurrentRow(first_visible)

    def accept_first_visible(self) -> None:
        item = self.results.currentItem()
        if item is not None and not item.isHidden():
            self.accept()

    def selected_workspace_index(self) -> int | None:
        item = self.results.currentItem()
        if item is None or item.isHidden():
            return None
        value = item.data(Qt.ItemDataRole.UserRole)
        return int(value) if isinstance(value, int) else None


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("VibeSec AI Studio 4.3 · NOVA")
        self.resize(1280, 820)
        self.setMinimumSize(1050, 680)
        self.supervisor = BackendSupervisor(self)
        self.ai_supervisor = AIServiceSupervisor(self)
        self._health_worker: DesktopHealthWorker | None = None
        self.supervisor.output.connect(self.append_log)
        self.supervisor.state_changed.connect(self.on_backend_state)
        self.ai_supervisor.output.connect(self.append_log)
        self.ai_supervisor.state_changed.connect(self.on_ai_bridge_state)
        self._build_ui()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_health)
        self.timer.start(2500)
        self.refresh_health()

    def _build_ui(self) -> None:
        root = QWidget()
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(220)
        side = QVBoxLayout(sidebar)
        brand = QLabel("VibeSec")
        brand.setObjectName("brand")
        sub = QLabel("AI SECURITY WORKSTATION")
        sub.setObjectName("brandSub")
        side.addWidget(brand)
        side.addWidget(sub)
        side.addSpacing(20)
        nav_heading = QLabel("WORKSPACES")
        nav_heading.setObjectName("navSectionTitle")
        side.addWidget(nav_heading)
        self.nav_search = QLineEdit()
        self.nav_search.setObjectName("navSearch")
        self.nav_search.setClearButtonEnabled(True)
        self.nav_search.setPlaceholderText("Find a workspace…")
        self.nav_search.setToolTip("Filter workspace navigation. Press Ctrl+K for the quick switcher.")
        side.addWidget(self.nav_search)
        self.switch_workspace_button = QPushButton("⌕  Quick switch     Ctrl+K")
        self.switch_workspace_button.setObjectName("switchWorkspaceButton")
        self.switch_workspace_button.clicked.connect(self.open_workspace_switcher)
        side.addWidget(self.switch_workspace_button)
        self.nav = QListWidget()
        self.nav.setObjectName("navigation")
        sections = ["Dashboard", "Chat", "Built-in Browser", "Real Chrome + Extension",
                    "JavaScript Lab", "Automation Center", "Security Analyzer",
                    "Tools & Playbooks", "Projects", "Engagement Studio", "Findings", "Reports", "Terminal & Workspace", "Settings"]
        for name in sections:
            item = QListWidgetItem(name)
            self.nav.addItem(item)
        self.nav.setCurrentRow(0)
        self.nav_search.textChanged.connect(self.filter_navigation)
        side.addWidget(self.nav, 1)
        foot = QLabel("V4.3 NOVA PREVIEW · LINUX")
        foot.setObjectName("muted")
        side.addWidget(foot)

        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(28, 24, 28, 24)
        content_layout.setSpacing(18)

        top = QHBoxLayout()
        heading = QVBoxLayout()
        self.page_title = QLabel("Dashboard")
        self.page_title.setObjectName("pageTitle")
        self.page_subtitle = QLabel("Your VibeSec services, tools, and workspace at a glance.")
        self.page_subtitle.setObjectName("muted")
        heading.addWidget(self.page_title)
        heading.addWidget(self.page_subtitle)
        top.addLayout(heading, 1)
        self.start_button = QPushButton("▶  Start VibeSec")
        self.start_button.setObjectName("primaryButton")
        self.start_button.clicked.connect(self.start_all_services)
        self.restart_button = QPushButton("↻  Restart")
        self.restart_button.clicked.connect(self.restart_all_services)
        self.stop_button = QPushButton("■  Stop")
        self.stop_button.clicked.connect(self.stop_all_services)
        top.addWidget(self.start_button)
        top.addWidget(self.restart_button)
        top.addWidget(self.stop_button)
        content_layout.addLayout(top)

        cards = QHBoxLayout()
        self.backend_card = DashboardCard("V3.3 backend", "Stopped", "Local service · 127.0.0.1:8890")
        self.ai_card = DashboardCard("V3.2 AI bridge", "Not checked", "Expected at 127.0.0.1:8888")
        self.browser_card = DashboardCard("Built-in Browser", "Not checked", "Separate Chromium window · isolated profile")
        self.chrome_card = DashboardCard("Real Google Chrome", "Extension", "Your normal Chrome tabs · attach via Companion")
        for card in (self.backend_card, self.ai_card, self.browser_card, self.chrome_card):
            cards.addWidget(card)
        content_layout.addLayout(cards)

        self.stack = QStackedWidget()
        dashboard = QWidget()
        dashboard.setObjectName("dashboardPage")
        dash_layout = QVBoxLayout(dashboard)
        dash_layout.setContentsMargins(2, 2, 2, 10)
        dash_layout.setSpacing(16)

        hero = QFrame()
        hero.setObjectName("dashboardHero")
        hero_layout = QHBoxLayout(hero)
        hero_layout.setContentsMargins(22, 20, 22, 20)
        hero_layout.setSpacing(18)

        hero_copy = QVBoxLayout()
        hero_kicker = QLabel("VIBESEC 4.3 NOVA  /  SECURITY WORKSTATION")
        hero_kicker.setObjectName("dashboardKicker")
        hero_title = QLabel("Your security workspace.\nAll in one view.")
        hero_title.setObjectName("dashboardHeadline")
        hero_description = QLabel(
            "Launch your workspaces, check service health, and keep authorized testing organized."
        )
        hero_description.setObjectName("dashboardDescription")
        hero_description.setWordWrap(True)
        hero_copy.addWidget(hero_kicker)
        hero_copy.addWidget(hero_title)
        hero_copy.addWidget(hero_description)
        hero_layout.addLayout(hero_copy, 1)

        hero_status = QVBoxLayout()
        hero_status.addStretch(1)
        self.dashboard_status = QLabel("CHECKING SYSTEMS")
        self.dashboard_status.setObjectName("dashboardStatus")
        self.dashboard_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.dashboard_status_detail = QLabel("Checking the local API and AI bridge.")
        self.dashboard_status_detail.setObjectName("dashboardStatusDetail")
        self.dashboard_status_detail.setWordWrap(True)
        self.dashboard_status_detail.setAlignment(Qt.AlignmentFlag.AlignRight)
        hero_status.addWidget(self.dashboard_status, 0, Qt.AlignmentFlag.AlignRight)
        hero_status.addWidget(self.dashboard_status_detail, 0, Qt.AlignmentFlag.AlignRight)
        hero_status.addStretch(1)
        hero_layout.addLayout(hero_status)
        dash_layout.addWidget(hero)

        quick_header = QHBoxLayout()
        quick_title = QLabel("QUICK ACCESS")
        quick_title.setObjectName("dashboardSectionTitle")
        quick_caption = QLabel("Jump straight into a workspace")
        quick_caption.setObjectName("dashboardSectionCaption")
        quick_header.addWidget(quick_title)
        quick_header.addStretch(1)
        quick_header.addWidget(quick_caption)
        dash_layout.addLayout(quick_header)

        shortcuts = QHBoxLayout()
        shortcuts.setSpacing(12)

        def add_dashboard_shortcut(eyebrow, title, description, button_text, nav_row, object_name):
            card = QFrame()
            card.setObjectName("dashboardShortcut")
            card.setProperty("accent", object_name)
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(15, 15, 15, 15)
            card_layout.setSpacing(8)
            eyebrow_label = QLabel(eyebrow)
            eyebrow_label.setObjectName("dashboardShortcutEyebrow")
            title_label = QLabel(title)
            title_label.setObjectName("dashboardShortcutTitle")
            description_label = QLabel(description)
            description_label.setObjectName("dashboardShortcutDescription")
            description_label.setWordWrap(True)
            action_button = QPushButton(button_text)
            action_button.setObjectName("dashboardShortcutButton")
            if nav_row == 2:
                action_button.clicked.connect(self._open_browser_lab)
            else:
                action_button.clicked.connect(
                    lambda checked=False, target=nav_row: self.navigate_to_workspace(target)
                )
            card_layout.addWidget(eyebrow_label)
            card_layout.addWidget(title_label)
            card_layout.addWidget(description_label, 1)
            card_layout.addWidget(action_button)
            shortcuts.addWidget(card, 1)

        add_dashboard_shortcut(
            "AI WORKSPACE", "AI Chat",
            "Code, ask questions, and work with your connected AI providers.",
            "OPEN CHAT  →", 1, "cyan"
        )
        add_dashboard_shortcut(
            "ISOLATED BROWSER", "Browser Lab",
            "Use the separate Playwright browser with its own session and storage.",
            "OPEN BROWSER  →", 2, "violet"
        )
        add_dashboard_shortcut(
            "SECURITY REVIEW", "Security Analyzer",
            "Review authorized targets and organize security findings.",
            "OPEN ANALYZER  →", 6, "amber"
        )
        add_dashboard_shortcut(
            "WORK MANAGEMENT", "Projects",
            "Keep scopes, notes, and assessment work organized.",
            "OPEN PROJECTS  →", 8, "green"
        )
        dash_layout.addLayout(shortcuts)

        lower_row = QHBoxLayout()
        lower_row.setSpacing(12)

        guidance = QFrame()
        guidance.setObjectName("dashboardInfoPanel")
        guidance_layout = QVBoxLayout(guidance)
        guidance_layout.setContentsMargins(17, 15, 17, 15)
        guidance_layout.setSpacing(6)
        guidance_title = QLabel("BUILT FOR CONTROLLED TESTING")
        guidance_title.setObjectName("dashboardPanelTitle")
        guidance_text = QLabel(
            "Keep activity within an explicitly authorized scope. Browser Lab stays separate "
            "from your normal Google Chrome, and AI Chat works without launching Browser Lab."
        )
        guidance_text.setObjectName("dashboardPanelText")
        guidance_text.setWordWrap(True)
        guidance_layout.addWidget(guidance_title)
        guidance_layout.addWidget(guidance_text)
        lower_row.addWidget(guidance, 3)

        more_panel = QFrame()
        more_panel.setObjectName("dashboardInfoPanel")
        more_layout = QVBoxLayout(more_panel)
        more_layout.setContentsMargins(17, 15, 17, 15)
        more_layout.setSpacing(8)
        more_title = QLabel("MORE WAYS TO WORK")
        more_title.setObjectName("dashboardPanelTitle")
        more_layout.addWidget(more_title)
        more_actions = QHBoxLayout()
        web_studio_button = QPushButton("OPEN WEB STUDIO")
        web_studio_button.clicked.connect(lambda: webbrowser.open(APP_URL + "/"))
        hud_button = QPushButton("OPEN MINI HUD")
        hud_button.clicked.connect(lambda: webbrowser.open(APP_URL + "/hud"))
        more_actions.addWidget(web_studio_button)
        more_actions.addWidget(hud_button)
        more_layout.addLayout(more_actions)
        lower_row.addWidget(more_panel, 2)
        dash_layout.addLayout(lower_row)
        dash_layout.addStretch(1)

        dashboard_scroll = QScrollArea()
        dashboard_scroll.setWidgetResizable(True)
        dashboard_scroll.setFrameShape(QFrame.Shape.NoFrame)
        dashboard_scroll.setWidget(dashboard)
        self.stack.addWidget(dashboard_scroll)

        # Build lightweight placeholders now; construct each full workspace on first use.
        self.workspace_pages = {}
        page_definitions = [
            ("Chat", AIStudioPage),
            ("Built-in Browser", BrowserLabPage),
            ("Real Chrome + Extension", ChromeCompanionPage),
            ("JavaScript Lab", JavaScriptLabPage),
            ("Automation Center", AutomationCenterPage),
            ("Security Analyzer", SecurityAnalyzerPage),
            ("Tools & Playbooks", ToolsPlaybooksPage),
            ("Projects", ProjectsPage),
            ("Engagement Studio", EngagementStudioPage),
            ("Findings", FindingsPage),
            ("Reports", ReportsPage),
            ("Terminal & Workspace", TerminalWorkspacePage),
            ("Settings", SettingsPage),
        ]
        self.workspace_factories = dict(page_definitions)
        self.workspace_placeholders = {}
        for name in self.workspace_factories:
            placeholder = QWidget()
            self.workspace_placeholders[name] = placeholder
            self.stack.addWidget(placeholder)
        self.browser_lab_page = None

        self.nav.currentRowChanged.connect(self.change_page)
        self.quick_switch_shortcut = QShortcut(QKeySequence("Ctrl+K"), self)
        self.quick_switch_shortcut.activated.connect(self.open_workspace_switcher)
        self.workspace_shortcuts = []
        for shortcut_number in range(1, 10):
            shortcut = QShortcut(QKeySequence(f"Ctrl+{shortcut_number}"), self)
            shortcut.activated.connect(
                lambda number=shortcut_number: self.navigate_to_workspace(number - 1)
            )
            self.workspace_shortcuts.append(shortcut)
        content_layout.addWidget(self.stack, 1)

        log_header = QHBoxLayout()
        log_label = QLabel("SERVICE ACTIVITY")
        log_label.setObjectName("cardTitle")
        self.activity_toggle_button = QPushButton("Show activity")
        self.activity_toggle_button.setObjectName("activityToggleButton")
        self.activity_toggle_button.clicked.connect(self.toggle_activity_log)
        clear_button = QPushButton("Clear")
        clear_button.clicked.connect(lambda: self.log.clear())
        log_header.addWidget(log_label)
        log_header.addStretch(1)
        log_header.addWidget(self.activity_toggle_button)
        log_header.addWidget(clear_button)
        content_layout.addLayout(log_header)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumHeight(150)
        self.log.setPlaceholderText("VibeSec startup and service messages will appear here.")
        self.log.setVisible(False)
        content_layout.addWidget(self.log)

        outer.addWidget(sidebar)
        outer.addWidget(content, 1)
        self.setCentralWidget(root)
        self.setStyleSheet("""
            QMainWindow, QWidget { background: #10141d; color: #e8edf7; font-family: 'Inter', 'Noto Sans', sans-serif; }
            #sidebar { background: #0b0f17; border-right: 1px solid #242c3b; }
            #brand { font-size: 27px; font-weight: 800; color: #f4f7ff; padding-left: 8px; }
            #brandSub, #muted { color: #a6b4c9; font-size: 12px; }
            #brandSub { padding-left: 9px; letter-spacing: 1px; }
            #navSectionTitle { color: #7f91aa; font-size: 10px; font-weight: 850; letter-spacing: 1.6px; padding: 0 4px; }
            #navSearch { background: #111b2a; border: 1px solid #34445d; border-radius: 9px; color: #eef5ff; padding: 10px 11px; font-size: 12px; selection-background-color: #087e9c; }
            #navSearch:focus { border: 1px solid #39bde2; }
            #switchWorkspaceButton { background: #14243a; border: 1px solid #34516e; color: #c5e9ff; text-align: left; padding: 10px 11px; font-size: 11px; }
            #switchWorkspaceButton:hover { background: #1a3450; border-color: #4b9cc5; }
            #activityToggleButton { background: #17283a; border-color: #344c66; color: #b9d4e9; }
            #pageTitle { font-size: 30px; font-weight: 800; }
            #sectionTitle { font-size: 20px; font-weight: 700; }
            #cardTitle { color: #91a0b8; font-size: 10px; font-weight: 700; letter-spacing: 1px; }
            #cardValue { font-size: 19px; font-weight: 700; color: #eaf2ff; }
            #dashboardCard { background: #171e2b; border: 1px solid #293449; border-radius: 12px; }
            #navigation { background: transparent; border: 0; outline: 0; color: #aeb9cb; }
            #navigation { font-size: 12px; outline: 0; }
            #navigation::item { padding: 12px 12px; border-radius: 8px; margin: 2px 0; }
            #navigation::item:hover { background: #17283a; color: #edf7ff; }
            #navigation::item:selected { background: #153a50; color: #b7efff; border-left: 3px solid #44c8ef; font-weight: 750; }
            #switcherHeading { color: #dff6ff; font-size: 12px; font-weight: 850; letter-spacing: 1.4px; }
            #switcherSearch { background: #111b2a; border: 1px solid #3b5873; border-radius: 9px; padding: 11px; color: #f0f6ff; font-size: 14px; }
            #switcherResults { background: #0d1522; border: 1px solid #2c3d54; border-radius: 9px; color: #d7e8fa; font-size: 13px; }
            #switcherResults::item { padding: 11px; border-radius: 6px; }
            #switcherResults::item:selected { background: #17435b; color: #ffffff; }
            #switcherHint { color: #96a8c0; font-size: 11px; }
            QPushButton { background: #202a3a; border: 1px solid #34445d; border-radius: 8px; padding: 9px 13px; color: #edf4ff; }
            QPushButton:hover { background: #29384d; }
            #primaryButton { background: #087e9c; border-color: #159dbd; font-weight: 700; }
            #primaryButton:hover { background: #0995b8; }
            QPlainTextEdit { background: #0a0e15; border: 1px solid #293449; border-radius: 8px; color: #a8d9c2; padding: 8px; font-family: monospace; }
            #dashboardPage { background: transparent; }
            #dashboardHero { background: qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #10283b,stop:.58 #17233b,stop:1 #292044); border: 1px solid #31516d; border-radius: 16px; }
            #dashboardKicker { color: #71dfff; font-size: 10px; font-weight: 850; letter-spacing: 2px; }
            #dashboardHeadline { color: #f1f7ff; font-size: 30px; font-weight: 850; }
            #dashboardDescription { color: #b7c6db; font-size: 13px; }
            #dashboardStatus { color: #a5f3d0; background: #103d38; border: 1px solid #247e6e; border-radius: 13px; padding: 8px 12px; font-size: 10px; font-weight: 850; letter-spacing: 1px; }
            #dashboardStatusDetail { color: #9aabc5; font-size: 10px; }
            #dashboardSectionTitle { color: #dbe9fa; font-size: 12px; font-weight: 850; letter-spacing: 1.5px; }
            #dashboardSectionCaption { color: #8293ad; font-size: 10px; }
            #dashboardShortcut { background: qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #172235,stop:1 #141d2c); border: 1px solid #2b3d55; border-radius: 13px; min-height: 168px; }
            #dashboardShortcut:hover { border: 1px solid #4c88ae; }
            #dashboardShortcutEyebrow { color: #69cfe9; font-size: 9px; font-weight: 850; letter-spacing: 1.4px; }
            #dashboardShortcutTitle { color: #edf5ff; font-size: 18px; font-weight: 800; }
            #dashboardShortcutDescription { color: #b0bfd4; font-size: 12px; }
            #dashboardShortcutButton { background: #1b3b54; border: 1px solid #32617f; border-radius: 7px; padding: 8px 9px; color: #c9f1ff; font-size: 9px; font-weight: 850; }
            #dashboardShortcutButton:hover { background: #245471; border-color: #5ac9ee; }
            #dashboardInfoPanel { background: #131d2b; border: 1px solid #29394e; border-radius: 12px; }
            #dashboardPanelTitle { color: #c8d9ef; font-size: 10px; font-weight: 850; letter-spacing: 1.2px; }
            #dashboardPanelText { color: #b0bfd4; font-size: 12px; }
        """)

    def filter_navigation(self, query: str) -> None:
        """Filter navigation items without changing their stack indexes."""
        needle = str(query or "").strip().casefold()
        visible_rows = []
        for row in range(self.nav.count()):
            item = self.nav.item(row)
            matches = not needle or needle in item.text().casefold()
            item.setHidden(not matches)
            if matches:
                visible_rows.append(row)
        if visible_rows and self.nav.currentRow() not in visible_rows:
            self.nav.setCurrentRow(visible_rows[0])

    def navigate_to_workspace(self, index: int) -> None:
        """Open a workspace by its stable row index, clearing any active filter."""
        if 0 <= index < self.nav.count():
            self.nav_search.clear()
            self.nav.setCurrentRow(index)

    def open_workspace_switcher(self) -> None:
        """Open the searchable global workspace switcher (Ctrl+K)."""
        names = [self.nav.item(row).text() for row in range(self.nav.count())]
        dialog = WorkspaceSwitcherDialog(names, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            selected = dialog.selected_workspace_index()
            if selected is not None:
                self.navigate_to_workspace(selected)

    def toggle_activity_log(self) -> None:
        visible = not self.log.isVisible()
        self.log.setVisible(visible)
        self.activity_toggle_button.setText("Hide activity" if visible else "Show activity")

    def _open_browser_lab(self) -> None:
        """Open the isolated Browser Lab from the Dashboard shortcut."""
        self.nav_search.clear()
        self.nav.setCurrentRow(2)

    def change_page(self, index: int) -> None:
        target_index = max(0, index)
        item = self.nav.item(index)
        if item is not None and index > 0:
            name = item.text()
            if name not in self.workspace_pages:
                page_class = self.workspace_factories.get(name)
                if page_class is not None:
                    # Heavy workspace widgets are created only when the user opens them.
                    page = page_class()
                    old_page = self.stack.widget(target_index)
                    if old_page is not None:
                        # QStackedWidget has no replaceWidget(); remove and reinsert
                        # at the same index so navigation rows keep stable indexes.
                        self.stack.removeWidget(old_page)
                    self.stack.insertWidget(target_index, page)
                    if old_page is not None:
                        old_page.deleteLater()
                    self.workspace_pages[name] = page
                    self.workspace_placeholders.pop(name, None)
                    if name == "Built-in Browser":
                        self.browser_lab_page = page
                    elif name == "Chat":
                        page.set_bridge_controls(
                            self.ai_supervisor.start,
                            self.ai_supervisor.restart,
                            self.ai_supervisor.stop,
                        )
                        page.set_bridge_status(
                            self.ai_card.value.text(),
                            self.ai_card.detail.text(),
                        )
        self.stack.setCurrentIndex(target_index)
        if item:
            self.page_title.setText(item.text())
            descriptions = {
                "Dashboard": "See what is running and jump into your next task.",
                "Chat": "Ask questions, review findings, and get help planning authorized tests.",
                "Built-in Browser": "Use an isolated browser for approved web assessments.",
                "Real Chrome + Extension": "Attach only the Chrome tab you explicitly choose.",
                "JavaScript Lab": "Review and run approved snippets in the selected browser context.",
                "Automation Center": "Build, review, and control repeatable workflows.",
                "Security Analyzer": "Review scope, observations, and security assessment results.",
                "Tools & Playbooks": "Understand available tools and choose reviewed workflows.",
                "Projects": "Organize targets, notes, and assessment work.",
                "Engagement Studio": "Manage assets, findings, evidence, and engagement status.",
                "Findings": "Prioritize, verify, and track security findings.",
                "Reports": "Prepare clear reports with traceable supporting evidence.",
                "Terminal & Workspace": "Manage local project files and approved diagnostics.",
                "Settings": "Configure appearance, integrations, and local preferences.",
            }
            self.page_subtitle.setText(descriptions.get(item.text(), "VibeSec workspace"))
            page = self.workspace_pages.get(item.text())
            if page is not None:
                refreshers = {
                    "Built-in Browser": ("refresh_tabs",),
                    "Real Chrome + Extension": ("refresh_status",),
                    "JavaScript Lab": ("load_snippets",),
                    "Automation Center": ("refresh_history",),
                    "Projects": ("refresh_scope", "refresh_projects"),
                    "Engagement Studio": ("refresh_engagements",),
                    "Findings": ("refresh", "load_projects"),
                    "Settings": ("refresh_connection",),
                    "Tools & Playbooks": ("refresh_inventory",),
                }
                for method_name in refreshers.get(item.text(), ()):
                    method = getattr(page, method_name, None)
                    if callable(method):
                        method()

    def append_log(self, message: str) -> None:
        self.log.appendPlainText(message)

    def _refresh_dashboard_status(self) -> None:
        if not hasattr(self, "dashboard_status"):
            return
        backend = self.backend_card.value.text().strip()
        ai = self.ai_card.value.text().strip()
        if backend == "Failed" or ai == "Failed":
            label = "ACTION REQUIRED"
            detail = "A service reported an error. Review Service Activity below."
            style = "color:#fecaca;background:#4a2029;border:1px solid #9b4654;"
        elif backend == "Running" and ai == "Running":
            label = "CORE SERVICES ONLINE"
            detail = "Local API and AI bridge are responding."
            style = "color:#a5f3d0;background:#103d38;border:1px solid #247e6e;"
        elif backend == "Starting" or ai == "Starting":
            label = "STARTING SERVICES"
            detail = "VibeSec is waiting for a local service to become ready."
            style = "color:#fde68a;background:#463719;border:1px solid #8c6b2b;"
        else:
            label = "READY WHEN YOU ARE"
            detail = f"Local API: {backend}   ·   AI bridge: {ai}"
            style = "color:#bae6fd;background:#17354b;border:1px solid #32617f;"
        self.dashboard_status.setText(label)
        self.dashboard_status.setStyleSheet(
            style + "border-radius:13px;padding:8px 12px;font-size:10px;font-weight:850;letter-spacing:1px;"
        )
        self.dashboard_status_detail.setText(detail)

    def on_backend_state(self, state: str, detail: str) -> None:
        self.backend_card.update_value(state, detail)
        self.append_log(detail)
        self._refresh_dashboard_status()

    def on_ai_bridge_state(self, state: str, detail: str) -> None:
        self.ai_card.update_value(state, detail)
        page = self.workspace_pages.get("Chat")
        if page is not None:
            page.set_bridge_status(state, detail)
        self.append_log(detail)
        self._refresh_dashboard_status()

    def start_all_services(self) -> None:
        self.append_log("Starting the VibeSec v3.3 core and the original v3.2 AI bridge...")
        self.supervisor.start()
        self.ai_supervisor.start()

    def stop_all_services(self) -> None:
        self.append_log("Stopping Desktop-managed AI and core services gracefully...")
        self.ai_supervisor.stop()
        self.supervisor.stop()

    def restart_all_services(self) -> None:
        self.append_log("Restarting Desktop-managed VibeSec services...")
        self.ai_supervisor.stop()
        self.supervisor.restart()
        QTimer.singleShot(900, self.ai_supervisor.start)

    def _get_json(self, url: str) -> dict | None:
        return _request_json(url)

    def refresh_health(self) -> None:
        """Refresh service state in the background so browser work cannot freeze the shell."""
        if self._health_worker is not None and self._health_worker.isRunning():
            return
        worker = DesktopHealthWorker(self)
        self._health_worker = worker
        worker.completed.connect(self._apply_health_snapshot)
        worker.finished.connect(lambda worker=worker: self._release_health_worker(worker))
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _release_health_worker(self, worker: DesktopHealthWorker) -> None:
        if self._health_worker is worker:
            self._health_worker = None

    def _apply_health_snapshot(self, snapshot: dict) -> None:
        health = snapshot.get("health")
        ai = snapshot.get("ai")
        chrome = snapshot.get("chrome")
        if health and health.get("status") == "ok":
            self.backend_card.update_value("Running", f"v{health.get('version', '3.3')} · 127.0.0.1:8890")
            built_in = health.get("browser") or {}
            if built_in.get("launched"):
                tab_count = len(built_in.get("tabs") or [])
                self.browser_card.update_value("Running", f"VibeSec Built-in Browser · {tab_count} tab(s) · separate Chromium session")
            else:
                self.browser_card.update_value("Available", "VibeSec's separate browser is stopped and ready to launch. Your real Chrome is independent.")
            attached = chrome.get("page") if isinstance(chrome, dict) else None
            if isinstance(attached, dict):
                title = str(attached.get("title") or "Chrome tab")[:80]
                origin = str(attached.get("origin") or "")[:120]
                self.chrome_card.update_value("Attached", f"Real Google Chrome · {title} · {origin}")
            else:
                self.chrome_card.update_value("Not attached", "Your actual Chrome is separate. Attach a chosen tab with VibeSec Companion.")
        elif self.supervisor.is_managed_running():
            self.backend_card.update_value("Starting", "Process is running; waiting for the health endpoint.")
            self.browser_card.update_value("Waiting", "Waiting for the VibeSec built-in browser service.")
            self.chrome_card.update_value("Waiting", "Real Chrome attachment status is not checked until the backend is ready.")
        elif self.supervisor.last_error:
            self.backend_card.update_value("Failed", self.supervisor.last_error)
            self.browser_card.update_value("Offline", "Resolve the backend startup error before launching the built-in browser.")
            self.chrome_card.update_value("Unavailable", "Start the local service to check the real Chrome extension connection.")
        else:
            self.backend_card.update_value("Stopped", "Local service · 127.0.0.1:8890")
            self.browser_card.update_value("Offline", "Start VibeSec to make the separate built-in browser available.")
            self.chrome_card.update_value("Not checked", "Your actual Chrome is independent; the extension attaches through the local VibeSec service.")

        if ai and str(ai.get("version", "")).startswith("3.2"):
            configured = [name for name, is_configured in (ai.get("api_keys") or {}).items() if is_configured]
            detail = "Original v3.2 server · 127.0.0.1:8888"
            if configured:
                detail += " · configured: " + ", ".join(configured)
            elif ai.get("api_keys") is not None:
                detail += " · no provider keys configured in v3.2 Settings"
            state = "Running" if ai.get("status") == "ok" else "Warning"
            self.ai_card.update_value(state, detail)
            page = self.workspace_pages.get("Chat")
            if page is not None:
                page.set_bridge_status(state, detail)
        elif self.ai_supervisor.is_managed_running():
            self.ai_card.update_value("Starting", "v3.2 process launched · waiting for /api/health on port 8888.")
            page = self.workspace_pages.get("Chat")
            if page is not None:
                page.set_bridge_status("Starting", "Waiting for the original v3.2 health endpoint.")
        elif self.ai_supervisor.last_error:
            self.ai_card.update_value("Failed", self.ai_supervisor.last_error)
            page = self.workspace_pages.get("Chat")
            if page is not None:
                page.set_bridge_status("Failed", self.ai_supervisor.last_error)
        else:
            self.ai_card.update_value("Not connected", "Press Start VibeSec or Start v3.2 AI Bridge.")
            page = self.workspace_pages.get("Chat")
            if page is not None:
                page.set_bridge_status("Not connected", "Press Start v3.2 AI Bridge to launch your original v3.2 service.")

        self._refresh_dashboard_status()

    def closeEvent(self, event) -> None:
        if self.ai_supervisor.is_managed_running():
            self.ai_supervisor.stop()
        if self.supervisor.is_managed_running():
            self.supervisor.stop()
        event.accept()


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("VibeSec AI Studio 4.0")
    app.setOrganizationName("VibeSec")
    app.setFont(QFont("Inter", 10))
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
