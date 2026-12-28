from __future__ import annotations

import json
import os
import platform
import subprocess
import shutil
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

from PySide6.QtCore import QThread, QTimer, Signal, Slot, QUrl, QByteArray, QBuffer, QIODevice, Qt
from PySide6.QtGui import QDesktopServices, QTextCursor
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QFileDialog, QFormLayout, QFrame,
    QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton, QPlainTextEdit,
    QScrollArea, QVBoxLayout, QWidget,
)

ROOT = Path(__file__).resolve().parents[1]
EXTENSION_DIR = ROOT / "extension"
APP_URL = "http://127.0.0.1:8890"
CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config"))) / "vibesec-v33"
DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share"))) / "vibesec-v33"
EVIDENCE_DIR = Path(os.environ.get("VIBESEC_V33_EVIDENCE", str(Path.home() / "VibeSec_Evidence" / "v3.3"))).expanduser()


def _token() -> str:
    try:
        value = (CONFIG_DIR / "local.token").read_text(encoding="utf-8").strip()
        return value if len(value) >= 32 else ""
    except OSError:
        return ""


def _api_call(method: str, path: str, payload: dict | None = None, timeout: float = 10.0) -> dict:
    import json as json_module

    token = _token()
    if len(token) < 32:
        raise RuntimeError("VibeSec local pairing token is missing. Start the v3.3 backend from Desktop first.")
    headers = {"Accept": "application/json", "X-VibeSec-Token": token}
    data = None
    if method == "POST":
        data = json_module.dumps(payload or {}).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(APP_URL + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            response_limit = 16 * 1024 * 1024 if path == "/api/v42/project/export" else 2 * 1024 * 1024
            value = json_module.loads(response.read(response_limit + 1).decode("utf-8"))
            if response_limit < len(json_module.dumps(value, ensure_ascii=False, default=str).encode("utf-8")):
                raise RuntimeError("VibeSec response exceeded the configured size limit.")
    except urllib.error.HTTPError as exc:
        detail = exc.read(4000).decode("utf-8", errors="replace")
        try:
            detail = json_module.loads(detail).get("error", detail)
        except Exception:
            pass
        raise RuntimeError(f"VibeSec API returned HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        raise RuntimeError(f"Could not contact VibeSec at 127.0.0.1:8890: {exc}") from exc
    if not isinstance(value, dict):
        raise RuntimeError("VibeSec returned an unexpected response.")
    return value


class ApiWorker(QThread):
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, method: str, path: str, payload: dict | None, timeout: float):
        super().__init__()
        self.method = method
        self.path = path
        self.payload = payload
        self.timeout = timeout

    def run(self) -> None:
        try:
            self.succeeded.emit(_api_call(self.method, self.path, self.payload, self.timeout))
        except Exception as exc:
            self.failed.emit(str(exc))


class AIStreamWorker(QThread):
    """Read authenticated localhost AI NDJSON and emit each generated text chunk."""
    meta = Signal(str)
    chunk = Signal(str)
    completed = Signal(str, str)
    failed = Signal(str)

    def __init__(self, payload: dict, timeout: float = 70.0):
        super().__init__()
        self.payload = payload
        self.timeout = timeout

    def run(self) -> None:
        try:
            token = _token()
            if len(token) < 32:
                raise RuntimeError("VibeSec local pairing token is missing.")
            request = urllib.request.Request(
                APP_URL + "/api/assistant/stream",
                data=json.dumps(self.payload).encode("utf-8"),
                headers={"Accept": "application/x-ndjson", "Content-Type": "application/json",
                         "X-VibeSec-Token": token},
                method="POST",
            )
            reply_parts = []
            provider = "VibeSec AI"
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                for raw_line in response:
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    event = json.loads(line)
                    kind = event.get("type")
                    if kind == "meta":
                        provider = str(event.get("provider") or provider)
                        self.meta.emit(provider)
                    elif kind == "delta":
                        value = str(event.get("text") or "")
                        if value:
                            reply_parts.append(value)
                            self.chunk.emit(value)
                    elif kind == "error":
                        raise RuntimeError(str(event.get("error") or "AI generation failed."))
                    elif kind == "done":
                        provider = str(event.get("provider") or provider)
                        final = str(event.get("reply") or "".join(reply_parts))
                        self.completed.emit(final, provider)
                        return
            raise RuntimeError("AI stream ended before a completion event arrived.")
        except urllib.error.HTTPError as exc:
            detail = exc.read(2000).decode("utf-8", errors="replace")
            self.failed.emit(f"VibeSec API returned HTTP {exc.code}: {detail}")
        except Exception as exc:
            self.failed.emit(str(exc))


class DownloadWorker(QThread):
    succeeded = Signal(bytes)
    failed = Signal(str)

    def __init__(self, path: str, max_bytes: int = 5 * 1024 * 1024):
        super().__init__()
        self.path = path
        self.max_bytes = max_bytes

    def run(self) -> None:
        try:
            token = _token()
            if len(token) < 32:
                raise RuntimeError("VibeSec local pairing token is missing.")
            request = urllib.request.Request(
                APP_URL + self.path,
                headers={"Accept": "application/octet-stream", "X-VibeSec-Token": token},
                method="GET",
            )
            with urllib.request.urlopen(request, timeout=30.0) as response:
                raw = response.read(self.max_bytes + 1)
            if not raw or len(raw) > self.max_bytes:
                raise RuntimeError("The evidence download is empty or exceeds the 5 MB limit.")
            self.succeeded.emit(raw)
        except urllib.error.HTTPError as exc:
            detail = exc.read(2000).decode("utf-8", errors="replace")
            raise_message = f"Evidence download returned HTTP {exc.code}: {detail}"
            self.failed.emit(raise_message)
        except Exception as exc:
            self.failed.emit(str(exc))


class ProcessWorker(QThread):
    succeeded = Signal(str)
    failed = Signal(str)

    def __init__(self, arguments: list[str], cwd: Path, timeout: int = 120):
        super().__init__()
        self.arguments = arguments
        self.cwd = cwd
        self.timeout = timeout

    def run(self) -> None:
        try:
            completed = subprocess.run(
                self.arguments,
                cwd=str(self.cwd),
                shell=False,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
            output = (completed.stdout or "") + (completed.stderr or "")
            output = output.strip() or "(No output.)"
            self.succeeded.emit(f"$ {' '.join(self.arguments)}\nExit code: {completed.returncode}\n\n{output}")
        except subprocess.TimeoutExpired:
            self.failed.emit(f"Diagnostic timed out after {self.timeout} seconds.")
        except OSError as exc:
            self.failed.emit(f"Could not start diagnostic: {exc}")


class WorkspacePage(QWidget):
    api_dispatch = Signal(object, object, str)
    process_dispatch = Signal(object, object, str, bool)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._api_workers: set[ApiWorker] = set()
        self._process_workers: set[ProcessWorker] = set()
        self.api_dispatch.connect(self._dispatch_api)
        self.process_dispatch.connect(self._dispatch_process)

    @Slot(object, object, str)
    def _dispatch_api(self, callback, value, error: str) -> None:
        if callable(callback):
            callback(error if error else value)

    @Slot(object, object, str, bool)
    def _dispatch_process(self, output, status, value: str, failed: bool) -> None:
        output.setPlainText(value)
        status.setText("Diagnostic failed." if failed else "Diagnostic completed.")

    def api(self, method: str, path: str, payload: dict | None = None,
            success: Callable[[dict], None] | None = None,
            failure: Callable[[str], None] | None = None, timeout: float = 10.0) -> None:
        worker = ApiWorker(method, path, payload, timeout)
        self._api_workers.add(worker)
        worker.succeeded.connect(lambda value, callback=success: self.api_dispatch.emit(callback, value, ""))
        worker.failed.connect(lambda message, callback=failure: self.api_dispatch.emit(callback, None, message))
        worker.finished.connect(lambda worker=worker: self._api_workers.discard(worker))
        worker.start()

    def run_diagnostic(self, arguments: list[str], cwd: Path, output: QPlainTextEdit,
                       status: QLabel, timeout: int = 120) -> None:
        worker = ProcessWorker(arguments, cwd, timeout)
        self._process_workers.add(worker)
        worker.succeeded.connect(lambda value: self.process_dispatch.emit(output, status, value, False))
        worker.failed.connect(lambda value: self.process_dispatch.emit(output, status, value, True))
        worker.finished.connect(lambda worker=worker: self._process_workers.discard(worker))
        status.setText("Running fixed diagnostic...")
        worker.start()

    @staticmethod
    def heading(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("sectionTitle")
        return label

    @staticmethod
    def muted(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("muted")
        label.setWordWrap(True)
        return label

    @staticmethod
    def output_box(placeholder: str = "Results will appear here.") -> QPlainTextEdit:
        widget = QPlainTextEdit()
        widget.setReadOnly(True)
        widget.setPlaceholderText(placeholder)
        widget.setMinimumHeight(150)
        return widget

    @staticmethod
    def confirm(parent: QWidget, title: str, message: str) -> bool:
        answer = QMessageBox.question(
            parent, title, message,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        return answer == QMessageBox.StandardButton.Yes


class AIStudioPage(WorkspacePage):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.history: list[dict[str, str]] = []
        self._screen_context_enabled = False
        self._last_prompt = ""
        self._last_reply = ""
        root = QVBoxLayout(self)
        root.addWidget(self.muted("VIBESEC CHAT · Ask coding questions, analyze data, explain errors, plan authorized security work, or compare AI Council perspectives. Chat connects directly to the AI bridge; the Built-in Browser does not need to be running."))
        bridge_row = QHBoxLayout()
        self.start_bridge_button = QPushButton("Start v3.2 AI Bridge")
        self.start_bridge_button.setObjectName("primaryButton")
        self.start_bridge_button.clicked.connect(self._start_bridge)
        self.restart_bridge_button = QPushButton("Restart AI Bridge")
        self.restart_bridge_button.clicked.connect(self._restart_bridge)
        self.stop_bridge_button = QPushButton("Stop AI Bridge")
        self.stop_bridge_button.clicked.connect(self._stop_bridge)
        bridge_row.addWidget(self.start_bridge_button)
        bridge_row.addWidget(self.restart_bridge_button)
        bridge_row.addWidget(self.stop_bridge_button)
        root.addLayout(bridge_row)
        self.bridge_status = self.muted("AI bridge not connected · 127.0.0.1:8888")
        root.addWidget(self.bridge_status)
        self._bridge_start_callback = None
        self._bridge_restart_callback = None
        self._bridge_stop_callback = None
        mode_row = QHBoxLayout()
        mode_row.addWidget(QLabel("Assistant mode"))
        self.mode = QComboBox()
        self.mode.addItem("General Chat", "chat")
        self.mode.addItem("Coding Assistant", "code")
        self.mode.addItem("Data Analyst", "data")
        self.mode.addItem("Pentest Assistant", "pentest")
        self.mode.addItem("Findings & Reports", "findings")
        self.mode.addItem("AI Council", "council")
        mode_row.addWidget(self.mode, 1)
        mode_row.addWidget(QLabel("Provider"))
        self.provider = QComboBox()
        self.provider.addItem("Auto", "auto")
        self.provider.addItem("Gemini", "google")
        self.provider.addItem("Groq", "groq")
        self.provider.addItem("OpenRouter", "openrouter")
        self.provider.addItem("AI Council", "council")
        mode_row.addWidget(self.provider, 1)
        self.screen_context_button = QPushButton("Screen context: OFF")
        self.screen_context_button.setCheckable(True)
        self.screen_context_button.setToolTip("When enabled, capture the primary display only when you send a message. Off by default.")
        self.screen_context_button.toggled.connect(self._set_screen_context)
        mode_row.addWidget(self.screen_context_button)
        root.addLayout(mode_row)
        action_row = QHBoxLayout()
        self.send_button = QPushButton("Send to AI")
        self.send_button.setObjectName("primaryButton")
        self.send_button.clicked.connect(self.send_prompt)
        action_row.addWidget(self.send_button)
        self.new_chat_button = QPushButton("New Chat")
        self.new_chat_button.clicked.connect(self.new_chat)
        action_row.addWidget(self.new_chat_button)
        self.copy_reply_button = QPushButton("Copy reply")
        self.copy_reply_button.setEnabled(False)
        self.copy_reply_button.clicked.connect(self.copy_last_reply)
        action_row.addWidget(self.copy_reply_button)
        self.regenerate_button = QPushButton("Regenerate")
        self.regenerate_button.setEnabled(False)
        self.regenerate_button.clicked.connect(self.regenerate_last_reply)
        action_row.addWidget(self.regenerate_button)
        root.addLayout(action_row)
        root.addWidget(self.heading("Conversation"))
        self.conversation = self.output_box("AI replies will appear here.")
        root.addWidget(self.conversation, 1)
        root.addWidget(self.heading("Your message"))
        self.prompt = QPlainTextEdit()
        self.prompt.setPlaceholderText("Ask VibeSec to explain a finding, review code, analyze a page summary, or help plan an authorized test...")
        self.prompt.setMaximumHeight(120)
        root.addWidget(self.prompt)
        self.status = self.muted("Ready. The v3.2 AI bridge must be running.")
        root.addWidget(self.status)

    def set_bridge_controls(self, start_callback, restart_callback, stop_callback) -> None:
        self._bridge_start_callback = start_callback
        self._bridge_restart_callback = restart_callback
        self._bridge_stop_callback = stop_callback

    def set_bridge_status(self, state: str, detail: str) -> None:
        self.bridge_status.setText(f"V3.2 AI bridge · {state} · {detail}")

    def _start_bridge(self) -> None:
        if callable(self._bridge_start_callback):
            self._bridge_start_callback()
        else:
            self.bridge_status.setText("AI bridge controls are not connected to Desktop yet.")

    def _restart_bridge(self) -> None:
        if callable(self._bridge_restart_callback):
            self._bridge_restart_callback()
        else:
            self.bridge_status.setText("AI bridge controls are not connected to Desktop yet.")

    def _stop_bridge(self) -> None:
        if callable(self._bridge_stop_callback):
            self._bridge_stop_callback()
        else:
            self.bridge_status.setText("AI bridge controls are not connected to Desktop yet.")

    def _set_screen_context(self, enabled: bool) -> None:
        self._screen_context_enabled = bool(enabled)
        self.screen_context_button.setText("Screen context: ON" if enabled else "Screen context: OFF")
        if enabled:
            self.status.setText("Screen context enabled. The primary display is captured only when you send a message.")
        else:
            self.status.setText("Screen context off. No screen image will be captured or sent.")

    @staticmethod
    def _capture_primary_screen_b64() -> str:
        screen = QApplication.primaryScreen()
        if screen is None:
            raise RuntimeError("No primary display is available for screen capture.")
        pixmap = screen.grabWindow(0)
        if pixmap.isNull():
            raise RuntimeError("The primary display could not be captured.")
        pixmap = pixmap.scaled(
            1280, 1280,
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )
        for quality in (65, 55):
            encoded = QByteArray()
            buffer = QBuffer(encoded)
            if not buffer.open(QIODevice.OpenModeFlag.WriteOnly):
                raise RuntimeError("Could not prepare the screen image.")
            saved = pixmap.save(buffer, "JPEG", quality)
            buffer.close()
            if not saved:
                raise RuntimeError("Could not encode the screen image.")
            if len(encoded) <= 500_000:
                return bytes(encoded.toBase64()).decode("ascii")
            pixmap = pixmap.scaled(
                960, 960,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
        raise RuntimeError("Screen image is too large for the local AI request. Reduce display resolution and try again.")

    def copy_last_reply(self) -> None:
        if self._last_reply:
            QApplication.clipboard().setText(self._last_reply)
            self.status.setText("Latest AI reply copied.")

    def regenerate_last_reply(self) -> None:
        if self._last_prompt:
            self.send_prompt(self._last_prompt, regenerate=True)

    def send_prompt(self, prompt_override: str | None = None, regenerate: bool = False) -> None:
        prompt = (prompt_override if prompt_override is not None else self.prompt.toPlainText()).strip()
        if not prompt:
            self.status.setText("Enter a message first.")
            return
        if getattr(self, "_stream_worker", None) is not None and self._stream_worker.isRunning():
            self.status.setText("A response is already streaming.")
            return
        mode = str(self.mode.currentData() or "pentest")
        provider = str(self.provider.currentData() or "auto")
        if provider == "council":
            mode = "council"
        image_b64 = None
        if self._screen_context_enabled:
            self.status.setText("Capturing primary display for this message…")
            try:
                image_b64 = self._capture_primary_screen_b64()
            except Exception as exc:
                self.status.setText("Screen capture failed: " + str(exc))
                return
        self._stream_prompt = prompt
        self._stream_history = list(self.history[:-2] if regenerate else self.history[-10:])
        self._stream_parts = []
        self.send_button.setEnabled(False)
        self.status.setText("Connecting to AI…" if not image_b64 else "Sending screen context to AI…")
        if regenerate:
            self.conversation.appendPlainText("\nVibeSec (regenerating…):")
        else:
            self.conversation.appendPlainText(f"You:\n{prompt}\n\nVibeSec (connecting…):")
        worker = AIStreamWorker({
            "prompt": prompt, "mode": mode, "provider": provider,
            "history": self._stream_history[-10:], "context": "", "image_b64": image_b64,
        })
        self._stream_worker = worker
        worker.meta.connect(self._stream_meta)
        worker.chunk.connect(self._stream_chunk)
        worker.completed.connect(self._stream_complete)
        worker.failed.connect(self._stream_failed)
        worker.finished.connect(lambda worker=worker: self._stream_finished(worker))
        worker.start()

    def _stream_meta(self, provider: str) -> None:
        self.status.setText(f"Generating with {provider}…")

    def _stream_chunk(self, chunk: str) -> None:
        self._stream_parts.append(chunk)
        cursor = self.conversation.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(chunk)
        self.conversation.setTextCursor(cursor)
        self.conversation.ensureCursorVisible()

    def _stream_complete(self, reply: str, provider: str) -> None:
        self.history = self._stream_history + [
            {"role": "user", "text": self._stream_prompt},
            {"role": "ai", "text": reply},
        ]
        self.history = self.history[-12:]
        self._last_prompt = self._stream_prompt
        self._last_reply = reply
        self.copy_reply_button.setEnabled(True)
        self.regenerate_button.setEnabled(True)
        cursor = self.conversation.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText("\n\n" + ("—" * 48) + "\n\n")
        self.conversation.setTextCursor(cursor)
        self.prompt.clear()
        self.send_button.setEnabled(True)
        self.status.setText(f"Response complete · {provider}.")

    def _stream_failed(self, message: str) -> None:
        if self._stream_parts:
            cursor = self.conversation.textCursor()
            cursor.movePosition(QTextCursor.MoveOperation.End)
            cursor.insertText("\n[Stream interrupted: " + message + "]\n\n")
            self.conversation.setTextCursor(cursor)
        self.send_button.setEnabled(True)
        if "127.0.0.1:8888" in message or "Could not reach" in message:
            self.status.setText("AI bridge is offline. Start the v3.2 AI Bridge, then retry. " + message)
        else:
            self.status.setText("AI request failed: " + message)

    def _stream_finished(self, worker) -> None:
        if self._stream_worker is worker:
            self._stream_worker = None
        worker.deleteLater()

    def new_chat(self) -> None:
        self.history.clear()
        self._last_prompt = ""
        self._last_reply = ""
        self.copy_reply_button.setEnabled(False)
        self.regenerate_button.setEnabled(False)
        self.conversation.clear()
        self.status.setText("New conversation started. Saved v3.2 history is not deleted.")

    def _error(self, message: str) -> None:
        self.send_button.setEnabled(True)
        if "Could not reach the v3.2 AI backend" in message or "127.0.0.1:8888" in message:
            self.status.setText("AI bridge is offline. Click Start v3.2 AI Bridge above, then retry your message. " + message)
        else:
            self.status.setText("AI request failed: " + message)


class ChromeCompanionPage(WorkspacePage):
    REQUIRED_FILES = ("manifest.json", "service_worker.js", "sidepanel.html", "sidepanel.js")

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        body = QWidget()
        root = QVBoxLayout(body)
        root.setSpacing(12)
        scroll.setWidget(body)
        outer.addWidget(scroll)
        root.addWidget(self.muted(
            "Manage the local VibeSec Browser Companion package and its connection to one real Chrome tab. "
            "Chrome controls extension installation and reload; Desktop verifies the package, opens the right folders, "
            "handles local pairing, and displays the attached-tab status."
        ))

        root.addWidget(self.heading("Extension package"))
        self.package_status = self.muted("Package not checked yet.")
        root.addWidget(self.package_status)
        self.package_details = self.output_box("Extension package verification will appear here.")
        self.package_details.setMaximumHeight(115)
        root.addWidget(self.package_details)
        package_row = QHBoxLayout()
        self.verify_button = QPushButton("Verify Package")
        self.verify_button.setObjectName("primaryButton")
        self.verify_button.clicked.connect(self.verify_package)
        self.open_folder_button = QPushButton("Open Extension Folder")
        self.open_folder_button.clicked.connect(self.open_extension_folder)
        self.copy_path_button = QPushButton("Copy Folder Path")
        self.copy_path_button.clicked.connect(self.copy_extension_path)
        self.open_extensions_button = QPushButton("Open Chrome Extensions")
        self.open_extensions_button.clicked.connect(self.open_chrome_extensions)
        for button in (self.verify_button, self.open_folder_button, self.copy_path_button, self.open_extensions_button):
            package_row.addWidget(button)
        root.addLayout(package_row)

        root.addWidget(self.heading("Pairing & connection"))
        pair_row = QHBoxLayout()
        self.copy_token_button = QPushButton("Copy Local Pairing Token")
        self.copy_token_button.setObjectName("primaryButton")
        self.copy_token_button.clicked.connect(self.copy_token)
        self.refresh_button = QPushButton("Refresh Connection")
        self.refresh_button.clicked.connect(self.refresh_status)
        self.disconnect_button = QPushButton("Disconnect Attached Tab")
        self.disconnect_button.clicked.connect(self.disconnect_tab)
        pair_row.addWidget(self.copy_token_button)
        pair_row.addWidget(self.refresh_button)
        pair_row.addWidget(self.disconnect_button)
        root.addLayout(pair_row)

        self.status = self.muted("Connection not checked yet.")
        root.addWidget(self.status)
        self.attached = self.output_box("No Chrome tab attached yet.")
        root.addWidget(self.attached, 1)

        root.addWidget(self.heading("Install / update checklist"))
        instructions = (
            "1. Click Open Chrome Extensions and enable Developer mode.\n"
            "2. For a first install, click Load unpacked and select the exact folder shown above.\n"
            "3. After a VibeSec update, return to chrome://extensions and click Reload on the VibeSec Browser Companion card.\n"
            "4. Open the extension side panel and paste the local pairing token from this screen.\n"
            "5. Visit an exact origin you have authorized in Scope Manager, then choose Attach / inspect this tab.\n"
            "6. Return here and click Refresh Connection. Keep the extension side panel open while using real-Chrome JavaScript execution."
        )
        root.addWidget(self.muted(instructions))
        root.addWidget(self.muted(
            "Permission model: the extension uses activeTab and scripting for a tab you explicitly invoke. "
            "Desktop cannot silently install, reload, or remove Chrome extensions; those actions remain in Chrome's own extension manager."
        ))
        self.verify_package()

    def verify_package(self) -> None:
        manifest_path = EXTENSION_DIR / "manifest.json"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if manifest.get("manifest_version") != 3:
                raise ValueError("The extension manifest must use Manifest V3.")
            background = manifest.get("background", {}).get("service_worker", "")
            side_panel = manifest.get("side_panel", {}).get("default_path", "")
            required = list(self.REQUIRED_FILES)
            if background and background not in required:
                required.append(background)
            if side_panel and side_panel not in required:
                required.append(side_panel)
            checks = {name: (EXTENSION_DIR / name).is_file() for name in required}
            missing = [name for name, exists in checks.items() if not exists]
            permissions = manifest.get("permissions", [])
            details = [
                f"Name: {manifest.get('name', '(unnamed)')}",
                f"Version: {manifest.get('version', '(unknown)')}",
                f"Manifest: V{manifest.get('manifest_version')}",
                f"Folder: {EXTENSION_DIR}",
                "Permissions: " + ", ".join(permissions),
                "",
                "Files:",
            ]
            details.extend(("  " + ("✓ " if exists else "✗ ") + name) for name, exists in checks.items())
            self.package_details.setPlainText("\n".join(details))
            if missing:
                self.package_status.setText("Package incomplete · Missing: " + ", ".join(missing))
            else:
                self.package_status.setText(
                    f"Package ready · {manifest.get('name', 'VibeSec Companion')} v{manifest.get('version', '?')} · "
                    f"{len(checks)} required files verified. Chrome install status is managed by Chrome."
                )
        except Exception as exc:
            self.package_status.setText("Package verification failed: " + str(exc))
            self.package_details.setPlainText(f"Checked folder:\n{EXTENSION_DIR}\n\n{exc}")

    def open_extension_folder(self) -> None:
        if not EXTENSION_DIR.is_dir():
            self.status.setText("Extension folder was not found: " + str(EXTENSION_DIR))
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(EXTENSION_DIR)))
        self.status.setText("Opened the unpacked VibeSec Browser Companion folder.")

    def copy_extension_path(self) -> None:
        QApplication.clipboard().setText(str(EXTENSION_DIR))
        self.status.setText("Extension folder path copied. Select this exact folder in Chrome's Load unpacked dialog.")

    def open_chrome_extensions(self) -> None:
        import webbrowser
        opened = webbrowser.open("chrome://extensions")
        self.status.setText(
            "Opened Chrome's extension manager. Enable Developer mode; use Load unpacked for first install or Reload after updates."
            if opened else
            "Could not open chrome://extensions automatically. Enter chrome://extensions in Chrome's address bar."
        )

    def copy_token(self) -> None:
        self.api("GET", "/api/extension/pairing", success=self._copy_token_ready,
                 failure=lambda err: self.status.setText("Could not retrieve pairing token: " + err))

    def _copy_token_ready(self, result: dict) -> None:
        token = str(result.get("token") or "")
        if len(token) < 32:
            self.status.setText("The backend did not return a valid local pairing token.")
            return
        QApplication.clipboard().setText(token)
        self.status.setText("Local pairing token copied. Paste it only into the VibeSec Companion side panel; never share it.")

    def refresh_status(self) -> None:
        self.api("GET", "/api/extension/context", success=self._show_context,
                 failure=lambda err: self.status.setText("Connection check failed: " + err))

    def _show_context(self, result: dict) -> None:
        page = result.get("page")
        if not isinstance(page, dict):
            self.status.setText("Not attached · The extension package may be loaded, but no Chrome tab has been attached.")
            self.attached.setPlainText(
                "No real Chrome tab is attached.\n\n"
                "1. Verify/load the unpacked extension.\n"
                "2. Pair it with the local token.\n"
                "3. Visit an authorized target origin.\n"
                "4. Invoke the extension and choose Attach / inspect this tab."
            )
            self.disconnect_button.setEnabled(False)
            return
        self.status.setText("Attached · This is a tab in your actual Google Chrome, not the VibeSec Built-in Browser.")
        self.attached.setPlainText(
            f"Title: {page.get('title', '')}\n"
            f"URL: {page.get('url', '')}\n"
            f"Authorized origin: {page.get('origin', '')}\n"
            f"Chrome tab ID: {page.get('tab_id', '')}\n"
            f"Chrome window ID: {page.get('window_id', '')}\n"
            f"Attached at: {page.get('attached_at', '')}\n\n"
            "The attached tab is available to JavaScript Lab after each script is reviewed and approved."
        )
        self.disconnect_button.setEnabled(True)

    def disconnect_tab(self) -> None:
        if not self.confirm(
            self, "Disconnect Chrome tab",
            "Clear VibeSec's attached-tab context and cancel any pending approved Chrome command? "
            "This does not uninstall or disable the extension.",
        ):
            return
        self.disconnect_button.setEnabled(False)
        self.api("POST", "/api/extension/detach", {},
                 success=lambda result: (self.status.setText("Chrome tab disconnected from VibeSec."), self.refresh_status()),
                 failure=lambda err: (self.disconnect_button.setEnabled(True), self.status.setText("Could not disconnect: " + err)))


class JavaScriptLabPage(WorkspacePage):
    DEFAULT_SOURCE = """(() => ({
  title: document.title,
  url: location.href,
  headings: Array.from(document.querySelectorAll('h1,h2,h3'))
    .slice(0, 20)
    .map((element) => (element.innerText || '').trim())
}))()"""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.addWidget(self.muted("Choose the execution target deliberately: (1) VibeSec Built-in Browser, a separate app-managed Chromium session, or (2) your actual Google Chrome tab attached through the Companion extension. The two browsers have separate tabs, profiles, cookies, and controls. Every run requires confirmation and backend scope enforcement."))
        controls = QHBoxLayout()
        self.run_isolated = QPushButton("Run in Built-in Browser")
        self.run_isolated.setObjectName("primaryButton")
        self.run_isolated.clicked.connect(self.execute_isolated)
        self.run_chrome = QPushButton("Run in My Real Chrome")
        self.run_chrome.clicked.connect(self.execute_chrome)
        controls.addWidget(self.run_isolated)
        controls.addWidget(self.run_chrome)
        root.addLayout(controls)
        self.source = QPlainTextEdit()
        self.source.setPlainText(self.DEFAULT_SOURCE)
        self.source.setMinimumHeight(210)
        root.addWidget(self.source, 2)
        snippet_row = QHBoxLayout()
        self.snippet_name = QLineEdit()
        self.snippet_name.setPlaceholderText("Snippet name")
        self.snippet_select = QComboBox()
        self.snippet_select.addItem("Choose saved snippet", "")
        self.save_snippet = QPushButton("Save snippet")
        self.save_snippet.clicked.connect(self.save_current_snippet)
        self.load_snippet = QPushButton("Load")
        self.load_snippet.clicked.connect(self.load_selected_snippet)
        self.delete_snippet = QPushButton("Delete")
        self.delete_snippet.clicked.connect(self.delete_selected_snippet)
        self.refresh_snippets = QPushButton("Refresh library")
        self.refresh_snippets.clicked.connect(self.load_snippets)
        snippet_row.addWidget(self.snippet_name, 1)
        snippet_row.addWidget(self.snippet_select, 1)
        snippet_row.addWidget(self.save_snippet)
        snippet_row.addWidget(self.load_snippet)
        snippet_row.addWidget(self.delete_snippet)
        snippet_row.addWidget(self.refresh_snippets)
        root.addLayout(snippet_row)
        self.result = self.output_box("Execution results appear here.")
        root.addWidget(self.result, 2)
        self.status = self.muted("Ready.")
        root.addWidget(self.status)
        self._pending_command = ""
        self._poll_count = 0
        self._poll_timer = QTimer(self)
        self._poll_timer.timeout.connect(self.poll_chrome_command)
        self.load_snippets()

    def execute_isolated(self) -> None:
        source = self.source.toPlainText()
        if not source.strip():
            self.status.setText("Enter JavaScript first.")
            return
        if not self.confirm(self, "Confirm Built-in Browser JavaScript", "Run this exact script only in the selected VibeSec Built-in Browser tab?\n\nIt will not run in your regular Google Chrome. Review the code first; it may change the page state."):
            return
        self.run_isolated.setEnabled(False)
        self.status.setText("Executing only in the VibeSec Built-in Browser...")
        self.api("POST", "/api/browser/js", {"source": source, "approved": True},
                 success=lambda result: self._execution_done(result.get("result")),
                 failure=self._execution_failed, timeout=60.0)

    def _execution_done(self, result) -> None:
        self.run_isolated.setEnabled(True)
        self.result.setPlainText(json.dumps(result, indent=2, ensure_ascii=False, default=str))
        self.status.setText("VibeSec Built-in Browser execution completed.")

    def _execution_failed(self, message: str) -> None:
        self.run_isolated.setEnabled(True)
        self.status.setText("Execution failed: " + message)
        self.result.setPlainText(message)

    def execute_chrome(self) -> None:
        source = self.source.toPlainText()
        if not source.strip():
            self.status.setText("Enter JavaScript first.")
            return
        if not self.confirm(self, "Confirm Real Google Chrome JavaScript", "Run this exact script only in the tab attached from your actual Google Chrome using VibeSec Companion?\n\nIt runs in that Chrome page's MAIN JavaScript context and may read or change page state. It does not run in VibeSec’s Built-in Browser. Only continue on a target you are authorized to test."):
            return
        self.run_chrome.setEnabled(False)
        self.status.setText("Queueing approved JavaScript for Chrome Companion...")
        self.api("POST", "/api/extension/execute", {"source": source, "approved": True},
                 success=self._chrome_queued, failure=self._chrome_failed, timeout=10.0)

    def _chrome_queued(self, result: dict) -> None:
        command_id = str(result.get("id") or "")
        if not command_id:
            self._chrome_failed("The backend did not return a command ID.")
            return
        self._pending_command = command_id
        self._poll_count = 0
        self.status.setText("Waiting for Chrome Companion. Keep its side panel open.")
        self._poll_timer.start(900)

    def poll_chrome_command(self) -> None:
        if not self._pending_command:
            self._poll_timer.stop()
            return
        self._poll_count += 1
        path = "/api/extension/command/status?id=" + urllib.parse.quote(self._pending_command, safe="")
        self.api("GET", path, success=self._chrome_status, failure=self._chrome_failed, timeout=5.0)
        if self._poll_count >= 45:
            self._poll_timer.stop()
            self._chrome_failed("Timed out waiting for Chrome Companion. Check that its side panel is open and the target tab is still attached.")

    def _chrome_status(self, result: dict) -> None:
        status = str(result.get("status") or "unknown")
        if status in {"pending", "running"}:
            self.status.setText("Chrome Companion status: " + status + ". Waiting...")
            return
        self._poll_timer.stop()
        self._pending_command = ""
        self.run_chrome.setEnabled(True)
        if status == "completed":
            self.result.setPlainText(json.dumps(result.get("result"), indent=2, ensure_ascii=False, default=str))
            self.status.setText("JavaScript completed in attached Chrome.")
        else:
            error = str(result.get("error") or status)
            self.result.setPlainText(error)
            self.status.setText("Chrome execution failed: " + error)

    def _chrome_failed(self, message: str) -> None:
        self._poll_timer.stop()
        self._pending_command = ""
        self.run_chrome.setEnabled(True)
        self.status.setText("Chrome Companion error: " + message)
        self.result.setPlainText(message)

    def load_snippets(self) -> None:
        self.api("GET", "/api/snippets", success=self._populate_snippets,
                 failure=lambda err: self.status.setText("Snippet library unavailable: " + err))

    def _populate_snippets(self, result: dict) -> None:
        selected = self.snippet_select.currentData()
        self.snippet_select.clear()
        self.snippet_select.addItem("Choose saved snippet", "")
        for item in result.get("snippets", []):
            self.snippet_select.addItem(str(item.get("name") or "Unnamed"), str(item.get("id") or ""))
        if selected:
            index = self.snippet_select.findData(selected)
            if index >= 0:
                self.snippet_select.setCurrentIndex(index)

    def save_current_snippet(self) -> None:
        name = self.snippet_name.text().strip()
        source = self.source.toPlainText()
        if not name or not source.strip():
            self.status.setText("Enter both a snippet name and JavaScript.")
            return
        if not self.confirm(self, "Save snippet", "Save this code to the local VibeSec snippet library? Confirm that it contains no passwords, API keys, session tokens, or other secrets."):
            return
        self.api("POST", "/api/snippets/add",
                 {"name": name, "source": source, "description": "Saved from VibeSec Desktop.", "language": "javascript"},
                 success=lambda result: (self.status.setText("Snippet saved locally."), self.load_snippets()),
                 failure=lambda err: self.status.setText("Could not save snippet: " + err))

    def load_selected_snippet(self) -> None:
        snippet_id = str(self.snippet_select.currentData() or "")
        if not snippet_id:
            self.status.setText("Choose a saved snippet first.")
            return
        self.api("GET", "/api/snippets", success=lambda result: self._load_snippet_result(result, snippet_id),
                 failure=lambda err: self.status.setText(err))

    def _load_snippet_result(self, result: dict, snippet_id: str) -> None:
        item = next((row for row in result.get("snippets", []) if str(row.get("id")) == snippet_id), None)
        if not item:
            self.status.setText("That snippet was not found.")
            return
        self.snippet_name.setText(str(item.get("name") or ""))
        self.source.setPlainText(str(item.get("source") or ""))
        self.status.setText("Snippet loaded. Review it before execution.")

    def delete_selected_snippet(self) -> None:
        snippet_id = str(self.snippet_select.currentData() or "")
        if not snippet_id:
            self.status.setText("Choose a saved snippet first.")
            return
        if not self.confirm(self, "Delete snippet", "Delete the selected local JavaScript snippet?"):
            return
        self.api("POST", "/api/snippets/delete", {"id": snippet_id},
                 success=lambda result: (self.status.setText("Snippet deleted."), self.load_snippets()),
                 failure=lambda err: self.status.setText(err))


class AutomationCenterPage(WorkspacePage):
    DEFAULT_WORKFLOW = """[
  {"type": "inspect"},
  {"type": "wait", "milliseconds": 500},
  {"type": "screenshot"}
]"""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.addWidget(self.muted("Build bounded browser workflows using navigate, click, fill, wait, inspect, and screenshot steps. Maximum 25 steps and 5 minutes. Navigation must use an origin already authorized in Scope Manager."))
        buttons = QHBoxLayout()
        self.run_button = QPushButton("Review & Run Workflow")
        self.run_button.setObjectName("primaryButton")
        self.run_button.clicked.connect(self.run_workflow)
        self.pause_button = QPushButton("Pause")
        self.pause_button.clicked.connect(lambda: self.control_workflow("pause"))
        self.resume_button = QPushButton("Resume")
        self.resume_button.clicked.connect(lambda: self.control_workflow("resume"))
        self.stop_button = QPushButton("Stop")
        self.stop_button.clicked.connect(lambda: self.control_workflow("stop"))
        self.refresh_button = QPushButton("Refresh History")
        self.refresh_button.clicked.connect(self.refresh_history)
        for button in (self.run_button, self.pause_button, self.resume_button, self.stop_button, self.refresh_button):
            buttons.addWidget(button)
        root.addLayout(buttons)
        self.editor = QPlainTextEdit()
        self.editor.setPlainText(self.DEFAULT_WORKFLOW)
        self.editor.setMinimumHeight(220)
        root.addWidget(self.heading("Workflow JSON"))
        root.addWidget(self.editor, 2)
        self.status = self.muted("Review the steps before running.")
        root.addWidget(self.status)
        root.addWidget(self.heading("Run result / history"))
        self.output = self.output_box()
        root.addWidget(self.output, 2)
        self.refresh_history()

    def run_workflow(self) -> None:
        try:
            steps = json.loads(self.editor.toPlainText())
        except json.JSONDecodeError as exc:
            self.status.setText(f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}")
            return
        if not isinstance(steps, list) or not steps:
            self.status.setText("Workflow must be a non-empty JSON array.")
            return
        if len(steps) > 25:
            self.status.setText("Workflow is limited to 25 steps.")
            return
        preview = json.dumps(steps, indent=2, ensure_ascii=False)
        if not self.confirm(self, "Approve workflow", "Run these exact workflow steps in the active isolated browser?\n\n" + preview[:5000] + ("\n..." if len(preview) > 5000 else "")):
            return
        self.run_button.setEnabled(False)
        self.status.setText("Workflow running. This may take several minutes...")
        self.api("POST", "/api/workflow/run", {"steps": steps, "approved": True},
                 success=self._workflow_done, failure=self._workflow_failed, timeout=320.0)

    def _workflow_done(self, result: dict) -> None:
        self.run_button.setEnabled(True)
        self.output.setPlainText(json.dumps(result, indent=2, ensure_ascii=False, default=str))
        self.status.setText(f"Workflow {result.get('status', 'finished')}: {result.get('completed_steps', 0)}/{result.get('total_steps', 0)} steps.")
        self.refresh_history()

    def _workflow_failed(self, message: str) -> None:
        self.run_button.setEnabled(True)
        self.status.setText("Workflow error: " + message)
        self.output.setPlainText(message)

    def control_workflow(self, action: str) -> None:
        self.api("POST", "/api/workflow/" + action, {},
                 success=lambda result: self.status.setText(str(result.get("status") or action.capitalize())),
                 failure=lambda err: self.status.setText(err))

    def refresh_history(self) -> None:
        self.api("GET", "/api/workflows", success=self._show_history,
                 failure=lambda err: self.status.setText("History unavailable: " + err))

    def _show_history(self, result: dict) -> None:
        rows = result.get("workflows", [])
        if not rows:
            self.output.setPlainText("No workflow history yet.")
            return
        lines = []
        for row in rows[:30]:
            lines.append(f"{row.get('created_at', '')} · {row.get('status', '')} · {row.get('step_count', 0)} step(s)")
            try:
                detail = json.loads(row.get("result_json", "{}"))
                lines.append(json.dumps(detail, indent=2, ensure_ascii=False)[:3000])
            except Exception:
                pass
            lines.append("")
        self.output.setPlainText("\n".join(lines))


class SecurityAnalyzerPage(WorkspacePage):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.addWidget(self.muted(
            "V4.1 adds a read-only assessment of the active, explicitly authorized Browser Lab page. "
            "It reviews observed DOM structure and captured response headers only: no exploit payloads, "
            "form submissions, credential collection, or out-of-scope requests."
        ))
        row = QHBoxLayout()
        self.assess_button = QPushButton("Run V4.1 Safe Assessment")
        self.assess_button.setObjectName("primaryButton")
        self.assess_button.clicked.connect(self.run_safe_assessment)
        self.inspect_button = QPushButton("Inspect Active Page")
        self.inspect_button.clicked.connect(self.inspect_page)
        self.headers_button = QPushButton("Passive Header Review")
        self.headers_button.clicked.connect(self.review_headers)
        self.storage_button = QPushButton("Storage Metadata")
        self.storage_button.clicked.connect(self.review_storage)
        for button in (self.assess_button, self.inspect_button, self.headers_button, self.storage_button):
            row.addWidget(button)
        root.addLayout(row)

        root.addWidget(self.heading("Local source-code audit"))
        root.addWidget(self.muted(
            "Scan a folder you select for common Python and JavaScript security patterns. "
            "The audit runs locally, does not execute project code, does not upload files, "
            "and hides secret-like literal values in its report."
        ))
        code_row = QHBoxLayout()
        self.code_path = QLineEdit()
        self.code_path.setPlaceholderText("Choose a project folder to inspect locally…")
        browse_code = QPushButton("Browse…")
        browse_code.clicked.connect(self.browse_code_directory)
        self.code_audit_button = QPushButton("Run Local Code Audit")
        self.code_audit_button.clicked.connect(self.run_local_code_audit)
        code_row.addWidget(self.code_path, 1)
        code_row.addWidget(browse_code)
        code_row.addWidget(self.code_audit_button)
        root.addLayout(code_row)

        self.status = self.muted("Open a page in Browser Lab and add its exact origin to Scope Manager first.")
        root.addWidget(self.status)
        self.output = self.output_box("Assessment observations and remediation guidance will appear here.")
        root.addWidget(self.output, 1)

    def run_safe_assessment(self) -> None:
        if not self.confirm(
            self,
            "Confirm authorized V4.1 assessment",
            "Run a read-only assessment on the active Browser Lab page?\n\n"
            "It inspects DOM metadata and captured response headers only. It does not send "
            "test payloads, submit forms, collect input values, or initiate additional requests.\n\n"
            "Continue only if you own this target or have explicit written permission."
        ):
            return
        self.status.setText("Running read-only V4.1 assessment on the active in-scope page...")
        self.api(
            "POST", "/api/assessment/run",
            {"approved": True, "authorization_confirmed": True},
            success=lambda result: self._show_result("Assessment completed. Findings are unverified leads; review each observation.", result),
            failure=self._error, timeout=45.0,
        )

    def browse_code_directory(self) -> None:
        selected = QFileDialog.getExistingDirectory(
            self, "Select Local Source Folder", str(Path.home())
        )
        if selected:
            self.code_path.setText(selected)

    def run_local_code_audit(self) -> None:
        selected = Path(self.code_path.text().strip()).expanduser()
        if not selected.exists() or not selected.is_dir():
            self._error("Choose an existing local project directory first.")
            return
        try:
            target = selected.resolve(strict=True)
        except OSError as exc:
            self._error(f"Could not resolve the selected directory: {exc}")
            return
        if not self.confirm(
            self,
            "Confirm local source audit",
            "Run read-only static checks on this local folder?\n\n"
            + str(target)
            + "\n\nVibeSec will read supported Python and JavaScript/TypeScript files only. "
              "It will not execute project code, modify files, upload source, or print secret-like values."
        ):
            return
        python = ROOT / ".venv" / "bin" / "python"
        executable = str(python) if python.is_file() else (shutil.which("python3") or "python3")
        arguments = [
            executable, "-m", "vibesec_v33.code_audit",
            "--path", str(target),
        ]
        self.run_diagnostic(arguments, ROOT, self.output, self.status, timeout=180)

    def inspect_page(self) -> None:
        self.status.setText("Inspecting the active isolated-browser page...")
        self.api("GET", "/api/browser/inspect",
                 success=lambda result: self._show_result("Page structure captured.", result),
                 failure=self._error, timeout=30.0)

    def review_headers(self) -> None:
        self.status.setText("Reviewing observed response headers...")
        self.api("GET", "/api/browser/security",
                 success=lambda result: self._show_result("Passive review completed. Verify observations manually.", result),
                 failure=self._error, timeout=30.0)

    def review_storage(self) -> None:
        self.status.setText("Reading storage key names and cookie attributes...")
        self.api("GET", "/api/browser/storage",
                 success=lambda result: self._show_result("Storage metadata captured. Stored values were not requested.", result),
                 failure=self._error, timeout=30.0)

    def _show_result(self, message: str, result: dict) -> None:
        self.output.setPlainText(json.dumps(result, indent=2, ensure_ascii=False, default=str))
        self.status.setText(message)

    def _error(self, message: str) -> None:
        self.output.setPlainText(message)
        self.status.setText("Analyzer unavailable: " + message)


class ProjectsPage(WorkspacePage):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.addWidget(self.muted("Manage exact-origin authorization and local projects. A project can only be created for an origin already in Scope Manager. Existing project data remains in the v3.3 database."))
        root.addWidget(self.heading("Scope Manager"))
        scope_form = QHBoxLayout()
        self.origin = QLineEdit()
        self.origin.setPlaceholderText("https://your-authorized-lab.example")
        self.scope_label = QLineEdit()
        self.scope_label.setPlaceholderText("Engagement label")
        self.scope_ack = QCheckBox("I own this origin or have explicit written authorization.")
        root.addLayout(scope_form)
        scope_form.addWidget(self.origin, 2)
        scope_form.addWidget(self.scope_label, 1)
        root.addWidget(self.scope_ack)
        scope_actions = QHBoxLayout()
        self.add_scope_button = QPushButton("Authorize & Add Origin")
        self.add_scope_button.setObjectName("primaryButton")
        self.add_scope_button.clicked.connect(self.add_scope)
        self.refresh_scope_button = QPushButton("Refresh Scope")
        self.refresh_scope_button.clicked.connect(self.refresh_scope)
        scope_actions.addWidget(self.add_scope_button)
        scope_actions.addWidget(self.refresh_scope_button)
        scope_actions.addStretch(1)
        root.addLayout(scope_actions)
        self.scope_output = self.output_box("Authorized origins will appear here.")
        self.scope_output.setMaximumHeight(110)
        root.addWidget(self.scope_output)
        root.addWidget(self.heading("Projects"))
        create_row = QHBoxLayout()
        self.project_name = QLineEdit()
        self.project_name.setPlaceholderText("Project name")
        self.project_origin = QComboBox()
        self.project_origin.setMinimumWidth(260)
        self.create_button = QPushButton("Create Project")
        self.create_button.clicked.connect(self.create_project)
        create_row.addWidget(self.project_name, 1)
        create_row.addWidget(self.project_origin, 1)
        create_row.addWidget(self.create_button)
        root.addLayout(create_row)
        self.projects_output = self.output_box("Saved projects will appear here.")
        root.addWidget(self.projects_output, 1)
        self.status = self.muted("Ready.")
        root.addWidget(self.status)
        self.refresh_scope()
        self.refresh_projects()

    def refresh_scope(self) -> None:
        self.api("GET", "/api/scope", success=self._show_scope,
                 failure=lambda err: self.status.setText("Scope unavailable: " + err))

    def _show_scope(self, result: dict) -> None:
        origins = result.get("origins", [])
        lines = [str(item.get("origin", "")) + (" · " + str(item.get("label")) if item.get("label") else "") for item in origins]
        self.scope_output.setPlainText("\n".join(lines) if lines else "No authorized origins yet.")
        current = self.project_origin.currentData()
        self.project_origin.clear()
        self.project_origin.addItem("Choose an authorized origin", "")
        for item in origins:
            origin = str(item.get("origin") or "")
            self.project_origin.addItem(origin, origin)
        if current:
            index = self.project_origin.findData(current)
            if index >= 0:
                self.project_origin.setCurrentIndex(index)

    def add_scope(self) -> None:
        origin = self.origin.text().strip()
        if not origin:
            self.status.setText("Enter an exact origin first.")
            return
        if not self.scope_ack.isChecked():
            self.status.setText("Confirm ownership or written authorization before adding scope.")
            return
        if not self.confirm(self, "Confirm authorized scope", "Add this exact origin to VibeSec Scope Manager?\n\n" + origin):
            return
        self.api("POST", "/api/scope/add",
                 {"origin": origin, "label": self.scope_label.text().strip(), "authorized": True},
                 success=lambda result: (self.status.setText("Origin added to Scope Manager."), self.scope_ack.setChecked(False), self.refresh_scope()),
                 failure=lambda err: self.status.setText("Could not add origin: " + err))

    def refresh_projects(self) -> None:
        self.api("GET", "/api/projects", success=self._show_projects,
                 failure=lambda err: self.status.setText("Projects unavailable: " + err))

    def _show_projects(self, result: dict) -> None:
        rows = result.get("projects", [])
        if not rows:
            self.projects_output.setPlainText("No projects created yet.")
            return
        self.projects_output.setPlainText("\n\n".join(
            f"{row.get('name', '')}\nOrigin: {row.get('origin', '')}\nStatus: {row.get('status', '')}\nCreated: {row.get('created_at', '')}"
            for row in rows
        ))

    def create_project(self) -> None:
        name = self.project_name.text().strip()
        origin = str(self.project_origin.currentData() or "")
        if not name or not origin:
            self.status.setText("Enter a project name and choose an authorized origin.")
            return
        if not self.confirm(self, "Create project", f"Create this local VibeSec project?\n\n{name}\n{origin}"):
            return
        self.api("POST", "/api/project/add", {"name": name, "origin": origin},
                 success=lambda result: (self.project_name.clear(), self.status.setText("Project created."), self.refresh_projects()),
                 failure=lambda err: self.status.setText("Could not create project: " + err))


class FindingsPage(WorkspacePage):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.addWidget(self.muted("Record researcher observations and evidence. Findings are stored locally and default to needs verification; the desktop does not label unverified observations as confirmed vulnerabilities."))
        form = QFormLayout()
        self.title_input = QLineEdit()
        self.title_input.setPlaceholderText("Finding title")
        self.severity = QComboBox()
        for value in ("info", "low", "medium", "high", "critical"):
            self.severity.addItem(value.capitalize(), value)
        self.project = QComboBox()
        self.project.addItem("No project selected", "")
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("Optional in-scope URL")
        self.description = QPlainTextEdit()
        self.description.setPlaceholderText("What did you observe? Separate verified facts from hypotheses.")
        self.description.setMaximumHeight(85)
        self.recommendation = QPlainTextEdit()
        self.recommendation.setPlaceholderText("Suggested remediation or next verification step")
        self.recommendation.setMaximumHeight(70)
        form.addRow("Title", self.title_input)
        form.addRow("Severity", self.severity)
        form.addRow("Project", self.project)
        form.addRow("URL", self.url_input)
        form.addRow("Description", self.description)
        form.addRow("Recommendation", self.recommendation)
        root.addLayout(form)
        row = QHBoxLayout()
        self.save_button = QPushButton("Save Finding")
        self.save_button.setObjectName("primaryButton")
        self.save_button.clicked.connect(self.save_finding)
        self.refresh_button = QPushButton("Refresh Findings")
        self.refresh_button.clicked.connect(self.refresh)
        row.addWidget(self.save_button)
        row.addWidget(self.refresh_button)
        row.addStretch(1)
        root.addLayout(row)
        self.status = self.muted("Ready.")
        root.addWidget(self.status)
        self.output = self.output_box("No findings loaded.")
        root.addWidget(self.output, 1)
        self.refresh()
        self.load_projects()

    def load_projects(self) -> None:
        self.api("GET", "/api/projects", success=self._show_projects,
                 failure=lambda err: self.status.setText("Project list unavailable: " + err))

    def _show_projects(self, result: dict) -> None:
        selected = self.project.currentData()
        self.project.clear()
        self.project.addItem("No project selected", "")
        for row in result.get("projects", []):
            self.project.addItem(str(row.get("name") or "Project"), str(row.get("id") or ""))
        if selected:
            index = self.project.findData(selected)
            if index >= 0:
                self.project.setCurrentIndex(index)

    def save_finding(self) -> None:
        title = self.title_input.text().strip()
        if not title:
            self.status.setText("Finding title is required.")
            return
        payload = {
            "project_id": str(self.project.currentData() or ""),
            "title": title,
            "severity": str(self.severity.currentData() or "info"),
            "confidence": "needs verification",
            "status": "needs verification",
            "url": self.url_input.text().strip(),
            "description": self.description.toPlainText().strip(),
            "evidence": {"source": "Researcher-entered from VibeSec Desktop"},
            "recommendation": self.recommendation.toPlainText().strip(),
        }
        if not self.confirm(self, "Save finding", "Save this researcher-entered finding to the local VibeSec database with status 'needs verification'?"):
            return
        self.api("POST", "/api/findings/add", {"finding": payload},
                 success=lambda result: self._saved(result),
                 failure=lambda err: self.status.setText("Could not save finding: " + err))

    def _saved(self, result: dict) -> None:
        self.title_input.clear()
        self.description.clear()
        self.recommendation.clear()
        self.status.setText("Finding saved locally as needs verification.")
        self.refresh()

    def refresh(self) -> None:
        self.api("GET", "/api/findings", success=self._show_findings,
                 failure=lambda err: self.status.setText("Findings unavailable: " + err))

    def _show_findings(self, result: dict) -> None:
        rows = result.get("findings", [])
        if not rows:
            self.output.setPlainText("No findings have been recorded.")
            return
        lines = []
        for row in rows:
            lines.append(f"[{str(row.get('severity', 'info')).upper()}] {row.get('title', '')}")
            lines.append(f"Status: {row.get('status', '')} · Confidence: {row.get('confidence', '')}")
            if row.get("url"):
                lines.append("URL: " + str(row.get("url")))
            lines.append(str(row.get("description", "")))
            if row.get("recommendation"):
                lines.append("Recommendation: " + str(row.get("recommendation")))
            lines.append("Created: " + str(row.get("created_at", "")))
            lines.append("")
        self.output.setPlainText("\n".join(lines))


class ReportsPage(WorkspacePage):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.addWidget(self.muted("Export the findings already stored in VibeSec's local database. Reports are written to the configured evidence folder; no data is uploaded."))
        row = QHBoxLayout()
        self.format = QComboBox()
        self.format.addItem("Markdown (.md)", "markdown")
        self.format.addItem("JSON (.json)", "json")
        self.format.addItem("HTML (.html)", "html")
        self.export_button = QPushButton("Export Report")
        self.export_button.setObjectName("primaryButton")
        self.export_button.clicked.connect(self.export_report)
        self.open_button = QPushButton("Open Report")
        self.open_button.clicked.connect(self.open_report)
        self.open_button.setEnabled(False)
        row.addWidget(self.format)
        row.addWidget(self.export_button)
        row.addWidget(self.open_button)
        row.addStretch(1)
        root.addLayout(row)
        self.status = self.muted("No report exported in this session.")
        root.addWidget(self.status)
        self.output = self.output_box("The exported report location will appear here.")
        root.addWidget(self.output, 1)
        self._last_path = ""


    def export_report(self) -> None:
        format_name = str(self.format.currentData() or "markdown")
        if not self.confirm(self, "Export findings report", f"Export all saved findings as {format_name.upper()} to the local evidence folder?"):
            return
        self.export_button.setEnabled(False)
        self.api("POST", "/api/report/export", {"format": format_name},
                 success=self._exported, failure=self._export_failed, timeout=20.0)

    def _exported(self, result: dict) -> None:
        self.export_button.setEnabled(True)
        self._last_path = str(result.get("path") or "")
        count = result.get("count", 0)
        self.output.setPlainText(f"Report exported.\nFormat: {result.get('format', '')}\nFindings: {count}\nPath: {self._last_path}")
        self.status.setText(f"Export complete · {count} finding(s).")
        self.open_button.setEnabled(bool(self._last_path and Path(self._last_path).is_file()))

    def _export_failed(self, message: str) -> None:
        self.export_button.setEnabled(True)
        self.status.setText("Export failed: " + message)
        self.output.setPlainText(message)

    def open_report(self) -> None:
        if self._last_path and Path(self._last_path).is_file():
            QDesktopServices.openUrl(QUrl.fromLocalFile(self._last_path))
        else:
            self.status.setText("The report file is not available. Export a new report first.")


class TerminalWorkspacePage(WorkspacePage):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.addWidget(self.muted("Edit local text/code files and run fixed VibeSec diagnostics. This initial desktop build does not accept arbitrary shell commands; diagnostics use fixed argument lists with shell execution disabled."))
        file_row = QHBoxLayout()
        self.open_button = QPushButton("Open File")
        self.open_button.clicked.connect(self.open_file)
        self.save_button = QPushButton("Save File")
        self.save_button.clicked.connect(self.save_file)
        self.save_as_button = QPushButton("Save As")
        self.save_as_button.clicked.connect(self.save_as)
        self.open_folder_button = QPushButton("Open v3.3 Folder")
        self.open_folder_button.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(ROOT))))
        for button in (self.open_button, self.save_button, self.save_as_button, self.open_folder_button):
            file_row.addWidget(button)
        root.addLayout(file_row)
        self.file_label = self.muted("No file open.")
        root.addWidget(self.file_label)
        self.editor = QPlainTextEdit()
        self.editor.setPlaceholderText("Open a local text/code file to edit it here.")
        root.addWidget(self.editor, 2)
        root.addWidget(self.heading("Fixed diagnostics"))
        diag_row = QHBoxLayout()
        self.python_button = QPushButton("Python Version")
        self.python_button.clicked.connect(self.check_python)
        self.pip_button = QPushButton("Dependency Check")
        self.pip_button.clicked.connect(self.check_dependencies)
        self.test_button = QPushButton("Run v3.3 Tests")
        self.test_button.clicked.connect(self.run_tests)
        for button in (self.python_button, self.pip_button, self.test_button):
            diag_row.addWidget(button)
        root.addLayout(diag_row)
        self.status = self.muted("Ready.")
        root.addWidget(self.status)
        self.terminal_output = self.output_box("Diagnostic output appears here.")
        root.addWidget(self.terminal_output, 1)
        self._current_file: Path | None = None

    def open_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open workspace file", str(ROOT), "Text and code files (*.py *.html *.js *.css *.json *.md *.txt *.yml *.yaml *.toml);;All files (*)")
        if not path:
            return
        target = Path(path)
        try:
            if target.stat().st_size > 1_000_000:
                raise ValueError("Files larger than 1 MB are not opened in the built-in editor.")
            content = target.read_text(encoding="utf-8")
        except Exception as exc:
            self.status.setText("Could not open file: " + str(exc))
            return
        self._current_file = target
        self.editor.setPlainText(content)
        self.file_label.setText(str(target))
        self.status.setText("File opened. Save writes only to the selected file.")

    def save_file(self) -> None:
        if self._current_file is None:
            self.save_as()
            return
        if not self.confirm(self, "Save workspace file", "Write the editor contents to this file?\n\n" + str(self._current_file)):
            return
        try:
            self._current_file.write_text(self.editor.toPlainText(), encoding="utf-8")
            self.status.setText("File saved.")
        except OSError as exc:
            self.status.setText("Could not save file: " + str(exc))

    def save_as(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save workspace file", str(ROOT / "new-file.txt"), "Text and code files (*.py *.html *.js *.css *.json *.md *.txt *.yml *.yaml *.toml);;All files (*)")
        if not path:
            return
        target = Path(path)
        if target.exists() and not self.confirm(self, "Overwrite file", "This file already exists. Replace its contents?\n\n" + str(target)):
            return
        try:
            target.write_text(self.editor.toPlainText(), encoding="utf-8")
            self._current_file = target
            self.file_label.setText(str(target))
            self.status.setText("File saved.")
        except OSError as exc:
            self.status.setText("Could not save file: " + str(exc))

    def _python(self) -> str:
        candidate = ROOT / ".venv" / "bin" / "python"
        return str(candidate if candidate.is_file() else Path(os.sys.executable))

    def check_python(self) -> None:
        self.run_diagnostic([self._python(), "--version"], ROOT, self.terminal_output, self.status, 15)

    def check_dependencies(self) -> None:
        self.run_diagnostic([self._python(), "-m", "pip", "check"], ROOT, self.terminal_output, self.status, 45)

    def run_tests(self) -> None:
        if not self.confirm(self, "Run VibeSec tests", "Run the v3.3 unit test suite from the local development folder? This executes the project's test code but does not target external systems."):
            return
        self.run_diagnostic([self._python(), "-m", "unittest", "discover", "-s", "tests", "-v"], ROOT, self.terminal_output, self.status, 180)



TOOL_SPECS = (
    ("Nmap", "nmap", ["--version"], "Host and service inventory for explicitly authorized targets.", "sudo apt-get install nmap"),
    ("dig", "dig", ["-v"], "DNS query and record inspection.", "sudo apt-get install dnsutils"),
    ("OpenSSL", "openssl", ["version"], "TLS certificate and protocol inspection.", "sudo apt-get install openssl"),
    ("curl", "curl", ["--version"], "HTTP request and response troubleshooting.", "sudo apt-get install curl"),
    ("jq", "jq", ["--version"], "Local JSON parsing and transformation.", "sudo apt-get install jq"),
    ("Semgrep", "semgrep", ["--version"], "Static application security testing for source code.", "pipx install semgrep"),
    ("Bandit", "bandit", ["--version"], "Python source security linting.", "pipx install bandit"),
    ("pip-audit", "pip-audit", ["--version"], "Python dependency vulnerability review.", "pipx install pip-audit"),
    ("npm", "npm", ["--version"], "JavaScript package and dependency auditing.", "sudo apt-get install npm"),
    ("Trivy", "trivy", ["--version"], "Local filesystem, dependency, and container image scanning.", "Install from the official Trivy Linux instructions."),
    ("WhatWeb", "whatweb", ["--version"], "Web technology fingerprinting; inventory check only.", "sudo apt-get install whatweb"),
    ("Nikto", "nikto", ["-Version"], "Web-server assessment utility; inventory check only.", "sudo apt-get install nikto"),
    ("Nuclei", "nuclei", ["-version"], "Template-based security checks; inventory check only.", "Install from the official ProjectDiscovery Linux instructions."),
    ("FFUF", "ffuf", ["-V"], "Web content discovery utility; inventory check only.", "Install from the official FFUF release instructions."),
    ("Gobuster", "gobuster", ["version"], "Directory and DNS discovery utility; inventory check only.", "Install from the official Gobuster release instructions."),
    ("SearchSploit", "searchsploit", ["--help"], "Local Exploit-DB reference search; help/version check only.", "sudo apt-get install exploitdb"),
    ("SMBClient", "smbclient", ["--version"], "SMB share and protocol utility; inventory check only.", "sudo apt-get install smbclient"),
    ("Enum4linux-ng", "enum4linux-ng", ["--version"], "SMB/Windows enumeration utility; inventory check only.", "Install from the official enum4linux-ng repository instructions."),
    ("SNMPWalk", "snmpwalk", ["--version"], "SNMP inventory utility; inventory check only.", "sudo apt-get install snmp"),
    ("SQLMap", "sqlmap", ["--version"], "SQL injection testing utility; inventory check only, not enabled for automatic runs.", "sudo apt-get install sqlmap"),
    ("testssl.sh", "testssl.sh", ["--version"], "TLS configuration review utility; inventory check only.", "Install from the official testssl.sh repository instructions."),
    ("THC Hydra", "hydra", ["-h"], "Credential-audit utility; inventory check only and not enabled for automated use.", "sudo apt-get install hydra"),
    ("Metasploit", "msfconsole", ["--version"], "Security testing framework; inventory check only and not enabled for arbitrary execution.", "Install from the official Metasploit Linux instructions."),
    ("Telnet", "telnet", ["--help"], "Legacy protocol client; inventory check only.", "sudo apt-get install telnet"),
)

class ToolInventoryWorker(QThread):
    completed_inventory = Signal(object)

    def run(self) -> None:
        results = []
        for name, executable, args, purpose, install_hint in TOOL_SPECS:
            path = shutil.which(executable)
            if not path:
                results.append({"name": name, "available": False, "version": "Not installed", "path": "", "purpose": purpose, "install_hint": install_hint})
                continue
            try:
                completed = subprocess.run(
                    [path, *args], cwd=str(ROOT), shell=False,
                    capture_output=True, text=True, timeout=6, check=False,
                )
                raw = (completed.stdout or "") + (completed.stderr or "")
                version = next((line.strip() for line in raw.splitlines() if line.strip()), "Version command returned no text.")
                results.append({"name": name, "available": True, "version": version[:180], "path": path, "purpose": purpose, "install_hint": install_hint})
            except subprocess.TimeoutExpired:
                results.append({"name": name, "available": True, "version": "Version check timed out", "path": path, "purpose": purpose, "install_hint": install_hint})
            except OSError as exc:
                results.append({"name": name, "available": True, "version": "Could not read version: " + str(exc), "path": path, "purpose": purpose, "install_hint": install_hint})
        self.completed_inventory.emit(results)


class ToolsPlaybooksPage(WorkspacePage):
    """Local tool inventory and safe scope-first playbooks. No active scans are launched here."""

    TIPS = (
        "Start with passive checks, then increase test intensity only when the scope and authorization allow it.",
        "Save a baseline request and response before changing parameters; it makes differences easier to verify.",
        "A scanner finding is a lead, not proof. Reproduce it, capture evidence, and record confidence separately.",
        "Keep API keys, session cookies, access tokens, and personal data out of reports and screenshots.",
        "For every finding, record the affected asset, observed behavior, impact, reproduction notes, and remediation.",
        "Use the narrowest target scope, the lowest useful request rate, and a short test window.",
    )

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.addWidget(self.muted(
            "TOOLS & PLAYBOOKS · Detect local security tools and learn a repeatable assessment workflow. "
            "Inventory checks run version commands only. They do not scan targets, install packages, or change your system."
        ))
        actions = QHBoxLayout()
        self.scan_button = QPushButton("Scan Installed Tools")
        self.scan_button.setObjectName("primaryButton")
        self.scan_button.clicked.connect(self.refresh_inventory)
        self.copy_guide_button = QPushButton("Copy Debian Install Guide")
        self.copy_guide_button.clicked.connect(self.copy_install_guide)
        actions.addWidget(self.scan_button)
        actions.addWidget(self.copy_guide_button)
        actions.addStretch(1)
        root.addLayout(actions)
        self.status = self.muted("Ready to inspect local tool availability.")
        root.addWidget(self.status)
        root.addWidget(self.heading("LOCAL TOOL INVENTORY"))
        self.inventory = self.output_box("Press Scan Installed Tools to check your local Linux environment.")
        self.inventory.setMinimumHeight(250)
        root.addWidget(self.inventory, 2)
        root.addWidget(self.heading("SCOPE-FIRST PLAYBOOKS"))
        self.playbooks = self.output_box()
        self.playbooks.setPlainText(
            "1. WEB BASELINE REVIEW\n"
            "   Confirm written authorization and exact origin scope. Capture a baseline response. Review TLS, "
            "security headers, cookies, CORS, redirects, and exposed metadata. Keep stored cookie values private.\n\n"
            "2. SOURCE & DEPENDENCY AUDIT\n"
            "   Run local static analysis with Semgrep/Bandit. Audit lockfiles and dependency manifests. "
            "Verify each result manually and record the affected file, dependency, version, and remediation.\n\n"
            "3. NETWORK INVENTORY\n"
            "   Confirm the exact approved host/CIDR and exclusions. Choose a low-impact discovery profile, "
            "set a short time window, record the operator and reason, and stop if the scope is uncertain.\n\n"
            "4. FINDING & EVIDENCE WORKFLOW\n"
            "   Separate observation from hypothesis. Capture minimal reproducible evidence, redact secrets, "
            "assign confidence and severity, document remediation, and retest after the fix.\n\n"
            "5. RELEASE CHECK\n"
            "   Re-run tests, inspect the diff, verify dependencies, export reports, and back up the local project."
        )
        root.addWidget(self.playbooks, 2)
        tip_row = QHBoxLayout()
        tip_row.addWidget(self.heading("OPERATOR TIP"))
        tip_row.addStretch(1)
        next_tip = QPushButton("Next Tip")
        next_tip.clicked.connect(self.next_tip)
        tip_row.addWidget(next_tip)
        root.addLayout(tip_row)
        self.tip = self.muted(self.TIPS[0])
        root.addWidget(self.tip)
        self.tip_index = 0
        self.worker: ToolInventoryWorker | None = None

    def refresh_inventory(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        self.scan_button.setEnabled(False)
        self.status.setText("Checking installed commands with fixed version-only arguments…")
        worker = ToolInventoryWorker()
        self.worker = worker
        worker.completed_inventory.connect(self._render_inventory)
        worker.finished.connect(lambda: self.scan_button.setEnabled(True))
        worker.start()

    def _render_inventory(self, results: list[dict]) -> None:
        available = sum(1 for item in results if item["available"])
        lines = [f"Installed: {available}/{len(results)}", ""]
        for item in results:
            state = "AVAILABLE" if item["available"] else "NOT INSTALLED"
            lines.append(f"[{state}] {item['name']}")
            lines.append(f"  Purpose: {item['purpose']}")
            lines.append(f"  Version: {item['version']}")
            lines.append(f"  Path: {item['path']}" if item["path"] else f"  Install hint (manual): {item['install_hint']}")
            lines.append("")
        self.inventory.setPlainText("\n".join(lines))
        self.status.setText(f"Tool inventory complete · {available} available · {len(results) - available} missing. No scans were run.")

    def copy_install_guide(self) -> None:
        guide = (
            "# Debian / Chromebook Linux starter tools\n"
            "sudo apt-get update\n"
            "sudo apt-get install -y nmap dnsutils openssl curl jq npm pipx\n\n"
            "# Python security tools (isolated user apps)\n"
            "pipx install semgrep\n"
            "pipx install bandit\n"
            "pipx install pip-audit\n\n"
            "# Trivy: follow the official Linux installation instructions.\n"
            "# These commands install local tools only. They do not scan any target.\n"
        )
        QApplication.clipboard().setText(guide)
        self.status.setText("Debian install guide copied. Review each package and install manually; VibeSec did not run it.")

    def next_tip(self) -> None:
        self.tip_index = (self.tip_index + 1) % len(self.TIPS)
        self.tip.setText(self.TIPS[self.tip_index])


class SettingsPage(WorkspacePage):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.addWidget(self.muted("Local Desktop connection and storage information. These controls open existing folders; they do not move, migrate, or delete your project data."))
        root.addWidget(self.heading("Connection"))
        self.connection = self.output_box("Press Refresh to check the backend.")
        self.connection.setMaximumHeight(130)
        root.addWidget(self.connection)
        row = QHBoxLayout()
        self.refresh_button = QPushButton("Refresh Connection")
        self.refresh_button.setObjectName("primaryButton")
        self.refresh_button.clicked.connect(self.refresh_connection)
        self.open_config = QPushButton("Open Config Folder")
        self.open_config.clicked.connect(lambda: self.open_folder(CONFIG_DIR))
        self.open_data = QPushButton("Open Data Folder")
        self.open_data.clicked.connect(lambda: self.open_folder(DATA_DIR))
        self.open_evidence = QPushButton("Open Evidence Folder")
        self.open_evidence.clicked.connect(lambda: self.open_folder(EVIDENCE_DIR))
        for button in (self.refresh_button, self.open_config, self.open_data, self.open_evidence):
            row.addWidget(button)
        root.addLayout(row)
        root.addWidget(self.heading("Local paths"))
        self.paths = self.output_box()
        self.paths.setPlainText(
            f"Desktop source: {ROOT}\n"
            f"Config: {CONFIG_DIR}\n"
            f"Data: {DATA_DIR}\n"
            f"Evidence: {EVIDENCE_DIR}\n"
            f"Pairing token: {CONFIG_DIR / 'local.token'} (value hidden)"
        )
        root.addWidget(self.paths, 1)
        self.status = self.muted("Ready.")
        root.addWidget(self.status)
        self.refresh_connection()

    def refresh_connection(self) -> None:
        self.connection.setPlainText("Checking authenticated VibeSec health endpoint...")
        self.api("GET", "/api/health", success=self._connected,
                 failure=lambda err: (self.connection.setPlainText("Backend unavailable:\n" + err), self.status.setText("Disconnected")))

    def _connected(self, result: dict) -> None:
        browser = result.get("browser", {})
        self.connection.setPlainText(
            f"Status: {result.get('status', 'unknown')}\n"
            f"Version: {result.get('version', 'unknown')}\n"
            f"Address: http://{result.get('host', '127.0.0.1')}:{result.get('port', 8890)}\n"
            f"Authorized origins: {result.get('scopes', 0)}\n"
            f"Browser launched: {browser.get('launched', False)}"
        )
        self.status.setText("Backend connected.")

    def open_folder(self, path: Path) -> None:
        if not path.exists():
            self.status.setText("Folder does not exist yet: " + str(path))
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))


class EngagementStudioPage(WorkspacePage):
    """VibeSec 4.2 engagement, asset, command, finding, and report workspace."""

    PROFILES = (
        ("DNS A-record lookup", "dns-a"),
        ("DNS MX-record lookup", "dns-mx"),
        ("DNS nameserver lookup", "dns-ns"),
        ("DNS TXT / SPF lookup", "dns-spf"),
        ("DNS DMARC lookup", "dns-dmarc"),
        ("DNS CAA lookup", "dns-caa"),
        ("HTTP response headers (HEAD)", "http-head"),
        ("TLS certificate inspection", "tls-certificate"),
        ("Nmap conservative top-20 TCP connect", "nmap-connect-top20"),
        ("WhatWeb basic fingerprint", "whatweb-basic"),
        ("Nuclei low-rate misconfiguration / TLS checks", "nuclei-safe-misconfig"),
        ("FFUF bounded common-path discovery", "ffuf-common-paths"),
        ("Gobuster bounded common-path discovery", "gobuster-common-paths"),
        ("SearchSploit local reference search", "searchsploit-reference"),
    )

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        import base64

        self._base64 = base64
        root = QVBoxLayout(self)
        root.addWidget(self.heading("VIBESEC 4.2 · ENGAGEMENT STUDIO"))
        root.addWidget(self.muted(
            "Gather assets, run approved safe profiles, organize findings, import scan results, "
            "look up CVEs, and export encrypted project bundles and guided reports. "
            "Active network checks require an exact authorized origin in Scope Manager."
        ))

        create_row = QHBoxLayout()
        self.engagement_name = QLineEdit()
        self.engagement_name.setPlaceholderText("New engagement name")
        self.engagement_client = QLineEdit()
        self.engagement_client.setPlaceholderText("Client / lab (optional)")
        create_button = QPushButton("Create Engagement")
        create_button.setObjectName("primaryButton")
        create_button.clicked.connect(self.create_engagement)
        create_row.addWidget(self.engagement_name, 2)
        create_row.addWidget(self.engagement_client, 1)
        create_row.addWidget(create_button)
        root.addLayout(create_row)

        select_row = QHBoxLayout()
        self.engagement = QComboBox()
        self.engagement.setMinimumWidth(260)
        self.engagement.currentIndexChanged.connect(self.refresh_engagement_data)
        refresh_button = QPushButton("Refresh")
        refresh_button.clicked.connect(self.refresh_engagements)
        select_row.addWidget(QLabel("Active engagement"))
        select_row.addWidget(self.engagement, 1)
        select_row.addWidget(refresh_button)
        root.addLayout(select_row)

        asset_row = QHBoxLayout()
        self.asset_address = QLineEdit()
        self.asset_address.setPlaceholderText("Authorized asset hostname, IP, or web origin")
        self.asset_type = QComboBox()
        for label, value in (
            ("Network host", "network_host"), ("Web app", "web_app"),
            ("Router", "router"), ("Workstation", "workstation"),
            ("Service", "service"), ("Non-device", "non_device"),
        ):
            self.asset_type.addItem(label, value)
        self.asset_label = QLineEdit()
        self.asset_label.setPlaceholderText("Asset label")
        asset_button = QPushButton("Add Asset")
        asset_button.clicked.connect(self.add_asset)
        import_button = QPushButton("Import Scan")
        import_button.clicked.connect(self.import_scan)
        asset_row.addWidget(self.asset_address, 2)
        asset_row.addWidget(self.asset_type)
        asset_row.addWidget(self.asset_label, 1)
        asset_row.addWidget(asset_button)
        asset_row.addWidget(import_button)
        root.addLayout(asset_row)

        command_row = QHBoxLayout()
        self.command_target = QLineEdit()
        self.command_target.setPlaceholderText("Target origin / hostname; must be in Scope Manager")
        self.command_profile = QComboBox()
        for label, value in self.PROFILES:
            self.command_profile.addItem(label, value)
        self.command_approval = QComboBox()
        self.command_approval.addItem("Ask each time · Allow Once", "allow_once")
        self.command_approval.addItem("Always Allow this profile", "always_allow")
        run_button = QPushButton("Review & Run")
        run_button.setObjectName("primaryButton")
        run_button.clicked.connect(self.run_profile)
        command_row.addWidget(self.command_target, 2)
        command_row.addWidget(self.command_profile, 2)
        command_row.addWidget(self.command_approval)
        command_row.addWidget(run_button)
        root.addLayout(command_row)
        self.authorization_ack = QCheckBox("I own this target or have explicit authorization for this assessment.")
        root.addWidget(self.authorization_ack)

        ai_plan_row = QHBoxLayout()
        self.agent_goal = QLineEdit()
        self.agent_goal.setPlaceholderText("AI goal: e.g. inventory services and review safe web configuration")
        plan_button = QPushButton("Generate AI Plan")
        plan_button.clicked.connect(self.generate_ai_plan)
        self.agent_action = QComboBox()
        self.agent_action.setMinimumWidth(300)
        self.agent_approval = QComboBox()
        self.agent_approval.addItem("Allow Once", "allow_once")
        self.agent_approval.addItem("Always Allow This Profile", "always_allow")
        self.agent_approval.addItem("Deny", "deny")
        execute_step_button = QPushButton("Approve Selected Step")
        execute_step_button.setObjectName("primaryButton")
        execute_step_button.clicked.connect(self.execute_ai_plan_step)
        ai_plan_row.addWidget(self.agent_goal, 2)
        ai_plan_row.addWidget(plan_button)
        ai_plan_row.addWidget(self.agent_action, 2)
        ai_plan_row.addWidget(self.agent_approval)
        ai_plan_row.addWidget(execute_step_button)
        root.addLayout(ai_plan_row)
        self.agent_plan_id = ""
        self.agent_plan_actions: dict[str, dict] = {}

        finding_row = QHBoxLayout()
        self.finding_title = QLineEdit()
        self.finding_title.setPlaceholderText("Finding title")
        self.finding_severity = QComboBox()
        for value in ("info", "low", "medium", "high", "critical"):
            self.finding_severity.addItem(value.title(), value)
        save_finding = QPushButton("Save Finding")
        save_finding.clicked.connect(self.save_finding)
        finding_row.addWidget(self.finding_title, 2)
        finding_row.addWidget(self.finding_severity)
        finding_row.addWidget(save_finding)
        root.addLayout(finding_row)

        review_row = QHBoxLayout()
        self.finding_id = QLineEdit()
        self.finding_id.setPlaceholderText("Finding ID (from list/output)")
        self.finding_status = QComboBox()
        for value in ("incomplete", "needs_verification", "in_progress", "confirmed", "false_positive", "resolved"):
            self.finding_status.addItem(value.replace("_", " ").title(), value)
        self.finding_tags = QLineEdit()
        self.finding_tags.setPlaceholderText("Comma-separated tags")
        self.finding_cvss = QLineEdit()
        self.finding_cvss.setPlaceholderText("CVSS 0.0–10.0")
        update_finding_button = QPushButton("Update Finding")
        update_finding_button.clicked.connect(self.update_finding)
        ai_guidance_button = QPushButton("AI Review Guidance")
        ai_guidance_button.clicked.connect(self.request_finding_guidance)
        review_row.addWidget(self.finding_id, 2)
        review_row.addWidget(self.finding_status)
        review_row.addWidget(self.finding_tags, 1)
        review_row.addWidget(self.finding_cvss)
        review_row.addWidget(update_finding_button)
        review_row.addWidget(ai_guidance_button)
        root.addLayout(review_row)

        cve_row = QHBoxLayout()
        self.cve_query = QLineEdit()
        self.cve_query.setPlaceholderText("CVE-2024-12345 or product/version search")
        lookup_button = QPushButton("NVD Lookup")
        lookup_button.clicked.connect(self.lookup_nvd)
        export_button = QPushButton("Export Encrypted Project")
        export_button.clicked.connect(self.export_project)
        import_project_button = QPushButton("Import Encrypted Project")
        import_project_button.clicked.connect(self.import_project)
        cve_row.addWidget(self.cve_query, 2)
        cve_row.addWidget(lookup_button)
        cve_row.addWidget(export_button)
        cve_row.addWidget(import_project_button)
        root.addLayout(cve_row)

        analysis_row = QHBoxLayout()
        self.include_nvd = QCheckBox("Send product/version strings to NVD for candidate CVEs")
        analyze_button = QPushButton("Two-Phase Analysis")
        analyze_button.clicked.connect(self.analyze_engagement)
        ai_summary_button = QPushButton("Draft AI Summary")
        ai_summary_button.clicked.connect(self.generate_ai_summary)
        analysis_row.addWidget(self.include_nvd)
        analysis_row.addWidget(analyze_button)
        analysis_row.addWidget(ai_summary_button)
        root.addLayout(analysis_row)

        self.executive_summary = QPlainTextEdit()
        self.executive_summary.setPlaceholderText("Executive summary · AI draft can be edited. Include verified observations, limitations, and next steps.")
        self.executive_summary.setMaximumHeight(100)
        self.methodology = QPlainTextEdit()
        self.methodology.setPlaceholderText("Methodology: approved checks, tools, test window, and limitations.")
        self.methodology.setMaximumHeight(70)
        self.roadmap = QPlainTextEdit()
        self.roadmap.setPlaceholderText("Remediation roadmap and retest recommendations.")
        self.roadmap.setMaximumHeight(70)
        root.addWidget(QLabel("Executive Summary"))
        root.addWidget(self.executive_summary)
        root.addWidget(QLabel("Methodology"))
        root.addWidget(self.methodology)
        root.addWidget(QLabel("Remediation Roadmap"))
        root.addWidget(self.roadmap)

        note_row = QHBoxLayout()
        self.note_title = QLineEdit()
        self.note_title.setPlaceholderText("Note title")
        self.note_body = QLineEdit()
        self.note_body.setPlaceholderText("Research notes / evidence reference — do not paste credentials")
        note_button = QPushButton("Save Note")
        note_button.clicked.connect(self.save_note)
        note_row.addWidget(self.note_title, 1)
        note_row.addWidget(self.note_body, 2)
        note_row.addWidget(note_button)
        root.addLayout(note_row)

        root.addWidget(self.heading("EVIDENCE ATTACHMENTS"))
        root.addWidget(self.muted(
            "Attach screenshots, logs, text, JSON, CSV, or PDF evidence to this engagement. "
            "Files are stored locally with generated filenames, size limits, SHA-256 integrity checks, "
            "and engagement-scoped access."
        ))
        evidence_row = QHBoxLayout()
        self.evidence_attachments = QComboBox()
        self.evidence_attachments.setMinimumWidth(300)
        self.evidence_attach_button = QPushButton("Attach Evidence File")
        self.evidence_attach_button.clicked.connect(self.attach_evidence)
        self.evidence_refresh_button = QPushButton("Refresh")
        self.evidence_refresh_button.clicked.connect(self.refresh_evidence)
        self.evidence_download_button = QPushButton("Download Selected")
        self.evidence_download_button.clicked.connect(self.download_evidence)
        self.evidence_delete_button = QPushButton("Delete Selected")
        self.evidence_delete_button.clicked.connect(self.delete_evidence)
        evidence_row.addWidget(self.evidence_attachments, 2)
        evidence_row.addWidget(self.evidence_attach_button)
        evidence_row.addWidget(self.evidence_refresh_button)
        evidence_row.addWidget(self.evidence_download_button)
        evidence_row.addWidget(self.evidence_delete_button)
        root.addLayout(evidence_row)
        root.addWidget(self.muted("Link new attachments to a specific asset and/or finding (or leave both at engagement level)."))
        evidence_link_row = QHBoxLayout()
        self.evidence_asset = QComboBox()
        self.evidence_asset.addItem("Engagement-level · no asset link", "")
        self.evidence_finding = QComboBox()
        self.evidence_finding.addItem("Engagement-level · no finding link", "")
        evidence_link_row.addWidget(QLabel("Link to asset"))
        evidence_link_row.addWidget(self.evidence_asset, 1)
        evidence_link_row.addWidget(QLabel("Link to finding"))
        evidence_link_row.addWidget(self.evidence_finding, 1)
        root.addLayout(evidence_link_row)
        self._evidence_rows: dict[str, dict] = {}
        self._download_workers: set[DownloadWorker] = set()

        report_row = QHBoxLayout()
        self.include_unverified = QCheckBox("Include incomplete / unverified findings")
        self.include_unverified.setChecked(False)
        root.addWidget(self.include_unverified)
        self.report_format = QComboBox()
        for label, value in (
            ("PDF", "pdf"), ("HTML", "html"), ("Markdown", "markdown"),
            ("CSV", "csv"), ("JSON", "json"),
        ):
            self.report_format.addItem(label, value)
        report_button = QPushButton("Build Guided Report")
        report_button.clicked.connect(self.export_report)
        report_row.addWidget(QLabel("Report format"))
        report_row.addWidget(self.report_format)
        report_row.addWidget(report_button)
        report_row.addStretch(1)
        root.addLayout(report_row)

        self.status = self.muted("Ready. Create or select an engagement to begin.")
        root.addWidget(self.status)
        self.output = self.output_box("Engagement assets, findings, scan results, and report locations will appear here.")
        root.addWidget(self.output, 1)
        self.refresh_engagements()

    def generate_ai_plan(self) -> None:
        engagement_id = self._engagement_id()
        target = self.command_target.text().strip()
        goal = self.agent_goal.text().strip()
        if not engagement_id or not target or len(goal) < 8:
            self.status.setText("Select an engagement, enter the exact target, and provide a clear AI goal.")
            return
        if not self.authorization_ack.isChecked():
            self.status.setText("Confirm ownership or written authorization before asking AI to plan.")
            return
        if not self.confirm(
            self,
            "Generate AI assessment plan",
            "Send this engagement context and goal to the configured AI provider? "
            "No action runs until you approve each step individually.",
        ):
            return
        self.api("POST", "/api/v42/agent/plan", {
            "engagement_id": engagement_id,
            "target": target,
            "goal": goal,
            "authorization_confirmed": True,
            "provider": "auto",
        }, success=self._agent_plan_created,
           failure=lambda err: self.status.setText("AI plan generation failed: " + err),
           timeout=100.0)

    def _agent_plan_created(self, result: dict) -> None:
        self.agent_plan_id = str(result.get("plan_id", ""))
        self.agent_plan_actions = {
            str(row.get("action_id")): row
            for row in result.get("actions", [])
            if isinstance(row, dict) and row.get("action_id")
        }
        self.agent_action.clear()
        for action_id, row in self.agent_plan_actions.items():
            self.agent_action.addItem(
                f"{row.get('phase')} · {row.get('profile')} · {row.get('purpose')}",
                action_id,
            )
        self.output.setPlainText(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        self.status.setText(
            f"AI proposed {len(self.agent_plan_actions)} step(s) · nothing has run · review each step."
        )

    def execute_ai_plan_step(self) -> None:
        action_id = str(self.agent_action.currentData() or "")
        action = self.agent_plan_actions.get(action_id)
        approval = str(self.agent_approval.currentData() or "deny")
        if not self.agent_plan_id or not action:
            self.status.setText("Generate an AI plan and select a pending step first.")
            return
        if not self.authorization_ack.isChecked():
            self.status.setText("Reconfirm ownership or written authorization before executing.")
            return
        if not self.confirm(
            self,
            "Approve AI-proposed step",
            f"{action.get('phase')} · {action.get('profile')}\n"
            f"Target: {action.get('target')}\nPurpose: {action.get('purpose')}\n\n"
            "Only the fixed reviewed profile will run. Scope is rechecked by the backend.",
        ):
            return
        self.api("POST", "/api/v42/agent/execute", {
            "plan_id": self.agent_plan_id,
            "action_id": action_id,
            "approval": approval,
            "authorization_confirmed": True,
        }, success=self._agent_step_finished,
           failure=lambda err: self.status.setText("AI step blocked: " + err),
           timeout=200.0)

    def _agent_step_finished(self, result: dict) -> None:
        action = result.get("action", {})
        action_id = str(action.get("action_id", ""))
        status = str(result.get("status", "unknown"))
        if action_id in self.agent_plan_actions:
            self.agent_plan_actions[action_id]["status"] = status
            label = self.agent_action.findData(action_id)
            if label >= 0:
                self.agent_action.setItemText(
                    label,
                    f"{self.agent_plan_actions[action_id].get('phase')} · "
                    f"{self.agent_plan_actions[action_id].get('profile')} · {status}",
                )
        self.output.setPlainText(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        remaining = int(result.get("remaining_steps", 0))
        self.status.setText(f"AI plan step: {status} · {remaining} step(s) awaiting approval.")
        if remaining == 0:
            self.agent_plan_id = ""
            self.authorization_ack.setChecked(False)
        self.refresh_engagement_data()

    def update_finding(self) -> None:
        finding_id = self.finding_id.text().strip()
        if not finding_id:
            self.status.setText("Enter the finding ID from the findings output first.")
            return
        updates = {
            "status": str(self.finding_status.currentData() or "needs_verification"),
            "tags": [item.strip() for item in self.finding_tags.text().split(",") if item.strip()],
        }
        cvss_text = self.finding_cvss.text().strip()
        if cvss_text:
            try:
                updates["cvss"] = float(cvss_text)
            except ValueError:
                self.status.setText("CVSS must be a number from 0.0 to 10.0.")
                return
        if not self.confirm(
            self,
            "Update finding review",
            "Update finding " + finding_id + " to " + updates["status"] + "?\n\n"
            "Only Confirmed or Resolved findings are included in standard reports.",
        ):
            return
        self.api("POST", "/api/v42/findings/update", {
            "finding_id": finding_id, "updates": updates,
        }, success=lambda result: (
            self.status.setText("Finding updated: " + str(result.get("finding", {}).get("status", ""))),
            self.refresh_engagement_data(),
        ), failure=lambda err: self.status.setText("Could not update finding: " + err))

    def request_finding_guidance(self) -> None:
        engagement_id = self._engagement_id()
        finding_id = self.finding_id.text().strip()
        if not engagement_id or not finding_id:
            self.status.setText("Select an engagement and enter a finding ID first.")
            return
        if not self.confirm(
            self,
            "Share finding with AI for review",
            "Send this finding's title, severity, description, evidence, recommendation, and linked asset metadata "
            "to your configured AI provider to draft review guidance?\n\n"
            "VibeSec redacts common secret patterns and treats all evidence as untrusted. "
            "No commands, scans, or network actions will run. Review the AI response before using it.",
        ):
            return
        self.status.setText("Requesting evidence-grounded AI review guidance...")
        self.api(
            "POST",
            "/api/v42/findings/ai-guidance",
            {
                "engagement_id": engagement_id,
                "finding_id": finding_id,
                "provider": "auto",
                "share_confirmed": True,
            },
            success=self._finding_guidance_received,
            failure=lambda err: self.status.setText("AI finding guidance failed: " + err),
            timeout=90.0,
        )

    def _finding_guidance_received(self, result: dict) -> None:
        self.output.setPlainText(
            "AI FINDING REVIEW GUIDANCE\n"
            + "Provider: " + str(result.get("provider", "configured provider")) + "\n"
            + "Human review required: " + str(result.get("requires_human_review", True)) + "\n"
            + "No execution performed: " + str(not result.get("execution_performed", False)) + "\n\n"
            + str(result.get("guidance", "No guidance returned."))
        )
        self.status.setText("AI guidance drafted. Validate each statement against the evidence before applying it.")

    def analyze_engagement(self) -> None:
        engagement_id = self._engagement_id()
        if not engagement_id:
            self.status.setText("Select an engagement first.")
            return
        include_nvd = self.include_nvd.isChecked()
        message = (
            "Build the local inventory, triage findings, deduplicate similar entries, and group related observations?"
            if not include_nvd else
            "Build the local inventory and send observed product/version strings to NVD for candidate CVE matching?"
        )
        if not self.confirm(self, "Two-phase analysis", message):
            return
        from urllib.parse import quote
        path = "/api/v42/analysis?engagement_id=" + quote(engagement_id, safe="") + "&include_nvd=" + ("1" if include_nvd else "0")
        self.api("GET", path, success=lambda result: self.output.setPlainText(json.dumps(result, ensure_ascii=False, indent=2, default=str)),
                 failure=lambda err: self.status.setText("Analysis failed: " + err), timeout=120.0)

    def generate_ai_summary(self) -> None:
        engagement_id = self._engagement_id()
        if not engagement_id:
            self.status.setText("Select an engagement first.")
            return
        if not self.confirm(self, "AI executive summary", "Send this engagement's assets and findings to the configured VibeSec AI provider? Review and edit the result before using it."):
            return
        self.api("POST", "/api/v42/analysis/ai-summary", {
            "engagement_id": engagement_id, "provider": "auto",
        }, success=lambda result: self._set_ai_summary(result),
           failure=lambda err: self.status.setText("AI summary failed: " + err), timeout=90.0)

    def _set_ai_summary(self, result: dict) -> None:
        self.executive_summary.setPlainText(str(result.get("summary", "")))
        self.status.setText("AI draft from " + str(result.get("provider", "configured provider")) + " · human review required.")

    def save_note(self) -> None:
        engagement_id = self._engagement_id()
        title = self.note_title.text().strip()
        body = self.note_body.text().strip()
        if not engagement_id or not title or not body:
            self.status.setText("Select an engagement and enter a note title and body.")
            return
        self.api("POST", "/api/v42/notes/add", {
            "engagement_id": engagement_id, "title": title, "body": body,
        }, success=lambda _result: (
            self.note_title.clear(), self.note_body.clear(),
            self.status.setText("Note saved."), self.refresh_engagement_data(),
        ), failure=lambda err: self.status.setText("Could not save note: " + err))

    def refresh_evidence(self, engagement_id: str | None = None) -> None:
        engagement_id = engagement_id or self._engagement_id()
        if not engagement_id or not hasattr(self, "evidence_attachments"):
            return
        from urllib.parse import quote
        self.api(
            "GET",
            "/api/v42/evidence?engagement_id=" + quote(engagement_id, safe=""),
            success=self._show_evidence,
            failure=lambda err: self.status.setText("Could not load evidence attachments: " + err),
        )

    def _show_evidence(self, result: dict) -> None:
        rows = result.get("attachments", [])
        self._evidence_rows = {
            str(row.get("id")): row for row in rows
            if isinstance(row, dict) and row.get("id")
        }
        selected = str(self.evidence_attachments.currentData() or "")
        self.evidence_attachments.clear()
        for attachment_id, row in self._evidence_rows.items():
            filename = str(row.get("filename") or "evidence")
            size = int(row.get("size_bytes") or 0)
            self.evidence_attachments.addItem(
                f"{filename} · {size:,} bytes · {row.get('created_at', '')}",
                attachment_id,
            )
        if selected:
            index = self.evidence_attachments.findData(selected)
            if index >= 0:
                self.evidence_attachments.setCurrentIndex(index)
        if not rows:
            self.status.setText("No evidence attachments in this engagement yet.")

    def attach_evidence(self) -> None:
        engagement_id = self._engagement_id()
        if not engagement_id:
            self.status.setText("Select an engagement before attaching evidence.")
            return
        path, _selected = QFileDialog.getOpenFileName(
            self,
            "Attach Evidence File",
            str(Path.home()),
            "Evidence files (*.png *.jpg *.jpeg *.webp *.txt *.log *.json *.csv *.pdf)",
        )
        if not path:
            return
        file_path = Path(path)
        try:
            raw = file_path.read_bytes()
        except OSError as exc:
            self.status.setText("Could not read evidence file: " + str(exc))
            return
        if not raw or len(raw) > 5 * 1024 * 1024:
            self.status.setText("Evidence files must be between 1 byte and 5 MB.")
            return
        if not self.confirm(
            self,
            "Attach evidence",
            f"Attach this file to the selected engagement?\n\n{file_path.name}\n{len(raw):,} bytes\n"
            f"Asset link: {self.evidence_asset.currentText()}\nFinding link: {self.evidence_finding.currentText()}\n\n"
            "The file will be stored locally. Do not attach passwords, API keys, session tokens, or unnecessary personal data.",
        ):
            return
        payload = {
            "engagement_id": engagement_id,
            "filename": file_path.name,
            "data_b64": self._base64.b64encode(raw).decode("ascii"),
            "asset_id": str(self.evidence_asset.currentData() or ""),
            "finding_id": str(self.evidence_finding.currentData() or ""),
            "description": "Evidence attached from VibeSec Engagement Studio.",
        }
        self.evidence_attach_button.setEnabled(False)
        self.api(
            "POST", "/api/v42/evidence/add", payload,
            success=lambda result: (
                self.evidence_attach_button.setEnabled(True),
                self.status.setText("Evidence attached · SHA-256 " + str(result.get("attachment", {}).get("sha256", ""))),
                self.refresh_evidence(engagement_id),
            ),
            failure=lambda err: (
                self.evidence_attach_button.setEnabled(True),
                self.status.setText("Could not attach evidence: " + err),
            ),
            timeout=45.0,
        )

    def download_evidence(self) -> None:
        attachment_id = str(self.evidence_attachments.currentData() or "")
        row = self._evidence_rows.get(attachment_id)
        engagement_id = self._engagement_id()
        if not attachment_id or not row or not engagement_id:
            self.status.setText("Select an evidence attachment first.")
            return
        filename = str(row.get("filename") or "evidence.bin")
        save_path, _selected = QFileDialog.getSaveFileName(
            self, "Save Evidence Attachment", str(Path.home() / filename), "All files (*)"
        )
        if not save_path:
            return
        from urllib.parse import quote
        api_path = (
            "/api/v42/evidence/download?engagement_id=" + quote(engagement_id, safe="")
            + "&id=" + quote(attachment_id, safe="")
        )
        worker = DownloadWorker(api_path)
        self._download_workers.add(worker)
        worker.succeeded.connect(lambda raw, target=save_path: self._evidence_downloaded(target, raw))
        worker.failed.connect(lambda err: self.status.setText("Evidence download failed: " + err))
        worker.finished.connect(lambda worker=worker: self._download_workers.discard(worker))
        self.status.setText("Downloading selected evidence attachment...")
        worker.start()

    def _evidence_downloaded(self, save_path: str, raw: bytes) -> None:
        try:
            target = Path(save_path)
            target.write_bytes(raw)
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
            self.status.setText(f"Evidence saved to {target} · {len(raw):,} bytes.")
        except OSError as exc:
            self.status.setText("Could not save downloaded evidence: " + str(exc))

    def delete_evidence(self) -> None:
        attachment_id = str(self.evidence_attachments.currentData() or "")
        row = self._evidence_rows.get(attachment_id)
        engagement_id = self._engagement_id()
        if not attachment_id or not row or not engagement_id:
            self.status.setText("Select an evidence attachment first.")
            return
        if not self.confirm(
            self,
            "Delete evidence attachment",
            "Permanently delete this local evidence file and its metadata?\n\n" + str(row.get("filename", "evidence")),
        ):
            return
        self.api(
            "POST", "/api/v42/evidence/delete",
            {"engagement_id": engagement_id, "attachment_id": attachment_id},
            success=lambda _result: (
                self.status.setText("Evidence attachment deleted."),
                self.refresh_evidence(engagement_id),
            ),
            failure=lambda err: self.status.setText("Could not delete evidence: " + err),
        )

    def _engagement_id(self) -> str:
        return str(self.engagement.currentData() or "")

    def refresh_engagements(self) -> None:
        self.api("GET", "/api/v42/engagements", success=self._show_engagements,
                 failure=lambda err: self.status.setText("Engagement service unavailable: " + err))

    def _show_engagements(self, result: dict) -> None:
        selected = self._engagement_id()
        self.engagement.clear()
        rows = result.get("engagements", [])
        for row in rows:
            self.engagement.addItem(
                str(row.get("name", "Engagement")) + ((" · " + str(row.get("client"))) if row.get("client") else ""),
                str(row.get("id", "")),
            )
        if selected:
            index = self.engagement.findData(selected)
            if index >= 0:
                self.engagement.setCurrentIndex(index)
        self.refresh_engagement_data()

    def create_engagement(self) -> None:
        name = self.engagement_name.text().strip()
        if not name:
            self.status.setText("Enter an engagement name.")
            return
        if not self.confirm(self, "Create engagement", "Create a new local VibeSec 4.2 engagement?\\n\\n" + name):
            return
        self.api("POST", "/api/v42/engagements/create", {
            "name": name, "client": self.engagement_client.text().strip(),
        }, success=lambda _result: (
            self.engagement_name.clear(), self.engagement_client.clear(),
            self.status.setText("Engagement created."), self.refresh_engagements(),
        ), failure=lambda err: self.status.setText("Could not create engagement: " + err))

    def refresh_engagement_data(self, *_args) -> None:
        engagement_id = self._engagement_id()
        if not engagement_id or not hasattr(self, "output"):
            return
        if getattr(self, "_evidence_option_engagement_id", "") != engagement_id:
            self.evidence_asset.clear()
            self.evidence_asset.addItem("Engagement-level · no asset link", "")
            self.evidence_finding.clear()
            self.evidence_finding.addItem("Engagement-level · no finding link", "")
            self._evidence_option_engagement_id = engagement_id
        from urllib.parse import quote
        encoded = quote(engagement_id, safe="")
        def assets_loaded(assets_result: dict) -> None:
            self._last_assets = assets_result.get("assets", [])
            self.refresh_evidence(engagement_id)
            self._refresh_findings_and_scans(engagement_id)
        self.api("GET", "/api/v42/assets?engagement_id=" + encoded, success=assets_loaded,
                 failure=lambda err: self.status.setText("Could not load assets: " + err))

    def _refresh_findings_and_scans(self, engagement_id: str) -> None:
        from urllib.parse import quote
        encoded = quote(engagement_id, safe="")
        self.api("GET", "/api/v42/findings?engagement_id=" + encoded,
                 success=self._findings_loaded,
                 failure=lambda err: self.status.setText("Could not load findings: " + err))
        self.api("GET", "/api/v42/scans?engagement_id=" + encoded,
                 success=lambda result: self._render_engagement_data(
                     getattr(self, "_last_findings", []), self._last_assets, result.get("scans", [])
                 ),
                 failure=lambda err: self.status.setText("Could not load scans: " + err))
        self._last_findings = []

    def _findings_loaded(self, result: dict) -> None:
        findings = result.get("findings", [])
        self._last_findings = findings if isinstance(findings, list) else []
        self._set_evidence_link_options(self._last_assets, self._last_findings)
        self._render_engagement_data(self._last_findings, self._last_assets, [])

    def _set_evidence_link_options(self, assets: list, findings: list) -> None:
        selected_asset = str(self.evidence_asset.currentData() or "")
        selected_finding = str(self.evidence_finding.currentData() or "")
        self.evidence_asset.clear()
        self.evidence_asset.addItem("Engagement-level · no asset link", "")
        for item in assets:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            label = str(item.get("label") or item.get("address") or "Asset")
            asset_type = str(item.get("asset_type") or "asset")
            self.evidence_asset.addItem(f"{label} · {asset_type}", str(item["id"]))
        self.evidence_finding.clear()
        self.evidence_finding.addItem("Engagement-level · no finding link", "")
        for item in findings:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            severity = str(item.get("severity") or "info").upper()
            title = str(item.get("title") or "Untitled finding")
            self.evidence_finding.addItem(f"[{severity}] {title}", str(item["id"]))
        if selected_asset:
            index = self.evidence_asset.findData(selected_asset)
            if index >= 0:
                self.evidence_asset.setCurrentIndex(index)
        if selected_finding:
            index = self.evidence_finding.findData(selected_finding)
            if index >= 0:
                self.evidence_finding.setCurrentIndex(index)

    def _render_engagement_data(self, findings: list, assets: list, scans: list) -> None:
        if findings:
            self._last_findings = findings
        rows = ["ASSETS"]
        rows.extend(
            f"{item.get('icon', '📄')} {item.get('label') or item.get('address')} · {item.get('asset_type')} · {item.get('address')} · ID {item.get('id')}"
            for item in assets
        )
        if not assets:
            rows.append("No assets recorded.")
        rows.extend(["", "FINDINGS"])
        rows.extend(
            f"[{str(item.get('severity', 'info')).upper()}] {item.get('title')} · {item.get('status')} · CVSS {item.get('cvss') or 'N/A'} · {item.get('cve_id') or 'No CVE'} · ID {item.get('id')}"
            for item in (findings or getattr(self, "_last_findings", []))
        )
        if not findings and not getattr(self, "_last_findings", []):
            rows.append("No findings recorded.")
        rows.extend(["", "SCAN HISTORY"])
        rows.extend(
            f"{item.get('tool')} / {item.get('profile')} · {item.get('status')} · {item.get('output_summary', '')}"
            for item in scans
        )
        if not scans:
            rows.append("No scans recorded.")
        self.output.setPlainText("\\n".join(rows))

    def add_asset(self) -> None:
        engagement_id = self._engagement_id()
        address = self.asset_address.text().strip()
        if not engagement_id:
            self.status.setText("Create or select an engagement first.")
            return
        if not address and self.asset_type.currentData() != "non_device":
            self.status.setText("Enter an asset address or identifier.")
            return
        self.api("POST", "/api/v42/assets/add", {
            "engagement_id": engagement_id, "address": address,
            "asset_type": str(self.asset_type.currentData()),
            "label": self.asset_label.text().strip(),
        }, success=lambda _result: (
            self.asset_address.clear(), self.asset_label.clear(),
            self.status.setText("Asset added."), self.refresh_engagement_data(),
        ), failure=lambda err: self.status.setText("Could not add asset: " + err))

    def run_profile(self) -> None:
        engagement_id = self._engagement_id()
        target = self.command_target.text().strip()
        if not engagement_id:
            self.status.setText("Select an engagement first.")
            return
        if not target:
            self.status.setText("Enter the exact authorized target.")
            return
        if not self.authorization_ack.isChecked():
            self.status.setText("Confirm ownership or written authorization before running an active profile.")
            return
        profile = str(self.command_profile.currentData() or "")
        label = self.command_profile.currentText()
        approval = str(self.command_approval.currentData() or "allow_once")
        message = (
            "VibeSec will run this reviewed profile:\\n\\n"
            + label + "\\nTarget: " + target + "\\n\\n"
            "The backend will re-check exact-origin scope. The command uses fixed arguments, "
            "a bounded timeout, and limited output. Continue?"
        )
        if not self.confirm(self, "Approve assessment command", message):
            return
        self.api("POST", "/api/v42/scans/run", {
            "engagement_id": engagement_id,
            "profile": profile,
            "target": target,
            "approval": approval,
            "authorization_confirmed": True,
        }, success=self._command_finished,
           failure=lambda err: self.status.setText("Command blocked or failed: " + err),
           timeout=200.0)

    def _command_finished(self, result: dict) -> None:
        self.authorization_ack.setChecked(False)
        self.status.setText("Assessment step: " + str(result.get("status", "unknown")))
        self.output.setPlainText(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        self.refresh_engagement_data()

    def save_finding(self) -> None:
        engagement_id = self._engagement_id()
        title = self.finding_title.text().strip()
        if not engagement_id or not title:
            self.status.setText("Select an engagement and enter a finding title.")
            return
        payload = {
            "engagement_id": engagement_id,
            "title": title,
            "severity": str(self.finding_severity.currentData() or "info"),
            "confidence": "needs verification",
            "status": "incomplete",
            "description": "Researcher-entered finding. Add evidence and verify impact before reporting.",
            "source": "VibeSec 4.2 Engagement Studio",
        }
        if not self.confirm(self, "Save finding", "Save this finding as incomplete and needing verification?\\n\\n" + title):
            return
        self.api("POST", "/api/v42/findings/add", {"finding": payload},
                 success=lambda _result: (self.finding_title.clear(), self.status.setText("Finding saved."), self.refresh_engagement_data()),
                 failure=lambda err: self.status.setText("Could not save finding: " + err))

    def lookup_nvd(self) -> None:
        query = self.cve_query.text().strip()
        if not query:
            self.status.setText("Enter a CVE identifier or product/version keyword.")
            return
        if not self.confirm(self, "NVD lookup", "Send this lookup to the NIST National Vulnerability Database?\\n\\n" + query):
            return
        if query.upper().startswith("CVE-"):
            self.api("POST", "/api/v42/nvd/lookup", {"cve_id": query},
                     success=lambda result: self.output.setPlainText(json.dumps(result, ensure_ascii=False, indent=2)),
                     failure=lambda err: self.status.setText("NVD lookup failed: " + err), timeout=25.0)
        else:
            self.api("POST", "/api/v42/nvd/search", {"keyword": query, "limit": 10},
                     success=lambda result: self.output.setPlainText(json.dumps(result, ensure_ascii=False, indent=2)),
                     failure=lambda err: self.status.setText("NVD search failed: " + err), timeout=25.0)

    def import_scan(self) -> None:
        engagement_id = self._engagement_id()
        if not engagement_id:
            self.status.setText("Select an engagement first.")
            return
        path, _selected = QFileDialog.getOpenFileName(
            self, "Import scan result", str(Path.home()),
            "Scan results (*.xml *.json *.csv);;All files (*)",
        )
        if not path:
            return
        file_path = Path(path)
        raw = file_path.read_text(encoding="utf-8", errors="replace")
        if len(raw.encode("utf-8")) > 800_000:
            self.status.setText("This scan import exceeds the current 800 KB desktop upload limit.")
            return
        suffix = file_path.suffix.lower()
        fmt = "nmap_xml" if suffix == ".xml" else ("json" if suffix == ".json" else ("csv" if suffix == ".csv" else ""))
        if not fmt:
            self.status.setText("Choose an Nmap XML, normalized JSON, or CSV scan file.")
            return
        if not self.confirm(self, "Import external scan", "Import these scan results into the selected VibeSec engagement?\\n\\n" + file_path.name):
            return
        self.api("POST", "/api/v42/scans/import", {
            "engagement_id": engagement_id, "format": fmt, "content": raw,
        }, success=lambda result: (self.status.setText(f"Imported {result.get('imported_assets', 0)} asset(s)."), self.refresh_engagement_data()),
           failure=lambda err: self.status.setText("Scan import failed: " + err), timeout=30.0)

    def export_project(self) -> None:
        engagement_id = self._engagement_id()
        if not engagement_id:
            self.status.setText("Select an engagement first.")
            return
        from PySide6.QtWidgets import QInputDialog
        passphrase, accepted = QInputDialog.getText(
            self, "Encrypt Project Bundle", "Create a passphrase (at least 12 characters):",
            QLineEdit.EchoMode.Password,
        )
        if not accepted:
            return
        if len(passphrase) < 12:
            self.status.setText("Use a passphrase with at least 12 characters.")
            return
        path, _selected = QFileDialog.getSaveFileName(
            self, "Save encrypted VibeSec project", str(Path.home() / "vibesec-project.v42"),
            "VibeSec encrypted project (*.v42)",
        )
        if not path:
            return
        self.api("POST", "/api/v42/project/export", {
            "engagement_id": engagement_id, "passphrase": passphrase,
        }, success=lambda result: self._write_project_export(path, result),
           failure=lambda err: self.status.setText("Project export failed: " + err), timeout=45.0)

    def _write_project_export(self, path: str, result: dict) -> None:
        try:
            Path(path).write_bytes(self._base64.b64decode(result.get("bundle_b64", ""), validate=True))
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            self.status.setText("Encrypted project saved: " + path)
        except (OSError, ValueError) as exc:
            self.status.setText("Could not write encrypted project: " + str(exc))

    def import_project(self) -> None:
        path, _selected = QFileDialog.getOpenFileName(
            self, "Open encrypted VibeSec project", str(Path.home()),
            "VibeSec encrypted project (*.v42);;All files (*)",
        )
        if not path:
            return
        try:
            raw = Path(path).read_bytes()
            if len(raw) > 10 * 1024 * 1024 + 4096:
                raise ValueError("Encrypted project exceeds the 10 MB limit.")
            encoded = self._base64.b64encode(raw).decode("ascii")
        except (OSError, ValueError) as exc:
            self.status.setText("Could not read project bundle: " + str(exc))
            return
        from PySide6.QtWidgets import QInputDialog
        passphrase, accepted = QInputDialog.getText(
            self, "Decrypt Project Bundle", "Enter the project passphrase:",
            QLineEdit.EchoMode.Password,
        )
        if not accepted:
            return
        if not self.confirm(self, "Import encrypted project", "Decrypt and add this engagement to VibeSec? Existing engagements will not be overwritten."):
            return
        self.api("POST", "/api/v42/project/import", {
            "bundle_b64": encoded, "passphrase": passphrase,
        }, success=lambda result: (self.status.setText("Project imported. Assets: " + str(result.get("assets_imported", 0)) + " · Findings: " + str(result.get("findings_imported", 0))), self.refresh_engagements()),
           failure=lambda err: self.status.setText("Project import failed: " + err), timeout=60.0)

    def export_report(self) -> None:
        engagement_id = self._engagement_id()
        if not engagement_id:
            self.status.setText("Select an engagement first.")
            return
        fmt = str(self.report_format.currentData() or "pdf")
        if not self.confirm(self, "Build guided report", "Generate a local " + fmt.upper() + " report for the selected engagement?"):
            return
        self.api("POST", "/api/v42/report/export", {
            "engagement_id": engagement_id,
            "format": fmt,
            "executive_summary": self.executive_summary.toPlainText(),
            "include_unverified": self.include_unverified.isChecked(),
            "sections": {
                "Methodology": self.methodology.toPlainText(),
                "Remediation Roadmap": self.roadmap.toPlainText(),
            },
        }, success=self._report_exported,
           failure=lambda err: self.status.setText("Report export failed: " + err), timeout=60.0)

    def _report_exported(self, result: dict) -> None:
        path = str(result.get("path", ""))
        self.status.setText("Report exported · " + str(result.get("count", 0)) + " finding(s) · " + path)
        if path and Path(path).is_file():
            self.output.setPlainText("Report saved to:\\n" + path)
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))
