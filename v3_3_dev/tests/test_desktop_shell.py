import ast
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DESKTOP_APP = ROOT / "desktop" / "app.py"
BROWSER = ROOT / "vibesec_v33" / "browser.py"
SERVER = ROOT / "vibesec_v33" / "server.py"
BROWSER_UI = ROOT / "vibesec_v33" / "static" / "index.html"
WORKSPACES = ROOT / "desktop" / "workspaces.py"


class DesktopShellStaticTests(unittest.TestCase):
    def test_desktop_entrypoint_compiles_without_importing_qt(self):
        source = DESKTOP_APP.read_text(encoding="utf-8")
        compile(source, str(DESKTOP_APP), "exec")

    def test_desktop_stop_uses_authenticated_graceful_shutdown(self):
        desktop = DESKTOP_APP.read_text(encoding="utf-8")
        server = SERVER.read_text(encoding="utf-8")
        self.assertIn('_post_json(APP_URL + "/api/shutdown", {})', desktop)
        self.assertIn('self.server.shutdown', server)
        self.assertIn('"/api/shutdown"', server)
        self.assertNotIn('self.process.terminate()', desktop)
        self.assertIn('waitForFinished(15000)', desktop)

    def test_backend_launch_uses_fixed_module_arguments(self):
        tree = ast.parse(DESKTOP_APP.read_text(encoding="utf-8"))
        source = ast.dump(tree)
        self.assertIn("vibesec_v33", source)
        self.assertIn("setArguments", source)
        self.assertNotIn("shell=True", source)

    def test_backend_is_configured_for_loopback(self):
        source = DESKTOP_APP.read_text(encoding="utf-8")
        self.assertIn('env.insert("VIBESEC_V33_HOST", "127.0.0.1")', source)
        self.assertIn('env.insert("VIBESEC_V33_PORT", "8890")', source)

    def test_desktop_manages_original_v32_ai_bridge(self):
        app = DESKTOP_APP.read_text(encoding="utf-8")
        self.assertIn("class AIServiceSupervisor(QObject):", app)
        self.assertIn('V32_SCRIPT = V32_ROOT / "vibesec_studio_v3.py"', app)
        self.assertIn('V32_UI = V32_ROOT / "v3_ui.html"', app)
        self.assertIn('V32_HEALTH_URL = "http://127.0.0.1:8888/api/health"', app)
        self.assertIn('env.insert("VIBESEC_HOST", "127.0.0.1")', app)
        self.assertIn('env.insert("VIBESEC_PORT", "8888")', app)
        self.assertIn('process.setArguments(["-u", str(V32_SCRIPT)])', app)
        self.assertIn('os.kill(pid, signal.SIGINT)', app)
        self.assertNotIn('env.insert("VIBESEC_HOME"', app)
        self.assertNotIn('env.insert("VIBESEC_WORKSPACE"', app)
        self.assertNotIn('env.insert("VIBESEC_AUTH_FILE"', app)

    def test_start_vibesec_button_starts_both_services(self):
        app = DESKTOP_APP.read_text(encoding="utf-8")
        self.assertIn("self.start_button.clicked.connect(self.start_all_services)", app)
        self.assertIn("self.supervisor.start()", app)
        self.assertIn("self.ai_supervisor.start()", app)
        self.assertIn("self.ai_supervisor.stop()", app)

    def test_ai_studio_has_manual_bridge_controls(self):
        source = WORKSPACES.read_text(encoding="utf-8")
        for value in (
            "Start v3.2 AI Bridge", "Restart AI Bridge", "Stop AI Bridge",
            "def set_bridge_controls", "def set_bridge_status",
        ):
            self.assertIn(value, source)

    def test_desktop_uses_correct_v32_health_endpoint(self):
        app = DESKTOP_APP.read_text(encoding="utf-8")
        self.assertIn('V32_HEALTH_URL = "http://127.0.0.1:8888/api/health"', app)
        self.assertIn("_request_json(V32_HEALTH_URL", app)
        self.assertNotIn('_request_json("http://127.0.0.1:8888/health")', app)

    def test_expected_client_disconnects_do_not_spam_broken_pipe_tracebacks(self):
        server = SERVER.read_text(encoding="utf-8")
        self.assertIn("def handle_error(self, request, client_address):", server)
        self.assertIn("isinstance(error, (BrokenPipeError, ConnectionResetError))", server)

    def test_desktop_health_check_uses_local_pairing_token(self):
        source = DESKTOP_APP.read_text(encoding="utf-8")
        self.assertIn('"X-VibeSec-Token"', source)
        self.assertIn('"local.token"', source)
        self.assertIn('_request_json(HEALTH_URL)', source)
        self.assertIn('last_error', source)

    def test_native_desktop_browser_lab_has_real_tab_controls(self):
        source = DESKTOP_APP.read_text(encoding="utf-8")
        self.assertIn("class BrowserLabPage(QWidget):", source)
        for endpoint in (
            "/api/browser/tabs",
            "/api/browser/tabs/new",
            "/api/browser/tabs/activate",
            "/api/browser/tabs/close",
            "/api/browser/navigate",
        ):
            self.assertIn(endpoint, source)
        for control in ("Launch Built-in Browser", "+ New Tab", "Refresh Tabs", "Close Tab", "Navigate"):
            self.assertIn(control, source)
        self.assertIn("self.browser_lab_page = None", source)
        self.assertIn("self.workspace_factories", source)
        self.assertIn("old_page = self.stack.widget(target_index)", source)
        self.assertIn("self.stack.removeWidget(old_page)", source)
        self.assertIn("self.stack.insertWidget(target_index, page)", source)
        self.assertNotIn("self.stack.replaceWidget(", source)
        self.assertIn('"Real Chrome + Extension"', source)
        self.assertIn('DashboardCard("Real Google Chrome"', source)
        self.assertIn("self.nav.setCurrentRow(2)", source)

    def test_lazy_workspace_swap_preserves_stack_position(self):
        class FakeStack:
            def __init__(self, widgets):
                self.widgets = list(widgets)
            def widget(self, index):
                return self.widgets[index] if 0 <= index < len(self.widgets) else None
            def removeWidget(self, widget):
                self.widgets.remove(widget)
            def insertWidget(self, index, widget):
                self.widgets.insert(index, widget)

        stack = FakeStack(["dashboard", "chat-placeholder", "browser-placeholder"])
        index = 1
        old_page = stack.widget(index)
        stack.removeWidget(old_page)
        stack.insertWidget(index, "chat-page")
        self.assertEqual(stack.widgets, ["dashboard", "chat-page", "browser-placeholder"])
        self.assertEqual(stack.widget(index), "chat-page")

    def test_workspace_pages_are_created_lazily(self):
        source = DESKTOP_APP.read_text(encoding="utf-8")
        self.assertIn("self.workspace_factories = dict(page_definitions)", source)
        self.assertIn("placeholder = QWidget()", source)
        self.assertIn("if name not in self.workspace_pages:", source)
        self.assertIn("page = page_class()", source)
        self.assertIn("old_page = self.stack.widget(target_index)", source)
        self.assertIn("self.stack.removeWidget(old_page)", source)
        self.assertIn("self.stack.insertWidget(target_index, page)", source)
        self.assertNotIn("self.stack.replaceWidget(", source)

    def test_desktop_workspace_module_compiles(self):
        source = WORKSPACES.read_text(encoding="utf-8")
        compile(source, str(WORKSPACES), "exec")

    def test_all_sidebar_pages_are_connected_to_native_workspaces(self):
        app = DESKTOP_APP.read_text(encoding="utf-8")
        workspaces = WORKSPACES.read_text(encoding="utf-8")
        expected = (
            "AIStudioPage", "BrowserLabPage", "ChromeCompanionPage",
            "JavaScriptLabPage", "AutomationCenterPage", "SecurityAnalyzerPage",
            "ProjectsPage", "FindingsPage", "ReportsPage",
            "TerminalWorkspacePage", "SettingsPage", "ToolsPlaybooksPage",
        )
        for page in expected:
            self.assertIn(page, app)
            self.assertIn(f"class {page}(", workspaces if page != "BrowserLabPage" else app)
        self.assertNotIn("This workspace is in the v3.4 integration queue", app)

    def test_workspace_module_uses_existing_backend_features(self):
        source = WORKSPACES.read_text(encoding="utf-8")
        for endpoint in (
            "/api/assistant", "/api/extension/context", "/api/extension/pairing",
            "/api/browser/js", "/api/extension/execute", "/api/workflow/run",
            "/api/browser/security", "/api/projects", "/api/scope/add",
            "/api/findings", "/api/report/export", "/api/health",
        ):
            self.assertIn(endpoint, source)
        self.assertIn("shell=False", source)
        self.assertIn("class ApiWorker(QThread):", source)

    def test_browser_lab_exposes_tab_management(self):
        browser = BROWSER.read_text(encoding="utf-8")
        server = SERVER.read_text(encoding="utf-8")
        ui = BROWSER_UI.read_text(encoding="utf-8")
        for method in ("_do_tabs", "_do_new_tab", "_do_switch_tab", "_do_close_tab"):
            self.assertIn(method, browser)
        for endpoint in ("/api/browser/tabs", "/api/browser/tabs/new", "/api/browser/tabs/activate", "/api/browser/tabs/close"):
            self.assertIn(endpoint, server)
            self.assertIn(endpoint, ui)

    def test_browser_control_actions_are_connected_end_to_end(self):
        browser = BROWSER.read_text(encoding="utf-8")
        server = SERVER.read_text(encoding="utf-8")
        app = DESKTOP_APP.read_text(encoding="utf-8")
        for action in ("back", "forward", "reload", "stop"):
            self.assertIn(f'action == "{action}"', browser)
            self.assertIn(f'"{action}"', app)
        self.assertIn('"/api/browser/control"', server)
        self.assertIn('"/api/browser/control"', app)
        self.assertIn("def inspect_active_page", app)
        self.assertIn("def capture_screenshot", app)
        self.assertIn("def review_security", app)

    def test_chrome_companion_management_is_present(self):
        workspaces = WORKSPACES.read_text(encoding="utf-8")
        server = SERVER.read_text(encoding="utf-8")
        for feature in (
            "def verify_package", "def open_extension_folder", "def copy_extension_path",
            "def open_chrome_extensions", "def copy_token", "def refresh_status",
            "def disconnect_tab", "service_worker.js", "sidepanel.html", "sidepanel.js",
        ):
            self.assertIn(feature, workspaces)
        self.assertIn('"/api/extension/detach"', server)
        self.assertIn("activeTab", workspaces)

    def test_dashboard_reports_each_browser_connection_separately(self):
        source = DESKTOP_APP.read_text(encoding="utf-8")
        self.assertIn('_request_json(APP_URL + "/api/extension/context"', source)
        self.assertIn('self.browser_card.update_value("Running"', source)
        self.assertIn('self.chrome_card.update_value("Attached"', source)
        self.assertIn('self.chrome_card.update_value("Not attached"', source)
        self.assertIn('health.get("browser")', source)

    def test_browser_targets_are_explicitly_separate(self):
        app = DESKTOP_APP.read_text(encoding="utf-8")
        browser_page_start = app.index("class BrowserLabPage(QWidget):")
        browser_page_end = app.index("class BackendSupervisor", browser_page_start)
        built_in = app[browser_page_start:browser_page_end]
        workspaces = WORKSPACES.read_text(encoding="utf-8")
        js_start = workspaces.index("class JavaScriptLabPage(WorkspacePage):")
        js_end = workspaces.index("class AutomationCenterPage", js_start)
        js_lab = workspaces[js_start:js_end]
        chrome_start = workspaces.index("class ChromeCompanionPage(WorkspacePage):")
        chrome_end = workspaces.index("class JavaScriptLabPage", chrome_start)
        companion = workspaces[chrome_start:chrome_end]
        extension_html = (ROOT / "extension" / "sidepanel.html").read_text(encoding="utf-8")
        manifest = json.loads((ROOT / "extension" / "manifest.json").read_text(encoding="utf-8"))
        self.assertIn('"Built-in Browser"', app)
        self.assertIn('"Real Chrome + Extension"', app)
        self.assertNotIn("/api/extension/", built_in)
        self.assertNotIn("/api/browser/", companion)
        self.assertIn('"/api/browser/js"', js_lab)
        self.assertIn('"/api/extension/execute"', js_lab)
        self.assertIn("normal Google Chrome", extension_html)
        self.assertIn("activeTab", manifest.get("permissions", []))
        self.assertNotIn("tabs", manifest.get("permissions", []))
        self.assertEqual(manifest.get("version"), "0.1.1")
        self.assertIn("actual Google Chrome", manifest.get("description", ""))

    def test_browser_tab_switch_brings_page_to_front(self):
        source = BROWSER.read_text(encoding="utf-8")
        self.assertIn("page.bring_to_front()", source)


    def test_v43_navigation_has_search_quick_switcher_shortcuts_and_collapsible_activity(self):
        source = DESKTOP_APP.read_text(encoding="utf-8")
        self.assertIn("class WorkspaceSwitcherDialog(QDialog):", source)
        self.assertIn('QShortcut(QKeySequence("Ctrl+K"), self)', source)
        self.assertIn('QKeySequence(f"Ctrl+{shortcut_number}")', source)
        self.assertIn("def filter_navigation(self, query: str)", source)
        self.assertIn("item.setHidden(not matches)", source)
        self.assertIn("def navigate_to_workspace(self, index: int)", source)
        self.assertIn("def toggle_activity_log(self)", source)
        self.assertIn("self.log.setVisible(False)", source)
        self.assertIn("VibeSec AI Studio 4.3 · NOVA", source)

    def test_browser_lab_requests_run_off_the_gui_thread_and_poll_only_when_visible(self):
        source = DESKTOP_APP.read_text(encoding="utf-8")
        page_start = source.index("class BrowserLabPage(QWidget):")
        page_end = source.index("class BackendSupervisor", page_start)
        browser_page = source[page_start:page_end]
        self.assertIn("class BrowserApiWorker(QThread):", source)
        self.assertIn("def _request_async(", browser_page)
        self.assertIn("self._pending_browser_requests", browser_page)
        self.assertNotIn("_request_json(", browser_page)
        self.assertNotIn("_post_json(", browser_page)
        self.assertIn("def showEvent(self, event)", browser_page)
        self.assertIn("self._refresh_timer.start()", browser_page)
        self.assertIn("def hideEvent(self, event)", browser_page)
        self.assertIn("self._refresh_timer.stop()", browser_page)
        self.assertIn("setInterval(6000)", browser_page)

    def test_desktop_health_polling_is_off_the_gui_thread(self):
        source = DESKTOP_APP.read_text(encoding="utf-8")
        self.assertIn("class DesktopHealthWorker(QThread):", source)
        self.assertIn("def _apply_health_snapshot(self, snapshot: dict)", source)
        start = source.index("    def refresh_health(self) -> None:")
        end = source.index("    def _release_health_worker", start)
        self.assertNotIn("_request_json(", source[start:end])

    def test_server_health_uses_cached_browser_snapshot(self):
        source = SERVER.read_text(encoding="utf-8")
        self.assertIn('"browser": BROWSER.snapshot()', source)

    def test_browser_lab_explains_exact_scope_resource_blocking(self):
        source = DESKTOP_APP.read_text(encoding="utf-8")
        self.assertIn("requests to other origins are blocked", source)
        self.assertIn("external CDNs may look incomplete", source)

if __name__ == "__main__":
    unittest.main()
