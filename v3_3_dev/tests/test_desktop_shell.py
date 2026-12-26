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
        self.assertIn('self.browser_lab_page = self.workspace_pages["Built-in Browser"]', source)
        self.assertIn('"Real Chrome + Extension"', source)
        self.assertIn('DashboardCard("Real Google Chrome"', source)
        self.assertIn("self.nav.setCurrentRow(2)", source)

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
            "TerminalWorkspacePage", "SettingsPage",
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
        self.assertIn('self._get_json(APP_URL + "/api/extension/context")', source)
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


if __name__ == "__main__":
    unittest.main()
