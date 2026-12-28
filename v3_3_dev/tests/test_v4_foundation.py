import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
V4 = ROOT / "desktop" / "v4"
sys.path.insert(0, str(V4))
from settings import SettingsStore, DEFAULTS

class VibeSecV4FoundationTests(unittest.TestCase):
    def test_launcher_compiles(self):
        source = (V4 / "launcher.py").read_text(encoding="utf-8")
        compile(source, str(V4 / "launcher.py"), "exec")

    def test_launcher_offers_app_and_browser_modes(self):
        source = (V4 / "launcher.py").read_text(encoding="utf-8")
        self.assertIn('mode_chosen.emit("app")', source)
        self.assertIn('mode_chosen.emit("browser")', source)
        self.assertIn("class StartupWindow", source)

    def test_browser_mode_starts_services_without_playwright_launch(self):
        source = (V4 / "launcher.py").read_text(encoding="utf-8")
        self.assertIn("self.main_window.supervisor.start()", source)
        self.assertIn("self.main_window.ai_supervisor.start()", source)
        self.assertIn("self.open_web()", source)
        self.assertNotIn('BROWSER.call("launch")', source)

    def test_settings_store_validates_and_keeps_only_preferences(self):
        with tempfile.TemporaryDirectory() as temp:
            store = SettingsStore(Path(temp) / "settings.json")
            values = store.update({"startup_mode":"browser","accent":"violet","provider_key":"must-not-be-stored","reduce_motion":True})
            self.assertEqual(values["startup_mode"], "browser")
            self.assertEqual(values["accent"], "violet")
            self.assertNotIn("provider_key", values)
            self.assertTrue(store.load()["reduce_motion"])

    def test_unhashable_preference_values_are_ignored(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "settings.json"
            path.write_text('{"accent": ["invalid"], "theme": "graphite"}', encoding="utf-8")
            store = SettingsStore(path)
            self.assertEqual(store.load()["theme"], "graphite")
            self.assertEqual(store.load()["accent"], "cyan")
            updated = store.update({"accent": {"invalid": "object"}})
            self.assertEqual(updated["accent"], "cyan")

    def test_tool_manager_uses_fixed_version_only_probes(self):
        source = (ROOT / "desktop" / "workspaces.py").read_text(encoding="utf-8")
        self.assertIn("class ToolsPlaybooksPage(WorkspacePage):", source)
        self.assertIn("class ToolInventoryWorker(QThread):", source)
        self.assertIn("shutil.which(executable)", source)
        self.assertIn("shell=False", source)
        self.assertIn("timeout=6", source)
        self.assertIn("Scan Installed Tools", source)

    def test_settings_defaults_are_safe(self):
        self.assertEqual(DEFAULTS["startup_mode"], "ask")
        self.assertTrue(DEFAULTS["auto_start_ai"])

    def test_native_desktop_contains_dedicated_chat_tab(self):
        source = (ROOT / "desktop" / "app.py").read_text(encoding="utf-8")
        self.assertIn('"Dashboard", "Chat", "Built-in Browser"', source)
        self.assertIn('("Chat", AIStudioPage)', source)

    def test_native_chat_uses_history_without_browser_context(self):
        source = (ROOT / "desktop" / "workspaces.py").read_text(encoding="utf-8")
        chat = source[source.index("class AIStudioPage"):source.index("class ChromeCompanionPage")]
        self.assertIn("self.history[-10:]", chat)
        self.assertIn('"context": ""', chat)
        self.assertIn("def new_chat", chat)
        self.assertIn("class AIStreamWorker(QThread):", source)
        self.assertIn('APP_URL + "/api/assistant/stream"', source)

    def test_web_studio_has_independent_chat_workspace(self):
        source = (ROOT / "vibesec_v33" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="chatWorkspace"', source)
        self.assertIn("function sendChatTabMessage(", source)
        self.assertIn('fetch("/api/assistant/stream"', source)
        self.assertIn("streamAssistant({", source)
        self.assertIn("function switchWorkspaceTab", source)
        self.assertIn('id="settingsWorkspace"', source)
        self.assertIn('id="toolboxWorkspace"', source)
        self.assertIn('id="navToolbox"', source)
        self.assertIn('["navToolbox","toolbox"]', source)
        self.assertIn("function copyToolInstallGuide()", source)
        self.assertIn('id="mainLayout" style="display:none"', source)
        self.assertNotIn("#mainLayout{display:none}", source)

    def test_live_ai_streaming_is_wired_across_localhost_hud_and_desktop(self):
        root = ROOT.parent
        backend = (root / "vibesec_studio_v3.py").read_text(encoding="utf-8")
        server = (ROOT / "vibesec_v33" / "server.py").read_text(encoding="utf-8")
        web = (ROOT / "vibesec_v33" / "static" / "index.html").read_text(encoding="utf-8")
        desktop = (ROOT / "desktop" / "workspaces.py").read_text(encoding="utf-8")
        legacy_ui = (root / "v3_ui.html").read_text(encoding="utf-8")
        self.assertIn('if path == "/chat/stream":', backend)
        self.assertIn("def iter_ai_events(", backend)
        self.assertIn(":streamGenerateContent", backend)
        self.assertIn('"stream": True', backend)
        self.assertIn('if path == "/api/assistant/stream":', server)
        self.assertIn("function streamAssistant(", web)
        self.assertIn('fetch("/api/assistant/stream"', web)
        self.assertIn("response.body.getReader()", web)
        self.assertIn("class AIStreamWorker(QThread):", desktop)
        self.assertIn("worker.chunk.connect(self._stream_chunk)", desktop)
        self.assertIn("fetch('/chat/stream'", legacy_ui)
        self.assertIn("vibesec-chat-stream-delta", legacy_ui)

    def test_web_chat_screen_vision_is_explicit_and_uses_authenticated_stream(self):
        source = (ROOT / "vibesec_v33" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="chatScreenButton"', source)
        self.assertIn('Share screen: OFF', source)
        self.assertIn("let chatScreenEnabled = false", source)
        self.assertIn("navigator.mediaDevices?.getDisplayMedia", source)
        self.assertIn("async function captureChatScreenImage()", source)
        self.assertIn("image_b64", source)
        self.assertIn('fetch("/api/assistant/stream"', source)
        self.assertIn("stopChatGeneration()", source)
        self.assertIn("regenerateChatTabReply()", source)
        self.assertIn("copyChatTabReply()", source)

    def test_native_desktop_screen_context_is_opt_in(self):
        source = (ROOT / "desktop" / "workspaces.py").read_text(encoding="utf-8")
        chat = source[source.index("class AIStudioPage"):source.index("class ChromeCompanionPage")]
        self.assertIn("self._screen_context_enabled = False", chat)
        self.assertIn('QPushButton("Screen context: OFF")', chat)
        self.assertIn("self.screen_context_button.setCheckable(True)", chat)
        self.assertIn("def _capture_primary_screen_b64()", chat)
        self.assertIn('"image_b64": image_b64', chat)
        self.assertIn("def copy_last_reply(self)", chat)
        self.assertIn("def regenerate_last_reply(self)", chat)

    def test_v4_mini_hud_streams_and_only_attaches_screen_when_enabled(self):
        source = (ROOT / "vibesec_v33" / "static" / "index.html").read_text(encoding="utf-8")
        hud = source[source.index("async function sendHudMessage("):source.index("async function toggleScreenShare()", source.index("async function sendHudMessage("))]
        self.assertIn('id="screenButton">Share screen: OFF', source)
        self.assertIn("let screenStream = null", source)
        self.assertIn("await captureHudScreenImage()", hud)
        self.assertIn("streamAssistant({", hud)
        self.assertIn("image_b64: attachedImage || \"\"", hud)
        self.assertIn("stopHudGeneration()", hud)
        self.assertIn("regenerateHudMessage()", hud)
        self.assertIn("copyHudReply()", hud)

    def test_legacy_screen_vision_requires_explicit_share_toggle(self):
        source = (ROOT.parent / "v3_ui.html").read_text(encoding="utf-8")
        self.assertIn('id="shareBtn" onclick="startScreen()">▣ Share screen: OFF', source)
        self.assertIn('id="screenAttachState">Screen context: OFF', source)
        self.assertNotIn('id="sendScreen"', source)
        self.assertIn("options.attachScreen===undefined?!!screenStream:!!options.attachScreen", source)
        self.assertIn("async function captureFrame()", source)

    def test_v4_chat_modes_choose_appropriate_ai_personas(self):
        source = (ROOT / "vibesec_v33" / "server.py").read_text(encoding="utf-8")
        self.assertIn('def _assistant_persona(mode: str)', source)
        self.assertIn('"code": "vibecoder"', source)
        self.assertIn('"chat": "fast"', source)
        self.assertIn('"findings": "bugbounty"', source)
        self.assertIn('"persona": _assistant_persona(mode)', source)

    def test_assistant_chat_modes_are_server_supported(self):
        source = (ROOT / "vibesec_v33" / "server.py").read_text(encoding="utf-8")
        self.assertIn('"chat": "You are VibeSec Chat', source)
        self.assertIn('"data": "You are a careful data analyst', source)

if __name__ == "__main__":
    unittest.main()
