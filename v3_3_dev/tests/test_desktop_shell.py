import ast
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DESKTOP_APP = ROOT / "desktop" / "app.py"


class DesktopShellStaticTests(unittest.TestCase):
    def test_desktop_entrypoint_compiles_without_importing_qt(self):
        source = DESKTOP_APP.read_text(encoding="utf-8")
        compile(source, str(DESKTOP_APP), "exec")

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


if __name__ == "__main__":
    unittest.main()
