import tempfile
import unittest
from pathlib import Path

from vibesec_v33.scope import ScopeError, ScopeManager, normalize_origin


class ScopeTests(unittest.TestCase):
    def test_normalizes_origin_and_ignores_page_path(self):
        self.assertEqual(normalize_origin("HTTPS://Example.COM/path?q=1"), "https://example.com")

    def test_keeps_non_default_port(self):
        self.assertEqual(normalize_origin("http://127.0.0.1:8080/lab"), "http://127.0.0.1:8080")

    def test_rejects_credentials(self):
        with self.assertRaises(ScopeError):
            normalize_origin("https://user:pass@example.com")

    def test_requires_explicit_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager = ScopeManager(Path(tmp) / "scope.json")
            with self.assertRaises(ScopeError):
                manager.add("https://example.test", authorized=False)

    def test_scope_is_exact_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager = ScopeManager(Path(tmp) / "scope.json")
            manager.add("https://example.test", authorized=True)
            self.assertTrue(manager.is_allowed("https://example.test/account?id=5"))
            self.assertFalse(manager.is_allowed("https://sub.example.test"))
            self.assertFalse(manager.is_allowed("http://example.test"))
            self.assertFalse(manager.is_allowed("https://example.test:8443"))

    def test_malformed_scope_root_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.json"
            path.write_text("[]", encoding="utf-8")
            manager = ScopeManager(path)
            self.assertEqual(manager.list(), [])
            self.assertFalse(manager.is_allowed("https://example.test"))

    def test_scope_persists(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.json"
            first = ScopeManager(path)
            first.add("https://example.test", "test lab", authorized=True)
            second = ScopeManager(path)
            self.assertEqual(second.list()[0]["origin"], "https://example.test")


if __name__ == "__main__":
    unittest.main()
