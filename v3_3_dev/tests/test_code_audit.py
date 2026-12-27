import tempfile
import unittest
from pathlib import Path

from vibesec_v33.code_audit import scan_directory


class LocalCodeAuditTests(unittest.TestCase):
    def test_python_shell_and_pickle_patterns_are_reported(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "unsafe.py").write_text(
                "import subprocess\nimport pickle\n"
                "subprocess.run(user_command, shell=True)\n"
                "pickle.loads(blob)\n",
                encoding="utf-8",
            )
            result = scan_directory(root)
            rules = {row["rule_id"] for row in result["findings"]}
            self.assertIn("python.subprocess_shell_true", rules)
            self.assertIn("python.unsafe_deserialization", rules)
            self.assertFalse(result["network_accessed"])
            self.assertEqual(result["files_modified"], 0)

    def test_javascript_dom_sink_is_reported(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "app.js").write_text(
                "element.innerHTML = userContent;\n"
                "eval(query);\n",
                encoding="utf-8",
            )
            result = scan_directory(root)
            rules = {row["rule_id"] for row in result["findings"]}
            self.assertIn("javascript.dom_html_sink", rules)
            self.assertIn("javascript.eval", rules)

    def test_secret_like_literals_are_redacted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            real_looking_value = "real-looking-credential-value-12345"
            (root / "settings.py").write_text(
                f'api_key = "{real_looking_value}"\n',
                encoding="utf-8",
            )
            result = scan_directory(root)
            finding = next(row for row in result["findings"] if row["rule_id"] == "secrets.hardcoded_assignment")
            self.assertTrue(finding["evidence"]["literal_redacted"])
            self.assertEqual(finding["source_excerpt"], None)
            self.assertNotIn(real_looking_value, str(result))

    def test_skips_dependency_and_git_directories(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "node_modules").mkdir()
            (root / "node_modules" / "vendor.js").write_text("eval(value);", encoding="utf-8")
            (root / ".venv").mkdir()
            (root / ".venv" / "vendor.py").write_text("eval(value)", encoding="utf-8")
            (root / "app.py").write_text("print('safe')", encoding="utf-8")
            result = scan_directory(root)
            self.assertEqual(result["files_scanned"], 1)
            self.assertEqual(result["findings"], [])

    def test_rejects_missing_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(ValueError):
                scan_directory(Path(temporary) / "missing")


if __name__ == "__main__":
    unittest.main()
