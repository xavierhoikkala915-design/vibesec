import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vibesec_v33.browser import BrowserWorker
from vibesec_v33.scope import ScopeManager
from vibesec_v33.store import Store
from vibesec_v33 import reports


class BrowserSanitizationTests(unittest.TestCase):
    def test_sensitive_query_values_are_redacted(self):
        value = BrowserWorker.safe_url(
            "https://lab.example.test/reset?token=very-secret&next=%2Fdashboard&api_key=private"
        )
        self.assertIn("token=%5Bredacted%5D", value)
        self.assertIn("api_key=%5Bredacted%5D", value)
        self.assertIn("next=%2Fdashboard", value)
        self.assertNotIn("very-secret", value)
        self.assertNotIn("private", value)

    def test_event_message_redacts_common_secret_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = ScopeManager(Path(tmp) / "scope.json")
            worker = BrowserWorker(scope)
            try:
                worker._emit("test", "api_key=abc123 password:letmein")
                event = worker.call("events", 1)[0]
                self.assertIn("api_key=[redacted]", event["message"])
                self.assertIn("password=[redacted]", event["message"])
                self.assertNotIn("abc123", event["message"])
                self.assertNotIn("letmein", event["message"])
            finally:
                worker.shutdown()


class StoreAndReportTests(unittest.TestCase):
    def test_projects_findings_and_report_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "v33-test.db"
            output = Path(tmp) / "evidence"
            with patch("vibesec_v33.store.DB_PATH", db):
                store = Store()
                project = store.add_project("Local demo", "http://127.0.0.1:8765")
                finding = store.add_finding({
                    "project_id": project["id"],
                    "title": "Demo observation",
                    "severity": "info",
                    "confidence": "needs verification",
                    "status": "needs verification",
                    "url": "http://127.0.0.1:8765/",
                    "description": "A test note.",
                    "evidence": {"observed": True},
                    "recommendation": "Review in context.",
                })
                self.assertEqual(store.findings()[0]["id"], finding["id"])
                snippet = store.add_snippet("DOM summary", "document.title", "Read the current page title.")
                self.assertEqual(store.snippets()[0]["id"], snippet["id"])
                self.assertTrue(store.delete_snippet(snippet["id"]))
                with patch.object(reports, "EVIDENCE_DIR", output):
                    report = reports.export_findings(store.findings(), "markdown")
                    self.assertTrue(Path(report["path"]).is_file())
                    self.assertEqual(report["count"], 1)
                    html_report = reports.export_findings([{
                        **store.findings()[0],
                        "title": "<script>alert(1)</script>"
                    }], "html")
                    html_text = Path(html_report["path"]).read_text(encoding="utf-8")
                    self.assertIn("&lt;script&gt;", html_text)
                    self.assertNotIn("<script>alert(1)</script>", html_text)


if __name__ == "__main__":
    unittest.main()
