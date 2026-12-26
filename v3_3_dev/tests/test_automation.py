import tempfile
import unittest
from pathlib import Path

from vibesec_v33.automation import WorkflowError, validate_workflow
from vibesec_v33.scope import ScopeManager


class WorkflowValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.scope = ScopeManager(Path(self.tmp.name) / "scope.json")
        self.scope.add("https://lab.example.test", authorized=True)

    def tearDown(self):
        self.tmp.cleanup()

    def test_keeps_full_navigation_url(self):
        steps = validate_workflow([
            {"type": "navigate", "url": "https://lab.example.test/login?next=%2Fhome"},
            {"type": "inspect"},
        ], self.scope)
        self.assertEqual(steps[0]["url"], "https://lab.example.test/login?next=%2Fhome")

    def test_rejects_out_of_scope_navigation(self):
        with self.assertRaises(Exception):
            validate_workflow([{"type": "navigate", "url": "https://other.example.test"}], self.scope)

    def test_rejects_arbitrary_script_step(self):
        with self.assertRaises(WorkflowError):
            validate_workflow([{"type": "javascript", "source": "alert(1)"}], self.scope)

    def test_limits_workflow_steps(self):
        steps = [{"type": "inspect"} for _ in range(26)]
        with self.assertRaises(WorkflowError):
            validate_workflow(steps, self.scope)

    def test_validates_wait_range(self):
        with self.assertRaises(WorkflowError):
            validate_workflow([{"type": "wait", "milliseconds": 100000}], self.scope)


if __name__ == "__main__":
    unittest.main()
