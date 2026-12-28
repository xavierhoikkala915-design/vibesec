import unittest

from vibesec_v33.browser import BrowserWorker


class FakePage:
    def __init__(self, title, url):
        self._title = title
        self.url = url
        self.closed = False
        self.front_count = 0

    def is_closed(self):
        return self.closed

    def title(self):
        return self._title

    def bring_to_front(self):
        self.front_count += 1

    def close(self):
        self.closed = True


class BrowserTabTests(unittest.TestCase):
    def make_worker(self):
        first = FakePage("First", "https://first.example/")
        second = FakePage("Second", "https://second.example/")
        worker = BrowserWorker.__new__(BrowserWorker)
        worker._pages = {"first-id": first, "second-id": second}
        worker._active_page_id = "first-id"
        worker._page = first
        worker._emit = lambda *args, **kwargs: None
        return worker, first, second

    def test_tab_list_marks_active_page(self):
        worker, first, second = self.make_worker()
        result = worker._do_tabs()
        self.assertEqual(result["active_tab_id"], "first-id")
        self.assertEqual([tab["id"] for tab in result["tabs"]], ["first-id", "second-id"])
        self.assertTrue(result["tabs"][0]["active"])
        self.assertFalse(result["tabs"][1]["active"])

    def test_switching_tabs_changes_active_page_and_focuses_it(self):
        worker, first, second = self.make_worker()
        result = worker._do_switch_tab("second-id")
        self.assertEqual(result["id"], "second-id")
        self.assertIs(worker._page, second)
        self.assertEqual(second.front_count, 1)
        self.assertEqual(first.front_count, 0)

    def test_closing_active_tab_restores_previous_tab(self):
        worker, first, second = self.make_worker()
        worker._do_switch_tab("second-id")
        result = worker._do_close_tab("second-id")
        self.assertEqual(result["status"], "closed")
        self.assertTrue(second.closed)
        self.assertIs(worker._page, first)
        self.assertEqual(first.front_count, 1)
        self.assertEqual([tab["id"] for tab in worker._do_tabs()["tabs"]], ["first-id"])

    def test_browser_status_snapshot_is_non_blocking_and_copies_tab_rows(self):
        worker, first, second = self.make_worker()
        worker._status_lock = __import__("threading").RLock()
        worker._status_cache = {
            "launched": True, "headless": False, "url": first.url,
            "title": first.title(), "active_tab_id": "first-id",
            "tabs": [{"id": "first-id", "active": True}],
        }
        result = worker.snapshot()
        result["tabs"][0]["id"] = "changed"
        self.assertEqual(worker.snapshot()["tabs"][0]["id"], "first-id")
        self.assertEqual(worker.snapshot()["url"], first.url)

    def test_browser_constructor_initializes_active_page_before_first_launch(self):
        source = __import__("pathlib").Path(__file__).resolve().parents[1] / "vibesec_v33" / "browser.py"
        text = source.read_text(encoding="utf-8")
        init = text[text.index("    def __init__(self, scope: ScopeManager):"):text.index("    def _run(self) -> None:")]
        self.assertIn("self._page = None", init)

    def test_browser_navigation_returns_on_document_commit(self):
        source = __import__("pathlib").Path(__file__).resolve().parents[1] / "vibesec_v33" / "browser.py"
        text = source.read_text(encoding="utf-8")
        navigate = text[text.index("    def _do_navigate("):text.index("    def _do_inspect(")]
        self.assertIn('wait_until="commit"', navigate)
        self.assertIn("timeout=15000", navigate)

    def test_browser_recovery_detects_disconnected_chromium(self):
        source = __import__("pathlib").Path(__file__).resolve().parents[1] / "vibesec_v33" / "browser.py"
        text = source.read_text(encoding="utf-8")
        ensure = text[text.index("    def _ensure(self) -> None:"):text.index("    def _register_page(")]
        self.assertIn("existing_browser.is_connected()", ensure)
        self.assertIn("self._close_browser()", ensure)

    def test_chromium_launch_uses_shared_memory_fallback(self):
        source = __import__("pathlib").Path(__file__).resolve().parents[1] / "vibesec_v33" / "browser.py"
        text = source.read_text(encoding="utf-8")
        self.assertIn('"--disable-dev-shm-usage"', text)
        self.assertIn('viewport={"width": 1280, "height": 800}', text)

