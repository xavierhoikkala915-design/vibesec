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

