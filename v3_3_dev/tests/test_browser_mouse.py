import time
import unittest
from unittest.mock import Mock

from vibesec_v33.browser import BrowserError, BrowserWorker


class BrowserMouseControlTests(unittest.TestCase):
    def make_worker(self):
        worker = BrowserWorker.__new__(BrowserWorker)
        worker._ensure = lambda: None
        worker.scope = Mock()
        worker.scope.require.return_value = "https://lab.example.test"
        worker._page = Mock()
        worker._page.url = "https://lab.example.test/dashboard"
        worker._page.evaluate.return_value = {"width": 1440, "height": 900}
        worker._emit = Mock()
        return worker

    def test_click_is_limited_to_current_scoped_viewport(self):
        worker = self.make_worker()
        result = worker._do_mouse("click", 140, 90, "")
        worker._page.mouse.click.assert_called_once_with(140.0, 90.0)
        self.assertEqual(result["status"], "ok")
        worker.scope.require.assert_called_once_with(worker._page.url)

    def test_coordinates_outside_viewport_are_rejected(self):
        worker = self.make_worker()
        with self.assertRaises(BrowserError):
            worker._do_mouse("click", 1440, 900, "")
        worker._page.mouse.click.assert_not_called()

    def test_mouse_actions_reject_boolean_coordinates(self):
        worker = self.make_worker()
        with self.assertRaises(BrowserError):
            worker._do_mouse("move", True, 20, "")

    def test_mouse_keyboard_actions_are_rate_limited(self):
        worker = self.make_worker()
        worker._last_mouse_action_at = time.monotonic()
        with self.assertRaises(BrowserError):
            worker._do_mouse("move", 10, 10, "")

    def test_scroll_has_a_small_bounded_delta(self):
        worker = self.make_worker()
        worker._do_mouse("scroll", None, None, "-400")
        worker._page.mouse.wheel.assert_called_once_with(0, -400)
        worker._last_mouse_action_at = 0.0
        with self.assertRaises(BrowserError):
            worker._do_mouse("scroll", None, None, "4000")

    def test_keyboard_typing_is_limited_and_not_logged(self):
        worker = self.make_worker()
        worker._do_mouse("type", None, None, "safe test text")
        worker._page.keyboard.type.assert_called_once_with("safe test text", delay=5)
        emitted = worker._emit.call_args.args
        self.assertNotIn("safe test text", str(emitted))

    def test_only_allowlisted_navigation_keys_are_permitted(self):
        worker = self.make_worker()
        worker._do_mouse("press", None, None, "Tab")
        worker._page.keyboard.press.assert_called_once_with("Tab")
        with self.assertRaises(BrowserError):
            worker._do_mouse("press", None, None, "Control+L")


if __name__ == "__main__":
    unittest.main()
