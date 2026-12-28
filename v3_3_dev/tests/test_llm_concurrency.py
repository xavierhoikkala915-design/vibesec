from __future__ import annotations

import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vibesec_v33.v42.llm_concurrency import LLMRequestLimiter


class LLMRequestLimiterTests(unittest.TestCase):
    def test_rejects_non_positive_limit(self):
        with self.assertRaises(ValueError):
            LLMRequestLimiter(0)

    def test_context_releases_slot_after_exception(self):
        limiter = LLMRequestLimiter(1)
        with self.assertRaises(RuntimeError):
            with limiter:
                raise RuntimeError("expected")
        self.assertTrue(limiter.acquire(timeout=0.1))
        limiter.release()

    def test_run_returns_result(self):
        limiter = LLMRequestLimiter(2)
        self.assertEqual(limiter.run(lambda: 42), 42)

    def test_caps_concurrent_calls(self):
        limiter = LLMRequestLimiter(2)
        active = 0
        peak = 0
        lock = threading.Lock()

        def worker():
            nonlocal active, peak
            with limiter:
                with lock:
                    active += 1
                    peak = max(peak, active)
                time.sleep(0.03)
                with lock:
                    active -= 1

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertLessEqual(peak, 2)
        self.assertEqual(peak, 2)


if __name__ == "__main__":
    unittest.main()
