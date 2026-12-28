"""Bounded concurrency for VibeSec's AI backend requests.

Adapted from the LLMSemaphore implementation in LLMtary:
https://github.com/chetstriker/LLMtary

Copyright (c) 2026 sooryathejas. Licensed under the MIT License.
See third_party/licenses/LLMtary-MIT.txt and THIRD_PARTY_NOTICES.md.
"""

from __future__ import annotations

import threading
from typing import Callable, TypeVar

T = TypeVar("T")


class LLMRequestLimiter:
    """A thread-safe semaphore that caps concurrent AI requests.

    Waiting callers queue inside the standard-library semaphore. The context
    manager always releases a slot, including when the request raises.
    """

    def __init__(self, max_concurrent: int = 10):
        limit = int(max_concurrent)
        if limit < 1:
            raise ValueError("max_concurrent must be at least 1")
        self.max_concurrent = limit
        self._semaphore = threading.BoundedSemaphore(limit)

    def acquire(self, timeout: float | None = None) -> bool:
        return self._semaphore.acquire(timeout=timeout)

    def release(self) -> None:
        self._semaphore.release()

    def __enter__(self) -> "LLMRequestLimiter":
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        self.release()
        return False

    def run(self, fn: Callable[[], T]) -> T:
        with self:
            return fn()
