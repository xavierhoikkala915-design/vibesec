from __future__ import annotations

import threading
import time
from typing import Any

from .config import MAX_WORKFLOW_SECONDS, MAX_WORKFLOW_STEPS
from .scope import ScopeManager


class WorkflowError(ValueError):
    pass


ALLOWED_STEP_TYPES = {"navigate", "click", "fill", "wait", "inspect", "screenshot"}


def validate_workflow(steps: Any, scope: ScopeManager) -> list[dict]:
    if not isinstance(steps, list) or not steps:
        raise WorkflowError("A workflow must contain at least one step.")
    if len(steps) > MAX_WORKFLOW_STEPS:
        raise WorkflowError(f"A workflow is limited to {MAX_WORKFLOW_STEPS} steps.")
    checked = []
    for index, raw in enumerate(steps, 1):
        if not isinstance(raw, dict):
            raise WorkflowError(f"Step {index} must be an object.")
        kind = str(raw.get("type", "")).strip().lower()
        if kind not in ALLOWED_STEP_TYPES:
            raise WorkflowError(f"Step {index} has unsupported type: {kind or '(empty)'}.")
        step = {"type": kind}
        if kind == "navigate":
            raw_url = str(raw.get("url", "")).strip()
            scope.require(raw_url)
            step["url"] = raw_url
        elif kind in {"click", "fill"}:
            selector = str(raw.get("selector", "")).strip()
            if not selector or len(selector) > 500:
                raise WorkflowError(f"Step {index} needs a selector of at most 500 characters.")
            step["selector"] = selector
            if kind == "fill":
                value = str(raw.get("value", ""))
                if len(value) > 2000:
                    raise WorkflowError(f"Step {index} text is limited to 2,000 characters.")
                step["value"] = value
        elif kind == "wait":
            ms = int(raw.get("milliseconds", 500))
            if ms < 100 or ms > 10000:
                raise WorkflowError(f"Step {index} wait must be between 100 and 10,000 milliseconds.")
            step["milliseconds"] = ms
        checked.append(step)
    return checked


class WorkflowRunner:
    def __init__(self, browser, scope: ScopeManager, emit):
        self.browser = browser
        self.scope = scope
        self.emit = emit
        self._stop = threading.Event()
        self._pause = threading.Event()
        self._pause.set()
        self._lock = threading.Lock()
        self._running = False

    def pause(self) -> None:
        with self._lock:
            if self._running:
                self._pause.clear()
                self.emit("workflow", "Workflow paused at the next safe step boundary.")

    def resume(self) -> None:
        self._pause.set()
        self.emit("workflow", "Workflow resumed.")

    def stop(self) -> None:
        self._stop.set()
        self._pause.set()
        self.emit("workflow", "Stop requested. The current browser operation will finish or time out before the workflow stops.")

    def run(self, steps: Any, approved: bool) -> dict:
        if approved is not True:
            raise WorkflowError("Confirm that you reviewed and approve this workflow before running it.")
        checked = validate_workflow(steps, self.scope)
        with self._lock:
            if self._running:
                raise WorkflowError("A workflow is already running.")
            self._running = True
            self._stop.clear()
            self._pause.set()
        results = []
        started = time.time()
        try:
            for index, step in enumerate(checked, 1):
                if time.time() - started > MAX_WORKFLOW_SECONDS:
                    self.emit("workflow", "Workflow reached the 5-minute runtime limit.")
                    self._stop.set()
                    break
                while not self._pause.wait(0.1):
                    if self._stop.is_set():
                        break
                if self._stop.is_set():
                    break
                kind = step["type"]
                self.emit("workflow_step", "Step " + str(index) + "/" + str(len(checked)) + ": " + kind, step=index)
                if kind == "navigate":
                    result = self.browser.call("navigate", step["url"])
                elif kind in {"click", "fill"}:
                    result = self.browser.call("action", kind, step["selector"], step.get("value", ""))
                elif kind == "wait":
                    interrupted = self._stop.wait(step["milliseconds"] / 1000)
                    if interrupted:
                        break
                    result = {"waited_ms": step["milliseconds"]}
                elif kind == "inspect":
                    result = self.browser.call("inspect")
                else:
                    result = self.browser.call("screenshot")
                results.append({"step": index, "type": kind, "result": result})
                self.emit("workflow_step", "Completed step " + str(index) + ": " + kind, step=index)
            stopped = self._stop.is_set()
            self.emit("workflow", "Workflow stopped." if stopped else "Workflow completed.", completed=len(results), total=len(checked))
            return {
                "status": "stopped" if stopped else "completed",
                "completed_steps": len(results),
                "total_steps": len(checked),
                "duration_seconds": round(time.time() - started, 2),
                "results": results,
            }
        finally:
            with self._lock:
                self._running = False
