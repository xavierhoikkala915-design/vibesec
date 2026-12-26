from __future__ import annotations

import json
import queue
import threading
import time
import uuid
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from collections import deque
from concurrent.futures import Future
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import EVIDENCE_DIR, HEADLESS, MAX_EVENTS
from .scope import ScopeManager


class BrowserError(RuntimeError):
    pass


class BrowserWorker:
    """Owns Playwright on one dedicated thread; HTTP request threads never touch Playwright objects."""

    def __init__(self, scope: ScopeManager):
        self.scope = scope
        self._jobs: queue.Queue = queue.Queue()
        self._events = deque(maxlen=MAX_EVENTS)
        self._events_lock = threading.RLock()
        self._main_security_headers = {"url": "", "status": None, "headers": {}, "cookie_flags": []}
        self._ready = threading.Event()
        self._startup_error: str | None = None
        self._thread = threading.Thread(target=self._run, name="VibeSecPlaywright", daemon=True)
        self._thread.start()
        if not self._ready.wait(10):
            raise BrowserError("Browser worker did not start.")
        if self._startup_error:
            raise BrowserError(self._startup_error)

    def _run(self) -> None:
        self._ready.set()
        while True:
            future, name, args = self._jobs.get()
            if name == "__shutdown__":
                try:
                    self._close_browser()
                    playwright = getattr(self, "_playwright", None)
                    if playwright:
                        try:
                            playwright.stop()
                        except Exception:
                            pass
                        self._playwright = None
                    future.set_result({"status": "stopped"})
                except Exception as exc:
                    future.set_exception(exc)
                break
            try:
                method = getattr(self, "_do_" + name)
                future.set_result(method(*args))
            except Exception as exc:
                future.set_exception(exc)

    def call(self, name: str, *args, timeout: float = 45):
        if not self._thread.is_alive():
            raise BrowserError("Browser worker is not running.")
        future: Future = Future()
        self._jobs.put((future, name, args))
        try:
            return future.result(timeout=timeout)
        except TimeoutError as exc:
            raise BrowserError("Browser operation timed out.") from exc

    @staticmethod
    def safe_url(value: str) -> str:
        try:
            parts = urlsplit(str(value))
            if parts.scheme not in {"http", "https"} or not parts.hostname:
                return str(value)[:500]
            host = parts.hostname
            if parts.port:
                host += ":" + str(parts.port)
            query = []
            for key, item in parse_qsl(parts.query, keep_blank_values=True):
                if re.search(r"(token|secret|password|passwd|api[_-]?key|authorization|session|code|cookie|jwt|bearer|auth)", key, re.I):
                    item = "[redacted]"
                query.append((key, item))
            return urlunsplit((parts.scheme, host, parts.path, urlencode(query), ""))
        except Exception:
            return str(value)[:500]

    def _emit(self, kind: str, message: str, **details) -> None:
        message = re.sub(
            r"(?i)(api[_-]?key|access[_-]?token|refresh[_-]?token|token|authorization|password|passwd|secret|cookie|session|bearer)\s*[:=]\s*(?:bearer\s+)?[^\s,;]+",
            r"\1=[redacted]", str(message)
        )
        if "url" in details:
            details["url"] = self.safe_url(details["url"])
        row = {
            "id": uuid.uuid4().hex[:12],
            "time": datetime.now().astimezone().isoformat(timespec="seconds"),
            "type": str(kind)[:32],
            "message": str(message)[:700],
            "details": details,
        }
        with self._events_lock:
            self._events.appendleft(row)

    def _ensure(self) -> None:
        if getattr(self, "_page", None) is not None:
            try:
                if not self._page.is_closed():
                    return
            except Exception:
                pass
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise BrowserError("Playwright is not installed. Run bash setup.sh in v3_3_dev.") from exc
        if not getattr(self, "_playwright", None):
            self._playwright = sync_playwright().start()
        if not getattr(self, "_browser", None):
            self._browser = self._playwright.chromium.launch(headless=HEADLESS)
        self._context = self._browser.new_context(
            accept_downloads=False,
            ignore_https_errors=False,
            viewport={"width": 1440, "height": 900},
        )
        self._context.route("**/*", self._route_request)
        self._page = self._context.new_page()
        self._page.set_default_timeout(8000)
        self._page.on("console", self._on_console)
        self._page.on("pageerror", lambda error: self._emit("page_error", str(error)))
        self._page.on("request", self._on_request)
        self._page.on("response", self._on_response)
        self._page.on("requestfailed", self._on_request_failed)
        self._emit("browser", "Isolated Chromium session started.", headless=HEADLESS)

    def _route_request(self, route) -> None:
        url = route.request.url
        if url.startswith(("data:", "blob:", "about:")):
            route.continue_()
            return
        if self.scope.is_allowed(url):
            route.continue_()
            return
        self._emit("blocked", "Blocked a request to an origin outside the active scope.", url=url[:500])
        route.abort("blockedbyclient")

    def _on_console(self, message) -> None:
        self._emit("console", message.text, level=message.type)

    def _on_request(self, request) -> None:
        self._emit("request", request.method + " " + self.safe_url(request.url)[:400], resource_type=request.resource_type)

    def _on_response(self, response) -> None:
        self._emit("response", str(response.status) + " " + self.safe_url(response.url)[:400], status=response.status)
        try:
            if response.request.resource_type == "document":
                headers = response.headers
                names = (
                    "content-security-policy", "strict-transport-security",
                    "x-content-type-options", "x-frame-options",
                    "referrer-policy", "permissions-policy",
                    "access-control-allow-origin",
                )
                selected = {name: str(headers.get(name, ""))[:1200] for name in names if headers.get(name)}
                cookie = str(headers.get("set-cookie", ""))
                flags = []
                for flag in ("secure", "httponly", "samesite"):
                    if flag in cookie.lower():
                        flags.append(flag)
                self._main_security_headers = {
                    "url": self.safe_url(response.url),
                    "status": response.status,
                    "headers": selected,
                    "cookie_flags": flags,
                }
        except Exception:
            pass

    def _on_request_failed(self, request) -> None:
        self._emit("request_failed", request.method + " " + self.safe_url(request.url)[:350], failure=request.failure)

    def _do_launch(self) -> dict:
        self._ensure()
        return self._status()

    def _status(self) -> dict:
        page = getattr(self, "_page", None)
        open_page = False
        current_url = ""
        title = ""
        if page is not None:
            try:
                open_page = not page.is_closed()
                if open_page:
                    current_url = self.safe_url(page.url)
                    title = page.title()
            except Exception:
                open_page = False
        return {
            "launched": bool(open_page),
            "headless": HEADLESS,
            "url": current_url,
            "title": title,
        }

    def _do_status(self) -> dict:
        return self._status()

    def _do_navigate(self, url: str) -> dict:
        self.scope.require(url)
        self._ensure()
        self._main_security_headers = {"url": url, "status": None, "headers": {}, "cookie_flags": []}
        response = self._page.goto(url, wait_until="domcontentloaded", timeout=30000)
        self._emit("navigation", "Opened an approved in-scope URL.", url=self._page.url)
        return {
            "url": self.safe_url(self._page.url),
            "title": self._page.title(),
            "status": response.status if response else None,
        }

    def _do_inspect(self) -> dict:
        self._ensure()
        self.scope.require(self._page.url)
        data = self._page.evaluate("""() => {
          const safePath = (raw) => { try { const u = new URL(raw, location.href); return u.origin === location.origin ? u.pathname : '[external origin]'; } catch (_) { return '[invalid]'; } };
          return {
            title: document.title,
            url: location.href,
            headings: Array.from(document.querySelectorAll('h1,h2,h3')).slice(0, 30).map(x => (x.innerText || '').trim().slice(0, 180)),
            links: document.querySelectorAll('a[href]').length,
            forms: Array.from(document.forms).slice(0, 20).map(f => ({
              method: (f.method || 'get').toUpperCase(),
              action: safePath(f.action),
              fields: Array.from(f.querySelectorAll('input,textarea,select,button')).slice(0, 30).map(el => ({
                tag: el.tagName.toLowerCase(),
                type: (el.type || '').slice(0, 40),
                name: (el.name || '').slice(0, 100),
                id: (el.id || '').slice(0, 100),
                required: Boolean(el.required)
              }))
            })),
            scripts: Array.from(document.scripts).slice(0, 30).map(s => safePath(s.src || location.href)),
            images: document.images.length,
            inputs: document.querySelectorAll('input,textarea,select').length
          };
        }""")
        data["url"] = self.safe_url(data.get("url", ""))
        self._emit("inspection", "Captured a page structure summary.", title=data.get("title", ""), forms=len(data.get("forms", [])))
        return data

    def _do_action(self, action: str, selector: str, value: str = "") -> dict:
        self._ensure()
        self.scope.require(self._page.url)
        if not isinstance(selector, str) or not selector.strip() or len(selector) > 500:
            raise BrowserError("Enter a selector (maximum 500 characters).")
        locator = self._page.locator(selector).first
        if action == "click":
            locator.click(timeout=8000)
            self._emit("action", "Clicked the approved selector.", selector=selector[:200])
        elif action == "fill":
            if len(value) > 2000:
                raise BrowserError("Text input is limited to 2,000 characters.")
            locator.fill(value, timeout=8000)
            self._emit("action", "Filled the approved selector. Input value was not logged.", selector=selector[:200])
        else:
            raise BrowserError("Supported browser actions are click and fill.")
        return {"status": "ok", "url": self.safe_url(self._page.url)}

    def _do_js(self, source: str) -> dict:
        self._ensure()
        self.scope.require(self._page.url)
        if not isinstance(source, str) or not source.strip() or len(source) > 24000:
            raise BrowserError("JavaScript must be 1–24,000 characters.")
        result = self._page.evaluate(source)
        self._emit("javascript", "Ran a user-approved JavaScript inspection/test in the scoped page.", characters=len(source))
        try:
            normalized = json.loads(json.dumps(result, ensure_ascii=False, default=str))
        except (TypeError, ValueError):
            normalized = str(result)[:8000]
        return {"result": normalized}

    def _do_screenshot(self) -> dict:
        self._ensure()
        self.scope.require(self._page.url)
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        path = EVIDENCE_DIR / ("browser-" + stamp + "-" + uuid.uuid4().hex[:6] + ".png")
        self._page.screenshot(path=str(path), full_page=True, animations="disabled")
        self._emit("screenshot", "Saved a browser screenshot to the local evidence folder.", path=str(path))
        return {"path": str(path), "url": self.safe_url(self._page.url)}

    def _do_storage(self) -> dict:
        self._ensure()
        self.scope.require(self._page.url)
        page_storage = self._page.evaluate("""() => ({
          localStorageKeys: Object.keys(localStorage).slice(0, 100),
          sessionStorageKeys: Object.keys(sessionStorage).slice(0, 100)
        })""")
        cookies = self._context.cookies()
        safe_cookies = [{
            "name": str(item.get("name", ""))[:120],
            "domain": str(item.get("domain", ""))[:200],
            "path": str(item.get("path", ""))[:200],
            "secure": bool(item.get("secure")),
            "httpOnly": bool(item.get("httpOnly")),
            "sameSite": str(item.get("sameSite", "")),
        } for item in cookies[:100]]
        self._emit("storage_inspection", "Inspected browser storage key names and cookie attributes; values were not collected.")
        return {"storage": page_storage, "cookies": safe_cookies}

    def _do_security(self) -> dict:
        self._ensure()
        self.scope.require(self._page.url)
        from .security import analyze_response_headers
        result = analyze_response_headers(self._main_security_headers)
        self._emit("security_review", "Completed a passive security-header review. Results require human verification.")
        return result

    def _do_events(self, limit: int = 100) -> list[dict]:
        with self._events_lock:
            return list(self._events)[:max(1, min(int(limit), MAX_EVENTS))]

    def _do_stop(self) -> dict:
        self._close_browser()
        self._emit("browser", "Browser session stopped.")
        return {"status": "stopped"}

    def _close_browser(self) -> None:
        context = getattr(self, "_context", None)
        browser = getattr(self, "_browser", None)
        if context:
            try:
                context.close()
            except Exception:
                pass
        if browser:
            try:
                browser.close()
            except Exception:
                pass
        self._context = None
        self._browser = None
        self._page = None

    def shutdown(self) -> None:
        if self._thread.is_alive():
            future: Future = Future()
            self._jobs.put((future, "__shutdown__", ()))
            try:
                future.result(timeout=8)
            except Exception:
                pass
            self._thread.join(timeout=3)
