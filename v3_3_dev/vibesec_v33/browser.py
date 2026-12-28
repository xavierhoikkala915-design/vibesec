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
        self._pages: dict[str, Any] = {}
        self._active_page_id: str | None = None
        self._page = None
        self._status_lock = threading.RLock()
        self._status_cache = {"launched": False, "headless": HEADLESS, "url": "", "title": "", "active_tab_id": None, "tabs": []}
        self._main_security_headers = {"url": "", "status": None, "headers": {}, "cookie_flags": []}
        self._last_mouse_action_at = 0.0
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
            if future.cancelled():
                continue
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
            # Remove timed-out work if it has not started; running Playwright calls
            # remain owned by the dedicated worker until their own timeout.
            future.cancel()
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

    def snapshot(self) -> dict:
        """Return the latest known browser state without waiting on Playwright."""
        lock = getattr(self, "_status_lock", None)
        cache = getattr(self, "_status_cache", None)
        if lock is None or not isinstance(cache, dict):
            return {"launched": False, "headless": HEADLESS, "url": "", "title": "", "active_tab_id": None, "tabs": []}
        with lock:
            value = dict(cache)
            value["tabs"] = [dict(row) for row in cache.get("tabs", [])]
            return value

    def _remember_tabs(self, tabs: list[dict]) -> None:
        lock = getattr(self, "_status_lock", None)
        cache = getattr(self, "_status_cache", None)
        if lock is None or not isinstance(cache, dict):
            return
        active = next((row for row in tabs if row.get("active")), None)
        with lock:
            cache.update({
                "launched": bool(active),
                "url": str(active.get("url", "")) if active else "",
                "title": str(active.get("title", "")) if active else "",
                "active_tab_id": active.get("id") if active else None,
                "tabs": [dict(row) for row in tabs],
            })

    def _ensure(self) -> None:
        # Recover cleanly if Chromium crashed or its renderer disconnected.
        existing_browser = getattr(self, "_browser", None)
        if existing_browser is not None:
            try:
                if not existing_browser.is_connected():
                    self._emit("browser_recovery", "Chromium disconnected; resetting the isolated browser session.")
                    self._close_browser()
            except Exception:
                self._emit("browser_recovery", "Chromium health check failed; resetting the isolated browser session.")
                self._close_browser()
        self._prune_pages()
        if self._page is not None:
            try:
                if not self._page.is_closed():
                    return
            except Exception:
                pass
        if self._pages:
            page_id = next(reversed(self._pages))
            self._set_active_page(page_id)
            return
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise BrowserError("Playwright is not installed. Run bash setup.sh in v3_3_dev.") from exc
        if not getattr(self, "_playwright", None):
            self._playwright = sync_playwright().start()
        if not getattr(self, "_browser", None):
            self._browser = self._playwright.chromium.launch(
                headless=HEADLESS,
                args=["--disable-dev-shm-usage"],
            )
        if not getattr(self, "_context", None):
            self._context = self._browser.new_context(
                accept_downloads=False,
                ignore_https_errors=False,
                viewport={"width": 1280, "height": 800},
            )
            self._context.route("**/*", self._route_request)
            self._context.on("page", self._on_context_page)
        existing_pages = list(self._context.pages)
        if existing_pages:
            for page in existing_pages:
                self._register_page(page, make_active=False)
            if self._active_page_id is None:
                self._set_active_page(next(reversed(self._pages)))
        else:
            self._context.new_page()
            self._prune_pages()
            if self._active_page_id is None and self._pages:
                self._set_active_page(next(reversed(self._pages)))

    def _register_page(self, page, make_active: bool = True) -> str:
        for page_id, known_page in self._pages.items():
            if known_page is page:
                if make_active:
                    self._set_active_page(page_id)
                return page_id
        page_id = uuid.uuid4().hex[:10]
        self._pages[page_id] = page
        page.set_default_timeout(8000)
        try:
            page.set_default_navigation_timeout(15000)
        except Exception:
            pass
        page.on("console", self._on_console)
        page.on("pageerror", lambda error: self._emit("page_error", str(error)))
        page.on("request", self._on_request)
        page.on("response", self._on_response)
        page.on("requestfailed", self._on_request_failed)
        if make_active or self._active_page_id is None:
            self._set_active_page(page_id)
        return page_id

    def _on_context_page(self, page) -> None:
        self._register_page(page, make_active=True)
        self._emit("browser_tab", "A new isolated-browser tab was opened.", tab_id=self._active_page_id)

    def _prune_pages(self) -> None:
        for page_id, page in list(self._pages.items()):
            try:
                closed = page.is_closed()
            except Exception:
                closed = True
            if closed:
                self._pages.pop(page_id, None)
                if self._active_page_id == page_id:
                    self._active_page_id = None
                    self._page = None
        if self._active_page_id not in self._pages:
            self._active_page_id = next(reversed(self._pages), None) if self._pages else None
        self._page = self._pages.get(self._active_page_id) if self._active_page_id else None

    def _set_active_page(self, page_id: str) -> None:
        page = self._pages.get(page_id)
        if page is None:
            raise BrowserError("That browser tab is no longer available. Refresh the tab list.")
        try:
            if page.is_closed():
                self._pages.pop(page_id, None)
                raise BrowserError("That browser tab has already closed. Refresh the tab list.")
        except BrowserError:
            raise
        except Exception as exc:
            raise BrowserError("Could not activate that browser tab.") from exc
        self._active_page_id = page_id
        self._page = page
        try:
            page.bring_to_front()
        except Exception:
            pass

    def _tab_info(self, page_id: str, page) -> dict:
        try:
            closed = page.is_closed()
            title = page.title() if not closed else "(Closed)"
            url = page.url if not closed else ""
        except Exception:
            closed, title, url = True, "(Closed)", ""
        return {
            "id": page_id,
            "title": str(title or "(New tab)")[:180],
            "url": self.safe_url(str(url or ""))[:1200],
            "active": page_id == self._active_page_id,
            "closed": bool(closed),
        }

    def _tab_summaries(self) -> list[dict]:
        self._prune_pages()
        return [self._tab_info(page_id, page) for page_id, page in self._pages.items()]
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
                    "access-control-allow-origin", "access-control-allow-credentials",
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
        self._prune_pages()
        page = self._page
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
        result = {
            "launched": bool(open_page),
            "headless": HEADLESS,
            "url": current_url,
            "title": title,
            "active_tab_id": self._active_page_id,
            "tabs": self._tab_summaries(),
        }
        with self._status_lock:
            self._status_cache = {**result, "tabs": [dict(row) for row in result["tabs"]]}
        return result

    def _do_status(self) -> dict:
        return self._status()

    def _do_tabs(self) -> dict:
        tabs = self._tab_summaries()
        self._remember_tabs(tabs)
        return {"tabs": tabs, "active_tab_id": self._active_page_id}

    def _do_new_tab(self) -> dict:
        self._ensure()
        page = self._context.new_page()
        page_id = self._register_page(page, make_active=True)
        self._emit("browser_tab", "Created a new isolated-browser tab.", tab_id=page_id)
        return self._tab_info(page_id, page)

    def _do_switch_tab(self, tab_id: str) -> dict:
        self._prune_pages()
        self._set_active_page(str(tab_id))
        self._emit("browser_tab", "Switched the active isolated-browser tab.", tab_id=str(tab_id))
        return self._tab_info(str(tab_id), self._page)

    def _do_close_tab(self, tab_id: str | None = None) -> dict:
        self._prune_pages()
        selected_id = str(tab_id or self._active_page_id or "")
        page = self._pages.get(selected_id)
        if page is None:
            raise BrowserError("Choose an open tab to close.")
        was_active = selected_id == self._active_page_id
        page.close()
        self._pages.pop(selected_id, None)
        if was_active:
            next_id = next(reversed(self._pages), None) if self._pages else None
            if next_id:
                self._set_active_page(next_id)
            else:
                self._active_page_id = None
                self._page = None
        else:
            self._prune_pages()
        self._emit("browser_tab", "Closed an isolated-browser tab.", tab_id=selected_id)
        return {"status": "closed", "closed_tab_id": selected_id, "active_tab_id": self._active_page_id}

    def _do_control(self, action: str, tab_id: str | None = None) -> dict:
        self._ensure()
        if tab_id:
            self._set_active_page(str(tab_id))
        self.scope.require(self._page.url)
        action = str(action).strip().lower()
        if action == "back":
            response = self._page.go_back(wait_until="commit", timeout=15000)
        elif action == "forward":
            response = self._page.go_forward(wait_until="commit", timeout=15000)
        elif action == "reload":
            response = self._page.reload(wait_until="commit", timeout=15000)
        elif action == "stop":
            self._page.evaluate("window.stop()")
            response = None
        else:
            raise BrowserError("Supported browser controls are back, forward, reload, and stop.")
        self._emit("browser_control", "Performed a user-requested browser navigation control.", action=action, url=self._page.url)
        return {
            "action": action,
            "url": self.safe_url(self._page.url),
            "title": self._page.title(),
            "http_status": response.status if response else None,
            "active_tab_id": self._active_page_id,
        }

    def _do_navigate(self, url: str, tab_id: str | None = None) -> dict:
        self._ensure()
        if tab_id:
            self._set_active_page(str(tab_id))
        self.scope.require(url)
        self._main_security_headers = {"url": url, "status": None, "headers": {}, "cookie_flags": []}
        # Return once the main document commits; Chromium can continue loading
        # while the researcher remains able to switch tabs or stop navigation.
        response = self._page.goto(url, wait_until="commit", timeout=15000)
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
        # Viewport capture avoids expensive full-page stitching on very long pages.
        self._page.screenshot(path=str(path), full_page=False, animations="disabled", timeout=12000)
        self._emit("screenshot", "Saved a browser viewport screenshot to the local evidence folder.", path=str(path))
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


    def _do_assessment(self) -> dict:
        """Collect a read-only snapshot from the active, explicitly scoped page."""
        self._ensure()
        origin = self.scope.require(self._page.url)
        snapshot = self._page.evaluate(r"""() => {
          const origin = location.origin;
          const toAction = (raw) => {
            try {
              const u = new URL(raw || location.href, location.href);
              return {origin: u.origin, scheme: u.protocol.replace(':', '')};
            } catch (_) {
              return {origin: '', scheme: ''};
            }
          };
          const forms = Array.from(document.forms).slice(0, 50).map(form => {
            const action = toAction(form.action);
            const passwordInputs = Array.from(form.querySelectorAll('input[type="password"]'));
            return {
              method: (form.method || 'GET').toUpperCase(),
              action_origin: action.origin,
              action_scheme: action.scheme,
              has_password: passwordInputs.length > 0,
              password_autocomplete_missing: passwordInputs.some(input => !input.hasAttribute('autocomplete')),
              field_count: form.querySelectorAll('input,textarea,select,button').length
            };
          });
          const selectors = 'script[src],iframe[src],link[rel~="stylesheet"][href],img[src],source[src],object[data]';
          const resources = Array.from(document.querySelectorAll(selectors)).slice(0, 200).map(node => {
            const raw = node.src || node.href || node.data || '';
            try {
              const u = new URL(raw, location.href);
              let kind = node.tagName.toLowerCase();
              if (kind === 'link') kind = 'stylesheet';
              return {kind, scheme: u.protocol.replace(':', ''), host: u.host};
            } catch (_) { return {kind: node.tagName.toLowerCase(), scheme: '', host: ''}; }
          });
          const links = Array.from(document.querySelectorAll('a[href]')).slice(0, 200).map(a => {
            try {
              const u = new URL(a.href, location.href);
              return {origin: u.origin, pathname: u.pathname};
            } catch (_) { return {origin: '', pathname: ''}; }
          });
          const unsafeBlankLinks = Array.from(document.querySelectorAll('a[target="_blank"]'))
            .filter(a => {
              const rel = (a.getAttribute('rel') || '').toLowerCase().split(/\s+/);
              return !rel.includes('noopener') && !rel.includes('noreferrer');
            }).length;
          return {
            url: location.href,
            title: document.title || '',
            forms,
            resources,
            links,
            unsafe_blank_links: unsafeBlankLinks
          };
        }""")
        from .assessment import analyze_snapshot
        current_safe_url = self.safe_url(snapshot.get("url", ""))
        captured_headers = self._main_security_headers
        if captured_headers.get("url") != current_safe_url:
            captured_headers = {}
        snapshot["headers"] = dict(captured_headers.get("headers", {}))
        snapshot["cookie_flags"] = list(captured_headers.get("cookie_flags", []))
        snapshot["http_status"] = captured_headers.get("status")
        snapshot["safe_url"] = current_safe_url
        snapshot["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        result = analyze_snapshot(snapshot)
        result["target_origin"] = origin
        self._emit("assessment", "Completed a read-only V4.1 security observation assessment.", origin=origin, findings=result["summary"]["total_observations"])
        return result

    def _do_mouse(self, action: str, x=None, y=None, value: str = "") -> dict:
        """Perform one approved pointer/keyboard action inside the isolated browser page."""
        self._ensure()
        origin = self.scope.require(self._page.url)
        action = str(action or "").strip().lower()
        if action not in {"click", "move", "scroll", "type", "press"}:
            raise BrowserError("Supported pointer/keyboard actions are click, move, scroll, type, and press.")
        value = str(value or "")
        now = time.monotonic()
        last_action = float(getattr(self, "_last_mouse_action_at", 0.0))
        if now - last_action < 0.15:
            raise BrowserError("Pointer and keyboard actions are limited to one action every 150 milliseconds.")
        if action in {"click", "move"}:
            if isinstance(x, bool) or isinstance(y, bool):
                raise BrowserError("Mouse coordinates must be numeric viewport coordinates.")
            try:
                x_value, y_value = float(x), float(y)
            except (TypeError, ValueError) as exc:
                raise BrowserError("Enter numeric X and Y viewport coordinates.") from exc
            viewport = self._page.evaluate("() => ({width: window.innerWidth, height: window.innerHeight})")
            if not (0 <= x_value < int(viewport["width"]) and 0 <= y_value < int(viewport["height"])):
                raise BrowserError("Coordinates must be inside the active browser viewport.")
            if action == "click":
                self._page.mouse.click(x_value, y_value)
            else:
                self._page.mouse.move(x_value, y_value)
        elif action == "scroll":
            try:
                delta = int(value)
            except (TypeError, ValueError) as exc:
                raise BrowserError("Scroll amount must be an integer number of pixels.") from exc
            if delta == 0 or abs(delta) > 800:
                raise BrowserError("Scroll amount must be between -800 and 800 pixels, excluding zero.")
            self._page.mouse.wheel(0, delta)
        elif action == "type":
            if not value or len(value) > 200:
                raise BrowserError("Keyboard text must contain 1–200 characters.")
            self._page.keyboard.type(value, delay=5)
        else:
            allowed_keys = {"Tab", "Enter", "Escape", "ArrowDown", "ArrowUp", "ArrowLeft", "ArrowRight",
                            "Home", "End", "PageDown", "PageUp", "Space", "Backspace", "Delete"}
            if value not in allowed_keys:
                raise BrowserError("That key is not allowed. Use Tab, Enter, Escape, arrows, Home, End, PageDown, PageUp, Space, Backspace, or Delete.")
            self._page.keyboard.press(value)
        self._last_mouse_action_at = time.monotonic()
        self._emit("browser_input", "Performed one user-approved pointer/keyboard action in the isolated browser.", action=action, origin=origin)
        return {"status": "ok", "action": action, "origin": origin, "url": self.safe_url(self._page.url),
                "note": "Action was limited to the active in-scope VibeSec browser tab."}

    def _do_events(self, limit: int = 100) -> list[dict]:
        with self._events_lock:
            return list(self._events)[:max(1, min(int(limit), MAX_EVENTS))]

    def _do_stop(self) -> dict:
        self._close_browser()
        self._remember_tabs([])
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
        self._pages.clear()
        self._active_page_id = None

    def shutdown(self) -> None:
        if self._thread.is_alive():
            future: Future = Future()
            self._jobs.put((future, "__shutdown__", ()))
            try:
                future.result(timeout=8)
            except Exception:
                pass
            self._thread.join(timeout=3)
