#!/usr/bin/env python3
"""VibeSec AI Studio v3.2 — local-first AI coding and authorized security lab."""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import sqlite3
import sys
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

APP_DIR = Path(os.environ.get("VIBESEC_HOME", str(Path.home() / "ai-studio"))).expanduser()
WORKSPACE = Path(os.environ.get("VIBESEC_WORKSPACE", str(Path.home() / "pentest-workspace"))).expanduser()
AUTH_FILE = Path(os.environ.get("VIBESEC_AUTH_FILE", str(Path.home() / ".local/share/opencode/auth.json"))).expanduser()
DB_PATH = APP_DIR / "vibesec_v3.db"
SCREEN_PATH = APP_DIR / "screen.jpg"
UI_FILE = Path(os.environ.get("VIBESEC_UI_FILE", str(Path(__file__).with_name("v3_ui.html")))).expanduser()
HOST = os.environ.get("VIBESEC_HOST", "127.0.0.1")
PORT = int(os.environ.get("VIBESEC_PORT", "8888"))
MAX_REQUEST_BYTES = 12 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_OUTPUT_CHARS = 16000
VERSION = "3.2"

APP_DIR.mkdir(parents=True, exist_ok=True)
WORKSPACE.mkdir(parents=True, exist_ok=True)

MODEL_CACHE = {"google": None, "groq": None}
MODEL_LOCK = threading.Lock()

PERSONAS = {
    "pentest": (
        "You are a careful application-security assistant working only in authorized labs and systems. "
        "Analyze code, HTTP responses, headers, and screenshots. Prioritize verification, impact, and remediation. "
        "Do not assume authorization; ask for scope when an action would affect a real system."
    ),
    "vibecoder": (
        "You are a senior full-stack software engineer. Produce clear, maintainable, runnable code, "
        "explain setup commands, and avoid TODOs or fabricated results."
    ),
    "bugbounty": (
        "You are an application-security researcher assisting with explicitly authorized bug-bounty scope. "
        "Focus on safe validation, reproducibility, impact, and responsible reporting."
    ),
    "reverser": (
        "You are a reverse-engineering and code-analysis assistant. Explain execution flow, suspicious behavior, "
        "network callbacks, and indicators without executing untrusted samples."
    ),
    "fast": "You are a concise technical assistant. Give direct, accurate answers and runnable examples.",
}

PROVIDERS = {"auto", "google", "groq", "openrouter", "council"}
PERSONA_NAMES = set(PERSONAS)


def now_string() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def db_exec(query: str, params: tuple = (), fetch: bool = False):
    with sqlite3.connect(DB_PATH, timeout=15) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(query, params)
        rows = [dict(row) for row in cur.fetchall()] if fetch else None
        conn.commit()
        return rows


def init_db() -> None:
    with sqlite3.connect(DB_PATH, timeout=15) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            role TEXT NOT NULL,
            provider TEXT NOT NULL,
            content TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS intel (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            details TEXT NOT NULL,
            target TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS repeater_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            method TEXT NOT NULL,
            url TEXT NOT NULL,
            headers TEXT,
            body TEXT,
            status_code INTEGER,
            response_headers TEXT,
            response_body TEXT
        );
        CREATE TABLE IF NOT EXISTS kv_store (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        );
        """)
        conn.commit()


init_db()


def load_keys() -> dict[str, str]:
    keys = {"google": "", "groq": "", "openrouter": ""}
    try:
        if AUTH_FILE.is_file():
            data = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
            for name in keys:
                entry = data.get(name)
                if isinstance(entry, dict):
                    keys[name] = str(entry.get("key", ""))
                elif isinstance(entry, str):
                    keys[name] = entry
    except (OSError, ValueError, TypeError):
        pass
    return keys


def save_keys(payload: dict[str, Any]) -> None:
    AUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
    try:
        data = json.loads(AUTH_FILE.read_text(encoding="utf-8")) if AUTH_FILE.exists() else {}
        if not isinstance(data, dict):
            data = {}
    except (OSError, ValueError):
        data = {}

    remove = payload.get("remove_keys", [])
    if not isinstance(remove, list):
        remove = []
    for name in ("google", "groq", "openrouter"):
        value = payload.get(name, "")
        if name in remove:
            data.pop(name, None)
        elif isinstance(value, str) and value.strip():
            data[name] = {"type": "api", "key": value.strip()}

    tmp = AUTH_FILE.with_suffix(AUTH_FILE.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(AUTH_FILE)
    try:
        os.chmod(AUTH_FILE, 0o600)
    except OSError:
        pass


def public_key_status() -> dict[str, dict[str, Any]]:
    keys = load_keys()
    return {
        name: {
            "configured": bool(value),
            "masked": ("••••" + value[-4:]) if value else "Not configured",
        }
        for name, value in keys.items()
    }


def token_limit(prompt: str) -> int:
    code_words = ("code", "script", "write", "build", "create", "function", "python", "bash", "javascript", "html", "fix", "refactor", "program", "app")
    lowered = prompt.lower()
    return 4096 if any(re.search(rf"\b{re.escape(word)}\b", lowered) for word in code_words) else 512


def workspace_context() -> str:
    try:
        names = sorted(p.name for p in WORKSPACE.iterdir())[:30]
        return f"\n[Workspace files: {', '.join(names)}]" if names else ""
    except OSError:
        return ""


def _response_text(data: dict[str, Any]) -> str:
    candidates = data.get("candidates") or []
    if not candidates:
        detail = data.get("promptFeedback") or data.get("error") or data
        raise RuntimeError(f"Google returned no candidate: {str(detail)[:350]}")
    parts = candidates[0].get("content", {}).get("parts", [])
    text = "\n".join(p.get("text", "") for p in parts if isinstance(p, dict) and p.get("text"))
    if not text:
        raise RuntimeError("Google returned an empty response.")
    return text


def call_google(key: str, history: list[dict[str, str]], sys_prompt: str, image_b64: str | None, max_tok: int):
    model = os.environ.get("VIBESEC_GOOGLE_MODEL", "gemini-3.8-flash")
    contents = []
    recent = history[-12:]
    if not recent:
        recent = [{"role": "user", "text": "Hello"}]
    for idx, msg in enumerate(recent):
        role = "user" if msg["role"] == "user" else "model"
        parts: list[dict[str, Any]] = [{"text": msg["text"]}]
        if idx == len(recent) - 1 and image_b64 and role == "user":
            parts.append({"inline_data": {"mime_type": "image/jpeg", "data": image_b64}})
        contents.append({"role": role, "parts": parts})
    if image_b64 and contents[-1]["role"] != "user":
        contents.append({"role": "user", "parts": [{"text": "Please analyze this image."}, {"inline_data": {"mime_type": "image/jpeg", "data": image_b64}}]})

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{urllib.parse.quote(model, safe='-._')}:generateContent?key={urllib.parse.quote(key)}"
    body = json.dumps({
        "systemInstruction": {"parts": [{"text": sys_prompt}]},
        "contents": contents,
        "generationConfig": {"temperature": 0.25, "maxOutputTokens": max_tok},
    }).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "VibeSec-AI-Studio/3.2"})
    try:
        with urllib.request.urlopen(req, timeout=45) as response:
            result = json.loads(response.read().decode("utf-8"))
        return _response_text(result), f"Google ({model})"
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"Google HTTP {exc.code}: {detail}") from exc


def call_openai_compatible(key: str, history: list[dict[str, str]], sys_prompt: str, provider: str, max_tok: int, image_b64: str | None = None):
    if provider == "groq":
        model = os.environ.get("VIBESEC_GROQ_MODEL", "llama-3.3-70b-versatile")
        url = "https://api.groq.com/openai/v1/chat/completions"
        label = f"Groq ({model})"
    else:
        model = os.environ.get("VIBESEC_OPENROUTER_MODEL", "openrouter/free")
        url = "https://openrouter.ai/api/v1/chat/completions"
        label = f"OpenRouter ({model})"

    messages: list[dict[str, Any]] = [{"role": "system", "content": sys_prompt}]
    recent = history[-12:]
    for idx, item in enumerate(recent):
        role = "user" if item["role"] == "user" else "assistant"
        content: Any = item["text"]
        if provider == "openrouter" and image_b64 and idx == len(recent) - 1 and role == "user":
            content = [
                {"type": "text", "text": item["text"]},
                {"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{image_b64}"}},
            ]
        messages.append({"role": role, "content": content})

    body = json.dumps({"model": model, "messages": messages, "temperature": 0.25, "max_tokens": max_tok}).encode("utf-8")
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json", "User-Agent": "VibeSec-AI-Studio/3.2"}
    if provider == "openrouter":
        headers["HTTP-Referer"] = f"http://localhost:{PORT}"
        headers["X-Title"] = "VibeSec AI Studio"
    req = urllib.request.Request(url, data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=45) as response:
            result = json.loads(response.read().decode("utf-8"))
        answer = result["choices"][0]["message"]["content"]
        if isinstance(answer, list):
            answer = "\n".join(x.get("text", "") for x in answer if isinstance(x, dict))
        return str(answer), label
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"{provider.title()} HTTP {exc.code}: {detail}") from exc


def _stream_google(key: str, history: list[dict[str, str]], sys_prompt: str, image_b64: str | None, max_tok: int):
    model = os.environ.get("VIBESEC_GOOGLE_MODEL", "gemini-3.8-flash")
    contents = []
    recent = history[-12:] or [{"role": "user", "text": "Hello"}]
    for idx, msg in enumerate(recent):
        role = "user" if msg["role"] == "user" else "model"
        parts = [{"text": msg["text"]}]
        if idx == len(recent) - 1 and image_b64 and role == "user":
            parts.append({"inline_data": {"mime_type": "image/jpeg", "data": image_b64}})
        contents.append({"role": role, "parts": parts})
    if image_b64 and contents[-1]["role"] != "user":
        contents.append({"role": "user", "parts": [{"text": "Please analyze this image."}, {"inline_data": {"mime_type": "image/jpeg", "data": image_b64}}]})
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{urllib.parse.quote(model, safe='-._')}:streamGenerateContent?alt=sse&key={urllib.parse.quote(key)}"
    body = json.dumps({"systemInstruction": {"parts": [{"text": sys_prompt}]}, "contents": contents,
                       "generationConfig": {"temperature": 0.25, "maxOutputTokens": max_tok}}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "VibeSec-AI-Studio/4.3"})
    try:
        with urllib.request.urlopen(req, timeout=45) as response:
            for raw_line in response:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                if not payload or payload == "[DONE]":
                    continue
                packet = json.loads(payload)
                for part in (packet.get("candidates") or [{}])[0].get("content", {}).get("parts", []):
                    value = part.get("text") if isinstance(part, dict) else None
                    if value:
                        yield value
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"Google HTTP {exc.code}: {detail}") from exc


def _stream_openai_compatible(key: str, history: list[dict[str, str]], sys_prompt: str, provider: str, max_tok: int, image_b64: str | None = None):
    if provider == "groq":
        model = os.environ.get("VIBESEC_GROQ_MODEL", "llama-3.3-70b-versatile")
        url = "https://api.groq.com/openai/v1/chat/completions"
        label = f"Groq ({model})"
    else:
        model = os.environ.get("VIBESEC_OPENROUTER_MODEL", "openrouter/free")
        url = "https://openrouter.ai/api/v1/chat/completions"
        label = f"OpenRouter ({model})"
    messages: list[dict[str, Any]] = [{"role": "system", "content": sys_prompt}]
    recent = history[-12:]
    for idx, item in enumerate(recent):
        role = "user" if item["role"] == "user" else "assistant"
        content: Any = item["text"]
        if provider == "openrouter" and image_b64 and idx == len(recent) - 1 and role == "user":
            content = [{"type": "text", "text": item["text"]},
                       {"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{image_b64}"}}]
        messages.append({"role": role, "content": content})
    body = json.dumps({"model": model, "messages": messages, "temperature": 0.25,
                       "max_tokens": max_tok, "stream": True}).encode("utf-8")
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json", "User-Agent": "VibeSec-AI-Studio/4.3"}
    if provider == "openrouter":
        headers["HTTP-Referer"] = f"http://localhost:{PORT}"
        headers["X-Title"] = "VibeSec AI Studio"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=headers), timeout=45) as response:
            for raw_line in response:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                if not payload or payload == "[DONE]":
                    continue
                packet = json.loads(payload)
                choices = packet.get("choices") or []
                if choices:
                    delta = choices[0].get("delta") or {}
                    value = delta.get("content", "")
                    if isinstance(value, list):
                        value = "".join(part.get("text", "") for part in value if isinstance(part, dict))
                    if value:
                        yield str(value)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"{provider.title()} HTTP {exc.code}: {detail}") from exc


def iter_ai_events(prompt: str, provider: str = "auto", history: list[dict[str, str]] | None = None,
                   persona: str = "pentest", target: str = "", image_b64: str | None = None):
    """Yield real provider-generated text chunks; fallback only before any output is sent."""
    keys = load_keys()
    provider = provider if provider in PROVIDERS else "auto"
    persona = persona if persona in PERSONA_NAMES else "pentest"
    history = history or [{"role": "user", "text": prompt}]
    sys_prompt = (PERSONAS[persona] + "\\nBe direct, natural, and conversational. Match the user’s tone without forced slang. Lead with the useful answer, avoid filler, and keep simple answers short. For complex requests, provide complete steps and explain important tradeoffs. " + workspace_context())
    if target.strip():
        sys_prompt += f"\n[User-supplied authorized scope: {target.strip()[:500]}]"
    max_tok = token_limit(prompt)
    if provider == "groq" and image_b64:
        yield {"type": "meta", "provider": "Error"}
        yield {"type": "delta", "text": "Groq is configured as a text-only provider. Choose Google Gemini or OpenRouter to analyze a screenshot."}
        return
    if provider == "council":
        answer, label = ask_ai(prompt, provider, history, persona, target, image_b64)
        yield {"type": "meta", "provider": label}
        yield {"type": "delta", "text": answer}
        return
    order = [provider] if provider != "auto" else (["google", "openrouter"] if image_b64 else ["google", "groq", "openrouter"])
    errors = []
    for name in order:
        key = keys.get(name, "")
        if not key:
            errors.append(f"{name}: API key not configured")
            continue
        label = (f"Google ({os.environ.get('VIBESEC_GOOGLE_MODEL', 'gemini-3.8-flash')})" if name == "google"
                 else f"Groq ({os.environ.get('VIBESEC_GROQ_MODEL', 'llama-3.3-70b-versatile')})" if name == "groq"
                 else f"OpenRouter ({os.environ.get('VIBESEC_OPENROUTER_MODEL', 'openrouter/free')})")
        chunks_sent = False
        try:
            stream = (_stream_google(key, history, sys_prompt, image_b64, max_tok) if name == "google"
                      else _stream_openai_compatible(key, history, sys_prompt, name, max_tok, image_b64))
            yield {"type": "meta", "provider": label}
            for chunk in stream:
                chunks_sent = True
                yield {"type": "delta", "text": chunk}
            return
        except Exception as exc:
            if chunks_sent:
                raise
            errors.append(f"{name}: {exc}")
    raise RuntimeError("All configured providers failed: " + "; ".join(errors))


def ask_ai(prompt: str, provider: str = "auto", history: list[dict[str, str]] | None = None,
           persona: str = "pentest", target: str = "", image_b64: str | None = None):
    keys = load_keys()
    if provider not in PROVIDERS:
        provider = "auto"
    if persona not in PERSONA_NAMES:
        persona = "pentest"
    if not history:
        history = [{"role": "user", "text": prompt}]
    sys_prompt = (PERSONAS[persona] + "\\nBe direct, natural, and conversational. Match the user’s tone without forced slang. Lead with the useful answer, avoid filler, and keep simple answers short. For complex requests, provide complete steps and explain important tradeoffs. " + workspace_context())
    if target.strip():
        sys_prompt += f"\n[User-supplied authorized scope: {target.strip()[:500]}]"
    max_tok = token_limit(prompt)

    def run_one(name: str):
        key = keys.get(name, "")
        if not key:
            raise RuntimeError("API key not configured")
        if name == "google":
            return call_google(key, history, sys_prompt, image_b64, max_tok)
        return call_openai_compatible(key, history, sys_prompt, name, max_tok, image_b64)

    if provider == "groq" and image_b64:
        return "Groq is configured as a text-only provider in this build. Choose Google Gemini or OpenRouter to analyze a screenshot.", "Error"

    if provider == "council":
        results: dict[str, str] = {}
        errors: dict[str, str] = {}
        def worker(name: str):
            try:
                answer, label = run_one(name)
                results[label] = answer
            except Exception as exc:
                errors[name] = str(exc)
        threads = [threading.Thread(target=worker, args=(name,), daemon=True) for name in ("google", "groq", "openrouter")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=50)
        if not results:
            return "Council mode could not get a response. Configure at least one provider key.\n" + "\n".join(f"{k}: {v}" for k, v in errors.items()), "Council Error"
        sections = [f"=== {name} ===\n{answer}" for name, answer in results.items()]
        if errors:
            sections.append("=== Provider errors ===\n" + "\n".join(f"{k}: {v}" for k, v in errors.items()))
        return "\n\n".join(sections), f"Council ({len(results)} provider(s))"

    order = [provider] if provider != "auto" else (["google", "openrouter"] if image_b64 else ["google", "groq", "openrouter"])
    errors = []
    for name in order:
        try:
            return run_one(name)
        except Exception as exc:
            errors.append(f"{name}: {exc}")
    return "All configured providers failed:\n" + "\n".join(errors), "Error"


def plan_agent(goal: str, target: str = "") -> dict[str, Any]:
    """Ask AI for a proposed next step. It never executes the proposed command."""
    if not goal.strip():
        raise ValueError("Enter a goal first.")
    prompt = (
        "Create a cautious, reviewable plan for the user's authorized local lab task. "
        "Return: SUMMARY: one sentence; CMD: one command scoped to the workspace where practical; WHY: one sentence. "
        "Prefer read-only inspection. Do not propose destructive commands, persistence, credential theft, "
        "stealth, or actions outside the stated scope. Do not execute anything.\n\n"
        f"Goal: {goal[:2000]}\nScope: {target[:500] or 'Not supplied'}\nWorkspace: {WORKSPACE}"
    )
    answer, provider = ask_ai(prompt, provider="auto", history=[{"role": "user", "text": prompt}], persona="pentest", target=target)
    return {"proposal": answer, "provider": provider, "executed": False}


def safe_workspace_path(name: str) -> Path:
    if not isinstance(name, str) or not name.strip():
        raise ValueError("A filename is required.")
    if Path(name).name != name or "/" in name or "\\" in name or name in {".", ".."}:
        raise ValueError("Use a filename in the workspace root; folders are not supported.")
    raw_candidate = WORKSPACE / name
    if raw_candidate.is_symlink():
        raise ValueError("Symbolic links are not supported in the workspace editor.")
    candidate = raw_candidate.resolve()
    root = WORKSPACE.resolve()
    if candidate.parent != root:
        raise ValueError("Invalid workspace filename.")
    return candidate


def send_http_repeater(method: str, url: str, headers_raw: str = "", body_raw: str = "") -> dict[str, Any]:
    method = method.upper().strip()
    if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
        raise ValueError("Unsupported HTTP method.")
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid http:// or https:// URL.")
    if parsed.username or parsed.password:
        raise ValueError("Do not embed credentials in the URL; use a header instead.")
    headers = {"User-Agent": "VibeSec-Repeater/3.2"}
    for line in (headers_raw or "").splitlines():
        if ":" in line:
            name, value = line.split(":", 1)
            name = name.strip()
            if name and not any(ch in name for ch in "\r\n:"):
                headers[name] = value.strip()
    data = body_raw.encode("utf-8") if body_raw and method not in ("GET", "HEAD") else None
    req = urllib.request.Request(url.strip(), data=data, headers=headers, method=method)
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=20, context=ssl.create_default_context()) as resp:
            status = resp.status
            response_headers = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
            response_body = resp.read(15000).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        response_headers = "\n".join(f"{k}: {v}" for k, v in exc.headers.items())
        response_body = exc.read(15000).decode("utf-8", errors="replace")
    except Exception as exc:
        status = 0
        response_headers = ""
        response_body = f"Request failed: {exc}"
    elapsed_ms = int((time.time() - started) * 1000)
    db_exec(
        "INSERT INTO repeater_history (ts, method, url, headers, body, status_code, response_headers, response_body) VALUES (?,?,?,?,?,?,?,?)",
        (now_string(), method, url.strip(), headers_raw[:12000], body_raw[:12000], status, response_headers[:12000], response_body[:15000]),
    )
    return {"status": status, "ms": elapsed_ms, "headers": response_headers, "body": response_body}


class VibeSecHandler(BaseHTTPRequestHandler):
    server_version = f"VibeSecAIStudio/{VERSION}"

    def _set_headers(self, code: int = 200, content_type: str = "application/json; charset=utf-8", length: int | None = None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if length is not None:
            self.send_header("Content-Length", str(length))
        self.end_headers()

    def send_json(self, obj: Any, code: int = 200):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._set_headers(code, length=len(raw))
        self.wfile.write(raw)

    def send_error_json(self, message: str, code: int = 400):
        self.send_json({"error": message}, code)

    def _request_is_local(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        allowed_hosts = {f"localhost:{PORT}", f"127.0.0.1:{PORT}", f"[::1]:{PORT}"}
        if host not in allowed_hosts:
            return False
        origin = self.headers.get("Origin")
        if origin:
            allowed_origins = {f"http://localhost:{PORT}", f"http://127.0.0.1:{PORT}", f"http://[::1]:{PORT}"}
            if origin.rstrip("/") not in allowed_origins:
                return False
        return True

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise ValueError("Request is too large.")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8")) if raw else {}
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def _history(self, raw: Any, prompt: str) -> list[dict[str, str]]:
        result = []
        if isinstance(raw, list):
            for item in raw[-12:]:
                if not isinstance(item, dict):
                    continue
                role = "user" if item.get("role") == "user" else "ai"
                text = item.get("text", "")
                if isinstance(text, str):
                    result.append({"role": role, "text": text[:12000]})
        if not result or result[-1]["text"] != prompt:
            result.append({"role": "user", "text": prompt[:12000]})
        return result[-12:]

    def do_GET(self):
        if not self._request_is_local():
            return self.send_error_json("Local-only access is enabled.", 403)
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            if path == "/api/health":
                database_ok = False
                try:
                    db_exec("SELECT 1", fetch=True)
                    database_ok = True
                except Exception:
                    database_ok = False
                return self.send_json({
                    "status": "ok" if database_ok and WORKSPACE.is_dir() and os.access(WORKSPACE, os.W_OK) else "warning",
                    "version": VERSION,
                    "python": sys.version.split()[0],
                    "database": "ready" if database_ok else "unavailable",
                    "workspace": str(WORKSPACE),
                    "workspace_readable": os.access(WORKSPACE, os.R_OK),
                    "workspace_writable": os.access(WORKSPACE, os.W_OK),
                    "api_keys": {name: info["configured"] for name, info in public_key_status().items()},
                })
            if path == "/api/keys":
                return self.send_json(public_key_status())
            if path == "/api/state":
                messages = db_exec("SELECT * FROM messages ORDER BY id DESC LIMIT 60", fetch=True)[::-1]
                intel = db_exec("SELECT * FROM intel ORDER BY id DESC LIMIT 150", fetch=True)
                repeater = db_exec("SELECT id, ts, method, url, status_code FROM repeater_history ORDER BY id DESC LIMIT 40", fetch=True)
                kv = {row["k"]: row["v"] for row in db_exec("SELECT k, v FROM kv_store ORDER BY k", fetch=True)}
                files = sorted(p.name for p in WORKSPACE.iterdir() if p.is_file() and not p.is_symlink())
                return self.send_json({"messages": messages, "intel": intel, "repeater": repeater, "kv": kv, "files": files, "keys": public_key_status()})
            if path == "/api/file":
                query = urllib.parse.parse_qs(parsed.query)
                name = query.get("name", [""])[0]
                fpath = safe_workspace_path(name)
                if not fpath.is_file():
                    return self.send_json({"name": name, "content": ""})
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    return self.send_error_json("File is larger than the 2 MB editor limit.", 413)
                return self.send_json({"name": fpath.name, "content": fpath.read_text(encoding="utf-8", errors="replace")})
            if path == "/":
                if not UI_FILE.is_file():
                    return self.send_error_json(f"UI file not found: {UI_FILE}", 404)
                raw = UI_FILE.read_bytes()
                self._set_headers(200, "text/html; charset=utf-8", len(raw))
                self.wfile.write(raw)
                return
            return self.send_error_json("Not found.", 404)
        except ValueError as exc:
            return self.send_error_json(str(exc), 400)
        except Exception as exc:
            return self.send_error_json(f"Server error: {exc}", 500)

    def do_POST(self):
        if not self._request_is_local():
            return self.send_error_json("Local-only access is enabled.", 403)
        path = urllib.parse.urlparse(self.path).path
        try:
            if path == "/frame":
                length = int(self.headers.get("Content-Length", "0"))
                if length > 8 * 1024 * 1024:
                    return self.send_error_json("Image is too large.", 413)
                raw = self.rfile.read(length).decode("ascii")
                if not re.fullmatch(r"[A-Za-z0-9+/=]*", raw):
                    return self.send_error_json("Invalid image payload.", 400)
                image = base64.b64decode(raw, validate=True)
                if len(image) > 6 * 1024 * 1024:
                    return self.send_error_json("Image is too large.", 413)
                SCREEN_PATH.write_bytes(image)
                return self.send_json({"status": "Frame saved"})

            data = self._read_json()

            if path == "/chat/stream":
                prompt = data.get("prompt", "")
                if not isinstance(prompt, str) or not prompt.strip():
                    return self.send_error_json("Prompt is required.")
                prompt = prompt.strip()[:12000]
                history = self._history(data.get("history"), prompt)
                image_b64 = data.get("custom_img") if isinstance(data.get("custom_img"), str) else None
                if image_b64:
                    if len(image_b64) > 8 * 1024 * 1024:
                        return self.send_error_json("Pasted image is too large.", 413)
                    try:
                        base64.b64decode(image_b64, validate=True)
                    except Exception:
                        return self.send_error_json("Pasted image is invalid.")
                elif data.get("screen") and SCREEN_PATH.is_file():
                    image_b64 = base64.b64encode(SCREEN_PATH.read_bytes()).decode("ascii")
                self._set_headers(200, "application/x-ndjson; charset=utf-8")
                reply_parts = []
                used = "VibeSec AI"
                try:
                    db_exec("INSERT INTO messages (ts, role, provider, content) VALUES (?,?,?,?)", (now_string(), "user", "You", prompt))
                    for event in iter_ai_events(prompt, str(data.get("provider", "auto")), history,
                                                str(data.get("persona", "pentest")), str(data.get("target", ""))[:500], image_b64):
                        if event.get("type") == "meta":
                            used = str(event.get("provider") or used)
                        elif event.get("type") == "delta":
                            reply_parts.append(str(event.get("text", "")))
                        self.wfile.write((json.dumps(event, ensure_ascii=False) + "\n").encode("utf-8"))
                        self.wfile.flush()
                    reply = "".join(reply_parts)
                    db_exec("INSERT INTO messages (ts, role, provider, content) VALUES (?,?,?,?)", (now_string(), "ai", used, reply))
                    if data.get("log_intel"):
                        db_exec("INSERT INTO intel (ts, severity, title, details, target) VALUES (?,?,?,?,?)",
                                (now_string(), str(data.get("severity", "INFO"))[:20], prompt[:100], reply[:12000], str(data.get("target", ""))[:500]))
                    done = {"type": "done", "reply": reply, "provider": used}
                    self.wfile.write((json.dumps(done, ensure_ascii=False) + "\n").encode("utf-8"))
                    self.wfile.flush()
                except Exception as exc:
                    error = {"type": "error", "error": str(exc)[:1200]}
                    try:
                        self.wfile.write((json.dumps(error, ensure_ascii=False) + "\n").encode("utf-8"))
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                return

            if path == "/chat":
                prompt = data.get("prompt", "")
                if not isinstance(prompt, str) or not prompt.strip():
                    return self.send_error_json("Prompt is required.")
                prompt = prompt.strip()[:12000]
                history = self._history(data.get("history"), prompt)
                image_b64 = data.get("custom_img") if isinstance(data.get("custom_img"), str) else None
                if image_b64:
                    if len(image_b64) > 8 * 1024 * 1024:
                        return self.send_error_json("Pasted image is too large.", 413)
                    try:
                        base64.b64decode(image_b64, validate=True)
                    except Exception:
                        return self.send_error_json("Pasted image is invalid.")
                elif data.get("screen") and SCREEN_PATH.is_file():
                    image_b64 = base64.b64encode(SCREEN_PATH.read_bytes()).decode("ascii")
                ts = now_string()
                db_exec("INSERT INTO messages (ts, role, provider, content) VALUES (?,?,?,?)", (ts, "user", "You", prompt))
                reply, used = ask_ai(
                    prompt,
                    str(data.get("provider", "auto")),
                    history,
                    str(data.get("persona", "pentest")),
                    str(data.get("target", ""))[:500],
                    image_b64,
                )
                db_exec("INSERT INTO messages (ts, role, provider, content) VALUES (?,?,?,?)", (now_string(), "ai", used, reply))
                if data.get("log_intel"):
                    db_exec(
                        "INSERT INTO intel (ts, severity, title, details, target) VALUES (?,?,?,?,?)",
                        (now_string(), str(data.get("severity", "INFO"))[:20], prompt[:100], reply[:12000], str(data.get("target", ""))[:500]),
                    )
                return self.send_json({"reply": reply, "provider": used})

            if path == "/api/agent":
                result = plan_agent(str(data.get("goal", "")), str(data.get("target", "")))
                return self.send_json(result)

            if path == "/api/exec":
                command = data.get("cmd", "")
                if not isinstance(command, str) or not command.strip() or len(command) > 3000:
                    return self.send_error_json("Enter a command (maximum 3000 characters).")
                proc = subprocess.run(command, shell=True, cwd=WORKSPACE, capture_output=True, text=True, timeout=30)
                return self.send_json({"stdout": proc.stdout[:MAX_OUTPUT_CHARS], "stderr": proc.stderr[:MAX_OUTPUT_CHARS], "code": proc.returncode})

            if path == "/api/run_code":
                lang = str(data.get("lang", "python")).lower()
                code = data.get("code", "")
                if lang not in {"python", "py", "bash", "sh", "javascript", "js", "node"}:
                    return self.send_error_json("Supported languages: Python, Bash, JavaScript.")
                if not isinstance(code, str) or len(code) > 250000:
                    return self.send_error_json("Code is missing or too large.")
                runner = "bash" if lang in {"bash", "sh"} else ("node" if lang in {"javascript", "js", "node"} else "python3")
                if not shutil.which(runner):
                    return self.send_json({"stdout": "", "stderr": f"{runner} is not installed.", "code": 127})
                suffix = ".sh" if runner == "bash" else (".js" if runner == "node" else ".py")
                temp_name = f"_vibesec_run_{uuid.uuid4().hex}{suffix}"
                temp_path = safe_workspace_path(temp_name)
                try:
                    temp_path.write_text(code, encoding="utf-8")
                    proc = subprocess.run([runner, str(temp_path)], cwd=WORKSPACE, capture_output=True, text=True, timeout=30)
                    return self.send_json({"stdout": proc.stdout[:MAX_OUTPUT_CHARS], "stderr": proc.stderr[:MAX_OUTPUT_CHARS], "code": proc.returncode})
                finally:
                    try:
                        temp_path.unlink(missing_ok=True)
                    except OSError:
                        pass

            if path in {"/save_code", "/api/file_save"}:
                filename = str(data.get("filename", ""))
                code = data.get("code", "")
                if not isinstance(code, str) or len(code.encode("utf-8")) > MAX_FILE_BYTES:
                    return self.send_error_json("File content exceeds the 2 MB limit.", 413)
                fpath = safe_workspace_path(filename)
                fpath.write_text(code, encoding="utf-8")
                return self.send_json({"status": f"Saved {fpath.name}"})

            if path == "/api/file_delete":
                fpath = safe_workspace_path(str(data.get("filename", "")))
                if fpath.is_file() and not fpath.is_symlink():
                    fpath.unlink()
                return self.send_json({"status": "Deleted"})

            if path == "/api/repeater":
                result = send_http_repeater(
                    str(data.get("method", "GET")), str(data.get("url", "")),
                    str(data.get("headers", "")), str(data.get("body", "")),
                )
                return self.send_json(result)

            if path == "/api/intel_add":
                db_exec(
                    "INSERT INTO intel (ts, severity, title, details, target) VALUES (?,?,?,?,?)",
                    (now_string(), str(data.get("severity", "INFO"))[:20], str(data.get("title", "Finding"))[:200], str(data.get("details", ""))[:12000], str(data.get("target", ""))[:500]),
                )
                return self.send_json({"status": "Added"})

            if path == "/api/kv":
                key = str(data.get("k", "")).strip()[:120]
                value = data.get("v", "")
                if not key or not isinstance(value, str) or len(value) > 12000:
                    return self.send_error_json("A key and text value are required (maximum 12,000 characters).")
                db_exec("INSERT OR REPLACE INTO kv_store (k, v) VALUES (?,?)", (key, value))
                return self.send_json({"status": "Saved"})

            if path == "/api/clear":
                table = str(data.get("table", "messages"))
                if table not in {"messages", "intel", "repeater_history"}:
                    return self.send_error_json("Unsupported table.")
                db_exec(f"DELETE FROM {table}")
                return self.send_json({"status": "Cleared"})

            if path == "/api/keys":
                save_keys(data)
                return self.send_json({"status": "Keys updated", "keys": public_key_status()})

            return self.send_error_json("Not found.", 404)
        except subprocess.TimeoutExpired:
            return self.send_json({"stdout": "", "stderr": "Command timed out after 30 seconds.", "code": 124})
        except ValueError as exc:
            return self.send_error_json(str(exc), 400)
        except json.JSONDecodeError:
            return self.send_error_json("Invalid JSON body.", 400)
        except Exception as exc:
            return self.send_error_json(f"Server error: {exc}", 500)

    def log_message(self, fmt, *args):
        # Keep the terminal output quiet; runtime errors are returned to the local UI.
        return


def main() -> None:
    if HOST not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit("For safety, VibeSec binds to loopback only. Set VIBESEC_HOST=127.0.0.1.")
    server = ThreadingHTTPServer((HOST, PORT), VibeSecHandler)
    server.daemon_threads = True
    print(f"⚡ VibeSec AI Studio v{VERSION} running at http://localhost:{PORT}")
    print(f"Workspace: {WORKSPACE}")
    print("Local-only server. Do not expose this port to your network or the public internet.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down VibeSec AI Studio...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
