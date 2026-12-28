from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing, contextmanager
import uuid
from typing import Any

from .config import DATA_DIR

DB_PATH = DATA_DIR / "vibesec_v33.db"


class Store:
    def __init__(self):
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(DB_PATH, timeout=15)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS projects (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                origin TEXT NOT NULL,
                created_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active'
            );
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                project_id TEXT,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence TEXT NOT NULL,
                status TEXT NOT NULL,
                url TEXT NOT NULL,
                description TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(project_id) REFERENCES projects(id)
            );
            CREATE TABLE IF NOT EXISTS workflow_history (
                id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                step_count INTEGER NOT NULL,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS snippets (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                language TEXT NOT NULL,
                source TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """)
            conn.commit()

    @staticmethod
    def _now() -> str:
        return time.strftime("%Y-%m-%d %H:%M:%S")

    @contextmanager
    def _connect(self):
        """Provide a transaction-scoped connection and always close it on exit."""
        conn = sqlite3.connect(DB_PATH, timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=15000")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def projects(self) -> list[dict]:
        with self._connect() as conn:
            return [dict(row) for row in conn.execute("SELECT * FROM projects ORDER BY created_at DESC")]

    def add_project(self, name: str, origin: str) -> dict:
        name = str(name).strip()[:120]
        if not name:
            raise ValueError("Project name is required.")
        row = {"id": uuid.uuid4().hex, "name": name, "origin": origin, "created_at": self._now(), "status": "active"}
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO projects (id,name,origin,created_at,status) VALUES (?,?,?,?,?)",
                (row["id"], row["name"], row["origin"], row["created_at"], row["status"]),
            )
            conn.commit()
        return row

    def findings(self, limit: int = 100) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM findings ORDER BY created_at DESC LIMIT ?", (max(1, min(limit, 300)),))
            result = []
            for row in rows:
                item = dict(row)
                item["evidence"] = json.loads(item.pop("evidence_json"))
                result.append(item)
            return result

    def add_finding(self, payload: dict[str, Any]) -> dict:
        title = str(payload.get("title", "")).strip()[:200]
        if not title:
            raise ValueError("Finding title is required.")
        severity = str(payload.get("severity", "info")).lower()
        if severity not in {"critical", "high", "medium", "low", "info"}:
            raise ValueError("Severity must be critical, high, medium, low, or info.")
        evidence = payload.get("evidence", {})
        if not isinstance(evidence, (dict, list)):
            raise ValueError("Evidence must be structured JSON.")
        row = {
            "id": uuid.uuid4().hex,
            "project_id": str(payload.get("project_id", ""))[:64] or None,
            "title": title,
            "severity": severity,
            "confidence": str(payload.get("confidence", "needs verification"))[:50],
            "status": str(payload.get("status", "needs verification"))[:50],
            "url": str(payload.get("url", ""))[:1500],
            "description": str(payload.get("description", ""))[:8000],
            "evidence": evidence,
            "recommendation": str(payload.get("recommendation", ""))[:5000],
            "created_at": self._now(),
        }
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO findings (id,project_id,title,severity,confidence,status,url,description,evidence_json,recommendation,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (row["id"], row["project_id"], row["title"], row["severity"], row["confidence"],
                 row["status"], row["url"], row["description"], json.dumps(evidence, ensure_ascii=False),
                 row["recommendation"], row["created_at"]),
            )
            conn.commit()
        return row

    def add_workflow(self, result: dict) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO workflow_history (id,status,step_count,result_json,created_at) VALUES (?,?,?,?,?)",
                (uuid.uuid4().hex, str(result.get("status", "")), int(result.get("completed_steps", 0)),
                 json.dumps(result, ensure_ascii=False, default=str), self._now()),
            )
            conn.commit()

    def workflows(self, limit: int = 50) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM workflow_history ORDER BY created_at DESC LIMIT ?", (max(1, min(limit, 200)),))
            return [dict(row) for row in rows]

    def snippets(self, limit: int = 100) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id,name,description,language,source,created_at,updated_at FROM snippets ORDER BY updated_at DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            )
            return [dict(row) for row in rows]

    def add_snippet(self, name: str, source: str, description: str = "", language: str = "javascript") -> dict:
        name = str(name).strip()[:100]
        source = str(source)
        language = str(language).lower().strip()
        if not name:
            raise ValueError("Snippet name is required.")
        if not source.strip() or len(source) > 24000:
            raise ValueError("Snippet source must contain 1–24,000 characters.")
        if language != "javascript":
            raise ValueError("Only JavaScript snippets are supported in this preview.")
        now = self._now()
        row = {
            "id": uuid.uuid4().hex,
            "name": name,
            "description": str(description)[:500],
            "language": language,
            "source": source,
            "created_at": now,
            "updated_at": now,
        }
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO snippets (id,name,description,language,source,created_at,updated_at) VALUES (?,?,?,?,?,?,?)",
                (row["id"], row["name"], row["description"], row["language"], row["source"], now, now),
            )
            conn.commit()
        return row

    def delete_snippet(self, snippet_id: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM snippets WHERE id = ?", (str(snippet_id)[:64],))
            conn.commit()
            return cursor.rowcount > 0
