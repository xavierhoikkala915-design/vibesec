from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import re
import sqlite3
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from ..config import DATA_DIR


MAX_IMPORT_BYTES = 5 * 1024 * 1024
ASSET_ICONS = {
    "network_host": "🖥️",
    "web_app": "🌐",
    "router": "📡",
    "workstation": "💻",
    "service": "⚙️",
    "non_device": "📄",
}


class EngagementStore:
    """Additive local engagement store for VibeSec 4.2.

    Existing VibeSec 3.3 projects, findings, and workflow history are not
    migrated or modified. This store uses its own SQLite file.
    """

    def __init__(self, path: Path | None = None):
        self.path = path or (DATA_DIR / "vibesec_v42.db")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS engagements (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    client TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS assets (
                    id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    asset_type TEXT NOT NULL,
                    address TEXT NOT NULL DEFAULT '',
                    label TEXT NOT NULL DEFAULT '',
                    icon TEXT NOT NULL DEFAULT '📄',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(engagement_id) REFERENCES engagements(id)
                );
                CREATE INDEX IF NOT EXISTS idx_v42_assets_engagement ON assets(engagement_id);
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    asset_id TEXT,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    cvss REAL,
                    confidence TEXT NOT NULL,
                    status TEXT NOT NULL,
                    cve_id TEXT NOT NULL DEFAULT '',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    evidence_json TEXT NOT NULL DEFAULT '{}',
                    description TEXT NOT NULL DEFAULT '',
                    recommendation TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'manual',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(engagement_id) REFERENCES engagements(id),
                    FOREIGN KEY(asset_id) REFERENCES assets(id)
                );
                CREATE INDEX IF NOT EXISTS idx_v42_findings_engagement ON findings(engagement_id);
                CREATE TABLE IF NOT EXISTS notes (
                    id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    asset_id TEXT,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    note_type TEXT NOT NULL DEFAULT 'note',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(engagement_id) REFERENCES engagements(id)
                );
                CREATE TABLE IF NOT EXISTS scan_runs (
                    id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    asset_id TEXT,
                    tool TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    status TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    started_at REAL NOT NULL,
                    finished_at REAL,
                    output_summary TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY(engagement_id) REFERENCES engagements(id)
                );
                CREATE INDEX IF NOT EXISTS idx_v42_scan_dedup
                    ON scan_runs(engagement_id, asset_id, tool, profile, started_at);
                CREATE TABLE IF NOT EXISTS evidence_attachments (
                    id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    asset_id TEXT,
                    finding_id TEXT,
                    filename TEXT NOT NULL,
                    media_type TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    storage_name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(engagement_id) REFERENCES engagements(id),
                    FOREIGN KEY(asset_id) REFERENCES assets(id),
                    FOREIGN KEY(finding_id) REFERENCES findings(id)
                );
                CREATE INDEX IF NOT EXISTS idx_v42_evidence_engagement
                    ON evidence_attachments(engagement_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_v42_evidence_asset
                    ON evidence_attachments(asset_id);
                CREATE INDEX IF NOT EXISTS idx_v42_evidence_finding
                    ON evidence_attachments(finding_id);
            """)

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA journal_mode=WAL")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def _now() -> str:
        return time.strftime("%Y-%m-%d %H:%M:%S")

    @staticmethod
    def _json(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False, default=str)

    def create_engagement(self, name: str, client: str = "", notes: str = "") -> dict:
        name = str(name or "").strip()[:120]
        if not name:
            raise ValueError("Engagement name is required.")
        now = self._now()
        row = {
            "id": uuid.uuid4().hex,
            "name": name,
            "client": str(client or "").strip()[:160],
            "notes": str(notes or "")[:8000],
            "status": "active",
            "created_at": now,
            "updated_at": now,
        }
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO engagements (id,name,client,notes,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?)",
                tuple(row[key] for key in ("id", "name", "client", "notes", "status", "created_at", "updated_at")),
            )
        return row

    def list_engagements(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM engagements ORDER BY updated_at DESC")
            return [dict(row) for row in rows]

    def _require_engagement(self, conn: sqlite3.Connection, engagement_id: str) -> None:
        row = conn.execute("SELECT id FROM engagements WHERE id=?", (str(engagement_id),)).fetchone()
        if row is None:
            raise ValueError("Engagement does not exist.")

    def add_asset(
        self,
        engagement_id: str,
        address: str,
        asset_type: str = "network_host",
        label: str = "",
        metadata: dict | None = None,
    ) -> dict:
        asset_type = str(asset_type or "network_host").lower()
        if asset_type not in ASSET_ICONS:
            raise ValueError("Unsupported asset type.")
        address = str(address or "").strip()[:500]
        label = str(label or "").strip()[:160]
        if not address and asset_type != "non_device":
            raise ValueError("An asset address or identifier is required.")
        if not isinstance(metadata or {}, dict):
            raise ValueError("Asset metadata must be an object.")
        now = self._now()
        row = {
            "id": uuid.uuid4().hex,
            "engagement_id": str(engagement_id),
            "asset_type": asset_type,
            "address": address,
            "label": label,
            "icon": ASSET_ICONS[asset_type],
            "metadata": metadata or {},
            "created_at": now,
        }
        with self._connect() as conn:
            self._require_engagement(conn, engagement_id)
            conn.execute(
                "INSERT INTO assets (id,engagement_id,asset_type,address,label,icon,metadata_json,created_at) VALUES (?,?,?,?,?,?,?,?)",
                (row["id"], row["engagement_id"], row["asset_type"], row["address"], row["label"],
                 row["icon"], self._json(row["metadata"]), now),
            )
        return row

    def list_assets(self, engagement_id: str) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM assets WHERE engagement_id=? ORDER BY created_at DESC", (str(engagement_id),))
            result = []
            for row in rows:
                item = dict(row)
                item["metadata"] = json.loads(item.pop("metadata_json"))
                result.append(item)
            return result

    def move_asset(self, asset_id: str, destination_engagement_id: str) -> bool:
        with self._connect() as conn:
            self._require_engagement(conn, destination_engagement_id)
            cursor = conn.execute(
                "UPDATE assets SET engagement_id=? WHERE id=?",
                (str(destination_engagement_id), str(asset_id)),
            )
            if cursor.rowcount:
                # Keep all asset-linked records together when an asset moves
                # between engagements, matching PenPeeper's device reassignment.
                for table in ("findings", "notes", "scan_runs", "evidence_attachments"):
                    conn.execute(
                        f"UPDATE {table} SET engagement_id=? WHERE asset_id=?",
                        (str(destination_engagement_id), str(asset_id)),
                    )
            return cursor.rowcount > 0

    def add_finding(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("Finding must be an object.")
        title = str(payload.get("title", "")).strip()[:240]
        if not title:
            raise ValueError("Finding title is required.")
        severity = str(payload.get("severity", "info")).lower()
        if severity not in {"critical", "high", "medium", "low", "info"}:
            raise ValueError("Unsupported severity.")
        cvss = payload.get("cvss")
        if cvss not in {None, ""}:
            cvss = float(cvss)
            if not 0 <= cvss <= 10:
                raise ValueError("CVSS must be between 0.0 and 10.0.")
        status = str(payload.get("status", "needs_verification")).lower()
        if status not in {"incomplete", "needs_verification", "in_progress", "confirmed", "false_positive", "resolved"}:
            raise ValueError("Unsupported finding status.")
        tags = payload.get("tags", [])
        if not isinstance(tags, list):
            raise ValueError("Finding tags must be a list.")
        tags = sorted({str(tag).strip().lower()[:40] for tag in tags if str(tag).strip()})[:30]
        evidence = payload.get("evidence", {})
        if not isinstance(evidence, (dict, list)):
            raise ValueError("Evidence must be an object or list.")
        cve_id = str(payload.get("cve_id", "")).upper().strip()
        if cve_id and not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
            raise ValueError("CVE identifier is not valid.")
        now = self._now()
        row = {
            "id": uuid.uuid4().hex,
            "engagement_id": str(payload.get("engagement_id", "")),
            "asset_id": str(payload.get("asset_id", "")) or None,
            "title": title,
            "severity": severity,
            "cvss": cvss,
            "confidence": str(payload.get("confidence", "needs verification"))[:50],
            "status": status,
            "cve_id": cve_id,
            "tags": tags,
            "evidence": evidence,
            "description": str(payload.get("description", ""))[:8000],
            "recommendation": str(payload.get("recommendation", ""))[:5000],
            "source": str(payload.get("source", "manual"))[:60],
            "created_at": now,
            "updated_at": now,
        }
        with self._connect() as conn:
            self._require_engagement(conn, row["engagement_id"])
            if row["asset_id"]:
                asset = conn.execute("SELECT id FROM assets WHERE id=? AND engagement_id=?", (row["asset_id"], row["engagement_id"])).fetchone()
                if asset is None:
                    raise ValueError("Finding asset must belong to the selected engagement.")
            conn.execute(
                """INSERT INTO findings
                (id,engagement_id,asset_id,title,severity,cvss,confidence,status,cve_id,tags_json,evidence_json,description,recommendation,source,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (row["id"], row["engagement_id"], row["asset_id"], row["title"], row["severity"], row["cvss"],
                 row["confidence"], row["status"], row["cve_id"], self._json(tags), self._json(evidence),
                 row["description"], row["recommendation"], row["source"], now, now),
            )
        return row

    def update_finding(self, finding_id: str, updates: dict) -> dict | None:
        """Update reviewed finding fields while retaining engagement ownership."""
        if not isinstance(updates, dict):
            raise ValueError("Finding updates must be an object.")
        allowed = {
            "title", "severity", "cvss", "confidence", "status",
            "cve_id", "tags", "evidence", "description", "recommendation",
        }
        if not updates or any(key not in allowed for key in updates):
            raise ValueError("Unsupported or empty finding update.")
        clean = {}
        if "title" in updates:
            title = str(updates["title"]).strip()[:240]
            if not title:
                raise ValueError("Finding title cannot be empty.")
            clean["title"] = title
        if "severity" in updates:
            severity = str(updates["severity"]).lower()
            if severity not in {"critical", "high", "medium", "low", "info"}:
                raise ValueError("Unsupported severity.")
            clean["severity"] = severity
        if "cvss" in updates:
            cvss = updates["cvss"]
            if cvss in {None, ""}:
                clean["cvss"] = None
            else:
                cvss = float(cvss)
                if not 0 <= cvss <= 10:
                    raise ValueError("CVSS must be between 0.0 and 10.0.")
                clean["cvss"] = cvss
        if "confidence" in updates:
            confidence = str(updates["confidence"]).strip()[:50]
            if not confidence:
                raise ValueError("Confidence cannot be empty.")
            clean["confidence"] = confidence
        if "status" in updates:
            status = str(updates["status"]).lower()
            if status not in {"incomplete", "needs_verification", "in_progress", "confirmed", "false_positive", "resolved"}:
                raise ValueError("Unsupported finding status.")
            clean["status"] = status
        if "cve_id" in updates:
            cve = str(updates["cve_id"] or "").upper().strip()
            if cve and not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
                raise ValueError("CVE identifier is not valid.")
            clean["cve_id"] = cve
        if "tags" in updates:
            tags = updates["tags"]
            if not isinstance(tags, list):
                raise ValueError("Finding tags must be a list.")
            clean["tags_json"] = self._json(sorted({str(tag).strip().lower()[:40] for tag in tags if str(tag).strip()})[:30])
        if "evidence" in updates:
            evidence = updates["evidence"]
            if not isinstance(evidence, (dict, list)):
                raise ValueError("Evidence must be an object or list.")
            clean["evidence_json"] = self._json(evidence)
        if "description" in updates:
            clean["description"] = str(updates["description"])[:8000]
        if "recommendation" in updates:
            clean["recommendation"] = str(updates["recommendation"])[:5000]
        clean["updated_at"] = self._now()
        columns = ", ".join(f"{key}=?" for key in clean)
        with self._connect() as conn:
            conn.execute(
                f"UPDATE findings SET {columns} WHERE id=?",
                (*clean.values(), str(finding_id)),
            )
            row = conn.execute("SELECT * FROM findings WHERE id=?", (str(finding_id),)).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["tags"] = json.loads(item.pop("tags_json"))
        item["evidence"] = json.loads(item.pop("evidence_json"))
        return item

    def search_findings(
        self,
        engagement_id: str | None = None,
        query: str = "",
        severity: str | None = None,
        status: str | None = None,
        tag: str | None = None,
        limit: int = 200,
    ) -> list[dict]:
        where = []
        args: list[Any] = []
        if engagement_id:
            where.append("engagement_id=?")
            args.append(str(engagement_id))
        if query.strip():
            where.append("(title LIKE ? OR description LIKE ? OR cve_id LIKE ?)")
            pattern = "%" + query.strip()[:120] + "%"
            args.extend([pattern, pattern, pattern])
        if severity:
            where.append("severity=?")
            args.append(str(severity).lower())
        if status:
            where.append("status=?")
            args.append(str(status).lower())
        if tag:
            where.append("tags_json LIKE ?")
            args.append('%"' + str(tag).strip().lower()[:40] + '"%')
        sql = "SELECT * FROM findings"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY updated_at DESC LIMIT ?"
        args.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(sql, args)
            result = []
            for row in rows:
                item = dict(row)
                item["tags"] = json.loads(item.pop("tags_json"))
                item["evidence"] = json.loads(item.pop("evidence_json"))
                result.append(item)
            return result

    def link_cve(self, finding_id: str, cve_id: str) -> bool:
        cve = str(cve_id or "").upper().strip()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            raise ValueError("Enter a valid CVE identifier.")
        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE findings SET cve_id=?, updated_at=? WHERE id=?",
                (cve, self._now(), str(finding_id)),
            )
            return cursor.rowcount > 0

    def add_note(
        self,
        engagement_id: str,
        title: str,
        body: str,
        asset_id: str | None = None,
        note_type: str = "note",
        metadata: dict | None = None,
    ) -> dict:
        title = str(title or "").strip()[:160]
        body = str(body or "")
        if not title or not body.strip() or len(body) > 20000:
            raise ValueError("A note needs a title and 1–20,000 characters of content.")
        if not isinstance(metadata or {}, dict):
            raise ValueError("Note metadata must be an object.")
        row = {
            "id": uuid.uuid4().hex, "engagement_id": str(engagement_id),
            "asset_id": str(asset_id or "") or None, "title": title,
            "body": body, "note_type": str(note_type or "note")[:40],
            "metadata": metadata or {}, "created_at": self._now(),
        }
        with self._connect() as conn:
            self._require_engagement(conn, engagement_id)
            if row["asset_id"]:
                found = conn.execute("SELECT id FROM assets WHERE id=? AND engagement_id=?", (row["asset_id"], row["engagement_id"])).fetchone()
                if found is None:
                    raise ValueError("Note asset must belong to the selected engagement.")
            conn.execute(
                "INSERT INTO notes (id,engagement_id,asset_id,title,body,note_type,metadata_json,created_at) VALUES (?,?,?,?,?,?,?,?)",
                (row["id"], row["engagement_id"], row["asset_id"], row["title"], row["body"], row["note_type"], self._json(row["metadata"]), row["created_at"]),
            )
        return row

    def list_notes(self, engagement_id: str, limit: int = 200) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM notes WHERE engagement_id=? ORDER BY created_at DESC LIMIT ?",
                (str(engagement_id), max(1, min(int(limit), 500))),
            )
            result = []
            for row in rows:
                item = dict(row)
                item["metadata"] = json.loads(item.pop("metadata_json"))
                result.append(item)
            return result

    def _evidence_directory(self) -> Path:
        return self.path.parent / (self.path.name + ".evidence")

    def _evidence_path(self, storage_name: str) -> Path:
        name = str(storage_name or "")
        if not re.fullmatch(r"[a-f0-9]{32}\.(?:png|jpg|jpeg|webp|txt|log|json|csv|pdf)", name):
            raise ValueError("Evidence storage identifier is invalid.")
        root = self._evidence_directory().resolve()
        candidate = (root / name).resolve()
        if candidate.parent != root:
            raise ValueError("Evidence path is outside the evidence directory.")
        return candidate

    def add_evidence_attachment(
        self,
        engagement_id: str,
        filename: str,
        data: bytes,
        *,
        asset_id: str | None = None,
        finding_id: str | None = None,
        media_type: str | None = None,
        description: str = "",
    ) -> dict:
        """Store a bounded evidence file under a generated name and link it to an engagement."""
        allowed_types = {
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".webp": "image/webp",
            ".txt": "text/plain",
            ".log": "text/plain",
            ".json": "application/json",
            ".csv": "text/csv",
            ".pdf": "application/pdf",
        }
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise ValueError("Evidence content must be bytes.")
        raw = bytes(data)
        if not raw or len(raw) > 5 * 1024 * 1024:
            raise ValueError("Evidence attachment must be between 1 byte and 5 MB.")
        safe_filename = str(filename or "").replace("\\", "/").split("/")[-1]
        safe_filename = "".join(ch for ch in safe_filename if ch.isprintable() and ch not in "\x00<>:\"|?*")
        safe_filename = safe_filename.strip().strip(".")[:160]
        suffix = Path(safe_filename).suffix.lower()
        if suffix not in allowed_types:
            raise ValueError("Supported evidence files are PNG, JPEG, WebP, TXT, LOG, JSON, CSV, and PDF.")
        expected_type = allowed_types[suffix]
        chosen_type = str(media_type or expected_type).split(";", 1)[0].strip().lower()
        if chosen_type != expected_type:
            raise ValueError("Evidence media type does not match the allowed filename type.")
        clean_description = str(description or "").strip()[:1000]
        clean_asset_id = str(asset_id or "") or None
        clean_finding_id = str(finding_id or "") or None
        attachment_id = uuid.uuid4().hex
        storage_name = attachment_id + suffix
        storage_path = self._evidence_path(storage_name)
        created_at = self._now()
        row = {
            "id": attachment_id,
            "engagement_id": str(engagement_id),
            "asset_id": clean_asset_id,
            "finding_id": clean_finding_id,
            "filename": safe_filename or ("evidence" + suffix),
            "media_type": chosen_type,
            "size_bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "storage_name": storage_name,
            "description": clean_description,
            "created_at": created_at,
        }
        temp_name = None
        try:
            with self._connect() as conn:
                self._require_engagement(conn, row["engagement_id"])
                if clean_asset_id:
                    found = conn.execute(
                        "SELECT id FROM assets WHERE id=? AND engagement_id=?",
                        (clean_asset_id, row["engagement_id"]),
                    ).fetchone()
                    if found is None:
                        raise ValueError("Evidence asset must belong to the selected engagement.")
                if clean_finding_id:
                    found = conn.execute(
                        "SELECT id,asset_id FROM findings WHERE id=? AND engagement_id=?",
                        (clean_finding_id, row["engagement_id"]),
                    ).fetchone()
                    if found is None:
                        raise ValueError("Evidence finding must belong to the selected engagement.")
                    finding_asset_id = str(found["asset_id"] or "")
                    if clean_asset_id and finding_asset_id and finding_asset_id != clean_asset_id:
                        raise ValueError("Evidence asset link conflicts with the selected finding's asset.")
                storage_path.parent.mkdir(parents=True, exist_ok=True)
                fd, temp_name = tempfile.mkstemp(prefix=".evidence-", suffix=".tmp", dir=storage_path.parent)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(raw)
                os.chmod(temp_name, 0o600)
                os.replace(temp_name, storage_path)
                temp_name = None
                conn.execute(
                    """INSERT INTO evidence_attachments
                    (id,engagement_id,asset_id,finding_id,filename,media_type,size_bytes,sha256,storage_name,description,created_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        row["id"], row["engagement_id"], row["asset_id"], row["finding_id"],
                        row["filename"], row["media_type"], row["size_bytes"], row["sha256"],
                        row["storage_name"], row["description"], row["created_at"],
                    ),
                )
        except Exception:
            if temp_name:
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass
            try:
                storage_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        return {key: value for key, value in row.items() if key != "storage_name"}

    def list_evidence_attachments(
        self,
        engagement_id: str,
        *,
        asset_id: str | None = None,
        finding_id: str | None = None,
        limit: int = 200,
    ) -> list[dict]:
        clauses = ["engagement_id=?"]
        args: list[Any] = [str(engagement_id)]
        if asset_id:
            clauses.append("asset_id=?")
            args.append(str(asset_id))
        if finding_id:
            clauses.append("finding_id=?")
            args.append(str(finding_id))
        args.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id,engagement_id,asset_id,finding_id,filename,media_type,size_bytes,sha256,description,created_at "
                "FROM evidence_attachments WHERE " + " AND ".join(clauses) + " ORDER BY created_at DESC LIMIT ?",
                args,
            )
            return [dict(row) for row in rows]

    def read_evidence_attachment(self, engagement_id: str, attachment_id: str) -> tuple[dict, bytes] | None:
        """Read only an attachment owned by the supplied engagement and verify its digest."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM evidence_attachments WHERE id=? AND engagement_id=?",
                (str(attachment_id), str(engagement_id)),
            ).fetchone()
        if row is None:
            return None
        item = dict(row)
        file_path = self._evidence_path(item["storage_name"])
        try:
            raw = file_path.read_bytes()
        except OSError as exc:
            raise ValueError("Evidence file is missing or unreadable.") from exc
        if len(raw) != item["size_bytes"] or hashlib.sha256(raw).hexdigest() != item["sha256"]:
            raise ValueError("Evidence file integrity check failed.")
        metadata = {key: value for key, value in item.items() if key != "storage_name"}
        return metadata, raw

    def delete_evidence_attachment(self, engagement_id: str, attachment_id: str) -> bool:
        """Delete an attachment record and its file, restricted to its engagement."""
        storage_name = None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT storage_name FROM evidence_attachments WHERE id=? AND engagement_id=?",
                (str(attachment_id), str(engagement_id)),
            ).fetchone()
            if row is None:
                return False
            storage_name = row["storage_name"]
            conn.execute(
                "DELETE FROM evidence_attachments WHERE id=? AND engagement_id=?",
                (str(attachment_id), str(engagement_id)),
            )
        self._evidence_path(storage_name).unlink(missing_ok=True)
        return True

    def export_evidence_attachments(
        self,
        engagement_id: str,
        *,
        max_total_bytes: int = 5 * 1024 * 1024,
    ) -> list[dict]:
        """Return verified Base64 evidence rows for an encrypted project bundle."""
        attachments = self.list_evidence_attachments(engagement_id, limit=500)
        exported: list[dict] = []
        total_bytes = 0
        for metadata in attachments:
            result = self.read_evidence_attachment(engagement_id, metadata["id"])
            if result is None:
                raise ValueError("An evidence attachment disappeared during project export.")
            verified_metadata, raw = result
            total_bytes += len(raw)
            if total_bytes > max_total_bytes:
                raise ValueError("Project evidence attachments exceed the 5 MB encrypted-bundle limit.")
            exported.append({
                **verified_metadata,
                "data_b64": base64.b64encode(raw).decode("ascii"),
            })
        return exported

    def import_evidence_attachments(
        self,
        engagement_id: str,
        attachments: list,
        *,
        asset_id_map: dict[str, str] | None = None,
        finding_id_map: dict[str, str] | None = None,
        max_total_bytes: int = 5 * 1024 * 1024,
    ) -> int:
        """Restore attachment rows from a decrypted bundle after validating all content."""
        if not isinstance(attachments, list) or len(attachments) > 500:
            raise ValueError("Project evidence must be a list of at most 500 attachments.")
        asset_id_map = asset_id_map or {}
        finding_id_map = finding_id_map or {}
        prepared: list[tuple[dict, bytes]] = []
        total_bytes = 0
        for row in attachments:
            if not isinstance(row, dict):
                raise ValueError("Project evidence attachment metadata is invalid.")
            encoded = row.get("data_b64")
            if not isinstance(encoded, str) or len(encoded) > 7 * 1024 * 1024:
                raise ValueError("Project evidence attachment data is missing or too large.")
            try:
                raw = base64.b64decode(encoded, validate=True)
            except (ValueError, TypeError) as exc:
                raise ValueError("Project evidence attachment Base64 is invalid.") from exc
            total_bytes += len(raw)
            if not raw or total_bytes > max_total_bytes:
                raise ValueError("Project evidence attachments exceed the 5 MB import limit.")
            expected_hash = str(row.get("sha256") or "").lower()
            if expected_hash and hashlib.sha256(raw).hexdigest() != expected_hash:
                raise ValueError("Project evidence attachment integrity check failed.")
            old_asset_id = str(row.get("asset_id") or "")
            old_finding_id = str(row.get("finding_id") or "")
            if old_asset_id and old_asset_id not in asset_id_map:
                raise ValueError("Project evidence references an asset that was not imported.")
            if old_finding_id and old_finding_id not in finding_id_map:
                raise ValueError("Project evidence references a finding that was not imported.")
            prepared.append((row, raw))

        for row, raw in prepared:
            self.add_evidence_attachment(
                engagement_id,
                str(row.get("filename") or "evidence.txt"),
                raw,
                asset_id=asset_id_map.get(str(row.get("asset_id") or "")),
                finding_id=finding_id_map.get(str(row.get("finding_id") or "")),
                media_type=str(row.get("media_type") or "") or None,
                description=str(row.get("description") or ""),
            )
        return len(prepared)

    def begin_scan(
        self,
        engagement_id: str,
        asset_id: str | None,
        tool: str,
        profile: str,
        cooldown_seconds: int = 900,
    ) -> dict:
        tool = str(tool or "").strip()[:60]
        profile = str(profile or "").strip()[:80]
        if not tool or not profile:
            raise ValueError("A scan needs a tool and a reviewed profile.")
        now = time.time()
        fingerprint = hashlib.sha256(f"{engagement_id}|{asset_id or ''}|{tool}|{profile}".encode()).hexdigest()
        cutoff = now - max(30, min(int(cooldown_seconds), 86400))
        with self._connect() as conn:
            self._require_engagement(conn, engagement_id)
            if asset_id:
                found = conn.execute("SELECT id FROM assets WHERE id=? AND engagement_id=?", (str(asset_id), str(engagement_id))).fetchone()
                if found is None:
                    raise ValueError("Scan asset must belong to the selected engagement.")
            existing = conn.execute(
                """SELECT id,status,started_at FROM scan_runs
                WHERE engagement_id=? AND COALESCE(asset_id,'')=COALESCE(?,'')
                AND tool=? AND profile=? AND started_at>=?
                ORDER BY started_at DESC LIMIT 1""",
                (str(engagement_id), str(asset_id or "") or None, tool, profile, cutoff),
            ).fetchone()
            if existing:
                return {"started": False, "reason": "duplicate_recent_scan", "existing_scan_id": existing["id"], "existing_status": existing["status"]}
            row = {
                "id": uuid.uuid4().hex, "engagement_id": str(engagement_id),
                "asset_id": str(asset_id or "") or None, "tool": tool,
                "profile": profile, "status": "running",
                "fingerprint": fingerprint, "started_at": now,
            }
            conn.execute(
                "INSERT INTO scan_runs (id,engagement_id,asset_id,tool,profile,status,fingerprint,started_at) VALUES (?,?,?,?,?,?,?,?)",
                (row["id"], row["engagement_id"], row["asset_id"], tool, profile, "running", fingerprint, now),
            )
        return {"started": True, **row}

    def finish_scan(self, scan_id: str, status: str, output_summary: str = "") -> bool:
        status = str(status).lower()
        if status not in {"completed", "failed", "cancelled", "imported", "timed_out"}:
            raise ValueError("Unsupported scan result status.")
        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE scan_runs SET status=?, finished_at=?, output_summary=? WHERE id=?",
                (status, time.time(), str(output_summary or "")[:4000], str(scan_id)),
            )
            return cursor.rowcount > 0

    def list_scans(self, engagement_id: str, limit: int = 100) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scan_runs WHERE engagement_id=? ORDER BY started_at DESC LIMIT ?",
                (str(engagement_id), max(1, min(int(limit), 300))),
            )
            return [dict(row) for row in rows]

    def import_external_scan(self, engagement_id: str, format_name: str, content: str) -> dict:
        raw = str(content or "")
        if not raw or len(raw.encode("utf-8")) > MAX_IMPORT_BYTES:
            raise ValueError("Scan import must be between 1 byte and 5 MB.")
        fmt = str(format_name or "").lower()
        if fmt in {"nmap", "nmap_xml", "xml"}:
            hosts = self._parse_nmap_xml(raw)
        elif fmt == "json":
            hosts = self._parse_json_scan(raw)
        elif fmt == "csv":
            hosts = self._parse_csv_scan(raw)
        else:
            raise ValueError("Supported scan imports are Nmap XML, normalized JSON, and CSV.")
        created = []
        for host in hosts:
            created.append(self.add_asset(
                engagement_id,
                host["address"],
                asset_type="network_host",
                label=host.get("hostname", ""),
                metadata={
                    "hostnames": host.get("hostnames", []),
                    "ports": host.get("ports", []),
                    "import_source": fmt,
                    **(host.get("metadata") if isinstance(host.get("metadata"), dict) else {}),
                },
            ))
        return {"imported_assets": len(created), "assets": created, "format": fmt}

    @staticmethod
    def _parse_nmap_xml(raw: str) -> list[dict]:
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            raise ValueError("Nmap XML could not be parsed.") from exc
        if root.tag != "nmaprun":
            raise ValueError("The XML document is not an Nmap scan.")
        hosts = []
        for node in root.findall("host"):
            addresses = node.findall("address")
            address = next((item.attrib.get("addr", "") for item in addresses if item.attrib.get("addrtype") in {"ipv4", "ipv6"}), "")
            if not address:
                continue
            names = [item.attrib.get("name", "")[:253] for item in node.findall("./hostnames/hostname") if item.attrib.get("name")]
            ports = []
            for port in node.findall("./ports/port"):
                state_node = port.find("state")
                state = state_node.attrib.get("state", "") if state_node is not None else ""
                service_node = port.find("service")
                ports.append({
                    "port": int(port.attrib.get("portid", "0")),
                    "protocol": port.attrib.get("protocol", "")[:8],
                    "state": state[:20],
                    "service": (service_node.attrib.get("name", "") if service_node is not None else "")[:80],
                    "product": (service_node.attrib.get("product", "") if service_node is not None else "")[:100],
                    "version": (service_node.attrib.get("version", "") if service_node is not None else "")[:100],
                })
            hosts.append({"address": address, "hostname": names[0] if names else "", "hostnames": names, "ports": ports})
        return hosts

    @staticmethod
    def _parse_json_scan(raw: str) -> list[dict]:
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError("JSON scan data could not be parsed.") from exc
        rows = (
            payload.get("hosts", payload.get("devices", []))
            if isinstance(payload, dict) else []
        )
        if not isinstance(rows, list):
            raise ValueError("JSON scan data must include a hosts or devices array.")

        def clean_text(value: Any, limit: int = 300) -> str:
            return str(value or "").strip()[:limit]

        hosts = []
        for row in rows[:1000]:
            if not isinstance(row, dict):
                continue
            device = row.get("device", {})
            device = device if isinstance(device, dict) else {}
            address = clean_text(
                row.get("address") or row.get("ip") or row.get("host")
                or row.get("ip_address") or device.get("ip_address")
                or device.get("ip") or device.get("address"),
                253,
            )
            if not address:
                continue

            hostname = clean_text(
                row.get("hostname") or device.get("hostname") or device.get("name"),
                253,
            )
            hostnames_raw = row.get("hostnames", [])
            hostnames = [
                clean_text(item, 253)
                for item in hostnames_raw[:50]
                if isinstance(item, str) and clean_text(item, 253)
            ] if isinstance(hostnames_raw, list) else []
            if hostname and hostname not in hostnames:
                hostnames.insert(0, hostname)
            hostnames = hostnames[:50]

            ports_raw = row.get("ports") or row.get("open_ports") or []
            ports = []
            if isinstance(ports_raw, list):
                for port_row in ports_raw[:500]:
                    raw_port = port_row.get("port", 0) if isinstance(port_row, dict) else port_row
                    try:
                        port_number = int(raw_port)
                    except (TypeError, ValueError):
                        continue
                    if not 1 <= port_number <= 65535:
                        continue
                    item = {"port": port_number}
                    if isinstance(port_row, dict):
                        for key, limit in (
                            ("protocol", 8), ("state", 20), ("service", 80),
                            ("product", 100), ("version", 100), ("banner", 1000),
                        ):
                            if port_row.get(key) is not None:
                                item[key] = clean_text(port_row.get(key), limit)
                    ports.append(item)

            metadata: dict[str, Any] = {}
            device_metadata = {}
            for key, limit in (
                ("ip_address", 253), ("name", 253), ("hostname", 253),
                ("os", 120), ("os_version", 120), ("mac_address", 40),
            ):
                if device.get(key) is not None:
                    device_metadata[key] = clean_text(device.get(key), limit)
            if not device_metadata.get("hostname") and device_metadata.get("name"):
                device_metadata["hostname"] = device_metadata["name"]
            if device_metadata:
                metadata["device"] = device_metadata

            for key, limit in (("os", 120), ("os_version", 120), ("ttl", 20)):
                value = row.get(key, device.get(key))
                if value is not None:
                    metadata[key] = clean_text(value, limit)

            smb_rows = row.get("smb_findings")
            if isinstance(smb_rows, list):
                safe_smb = []
                for item in smb_rows[:200]:
                    if not isinstance(item, dict):
                        continue
                    cleaned = {
                        key: clean_text(item.get(key), 120)
                        for key in ("domain", "workgroup", "hostname", "os")
                        if item.get(key) is not None
                    }
                    if cleaned:
                        safe_smb.append(cleaned)
                if safe_smb:
                    metadata["smb_findings"] = safe_smb

            web_rows = row.get("web_findings")
            if isinstance(web_rows, list):
                safe_web = []
                for item in web_rows[:200]:
                    if not isinstance(item, dict):
                        continue
                    cleaned = {
                        key: clean_text(item.get(key), limit)
                        for key, limit in (
                            ("url", 1000), ("server", 200), ("title", 200),
                            ("status", 20),
                        )
                        if item.get(key) is not None
                    }
                    technologies = item.get("technologies")
                    if isinstance(technologies, list):
                        cleaned["technologies"] = [
                            clean_text(value, 120) for value in technologies[:30]
                            if isinstance(value, str) and clean_text(value, 120)
                        ]
                    if cleaned:
                        safe_web.append(cleaned)
                if safe_web:
                    metadata["web_findings"] = safe_web

            banners = row.get("banners")
            if isinstance(banners, list):
                metadata["banners"] = [
                    clean_text(value, 1000) for value in banners[:200]
                    if isinstance(value, str) and clean_text(value, 1000)
                ]

            technologies = row.get("technologies")
            if isinstance(technologies, list):
                metadata["technologies"] = [
                    clean_text(value, 120) for value in technologies[:100]
                    if isinstance(value, str) and clean_text(value, 120)
                ]

            hosts.append({
                "address": address,
                "hostname": hostname,
                "hostnames": hostnames,
                "ports": ports,
                "metadata": metadata,
            })
        return hosts

    @staticmethod
    def _parse_csv_scan(raw: str) -> list[dict]:
        reader = csv.DictReader(io.StringIO(raw))
        grouped: dict[str, dict] = {}
        for row in reader:
            address = str(row.get("address") or row.get("host") or row.get("ip") or "").strip()[:253]
            if not address:
                continue
            host = grouped.setdefault(address, {"address": address, "hostname": "", "hostnames": [], "ports": []})
            port = str(row.get("port", "")).strip()
            if port.isdigit() and 0 < int(port) <= 65535:
                host["ports"].append({
                    "port": int(port),
                    "protocol": str(row.get("protocol", "tcp"))[:8],
                    "state": str(row.get("state", "unknown"))[:20],
                    "service": str(row.get("service", ""))[:80],
                })
        return list(grouped.values())
