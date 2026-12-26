#!/usr/bin/env python3
"""VibeSec in-place updater. Uses only Python's standard library."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any

APP_NAME = "VibeSec AI Studio"
APP_DIR = Path(__file__).resolve().parent
CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config"))) / "vibesec"
CONFIG_FILE = CONFIG_DIR / "updater.json"
BACKUP_ROOT = Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share"))) / "vibesec" / "backups"
DEFAULT_PORT = int(os.environ.get("VIBESEC_PORT", "8888"))
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_FILE_BYTES = 12 * 1024 * 1024
MAX_FILES = 80
USER_AGENT = "VibeSec-Updater/1.0"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def valid_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "https" and parsed.netloc:
        return True
    # Plain HTTP is allowed only for loopback testing, never for public hosts.
    return parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}


def request_bytes(url: str, limit: int, token: str = "") -> bytes:
    if not valid_url(url):
        raise ValueError(f"Refusing insecure or invalid URL: {url}")
    parsed = urllib.parse.urlparse(url)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json, application/octet-stream, */*"}
    # Private GitHub repositories are fetched through the authenticated Contents API.
    # Requesting the raw media type returns file bytes instead of a JSON/base64 wrapper.
    if parsed.hostname == "api.github.com" and "/contents/" in parsed.path:
        headers["Accept"] = "application/vnd.github.raw"
        headers["X-GitHub-Api-Version"] = "2022-11-28"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=25) as response:
        final_url = response.geturl()
        if not valid_url(final_url):
            raise ValueError("The update server redirected to an insecure URL; update cancelled.")
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"Download exceeded the size limit ({limit:,} bytes).")
    return data


def load_config() -> dict[str, Any]:
    try:
        value = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Cannot read updater config {CONFIG_FILE}: {exc}") from exc


def save_config(manifest_url: str) -> None:
    if not valid_url(manifest_url):
        raise ValueError("Use an HTTPS manifest URL (HTTP is allowed only for localhost testing).")
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    payload = {"manifest_url": manifest_url.strip(), "configured_at": time.strftime("%Y-%m-%d %H:%M:%S")}
    temp = CONFIG_FILE.with_suffix(".tmp")
    temp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(temp, 0o600)
    except OSError:
        pass
    temp.replace(CONFIG_FILE)
    try:
        os.chmod(CONFIG_FILE, 0o600)
    except OSError:
        pass


def current_version() -> str:
    backend = APP_DIR / "vibesec_studio_v3.py"
    try:
        source = backend.read_text(encoding="utf-8")
    except OSError:
        return "unknown"
    match = re.search(r'^VERSION\s*=\s*[\"\']([^\"\']+)', source, re.MULTILINE)
    return match.group(1) if match else "unknown"


def check_server(port: int) -> bool:
    url = f"http://127.0.0.1:{port}/api/health"
    try:
        raw = request_bytes(url, 64 * 1024)
        data = json.loads(raw.decode("utf-8"))
        return isinstance(data, dict) and "version" in data and "database" in data
    except (OSError, ValueError, urllib.error.URLError, json.JSONDecodeError, socket.timeout):
        return False


def safe_relative_path(raw_path: Any) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("Manifest contains an empty file path.")
    if "\\" in raw_path:
        raise ValueError(f"Invalid path separator in manifest path: {raw_path}")
    rel = PurePosixPath(raw_path)
    if not rel.parts or rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
        raise ValueError(f"Unsafe path in update manifest: {raw_path}")
    blocked_parts = {"workspace", "backups", ".git", "__pycache__"}
    if any(part.lower() in blocked_parts for part in rel.parts):
        raise ValueError(f"Update manifest may not replace protected path: {raw_path}")
    name = rel.name.lower()
    if name.endswith((".db", ".sqlite", ".sqlite3")) or name in {"auth.json", ".env", "updater.json"}:
        raise ValueError(f"Update manifest may not replace private data: {raw_path}")
    target = (APP_DIR / Path(*rel.parts)).resolve()
    root = APP_DIR.resolve()
    if target != root and root not in target.parents:
        raise ValueError(f"Update path escapes the application folder: {raw_path}")
    return Path(*rel.parts)


def fetch_manifest(manifest_url: str, token: str) -> tuple[dict[str, Any], str]:
    raw = request_bytes(manifest_url, MAX_MANIFEST_BYTES, token)
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Update manifest is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("app") != APP_NAME:
        raise ValueError("This manifest is not for VibeSec AI Studio.")
    version = manifest.get("version")
    files = manifest.get("files")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("Manifest is missing a valid version string.")
    if not isinstance(files, list) or not files or len(files) > MAX_FILES:
        raise ValueError(f"Manifest must contain between 1 and {MAX_FILES} files.")
    return manifest, manifest_url


def plan_updates(manifest: dict[str, Any], manifest_url: str) -> list[dict[str, Any]]:
    plan = []
    seen = set()
    base = manifest_url.rsplit("/", 1)[0] + "/"
    for entry in manifest["files"]:
        if not isinstance(entry, dict):
            raise ValueError("Invalid file entry in update manifest.")
        rel = safe_relative_path(entry.get("path"))
        rel_text = rel.as_posix()
        if rel_text in seen:
            raise ValueError(f"Duplicate path in update manifest: {rel_text}")
        seen.add(rel_text)
        expected = entry.get("sha256", "")
        if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
            raise ValueError(f"Invalid SHA-256 value for {rel_text}.")
        target = APP_DIR / rel
        current = sha256_file(target) if target.is_file() and not target.is_symlink() else None
        if current and current.lower() == expected.lower():
            continue
        file_url = entry.get("url")
        if not file_url:
            file_url = urllib.parse.urljoin(base, urllib.parse.quote(rel_text, safe="/"))
        if not isinstance(file_url, str) or not valid_url(file_url):
            raise ValueError(f"Invalid download URL for {rel_text}.")
        plan.append({"path": rel, "path_text": rel_text, "sha256": expected.lower(), "url": file_url})
    return plan


def download_updates(plan: list[dict[str, Any]], token: str) -> Path:
    staging = Path(tempfile.mkdtemp(prefix="vibesec-update-"))
    try:
        for item in plan:
            data = request_bytes(item["url"], MAX_FILE_BYTES, token)
            actual = hashlib.sha256(data).hexdigest()
            if actual != item["sha256"]:
                raise ValueError(f"SHA-256 verification failed for {item['path_text']}; nothing was installed.")
            staged = staging / item["path"]
            staged.parent.mkdir(parents=True, exist_ok=True)
            staged.write_bytes(data)
        return staging
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def apply_updates(plan: list[dict[str, Any]], staging: Path) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup_dir = BACKUP_ROOT / f"{stamp}-{os.getpid()}"
    backup_dir.mkdir(parents=True, exist_ok=False)
    replaced: list[tuple[Path, Path | None]] = []
    try:
        for item in plan:
            rel: Path = item["path"]
            target = APP_DIR / rel
            staged = staging / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            resolved_parent = target.parent.resolve()
            if APP_DIR.resolve() not in (resolved_parent, *resolved_parent.parents):
                raise ValueError(f"Refusing to write outside app directory: {item['path_text']}")
            if target.is_symlink():
                raise ValueError(f"Refusing to replace a symbolic link: {item['path_text']}")
            previous = None
            if target.exists():
                if not target.is_file():
                    raise ValueError(f"Update target is not a regular file: {item['path_text']}")
                previous = backup_dir / rel
                previous.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target, previous)
            temp_target = target.with_name(target.name + ".vibesec-new")
            shutil.copy2(staged, temp_target)
            os.replace(temp_target, target)
            replaced.append((target, previous))
        (backup_dir / "BACKUP_INFO.txt").write_text(
            f"VibeSec update backup\nCreated: {time.strftime('%Y-%m-%d %H:%M:%S')}\nFiles changed: {len(plan)}\nApp folder: {APP_DIR}\n",
            encoding="utf-8",
        )
        return backup_dir
    except Exception:
        for target, previous in reversed(replaced):
            try:
                if previous and previous.exists():
                    shutil.copy2(previous, target)
                elif target.exists():
                    target.unlink()
            except OSError:
                pass
        raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def github_cli_token() -> str:
    """Use an existing GitHub CLI login without storing a token in project files."""
    try:
        result = subprocess.run(
            ["gh", "auth", "token", "--hostname", "github.com"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check for and install VibeSec updates in place. Your database, API keys, and workspace are not update targets."
    )
    parser.add_argument("--configure", metavar="MANIFEST_URL", help="save your HTTPS update manifest URL")
    parser.add_argument("--manifest-url", help="use a manifest URL for this run without saving it")
    parser.add_argument("--apply", action="store_true", help="download and install changed files")
    parser.add_argument("--check", action="store_true", help="only check for updates (the default)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="VibeSec local server port (default: 8888)")
    args = parser.parse_args()

    try:
        if args.configure:
            save_config(args.configure)
            print(f"✓ Update source saved to: {CONFIG_FILE}")
            print("Next time, run: python3 updater.py --check")
            return 0

        config = load_config()
        manifest_url = args.manifest_url or config.get("manifest_url", "")
        if not manifest_url:
            print("VibeSec updater is installed, but no update source is configured yet.\n")
            print("One-time setup: create a GitHub repository for the VibeSec release files, upload the project files plus update_manifest.json, then run:")
            print("  python3 updater.py --configure https://raw.githubusercontent.com/OWNER/REPOSITORY/BRANCH/update_manifest.json")
            print("\nThe repository can be private; set VIBESEC_UPDATE_TOKEN in your shell before updating so GitHub can authorize the download.")
            return 2
        if not valid_url(manifest_url):
            raise ValueError("Update source must be HTTPS (HTTP is permitted only for localhost testing).")

        print(f"VibeSec AI Studio v{current_version()} · {APP_DIR}")
        print("Checking update source…")
        token = os.environ.get("VIBESEC_UPDATE_TOKEN", "").strip()
        if not token and "api.github.com/repos/" in manifest_url:
            token = github_cli_token()
            if not token:
                raise RuntimeError(
                    "This private GitHub update source needs a read-only GitHub login. "
                    "Install GitHub CLI, run `gh auth login`, then retry. "
                    "Alternatively set VIBESEC_UPDATE_TOKEN for this terminal session."
                )
        manifest, _ = fetch_manifest(manifest_url, token)
        plan = plan_updates(manifest, manifest_url)
        remote_version = manifest["version"]
        print(f"Release available: v{remote_version}")
        if manifest.get("notes"):
            print(f"Release notes: {manifest['notes']}")
        if not plan:
            print("✓ Your installed files already match this release. No download needed.")
            return 0
        print(f"{len(plan)} file(s) need updating:")
        for item in plan:
            print(f"  • {item['path_text']}")
        if not args.apply:
            print("\nNo files changed. To install, stop VibeSec (Ctrl+C) and run:")
            print("  python3 updater.py --apply")
            return 0
        if check_server(args.port):
            print(f"\n✗ VibeSec is still running on port {args.port}. Stop it with Ctrl+C, then rerun the update.")
            return 3
        print("\nDownloading and verifying changed files…")
        staging = download_updates(plan, token)
        backup_dir = apply_updates(plan, staging)
        print(f"✓ Updated {len(plan)} file(s) in place.")
        print(f"✓ Backup created at: {backup_dir}")
        print("Start VibeSec again with: ./start-vibesec.sh")
        print("Your database, API keys, and pentest workspace were not touched.")
        return 0
    except (OSError, ValueError, RuntimeError, urllib.error.URLError, TimeoutError) as exc:
        print(f"✗ Update failed: {exc}", file=sys.stderr)
        print("No update was installed unless the success message appeared.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
