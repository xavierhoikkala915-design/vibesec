#!/usr/bin/env python3
"""Create an update_manifest.json for files in this VibeSec folder."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import quote

APP_DIR = Path(__file__).resolve().parent
DEFAULT_FILES = [
    "vibesec_studio_v3.py",
    "v3_ui.html",
    "CHANGELOG.md",
    "README.md",
    "start-vibesec.sh",
    "update-vibesec.sh",
    "updater.py",
    "build_update_manifest.py",
    "UPDATE_GUIDE.md",
]


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a VibeSec update manifest for hosting.")
    parser.add_argument("--version", default="3.2", help="release version shown to the updater (default: 3.2)")
    parser.add_argument("--notes", default="VibeSec maintenance update", help="short release note")
    parser.add_argument("--output", default="update_manifest.json", help="manifest output path")
    parser.add_argument("--owner", help="GitHub repository owner (enables private Contents API URLs)")
    parser.add_argument("--repo", help="GitHub repository name (enables private Contents API URLs)")
    parser.add_argument("--branch", default="main", help="GitHub branch used for update files (default: main)")
    args = parser.parse_args()
    if bool(args.owner) != bool(args.repo):
        raise SystemExit("Provide both --owner and --repo, or neither.")
    entries = []
    for rel in DEFAULT_FILES:
        file_path = APP_DIR / rel
        if not file_path.is_file():
            raise SystemExit(f"Missing required release file: {rel}")
        entry = {"path": rel, "sha256": digest(file_path)}
        if args.owner and args.repo:
            api_path = quote(rel, safe="/")
            entry["url"] = (
                f"https://api.github.com/repos/{args.owner}/{args.repo}/contents/"
                f"{api_path}?ref={quote(args.branch, safe='')}"
            )
        entries.append(entry)
    manifest = {
        "app": "VibeSec AI Studio",
        "version": args.version,
        "notes": args.notes,
        "files": entries,
    }
    output = Path(args.output)
    if not output.is_absolute():
        output = APP_DIR / output
    output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Created {output}")
    print(f"Included {len(entries)} files.")
    if args.owner:
        print(f"Added authenticated GitHub Contents API URLs for {args.owner}/{args.repo}@{args.branch}.")
    print("Upload the listed files and this manifest to the configured repository branch.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
