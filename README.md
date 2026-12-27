# ⚡ VibeSec AI Studio v3.2

A local-first AI coding and authorized security-testing workspace for Python/Linux desktops and Chromebooks.

## VibeSec 4.1 development preview

The latest VibeSec 4.1 development preview is available on the public [GitHub repository](https://github.com/xavierhoikkala915-design/vibesec), on the [`v4.1-dev` branch](https://github.com/xavierhoikkala915-design/vibesec/tree/v4.1-dev).

**Website:** https://vibesec-official.pages.dev

V4.1 adds a read-only authorized-target assessment, an approval-gated mouse/keyboard operator for the isolated Browser Lab, and a local Python/JavaScript source-code audit. It remains a development preview, not a production release. All findings require human verification.

### Chromebook / Debian Linux source install

Open the Linux Terminal:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip libxcb-cursor0

git clone --branch v4.1-dev --single-branch https://github.com/xavierhoikkala915-design/vibesec.git vibesec
cd vibesec/v3_3_dev

bash setup.sh
bash desktop/setup-desktop.sh
bash desktop/v4/install-v41.sh
```

When setup finishes, open **Linux apps → VibeSec AI Studio 4.1**. There is no packaged installer yet.

## What's included

- Local Python backend and browser interface.
- Google Gemini, Groq, and OpenRouter provider support (API keys are configured locally).
- Screenshot vision, Mini HUD chat, and image paste normalization.
- Workspace file editor, manual terminal runner, and code runner.
- Review-first Agent Planner, HTTP Repeater, Intel Log, and local diagnostics.
- In-place updater with SHA-256 verification and automatic backups.

## Quick start

Requirements: Python 3.10+.

```bash
python3 vibesec_studio_v3.py
```

Open `http://localhost:8888` in your browser. Keep the terminal open while using the app; press `Ctrl+C` to stop it.

Open **Settings** in VibeSec to configure your own AI provider API key. Do not commit API keys or local configuration files to this repository.

## Legacy V3.2 in-place updates

The updater uses GitHub's authenticated Contents API, so it works with this repository. It can use an existing GitHub CLI login and does not need a token stored in the project folder.

1. Install GitHub CLI (`gh`) on your Linux environment and run `gh auth login` once. Use the GitHub.com, HTTPS, and browser/device login options.
2. Configure the update manifest once:

   ```bash
   python3 updater.py --configure "https://api.github.com/repos/xavierhoikkala915-design/vibesec/contents/update_manifest.json?ref=main"
   ```

3. Check and install updates from the VibeSec folder (stop VibeSec first):

   ```bash
   python3 updater.py --check
   python3 updater.py --apply
   ```

4. Restart VibeSec:

   ```bash
   ./start-vibesec.sh
   ```

The updater downloads only changed files, verifies their SHA-256 hashes, and creates a timestamped backup. It never updates the database, API-key file, or workspace.

## Build a new update manifest

After preparing a new release in this folder, generate the update manifest with:

```bash
python3 build_update_manifest.py --version 3.2 --notes "VibeSec maintenance fix" --owner xavierhoikkala915-design --repo vibesec --branch main
```

Commit the changed application files and the regenerated `update_manifest.json` to `main`. Update the version string in `vibesec_studio_v3.py` only for a real release; maintenance fixes can remain on the same version.

## V4.0 development preview

The earlier VibeSec 4.0 desktop foundation remains available on the [`v4.0-dev` branch](https://github.com/xavierhoikkala915-design/vibesec/tree/v4.0-dev). The newer development work is on `v4.1-dev`.

## Security notes

- Never commit API keys, GitHub tokens, `auth.json`, `.env` files, SQLite databases, logs, screenshots, or user workspaces.
- VibeSec binds to loopback (`127.0.0.1`) by default. Do not expose port 8888 to the LAN or public internet.
- The terminal/code runner executes commands on the local Linux environment. Review commands and code before running them.
- Use the HTTP Repeater and security-testing features only on systems you own or are explicitly authorized to test.

## License and copyright

Copyright (C) 2026 Xavier Hoikkala.

Unless a file or directory contains a separate notice, the original VibeSec AI Studio project code is licensed under the GNU General Public License, version 3.0 only. See [LICENSE](LICENSE) and [COPYRIGHT](COPYRIGHT). Third-party components, dependencies, and assets remain subject to their respective licenses.
