# VibeSec v3.2 — Private GitHub in-place updater

The updater downloads only changed application files from this private repository. It verifies SHA-256 hashes and creates a timestamped backup before replacing files. Database, API keys, and workspace files are excluded.

## One-time setup on Chromebook Linux

### 1. Install GitHub CLI

In the Chromebook Linux Terminal:

```bash
sudo apt update
sudo apt install gh
```

If Debian cannot find `gh`, follow GitHub CLI's official Linux installation instructions: https://github.com/cli/cli/blob/trunk/docs/install_linux.md

### 2. Sign in to GitHub once

```bash
gh auth login
```

Choose:

- GitHub.com
- HTTPS
- Authenticate with a web browser (or the device-code option)

Complete the sign-in at GitHub. The updater will reuse the GitHub CLI login via `gh auth token`; it does not write that token into the VibeSec project.

### 3. Configure this update source once

From the VibeSec project folder:

```bash
python3 updater.py --configure "https://api.github.com/repos/xavierhoikkala915-design/vibesec/contents/update_manifest.json?ref=main"
```

This saves only the manifest URL in `~/.config/vibesec/updater.json`.

## Updating VibeSec later

1. Stop VibeSec in its Terminal with `Ctrl+C`.
2. Change into the installed VibeSec folder.
3. Check for changes:

   ```bash
   python3 updater.py --check
   ```

4. Install them:

   ```bash
   python3 updater.py --apply
   ```

5. Start VibeSec again:

   ```bash
   ./start-vibesec.sh
   ```

`./update-vibesec.sh --check` and `./update-vibesec.sh --apply` are equivalent shortcuts.

## How a release is published

A maintainer updates the source files and regenerates the manifest from the release folder:

```bash
python3 build_update_manifest.py --version 3.2 --notes "Describe the maintenance update" --owner xavierhoikkala915-design --repo vibesec --branch main
```

The changed files and `update_manifest.json` are committed to the private repository's `main` branch. Because the manifest points at the authenticated GitHub Contents API, the updater can read private files after `gh auth login`.

## Safety and troubleshooting

- `gh auth status` checks whether the Chromebook is signed in.
- The updater uses `gh auth token --hostname github.com` automatically. It can alternatively use `VIBESEC_UPDATE_TOKEN` from the current shell session.
- The updater refuses non-HTTPS public URLs and rejects path traversal, protected workspace paths, database files, API-key files, and symlinks.
- File contents are downloaded to a staging directory and SHA-256 checked before installation.
- A timestamped backup is created under `~/.local/share/vibesec/backups/`.
- Stop the VibeSec server before using `--apply`.
- Never paste a GitHub token into chat or commit one to this repository.
