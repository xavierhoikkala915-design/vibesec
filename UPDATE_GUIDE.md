# VibeSec v3.2 — Private GitHub in-place updater

The updater downloads only changed application files from this private repository. It verifies SHA-256 hashes and creates a timestamped backup before replacing files. Database, API keys, and workspace files are excluded.

## One-time setup on Chromebook Linux

### 1. Install GitHub CLI

In the Chromebook Linux Terminal:

\`\`\`bash
sudo apt update
sudo apt install gh
\`\`\`

If Debian cannot find \`gh\`, follow GitHub CLI's official Linux installation instructions: https://github.com/cli/cli/blob/trunk/docs/install_linux.md

### 2. Sign in to GitHub once

\`\`\`bash
gh auth login
\`\`\`

Choose GitHub.com, HTTPS, and authenticate with a web browser or device code. The updater reuses the GitHub CLI login through \`gh auth token\`; it does not write the token into the VibeSec project.

### 3. Configure this update source once

From the VibeSec project folder:

\`\`\`bash
python3 updater.py --configure "https://api.github.com/repos/xavierhoikkala915-design/vibesec/contents/update_manifest.json?ref=main"
\`\`\`

This saves only the manifest URL in \`~/.config/vibesec/updater.json\`.

## Updating VibeSec later

1. Stop VibeSec with \`Ctrl+C\`.
2. Change into the VibeSec project folder.
3. Check for updates:

   \`\`\`bash
   python3 updater.py --check
   \`\`\`

4. Install them:

   \`\`\`bash
   python3 updater.py --apply
   \`\`\`

5. Restart:

   \`\`\`bash
   ./start-vibesec.sh
   \`\`\`

The \`./update-vibesec.sh --check\` and \`./update-vibesec.sh --apply\` shortcuts do the same thing.

## How a release is published

After preparing source changes, regenerate the manifest:

\`\`\`bash
python3 build_update_manifest.py --version 3.2 --notes "Describe the maintenance update" --owner xavierhoikkala915-design --repo vibesec --branch main
\`\`\`

Commit changed files and the regenerated manifest to \`main\`. The manifest uses authenticated GitHub Contents API URLs, so the updater can read private repository files after \`gh auth login\`.

## Safety and troubleshooting

- Use \`gh auth status\` to check the Chromebook login.
- The updater uses \`gh auth token --hostname github.com\` automatically. It can alternatively use \`VIBESEC_UPDATE_TOKEN\` from the current shell session.
- The updater refuses insecure public URLs and rejects path traversal, protected workspace paths, database files, API-key files, and symlinks.
- Downloads are staged and SHA-256 checked before installation.
- Backups are stored under \`~/.local/share/vibesec/backups/\`.
- Stop the VibeSec server before using \`--apply\`.
- Never paste a GitHub token into chat or commit it to this repository.
