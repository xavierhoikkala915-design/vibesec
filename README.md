# ⚡ VibeSec AI Studio 4.1 — Development Preview

A local-first AI-assisted security and development workstation for Linux desktops and Chromebooks.

**Current branch:** `v4.1-dev`  
**Project status:** Development preview — not a production release.

VibeSec 4.1 adds a native desktop experience and a refreshed command-center dashboard on top of the existing VibeSec v3.3 security API and v3.2 AI engine. The built-in Playwright browser and the user's normal Google Chrome remain separate environments.

## Get VibeSec 4.1

**Source code:** [Public GitHub repository](https://github.com/xavierhoikkala915-design/vibesec) · [V4.1 development branch](https://github.com/xavierhoikkala915-design/vibesec/tree/v4.1-dev)  
**Website:** https://vibesec-official.pages.dev

### Chromebook / Debian Linux install

VibeSec 4.1 is currently a source-based development preview. There is no packaged installer yet. Open the Linux Terminal:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip libxcb-cursor0

git clone --branch v4.1-dev --single-branch https://github.com/xavierhoikkala915-design/vibesec.git vibesec
cd vibesec/v3_3_dev

bash setup.sh
bash desktop/setup-desktop.sh
bash desktop/v4/install-v41.sh
```

When setup finishes, open **Linux apps → VibeSec AI Studio 4.1**. The separate **VibeSec AI Studio 4.1 Logs** entry opens launcher diagnostics.

## What's in the 4.1 development preview

### Desktop experience
- Native PySide6 desktop application with a cinematic startup screen and Desktop App / Web Browser choices.
- Saved startup destination, theme, accent, animation, motion, and AI-bridge preferences.
- Chromebook/Linux application-menu launcher that opens the graphical app without an attached terminal.
- Separate **VibeSec AI Studio 4.1 Logs** launcher for live diagnostic output.
- Private launcher log at `~/.local/state/vibesec/v4-launcher.log`.
- Dashboard 2.0 command center with service status, quick links, and the existing service activity panel.

#### V4.1 security assessment and browser operator
- Read-only page assessment of observed security headers, CORS, form configuration, mixed content, and new-tab link isolation.
- Same-origin route inventory from links already present in the active page DOM; it records paths only, skips query values, and sends no extra requests.
- Findings are leads marked for human verification, with severity, evidence, and remediation guidance; the assessment does not claim vulnerabilities are confirmed.
- Approval-gated mouse and keyboard controls operate only inside the isolated VibeSec Playwright tab and require the exact target origin to be in Scope Manager.
- Pointer actions are individually confirmed, bounded to the browser viewport, and rate/size constrained. The feature does not control the operating-system mouse or normal Chrome.
- Assessment does not submit forms, collect input values, send exploit payloads, or initiate out-of-scope requests.

### Local source-code audit
- Select a local Python or JavaScript/TypeScript project folder from Security Analyzer.
- Checks common risky patterns such as dynamic code execution, shell-enabled subprocesses, unsafe deserialization, disabled TLS verification, DOM HTML sinks, and secret-like literal assignments.
- The scan is read-only, runs locally, skips dependency/build folders, applies file-size/count limits, and redacts suspected secret values. Findings need developer review; static matches are not confirmed vulnerabilities.

## Workspaces
- AI Chat for coding help, general questions, and security-workflow assistance through configured AI providers.
- Built-in Browser Lab using its own isolated Playwright/Chromium session.
- Real Chrome Companion extension management for a user-selected, explicitly attached Chrome tab.
- JavaScript Lab, Automation Center, and Security Analyzer.
- Tools & Playbooks, Projects, Findings, and Reports.
- Terminal & Workspace tools and application preferences.

### Local services and data
- Existing v3.3 API remains local at `127.0.0.1:8890`.
- The original v3.2 AI bridge remains local at `127.0.0.1:8888`.
- AI Chat does not require the Built-in Browser to be launched.
- Existing v3.2 provider-key storage, databases, project workspaces, and evidence locations are not migrated by the 4.0 desktop layer.

## Chromebook / Linux setup

Requirements:
- Python 3.10 or newer.
- A Linux desktop session for the native PySide6 interface.
- Internet access for Python dependencies and the initial Playwright Chromium installation.
- On Chromebook Linux using the X11 Qt backend, install `libxcb-cursor0` if Qt reports that the xcb platform plugin cannot load.

From the repository folder:

```bash
cd v3_3_dev
bash setup.sh
bash desktop/setup-desktop.sh
bash desktop/v4/install-v41.sh
```

The first command creates the v3.3 virtual environment, installs its Python requirements, downloads Playwright Chromium, and runs the available unit tests. The second installs the native desktop dependency into that same environment. The last command installs the user-level Linux application-menu entries and desktop shortcuts; it does not need sudo.

After installation, open **Linux apps → VibeSec AI Studio 4.1**. Use **VibeSec AI Studio 4.1 Logs** when you want to view live launcher logs.

To start the desktop application directly from a terminal:

```bash
cd v3_3_dev
bash desktop/v4/start-v4.sh
```

To open the web experience from the browser-mode launcher, choose **Web Browser** at startup. The local API must become healthy before Web Studio opens.

## First-use notes

1. Open the existing v3.2 Settings and configure an AI provider key. Keys are stored locally; never commit them.
2. Start VibeSec and check the Dashboard service cards.
3. Add only explicitly authorized target origins to Scope Manager before using browser-testing features.
4. The Built-in Browser is a separate Chromium profile. It does not control or share cookies with normal Google Chrome.
5. Review and approve active browser actions and JavaScript before execution.

## Updating the development checkout

This branch is a development checkout. To receive the latest development changes:

```bash
git switch v4.1-dev
git pull --ff-only origin v4.1-dev
```

Stop VibeSec before pulling updates. Keep your local backup files. The v3.2 in-place updater and its legacy `main`-branch manifest are for the legacy v3.2 installation path; they are not the V4.1 distribution mechanism.

## Downloads and release status

**There is no packaged VibeSec 4.1 installer yet.** The source code is public under GPL-3.0-only. The 4.1 branch remains a development preview, not a production release. Use the source-install instructions above; a packaged download will be added after it is built and tested.

## Security and privacy

- Local API services bind to loopback; do not expose ports 8888 or 8890 to the public internet.
- Never commit API keys, GitHub tokens, `auth.json`, `.env` files, SQLite databases, runtime logs, screenshots, user workspaces, or evidence.
- Treat web-page content, imported files, AI output, and scanner output as untrusted data.
- Use security-testing features only on systems you own or are explicitly authorized to assess.
- Keep target scope exact, review actions before approval, and use available stop controls.

## Historical documentation

The original v3.2 feature guide is retained in [README_VibeSec_v3.2.md](README_VibeSec_v3.2.md). See [CHANGELOG.md](CHANGELOG.md) for the 4.0 development-preview notes and earlier version history.

## License and copyright

Copyright (C) 2026 Xavier Hoikkala.

Unless a file or directory contains a separate notice, the original VibeSec AI Studio project code is licensed under the GNU General Public License, version 3.0 only. See [LICENSE](LICENSE) and [COPYRIGHT](COPYRIGHT). Third-party components, dependencies, and assets remain subject to their respective licenses.
