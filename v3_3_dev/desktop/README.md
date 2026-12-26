# VibeSec Desktop (v3.4 development)

This folder contains the first native Linux desktop shell. It is intentionally a thin control center around the existing v3.3 Python service; it does not replace the Browser Lab or duplicate the database.

## Install desktop dependency

From `v3_3_dev`:

```bash
bash desktop/setup-desktop.sh
```

## Launch

```bash
bash desktop/start-desktop.sh
```

The desktop shell starts both the v3.3 core and the original v3.2 AI service when you press **Start VibeSec**. It uses the current v3.3 virtual environment to start the existing `vibesec_v33` module and the original repository-root `vibesec_studio_v3.py` script. The v3.3 API remains loopback-only on port 8890; the v3.2 AI bridge remains loopback-only on port 8888.

## Two independent browser targets

VibeSec Desktop deliberately has two separate browser environments:

1. **VibeSec Built-in Browser:** a visible, app-managed Playwright/Chromium session with its own tabs and isolated browser context. Its navigation, reload, page actions, screenshots, and inspection operate only on this built-in session.
2. **Real Google Chrome:** the separately installed VibeSec Browser Companion extension (v0.1.1) runs inside the user's actual Chrome. The user opens the extension, chooses the active Chrome tab, and explicitly attaches that real tab. JavaScript Lab sends approved commands through the extension bridge to that attached Chrome tab.

The extension is not installed in, paired to, or used to control the built-in Chromium session. Built-in browser controls never operate on the real Chrome window. Stopping one browser must not close or modify the other. Their tabs, cookies, storage, and browser profiles remain separate.

## Current first milestone

- Native PySide6 window with sidebar and dashboard.
- Start, stop, and restart controls for the v3.3 backend.
- Start, stop, and restart controls for the original v3.2 AI bridge, available from AI Studio and the main Desktop service controls.
- V3.2 AI health is checked at its actual `/api/health` endpoint on port 8888; Desktop never starts a duplicate if an existing v3.2 server is already responding.
- The original v3.2 script is launched from the repository root and retains its default `~/ai-studio` database, `~/pentest-workspace` workspace, and `~/.local/share/opencode/auth.json` provider-key file. Desktop does not copy or migrate these locations.
- Desktop stops its managed v3.2 server using SIGINT (the equivalent of Ctrl+C) so the existing server can run its normal shutdown path; an externally started v3.2 service is left alone.
- Health polling against the local `/api/health` endpoint.
- Authenticated health checks using the existing local pairing token.
- Detection of an already-running backend to avoid starting a duplicate service.
- Startup failures and backend exit messages surfaced in the activity log.
- Graceful backend shutdown through an authenticated loopback API request; Desktop no longer uses SIGTERM for a normal stop.
- A native Built-in Browser workspace in the Desktop window, connected to the v3.3 authenticated Browser Lab API.
- Create, list, switch, close, and navigate isolated Chromium tabs from the native Desktop window; navigation still requires confirmation and exact-origin authorization in Scope Manager.
- Browser toolbar: Back, Forward, Reload, Stop Loading, URL navigation, and active-tab control.
- Browser page tools: passive page inspection, local screenshot capture to the evidence folder, security-header review, and browser activity timeline.
- Explicit selector-based Click and Fill actions with confirmation before execution.
- Chrome Companion manager: verify Manifest V3 package files/version, open the extension folder, copy the exact unpacked folder path, open Chrome's extension manager, copy the local pairing token, refresh attached-tab status, and disconnect the attached tab.
- Dashboard shortcuts to the full existing v3.3 Web Studio and Mini HUD, preserving features that are not yet native desktop panels.
- Graceful Start, Stop, and Restart controls for the v3.3 backend.
- Dashboard reports Built-in Browser runtime and Real Google Chrome extension attachment independently.
- A shutdown timeout is reported without force-killing the backend, preserving its browser/evidence cleanup.
- Browser Lab tab creation, selection, closing, and navigation across isolated Chromium tabs.
- Open Browser Lab button.
- Startup and backend output shown in a log panel.
- Graceful shutdown when the desktop window closes.

## Connected native workspaces

The main native workspaces now connect to the existing v3.3 local APIs:

- **AI Studio:** prompt chat through the original v3.2 AI bridge, including Council mode; start/restart/stop the v3.2 bridge directly from the AI Studio screen.
- **Real Chrome + Extension:** manage the Manifest V3 extension installed in the user's actual Google Chrome; verify the local Manifest V3 extension package, open its folder and Chrome's extension manager, copy the local pairing token and unpacked-folder path, view the attached real Chrome tab, and disconnect the attachment. Chrome still requires the user to load/reload/uninstall the extension from its own manager.
- **JavaScript Lab:** explicitly choose between the VibeSec Built-in Browser or the attached tab in actual Google Chrome, then review and approve scripts for that chosen target; save/load/delete local snippets.
- **Automation Center:** edit bounded JSON workflows, approve and run them, pause/resume/stop, and inspect local run history.
- **Security Analyzer:** inspect the active browser page, run passive response-header review, and view storage metadata without collecting stored values.
- **Projects:** add an exact origin to Scope Manager only after an explicit authorization acknowledgement, then create and list projects.
- **Findings:** create, list, and review researcher-entered findings; new findings are marked as needing verification.
- **Reports:** export existing findings as Markdown, JSON, or HTML to the configured evidence folder.
- **Terminal & Workspace:** open/edit/save local text and code files; run fixed Python version, dependency, and project test diagnostics. Arbitrary shell command entry is not enabled in this milestone.
- **Settings:** view authenticated backend health and open existing config, data, and evidence folders.

Long-running AI, workflow, and diagnostic operations execute off the UI thread. Sensitive operations retain explicit confirmation, and the existing backend continues to enforce loopback authentication and Scope Manager rules. No data migration is performed.

## Notes

- The existing Chrome Companion remains a separately installed Chrome extension.
- Playwright Chromium remains managed by the existing v3.3 backend.
- The original v3.2 AI service is managed by Desktop when Desktop starts it; a v3.2 process that was already running before Desktop opened remains externally managed.
