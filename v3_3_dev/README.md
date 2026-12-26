# VibeSec v3.3 Development Preview

This is the first modular v3.3 development slice. It runs alongside the stable v3.2 app and does not overwrite it.

## What works in this preview

- Local Browser Lab at http://127.0.0.1:8890.
- Exact-origin Scope Manager with an explicit authorization acknowledgement.
- Isolated Playwright Chromium session.
- Navigate, inspect page summary, view console/network activity, inspect storage metadata, run passive header checks, click, fill, and capture screenshots.
- JavaScript Lab with explicit approval, a local snippet library, and execution only in the currently scoped browser page.
- Basic visual workflow step builder plus advanced JSON editor; bounded workflow runner (navigate, click, fill, wait, inspect, screenshot).
- Mini HUD 3.0 with eight planned modes, activity narration, adaptive suggestions, optional speech, click-to-start voice input, notifications, and a separate HUD window.
- AI chat bridge to the existing v3.2 backend at http://127.0.0.1:8888/chat. Start v3.2 to use configured Gemini/Groq/OpenRouter keys and Council mode.
- Chrome extension starter in extension/; it uses user-invoked activeTab rather than blanket access to all websites.
- Local project registry, findings store, workflow history, and escaped Markdown/JSON/HTML report exports.

## Requirements

- Python 3.10 or newer.
- Linux with a graphical desktop for visible Chromium mode.
- Internet access for the initial Playwright package and Chromium download.
- v3.2 is optional, but required for Mini HUD AI responses using your existing provider keys.

## Easy setup

From the VibeSec repository root:

    cd v3_3_dev
    bash setup.sh
    bash start.sh

The setup script creates a local virtual environment, installs Playwright, downloads Chromium, and runs unit tests. It does not use sudo or change system Python packages. Use `bash setup.sh` because downloaded source files may not have executable file permissions.

Then open http://127.0.0.1:8890.

Keep the terminal open. Press Ctrl+C to stop the preview. The first browser launch is visible by default. To use headless mode, launch with `VIBESEC_V33_HEADLESS=1 bash start.sh`.

If Chromium reports missing Linux libraries, install the dependencies for your Linux distribution, then run ./.venv/bin/python -m playwright install chromium again. Do not run the setup script as root.

## Safe local demo target

Open a second terminal, change into this folder, and run:

    python3 demo_lab.py

The harmless training page runs at http://127.0.0.1:8765. Add that exact origin to Scope Manager before navigating to it. It includes a sample form and client-side buttons for practicing inspect, click, fill, screenshots, and workflow actions.

## First-use safety setup

1. Add the exact target origin, including scheme and non-default port if present (for example, https://lab.example.test or http://127.0.0.1:3000).
2. Read the authorization statement and tick the confirmation.
3. Click Add scope.
4. Launch the isolated browser.
5. Navigate only to an origin listed in the Scope Manager.
6. Browser click/fill, workflow execution, and JavaScript Lab require additional confirmation.

Origins are exact matches. If the page depends on a CDN or identity provider, add each origin only if it is also within your written authorization. Requests to other origins are blocked and recorded.

## AI and v3.2 integration

Start the stable v3.2 app separately on port 8888, configure your provider keys there, and leave it running. The v3.3 preview makes a local server-to-server call to v3.2's chat endpoint. If v3.2 is not running, Browser Lab still works; AI features show a helpful connection error.

## Evidence and local data

- Scope config: ~/.config/vibesec-v33/scope.json
- Pairing token: ~/.config/vibesec-v33/local.token
- Screenshots: ~/VibeSec_Evidence/v3.3/

These files are outside the repository and should never be committed. Browser contexts are temporary and close when you stop the session.

## Chrome extension companion

1. Open `chrome://extensions`.
2. Enable Developer mode.
3. Select **Load unpacked** and choose the repository's `v3_3_dev/extension` folder.
4. Open VibeSec Browser Lab and copy the local pairing token using the extension pairing control.
5. Click the VibeSec Companion toolbar icon to open its side panel, then paste and save the token.
6. Add the target's exact origin to Scope Manager and confirm that you are authorized to test it.
7. Open the target tab, click **Attach / inspect this tab** in the Companion, and leave the side panel open.
8. Return to VibeSec JavaScript Lab and choose **Run in attached Chrome tab**. VibeSec asks for confirmation before every script; the Companion returns the result to the Lab.

The extension uses Manifest V3 `activeTab` and `scripting` permissions rather than blanket access to every website. It captures only a small page summary during attachment. Approved JavaScript is executed in the attached tab's MAIN page context, so it can inspect or change that page. Only use it on targets you are authorized to assess, inspect scripts before approving them, and never paste secrets into page output. The extension must remain open to receive a queued command.

## Current limitations

This is a development preview, not the finished v3.3 release. The complete drag-and-drop workflow editor, recorder/replay, specialist AI agents, ZAP integration, and advanced extension controls are still planned. Do not use it as a substitute for a full professional assessment platform.
