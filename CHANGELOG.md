# ⚡ VibeSec AI Studio — Changelog

## v4.1 development preview — authorized assessment and browser operator

**Status:** Development preview. Not a production release or packaged installer.

### Security assessment engine
- Added a read-only assessment engine for the active, exact-scope Browser Lab page.
- Added a bounded same-origin route inventory from links already present in the DOM; it records pathnames only, omits query values, and sends no extra requests.
- Added observations for HTTPS transport, CSP and related security headers, framing policy, CORS wildcard exposure, server technology headers, form destinations, password form method, mixed content, and links opened in new tabs.
- Added evidence, severity, confidence, and remediation guidance for each observation.
- Every result is marked `needs_verification`; the engine does not declare a confirmed vulnerability.
- Assessment does not submit forms, read field values, collect credentials, send exploit payloads, or initiate additional HTTP requests.

### Scoped browser operator
- Added approval-gated pointer and keyboard actions inside the isolated VibeSec Playwright browser.
- Added bounded viewport coordinates, a limited scroll range, short text input, and an allowlist of navigation keys.
- Every action requires an explicit confirmation and an active exact-origin Scope Manager entry.
- The operator does not control the operating-system mouse or the user's normal Google Chrome.

### Local source-code audit
- Added a folder-picker-driven, local-only static audit for Python and JavaScript/TypeScript.
- Checks dynamic execution, shell-enabled subprocesses, unsafe deserialization, insecure temporary files, disabled TLS verification, DOM HTML sinks, and credential-like literal assignments.
- Secret-like literal values are omitted from evidence; dependency and build folders are skipped and file/size limits are enforced.
- Source code is not executed, modified, or uploaded. Every static match needs manual review.

### Verification
- Added unit tests for passive assessment rules, CORS/cookie metadata, local source-audit findings, secret redaction, and browser pointer/keyboard bounds.
- Preserved existing 4.0 launcher installation by adding separate V4.1 install/uninstall scripts.

## v4.0 development preview — Desktop foundation and Dashboard 2.0

**Status:** Development preview, not a production release.

### Desktop launcher and startup
- Added the VibeSec 4.0 cinematic startup experience with Desktop App and Web Browser choices.
- Added saved startup, theme, accent, animation, reduce-motion, and AI-bridge preferences.
- Added a Chromebook/Linux graphical application-menu launcher that opens the desktop app without an empty terminal window.
- Added a separate **VibeSec AI Studio 4.0 Logs** launcher for live diagnostic output.
- Added timestamped startup, workspace-selection, service-start, and shutdown messages.
- Stored launcher logs privately at `~/.local/state/vibesec/v4-launcher.log`.

### Dashboard 2.0
- Added a command-center hero panel and live service-status summary.
- Added quick access to AI Chat, Built-in Browser, Security Analyzer, and Projects.
- Added a controlled-testing information panel and links to Web Studio and Mini HUD.
- Preserved the existing service controls, navigation, workspace pages, and service activity log.

### Existing platform integration
- The native desktop app continues to use the existing v3.3 local security API and v3.2 AI bridge.
- AI Chat remains independent of the optional Built-in Browser.
- The Built-in Browser and the user's normal Google Chrome remain separate browser environments.
- Existing databases, provider-key files, project workspaces, and evidence locations are preserved; the 4.0 desktop layer does not migrate them.

### Release status
- VibeSec 4.0 is still a development preview.
- A public, installable download package has not yet been published.
- The public source repository is available under GPL-3.0-only. A packaged installer must be built and checked before a website download is enabled.

## v3.2 — Mini HUD & reliability update (historical)

**New — Mini HUD 2.0**
- The floating HUD now has its own chat window.
- Messages typed in the HUD are sent through the main Studio's selected provider and assistant mode.
- AI responses appear in the HUD and the main Studio.
- The HUD stays open after a response and loads recent chat history when opened.
- Optional shared-screen attachment is available from the HUD when screen sharing is active in the main Studio.

**Improved — Screenshot handling**
- Pasted clipboard images are converted to JPEG before upload, avoiding incorrect MIME labels when the clipboard supplies PNG or another format.
- Large pasted screenshots are resized to a maximum 1,600-pixel edge and compressed before upload.
- Screen-frame upload failures are reported instead of being silently treated as successful.

**New — Local diagnostics**
- Added a `/api/health` endpoint.
- The Changelog page includes a system check for backend version, Python, database, workspace access, and configured-provider status.
- API key values are never included in the diagnostic response.

**Stability & compatibility**
- Prevents overlapping chat requests from being started accidentally.
- HUD conversation messages stay synchronized with the main chat.
- Existing database, workspace, and API-key storage locations are preserved from v3.1.
- The Agent Planner remains review-first: it proposes commands but does not execute them automatically.

## v3.1 — Local Studio foundation
- Local-first Python backend and browser interface.
- Google Gemini, Groq, and OpenRouter provider support.
- Screenshot vision and auto-watch.
- Workspace file editor, terminal, and code runner.
- Review-first Agent Planner.
- HTTP Repeater, Intel Log, scratchpad notes, and local API-key settings.

## v3.2 maintenance addition — In-place terminal updater
- Added updater.py to check remote release manifests and download changed application files.
- Added SHA-256 verification, timestamped backups, path safety checks, and rollback on failed installation.
- Added build_update_manifest.py to create release manifests.
- Kept update configuration and backups outside the app folder.
- Excluded the database, API keys, and workspace from updates.
- Added update-vibesec.sh as a terminal command for the updater.
