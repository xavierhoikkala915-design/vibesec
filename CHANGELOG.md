# ⚡ VibeSec AI Studio — Changelog

## v3.2 — Mini HUD & reliability update

### v3.2 maintenance fix (no version bump)
- Removed the extra browser confirmation pop-up before a Terminal command runs. Commands still execute only after the user presses **Run command** or Enter. The visible safety notice remains.

### New — Mini HUD 2.0
- The floating HUD has its own chat window.
- Messages typed in the HUD use the main Studio's selected provider and assistant mode.
- AI responses appear in the HUD and the main Studio.
- The HUD stays open after a response and loads recent chat history when opened.
- Optional shared-screen attachment is available when screen sharing is active in the main Studio.

### Improved — Screenshot handling
- Pasted clipboard images are converted to JPEG before upload.
- Large pasted screenshots are resized to a maximum 1,600-pixel edge and compressed.
- Screen-frame upload failures are reported rather than silently ignored.

### New — Local diagnostics
- Added a /api/health endpoint.
- The Changelog page includes a system check for backend version, Python, database, workspace access, and configured-provider status.
- API key values are never included in diagnostic responses.

### Stability & compatibility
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
- Added the updater and manifest builder.
- Added SHA-256 verification, timestamped backups, path safety checks, and rollback on failed installation.
- Private GitHub updates use the authenticated Contents API and GitHub CLI login.
- Database, API keys, and workspace files are excluded from updates.
