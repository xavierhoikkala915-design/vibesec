# VibeSec AI Studio v3.4 — Desktop Edition Specification

**Status:** Initial approved product direction; implementation is incremental.  
**Foundation:** Preserve v3.2 stable and v3.3 development preview.  
**First platform:** Linux desktop, including Chromebook Linux environments.  
**Visual direction:** Hybrid — professional security workstation with restrained futuristic accents.

## Product goal

Turn VibeSec into a Linux desktop application that manages and presents the existing VibeSec capabilities from one place. The desktop app is a control center and native shell, not a rewrite of the existing Python services or browser tools.

## Non-negotiable compatibility rules

- Keep v3.2 stable and v3.3 preview intact; v3.4 work lives on its own branch.
- Preserve existing databases, evidence, project data, local configuration, and API-key storage.
- Do not silently migrate, delete, overwrite, or relocate user data.
- Reuse existing backend APIs and modules where practical.
- Keep the desktop UI usable if an optional provider or subsystem is offline.
- All process starts must be explicit user actions; shutdown must be graceful.
- Do not grant the Chrome extension unrestricted terminal access.
- Preserve scope checks, explicit authorization, per-action approval, and emergency-stop behavior.
- Never commit credentials, local tokens, user evidence, databases, or private workspace data.

## Desktop experience

### Main window
- Native Linux application window with sidebar navigation and a central workspace.
- Hybrid dark visual system: graphite surfaces, clear typography, restrained cyan/violet accents.
- Dashboard cards show backend, AI bridge, isolated browser, Chrome Companion, and database status.
- Global project selector, quick search, notifications, and emergency stop.
- Responsive layout suitable for Chromebook Linux window sizes.

### Navigation
1. Dashboard
2. AI Studio
3. Browser Lab
4. Chrome Companion
5. JavaScript Lab
6. Automation Center
7. Security Analyzer
8. Projects
9. Findings
10. Reports
11. Terminal & Workspace
12. Settings

### Service Center
- Start, stop, and restart the v3.3 backend.
- Health checks and readable live logs.
- Open the local VibeSec interface.
- Detect optional v3.2 AI backend and browser/extension availability.
- Do not claim a service is running until its health check confirms it.
- Do not run arbitrary shell strings. Use fixed executable/argument lists and explicit confirmation for sensitive operations.

### Existing feature integration
- Reuse the v3.2 AI providers, existing key storage, Council features, and project context.
- Reuse v3.3 Browser Lab, exact-origin Scope Manager, Playwright, JavaScript Lab, extension bridge, workflows, findings, reports, and evidence.
- Keep the Chrome Companion as a separately installed extension using least-privilege browser permissions.
- Keep isolated Playwright Chromium and attached real Chrome as distinct, clearly labeled targets.
- Preserve the Mini HUD and its shared history/context.

### Later desktop capabilities
- System tray and optional always-on-top Mini HUD.
- Session restore and workspace profiles.
- Global search and keyboard shortcuts.
- Backup/restore manager.
- Connection Doctor and recovery mode.
- Update center with signature/hash verification and automatic backups.
- Linux packaging (first evaluate AppImage and .deb); other platforms only after Linux is stable.

## Architecture

- **Desktop shell:** PySide6 / Qt Widgets.
- **Existing engine:** Python v3.2 and v3.3 services remain separate processes initially.
- **Local API:** loopback-only HTTP APIs with existing pairing/authentication.
- **Browser:** Playwright isolated browser and Chrome Companion remain separate adapters.
- **Data:** existing SQLite/config/evidence locations remain authoritative; no duplicate database.
- **Supervisor:** owns only explicitly managed child processes, tracks process handles, checks health endpoints, captures logs, and performs graceful shutdown.

The initial implementation is a thin native shell and a conservative v3.3 service supervisor. Deeper screen integrations are added only after the shell and lifecycle are tested.

## Safety and privacy

- Bind local services to loopback by default.
- Keep secrets out of logs, UI diagnostics, crash reports, and Git.
- Treat webpage content and browser output as untrusted.
- Require explicit approval before page JavaScript, workflow actions, terminal commands, or active security checks.
- Enforce Scope Manager restrictions at the backend, not only in the UI.
- Provide an emergency stop that halts managed browser/workflow activity.
- Clearly distinguish connected, disconnected, starting, stopping, and failed states.

## Delivery phases

1. Native shell and visual foundation.
2. Backend supervisor, status checks, logs, and start/stop controls.
3. Connect existing v3.3 browser and AI bridge.
4. Connect v3.2 AI services without moving keys or databases.
5. Integrate projects, findings, reports, and evidence.
6. Mini HUD, tray, notifications, and recovery tools.
7. Automated tests, Chromebook/Linux validation, and packaging.

## Definition of done for the first desktop milestone

- The desktop app launches as a native Linux window.
- It can start the v3.3 backend with a fixed command and the expected working directory.
- It reports backend health accurately.
- It can stop the process gracefully and clean up on app exit.
- It can open the local web interface.
- It does not alter v3.2/v3.3 source data or configuration.
- Startup and shutdown behavior is covered by tests or a documented manual test checklist.
