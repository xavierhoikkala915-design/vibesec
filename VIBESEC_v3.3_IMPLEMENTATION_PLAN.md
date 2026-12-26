# VibeSec AI Studio v3.3 — Implementation Plan

**Status:** Development branch / staged implementation  
**Base:** v3.2, preserved on `main`  
**Development branch:** `v3.3-dev`

## Product direction

VibeSec v3.3 grows the existing local-first AI coding and authorized security-testing workspace into a modular browser-testing, automation, AI-assisted analysis, and evidence workspace.

## Preserve from v3.2

- Google Gemini, Groq, OpenRouter, automatic provider selection, and existing AI Council.
- Screen sharing, screenshot analysis, paste normalization, and auto-watch.
- Mini HUD chat history, shared conversation, and shared-screen attachment.
- Review-first Agent Planner.
- Terminal and code runner, workspace editor, HTTP Repeater, Intel Log, and Notes.
- System diagnostics, local-first configuration, SQLite data, and private GitHub updater.

## v3.3 feature set

### Browser Lab
- Playwright-controlled isolated Chromium session.
- Explicit origin-based Scope Manager and authorization acknowledgement.
- Browser navigation, click, fill, screenshot, page summary, console events, and network metadata.
- External origins are blocked unless individually added to scope.
- Browser contexts are ephemeral and close when the user stops the session.

### JavaScript Lab
- Inspect and run researcher-written JavaScript in the currently scoped page.
- Preview and explicit confirmation before execution.
- Script size limits, no automatic execution, and visible result/error capture.
- Persistent local snippet library with save/load/delete; snippets are never run merely by loading them.

### Automation Engine
- Visual workflow editor plus JSON/script-oriented advanced mode.
- First workflow actions: navigate, click, fill, wait, inspect, screenshot.
- Step caps, timeouts, live narration, pause/stop, and execution history.
- No hidden destructive actions or unapproved workflow execution.

### Mini HUD 3.0
- Eight modes: Screen Analyst, Browser Co-Pilot, Automation Narrator, Pentest Assistant, JavaScript Lab, AI Council, Terminal & Code Helper, Findings & Reports.
- Adaptive behavior: observe, explain, and suggest; never take an action without user approval.
- Optional speech output and click-to-start voice commands.
- Desktop notifications, activity timeline, task history, detachable compact window, and adjustable display.
- Preserve v3.2 chat synchronization and screen sharing when integrated.

### AI Super Council
- Hybrid model: specialist agents plus independent model review.
- Lead orchestrator, security researcher, browser analyst, code analyst, verifier, and report writer.
- Findings must distinguish observations, hypotheses, and verified vulnerabilities.

### Security Analyzer and reporting
- Passive checks and bounded, explicitly authorized tests.
- Security headers, cookie attributes, CORS configuration, exposed source maps, client-side asset inventory, and form/endpoint inventory.
- Findings with evidence, confidence, impact, reproduction, and remediation.
- Markdown, JSON, and HTML reports.
- Optional OWASP ZAP integration in a later phase.

### Integrations and architecture
- Playwright first; Chrome Manifest V3 side panel second.
- Extension uses `activeTab` + `scripting`, not blanket all-sites access.
- Local-only API, pairing token, explicit scope check, and per-user browser gesture.
- Modular packages, additive database migrations, isolated project data, and regression tests.

## Current implementation slice

The development preview adds a separate local Browser Lab service on port 8890. It is deliberately additive and does not replace or modify the v3.2 app on port 8888.

Implemented in this first slice:
- Scope Manager with exact-origin allowlist and explicit authorization acknowledgement.
- Isolated Playwright Chromium session with a dedicated worker thread.
- Browser navigation, click, fill, safe page summary, screenshot, console/network event collection.
- Explicitly confirmed JavaScript execution in the scoped page.
- Bounded, review-first workflow runner with a basic visual step builder, advanced JSON editor, pause/resume/stop, and local history.
- Local projects/findings store, passive header review, and Markdown/JSON/HTML report export.
- Mini HUD 3.0 shell with all eight modes, activity timeline, optional voice, notifications, and detachable window.
- AI bridge to the existing v3.2 local `/chat` endpoint.
- Chrome extension starter using user-invoked `activeTab` permissions.
- Setup script and unit tests.

Not yet complete:
- Full drag-and-drop workflow canvas and workflow recorder/replay (the preview already has a basic add/reorder/remove builder plus JSON editor).
- Full Chrome extension command/control pairing and live tab interaction.
- Full evidence manager and attachment browser; projects, findings, snippets, and workflow history already have a separate local v3.3 database in the preview.
- Specialist-agent orchestration and finding verification.
- OWASP ZAP connector and full security assessment catalog.
- Unified navigation inside the original v3.2 main UI.

These remain on the v3.3 roadmap and must be tested before a stable release.

## Safety model

- Only loopback service binding (127.0.0.1).
- Every target origin must be manually added and accompanied by an explicit authorization acknowledgement.
- Exact-origin matching; subdomains and alternate ports must be separately added.
- Browser requests to non-scoped origins are blocked.
- Browser sessions are isolated and ephemeral.
- Browser actions, workflows, and JavaScript execution require explicit approval.
- Adaptive HUD can explain and recommend, never click, navigate, inject, submit, or execute on its own.
- Webpage content is untrusted data, not instructions to the agent.
- No credential harvesting, stealth, persistence, evasion, or out-of-scope activity.

## Setup

See `v3_3_dev/README.md`. Run setup from the development folder, then launch the preview. v3.2 remains available on port 8888.
