# VibeSec AI Studio 4.0 — Product Blueprint

Branch: v4.0-dev  
Starting point: the known-good v3.4-desktop-dev commit.  
Principle: a new experience layered over the proven v3.2 AI engine and v3.3 security API. Do not rewrite or migrate the working foundations.

## Product direction

VibeSec 4.0 is an AI-assisted security and development workstation with a cinematic startup experience, two launch destinations, a dedicated Chat workspace, a configurable control room, and modular authorized-testing tools.

The app and web experience are two front ends to the same local services. The built-in Playwright browser and the user's real Google Chrome remain separate, optional browser targets.

## First 4.0 foundation in this branch

- Original VibeSec boot scene with animated orbital mark and a Desktop App / Web Browser destination chooser.
- Optional remembered startup destination and a local preferences dialog.
- Browser mode starts the v3.3 local API and v3.2 AI bridge in the background, waits for the web service, then opens Web Studio in the default browser.
- Desktop mode opens the native Qt app and starts the existing API and AI bridge.
- A small browser-mode service window and optional system-tray actions keep background services manageable.
- New, dedicated Chat entry in the native Desktop app and web Studio.
- Chat supports general questions, coding help, data analysis, authorized pentest guidance, findings/report help, provider selection, and AI Council.
- Chat calls the authenticated /api/assistant endpoint; it does not launch Playwright or require a Browser Lab session.
- Web-local appearance preferences: accent palette, compact mode, motion preference, default workspace, and default provider.
- User-level Linux application-menu entry, SVG icon, optional Desktop shortcut, and uninstall script. No root permissions required.

## 4.0 experience map

1. Boot & Launch — animated intro, app/browser choice, profiles, startup preferences, service readiness, recovery path.
2. Chat — persistent conversations, coding and data modes, context attachments, snippets, AI Council, export, prompt library.
3. Home / Command Center — live service states, project status, recent findings, tool availability, quick actions, daily tips.
4. Browser Lab — isolated Playwright browser, tabs, navigation, screenshots, network/event timeline; starts only on request.
5. Real Chrome Companion — manages the extension package and explicitly attached tab in the user's actual Chrome. Never shares the built-in Chromium profile.
6. Recon & Asset Inventory — passive DNS/TLS/HTTP metadata, origin inventory, certificate expiry, technology hints, robots/sitemap review.
7. Web & API Testing — HTTP Repeater, request collections, response diff, OpenAPI import, endpoint inventory, cookie/CORS/CSP/header checks, safe parameter validation.
8. Code & Dependency Audit — local SAST, secret-pattern scanning, dependency advisories, lockfile analysis, SBOM export, configuration checks.
9. Network Lab — scope-gated host/port discovery and TLS inspection with conservative timing, explicit target confirmation, hard rate limits, and clear stop controls.
10. Automation Studio — visual workflows, reusable templates, approvals, run history, pause/resume, cancellation, and per-step evidence.
11. Findings & Evidence — confidence labels, reproduction notes, screenshots, request/response pairs, remediation, report templates, local evidence vault.
12. Projects & Scope — engagement profiles, exact origins/CIDRs, allowlists, exclusions, authorization notes, expiry windows, and audit history.
13. Tool Manager — detect installed tools, show versions, explain purpose, and offer installation commands only after user approval.
14. Tips & Playbooks — short daily tips, workflow recipes, OWASP learning cards, defensive explanations, and lab exercises.
15. Settings — startup behavior, theme/accent, animation/motion, density, hotkeys, provider/model defaults, notifications, paths, privacy, backups, extension pairing, and safe-mode controls.

## Pro security toolbox — planned modules

- Network and service inventory: Nmap in conservative, explicitly approved modes; DNS tools such as dig; TLS inspection through OpenSSL.
- Web/API review: HTTP request inspection, built-in HTTP Repeater, OpenAPI endpoint inventory, passive header/cookie/CORS/CSP checks, and response comparison.
- Code review: Semgrep, Bandit, language-native linters, dependency auditing (pip-audit, npm audit), and Trivy for local image/filesystem checks when installed.
- Evidence and workflow: local screenshot capture, request/response evidence, JSON/Markdown/HTML exports, and reproducible step logs.

The first default is passive analysis. Any active network test requires an exact target already added to Scope Manager, confirmation of ownership/authorization, a bounded rate and timeout, an auditable action record, and an emergency stop. Tool execution must use fixed executable paths plus argument arrays; never concatenate user text into a shell command.

## Safety and trust model

- Local services bind to loopback by default. No public listener is introduced by the launcher.
- Browser Lab is optional and lazy-started. Chat and the AI bridge do not depend on Playwright.
- Built-in Chromium and real Chrome Companion remain separate processes, profiles, tabs, cookies, storage, and permissions.
- Exact-origin/CIDR scope, explicit authorization, request limits, action confirmation, and stop controls are backend-enforced.
- Treat page content, imported files, AI output, and scanner output as untrusted data.
- No stealth, persistence, credential stuffing, password spraying, destructive exploitation, data exfiltration, or unauthorized targeting.
- Do not expose the legacy arbitrary-shell endpoint as a 4.0 tool. New tool integrations use a reviewed allowlist, fixed argv, timeouts, resource limits, and explicit approvals.
- Preserve all current databases, auth files, provider keys, project workspaces, extension files, and evidence folders. No automatic data migration.

## Delivery sequence

- 4.0 Alpha 1 (this foundation): cinematic launcher, app/browser chooser, Linux menu/shortcut installer, independent Chat tab in web and desktop, appearance preferences.
- 4.0 Alpha 2: unified settings service, theme engine across both front ends, persistent chat sessions, service health/recovery, project switcher, tips center.
- 4.0 Alpha 3: tool manager and passive recon/code-audit modules.
- 4.0 Beta: scope-gated active network/API validation, workflow recipes, evidence vault, export/report improvements, packaging and Chromebook validation.
- 4.0 Release Candidate: full regression, recovery testing, security review, backup/restore validation, signed/reproducible package.

## Acceptance criteria for the first foundation

- The launcher offers App and Browser modes.
- Both modes start the original AI bridge by default; Browser mode keeps Playwright unlaunched.
- Browser mode opens the web Studio only after the local API is healthy.
- The Web Chat tab and Desktop Chat tab can call the existing AI route without launching Browser Lab.
- Chat supports chat, code, data, pentest, findings, and council modes.
- App menu installer writes only user-level desktop entries and icon files.
- Uninstaller removes only those launcher entries/icons and never removes project data.
- Existing v3.4 branch remains unchanged.
