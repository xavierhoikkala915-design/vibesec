# VibeSec AI Studio v3.3 — Feature Ledger

This is the living checklist for the v3.3 release. Keep this file updated in every implementation session. A feature is not complete until it is implemented, tested, documented, and checked against the v3.2 compatibility baseline.

Status labels:
- **Preserve** — already exists in v3.2 and must remain working.
- **Implemented / preview** — included in the current v3.3 development branch; still requires local acceptance testing.
- **Building** — implementation is in progress.
- **Planned** — agreed scope; not yet implemented.
- **Later** — optional extension after the main v3.3 feature set.

## v3.2 features to preserve

| Feature | Status | v3.3 requirement |
|---|---|---|
| Gemini provider | Preserve | Keep existing key storage and provider calls |
| Groq provider | Preserve | Keep existing provider calls |
| OpenRouter provider | Preserve | Keep existing provider calls |
| Automatic provider selection | Preserve | Keep failover behavior |
| Existing multi-provider AI Council | Preserve | Extend, do not replace |
| Screen sharing | Preserve | Keep screenshot capture |
| Screenshot paste normalization | Preserve | Keep resize/MIME handling |
| Screen auto-watch | Preserve | Keep interval and pause controls |
| Mini HUD 2.0 synchronized chat | Preserve | Upgrade to HUD 3.0 without losing history |
| Shared-screen attachment | Preserve | Keep permission-based sharing |
| Review-first Agent Planner | Preserve | Never silently execute proposed commands |
| Terminal | Preserve | Keep explicit confirmation |
| Python/Bash/JavaScript code runner | Preserve | Keep workspace and timeout restrictions |
| Workspace file editor | Preserve | Keep existing file paths and user data |
| HTTP Repeater | Preserve | Keep method/header/body controls and history |
| Intel Log | Preserve | Preserve entries and add evidence references |
| Scratchpad Notes | Preserve | Keep saved notes |
| Local diagnostics | Preserve | Extend health reporting |
| Local API-key configuration | Preserve | Keep secrets outside the repository |
| SQLite v3.2 database | Preserve | Do not destructively migrate it |
| Private GitHub updater | Preserve | Keep hash verification and backups |

## Browser Lab and Scope Manager

| Feature | Status | Acceptance criteria |
|---|---|---|
| Isolated Playwright Chromium | Implemented / preview | Browser session is separate from the user's daily Chrome profile |
| Exact-origin scope allowlist | Implemented / preview | Scheme, host, and non-default port must match |
| Authorization acknowledgement | Implemented / preview | User must confirm ownership or written authorization |
| External-origin route blocking | Implemented / preview | Unlisted document/resource origins are blocked and logged |
| Navigate and page status | Implemented / preview | Only approved origin can be navigated |
| DOM/page structure inspector | Implemented / preview | Does not collect form values or passwords |
| Click/fill actions | Implemented / preview | Full confirmation before the action |
| Console and request timeline | Implemented / preview | Recent events, status, and failed request metadata |
| Sensitive URL query redaction | Implemented / preview | Common token/key/password/session parameter values are masked in activity logs |
| Screenshot evidence | Implemented / preview | Saved outside the repository |
| Storage metadata inspector | Implemented / preview | Key names and cookie flags only; no values |
| Passive security-header review | Implemented / preview | Informational checks only; manual verification required |
| Multi-tab/session manager | Planned | Separate named contexts per project |
| Device/viewport profiles | Planned | Desktop/mobile/tablet viewport presets |
| Network throttling | Later | Explicitly bounded test profiles |
| Request/response export | Planned | Sensitive values redacted by default |
| Browser workflow recorder | Planned | Record user-approved actions and allow review before replay |

## JavaScript Lab

| Feature | Status | Acceptance criteria |
|---|---|---|
| Page-context JavaScript inspection | Implemented / preview | User reviews and explicitly approves each run |
| Snippet result capture | Implemented / preview | Result/error shown in UI |
| Persistent local snippet library | Implemented / preview | Save, load, and delete JavaScript snippets; no automatic execution |
| Snippet search, tags, and favorites | Planned | Searchable categories, tags, and favorites |
| Script templates | Planned | DOM, forms, headers, accessibility, and client-side checks |
| Before/after page comparison | Planned | Compare snapshots without auto-changing page state |
| JavaScript execution inside workflows | Later | Separate high-friction approval step; never implicit |

## Automation Engine

| Feature | Status | Acceptance criteria |
|---|---|---|
| JSON workflow definition | Implemented / preview | Maximum 25 steps and type validation |
| Basic visual step builder | Implemented / preview | Add, reorder, and remove steps alongside the advanced JSON editor |
| Navigate/click/fill/wait/inspect/screenshot steps | Implemented / preview | Runs only after explicit approval |
| Workflow narration | Implemented / preview | Each step appears in activity feed |
| Pause/resume/stop endpoints | Implemented / preview | Stop occurs at safe step boundaries |
| Persistent workflow history | Implemented / preview | Stored in separate v3.3 SQLite database |
| Visual drag-and-drop builder | Planned | Reorder blocks and validate before run |
| Recorder/replay | Planned | Review and edit recorded sequence before replay |
| Reusable workflow templates | Planned | Save/import/export JSON workflow plans |
| Scheduled automation | Planned | Local schedule, scope re-check, user-controlled enable/disable |
| Run diff / regression mode | Planned | Compare expected and current page state |
| Workflow approvals | Planned | Approval gate for actions that alter state |

## Mini HUD 3.0

Adaptive behavior is locked: notice, explain, and suggest; never act without approval. Voice is optional.

| Mode / capability | Status | Acceptance criteria |
|---|---|---|
| Screen Analyst | Implemented / preview | Uses only a screen explicitly shared by the user |
| Browser Co-Pilot | Implemented / preview | Reads current scoped page summary and suggests tests |
| Automation Narrator | Implemented / preview | Explains activity events without taking actions |
| Pentest Assistant | Implemented / preview | Authorization-aware reasoning |
| JavaScript Lab | Implemented / preview | Explains/reviews code; no silent execution |
| AI Council | Implemented / preview | Routes to existing v3.2 Council |
| Terminal & Code Helper | Implemented / preview | Helps explain output; no silent command execution |
| Findings & Reports | Implemented / preview | Helps structure evidence and remediation |
| Adaptive suggestions | Implemented / preview | Notifications are informative; no actions |
| Optional speech output | Implemented / preview | User can switch it off |
| Click-to-start voice commands | Implemented / preview | Browser permission requested only after user gesture |
| Desktop notifications | Implemented / preview | User grants permission |
| Live activity timeline | Implemented / preview | Recent browser and workflow events |
| Task/workflow history | Implemented / preview | Recent workflow runs stored locally |
| Pop-out HUD window | Implemented / preview | Opens a compact separate window |
| Resizable/compact/transparent themes | Planned | User-controlled presentation |
| Keyboard shortcuts | Planned | Shortcuts configurable and discoverable |
| HUD custom mode profiles | Later | User can configure prompts and widgets |

## AI Super Council

| Feature | Status | Acceptance criteria |
|---|---|---|
| Existing multi-provider Council | Preserve | Existing v3.2 provider aggregation remains |
| Hybrid orchestrator | Planned | Lead agent delegates bounded analysis tasks |
| Security researcher agent | Planned | Reviews target evidence within scope |
| Browser analyst agent | Planned | Reasons over captured page metadata |
| Code analyst agent | Planned | Reviews user-selected source code |
| Independent verifier | Planned | Challenges unsupported severity/impact |
| Report writer | Planned | Drafts report with cited evidence |
| Agent activity log | Planned | Shows which agent produced each statement |
| Prompt injection resistance | Planned | Page content treated as untrusted evidence, not instructions |
| Token/cost budget controls | Planned | Per-task limit and provider visibility |

## Security Analyzer, Findings, and Reporting

| Feature | Status | Acceptance criteria |
|---|---|---|
| Passive response-header checks | Implemented / preview | Observation-only, never auto-labels a confirmed vulnerability |
| Cookie attribute review | Implemented / preview | Flags only; cookie values are not stored |
| Manual finding creation | Implemented / preview | Researcher enters title, severity, confidence, evidence, recommendation |
| Local project registry | Implemented / preview | Project links to an approved origin |
| Findings database | Implemented / preview | Separate database and additive schema |
| Markdown/JSON/HTML export | Implemented / preview | HTML escapes researcher-supplied content; report saved to local evidence folder |
| CORS review | Planned | Passive observation and careful context |
| Source map and asset inventory | Planned | Only for approved origins |
| Form/endpoint inventory | Planned | Metadata only by default |
| Authentication/session test planning | Planned | No password collection or credential guessing |
| Authorization test planning | Planned | Test cases bounded to explicit test accounts and scope |
| False-positive verifier | Planned | Requires reproduction and impact evidence |
| HTML report export | Planned | Styled local report |
| Evidence redaction | Planned | Secrets and personal data masked by default |
| CVSS guidance | Planned | Explain assumptions; researcher confirms score |
| OWASP ZAP connector | Planned | Optional local integration, explicit target scope |
| OpenAPI/Postman import | Later | Import endpoint definitions for authorized test planning |
| Baseline comparison | Later | Track changes between authorized assessment runs |

## Chrome extension

| Feature | Status | Acceptance criteria |
|---|---|---|
| Manifest V3 starter | Implemented / preview | Uses activeTab and scripting |
| Side panel UI | Implemented / preview | Opens after user invokes extension |
| Pairing token | Implemented / preview | Local token stored in extension local storage |
| Active-tab metadata attach | Implemented / preview | URL/title/headings/form count only |
| Full browser control from side panel | Planned | Requires per-site scope and explicit confirmation |
| Console/network relay | Planned | Metadata redaction and scope validation |
| Context menu helpers | Later | User-invoked, no passive all-sites access |

## Additional ideas to evaluate during development

- Project templates for web apps, APIs, and local training labs.
- Command palette for quick navigation.
- Engagement checklist and time-boxed assessment notes.
- Reusable evidence bundles and attachment manager.
- Keyboard-first navigation and accessibility review.
- Model routing profiles (fast, thorough, vision, Council).
- Local test fixtures and mock forms for learning.
- Diffable page snapshots and regression baselines.
- Plugin/integration manager.
- Export/import of project metadata with secret scrubbing.
- Offline help and searchable command/snippet library.

## Release gates

v3.3 is not complete until:
1. All v3.2 regression checks pass.
2. The v3.3 setup works on Chromebook/Debian Linux.
3. Browser scope enforcement is tested, including redirects and third-party resources.
4. Browser stop, workflow stop, and timeouts are verified.
5. JavaScript Lab has a visible approval step.
6. Mini HUD modes and screen permissions are tested.
7. Secrets and local data are not committed.
8. Findings and reports are exportable and clearly labeled.
9. GitHub updater manifests are regenerated only after the release contents are final.
10. A clean backup exists before release tagging.

## Current rule

Do not mark planned items complete because a UI button or placeholder exists. Mark them complete only after the underlying behavior is implemented and tested.
