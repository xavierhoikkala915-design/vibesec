# VibeSec AI Studio 4.3 NOVA — Upgrade Roadmap

**Development branch:** `v4.3-nova-staging`  
**Base:** `v4.2-integration-staging`  
**Purpose:** make VibeSec easier to learn, faster to navigate, more transparent, and more capable for authorized security assessments.

## Status and delivery rules

This is a **100-item proposed feature roadmap**, not a claim that 100 features are already implemented. Each item starts as **Proposed** and must move through Design → Implemented → Tested → Reviewed before it can be called complete. Existing V4.2 functionality remains the foundation and must not regress.

The first NOVA milestone delivers a more discoverable desktop shell: searchable navigation, a global workspace switcher, keyboard shortcuts, clearer page descriptions, more readable typography, and a collapsible service-activity panel.

## Product principles

1. Make common tasks obvious and advanced controls discoverable.
2. Explain what a check does, what it does not do, and what evidence it produces.
3. Keep testing restricted to targets with explicit authorization and exact scope.
4. Preview meaningful actions, require approval where appropriate, and make cancellation easy.
5. Treat scanner output and AI analysis as leads until evidence supports a conclusion.
6. Never store passwords, session tokens, or provider secrets in assessment evidence.
7. Build in small testable batches; keep V4.2 branches untouched until the new branch is validated.

## Proposed feature backlog

### Navigation, learning & usability

| # | Feature | Status |
|---:|---|---|
| 001 | Global command palette for actions and workspace jumps | Proposed |
| 002 | Live workspace search with typo-tolerant matching | Proposed |
| 003 | Complete keyboard shortcut map and editable bindings | Proposed |
| 004 | Back and forward navigation history | Proposed |
| 005 | Pin favorite workspaces to the top of navigation | Proposed |
| 006 | Recently used workspace list | Proposed |
| 007 | Beginner and advanced interface modes | Proposed |
| 008 | Plain-language glossary for security terminology | Proposed |
| 009 | First-run guided tour with a practice engagement | Proposed |
| 010 | Contextual help panel on every major workspace | Proposed |

### Engagement & scope control

| # | Feature | Status |
|---:|---|---|
| 011 | Per-engagement authorization record and review date | Proposed |
| 012 | Reusable rules-of-engagement templates | Proposed |
| 013 | Visual domain, IP, and URL scope explorer | Proposed |
| 014 | Include and exclude pattern manager | Proposed |
| 015 | Scope drift detection and change alerts | Proposed |
| 016 | Approval queue for sensitive assessment actions | Proposed |
| 017 | Clear target ownership and scope status badges | Proposed |
| 018 | Allowed assessment windows and blackout schedules | Proposed |
| 019 | Unified engagement activity timeline | Proposed |
| 020 | Redacted handoff package for external reviewers | Proposed |

### Reconnaissance & asset intelligence

| # | Feature | Status |
|---:|---|---|
| 021 | Passive DNS history and change comparison | Proposed |
| 022 | Certificate inventory with expiration tracking | Proposed |
| 023 | TLS posture comparison across assets | Proposed |
| 024 | HTTP response metadata history | Proposed |
| 025 | Technology fingerprint confidence explanations | Proposed |
| 026 | Interactive asset relationship graph | Proposed |
| 027 | Import preview with field mapping and deduplication | Proposed |
| 028 | Per-asset evidence provenance timeline | Proposed |
| 029 | Discovery snapshots with before-and-after diffs | Proposed |
| 030 | Visual reconnaissance profile builder | Proposed |

### Web and API assessment

| # | Feature | Status |
|---:|---|---|
| 031 | Guided OWASP web review checklist | Proposed |
| 032 | Cookie attribute and session metadata reviewer | Proposed |
| 033 | Content Security Policy and header explainers | Proposed |
| 034 | CORS policy comparison and risk explanations | Proposed |
| 035 | Redirect and origin transition map | Proposed |
| 036 | Form configuration review without submitting forms | Proposed |
| 037 | OpenAPI and Swagger specification analyzer | Proposed |
| 038 | JWT configuration and algorithm review | Proposed |
| 039 | Local GraphQL schema and configuration review | Proposed |
| 040 | API inventory with endpoint ownership notes | Proposed |

### Vulnerability intelligence & triage

| # | Feature | Status |
|---:|---|---|
| 041 | CPE-aware CVE correlation | Proposed |
| 042 | EPSS exploit-likelihood context | Proposed |
| 043 | CVSS v4.0 scoring alongside v3.1 | Proposed |
| 044 | Known Exploited Vulnerabilities feed indicators | Proposed |
| 045 | SBOM import and dependency finding correlation | Proposed |
| 046 | Advanced duplicate and related-finding consolidation | Proposed |
| 047 | Evidence-backed confidence scoring | Proposed |
| 048 | Remediation verification checklist and retest status | Proposed |
| 049 | Risk acceptance records with expiration dates | Proposed |
| 050 | Vulnerability trend and aging dashboard | Proposed |

### Manual verification workbench

| # | Feature | Status |
|---:|---|---|
| 051 | Authentication and session review guide | Proposed |
| 052 | Role and permission comparison matrix | Proposed |
| 053 | Non-destructive access-control test-case organizer | Proposed |
| 054 | Input validation review planner | Proposed |
| 055 | File-upload policy and storage review guide | Proposed |
| 056 | SSRF and template-injection design review checklists | Proposed |
| 057 | Rate-limit observation log and stop guidance | Proposed |
| 058 | Business-logic test case planner | Proposed |
| 059 | Manual request composer with scope and approval preview | Proposed |
| 060 | Reusable safe verification procedure library | Proposed |

### Tools and controlled automation

| # | Feature | Status |
|---:|---|---|
| 061 | Tool capability cards with supported use cases | Proposed |
| 062 | Versioned and reviewed tool profile catalogue | Proposed |
| 063 | Preflight preview showing scope, impact, and limits | Proposed |
| 064 | Command preview with explicit approval receipt | Proposed |
| 065 | One-click cancellation and bounded timeout controls | Proposed |
| 066 | Configurable secret and personal-data output redaction | Proposed |
| 067 | Job queue with strict concurrency limits | Proposed |
| 068 | Per-target cooldown and request-budget dashboard | Proposed |
| 069 | Dependency health checks with beginner instructions | Proposed |
| 070 | Evidence-linked execution history for every tool run | Proposed |

### Evidence and reporting

| # | Feature | Status |
|---:|---|---|
| 071 | Chronological evidence timeline | Proposed |
| 072 | Screenshot annotation and callout editor | Proposed |
| 073 | Side-by-side evidence comparison | Proposed |
| 074 | Exportable chain-of-custody manifest | Proposed |
| 075 | Visual report theme and template designer | Proposed |
| 076 | Executive risk summary builder | Proposed |
| 077 | Remediation roadmap export | Proposed |
| 078 | Finding retest and closure report | Proposed |
| 079 | PDF accessibility and readability checks | Proposed |
| 080 | Scheduled report preparation with user confirmation | Proposed |

### AI assistance and explainability

| # | Feature | Status |
|---:|---|---|
| 081 | Plain-language explanation for every finding | Proposed |
| 082 | Evidence-grounded summaries with source references | Proposed |
| 083 | Remediation guidance linked to affected code or configuration | Proposed |
| 084 | Alternative hypotheses and reasons a lead may be a false positive | Proposed |
| 085 | Evidence-gap detection before marking a finding verified | Proposed |
| 086 | AI-generated safe test plans requiring human approval | Proposed |
| 087 | Auditable record of AI suggestions and user decisions | Proposed |
| 088 | Local preview of redactions before AI sharing | Proposed |
| 089 | Side-by-side provider response comparison | Proposed |
| 090 | Optional local/offline model connector | Proposed |

### Collaboration, platform & quality

| # | Feature | Status |
|---:|---|---|
| 091 | Engagement backup and restore wizard | Proposed |
| 092 | Conflict-aware project export and re-import | Proposed |
| 093 | Role-aware sharing with default redaction | Proposed |
| 094 | Read-only reviewer mode | Proposed |
| 095 | Searchable audit event explorer | Proposed |
| 096 | Documented extension and plugin API | Proposed |
| 097 | Plugin manifest and signature verification | Proposed |
| 098 | Accessibility audit for keyboard and screen readers | Proposed |
| 099 | Offline help and documentation center | Proposed |
| 100 | Explicit opt-in operational telemetry with clear controls | Proposed |

## Delivery phases

- **Phase 1 — NOVA shell:** navigation redesign, quick switcher, keyboard controls, typography, context help, and activity panel.
- **Phase 2 — Guided assessments:** beginner-first workflows, engagement onboarding, scope visualizer, preflight explanations, and safe verification plans.
- **Phase 3 — Intelligence:** improved asset graph, evidence provenance, web/API analysis, and vulnerability triage.
- **Phase 4 — Evidence and AI:** report builder, evidence timeline, grounded AI assistance, redaction preview, and reviewer workflow.
- **Phase 5 — Platform quality:** plugin controls, backup/restore, accessibility, reliability, and performance.

## Safety and authorization boundary

VibeSec is for systems the operator owns or is explicitly authorized to assess. The roadmap prioritizes passive discovery, configuration review, bounded non-destructive checks, manual verification, and remediation. It does not authorize credential theft, stealth, persistence, uncontrolled exploitation, or testing outside the recorded scope.

## Initial NOVA UI behavior

- **Ctrl+K:** open the global workspace switcher.
- **Ctrl+1 … Ctrl+9:** jump to the first nine workspaces in sidebar order.
- **Sidebar search:** filter navigation entries without changing their underlying page indexes.
- **Service activity:** hidden by default to preserve workspace space; reveal it when troubleshooting.
- **Page descriptions:** short plain-language guidance appears under each workspace title.

## Acceptance gates

- All existing V4.2 tests pass on this branch.
- New navigation behavior has regression coverage.
- Python compilation and static checks pass.
- Existing settings, projects, findings, evidence, and service ports remain compatible.
- Scope controls, explicit approvals, local-only service binding, and secret redaction remain intact.
- No feature is marked complete until its implementation and tests exist.
