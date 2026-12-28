# VibeSec AI Studio 4.2 — Combined Feature Ledger

**Target development branch:** `v4.2-dev`  
**Current implementation branch:** `v4.2-integration-staging`  
**Base:** `v4.1-dev` at commit `76312fc`  
**Purpose:** combine the documented LLMtary and PenPeeper capabilities with every existing VibeSec workspace. This ledger is the coverage checklist; items are not described as complete until their status is changed after implementation and tests.

## Status key

- **Existing:** already present in the 4.1 codebase.
- **Foundation added:** implemented in the initial 4.2 service layer, not yet fully exposed in both UIs.
- **Planned:** must still be implemented and tested.
- **Adapted:** preserved as a feature goal but redesigned to keep authorized, non-destructive operation safe.

## A. Preserve all existing VibeSec functionality

| Feature | Status |
|---|---|
| AI Chat, local AI bridge, provider configuration, and AI Council | Existing |
| Browser Lab with isolated Playwright profile, tabs, events, screenshots, and page inspection | Existing |
| Exact-origin Scope Manager and explicit authorization confirmation | Existing |
| Read-only active-page security assessment | Existing |
| Scoped browser mouse and keyboard operator with per-action approval | Existing |
| Local Python and JavaScript/TypeScript source audit | Existing |
| JavaScript Lab and snippet storage | Existing |
| Automation Center with pause, resume, stop, and workflow history | Existing |
| Projects, Findings, and Reports workspaces | Existing |
| Tools & Playbooks and installed-tool inventory | Existing |
| Terminal & Workspace and existing desktop launcher | Existing |
| Chrome Companion with explicit tab attachment | Existing |
| Existing v3.2/v3.3 data, configuration, and provider-key locations | Preserve; no destructive migration |

## B. PenPeeper-inspired engagement lifecycle and asset inventory

| Feature | Status |
|---|---|
| Gather → Search → Findings → Report engagement workflow | Planned integration with existing workspaces |
| Multi-engagement / multi-project management | Foundation added: separate local SQLite engagement store |
| Asset discovery and asset inventory | Foundation added: typed assets and metadata |
| Device/asset icons and labels | Foundation added |
| Non-device findings and assets | Foundation added |
| Finding severity, confidence, status, CVSS, and CVE link | Foundation added: finding update API and desktop/Web status, tag, CVSS, and CVE controls |
| Incomplete, in-progress, verified, false-positive, and resolved states | Foundation added: report defaults to Confirmed/Resolved only; optional explicit override includes unverified/false-positive rows |
| Tags and advanced finding search/filter | Foundation added |
| Keyword/category search across services, findings, CVEs, and assets | Foundation added: finding keyword/tag filters in API and UI; cross-entity category search still planned |
| Move assets between engagements | Foundation added: move API also moves linked findings, notes, and scan history |
| Manual finding-to-CVE association | Foundation added |
| Engagement notes and evidence attachments | Foundation added on staging: bounded 5 MB files, safe generated storage names, SHA-256 integrity checks, engagement-scoped APIs, desktop attach/download/delete controls, per-asset/per-finding selectors, IDs in the engagement summary, stale-selector clearing on engagement changes, and backend validation that finding-linked evidence uses the finding's asset; metadata follows asset moves, encrypted project transfer and guided report indexes |
| Import third-party scan results | Foundation added on staging: Nmap XML, normalized JSON, CSV, and LLMtary nested `device`/`open_ports` JSON; allowlisted OS/SMB/web observations are retained and credential-like fields discarded |
| View original/raw scan output | Planned UI integration; bounded scan summaries are stored |
| Avoid accidentally rerunning the same scan | Foundation added: per-asset/tool/profile cooldown fingerprint |
| Multiple scan profiles and concurrent scan configuration | Planned; execution concurrency and UI controls remain |
| Tool connectivity checks and tool-version display | Foundation added on staging: desktop inventory detects 24 local security/development utilities using fixed version/help-only arguments; no install or target scan is performed by inventory |
| Tool installation guidance and user-approved install commands | Planned; no silent package installation |
| Ten themes / appearance presets | Planned; existing VibeSec appearance settings must be preserved |
| Telnet client | Adapted: bounded, read-only connection/banner inspection first; no unrestricted interactive shell |

## C. LLMtary-inspired recon, analysis, and validation

| Feature | Status |
|---|---|
| Passive DNS and host resolution | Foundation added: system-resolver observation |
| Network/service discovery and banner/service fingerprinting | Foundation added: conservative Nmap TCP connect profile plus imported Nmap/XML inventory; deeper live service/banner parser planned |
| Web technology fingerprinting and WAF hints | Foundation added: WAF provider hints from response headers are low-confidence only; technology fingerprint enrichment still planned |
| Certificate extraction and TLS metadata | Foundation added: approved, verified TLS handshake |
| Single-request HTTP metadata/header inspection | Foundation added: approved HEAD request; redirects are not followed |
| Internal/external target classification | Foundation added: IP/local-domain heuristic; exact-origin scope remains the authorization authority |
| Device-type classification from observed ports and banners | Foundation added on staging: expanded LLMtary weighted taxonomy for routers, printers, Windows/Linux endpoints and servers, media, API, database, network appliance, and IoT devices; confidence-qualified only |
| Device-specific analysis focus guidance | Foundation added on staging: safe manual-review checklist is attached to each asset fingerprint; no credential, exploit, or network actions |
| AD, IPv6, SNMP, and AJP evidence indicators from stored scan metadata | Foundation added on staging: low-confidence hints only; no network activity or verification |
| CVSS v3.1 base-score calculator | Foundation added: adapted deterministic calculator with vector validation |
| Subdomain-takeover signature matching | Foundation added: evidence-only candidate matching; no network requests and no automatic confirmation |
| Two-phase analysis: service/version matching then specialist analysis | Foundation added: structured service inventory then opt-in NVD candidate correlation; specialist AI deep dives still planned |
| CVE matching and NVD lookup/search | Foundation added: NVD CVE 2.0 client |
| DNS, OSINT, and email-security checks | Foundation added: DNS A/MX/NS/TXT-SPF/DMARC/CAA profiles; broader OSINT and email posture research planned |
| Web checks: headers, CORS, forms, auth configuration, CMS hints | Existing passive checks plus planned expansion |
| API checks: OpenAPI, CORS, JWT, GraphQL, OAuth configuration | Planned |
| Business-logic, SSTI, and request-smuggling analysis | Adapted: safe review/checklists first; no uncontrolled payload loops |
| Active Directory and Windows service review | Planned, strictly scoped |
| TLS and operating-system configuration deep-dives | Planned |
| Product/technology deep-dive research | Planned |
| Findings deduplication and semantic approach exhaustion | Foundation added: deterministic action fingerprints and near-duplicate finding grouping; model-assisted semantic analysis still planned |
| Rate-limit detection and stop/cooldown handling | Foundation added: bounded per-target action budget and timeout stop |
| RECON → ANALYSIS → VERIFICATION → EXPLOITATION → CONFIRMATION agent phases | Foundation added: bounded state controller |
| Confirmed-artifact context passed to subsequent checks | Foundation added: bounded evidence context |
| Attack-chain linking and reporting | Foundation added: action-chain IDs and shared-asset/CVE grouping; richer UI/report presentation planned |
| Post-assessment enumeration | Adapted: only approved, non-destructive, in-scope checks |
| Session-wide credential context | Adapted: opaque references only; VibeSec will not store passwords, cookies, API keys, or session tokens in assessment records |
| Authenticated re-analysis | Planned through user-selected browser/session references, with renewed approval and exact scope checks |
| AI-proposed commands with live output | Foundation added: fixed reviewed profiles, bounded output, explicit approval, and desktop/Web controls; model-generated plan-to-profile mapping and stepwise review still planned |
| Allow Once / Always Allow / Deny | Foundation added: exact-profile approval store; user approval and scope checks remain enforced every run |
| Two-tier command validation | Adapted: static profile/argument policy plus backend scope and approval validation; no LLM approval override |

## D. Tool inventory and integrations

The tool manager must detect availability, show purpose/version, test connectivity, explain missing tools, and offer approved installation guidance. Tool detection is not permission to run a tool.

| Tool family | Status |
|---|---|
| Nmap | Inventory present; one conservative TCP connect profile in foundation |
| dig / host | Foundation added: fixed A/MX/NS/TXT-SPF/DMARC/CAA dig profiles; host remains inventory-only |
| curl / wget | Foundation added: bounded curl HTTP HEAD profile with redirects disabled; wget remains inventory-only |
| OpenSSL / testssl.sh | OpenSSL certificate inspection foundation; testssl integration planned |
| WhatWeb | Foundation added: level-1 fingerprint profile, single worker, bounded timeouts, no redirects |
| Nuclei | Foundation added: misconfig/SSL template tags only, info/low/medium severities, 2 requests/sec, one worker, 5-second timeout, zero retries, explicit approval |
| Nikto | Inventory present; higher-noise profile requires separate review |
| SearchSploit | Inventory present; bounded local reference-search profile in foundation |
| SMBClient / Enum4Linux | Inventory present; scoped read-only inventory profiles planned |
| FFUF / Gobuster / DIRB | Foundation added: FFUF/Gobuster use a built-in 12-path list, one worker, 2 requests/sec; DIRB remains inventory-only |
| SNMP tools | Inventory present; community-string handling must never store secrets |
| SQLMap | Inventory present; not enabled in the initial safe runner |
| Hydra / Medusa | Inventory present; credential-attack workflows are not enabled |
| Metasploit | Inventory present; arbitrary exploit execution is not enabled |
| Telnet | Inventory present; read-only connectivity inspection is the initial adaptation |

## E. Reports, exports, and project portability

| Feature | Status |
|---|---|
| HTML, Markdown, JSON, CSV, and PDF reporting | Foundation added: guided exports in desktop and Web Studio; HTML/Markdown/JSON/CSV/PDF with severity chart, download endpoint, and completed-finding filter |
| CVSS severity and business-risk prioritization | Foundation added: CVSS/severity plus confidence triage score; business-context weighting remains planned |
| AI executive summary | Foundation added: explicit user-triggered summary through existing configured AI bridge; output is a draft requiring review |
| AI evidence examination, suggested verification steps, and remediation recommendations | Foundation added on staging: explicit-share per-finding AI review with secret-pattern redaction, untrusted-evidence handling, non-exploitative checks, and mandatory human review |
| Guided report sections and templates | Foundation added: configurable Executive Summary, Methodology, Remediation Roadmap, Risk Summary, Technical Findings, and Evidence Attachments metadata index in Markdown/HTML/JSON/PDF; richer template designer remains planned |
| Editable report builder | Planned |
| Custom summary graphics and charts | Planned |
| Encrypted project export/import | Foundation added: desktop UI and API integrated; versioned AES-256-GCM/PBKDF2 bundles strip secret fields and preserve assets, findings, notes, scan history, and integrity-checked evidence attachments (5 MB evidence cap) |
| PenPeeper-compatible `.penex` import/export | Planned only if format/license/compatibility permits; no claim of file-format compatibility yet |
| Evidence redaction and reproducible bundles | Foundation added: common secret patterns are redacted from AI finding context and report attachment metadata; Markdown metadata is escaped, evidence files are SHA-256 verified, and attachments are included in encrypted bundles; broader redaction coverage remains planned |
| Before/after retest comparison | Planned |

## F. AI provider support and product quality

| Feature | Status |
|---|---|
| Existing VibeSec provider settings and local AI bridge | Existing |
| Bounded concurrent AI bridge requests | Foundation added: Python adaptation of LLMtary's MIT-licensed semaphore; capped at 10 concurrent calls, with exception-safe release and unit tests |
| Ollama / LM Studio / OpenAI / Anthropic / Gemini / OpenRouter / custom endpoints | Planned provider coverage review; reuse the existing provider bridge where supported |
| AI service/version/CVE reasoning and technology-specific analysis | Planned |
| AI recommendations with confidence/evidence separation | Planned |
| Prompt injection resistance for imported scan output and web content | Foundation added: AI plan, executive summary, and per-finding guidance prompts label imported evidence as untrusted; broader provider-side red-team coverage remains planned |
| Desktop and Web Studio parity | Planned |
| Chromebook/Linux installation, recovery, backup/restore, and regression tests | Existing foundation; 4.2 validation planned |

## G. License and attribution policy

- VibeSec retains its existing GPL-3.0-only project license.
- LLMtary is MIT-licensed. VibeSec includes adapted Python implementations of its concurrency limiter, CVSS v3.1 calculator, weighted multi-family device classifier, manual-review focus guidance, and evidence-only takeover signature matcher. VibeSec also adds low-confidence AD/IPv6/SNMP/AJP hints from stored observations. These helpers do not initiate network traffic or verify vulnerabilities. Upstream copyright and MIT license are preserved in `third_party/licenses/LLMtary-MIT.txt`.
- PenPeeper's repository license includes a Commons Clause restriction. Credit alone does not remove that restriction. The initial 4.2 work independently implements compatible concepts and does not copy PenPeeper source. Any later source-code reuse requires separate license review or written permission from its author.
- See `THIRD_PARTY_NOTICES.md`.

## Staging maintenance

| Feature | Status |
|---|---|
| SQLite connection lifecycle in the existing V3.3 store | Foundation added on staging: transaction-scoped connections now commit/rollback and close deterministically; startup schema connection also closes; regression tests cover success and exception paths |

## Delivery rule

This is the full tracked scope, not a claim that all features are already implemented. Every row must be implemented, tested, or explicitly marked adapted/deferred with a reason before a 4.2 release candidate is declared. Existing v4.1 functionality and user data must remain intact.
