# VibeSec 4.2 — Isolated Integration Staging Plan

**Staging branch:** `v4.2-integration-staging`  
**Protected working baseline:** `v4.2-dev` at `97548517e3851530ae127a0046faa03733f3169a`  
**Purpose:** integrate and validate upstream capabilities away from the working development branch. Nothing from this branch is promoted until the full staged test gate passes and the changes are reviewed.

## Pinned upstream sources

These exact commits are used by staging CI so test results are reproducible:

| Project | Repository | Commit | Language / UI | License |
|---|---|---|---|---|
| LLMtary | https://github.com/chetstriker/LLMtary | `92fa022a11b32d418d80a99bc29801cb5f9e48af` | Dart / Flutter | MIT |
| PenPeeper | https://github.com/chetstriker/PenPeeper | `e0c5712bf832b48d32ce7728876680148940e3f6` | Dart / Flutter | Apache 2.0 with Commons Clause |

Upstream branches may move. Do not silently update these pins; review the diff, license, dependencies, and upstream tests before changing them.

## Integration rules

1. Keep this branch isolated from `v4.2-dev`. Do not merge or cherry-pick staged work into the development branch while any required test is failing or skipped.
2. Preserve upstream source identity and license notices for every copied or adapted portion. Record source file, upstream commit, original license, local destination, and modifications.
3. LLMtary's MIT-licensed code may be adapted with its copyright and license notice retained. VibeSec already contains initial Python adaptations for bounded LLM concurrency, CVSS 3.1 scoring, device classification, and evidence-only takeover candidate matching; those are a starting point, not proof that the full upstream feature set is complete.
4. PenPeeper's repository license includes a Commons Clause restriction. Do not copy or create derivative versions of its source in VibeSec's GPL-3.0-only codebase unless the compatibility question is resolved by written permission from the copyright holder or a qualified license review. Its published feature descriptions may guide an independently designed implementation; attribution does not remove the restriction.
5. Both upstream projects use Flutter/Dart, while VibeSec's existing desktop/web implementation is Python/PySide6 and web UI. Do not paste incompatible Flutter UI or database code into the Python application. Port logic behind explicit adapters, or run a genuinely separate component only where the architecture and licensing permit it.
6. Keep current VibeSec data, configuration, provider-key paths, and existing workspaces backward compatible. Tests must use temporary databases and isolated test data.

## Baseline test findings

The current staging CI runs the exact pinned upstream commits alongside VibeSec's own checks. CI-only compatibility changes affect temporary upstream checkouts; neither upstream repository is modified.

- **VibeSec:** the desktop-foundation job passed **116 unit tests** and the desktop import/compile, Web Studio JavaScript syntax, and shell-script syntax checks on commit `98eb0e2116b01ea51ae5e9c6aaf7240f4afdbaf4`. This includes the report evidence-index test and SQLite connection lifecycle regression; no SQLite `ResourceWarning` appeared in that run.
- **LLMtary:** the temporary checkout rewrites the stale test-only `package:penexecuter/...` imports to the current declared package name `llmtary`. The pinned suite then reports **119 passed, 2 failed**: the prompt integration test expects a `proofCommand` output block that the current prompt omits, and the Flutter template counter-widget smoke test still expects a counter that is not part of the current LLMtary app. These are visible upstream source/test mismatches, not VibeSec regressions.
- **PenPeeper:** staging pins `flutter_quill 11.5.1` via a temporary `pubspec_overrides.yaml` because the locked 11.5.0 release does not implement the Flutter 3.44+ `TextInputClient.onFocusReceived` API. With that compatibility pin, the pinned suite reports **142 passed, 9 failed**: seven findings/repository tests access `DatabaseHelper` before `AppPathsService.initialize()`; one clipboard widget test mocks Flutter's platform clipboard channel while the implementation uses `SuperClipboard`; and one app smoke test builds the widget without running app-path initialization.
- These upstream failures are not skipped or counted as passing. No source code is copied from PenPeeper; independent VibeSec implementations continue to use their own tests. Any future upstream source reuse requires the relevant source/license review and tests to pass.


## Staged test gates

### Gate 0 — Reproducible baseline

- Run the pinned upstream test suite for LLMtary.
- Run the pinned upstream test suite for PenPeeper.
- Run VibeSec's complete Python unit suite.
- Compile VibeSec Python sources and import the desktop modules in offscreen Qt mode.
- Record existing failures separately from regressions introduced by an adaptation.

### Gate 1 — Each feature family

For each port or independent implementation:

- Add focused unit tests before connecting the feature to application UI.
- Test normal, invalid, boundary, timeout, and failure paths.
- Validate authorization, exact scope, rate limits, safe command profiles, and secret redaction wherever execution or assessment is involved.
- Test storage migrations against both an empty temporary database and a copy of the prior schema.
- Keep the feature disabled or isolated until its focused tests pass.

### Gate 2 — Integration

- Run the entire VibeSec suite after each feature family.
- Test imports, service/API wiring, UI visibility, and desktop launch/import paths.
- Verify there are no regressions to the original VibeSec workspaces or user data paths.
- Add regression tests for each discovered issue and rerun the full suite.

### Gate 3 — Promotion review

Promotion requires all of the following:

- Both pinned upstream test jobs pass, or any upstream failure is explicitly investigated and documented as unrelated/blocked.
- VibeSec unit, compile, desktop import, JavaScript syntax, and shell syntax checks pass.
- New integration tests pass.
- License and attribution review is complete for every reused source file.
- The feature ledger is updated to reflect what is actually implemented and tested.
- A reviewable pull request is opened from this branch to `v4.2-dev`. Do not merge automatically.

## Initial capability map

### LLMtary

- Recon and service fingerprinting: DNS, TCP/service inventory, HTTP/TLS metadata, technology hints.
- Analysis: two-phase findings analysis, CVE matching, CVSS, device classification, takeover candidate signatures, deduplication, severity/confidence and attack-chain reasoning.
- Execution controls: scope validation, command policy, approval workflows, timeouts, bounded output, cancellation, concurrency and rate-limit handling.
- Reporting: finding evidence, remediation, summaries and export formats.

High-impact exploit automation, credential attacks, arbitrary shell execution, post-exploitation and secret persistence are not to be transplanted as-is. Any related capability must be redesigned around VibeSec's explicit authorization, reviewed fixed profiles, non-destructive defaults, and user approval.

### PenPeeper

- Engagement/project lifecycle and asset inventory.
- Finding lifecycle, severity/CVSS/CVE, tags, evidence and search.
- Scan adapters and import/normalization for supported tools.
- NVD/CVE enrichment.
- Report templates, charts, PDF/HTML/CSV exports and executive summaries.
- Encrypted project portability and conflict-safe import.
- Tool readiness/version checks, themes and evidence organization.

The existing VibeSec v4.2 feature ledger remains the coverage checklist. Mark a row complete only after the corresponding implementation and tests exist.

## First staging commit

The first staging commit adds this plan and enables CI to test both pinned upstream Flutter projects alongside the existing VibeSec development checks. It intentionally does not change `v4.2-dev` or import PenPeeper source.
