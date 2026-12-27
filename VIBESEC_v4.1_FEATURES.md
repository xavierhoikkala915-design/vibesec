# VibeSec AI Studio 4.1 — Security Workstation Plan

**Branch:** `v4.1-dev`  
**Status:** Development preview. This plan distinguishes implemented behavior from planned work.

VibeSec is intended to help developers and authorized security teams identify defects, reproduce them safely, and prepare practical fixes for systems they own or are explicitly authorized to assess.

## Implemented in the 4.1 development branch

### 1. Read-only page assessment
The Security Analyzer can assess the active page in the isolated VibeSec Playwright browser after the exact origin is added to Scope Manager and the user confirms authorization.

Current observations include:
- HTTP versus HTTPS transport.
- Content-Security-Policy, HSTS, MIME-sniffing, and framing headers.
- Broad CORS origin configuration.
- Server technology response headers.
- Form method and form action origin/scheme metadata.
- Password form configuration, without reading input values.
- Mixed active/passive content references.
- Links opened in a new tab without opener isolation.
- A bounded same-origin route inventory from links already present in the active DOM (up to 200 links); it records pathnames only and sends no additional requests.
- Limited cookie-attribute names already captured by Browser Lab; cookie values are never collected.

Each result includes an observation, severity, confidence, evidence, and remediation guidance. Results are labelled `needs_verification`; an observation is not automatically a confirmed vulnerability.

The first assessment mode is deliberately read-only. It does not submit forms, send attack payloads, retrieve secrets, or initiate additional HTTP requests.

### 2. Scoped mouse and keyboard operator
Browser Lab now exposes approval-gated pointer/keyboard actions in the VibeSec-owned Playwright tab:
- Click or move to X/Y coordinates inside the active browser viewport.
- Scroll by a bounded number of pixels.
- Type a short user-provided string.
- Press a limited allowlist of navigation keys.

The backend re-checks the active page against Scope Manager, validates coordinates and input limits, and requires an explicit approval flag. Desktop and Web Studio each display an action confirmation. These controls operate only inside the isolated VibeSec browser; they do not control the operating-system mouse or normal Chrome.

### 3. Local source-code audit
The desktop Security Analyzer includes a folder picker for a read-only local audit of Python and JavaScript/TypeScript source files.

Current checks include:
- Python dynamic execution, shell-enabled subprocess calls, OS shell APIs, unsafe pickle/YAML deserialization, insecure temporary-file creation, and disabled TLS verification.
- JavaScript/TypeScript eval/Function constructors, DOM HTML assignment sinks, and document.write.
- Credential-like string assignments, with the assigned value omitted from evidence.

The scanner skips dependency, virtual-environment, build, and VCS directories; caps file count and file/total sizes; does not execute source files; and does not upload source. Static matches are unverified leads that require code review and data-flow analysis.

### 4. Side-by-side installation
The V4.1 branch provides separate `install-v41.sh` and `uninstall-v41.sh` scripts so its desktop menu entries can coexist with V4.0.

## Planned 4.1 work

These items are roadmap, not features claimed to be finished:
1. Bounded same-origin surface inventory with page-count, time, and request-rate limits.
2. Dependency and configuration audits that read local manifests without uploading source code.
3. Safer API test collections with baseline capture, non-destructive defaults, and per-request approval.
4. Reproducible evidence bundles with redaction, confidence, timestamps, and remediation status.
5. AI-assisted remediation drafts that cite the affected file/line and require developer review before a patch is applied.
6. Retest workflows to compare the finding before and after a fix.

## Safety and authorization model

- Scope Manager remains exact-origin and fail-closed.
- Active tests must be tied to a project and an explicitly authorized target.
- Mouse/keyboard actions and any future state-changing request require individual user approval.
- Safe defaults use conservative rate limits, short timeouts, bounded page counts, and a stop control.
- No stealth, credential theft, persistence, destructive actions, denial-of-service testing, or uncontrolled third-party scanning.
- AI output, page content, and scanner output are untrusted evidence. The tool must distinguish observations, hypotheses, and verified impact.
- Never store cookie values, passwords, API keys, session tokens, or form field values as assessment evidence.

## Verification checklist for contributors

From `v3_3_dev`:

```bash
python -m compileall -q vibesec_v33 tests demo_lab.py
python -m unittest discover -s tests -v
python -m compileall -q desktop
python -m py_compile desktop/v4/launcher.py
bash -n desktop/v4/start-v4.sh desktop/v4/install-v41.sh desktop/v4/uninstall-v41.sh
```

The GitHub Actions desktop workflow runs these checks for the `v4.1-dev` branch.
