# VibeSec 4.1 development preview

VibeSec 4.1 is the next development layer on top of the existing v3.3 local security API and v3.2 AI bridge. It is a development preview, not a production release.

## Start the VibeSec desktop or web launcher

From the repository's `v3_3_dev` directory:

    bash desktop/v4/start-v4.sh

The launcher offers the native Desktop App or Web Studio. Browser Lab remains a separate, user-launched Playwright session.

## Install VibeSec 4.1 without replacing the 4.0 menu entry

From `v3_3_dev`:

    bash desktop/v4/install-v41.sh

This creates separate VibeSec AI Studio 4.1 and VibeSec AI Studio 4.1 Logs menu entries and desktop shortcuts. It does not require sudo and does not remove the existing 4.0 launcher.

To remove only the V4.1 menu entries later:

    bash desktop/v4/uninstall-v41.sh

This leaves the 4.0 menu entry, repository, virtual environment, databases, provider keys, workspaces, projects, extension, and evidence untouched.

## V4.1 security assessment

Open **Security Analyzer → Run V4.1 Safe Assessment** after:
1. Launching the Built-in Browser.
2. Navigating to an exact origin that is in Scope Manager.
3. Confirming you own the target or have explicit written authorization.

The assessment reads page DOM metadata and captured response headers. It inspects HTTPS usage, security headers, CORS header observations, form configuration, mixed content, new-tab link isolation, and limited cookie attribute metadata.

It also lists same-origin pathnames already present in the current page DOM (up to 200 links); query values are not recorded. It does not submit forms, read input values, collect credentials, send exploit payloads, or initiate extra HTTP requests. Results are leads marked `needs_verification`, not confirmed vulnerabilities.

## V4.1 mouse and keyboard operator

Browser Lab includes pointer and keyboard actions for the active VibeSec Playwright tab:
- Click or move to viewport X/Y coordinates.
- Scroll a bounded number of pixels.
- Type a short user-supplied string or press an allowlisted navigation key.

Each action requires an explicit confirmation and the current page must remain inside the exact Scope Manager origin. These controls do not operate the operating-system mouse or the user's normal Google Chrome. Clicks and Enter can submit forms, so only use them against an authorized test target.

## Local source-code audit

Open **Security Analyzer → Local source-code audit**, choose a project folder, and confirm the read-only scan. The scanner checks supported Python and JavaScript/TypeScript files for common risky patterns such as dynamic evaluation, shell-enabled subprocesses, unsafe deserialization, disabled TLS verification, DOM HTML sinks, and secret-like assignments.

The scanner runs locally, skips dependency/build folders, caps file and byte counts, does not execute the project, does not upload source, and hides secret-like values. Results are review leads, not confirmed vulnerabilities.

## Existing data and preferences

The existing V3.3 database, provider keys, evidence folder, projects, findings, workflows, and V4 startup preferences are preserved. V4.1 does not migrate or delete existing user data.

See the repository-root README and CHANGELOG for the complete V4.1 preview notes.
