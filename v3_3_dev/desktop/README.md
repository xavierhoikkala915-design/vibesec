# VibeSec Desktop (v3.4 development)

This folder contains the first native Linux desktop shell. It is intentionally a thin control center around the existing v3.3 Python service; it does not replace the Browser Lab or duplicate the database.

## Install desktop dependency

From `v3_3_dev`:

```bash
bash desktop/setup-desktop.sh
```

## Launch

```bash
bash desktop/start-desktop.sh
```

The desktop shell starts the v3.3 backend only when you press **Start VibeSec**. It uses the current v3.3 virtual environment and starts the existing `vibesec_v33` module with a fixed argument list. The local API remains loopback-only on port 8890.

## Current first milestone

- Native PySide6 window with sidebar and dashboard.
- Start, stop, and restart controls for the v3.3 backend.
- Health polling against the local `/api/health` endpoint.
- Authenticated health checks using the existing local pairing token.
- Detection of an already-running backend to avoid starting a duplicate service.
- Startup failures and backend exit messages surfaced in the activity log.
- Graceful backend shutdown through an authenticated loopback API request; Desktop no longer uses SIGTERM for a normal stop.
- A native Browser Lab workspace in the Desktop window, connected to the v3.3 authenticated Browser Lab API.
- Create, list, switch, close, and navigate isolated Chromium tabs from the native Desktop window; navigation still requires confirmation and exact-origin authorization in Scope Manager.
- A shutdown timeout is reported without force-killing the backend, preserving its browser/evidence cleanup.
- Browser Lab tab creation, selection, closing, and navigation across isolated Chromium tabs.
- Open Browser Lab button.
- Startup and backend output shown in a log panel.
- Graceful shutdown when the desktop window closes.

The other navigation areas are clearly marked as planned until they are connected. No data migration is performed.

## Notes

- The existing Chrome Companion remains a separately installed Chrome extension.
- Playwright Chromium remains managed by the existing v3.3 backend.
- The v3.2 AI backend is not automatically started in this initial milestone; the shell will report its connection status when that integration is added.
