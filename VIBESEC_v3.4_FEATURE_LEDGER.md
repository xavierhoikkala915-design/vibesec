# VibeSec v3.4 Desktop — Feature Ledger

This is the living checklist for the desktop edition. A checkbox means the feature is implemented and verified, not merely planned.

## Product foundation
- [x] Linux first
- [x] Hybrid professional/futuristic visual direction
- [x] Preserve v3.2 and v3.3 as foundations
- [ ] Native PySide6 desktop shell
- [ ] Desktop application icon and Linux launcher
- [ ] Persistent window geometry and theme settings

## Dashboard and service center
- [ ] Service status cards
- [ ] Start/stop/restart v3.3 backend
- [ ] Accurate health checks and process state
- [ ] Live log viewer with secret redaction
- [ ] Open local web interface
- [ ] Optional v3.2 backend detection/start integration
- [ ] Connection Doctor and recovery mode

## Existing tools — integrate, do not rewrite
- [ ] AI Studio: Gemini, Groq, OpenRouter
- [ ] AI Super Council and specialist agents
- [ ] Browser Lab / isolated Playwright Chromium
- [ ] Chrome Companion / attached real Chrome
- [ ] JavaScript Lab with explicit approval
- [ ] Automation Center and workflow history
- [ ] Security Analyzer and Scope Manager
- [ ] Projects and shared project context
- [ ] Findings and evidence
- [ ] Reports and exports
- [ ] Terminal & Workspace
- [ ] Mini HUD and shared history

## Desktop-native experience
- [ ] System tray
- [ ] Optional always-on-top HUD
- [ ] Notifications
- [ ] Keyboard shortcuts
- [ ] Global search / quick launcher
- [ ] Session restore
- [ ] Workspace profiles
- [ ] Backup and restore manager
- [ ] Update center with verified updates

## Safety, reliability, and privacy
- [x] Separate development branch
- [ ] Fixed process arguments; no arbitrary shell command execution
- [ ] Graceful process shutdown and cleanup
- [ ] Loopback-only service defaults
- [ ] Secrets redacted from logs
- [ ] Existing scope and approval controls preserved
- [ ] No destructive database migration
- [ ] Automated lifecycle tests
- [ ] Chromebook Linux manual validation
- [ ] Linux packaging and install/uninstall test

## Release readiness
- [ ] All milestone tests pass
- [ ] Existing v3.2 and v3.3 workflows regression-tested
- [ ] Backup/restore verified
- [ ] Quickstart and troubleshooting docs complete
- [ ] Release notes and migration notes complete
