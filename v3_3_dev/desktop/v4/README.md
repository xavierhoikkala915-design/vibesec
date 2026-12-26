# VibeSec 4.0 development foundation

This is the 4.0 experience layer on top of the known-good v3.4 desktop branch.

## Run the new startup scene

    cd ~/VibeSec_AI_Studio_v3.2/v3_3_dev
    bash desktop/v4/start-v4.sh

The launcher asks whether to open the native Desktop App or the Web Studio in your default browser. Both destinations start the existing v3.3 API and, by default, the original v3.2 AI bridge. Browser mode keeps the built-in Playwright browser stopped until Browser Lab is explicitly launched.

## Install the Linux application-menu icon and shortcut

    cd ~/VibeSec_AI_Studio_v3.2/v3_3_dev
    bash desktop/v4/install-v4.sh

The installer writes a user-level application entry under ~/.local/share/applications, installs the SVG icon, and creates ~/Desktop/VibeSec AI Studio 4.0.desktop only when the Desktop folder exists. It does not need sudo.

Find VibeSec AI Studio 4.0 in the Linux application menu. The app shortcut opens the cinematic launcher.

## Uninstall the menu entry

    bash desktop/v4/uninstall-v4.sh

This removes only the launcher entry, icon, and optional desktop shortcut. It does not remove the repository, venv, databases, provider keys, workspaces, projects, extension, or evidence.

## Chat without Browser Lab

The new Chat workspace calls the authenticated VibeSec assistant API. It does not launch Playwright and does not require either browser target to be running. The local AI bridge must be running and have a configured provider key for responses.

The Chat experience is available from both native Desktop and the Web Studio. Use Workbench in the web UI or Built-in Browser in Desktop only when you need browser-testing capabilities.

## Preferences

The startup preferences file is ~/.config/vibesec-v4/settings.json. It contains presentation/startup preferences only; secrets and project data remain in their original storage paths.

See VIBESEC_v4.0_BLUEPRINT.md at the repository root for the full feature architecture and phased toolbox roadmap.
