# VibeSec v3.3 Preview — Chromebook Quickstart

This guide checks out the v3.3 development branch without replacing the stable v3.2 main branch.

## 1. Protect and update your local repository

Open Linux Terminal:

    cd ~/VibeSec_AI_Studio_v3.2
    git status

If Git says the working tree is clean, continue:

    git fetch origin
    git switch -c v3.3-dev --track origin/v3.3-dev

If Git says the local branch already exists, use:

    git switch v3.3-dev
    git pull --ff-only

Do not switch away from main with uncommitted local changes. Commit or safely stash your own changes first.

## 2. Install the v3.3 preview

    cd ~/VibeSec_AI_Studio_v3.2/v3_3_dev
    bash setup.sh

This creates a local .venv, installs Playwright, downloads Chromium, and runs unit tests. It does not replace the stable v3.2 Python environment.

## 3. Start the v3.3 Browser Lab

    bash start.sh

Open http://127.0.0.1:8890. Keep the terminal open.

## 4. Start a safe local demo target

Open another Linux Terminal tab and run:

    cd ~/VibeSec_AI_Studio_v3.2/v3_3_dev
    python3 demo_lab.py

The demo is available at http://127.0.0.1:8765. It runs on loopback only and is designed for testing VibeSec's browser controls.

In Browser Lab:
1. Enter http://127.0.0.1:8765 as the target origin.
2. Enter a label such as Local VibeSec Demo.
3. Tick the authorization checkbox and add the origin.
4. Launch Chromium.
5. Navigate to http://127.0.0.1:8765.
6. Try Inspect DOM, Storage metadata, Passive header review, Screenshot, and the sample JavaScript inspection.
7. Review the workflow JSON before running it.

The demo intentionally omits some security headers so the passive reviewer has observations to display. This is a training fixture, not a vulnerability claim.

## 5. Connect the existing v3.2 AI providers

In a third terminal, start v3.2 as usual:

    cd ~/VibeSec_AI_Studio_v3.2
    bash start-vibesec.sh

Configure your provider keys in v3.2 Settings and leave it running on port 8888. The v3.3 Mini HUD sends local requests to that existing backend. You do not need to enter keys again in v3.3.

## 6. Stop and return to v3.2

Press Ctrl+C in the v3.3 and demo terminal windows when finished. To return to stable v3.2:

    cd ~/VibeSec_AI_Studio_v3.2
    git switch main
    bash start-vibesec.sh

The v3.2 main branch remains the stable line. v3.3 work stays on v3.3-dev until reviewed and tested.
