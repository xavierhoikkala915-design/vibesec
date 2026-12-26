# ⚡ VibeSec AI Studio v3.2

A local-first AI coding and authorized security-testing workspace.

## What's new in v3.2

- **Mini HUD 2.0:** a floating chat window that displays AI replies, stays open, loads recent chat history, and syncs messages with the main Studio.
- **Screenshot reliability:** pasted images are resized and converted to JPEG before upload; screen upload errors are surfaced.
- **System diagnostics:** open the Changelog tab and select **Run system check**.
- **Stability:** overlapping chat requests are blocked, and existing local data locations are retained.

See `CHANGELOG.md` for the release history.

## Chromebook / Linux installation

VibeSec uses Python's standard library; no `pip install` step is required. Python 3.10 or newer is recommended.

1. Stop any older VibeSec server with `Ctrl+C` in its Terminal.
2. In the Chromebook **Files** app, drag `VibeSec_AI_Studio_v3.2.zip` into **Linux files**.
3. Open Linux Terminal and extract the ZIP:

   ```bash
   cd ~
   python3 -m zipfile -e VibeSec_AI_Studio_v3.2.zip .
   ```

4. Start VibeSec:

   ```bash
   cd ~/VibeSec_AI_Studio_v3.2
   python3 vibesec_studio_v3.py
   ```

5. In Chrome, open:

   ```text
   http://localhost:8888
   ```

   If that address does not load, try `http://127.0.0.1:8888`.

6. Open **Settings** and enter your API key. Then open **Changelog** and click **Run system check**.

Keep the Terminal window open while you use VibeSec. Press `Ctrl+C` there to stop the server.

## Opening Mini HUD 2.0

1. Open VibeSec in Chrome.
2. Click **Mini HUD** in the left-side Screen Vision panel.
3. If Chrome blocks the popup, allow popups for the local VibeSec page and click the button again.
4. Type a message in the Mini HUD. Its reply should appear in the HUD and in the main Studio chat.
5. To attach a screen, first share your screen in the main Studio, then check **Attach shared screen** in the HUD.

The HUD is a companion window to the main Studio, so keep the main Studio tab open while using it.

## Existing data is preserved

By default, VibeSec continues to use these same locations as v3.1:

- Application database: `~/ai-studio/vibesec_v3.db`
- Workspace: `~/pentest-workspace`
- API keys: `~/.local/share/opencode/auth.json`

Installing v3.2 in its own folder does not replace the old v3.1 folder. The database, workspace, and key file are not bundled into the ZIP.

## Providers

Supported providers are Google Gemini, Groq, and OpenRouter. Add keys in **Settings**. VibeSec does not bundle API keys, and live provider requests cannot be verified until you configure your own key.

The default Google model is `gemini-3.8-flash`. You can override it before launch with the `VIBESEC_GOOGLE_MODEL` environment variable if your account uses another supported model ID.

## Important safety notes

- The server binds to `127.0.0.1` only. Do not expose port 8888 to your LAN or the public internet.
- The Terminal and code runner can execute commands/programs on your Chromebook's Linux environment. Review code and commands before running them.
- The HTTP Repeater sends real network requests. Use it only for systems you own or are explicitly authorized to test.
- The Agent Planner proposes commands but does not execute them automatically.
- Keep API keys private. Never paste keys into chat or share your `auth.json` file.

## Troubleshooting

- **Address already in use:** stop the older VibeSec process with `Ctrl+C`, then run the v3.2 start command again.
- **UI file not found:** keep `vibesec_studio_v3.py` and `v3_ui.html` in the same folder.
- **No AI response:** verify a key is configured in Settings and check the exact provider error returned by VibeSec.
- **Mini HUD does not open:** allow popups for `localhost` / the local VibeSec page, then click **Mini HUD** again.
- **JavaScript code does not run:** install Node.js in Linux if you want to use the JavaScript runner. Python and Bash runners are separate.
