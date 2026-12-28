# VibeSec AI Studio 4.3 NOVA — Quick Start

This guide runs the **V4.3 NOVA staging build** from the existing Chromebook/Linux checkout. It does not replace your V4.2 branches or user data.

## 1. Get the staging branch

From your repository root:

```bash
cd ~/VibeSec_AI_Studio_v3.2
git fetch origin
git switch -c v4.3-nova-staging --track origin/v4.3-nova-staging
```

If you already created the local branch, use:

```bash
git switch v4.3-nova-staging
git pull --ff-only origin v4.3-nova-staging
```

## 2. Launch NOVA

From the repository root:

```bash
bash v3_3_dev/desktop/v4/start-v4.3.sh
```

Choose **Desktop App** at the startup screen. The local API is managed by the desktop launcher. The AI bridge can be started from Chat or enabled in Preferences.

## 3. Try the new navigation

- Press **Ctrl+K** to open the quick workspace switcher.
- Press **Ctrl+1** through **Ctrl+9** to jump to the first nine workspaces.
- Type into **Find a workspace…** in the sidebar to filter navigation.
- Use **Show activity** to reveal service logs only when troubleshooting.

## 4. If desktop dependencies are missing

From the repository root:

```bash
cd v3_3_dev
bash setup.sh
bash desktop/setup-desktop.sh
cd ..
bash v3_3_dev/desktop/v4/start-v4.3.sh
```

The setup scripts create/use the local `.venv`; do not run them as root.

## 5. Run the regression tests

From the repository root:

```bash
source v3_3_dev/.venv/bin/activate
PYTHONPATH=v3_3_dev python -m unittest discover -s v3_3_dev/tests
```

## Staging reminder

This is a development preview on `v4.3-nova-staging`. Keep test work within systems you own or have explicit written authorization to assess. The branch is intentionally separate from `v4.2-dev`.
