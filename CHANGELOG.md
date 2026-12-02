# Changelog

## 1.1.0 (2026-12-02)

- **Works with no commands.** Install the plugin and that's it: the session-start hook sets up `.gatekeeper/` in each project automatically (never in your home folder), the guard blocks credentials, and Claude asks the model-routing questions at the start of its first reply in a new project.
- Removed the `/gatekeeper:ask` and `/gatekeeper:research` commands. The routing helpers (`researcher`, `builder`, `quick`) still do that work automatically.
- The `secrets-guard` and `model-routing` skills no longer appear in the slash-command menu; Claude uses them on its own.

## 1.0.0 (2026-12-02)

- First release. The secrets guard and model routing are extracted from PRD Writer 1.6.0 into a standalone plugin that works in any project.
- **Secrets guard**: same vault, pop-up modes, auto-send, tags and `doctor` as PRD Writer 1.6.0. Files now live in `.gatekeeper/` (was `.prd/`). Environment switches are renamed to `GATEKEEPER_NO_DIALOG` and `GATEKEEPER_NO_AUTOSEND`.
- **Model routing**: generic helpers `gatekeeper:researcher` (Opus), `gatekeeper:builder` (Sonnet) and `gatekeeper:quick` (Haiku), plus `/gatekeeper:ask` and `/gatekeeper:research`. A new `off` mode.
- **New `SessionStart` hook**: tells Claude the guard status, the stored placeholder names (never values) and the saved model routing at the start of every session. It also keeps `.gatekeeper/vault.py` in step with the installed plugin version. This replaces PRD Writer's "Step 0", which only ran inside a PRD session.
- **New `vault.py models`** command to show, set or reset the routing choice.
- Tests in `tests/`.
