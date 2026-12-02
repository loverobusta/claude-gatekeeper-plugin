# Changelog

## 1.3.0 (2026-12-02)

- **Gatekeeps more:** private IPs, every URL endpoint host (the path stays visible), SSH targets and any domain name, as well as public IPs, RDS and other database endpoints, and secrets. Well-known public sites (github.com, npmjs.com, google.com…), localhost, file names and code like `req.body` are left alone.
- **Protect categories per project:** `ips`, `private_ips`, `rds`, `endpoints`, `domains`, `secrets`, `public_domains`. Switch them with `#guard-protect CATEGORY on|off` or `vault.py protect`.
- **Un-gatekeep:** `#guard-allow VALUE` / `vault.py allow VALUE`. A domain covers its subdomains; `*.domain`, URLs, IPs and CIDR ranges (`10.0.0.0/8`) work too. `#guard-unallow` reverses it. Every block message prints the exact `#guard-allow …` line to use.
- **`/gatekeeper:disable` and `/gatekeeper:enable`** (also `#guard-disable` / `#guard-enable` and `vault.py disable|enable|status`). Enable restores the mode you had before.

## 1.2.0 (2026-12-02)

- **`/gatekeeper` command**: run it after installing. It sets up the project and immediately asks the four model-routing questions (research, build, quick, mode), then confirms the guard and the models in a few lines. Run it again to change the models.
- Claude no longer asks the routing questions on its own. Until `/gatekeeper` has run, routing is off and Claude suggests running it once per session.
- The credentials guard still runs automatically from install.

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
