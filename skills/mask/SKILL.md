---
name: mask
description: Move credentials hard-coded in project files into the Gatekeeper vault and replace them with {{NAME}} placeholders, after showing a preview. Run as /gatekeeper:mask, optionally with files or folders.
argument-hint: "[files or folders]"
disable-model-invocation: true
---

The user ran `/gatekeeper:mask` to take credentials out of ordinary project files. Each value moves into the vault and the file keeps a `{{NAME}}` placeholder. You never see the values: the helper prints names and kinds only.

Target: `$ARGUMENTS` if given, otherwise `.` (the whole project). Use the `vault.py` path as in /gatekeeper:scan (`.gatekeeper/vault.py`, else the path from the session context, else `${CLAUDE_PLUGIN_ROOT}/scripts/vault.py`).

1. **Preview.** Run `python3 .gatekeeper/vault.py mask --dry-run <target>`. It changes nothing and lists, per file, the placeholders each value would become. If it says there is nothing to mask, tell the user and stop.
2. **Confirm.** Show the preview as a short list (file: placeholders) and ask the user which to mask: all of them, or all except some. This changes their files, so wait for the answer. Don't open the files to judge the values yourself.
3. **Mask.** Run `python3 .gatekeeper/vault.py mask <target>`, adding `--skip NAME1,NAME2` for anything the user excluded (or `--only ...`). Originals are kept in `.gatekeeper/backups/`; only the user can undo with `vault.py unmask FILE` in their own terminal.
4. **Report** in two or three lines: how many values in how many files, and the new placeholder names.
5. **Make the code work again.** A placeholder like `"{{DB_PASSWORD}}"` inside source code won't run as is. Offer to fix it, and only do it if the user agrees:
   - In code, replace the quoted placeholder with an environment lookup in that language (`process.env.DB_PASSWORD`, `os.environ["DB_PASSWORD"]`, `ENV["DB_PASSWORD"]`, …). In config files that support it (docker-compose, YAML with env substitution), use `${DB_PASSWORD}`.
   - Put each real value into `.env` without seeing it: `python3 .gatekeeper/vault.py envset DB_PASSWORD '{{DB_PASSWORD}}'`. For a value that was part of a longer string, rebuild the string: `envset REDIS_URL 'redis://{{DB_HOST}}'`.
   - Check `.env` is git-ignored (`git check-ignore -q .env`) and tell the user if it isn't.
6. End with one line: if these files were ever committed or shared, the old values are still in git history and elsewhere, so the credentials should be rotated.
