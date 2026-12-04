---
name: mask
description: Move credentials hard-coded in project files into the Gatekeeper vault and replace them with {{NAME}} placeholders, automatically. Use when the user asks to mask, hide or remove hard-coded credentials or secrets from files (for example after a scan), or runs /gatekeeper:mask.
argument-hint: "[files or folders]"
---

The user wants the credentials hard-coded in their files masked. Do it automatically: each value moves into the vault and the file keeps a `{{NAME}}` placeholder. You never see the values; the helper prints names and kinds only. Don't ask the user to run `set` or any other command themselves.

Target: `$ARGUMENTS` if given, else the files the user named, else `.` (the whole project). Use `.gatekeeper/vault.py` (don't check whether it exists: the sandbox can hide it while the command still works); if the Gatekeeper session context says it isn't set up here, use the path it gives, else `${CLAUDE_PLUGIN_ROOT}/scripts/vault.py`.

1. **Mask.** Run `python3 .gatekeeper/vault.py mask <target>`. Add `--skip NAME1,NAME2` only if the user asked to leave something out. Don't open the files first: reading them would put the real values into this conversation.
   - If it prints "Nothing to mask", say so in one line and stop.
   - If it prints a usage error or "No vault values found", the project's copy of Gatekeeper is older than 2.5.0: tell the user to update (`claude plugin marketplace update loverobusta-gatekeeper` then `claude plugin update gatekeeper@loverobusta-gatekeeper`) and start a new session, and stop.
2. **Report** in a few lines: how many values in how many files, and per file the new placeholders. Say the originals are kept in `.gatekeeper/backups/` and the user can undo with `python3 .gatekeeper/vault.py unmask FILE` in their terminal.
3. **Make the code work again.** A placeholder such as `"{{DB_PASSWORD}}"` inside source code won't run as is. Offer to fix it in one question, and do it if the user agrees:
   - In code, replace the quoted placeholder with an environment lookup in that language (`process.env.DB_PASSWORD`, `os.environ["DB_PASSWORD"]`, `ENV["DB_PASSWORD"]`, …). In config files that support it (docker-compose, YAML with env substitution), use `${DB_PASSWORD}`. In HTML or other static files that can't read the environment, leave the placeholder and explain that the value must be injected at build or deploy time.
   - Put each real value into `.env` without seeing it: `python3 .gatekeeper/vault.py envset DB_PASSWORD '{{DB_PASSWORD}}'`. For a value that was part of a longer string, rebuild the string: `envset REDIS_URL 'redis://{{DB_HOST}}'`.
   - Check `.env` is git-ignored (`git check-ignore -q .env`) and tell the user if it isn't.
4. End with one line: if these files were ever committed or shared, the old values are still in git history, so rotate those credentials.
