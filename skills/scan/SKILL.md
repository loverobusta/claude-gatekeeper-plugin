---
name: scan
description: Scan the project for credentials hard-coded in ordinary files (IPs, database hosts, passwords, API keys) without showing their values. Use when the user asks to scan or check the project for exposed or hard-coded credentials or secrets, or runs /gatekeeper:scan.
argument-hint: "[file or folder]"
---

The user ran `/gatekeeper:scan` to find credentials exposed in the project's ordinary files. Those files are readable by Claude, unlike `.env`, so anything found there can reach the model.

Target: `$ARGUMENTS` if given, otherwise `.` (the whole project).

1. Run `python3 .gatekeeper/vault.py scan <target>`. If the Gatekeeper session context says it isn't set up here, use the `vault.py` path it gives, or `${CLAUDE_PLUGIN_ROOT}/scripts/vault.py`. Don't check whether `.gatekeeper/vault.py` exists first: Claude Code's sandbox can hide it while the command still works. Exit code 1 only means something was found.
2. The output lists each file with the KINDS of credentials found (for example `DB_PASSWORD x1, RDS_ENDPOINT x1`). Values are never printed. Don't open the files to look at them: reading them would put the real values into this conversation.
3. Reply briefly:
   - If nothing was found: "✅ No hard-coded credentials found in <target>." and stop.
   - Otherwise: "⚠️ Found credentials in N file(s):" then a short list, one line per file: `path`: kinds in plain words (for example "database password, RDS endpoint").
   - Then: "Say **mask** (or run /gatekeeper:mask) and I'll move them into the vault and leave placeholders automatically. If these files were ever committed to git, the values are also in the history: rotate those credentials."
4. Note in one line that dependency and build folders (node_modules, dist, build, .git, vendor) and secret files like `.env` are skipped on purpose.
