---
name: status
description: Show whether Gatekeeper's secrets guard is on or off for this project. Run as /gatekeeper:status.
disable-model-invocation: true
---

The user ran `/gatekeeper:status` to see whether Gatekeeper is protecting this project.

1. Run `python3 .gatekeeper/vault.py status`. If the Gatekeeper session context says it isn't set up here, use the `vault.py` path it gives, or `${CLAUDE_PLUGIN_ROOT}/scripts/vault.py`. Don't check whether `.gatekeeper/vault.py` exists first: Claude Code's sandbox can hide it while the command still works. If there is no `.gatekeeper/` folder yet, the guard is still checking messages with default settings: say so.
2. Reply in two or three short lines, nothing else:
   - First line, exactly one of: "🔒 **Gatekeeper is ON** for this project (mode: <mode>)." or "🔓 **Gatekeeper is OFF** for this project. Turn it on with /gatekeeper:enable."
   - How many secrets are stored (the "Stored secrets" number only, never names or values), and which protected categories are on, in a few words.
   - Whether it's locked at the system level, and blocked attempts today if any (both from the status output).
   - If the status line isn't installed, add: "For an always-visible indicator, run `python3 .gatekeeper/vault.py statusline install` in your terminal."
