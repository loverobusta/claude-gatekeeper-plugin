---
name: disable
description: Turn Gatekeeper's secrets guard off for this project (messages, files and commands are no longer checked). Run as /gatekeeper:disable.
disable-model-invocation: true
---

The user ran `/gatekeeper:disable` to switch Gatekeeper off for this project.

1. Run `python3 .gatekeeper/vault.py disable`. If the Gatekeeper session context says it isn't set up here, use the `vault.py` path it gives, or `${CLAUDE_PLUGIN_ROOT}/scripts/vault.py`. Don't check whether `.gatekeeper/vault.py` exists first: Claude Code's sandbox can hide it while the command still works.
   If the command is denied, reply only: "Send a message starting with `#guard-disable` to switch Gatekeeper off for this project." and stop.
2. Reply in two short lines, with nothing else:
   - "Gatekeeper is **off** for this project: credentials in messages, secret files and commands are no longer checked."
   - "Turn it back on any time with `/gatekeeper:enable`."

While the guard is off, still never copy a real credential into code, docs or commits.
