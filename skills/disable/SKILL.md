---
name: disable
description: Turn Gatekeeper's secrets guard off for this project (messages, files and commands are no longer checked). Run as /gatekeeper:disable.
disable-model-invocation: true
---

The user ran `/gatekeeper:disable` to switch Gatekeeper off for this project.

1. Run `python3 .gatekeeper/vault.py disable`. If `.gatekeeper/vault.py` doesn't exist, use the full `vault.py` path from the Gatekeeper session context instead. If neither is available, use `${CLAUDE_PLUGIN_ROOT}/scripts/vault.py`.
   If the command is denied, reply only: "Send a message starting with `#guard-disable` to switch Gatekeeper off for this project." and stop.
2. Reply in two short lines, with nothing else:
   - "Gatekeeper is **off** for this project: credentials in messages, secret files and commands are no longer checked."
   - "Turn it back on any time with `/gatekeeper:enable`."

While the guard is off, still never copy a real credential into code, docs or commits.
