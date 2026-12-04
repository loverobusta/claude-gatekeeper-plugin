---
name: enable
description: Turn Gatekeeper's secrets guard back on for this project. Run as /gatekeeper:enable.
disable-model-invocation: true
---

The user ran `/gatekeeper:enable` to switch Gatekeeper back on for this project.

1. Run `python3 .gatekeeper/vault.py enable`. If the Gatekeeper session context says it isn't set up here, use the `vault.py` path it gives, or `${CLAUDE_PLUGIN_ROOT}/scripts/vault.py`. Don't check whether `.gatekeeper/vault.py` exists first: Claude Code's sandbox can hide it while the command still works.
2. Run `python3 .gatekeeper/vault.py status`, then reply in two or three short lines:
   - "Gatekeeper is **on** for this project (mode: <mode>)."
   - List the protected categories that are on, in a few words (for example: IPs, private IPs, RDS endpoints, endpoints, domains, secrets).
   - If the allow list isn't empty, say how many values are let through. Don't list them.
