---
name: enable
description: Turn Gatekeeper's secrets guard back on for this project. Run as /gatekeeper:enable.
disable-model-invocation: true
---

The user ran `/gatekeeper:enable` to switch Gatekeeper back on for this project.

1. Run `python3 .gatekeeper/vault.py enable`. If `.gatekeeper/vault.py` doesn't exist, use the full `vault.py` path from the Gatekeeper session context instead. If neither is available, use `${CLAUDE_PLUGIN_ROOT}/scripts/vault.py`.
2. Run `python3 .gatekeeper/vault.py status`, then reply in two or three short lines:
   - "Gatekeeper is **on** for this project (mode: <mode>)."
   - List the protected categories that are on, in a few words (for example: IPs, private IPs, RDS endpoints, endpoints, domains, secrets).
   - If the allow list isn't empty, say how many values are let through. Don't list them.
