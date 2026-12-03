---
name: gatekeeper
description: Set up Gatekeeper's secrets guard in this project. Run as /gatekeeper.
disable-model-invocation: true
---

# /gatekeeper: setup

The user ran `/gatekeeper` to set up the secrets guard in this project.

1. `vault.py` lives at `.gatekeeper/vault.py`. If that file doesn't exist, use the full `vault.py` path from the Gatekeeper session context, or `${CLAUDE_PLUGIN_ROOT}/scripts/vault.py`. Call it `VAULT`.
2. If `.gatekeeper/` doesn't exist, run `python3 VAULT init`.
3. Run `python3 VAULT status`.
4. Reply in four short lines, with nothing else:

```
Gatekeeper is on for this project (mode: <mode>).
Credentials in your messages (IPs, database endpoints, domains, keys) are blocked and replaced with placeholders like {{SERVER_IP}}; you see the real values on your screen.
Store a secret yourself with: python3 .gatekeeper/vault.py set NAME · Turn off with /gatekeeper:disable
Recommended, in your own terminal: python3 .gatekeeper/vault.py harden --sandbox (Claude Code's OS-level protection for the same files)
```
