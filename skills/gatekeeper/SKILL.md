---
name: gatekeeper
description: Set up Gatekeeper's secrets guard in this project. Run as /gatekeeper.
disable-model-invocation: true
---

# /gatekeeper: setup

The user ran `/gatekeeper` to set up the secrets guard in this project.

1. `vault.py` lives at `.gatekeeper/vault.py`. If the Gatekeeper session context says it isn't set up here, use the `vault.py` path it gives, or `${CLAUDE_PLUGIN_ROOT}/scripts/vault.py`. Don't check whether the file exists first: Claude Code's sandbox can hide it while the command still works. Call it `VAULT`.
2. Run `python3 VAULT init` (safe to run again on a project that's set up).
3. Run `python3 VAULT status`.
4. Reply in four short lines, with nothing else:

```
Gatekeeper is on for this project (mode: <mode>).
Credentials in your messages (IPs, database endpoints, domains, keys) are blocked and replaced with placeholders like {{SERVER_IP}}; you see the real values on your screen.
Store a secret yourself with: python3 .gatekeeper/vault.py set NAME · Turn off with /gatekeeper:disable
Recommended: click Lock when Gatekeeper asks, or run python3 .gatekeeper/vault.py harden --sandbox in your own terminal (Claude Code's OS-level protection for the same files)
```
