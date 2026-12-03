---
name: secrets-guard
description: Secrets guard rules. Use when a task involves IPs, SSH, database or API endpoints, domains, .env files, passwords, tokens or keys, when you see {{PLACEHOLDER}} names, or when a Gatekeeper hook blocks a message or tool call.
user-invocable: false
---

# Secrets guard

You see credentials only as placeholders (`{{SERVER_IP}}`, `{{DB_HOST}}`, `{{ENDPOINT}}`). Real values stay in `.gatekeeper/vault.json` on the user's computer. Hooks block messages that contain credentials before you see them, and deny tool calls that would read secret files.

## Rules

1. **Write placeholders everywhere:** code, docs, commits, commands, replies. Keep the rest of a URL visible (`https://{{ENDPOINT}}/v1/orders`). The user sees your reply with real values on their screen, so don't ask them to replace placeholders by hand.
2. **Never ask for, guess, decode or print a real value.** If one is missing, the user stores it in their own terminal: `python3 .gatekeeper/vault.py set NAME` (typed hidden). Then use it as `{{NAME}}`.
3. **Never read** `.env` / `.env.*` (except `.example` and `.template`), `.gatekeeper/vault.json`, `*.revealed.*`, keys or `.pem` files. Don't run `env` or `printenv`.
4. **Run commands that need secrets** through the runner. Output comes back masked:
   `python3 .gatekeeper/vault.py run -- "ssh deploy@{{SERVER_IP}} 'systemctl status app'"`
   Values are also exported as env vars: use `"$DB_PASSWORD"` for values with quotes or `$`.
5. **Config files:** to set one value in `.env`: `python3 .gatekeeper/vault.py envset MONGODB_URI 'mongodb://{{DB_HOST}}:27017/app'`. For more, edit a template with placeholders, then `python3 .gatekeeper/vault.py render .env.template .env`. For an existing `.env`, `python3 .gatekeeper/vault.py import .env` writes `.env.template`.
6. **If a real value appears anyway:** don't repeat it, use a placeholder from then on, and tell the user once that the AI saw it (suggest `set`, and rotating it if it's a password, token or key). If it landed in a file, run `python3 .gatekeeper/vault.py mask FILE`.
7. **If the user asks to see a real value** ("what's the DB host?"): don't look it up. Answer with the placeholder and say that real values are never shown to you. They see them with `#guard-reveal`, or by running `python3 .gatekeeper/vault.py list` in their own terminal. For that reply the screen shows placeholders too.
8. Before finishing a doc or config, run `python3 .gatekeeper/vault.py scan FILE` and fix what it reports.

## The user's switches (never change these yourself)

- **What's guarded per project:** IPs, private IPs, RDS and database endpoints, URL endpoints and SSH targets, domains, and secrets. Well-known public sites and `localhost` aren't guarded.
- **"X isn't secret":** tell the user to send a message starting with `#guard-allow X`. A plain message containing X would itself be blocked. `#guard-protect domains off` switches off a whole category.
- **Guard off or on:** `/gatekeeper:disable`, `/gatekeeper:enable`. Testing real API calls doesn't need the guard off: `vault.py run` uses the real values on the user's computer.
- `set`, `reveal`, `last`, `remove` and `rules` are for the user only and are denied to you. The organisation's rules file (`gatekeeper.rules`) is off-limits too: if the user asks you to change what's blocked, tell them to run `python3 .gatekeeper/vault.py rules add KIND PATTERN` themselves.
- If the guard is off, still never copy real credentials into files or commits.
