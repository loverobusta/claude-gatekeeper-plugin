---
name: secrets-guard
description: Secrets guard rules. Use whenever the task touches servers, IP addresses, SSH, database endpoints or connection strings, domains, .env files, passwords, tokens or API keys, whenever you see {{PLACEHOLDER}} names, or whenever a Gatekeeper hook blocks a message or denies a tool call. Explains how to work with placeholders through .gatekeeper/vault.py without ever seeing real values.
user-invocable: false
---

# Secrets guard

Goal: you work with **placeholders only** (`{{SERVER_IP}}`, `{{DB_HOST}}`, `{{DATABASE_URL}}`), never with real credentials. Real values live in `.gatekeeper/vault.json` on the user's computer. `vault.py` swaps them in when a command runs and masks them again in anything printed back.

## How it is enforced

| Where | What stops a leak |
|---|---|
| Claude Code with the `gatekeeper` plugin | **Hooks.** A message containing an IP, DB endpoint, connection string, `KEY=value` secret, API token or private key is **blocked before Claude sees it**. The values are saved to the vault and the user is shown (or auto-sent) the message with placeholders. Tool calls that try to read `.env`, `.gatekeeper/vault.json` or `*.revealed.*` files, dump env vars, or contain a real vault value are denied. |
| Claude apps (claude.ai, desktop, mobile) | Hooks don't run there. Anything typed into the chat has already been read by the model, so the rules below limit spreading it, not seeing it. Say this honestly the first time it matters. |

## Rules (always)

1. **Never write a real credential** into code, docs, commits, commands or replies. Use `{{NAME}}` placeholders; in deployment notes list env var **names** only.
2. **Never ask the user to paste a secret into the chat.** Ask them to store it themselves, in their own terminal:
   `python3 .gatekeeper/vault.py set DB_HOST` (the value is typed hidden).
3. **Never read** `.gatekeeper/vault.json`, `.env` / `.env.*` (except `.env.example` / `.env.template`), `*.revealed.*`, `*.pem`, or SSH keys. Never run `env`, `printenv`, or anything else that dumps them.
4. **Using a secret in a command:**
   `python3 .gatekeeper/vault.py run -- "ssh deploy@{{SERVER_IP}} 'systemctl status app'"`
   Values are also exported as env vars, so `$DB_PASSWORD` works inside the command. Output comes back masked.
5. **Putting secrets into a config file:** edit a template that uses placeholders, then render it. Never write values by hand.
   `python3 .gatekeeper/vault.py render .env.template .env` (it reports how many were filled, never the contents).
6. **An existing `.env`:** `python3 .gatekeeper/vault.py import .env` moves its secret values into the vault and writes `.env.template` with placeholders. Ports, flags and modes stay as plain text.
7. **Showing real values to the user ("reprint"):** the user runs `python3 .gatekeeper/vault.py reveal FILE` in their own terminal. That writes `FILE.revealed.<ext>` with real values filled in. It is git-ignored and you may not read it.
8. **If a real value shows up anyway** (the user pasted one in a chat app, or `#guard-off` was used):
   - Don't repeat it. Refer to it by a placeholder from then on (`{{SERVER_IP}}`).
   - Tell the user once, plainly: the value was visible to the AI in this conversation. Suggest storing it with `set`, and rotating it if it is a password, token or key.
   - If it landed in a file, run `python3 .gatekeeper/vault.py mask FILE`.
9. **Commands for the user to run** (in their terminal, a debugging console, Postman and so on): write them in a fenced code block with the placeholders. After your reply, Gatekeeper copies every code block that uses placeholders to the user's clipboard with the real values, and the user can type `#guard-reveal` to see the whole reply with real values. Don't tell the user to replace placeholders by hand, and never try to show the real values yourself.
10. Before finishing a doc or config write-up, run `python3 .gatekeeper/vault.py scan <file>` and fix anything it reports.

## First-time setup in a project

The plugin sets up `.gatekeeper/` automatically when a session starts in a project folder. If `.gatekeeper/vault.py` still doesn't exist, run the `init` command shown in the session context (it points at the plugin's copy of `vault.py`). That creates `.gatekeeper/` (with `vault.py`, `config.json`, `guard-allow.txt`, `guard-watch.txt` and an empty vault) and adds the git-ignore rules. Then tell the user:

> Secrets are kept in `.gatekeeper/vault.json` on your computer and never shown to me. To add one, run `python3 .gatekeeper/vault.py set NAME` in your terminal and refer to it as `{{NAME}}` in chat.

## Guard modes (the user's choice)

When a message contains credentials, the hook asks the user with a pop-up, or follows the saved mode:

| Mode | Behaviour |
|---|---|
| `ask` (default) | A pop-up offers: placeholders + auto-send (remember) · placeholders + auto-send (once) · real values once · guard off for the project · manual placeholders |
| `auto` | Block, save to the vault, copy the rewritten message (with placeholders) to the clipboard, and on macOS paste it and press Enter automatically |
| `manual` | Block, save to the vault, list the placeholder names for the user to use |
| `off` | No checks (for testing). A reminder appears whenever a message contains credentials. |

If a message arrives that the guard just rewrote (it contains only placeholders), treat it as the user's real request and carry on normally.

The user switches modes with a tag at the start of a message (`#guard-off` for one message, `#guard-off-project`, `#guard-on`, `#guard-auto`, `#guard-manual`) or by running `python3 .gatekeeper/vault.py mode <mode>`. Never change the mode yourself, and never suggest turning the guard off just to make your work easier.

If the user wants to switch the guard off "to test real API calls", tell them once that it isn't needed. `vault.py run` makes the real call with the real values on their computer; only Claude's view is masked. Then respect their choice.

If the guard is off and real values appear in the conversation, still follow rules 1 and 8: don't copy them into files, docs or commits.

## What gets gatekept (per project, all on by default)

| Category | Examples |
|---|---|
| `ips` | public IPs: `78.23.42.3` |
| `private_ips` | `10.0.1.25`, `172.16.x.x`, `192.168.x.x` (localhost is never gatekept) |
| `rds` | `x.rds.amazonaws.com`, `cluster0.xyz.mongodb.net`, `db.yourcompany.com`, anything on a DB port |
| `endpoints` | the host in any URL (`https://{{ENDPOINT}}/v1/orders`), SSH targets (`root@{{SERVER_HOST}}`) |
| `domains` | any other domain name: `yourcompany.com` |
| `secrets` | passwords, tokens, API keys, private keys, `KEY=value` secrets, connection strings |
| `public_domains` | off by default, so well-known public sites (github.com, npmjs.com, google.com…) aren't gatekept |

The path in a URL stays visible (`https://{{ENDPOINT}}/v1/orders`), so you can still debug routes.

## Letting something through, or turning the guard off (the user's choice, never yours)

- The user un-gatekeeps a value by starting a message with `#guard-allow VALUE` (or runs `vault.py allow VALUE`). A domain also covers its subdomains, and IP ranges like `10.0.0.0/8` work. `#guard-unallow VALUE` reverses it.
- The user switches a whole category with `#guard-protect domains off` (or `vault.py protect domains off`). `#guard-protect` alone shows the table.
- The user switches the whole guard off or on with `/gatekeeper:disable` and `/gatekeeper:enable`.
- If the user says in plain words that something isn't secret, tell them which tag to send. A plain-text message containing the value would itself be blocked, so the tag is the way to do it. Never run `allow`, `protect` or `disable` on your own initiative.

## Tuning

- `.gatekeeper/guard-allow.txt` lists values that are never treated as secrets (one per line), such as a public demo IP.
- `.gatekeeper/guard-watch.txt` lists domains that are always treated as secrets (one per line), such as `mycompany.internal`.
- `python3 .gatekeeper/vault.py doctor` checks the pop-up, clipboard, auto-send and macOS permissions and shows recent guard events (never values).
- If a hostname that looks like a server or database (one with `rds`, `db`, `prod` or `internal` in it, or a cloud endpoint ID) slips through in a message, treat it like any other secret: use a placeholder and tell the user once.
