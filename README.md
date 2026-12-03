# Gatekeeper: secrets guard for Claude Code

Claude only ever sees placeholders like `{{SERVER_IP}}`, never your real server IPs, database and RDS endpoints, Redis and load-balancer hosts, AWS account IDs, domains, `.env` values or API keys.

- **Your messages** are checked before Claude sees them. A credential stops the message, goes into a local vault, and the message is resent with a placeholder.
- **Claude's tool calls** are checked before they run. Claude can't read secret files, can't type real values into commands or files, and can't switch the guard off.
- **Commands** that need a secret run through `vault.py run`. The real value is filled in on your computer, and the output is masked again before Claude reads it.
- **You** still see real values: on screen in Claude's replies, with `#guard-reveal`, or in your own terminal.

Everything runs locally. Gatekeeper makes no network requests.

## Contents

- [Install](#install)
- [Quick start](#quick-start)
- [How a blocked message works](#how-a-blocked-message-works)
- [What gets gatekept](#what-gets-gatekept)
- [Your organisation's rules file](#your-organisations-rules-file)
- [What Claude can and can't do](#what-claude-can-and-cant-do)
- [See real values yourself](#see-real-values-yourself)
- [Let something through (allow list)](#let-something-through-allow-list)
- [Turn it off for a project](#turn-it-off-for-a-project)
- [Command reference](#command-reference)
- [Limits: what Gatekeeper does not protect](#limits-what-gatekeeper-does-not-protect)
- [What it runs, stores and sends](#what-it-runs-stores-and-sends)
- [Update](#update)
- [Uninstall](#uninstall)
- [Development and tests](#development-and-tests)

## Install

```bash
claude plugin marketplace add loverobusta/gatekeeper-plugin
claude plugin install gatekeeper@loverobusta-gatekeeper
```

Inside a Claude Code session the same works with `/plugin marketplace add loverobusta/gatekeeper-plugin` and `/plugin install gatekeeper@loverobusta-gatekeeper`. Restart Claude Code afterwards.

**Requirements:** `python3` on your PATH (preinstalled on macOS and most Linux machines). Claude Code 2.1.152 or later for real values on screen.

**Whole team:** commit this to the project's `.claude/settings.json`, and everyone who opens the project is offered the plugin:

```json
{
  "extraKnownMarketplaces": {
    "loverobusta-gatekeeper": { "source": { "source": "github", "repo": "loverobusta/gatekeeper-plugin" } }
  },
  "enabledPlugins": { "gatekeeper@loverobusta-gatekeeper": true }
}
```

## Quick start

1. In your project, start Claude Code and run `/gatekeeper`. It creates `.gatekeeper/` and adds git-ignore rules. (The guard checks your messages from the moment the plugin is installed; `.gatekeeper/` is only created in projects where you use it.)
2. Optional: describe your organisation's infrastructure once, so it's always caught:
   ```bash
   python3 .gatekeeper/vault.py rules init     # creates gatekeeper.rules, then edit it
   ```
3. Work as usual. Paste an IP, endpoint or key and Gatekeeper takes it from there.

## How a blocked message works

You type:

```
deploy to 78.23.42.3 and connect to postgres://admin:S3cret@mydb.xyz.rds.amazonaws.com/app
```

The message is **stopped before Claude sees it**, and the values are saved only on your computer:

```
Secrets guard: your message was NOT sent to Claude because it contains credentials.
  - database url -> {{DATABASE_URL}}
  - server ip -> {{SERVER_IP}}
```

A pop-up (macOS, or Linux with `zenity`) asks what to do:

| Option | What happens |
|---|---|
| **Use placeholders and send automatically (remember my choice)** *(default)* | The message is rewritten (`78.23.42.3` → `{{SERVER_IP}}`) and sent for you. You aren't asked again in this project. |
| **Use placeholders and send automatically (this time only)** | The same, but you're asked again next time. |
| **Send with real values (this message only)** | The message goes to Claude unchanged. |
| **Turn guard off for this project** | No checks until you turn it back on. |
| **I'll rewrite it myself** | You retype the message using the names shown. |

**Auto-send:** Claude Code hooks can block a message but can't change it. So Gatekeeper blocks the original, puts the placeholder version on your clipboard and, on macOS, pastes it and presses Enter for you. This works in terminals, VS Code, Cursor and the Claude desktop app. The first time, allow your app under **System Settings → Privacy & Security → Accessibility**, and to control **System Events** under **Automation**. If it doesn't work, the next block message says why, and `python3 .gatekeeper/vault.py doctor` shows details. Elsewhere, paste it yourself. `"auto_send": false` in `.gatekeeper/config.json` switches it off.

**Tags.** Start a message with a tag to control the guard. A tag only counts when a space or the end of the message follows it (`#guard-offline` is just text).

| Tag | Effect |
|---|---|
| `#guard-off` | Send this one message with real values |
| `#guard-on` / `#guard-auto` / `#guard-manual` | Guard on: ask each time / always auto-send / always rewrite yourself |
| `#guard-disable` / `#guard-enable` | Guard off or on for this project |
| `#guard-allow VALUE` / `#guard-unallow VALUE` | Let a value through, or guard it again ([details](#let-something-through-allow-list)) |
| `#guard-protect CATEGORY on\|off` | Switch a whole category; `#guard-protect` alone shows them |
| `#guard-reveal` | Show Claude's last reply with real values and copy its commands |

A message that only contains a tag is never sent to Claude.

## What gets gatekept

All categories are on by default, per project:

| Category | Catches | Becomes |
|---|---|---|
| `ips` | Public IPv4 and IPv6 addresses (`78.23.42.3`, `2401:4900:1c2a::5`, defanged `78[.]23[.]42[.]3`) | `{{SERVER_IP}}` |
| `private_ips` | `10.x`, `172.16–31.x`, `192.168.x` | `{{PRIVATE_IP}}` |
| `rds` | Database hosts: RDS, Aurora, ElastiCache, MongoDB Atlas, Azure, Supabase, Neon and others; any host you call a database (`my db is x.y.com`); anything on a database port (`:5432`) | `{{RDS_ENDPOINT}}`, `{{DB_HOST}}` |
| `endpoints` | The host in any URL (`https://{{ENDPOINT}}/v1/orders`, the path stays visible), SSH targets, hosts with a cloud region (`eu-west-1`) | `{{ENDPOINT}}`, `{{SERVER_HOST}}` |
| `domains` | Other domain names, including company email domains (`jane@acmecorp.in`) | `{{DOMAIN}}` |
| `aws_ids` | AWS account IDs in ARNs, ECR registry hosts and after "account id" | `{{AWS_ACCOUNT_ID}}` |
| `secrets` | Passwords (`DB_PASSWORD=…`, `my password is …`), API keys (`X-Api-Key: …`), `Authorization: Bearer …`, credential URLs, OpenAI/Anthropic/AWS/GitHub/GitLab/Slack/Google/Stripe tokens, JWTs, private keys | `{{DB_PASSWORD}}`, `{{BEARER_TOKEN}}`… |

**Never gatekept:** `localhost`, `127.0.0.1`, version numbers (`version 1.2.3.4`), file names (`index.ts`), code (`req.body`, `process.env.DB_HOST`), placeholders and `${VARS}`, well-known public sites and their `www.`/`docs.`/`console.` pages (github.com, docs.aws.amazon.com, …), and public email providers (gmail.com, outlook.com, …). Anything already in your vault is always caught, including 3-character values as whole words.

## Your organisation's rules file

List everything your organisation treats as secret in **one plain-text file**: RDS and Redis hosts, load balancers, server IPs and ranges, AWS account IDs, internal domains and names.

```bash
python3 .gatekeeper/vault.py rules init            # gatekeeper.rules in the project: commit it for your team
python3 .gatekeeper/vault.py rules init --user     # ~/.gatekeeper/rules.txt: all your projects
```

One rule per line, `kind: pattern`. `*` matches anything, `#` starts a comment:

```
rds: *.rds.amazonaws.com
rds: *.proxy-*.amazonaws.com
redis: *.cache.amazonaws.com
alb: *.elb.amazonaws.com
ip: 203.0.113.0/24
ip: 10.20.0.0/16
aws_account: 123456789012
aws_account: any
domain: yourcompany.in
name: yourco-prod-*
text: Project-Falcon
regex: \bFAL-[0-9]{6}\b
```

| Kind | Pattern | Becomes |
|---|---|---|
| `domain` | a domain, all its subdomains and email addresses at it | `{{INTERNAL_DOMAIN}}` |
| `host`, `endpoint` | a host pattern | `{{SERVER_HOST}}`, `{{ENDPOINT}}` |
| `rds`, `redis`, `alb` | a database, cache or load-balancer host pattern | `{{RDS_ENDPOINT}}`, `{{REDIS_HOST}}`, `{{ALB_HOST}}` |
| `ip` | an address or CIDR range | `{{SERVER_IP}}`, `{{PRIVATE_IP}}` |
| `aws_account` | a 12-digit ID, or `any` | `{{AWS_ACCOUNT_ID}}` |
| `name` | an internal name pattern (cluster, bucket, project) | `{{INTERNAL_NAME}}` |
| `text`, `regex` | an exact phrase, or a regular expression | `{{SECRET_TEXT}}`, `{{SECRET_MATCH}}` |

```bash
python3 .gatekeeper/vault.py rules add domain yourcompany.in       # add a rule
python3 .gatekeeper/vault.py rules check                           # validate (reports bad lines)
python3 .gatekeeper/vault.py rules test "ssh deploy@10.20.1.5"     # preview, changes nothing
python3 .gatekeeper/vault.py rules                                 # show the rules in use
```

All of these files are merged when they exist: `gatekeeper.rules` (project), `.gatekeeper/guard-rules.txt` (this machine, this project), `~/.gatekeeper/rules.txt` (all projects) and any file in `GATEKEEPER_RULES`. Claude can't read, edit or list them. Your allow list still wins over a rule.

## What Claude can and can't do

The `PreToolUse` hook checks every tool call Claude makes. Each part of a chained command (`;`, `&&`, `||`, `|`, `$(…)`, backticks) is checked on its own, globs are expanded, and file names are compared case-insensitively.

**Claude is denied:**

- Reading secret files: `.env`, `.env.*`, `*.env` (not `.env.example` / `.env.template`), `.gatekeeper/` contents, `*.revealed.*`, files written by `vault.py render`, `gatekeeper.rules`, `credentials.json`, `service-account.json`, `.npmrc`, `.netrc`, SSH keys, `.pem`/`.key`/`.p12`. Also by globs (`cat .en?`, `cat .gatekeeper/*.md`) and inline code (`python3 -c "open('.env')"`).
- Writing anything inside `.gatekeeper/`, so it can't change settings, the allow list or rules.
- Running `env` / `printenv`.
- Typing a real value into a Bash command, or into content it writes with Write/Edit: vault values, IP addresses, API tokens, credential URLs, database hosts, org-rule matches and AWS account IDs. (Private IPs are allowed in file content, so subnets in `docker-compose.yml` still work. Plain domains and `KEY=value` lines in code are allowed, so normal code isn't blocked.)
- Changing the guard: `vault.py set`, `reveal`, `last`, `remove`, `rules`, `allow`, `unallow`, `protect`, `mode`, `showreal`, `autoreveal` and `disable` are yours only. `disable` works for Claude only in the turn right after you run `/gatekeeper:disable`.

**Claude may run:** `vault.py run`, `render`, `import`, `envset`, `mask`, `scan`, `list` (names only), `status`, `doctor`, `init` and `enable`. None of them print real values.

```bash
python3 .gatekeeper/vault.py run -- "curl -s https://{{ENDPOINT}}/health"          # real call, masked output
python3 .gatekeeper/vault.py envset MONGODB_URI 'mongodb://{{DB_HOST}}:27017/app'  # set one .env value
python3 .gatekeeper/vault.py render .env.template .env                              # fill a whole file
```

`run` masks the output again before Claude sees it, including base64, URL-encoded and JSON-escaped forms of each value. Files written by `render` are remembered and blocked from Claude.

## See real values yourself

- **On screen.** Claude writes `curl https://{{ENDPOINT}}/v1/health`; you see `curl https://api.yourapp.in/v1/health` and can copy it straight into a terminal or Postman. This is display-only (Claude Code's `MessageDisplay` hook); Claude's transcript keeps the placeholder. Switch with `vault.py showreal off|on`.
- **When you ask Claude for a value** ("what's the DB host?"), Claude answers with the placeholder, and that one reply shows placeholders on screen too, so nothing looks like Claude knew it.
- **`#guard-reveal`** shows Claude's last reply with real values and copies its commands. It is never sent to Claude. `vault.py last` does the same in your terminal.
- **`vault.py autoreveal on`** copies each reply's commands to your clipboard with real values.
- **`vault.py reveal FILE`** writes `FILE.revealed.<ext>` with real values, for you to open.

## Let something through (allow list)

If a value isn't secret, start a message with `#guard-allow VALUE` (or run `vault.py allow VALUE`):

| Entry | Lets through |
|---|---|
| `yourcompany.com` | the domain and all its subdomains |
| `*.staging.yourapp.in` | the same, as a wildcard |
| `https://api.public-service.com/v1` | that URL's host |
| `203.0.113.10` | one IP |
| `10.0.0.0/8` | an IP range |

**Too-broad entries are refused:** a bare TLD (`com`), a cloud or public suffix (`amazonaws.com`, `azure.com`, `mongodb.net`, `co.in`…) or a range wider than `/8` would switch off detection for everything under it, database endpoints included. If you really mean it, end the entry with `!` (`#guard-allow amazonaws.com!`). Broad entries added by hand to the file without `!` are ignored.

`#guard-unallow VALUE` guards it again. The list is `.gatekeeper/guard-allow.txt`. To switch a whole category off: `#guard-protect domains off` (categories: `ips`, `private_ips`, `rds`, `endpoints`, `domains`, `secrets`, `aws_ids`, `public_domains`). To always guard your own domains even when `domains` is off, list them in `.gatekeeper/guard-watch.txt`.

## Turn it off for a project

```
/gatekeeper:disable     guard off; after one confirmation Gatekeeper stays silent
/gatekeeper:enable      guard back on, with your previous mode
```

Or send `#guard-disable` / `#guard-enable`, or run `vault.py disable` / `enable` in your terminal. `vault.py status` shows the state, the categories and the allow list.

## Command reference

Run in your own terminal, inside the project (`.gatekeeper/vault.py`):

| Command | What it does |
|---|---|
| `set NAME` | store a secret (typed hidden) |
| `list` | stored names, never values |
| `remove NAME` | delete a secret |
| `import .env` | move a `.env` file's values into the vault and write `.env.template` |
| `envset KEY 'value with {{NAME}}' [.env]` | set one value in a `.env` file |
| `render TEMPLATE OUT` | fill placeholders into a file (then blocked from Claude) |
| `reveal FILE` | write `FILE.revealed.<ext>` with real values |
| `run -- "command"` | run with real values, print masked output |
| `mask FILE` | replace real values in a file with placeholders |
| `scan FILE\|DIR` | report possible secrets in a file or a whole folder (kinds only) |
| `rules [init\|add\|check\|test]` | your organisation's rules file |
| `allow` / `unallow VALUE…` | the allow list |
| `protect [CATEGORY on\|off]` | switch categories |
| `mode ask\|auto\|manual\|off` | what happens when a message is blocked |
| `disable` / `enable` / `status` | switch the guard, show its state |
| `showreal on\|off` / `autoreveal on\|off` | real values on screen / auto-copy commands |
| `last` | Claude's last reply with real values |
| `doctor` | check pop-up, clipboard, auto-send and permissions |
| `version` | installed version |

## Limits: what Gatekeeper does not protect

Gatekeeper is a strong safety net, not a sandbox. Know these limits:

- **Secrets already inside ordinary files.** Claude can read your source files, and a hook can't change what `Read` returns. If a real host or password is hard-coded in `src/db.ts` or `docker-compose.yml`, Claude can see it. Find them with `python3 .gatekeeper/vault.py scan .` (kinds only, values hidden), then move them into the vault and use placeholders, or run `vault.py mask FILE`.
- **Values printed in forms masking doesn't know.** `run` masks raw, base64, URL-encoded and JSON-escaped forms. A command that transforms a value some other way (hex, reversed, split) can still print it.
- **The block message shows you the value.** It suggests `#guard-allow <value>`. Only you see it; Claude never receives a blocked message.
- **Claude Code's own transcript files** on your computer may contain blocked messages.
- **Claude apps (claude.ai, desktop chat, mobile)** don't run hooks. Don't paste credentials there.
- If your organisation only allows admin-approved hooks, an admin has to allow this plugin.

Keep production credentials rotated and least-privilege.

## What it runs, stores and sends

**No network requests**: no telemetry, analytics or downloads.

| Hook | What it does |
|---|---|
| `SessionStart` | Tells Claude the guard status and placeholder **names**. Creates nothing; keeps the project copy of `vault.py` up to date. |
| `UserPromptSubmit` | Checks each message; blocks credentials and stores them in the local vault. |
| `PreToolUse` | Checks Claude's tool calls as described in [What Claude can and can't do](#what-claude-can-and-cant-do). |
| `MessageDisplay` | Shows you real values in Claude's replies, on screen only. |
| `Stop` | Saves Claude's last reply with real values to `.gatekeeper/last-reply.revealed.md` for `#guard-reveal`. |

**Stored in the project, never uploaded:** `.gatekeeper/vault.json` (your real values, plain JSON, git-ignored, mode 600), `config.json`, `guard-allow.txt`, `guard-watch.txt`, `guard.log` (events and names, never values), `last-reply.revealed.md`, and a few `.gitignore` lines. If `vault.json` is ever corrupted, Gatekeeper refuses to overwrite it and keeps a `vault.json.corrupt-<time>` copy; keys you added by hand are kept on save.

**Local programs used when needed:** the clipboard (`pbcopy`, `clip`, `wl-copy`, `xclip`, `xsel`), the pop-up (`osascript`, `zenity`), auto-send on macOS (`lsappinfo`, `osascript` with System Events), and your shell for `vault.py run`.

## Update

Each release raises `version` in `.claude-plugin/plugin.json`; Claude Code only offers an update when it changes.

```bash
claude plugin marketplace update loverobusta-gatekeeper
claude plugin update gatekeeper@loverobusta-gatekeeper
```

Restart Claude Code afterwards, and check with `claude plugin list` or `python3 .gatekeeper/vault.py version`. Updates don't touch `.gatekeeper/` or your stored values.

**Auto-update** is off by default for third-party marketplaces. Turn it on once: `/plugin` → **Marketplaces** → `loverobusta-gatekeeper` → enable auto-update. Teams can set `"autoUpdate": true` for this marketplace in `extraKnownMarketplaces` in managed settings.

## Uninstall

**Only want it off for a while?** Use `/gatekeeper:disable`.

1. **Save the secrets you still need.** Deleting `.gatekeeper/` deletes them. `vault.py list` shows names; `vault.py reveal FILE` writes a file with real values; or open `.gatekeeper/vault.json` in an editor.
2. **Remove the plugin:**
   ```bash
   claude plugin uninstall gatekeeper@loverobusta-gatekeeper
   claude plugin marketplace remove loverobusta-gatekeeper
   ```
   If your team enabled it in `.claude/settings.json`, remove its `enabledPlugins` and `extraKnownMarketplaces` entries too.
3. **Clean each project:** `rm -rf .gatekeeper`, delete any `*.revealed.*` files and `gatekeeper.rules`, and remove the `# Gatekeeper secrets guard` block from `.gitignore` (keep the `.env` lines if you still use `.env` files). Find projects with `find ~ -type d -name .gatekeeper -prune 2>/dev/null`.
4. **Optional:** remove your terminal or the Claude app from **Accessibility** and **Automation → System Events** in macOS System Settings.

## Development and tests

```
.claude-plugin/plugin.json        manifest (version)
.claude-plugin/marketplace.json   marketplace "loverobusta-gatekeeper"
hooks/hooks.json                  the five hooks
scripts/vault.py                  vault, detection, hooks, CLI (Python standard library only)
skills/gatekeeper/                /gatekeeper setup
skills/disable/, skills/enable/   /gatekeeper:disable, /gatekeeper:enable
skills/secrets-guard/             rules Claude follows (not a slash command)
tests/test_gatekeeper.py          core tests
tests/test_audit.py               extended security audit (bypasses, false positives, dummy URLs)
```

```bash
python3 -m unittest discover -s tests -v
GK_VAULT=~/.claude/plugins/cache/loverobusta-gatekeeper/gatekeeper/<version>/scripts/vault.py \
  python3 -m unittest tests/test_audit.py       # test an installed copy instead
```

Tests use temp projects, a temp HOME, a fake clipboard and dummy values. Your real vault is never touched.

## License

MIT
