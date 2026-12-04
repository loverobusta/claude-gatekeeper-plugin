# Gatekeeper: secrets guard for Claude Code

![Gatekeeper overview: without it, real hosts and .env values reach the model; with it, Claude sees placeholders, four protection layers, coverage and measured results](docs/gatekeeper-overview.svg)

Claude only ever sees placeholders like `{{SERVER_IP}}`, never your real server IPs, database and RDS endpoints, Redis and load-balancer hosts, AWS account IDs, domains, `.env` values or API keys.

- **Your messages** are checked before Claude sees them. A credential stops the message, goes into a local vault, and the message is resent with a placeholder.
- **Claude's tool calls** are checked before they run, every tool including MCP tools. Claude can't read secret files, can't type real values into commands or files, and can't switch the guard off.
- **Commands** that need a secret run through `vault.py run`. The real value is filled in on your computer, and the output is masked again before Claude reads it.
- **The vault** is encrypted, and only Gatekeeper's hooks open it. Each helper call Claude makes gets a one-time ticket with just the values it needs. With `harden --sandbox` (one click when Gatekeeper asks), the operating system keeps every command and script Claude runs away from the vault and its key.
- **You** still see real values: on screen in Claude's replies, with `#guard-reveal`, or in your own terminal.

Everything runs locally. Gatekeeper makes no network requests.

## Why it matters

When you debug with an AI agent, credentials leak in ordinary ways: you paste an error log with a database host, the agent runs `cat .env` to understand a config, or it writes a real IP into a test. Each of those sends the value to the model and often into code, commits and chat history. Rotating a leaked database password or API key is slow and easy to forget.

Gatekeeper removes those paths without changing how you work. You still paste logs and ask questions. Claude still runs real commands against real servers. The only difference is that the real values never enter the conversation.

| | Without Gatekeeper | With Gatekeeper |
|---|---|---|
| You paste a log with a DB host or IP | sent to the model as-is | stopped, saved locally, resent as `{{RDS_ENDPOINT}}` |
| Claude reads `.env` or greps the project | allowed | denied, including globs, symlinks, `bash -c`, `find -exec`, `tar` |
| Claude writes a real value into code or a command | allowed | denied |
| Claude calls the real API to debug | needs the real key in chat | `vault.py run` fills it in on your machine, masks the output |
| Claude turns protections off | possible | user-only: needs your terminal |
| A script Claude writes opens `.env` | possible | blocked at OS level after `vault.py harden --sandbox` |

## What's new in 2.6.0: the security patch

Up to 2.5, a command or script Claude wrote could open `.gatekeeper/vault.json` and read every value in plain text. In 2.6.0 only Gatekeeper's own hooks can open the vault.

| | 2.5 | 2.6.0 |
|---|---|---|
| Vault file | `vault.json`, plain text | `vault.enc.json`, AES-256 encrypted, with a keyed hash per value |
| Encryption key | none | per-user key file in `~/.gatekeeper/keys/`, kept outside the project |
| Helper calls Claude makes (`run`, `mask`, `status`, ...) | read the whole vault | get a one-time ticket with only the values that call needs, valid for 60 seconds |
| A script Claude writes reads the vault | possible | locked project: blocked by the OS; otherwise it gets only encrypted bytes, unless the script also reads the key file (see [Limits](#limits-what-gatekeeper-does-not-protect)) |
| `harden --sandbox` | broke `run`, `envset` and `render` | everything works in the sandbox; the key folder is hidden too, and commands can't run outside the sandbox |
| Locking a project | run `harden --sandbox` yourself | one-click **Lock** pop-up on macOS |
| Attempts to reach the vault | silently denied | denied, plus a notification and a "blocked today" count in `status` and the status line |
| Vault can't be opened (damaged, changed by hand, wrong key) | read as empty, then overwritten on the next save | backed up, never overwritten; tool calls that carry content are denied |

What changes for you:
- **Upgrading:** an existing `vault.json` is converted on first use. A backup is kept as `vault.json.migrated-<time>` for one release.
- **Locking:** to get the full OS-level protection, click **Lock** when Gatekeeper asks, or run `python3 .gatekeeper/vault.py harden --sandbox`.
- **Writing helper calls:** they take their argument in single quotes (`run -- 'curl {{API_HOST}}'`). `$`, backticks and `$(...)` outside single quotes are refused.
- **Permission prompts:** prompts for helper calls follow your own allow, ask and deny rules for the command Claude wrote.
- **New:** `status` now shows how many secrets are stored, whether the project is locked, and how many attempts were blocked today.

The full list of changes is in [CHANGELOG.md](CHANGELOG.md). Details are in [How the vault is protected](#how-the-vault-is-protected).

## Contents

- [What's new in 2.6.0](#whats-new-in-260-the-security-patch)
- [Install](#install)
- [Quick start](#quick-start)
- [How a blocked message works](#how-a-blocked-message-works)
- [What gets gatekept](#what-gets-gatekept)
- [Your organisation's rules file](#your-organisations-rules-file)
- [What Claude can and can't do](#what-claude-can-and-cant-do)
- [How the vault is protected](#how-the-vault-is-protected)
- [Harden: Claude Code's own protection as a backstop](#harden-claude-codes-own-protection-as-a-backstop)
- [See real values yourself](#see-real-values-yourself)
- [Let something through (allow list)](#let-something-through-allow-list)
- [Find and mask hard-coded credentials](#find-and-mask-hard-coded-credentials)
- [See whether it's on](#see-whether-its-on)
- [Turn it off for a project](#turn-it-off-for-a-project)
- [Command reference](#command-reference)
- [Limits: what Gatekeeper does not protect](#limits-what-gatekeeper-does-not-protect)
- [What it runs, stores and sends](#what-it-runs-stores-and-sends)
- [Update](#update)
- [Uninstall](#uninstall)
- [Development and tests](#development-and-tests)

## Install

```bash
claude plugin marketplace add loverobusta/claude-gatekeeper-plugin
claude plugin install gatekeeper@loverobusta-gatekeeper
```

### Update to the latest version

```bash
claude plugin marketplace update loverobusta-gatekeeper
claude plugin update gatekeeper@loverobusta-gatekeeper
```

Restart Claude Code afterwards, then check the version with `claude plugin list` (or `python3 .gatekeeper/vault.py version` in a project). Inside a session: `/plugin marketplace update loverobusta-gatekeeper`, then update Gatekeeper from `/plugin`. To get updates automatically, see [Update](#update).

**Already installed from the old repo name (`loverobusta/gatekeeper-plugin`)?** Nothing to do: GitHub redirects the old address, and the install name stays `gatekeeper@loverobusta-gatekeeper`. To point your machine at the new name, run `claude plugin marketplace remove loverobusta-gatekeeper`, then the two commands above.

Inside a Claude Code session the same works with `/plugin marketplace add loverobusta/claude-gatekeeper-plugin` and `/plugin install gatekeeper@loverobusta-gatekeeper`. Restart Claude Code afterwards.

**Requirements:** `python3` on your PATH (preinstalled on macOS and most Linux machines). Claude Code 2.1.152 or later for real values on screen.

**Whole team:** commit this to the project's `.claude/settings.json`, and everyone who opens the project is offered the plugin:

```json
{
  "extraKnownMarketplaces": {
    "loverobusta-gatekeeper": { "source": { "source": "github", "repo": "loverobusta/claude-gatekeeper-plugin" } }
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
3. Recommended: add Claude Code's own OS-level protection for the same files, in your terminal:
   ```bash
   python3 .gatekeeper/vault.py harden --sandbox
   ```
4. Find credentials already hard-coded in your source files (Claude can read those) and move them into the vault: run `/gatekeeper:scan`, then `/gatekeeper:mask`. See [Find and mask hard-coded credentials](#find-and-mask-hard-coded-credentials).
5. Work as usual. Paste an IP, endpoint or key and Gatekeeper takes it from there.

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
| `endpoints` | The host in any URL (`https://{{ENDPOINT}}/v1/orders`, the path stays visible), SSH targets, hosts with a cloud region (`eu-west-1`), S3 buckets (`s3://…`, `arn:aws:s3:::…`) | `{{ENDPOINT}}`, `{{SERVER_HOST}}`, `{{S3_BUCKET}}` |
| `domains` | Other domain names, including company email domains (`jane@acmecorp.in`) | `{{DOMAIN}}` |
| `aws_ids` | AWS account IDs in ARNs, ECR registry hosts and after "account id" | `{{AWS_ACCOUNT_ID}}` |
| `secrets` | Passwords (`DB_PASSWORD=…`, `my password is …`), API keys (`X-Api-Key: …`), `Authorization: Bearer …`, credential URLs, OpenAI/Anthropic/AWS/GitHub/GitLab/Slack/Google/Stripe tokens, JWTs, private keys | `{{DB_PASSWORD}}`, `{{BEARER_TOKEN}}`… |

**Never gatekept:** `localhost`, `127.0.0.1`, version numbers (`version 1.2.3.4`), file names (`index.ts`), code (`req.body`, `process.env.DB_HOST`, `event.target.id`, `Array.prototype.at`), descriptions ("the token is base64-encoded", "the password is bcrypt-hashed"), placeholders and `${VARS}`, templates (`mongodb://<user>:<password>@…`), example and test addresses (`example.com`, `test@test.com`, `*.test`, `cluster0.example.mongodb.net`), well-known public DNS resolvers (`8.8.8.8`, `1.1.1.1`), well-known public sites and their `www.`/`docs.`/`console.` pages, and public email providers.

**Values in your vault** are always caught when they are distinctive (they contain digits, symbols or mixed case, or are 12+ characters), matched as whole words. Ordinary words such as `admin`, `postgres` or your project name are **not** enforced in messages and code, because that would block normal work (a vault value `admin` would block `adminRoutes` and every path containing your project folder). They are still masked in `run` output, and `set`/`import` tell you which values count as ordinary.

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

The `PreToolUse` hook checks **every** tool call Claude makes: built-in tools, `WebFetch`, sub-agents and MCP tools. Commands are parsed the way the shell parses them: each part of a chain (`;`, `&&`, `||`, `|`, `$(…)`, backticks) is checked on its own, comments are ignored, quotes are removed, strings run by `bash -c`, `sh -c`, `eval` and `vault.py run` are checked too, globs are expanded, symlinks are followed and file names are compared case-insensitively. If the hook itself hits an error, it **fails closed**: the message is blocked or the tool call denied, with the reason.

**Claude is denied:**

- Reading secret files: `.env`, `.env.*`, `*.env` (not `.env.example` / `.env.template`), `.gatekeeper/` contents, `*.revealed.*`, files written by `vault.py render`, `gatekeeper.rules`, `credentials.json`, `service-account.json`, `.npmrc`, `.netrc`, SSH keys, `.pem`/`.key`/`.p12`. Also through globs (`cat .en?`), symlinks (`notes.txt -> .env`), inline code (`python3 -c "open('.env')"`) and wrappers (`sudo`, `timeout`, `env`).
- Reading or copying a whole folder that contains secret files: `grep -r`, `rg --hidden`, `find -exec`, `find | xargs`, `tar`, `zip`, `rsync -a`, `cp -r`, and `git add -A` / `git add .` when a secret file isn't git-ignored. Excluding the files works (`grep -r TODO . --exclude='.env*' --exclude-dir=.gatekeeper`), and `git grep` / `git ls-files` only see tracked files.
- Passing a secret file's path to any other tool (an MCP tool that uploads a file, for example), or a stored real value in any tool argument (a `WebFetch` URL, for example).
- Writing anything inside `.gatekeeper/`, the plugin's own code, `~/.claude/plugins/`, or Claude Code's settings files (`.claude/settings.json`, `.claude/settings.local.json`, `~/.claude/settings.json`), where `disableAllHooks` or `enabledPlugins` could switch the guard off.
- Dumping the environment: `env`, `printenv`, `export -p`, `declare -x`, `set`.
- Typing a real value into a Bash command, or into content it writes with Write/Edit: vault values, IP addresses, API tokens, credential URLs, database hosts, org-rule matches and AWS account IDs. In file content, documentation addresses (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`, `2001:db8::`), private IPs (subnets in `docker-compose.yml`) and templates like `mongodb://<user>:<password>@…` are fine, so tests and docs can be written.
- Using `render` on a secret file (it would copy every real value into a new file) or `mask` on `.env` (it would break your app).
- Reaching Gatekeeper's keys or tickets: `~/.gatekeeper/`, the ticket folder `/tmp/gatekeeper-<uid>/`, `.gatekeeper-deposit-*` files, any command or file that mentions `GK_TICKET`, and reading passwords from the Keychain or secret service (`security dump-keychain`, `security find-generic-password -w`, `secret-tool lookup … gatekeeper`).
- Changing the guard: `vault.py set`, `reveal`, `last`, `remove`, `rules`, `allow`, `unallow`, `protect`, `mode`, `showreal`, `autoreveal`, `harden` and `disable` are yours only. Beyond the hook, these commands **refuse to run without an interactive terminal**, which Claude's tools don't have. So a quoted, renamed or copied call (`cp vault.py x.py && python3 x.py mode off`) fails too. The one exception: `disable` runs in the turn right after you type `/gatekeeper:disable`.

**Claude may run:** `vault.py run`, `render`, `import`, `envset`, `mask`, `scan`, `list` (names only), `status`, `doctor`, `init` and `enable`. None of them print real values. Claude runs each one as a command of its own with its argument in **single quotes**: the hook adds a one-time ticket to it (see below) and refuses calls the shell would change first (`$`, backticks or `$(…)` outside single quotes).

```bash
python3 .gatekeeper/vault.py run -- 'curl -s https://{{ENDPOINT}}/health'          # real call, masked output
python3 .gatekeeper/vault.py envset MONGODB_URI 'mongodb://{{DB_HOST}}:27017/app'  # set one .env value
python3 .gatekeeper/vault.py render .env.template .env                              # fill a whole file
```

`run` exports **only the secrets the command names** (`{{NAME}}`, `$NAME`), so a command can't dump the rest of the vault. It masks the output again before Claude sees it: the raw value, its base64, URL-encoded, JSON-escaped and reversed forms, and any base64 or hex word that decodes to text containing a value. Files written by `render` are remembered in `.gatekeeper/rendered.txt` and blocked from Claude.

Checking a tool call takes about 70 ms.

When Claude's tool call is denied because it reached for the vault, the key or a ticket, you get a macOS notification, the attempt is counted (`/gatekeeper:status` and the status line show `· 1 blocked`), and `.gatekeeper/guard.log` records the tool and command name, never values.

## How the vault is protected

The goal: **Gatekeeper can use the vault, Claude can't**, and that includes commands Claude runs and scripts Claude writes.

| Who | Vault | Real values |
|---|---|---|
| Gatekeeper's hooks (started by Claude Code, not by Claude) | read and write | one ticket per approved helper call |
| Claude, its tools, the scripts it writes | denied by the hook, and by the operating system with `harden --sandbox` | never; only `{{NAME}}` |
| You | your own terminal | `#guard-reveal`, `vault.py list` / `reveal` |

**Encrypted at rest.** Values live in `.gatekeeper/vault.enc.json`, encrypted with AES-256 (the `openssl` that ships with macOS and Linux). Next to each value is a keyed hash, so the hooks can check text for stored values without decrypting anything. The key is a random per-user master key in `~/.gatekeeper/keys/`, mode 600, outside every project. It's a file rather than the macOS Keychain on purpose: a sandboxed command can still read the Keychain, but `harden --sandbox` makes this file unreadable to everything Claude runs. A `vault.json` from an older version is converted on first use and kept as `vault.json.migrated-<time>` (plaintext, hidden from Claude) for one release: delete it once you've checked your secrets with `vault.py list`. Without `openssl` the vault stays plain JSON and `doctor` says so.

**One-time tickets.** `run`, `envset`, `render`, `import`, `mask`, `scan`, `status`, `disable` and `enable` never open the vault when Claude starts them. Gatekeeper's `PreToolUse` hook checks the call, then writes a ticket into a private folder (`/tmp/gatekeeper-<uid>/`). The ticket holds only the values that command names, encrypted with a fresh key, plus a hash of the exact arguments and a 60-second expiry. The hook then has the command run Gatekeeper's own copy of the helper with that ticket. The helper refuses to start without a valid ticket for exactly its arguments, so a script Claude writes, or a copied command, gets nothing. Other values are masked in output through one-time hashes, without being decrypted. Anything the helper saves (new values from `mask`/`import`, backups, rendered files) goes back through an encrypted hand-over that the `PostToolUse` hook files into the vault; that hook also deletes the ticket.

**What Claude sees.** Claude sees only the command it wrote. The ticket is added after Claude's turn and never appears in its context, unless a command prints its own environment, and the helper removes the ticket from the environment before running anything.

**Permission prompts.** Claude Code checks your permission rules against the command after the ticket is added, so Gatekeeper answers for the command Claude wrote. It applies your deny and ask rules, allows the call if an allow rule matches it (`Bash(python3 .gatekeeper/vault.py run:*)`) or you're in bypass mode, and otherwise asks you. When you're asked, the prompt shows the command with its ticket.

## Harden: Claude Code's own protection as a backstop

Parsing commands can't catch everything. A script Claude writes and then runs can open any file, and so can an unusual command. Claude Code has its own protections that work below the command line: **permission deny rules** (for its Read, Edit, Grep and Glob tools) and the **Bash sandbox**, which the operating system enforces for every command. `harden` writes both for the files Gatekeeper protects. Run it in your terminal:

```bash
python3 .gatekeeper/vault.py harden             # deny rules in .claude/settings.json (commit it for your team)
python3 .gatekeeper/vault.py harden --sandbox   # also turn on the sandbox: .env, .gatekeeper/ and the key unreadable
python3 .gatekeeper/vault.py harden --local     # write .claude/settings.local.json instead (just you)
python3 .gatekeeper/vault.py harden --dry-run   # show the result without writing
```

It adds rules such as `Read(/.env)`, `Read(/**/*.env)`, `Read(/.gatekeeper/**)`, `Edit(/.gatekeeper/**)` and `Read(~/.gatekeeper/**)`. With `--sandbox` it sets `sandbox.enabled`, adds `.env`, `.gatekeeper/` and `~/.gatekeeper/keys` to `sandbox.filesystem.denyRead`, and sets `allowUnsandboxedCommands: false`, so a command can't ask to run outside the sandbox. Gatekeeper's own helper keeps working in the sandbox through its tickets. Existing settings are kept, and running it twice adds nothing. The sandbox also limits network access for commands; check `/sandbox` in Claude Code after turning it on, and restart Claude Code to apply. `vault.py doctor` shows whether a project is hardened, and flags one hardened by an older version.

**One click.** On macOS, when a project isn't locked yet, Gatekeeper asks once (at setup or when a session starts): *Lock Gatekeeper's files at the system level?* **Lock** runs `harden --sandbox` for you; **Not now** is remembered for that project. Only your click does anything.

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
| `10.0.0.0/8`, `2401:4900::/32` | an IPv4 or IPv6 range |

**Too-broad entries are refused:** a bare TLD (`com`), a country suffix (`co.in`, `com.ng`), a cloud provider or a whole region or service of one (`amazonaws.com`, `eu-west-1.rds.amazonaws.com`, `compute-1.amazonaws.com`, `azure.com`, `mongodb.net`…), or an IP range wider than `/8` (IPv6: `/32`) would switch off detection for everything under it, database endpoints included. Allow the exact host instead. If you really mean it, end the entry with `!` (`#guard-allow amazonaws.com!`). Broad entries added by hand to the file without `!` are ignored.

`#guard-unallow VALUE` guards it again. The list is `.gatekeeper/guard-allow.txt`. To switch a whole category off: `#guard-protect domains off` (categories: `ips`, `private_ips`, `rds`, `endpoints`, `domains`, `secrets`, `aws_ids`, `public_domains`). To always guard your own domains even when `domains` is off, list them in `.gatekeeper/guard-watch.txt`.

## Find and mask hard-coded credentials

The guard keeps new secrets out of the conversation, but a password or database host already written into `src/db.ts` or `docker-compose.yml` is readable by Claude like any other code. Two commands clean that up without Claude ever seeing the values:

**`/gatekeeper:scan`** (or `/gatekeeper:scan src/`, or just ask Claude to scan for exposed credentials) lists the files that contain credentials and what kind each is. Values are never shown.

```
docker-compose.yml: DB_HOST x1
src/db.ts: DB_PASSWORD x1, RDS_ENDPOINT x1
```

**`/gatekeeper:mask`** (or `/gatekeeper:mask src/db.ts`, or just say "mask" after a scan) then, automatically:

1. moves each value into the vault and replaces it in the file with its placeholder (no `set` commands to run; say "mask everything except DB_HOST" to leave one out):
   ```ts
   const DB_PASSWORD = "{{DB_PASSWORD}}";                           // was the real password
   const client = new Client({ host: "{{RDS_ENDPOINT}}", ... });   // was the real RDS host
   ```
2. offers to make the code work again: it changes `"{{DB_PASSWORD}}"` to `process.env.DB_PASSWORD` (or the equivalent in your language) and puts the real value into `.env` with `vault.py envset`, still without seeing it.

The originals are kept in `.gatekeeper/backups/`, hidden from Claude. To undo, run `python3 .gatekeeper/vault.py unmask FILE` in your terminal. `.env` and files written by `render` are never masked, because they hold real values on purpose.

The same in your terminal:

```bash
python3 .gatekeeper/vault.py scan .                           # report only
python3 .gatekeeper/vault.py mask --dry-run .                 # preview, changes nothing
python3 .gatekeeper/vault.py mask --skip DB_HOST .            # mask everything except DB_HOST
python3 .gatekeeper/vault.py unmask src/db.ts                 # undo (you only)
```

**Rotate what you mask.** If a file was ever committed or shared, the old values are still in git history and copies elsewhere. Masking stops new leaks; rotating the credential makes the old one useless.

## See whether it's on

**Always visible, in the terminal:** add Gatekeeper to Claude Code's status line, the row at the bottom of the screen. Run once, in your terminal:

```bash
python3 .gatekeeper/vault.py statusline install
```

Restart Claude Code. The bottom row then shows the state of the project you're working in:

| Status line | Meaning |
|---|---|
| `🔒 Gatekeeper ON · 4 secrets` | the guard is on; 4 values stored in this project's vault |
| `🔒 Gatekeeper ON · 4 secrets · 1 blocked` | Claude reached for the vault, its key or a ticket once today, and was blocked (details in `.gatekeeper/guard.log`) |
| `🔓 Gatekeeper OFF · /gatekeeper:enable` | switched off for this project |
| `🔒 Gatekeeper on · not set up here` | the guard checks your messages; no `.gatekeeper/` folder yet |
| `🔓 Gatekeeper OFF (plugin disabled)` | the plugin, or all hooks, are switched off in Claude Code's settings |
| `⚠ Gatekeeper on · vault damaged` | run `vault.py doctor` |

If you already have a status line, it keeps showing first and Gatekeeper's part is added after it. The indicator reads only Gatekeeper's settings and the number of stored names, never values, and it costs no tokens. `vault.py statusline` prints what it would show; `vault.py statusline remove` takes it out and restores your previous status line. It's installed in `~/.claude/` once and works in every project. Only you can install or remove it.

**Anywhere, including VS Code and the desktop app:** type `/gatekeeper:status`. Claude replies with 🔒 ON or 🔓 OFF, the mode, how many secrets are stored, which categories are protected, whether the project is locked at the system level, and blocked attempts today. In your own terminal, `python3 .gatekeeper/vault.py status` shows the same.

The status line is a Claude Code terminal feature; if it doesn't appear in your editor's Claude panel, use `/gatekeeper:status` there.

## Turn it off for a project

```
/gatekeeper:disable     guard off; after one confirmation Gatekeeper stays silent
/gatekeeper:enable      guard back on, with your previous mode
/gatekeeper:status      show whether it's on
/gatekeeper:scan        find credentials hard-coded in project files
/gatekeeper:mask        move them into the vault, leave placeholders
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
| `mask [--dry-run] [--skip/--only NAMES] PATH…` | move hard-coded credentials in files or folders into the vault, leave placeholders |
| `unmask FILE` | undo `mask` for a file (you only) |
| `scan FILE\|DIR` | report possible secrets in a file or a whole folder (kinds only) |
| `rules [init\|add\|check\|test]` | your organisation's rules file |
| `harden [--sandbox] [--local] [--dry-run]` | add Claude Code's deny rules and sandbox for the protected files |
| `statusline [install\|remove]` | ON/OFF indicator in Claude Code's status line |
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

- **Code Claude writes and then runs, without the sandbox.** A hook sees the command (`python3 tool.py`), not what the script does inside. Gatekeeper denies writing code that mentions `.gatekeeper/`, but a script runs as you: it can open `.env`, and the vault's key file, and decrypt the vault. Encryption alone doesn't stop a program running as your user. Run `vault.py harden --sandbox` (or click **Lock**) so the operating system blocks it.
- **Terminal-only commands, without the sandbox.** `set`, `reveal`, `mode` and the like refuse to run without an interactive terminal, but a script running as you can open a pseudo-terminal and pass that check. Inside the sandbox it can't (opening one is blocked), and it couldn't read the vault anyway.
- **Tickets in flight.** While a helper call runs inside the sandbox, its ticket stays readable until the `PostToolUse` hook removes it (background `run` calls: until it expires, up to 2 minutes). It's useless without its one-time key, which lives only in that command's environment, and the sandbox blocks `ps`.
- **More permission prompts.** Rules you give on the command line (`--allowedTools`) and allow rules that only cover part of a chained command aren't visible to the hook, so those helper calls ask you. Add an allow rule to your settings to avoid it.
- **Secrets already inside ordinary files.** Claude can read your source files, and a hook can't change what `Read` returns. If a real host or password is hard-coded in `src/db.ts` or `docker-compose.yml`, Claude can see it until you run `/gatekeeper:scan` and `/gatekeeper:mask`. Detection is pattern-based, so review the preview: an unusual secret format can be missed, and once in a while something harmless is flagged.
- **Values printed in forms masking doesn't know.** `run` masks raw, base64, hex, URL-encoded, JSON-escaped and reversed forms, but a command that transforms a value some other way (split into pieces, hashed, encrypted) can still print it. Only the secrets a command names are available to it.
- **Ordinary words in the vault** (`admin`, your project name) are masked in `run` output but not blocked in messages and code. Keep real secrets distinctive.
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
| `PreToolUse` | Checks every tool call (matcher `.*`) as described in [What Claude can and can't do](#what-claude-can-and-cant-do), and adds a one-time ticket to helper calls. |
| `PostToolUse`, `PostToolUseFailure` | After a helper call: files what it saved into the vault and deletes its ticket. |
| `MessageDisplay` | Shows you real values in Claude's replies, on screen only. |
| `Stop` | Saves Claude's last reply with real values to `.gatekeeper/last-reply.revealed.md` for `#guard-reveal`. |

**Stored in the project, never uploaded:** `.gatekeeper/vault.enc.json` (your real values, encrypted, git-ignored, mode 600; `vault.json` without `openssl`), `config.json`, `guard-allow.txt`, `guard-watch.txt`, `rendered.txt` (files `render` wrote), `guard.log` (events and names, never values), `last-reply.revealed.md`, and a few `.gitignore` lines. If the vault is ever corrupted, changed by hand or can't be opened (missing or wrong key), Gatekeeper refuses to overwrite it, keeps a `.corrupt-<time>` copy and blocks messages and tool calls that carry content until you fix it (`vault.py doctor` says what's wrong); keys you added by hand are kept on save.

**Stored outside the project:** the master key in `~/.gatekeeper/keys/` (mode 600; back it up if you want to move the vault to another computer), and tickets for a minute or two in `/tmp/gatekeeper-<uid>/` (encrypted). A corrupted `config.json` is copied aside and read as the safe default (guard on). Settings are written atomically, so an interrupted write can't damage them.

**Local programs used when needed:** the clipboard (`pbcopy`, `clip`, `wl-copy`, `xclip`, `xsel`), `openssl` (encryption), the pop-ups and notifications (`osascript`, `zenity`), auto-send on macOS (`lsappinfo`, `osascript` with System Events), and your shell for `vault.py run`.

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
hooks/hooks.json                  the hooks
scripts/vault.py                  vault, detection, hooks, CLI (Python standard library only)
skills/gatekeeper/                /gatekeeper setup
skills/disable/, skills/enable/   /gatekeeper:disable, /gatekeeper:enable
skills/status/                    /gatekeeper:status
skills/scan/, skills/mask/        /gatekeeper:scan, /gatekeeper:mask
skills/secrets-guard/             rules Claude follows (not a slash command)
docs/gatekeeper-overview.svg     the overview image at the top of this page
tests/test_gatekeeper.py          core tests
tests/test_audit.py               security audit v1 (37 findings, all fixed in 2.2.0)
tests/test_audit_v2.py            security audit v2 (38 findings, all fixed in 2.3.0)
tests/test_v23.py                 2.3.0 behaviour: terminal-only commands, fail-closed hooks, harden
tests/test_v26.py                 2.6.0: master key, encrypted vault, hash checking, tickets, lock, alarm
tests/gkvault.py                  test helper that reads a project's vault the way Gatekeeper does
```

```bash
python3 -m unittest discover -s tests -v        # 318 tests
GK_VAULT=~/.claude/plugins/cache/loverobusta-gatekeeper/gatekeeper/<version>/scripts/vault.py \
  python3 -m unittest tests/test_audit.py tests/test_audit_v2.py   # test an installed copy instead
```

Tests use temp projects, a temp HOME, a test key file (`GATEKEEPER_KEY_FILE`), a fake clipboard and dummy values; your real vault and key are never touched. They set `GATEKEEPER_TESTING=1` to stand in for your terminal when calling user-only commands. Claude can't use it: any command or file Claude writes that mentions it is denied. The audit suites build their dummy secrets from pieces at runtime (`ip(78, 23, 42, 3)`), because the guard denies writing files that contain realistic IPs or hosts. Keep that pattern when you add tests.

**Still to check in a live session:** whether Claude Code passes `/gatekeeper:disable` to the prompt hook as typed (if not, `vault.py disable` is refused and the skill asks you to send `#guard-disable`, so it fails safe), and whether the Grep tool searches hidden files when no glob is given (the `harden` deny rules cover it either way).

## License

MIT
