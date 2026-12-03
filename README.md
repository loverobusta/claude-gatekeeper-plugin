# Gatekeeper: secrets guard for Claude Code

The AI only ever sees placeholders like `{{SERVER_IP}}`, never your real server IPs, database and RDS endpoints, domains, `.env` values or API keys. Messages that contain them are stopped before Claude sees them. Real values are swapped in on your computer when a command runs, masked again in anything Claude reads, and shown to you on screen.

Extracted from [PRD Writer](https://github.com/loverobusta/prd-plugin) so it works in any project, PRD or not.

## Install

```bash
claude plugin marketplace add loverobusta/gatekeeper-plugin
claude plugin install gatekeeper@loverobusta-gatekeeper
```

Or inside a Claude Code session:

```
/plugin marketplace add loverobusta/gatekeeper-plugin
/plugin install gatekeeper@loverobusta-gatekeeper
```

Start a new session and run:

```
/gatekeeper
```

It sets the project up: it creates `.gatekeeper/` and adds git-ignore rules. The credentials guard watches your messages from the moment the plugin is installed. Gatekeeper only creates `.gatekeeper/` in a project when you run `/gatekeeper` there or when the guard first catches a credential, so projects where you never use it stay untouched.

**Upgrade to the latest version:**

```bash
claude plugin marketplace update loverobusta-gatekeeper
claude plugin update gatekeeper@loverobusta-gatekeeper
```

Or inside a session: `/plugin marketplace update loverobusta-gatekeeper`, then `/plugin` and update Gatekeeper. Restart Claude Code afterwards. Check your version with `claude plugin list`. For auto-update, see [Update](#update).

**Turn it on for a whole team:** commit this to the project's `.claude/settings.json`:

```json
{
  "extraKnownMarketplaces": {
    "loverobusta-gatekeeper": { "source": { "source": "github", "repo": "loverobusta/gatekeeper-plugin" } }
  },
  "enabledPlugins": { "gatekeeper@loverobusta-gatekeeper": true }
}
```

**Requirements:** `python3` on your PATH (preinstalled on most macOS and Linux machines). On Windows, make sure `python3` runs from your terminal.

## Secrets guard

You type a message with a real credential:

```
deploy the app to 78.23.42.3 and connect to postgres://admin:S3cret@mydb.xyz.rds.amazonaws.com/app
```

The message is **stopped before Claude sees it**:

```
Secrets guard: your message was NOT sent to Claude because it contains credentials.
They are now saved only on this computer, in .gatekeeper/vault.json:
  - database url -> {{DATABASE_URL}}
  - server ip -> {{SERVER_IP}}
```

### Choose what happens

When a message contains credentials, a small pop-up asks what to do (macOS, or Linux with `zenity`):

| Option | What happens |
|---|---|
| **Use placeholders and send automatically (remember my choice)** *(default)* | The message is rewritten (`78.23.42.3` → `{{SERVER_IP}}`) and **sent for you**. You aren't asked again in this project. |
| **Use placeholders and send automatically (this time only)** | The same, but you're asked again next time. |
| **Send with real values (this message only, for testing)** | The message goes to Claude unchanged. |
| **Turn guard off for this project (testing)** | No checks until you turn it back on. A reminder appears on each message that contains credentials. |
| **I'll rewrite it myself** | You retype the message using the names shown. Cancel does the same. |

**How auto-send works:** Claude Code hooks can block a message but can't change it. So the guard blocks the original, puts the placeholder version on your clipboard, and on macOS pastes it and presses Enter in the same terminal window. This works in terminals (Terminal, iTerm, Warp, Ghostty and others), in VS Code and Cursor, and in the **Claude desktop app**. In the desktop app, Gatekeeper selects the message box, replaces its text with the placeholder version and presses Enter. The first time, macOS has to allow the app you use Claude Code in (your terminal, or **Claude** for the desktop app) under **System Settings → Privacy & Security → Accessibility**, and to control **System Events** under **Automation**. Restart that app afterwards. If auto-send didn't work, the next blocked message tells you why, and `python3 .gatekeeper/vault.py doctor` shows the details. If that's not allowed, press Cmd+V and Enter yourself. On Linux and Windows, the message is copied for you to paste. Set `"auto_send": false` in `.gatekeeper/config.json` to switch auto-send off.

Without a pop-up (Windows, SSH, or no desktop), the message is blocked and the rewritten message is shown for you to copy. Switch modes by starting a message with a tag:

| Tag at the start of a message | Effect |
|---|---|
| `#guard-off` | Send this one message with real values |
| `#guard-off-project` | Guard off for this project (testing) |
| `#guard-on` / `#guard-enable` | Guard on, asks each time (default) |
| `#guard-disable` | Same as `/gatekeeper:disable` |
| `#guard-allow VALUE` / `#guard-unallow VALUE` | Let a domain, URL, IP or IP range through, or guard it again |
| `#guard-protect CATEGORY on/off` | Switch a whole category (`domains`, `private_ips`…) |
| `#guard-reveal` | Show Claude's last reply with real values and copy its commands (never sent to Claude) |
| `#guard-auto` / `#guard-manual` | Guard on, always auto / always manual |

Or run `python3 .gatekeeper/vault.py mode ask|auto|manual|off`.

**Testing real API calls doesn't need the guard off.** Claude runs the call through `vault.py run`, which puts the real key or IP in on your computer, makes the real request, and masks the values in what Claude sees.

### After that

- **Claude works with placeholders only.** Commands run through `vault.py run`, so Claude sees `connected to {{SERVER_IP}}`.
- **Config files** are written from templates (`.env.template` → `.env`) without the values passing through Claude.
- **To see a file with real values**, run `python3 .gatekeeper/vault.py reveal FILE` yourself. It writes `FILE.revealed.<ext>`, which is git-ignored and blocked from Claude.
- **Claude can't read secret files**: `.env`, `.gatekeeper/vault.json`, `*.revealed.*`, keys and `.pem` files are blocked by a hook. `.env.example` and `.env.template` stay readable.

### See Claude's replies with the real values

When you're debugging, Claude often answers with a command for you to run. Claude writes it with placeholders, for example `curl https://{{ENDPOINT}}/v1/health`, but **on your screen you see the real values**: `curl https://api.yourapp.in/v1/health`. You can copy it straight from the chat into your terminal, debugging console or Postman, even when there are many steps.

This is display-only. Claude Code keeps the original text in the transcript and in what Claude reads, so **Claude never sees the real values**. It uses Claude Code's `MessageDisplay` hook, which needs Claude Code 2.1.152 or later.

- **Switch it off or on:** `python3 .gatekeeper/vault.py showreal off` (or `on`).
- **When you ask Claude for a value** ("what's the DB host?", "show me the server IP"): Claude doesn't look it up and tells you it never sees real values. For that one reply the screen shows placeholders too, so nothing looks like Claude knew the value. Send `#guard-reveal` or run `python3 .gatekeeper/vault.py list` in your own terminal to see them.
- **If a reply still shows placeholders** (verbose mode, or text that Claude Code doesn't pass through the display hook): type `#guard-reveal`. You see the last reply with real values, its commands are copied to your clipboard, and that message is never sent to Claude. `python3 .gatekeeper/vault.py last` does the same in your terminal.
- **Clipboard auto-copy** (off by default): `python3 .gatekeeper/vault.py autoreveal on` also copies each reply's commands to your clipboard with real values.

### What gets gatekept

Everything below is on by default, separately for each project:

| Category | What it catches | Becomes |
|---|---|---|
| `ips` | Public IP addresses: `78.23.42.3` | `{{SERVER_IP}}` |
| `private_ips` | Private IPs: `10.0.1.25`, `172.16.x.x`, `192.168.x.x` | `{{PRIVATE_IP}}` |
| `rds` | RDS and other database endpoints: `x.c9.ap-south-1.rds.amazonaws.com`, `cluster0.xyz.mongodb.net`, Azure, Supabase, Neon, PlanetScale, Upstash and others, `db.yourcompany.com`, anything on a database port (`:5432`) | `{{RDS_ENDPOINT}}` / `{{DB_HOST}}` |
| `endpoints` | The host in any URL (`https://api.yourapp.in/v1/orders` → `https://{{ENDPOINT}}/v1/orders`; the path stays visible for debugging), SSH targets (`root@prod.yourapp.in`) | `{{ENDPOINT}}` / `{{SERVER_HOST}}` |
| `domains` | Any other domain name: `yourcompany.com`, `staging.yourapp.in` | `{{DOMAIN}}` |
| `aws_ids` | AWS account IDs in ARNs (`arn:aws:iam::123456789012:role/x`), ECR registries and after "account id" | `{{AWS_ACCOUNT_ID}}` |
| `secrets` | Passwords, `KEY=value` secrets, connection strings with passwords, API tokens (OpenAI, Anthropic, AWS, GitHub, GitLab, Slack, Google, Stripe, JWTs), private keys | `{{DB_PASSWORD}}`, `{{OPENAI_API_KEY}}`… |

These are never gatekept: `localhost` and `127.0.0.1`, file names like `README.md` or `vault.py`, code like `req.body`, email addresses, and well-known public sites (github.com, npmjs.com, google.com, nextjs.org, stackoverflow.com and similar). Anything already stored in your vault is always caught.

### Your organisation's rules file

Put everything your organisation treats as secret in **one plain-text file**: RDS and Redis hosts, load balancers (ALB), server IPs, AWS account IDs, internal domains and names. Create it once:

```bash
python3 .gatekeeper/vault.py rules init            # creates gatekeeper.rules in the project (commit it for your team)
python3 .gatekeeper/vault.py rules init --user     # or ~/.gatekeeper/rules.txt, used in all your projects
```

One rule per line, `kind: pattern`, `*` matches anything, `#` starts a comment:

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

| Kind | Pattern means | Becomes |
|---|---|---|
| `domain` | a domain and all its subdomains | `{{INTERNAL_DOMAIN}}` |
| `host`, `endpoint` | a host pattern | `{{SERVER_HOST}}`, `{{ENDPOINT}}` |
| `rds`, `redis`, `alb` | a database, cache or load-balancer host pattern | `{{RDS_ENDPOINT}}`, `{{REDIS_HOST}}`, `{{ALB_HOST}}` |
| `ip` | an IP address or CIDR range | `{{SERVER_IP}}` / `{{PRIVATE_IP}}` |
| `aws_account` | a 12-digit account ID, or `any` | `{{AWS_ACCOUNT_ID}}` |
| `name` | an internal name pattern (cluster, bucket, project) | `{{INTERNAL_NAME}}` |
| `text`, `regex` | an exact phrase, or a regular expression | `{{SECRET_TEXT}}`, `{{SECRET_MATCH}}` |

```bash
python3 .gatekeeper/vault.py rules add domain yourcompany.in      # add a rule
python3 .gatekeeper/vault.py rules check                          # validate the file
python3 .gatekeeper/vault.py rules test "ssh deploy@10.20.1.5"    # see what would be blocked
python3 .gatekeeper/vault.py rules                                # show the rules in use
```

Files that exist are merged: `gatekeeper.rules` in the project, `.gatekeeper/guard-rules.txt` (local), `~/.gatekeeper/rules.txt` (all projects) and any file named in `GATEKEEPER_RULES`. Claude cannot read, edit or list these files. Your allow list (`#guard-allow`) still wins over a rule. A rule is checked on your messages and by `vault.py scan`.

### Un-gatekeep a domain, endpoint or IP

If something isn't secret, let it through for this project. Start a message in Claude Code with:

```
#guard-allow api.public-service.com
```

The message is used up by the tag, so it isn't sent to Claude. When the guard blocks a message, it also prints the exact `#guard-allow …` line to use. You can list several values at once:

| What you allow | What it lets through |
|---|---|
| `yourcompany.com` | that domain **and all its subdomains** (`api.yourcompany.com`, `staging.yourcompany.com`) |
| `*.staging.yourapp.in` | the same, written as a wildcard |
| `https://api.public-service.com/v1` | the host of the URL (`api.public-service.com`) |
| `203.0.113.10` | that one IP |
| `10.0.0.0/8` | a whole IP range (CIDR) |

To guard it again, send `#guard-unallow yourcompany.com`. You can also do the same from your terminal:

```bash
python3 .gatekeeper/vault.py allow yourcompany.com 10.0.0.0/8
python3 .gatekeeper/vault.py unallow yourcompany.com
python3 .gatekeeper/vault.py allow              # list what's allowed
```

The list lives in `.gatekeeper/guard-allow.txt`, one value per line, so you can edit it by hand or commit it for your team. If a value was already stored in the vault before you allowed it, command output keeps masking it until you run `python3 .gatekeeper/vault.py remove NAME`.

**Stop gatekeeping a whole category**, for example all domains or private IPs:

```
#guard-protect domains off
#guard-protect private_ips off
#guard-protect                       ← shows what's on and off
```

Or from your terminal: `python3 .gatekeeper/vault.py protect domains off`. The categories are `ips`, `private_ips`, `rds`, `endpoints`, `domains`, `secrets`, `aws_ids` and `public_domains`. Turning `public_domains` **on** gatekeeps github.com and similar sites too.

To always gatekeep your own private domains, even inside URLs or when `domains` is off, list them in `.gatekeeper/guard-watch.txt`.

### Turn Gatekeeper off for a project

Run these in Claude Code at any time:

```
/gatekeeper:disable     ← guard off: messages, secret files and commands are no longer checked;
                           after this one confirmation, Gatekeeper stays completely silent
/gatekeeper:enable      ← guard back on, with the mode you had before
```

The same works with tags (`#guard-disable` / `#guard-enable`) or from your terminal (`python3 .gatekeeper/vault.py disable` / `enable`). `python3 .gatekeeper/vault.py status` shows whether it's on, which categories are protected, and the allow list.

### Vault commands

Run these in your own terminal, inside your project:

```bash
python3 .gatekeeper/vault.py set DB_HOST        # store a secret (typed hidden)
python3 .gatekeeper/vault.py list               # names only, never values
python3 .gatekeeper/vault.py import .env        # move an existing .env into the vault → .env.template
python3 .gatekeeper/vault.py envset MONGODB_URI 'mongodb://{{DB_HOST}}:27017/app'   # set one .env value from placeholders
python3 .gatekeeper/vault.py reveal notes.md    # notes.revealed.md with real values, for your eyes
python3 .gatekeeper/vault.py remove DB_HOST
python3 .gatekeeper/vault.py mode auto          # ask | auto | manual | off
python3 .gatekeeper/vault.py doctor             # check pop-up, auto-send and permissions
```

Claude uses `run`, `render`, `import`, `mask` and `scan`. None of them print values. `.gatekeeper/` is created only when you run `/gatekeeper` or the guard first catches a credential. Once it exists, the session-start hook keeps the project's copy of `vault.py` in step with the installed plugin version.

Fine-tuning: see "Un-gatekeep a domain, endpoint or IP" above.

## What Gatekeeper runs, stores and sends

**Gatekeeper makes no network requests.** It sends nothing anywhere: no telemetry, no analytics and no downloads. Everything below happens on your own computer.

**What runs.** Five Claude Code hooks call `python3 ${CLAUDE_PLUGIN_ROOT}/scripts/vault.py` (Python standard library only, no packages):

| Hook | What it does |
|---|---|
| `SessionStart` | Creates nothing. If the project already has `.gatekeeper/`, it keeps the project's copy of `vault.py` up to date. It tells Claude the guard status and the placeholder **names** (never values). |
| `UserPromptSubmit` | Scans each message you send. If it contains a credential, it blocks the message before Claude sees it and stores the value in the local vault. |
| `PreToolUse` | Denies Claude's tool calls that would read secret files (`.env`, `.gatekeeper/vault.json`, `*.revealed.*`, keys), dump environment variables, or contain a real vault value. |
| `MessageDisplay` | Shows you Claude's replies with the real values filled in, on your screen only. Claude Code keeps the original text, with placeholders, in the transcript and in what Claude sees. Switch off with `vault.py showreal off`. |
| `Stop` | After each Claude reply that uses vault placeholders: writes the reply with real values to `.gatekeeper/last-reply.revealed.md`, for `#guard-reveal` and `vault.py last`. Only if you turn it on with `vault.py autoreveal on`, it also copies the reply's commands to your clipboard. Nothing is sent to Claude. |

**What it stores** (in the project, never uploaded):

- `.gatekeeper/vault.json`: the real values you chose to protect, as plain JSON on your disk, git-ignored. Anyone with access to your computer's files can read it, the same as a `.env` file.
- `.gatekeeper/config.json`, `guard-allow.txt` and `guard-watch.txt`: your settings.
- `.gatekeeper/guard.log`: the last 200 guard events (time, action, placeholder names; never values), git-ignored.
- A few lines added to the project's `.gitignore`.
- `.gatekeeper/last-reply.revealed.md`: Claude's latest reply with real values, for you (git-ignored, blocked from Claude).
- Files you ask for: `*.revealed.*` (from `reveal`), `.env` (from `render`) and `.env.template` (from `import`).

**Local programs it uses**, only when needed:

- **Clipboard** (`pbcopy` on macOS, `clip` on Windows, `wl-copy`, `xclip` or `xsel` on Linux): to put the placeholder version of a blocked message on your clipboard, and, for `#guard-reveal` or when you turn on `autoreveal`, Claude's commands with real values.
- **Pop-up** (`osascript` dialog on macOS, `zenity` on Linux): to ask what to do with a blocked message.
- **Auto-send on macOS** (`lsappinfo` and `osascript` with System Events): Gatekeeper checks which app is in front. Only if it is your terminal, it presses Ctrl+U (clear the input line), Cmd+V (paste the placeholder message) and Enter. This needs the Accessibility permission you grant in System Settings. Switch it off with `"auto_send": false` in `.gatekeeper/config.json`.
- **`vault.py run`**: runs the command Claude asks for in your shell, with real values filled in and also set as environment variables. It masks the output again before Claude sees it. The command itself does whatever it says, such as `ssh` or `curl`.

**What Claude and Anthropic see.** Messages the guard blocks are never sent to Claude. Claude sees placeholders such as `{{SERVER_IP}}`. Claude Code keeps its own local transcript files on your computer.

**Removing it:** see [Uninstall](#uninstall).

## Where the protection applies

| Where you use it | Protection |
|---|---|
| **Claude Code + this plugin** | Full gatekeeping: hooks block secrets in your messages before Claude sees them and block Claude from reading secret files. |
| Claude apps (claude.ai, desktop, mobile) | Not covered: hooks don't run there, and anything you type in chat has already reached the model. Don't paste credentials there. |

> The guard is a strong safety net, not a sandbox. A determined command could still print a secret in a way the masking doesn't catch, and blocked messages can still appear in Claude Code's local transcript files on your machine. If your organization only allows admin-approved hooks, an admin has to allow this plugin. Keep production credentials rotated and least-privilege.

## Using it with PRD Writer

PRD Writer 1.6.0 still contains its own copy of the guard (in `.prd/`). Don't enable both in the same project, or every message with a credential is checked twice. Use either PRD Writer's built-in guard or this plugin.

Model routing (Opus for research, Sonnet for building, Haiku for quick questions) was removed from Gatekeeper in 2.0.0. It's still part of PRD Writer and [Gatekeeper Lite](https://github.com/loverobusta/gatekeeper-lite).

## Update

New versions come from this repository. Each release raises `version` in `.claude-plugin/plugin.json`; Claude Code only offers an update when that number changes.

**Update by hand** (works anywhere, in your terminal):

```bash
claude plugin marketplace update loverobusta-gatekeeper
claude plugin update gatekeeper@loverobusta-gatekeeper
```

Then restart Claude Code (or run `/reload-plugins` in a session). Inside a session you can do the same with `/plugin marketplace update loverobusta-gatekeeper`.

**Update automatically:** auto-update is off by default for third-party marketplaces. Turn it on once: run `/plugin`, open **Marketplaces**, select `loverobusta-gatekeeper` and turn on auto-update. Claude Code then checks at startup and installs new versions; restart to use them. Teams can force it on with `"autoUpdate": true` for this marketplace in `extraKnownMarketplaces` in their managed settings.

**Check your version:** `claude plugin list` shows the installed version. Your `.gatekeeper/` folder and stored values are not touched by updates.

## Uninstall

**Only want it off for a while?** Run `/gatekeeper:disable` in a project instead; `/gatekeeper:enable` brings it back.

### 1. Keep any secrets you still need

Each project's `.gatekeeper/vault.json` holds the real values you stored. Deleting the folder deletes them. To see them first, run this in your own terminal inside the project:

```bash
python3 .gatekeeper/vault.py list            # names only
python3 .gatekeeper/vault.py reveal FILE     # write FILE.revealed.<ext> with real values filled in
```

Or open `.gatekeeper/vault.json` in a text editor and copy what you need, for example into your password manager or an untracked `.env`.

### 2. Remove the plugin from Claude Code

```bash
claude plugin uninstall gatekeeper@loverobusta-gatekeeper
claude plugin marketplace remove loverobusta-gatekeeper
```

Or, inside Claude Code: run `/plugin`, open your installed plugins, select **gatekeeper** and uninstall it. Then restart Claude Code, or quit and reopen the Claude desktop app. The hooks, skills and the plugin's own files in `~/.claude/plugins/` are removed.

If your team turned it on through a project's `.claude/settings.json`, also delete the `"gatekeeper@loverobusta-gatekeeper": true` line under `enabledPlugins` and the `loverobusta-gatekeeper` entry under `extraKnownMarketplaces`. Otherwise Claude Code offers to install it again.

### 3. Clean up each project

Uninstalling doesn't touch your project folders. In each project where Gatekeeper was used:

```bash
rm -rf .gatekeeper                      # vault, settings, log (step 1 first!)
find . -name "*.revealed.*" -not -path "./node_modules/*"   # list revealed copies, then delete them
```

In the project's `.gitignore`, delete the block Gatekeeper added:

```
# Gatekeeper secrets guard
.gatekeeper/vault.json
*.revealed.*
.env
.env.*
!.env.example
!.env.template
```

Keep the `.env` lines if your project still uses `.env` files; they stop them from being committed. If you used `vault.py import .env`, the `.env.template` it created is yours to keep or delete.

To find every project with a `.gatekeeper/` folder on your computer:

```bash
find ~ -type d -name .gatekeeper -prune 2>/dev/null
```

### 4. Optional: remove the macOS permissions

If you allowed auto-send, you can switch the app off again in **System Settings → Privacy & Security → Accessibility** and under **Automation → System Events**. The app is your terminal, or **Claude** for the desktop app. Only do this if nothing else needs that permission.

## Repository layout

```
.claude-plugin/plugin.json        plugin manifest
.claude-plugin/marketplace.json   marketplace "loverobusta-gatekeeper"
hooks/hooks.json                  SessionStart, UserPromptSubmit, PreToolUse
scripts/vault.py                  vault, guard hooks, run/render/reveal
skills/gatekeeper/SKILL.md        /gatekeeper: setup
skills/disable/SKILL.md           /gatekeeper:disable
skills/enable/SKILL.md            /gatekeeper:enable
skills/secrets-guard/SKILL.md     rules Claude follows with placeholders (not a slash command)
tests/test_gatekeeper.py          python3 -m unittest discover -s tests
```

## License

MIT
