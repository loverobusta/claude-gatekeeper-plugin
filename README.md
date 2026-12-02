# Gatekeeper: secrets guard and model routing for Claude Code

Two things every Claude Code project needs, in one plugin:

- **Secrets guard.** The AI only ever sees placeholders like `{{SERVER_IP}}`, never your real server IPs, database endpoints, `.env` values or API keys. Real values are swapped in on your computer when a command runs, and masked again in anything Claude sees.
- **Model routing.** Each kind of work goes to the right model: research and heavy thinking to **Opus**, building to **Sonnet**, quick questions to **Haiku**. You choose once per project.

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

It sets the project up (it creates `.gatekeeper/` and adds git-ignore rules) and immediately asks which models to use for research, building and quick questions. The credentials guard runs automatically from the moment the plugin is installed, with or without `/gatekeeper`. Run `/gatekeeper` again any time to change the models. To update later: `claude plugin marketplace update loverobusta-gatekeeper` then `claude plugin update gatekeeper@loverobusta-gatekeeper`.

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

**How auto-send works:** Claude Code hooks can block a message but can't change it. So the guard blocks the original, puts the placeholder version on your clipboard, and on macOS pastes it and presses Enter in the same terminal window. The first time, macOS asks you to allow your terminal app under **System Settings → Privacy & Security → Accessibility**. If that's not allowed, press Cmd+V and Enter yourself. On Linux and Windows, the message is copied for you to paste. Set `"auto_send": false` in `.gatekeeper/config.json` to switch auto-send off.

Without a pop-up (Windows, SSH, or no desktop), the message is blocked and the rewritten message is shown for you to copy. Switch modes by starting a message with a tag:

| Tag at the start of a message | Effect |
|---|---|
| `#guard-off` | Send this one message with real values |
| `#guard-off-project` | Guard off for this project (testing) |
| `#guard-on` | Guard on, asks each time (default) |
| `#guard-auto` / `#guard-manual` | Guard on, always auto / always manual |

Or run `python3 .gatekeeper/vault.py mode ask|auto|manual|off`.

**Testing real API calls doesn't need the guard off.** Claude runs the call through `vault.py run`, which puts the real key or IP in on your computer, makes the real request, and masks the values in what Claude sees.

### After that

- **Claude works with placeholders only.** Commands run through `vault.py run`, so Claude sees `connected to {{SERVER_IP}}`.
- **Config files** are written from templates (`.env.template` → `.env`) without the values passing through Claude.
- **To see a file with real values**, run `python3 .gatekeeper/vault.py reveal FILE` yourself. It writes `FILE.revealed.<ext>`, which is git-ignored and blocked from Claude.
- **Claude can't read secret files**: `.env`, `.gatekeeper/vault.json`, `*.revealed.*`, keys and `.pem` files are blocked by a hook. `.env.example` and `.env.template` stay readable.

What it detects: public IPv4 addresses, connection strings with passwords, managed database hosts (AWS RDS, Azure, MongoDB Atlas, Supabase, Neon, PlanetScale, Upstash and others), server and database hostnames (`db.yourcompany.com`, `api.prod.yourcompany.com`, anything on a database port such as `:5432`, any domain in `.gatekeeper/guard-watch.txt`, and any address after words like "rds endpoint", "db host" or "server"), `KEY=value` lines with secret-like names, API tokens (OpenAI, Anthropic, AWS, GitHub, GitLab, Slack, Google, Stripe, JWTs), private keys, and any value already in your vault.

### Vault commands

Run these in your own terminal, inside your project:

```bash
python3 .gatekeeper/vault.py set DB_HOST        # store a secret (typed hidden)
python3 .gatekeeper/vault.py list               # names only, never values
python3 .gatekeeper/vault.py import .env        # move an existing .env into the vault → .env.template
python3 .gatekeeper/vault.py reveal notes.md    # notes.revealed.md with real values, for your eyes
python3 .gatekeeper/vault.py remove DB_HOST
python3 .gatekeeper/vault.py mode auto          # ask | auto | manual | off
python3 .gatekeeper/vault.py doctor             # check pop-up, auto-send, permissions, routing
```

Claude uses `run`, `render`, `import`, `mask`, `scan` and `models`. None of them print values. `.gatekeeper/` is created automatically when a session starts in a project folder. The session-start hook keeps the project's copy of `vault.py` in step with the installed plugin version.

Fine-tuning: values that should never count as secrets go in `.gatekeeper/guard-allow.txt`, your own private domains in `.gatekeeper/guard-watch.txt`.

## Model routing

Run `/gatekeeper` and Claude asks four quick questions (selectable options) straight away, then saves the answers in `.gatekeeper/config.json`. Every later session starts with one line showing the choice. Until you run it, routing is off and Claude reminds you once per session.

| Kind of work | Examples | Default |
|---|---|---|
| Research / heavy | comparing services, architecture, schema design, hard bugs, long docs | **Opus** |
| Execute / build | coding a defined task, running tests, wiring the database | **Sonnet** |
| Quick question | "what's a junction table?", "where is login handled?" | **Haiku** |

- **Auto mode** (default): each task goes to a helper on your chosen model: `gatekeeper:researcher`, `gatekeeper:builder` or `gatekeeper:quick`. Your main session doesn't need to switch.
- **Suggest mode**: everything stays in your session, and Claude suggests `/model opus` or `/model sonnet` when a big task doesn't fit the current model.
- **Off**: no routing.

Say "change models" to choose again, or set it directly:

```bash
python3 .gatekeeper/vault.py models set research=opus execute=sonnet quick=haiku mode=auto
python3 .gatekeeper/vault.py models          # show
python3 .gatekeeper/vault.py models reset    # ask again
```

## Where the protection applies

| Where you use it | Protection |
|---|---|
| **Claude Code + this plugin** | Full gatekeeping: hooks block secrets in your messages before Claude sees them and block Claude from reading secret files. |
| Claude apps (claude.ai, desktop, mobile) | Not covered: hooks don't run there, and anything you type in chat has already reached the model. Don't paste credentials there. |

> The guard is a strong safety net, not a sandbox. A determined command could still print a secret in a way the masking doesn't catch, and blocked messages can still appear in Claude Code's local transcript files on your machine. If your organization only allows admin-approved hooks, an admin has to allow this plugin. Keep production credentials rotated and least-privilege.

## Using it with PRD Writer

PRD Writer 1.6.0 still contains its own copy of the guard (in `.prd/`). Don't enable both in the same project, or every message with a credential is checked twice. Use either PRD Writer's built-in guard or this plugin.

## Repository layout

```
.claude-plugin/plugin.json        plugin manifest
.claude-plugin/marketplace.json   marketplace "loverobusta-gatekeeper"
hooks/hooks.json                  SessionStart, UserPromptSubmit, PreToolUse
scripts/vault.py                  vault, guard hooks, run/render/reveal, model-routing config
skills/gatekeeper/SKILL.md        /gatekeeper: setup + model-routing questions
skills/secrets-guard/SKILL.md     rules Claude follows with placeholders (not a slash command)
skills/model-routing/SKILL.md     ask once, classify, route (not a slash command)
agents/researcher.md              Opus helper
agents/builder.md                 Sonnet helper
agents/quick.md                   Haiku helper
tests/test_gatekeeper.py          python3 -m unittest discover -s tests
```

## License

MIT
