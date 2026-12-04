# Changelog

## 2.6.0 (unreleased; the branch builds as 2.6.0-dev)

**Gatekeeper can use the vault, Claude can't**, including commands Claude runs and scripts it writes.

- **Encrypted vault.** Values move from `vault.json` to `vault.enc.json`: AES-256 through `openssl` (key passed through a pipe, never on a command line), plus a keyed BLAKE2b hash per value so the hooks check text without decrypting. The per-user master key is a file, `~/.gatekeeper/keys/<name>.key` (mode 600; `gatekeeper-dev` for development builds). Not the Keychain: a sandboxed command can read the Keychain. `vault.json` converts on first use (backup kept as `vault.json.migrated-<time>` for one release, hand-written keys kept); a `vault.json` written later is merged in. Without `openssl` the vault stays plaintext and `doctor` warns.
- **One-time tickets.** Helper calls Claude makes (`run`, `envset`, `render`, `import`, `mask`, `scan`, `status`, `list`, `doctor`, `init`, `version`, `disable`, `enable`) no longer open the vault. The `PreToolUse` hook adds a ticket with just the values that call needs (encrypted with a fresh key, bound to its exact arguments, 60 s) and runs the plugin's own helper. Without a valid ticket the helper refuses, unless you run it in your own terminal. Other values are masked in output by one-time hashes. A new `PostToolUse`/`PostToolUseFailure` hook files what the helper saved (new values, backups, rendered files) and deletes the ticket.
- **Works with the sandbox.** Before, `harden --sandbox` broke `run`, `envset` and `render` (confirmed in a live session: the sandbox hid `.gatekeeper/vault.py`). Now they work with every existing rule kept.
- **`harden --sandbox`** also hides `~/.gatekeeper/keys` and sets `allowUnsandboxedCommands: false`, so a command can't ask to leave the sandbox. `doctor` flags projects hardened by older versions.
- **One-click lock.** On macOS Gatekeeper asks once per project, at setup or session start: *Lock Gatekeeper's files at the system level?* **Lock** runs `harden --sandbox`; **Not now** is remembered.
- **Alarm.** A denied tool call that reaches for the vault, the key, tickets or the Keychain shows a notification, is counted for the day (status line `· 1 blocked`, `/gatekeeper:status`) and logged by tool and command name.
- **New denials:** commands and files mentioning `GK_TICKET` or `GATEKEEPER_KEY_*`/`GATEKEEPER_TICKET_DIR`, the ticket folder and hand-over files, and Keychain/secret-service password reads.
- **Fails closed** when the vault can't be opened (damaged, changed by hand, missing or wrong key): it's backed up, never overwritten, and tool calls that carry content are denied. This also fixes a 2.5 path where an unreadable vault was read as empty before a save.
- **Changed for Claude:** helper calls take their argument in single quotes (`run -- 'curl {{HOST}}'`) and run as a command of their own or a branch of `if`; `$`, backticks and `$(…)` outside single quotes are refused, because the shell would change the command first. Only `run` may run in the background. Permission prompts for helper calls follow your rules for the command Claude wrote; rules given with `--allowedTools` can't be seen, so those calls ask.
- `status` prints the stored-secret count, whether the project is locked, and blocked attempts today.
- Tests: 320 (48 new in `tests/test_v26.py`). Also checked end to end in real Claude Code sessions, locked and unlocked. They never touch your real home folder or key.

## 2.5.1 (2026-12-03)

- `/gatekeeper:mask` masks right away, with no confirmation step and no manual `set` commands; originals stay in `.gatekeeper/backups/` for `unmask`.
- Saying "scan" or "mask" in plain words now runs the same commands, not only the slash commands.
- If a project still has a pre-2.5.0 copy of the helper, the commands say to update instead of asking you to store values by hand.

## 2.5.0 (2026-12-03)

- **`/gatekeeper:scan`** finds credentials hard-coded in ordinary project files (which Claude can read) and lists them by file and kind, never by value. Dependency and build folders and secret files are skipped.
- **`/gatekeeper:mask`** previews, asks you to confirm, then moves those values into the vault and leaves `{{NAME}}` placeholders in the files. It then offers to switch the code to environment lookups and fill `.env` with `envset`, still without seeing the values.
- `vault.py mask` now works on folders and finds new credentials (not only values already in the vault), with `--dry-run`, `--skip` and `--only`. Originals go to `.gatekeeper/backups/` (hidden from Claude); `vault.py unmask FILE` restores one (you only).

## 2.4.1 (2026-12-03)

- Found testing in VS Code: checking whether Gatekeeper is set up (`[ -f .gatekeeper/vault.py ]`, `test -d .gatekeeper`, `ls .gatekeeper`) is no longer blocked; these only look at file names. Reading or writing anything inside `.gatekeeper/` is still denied.
- Shell keywords (`if`, `then`, `do`, `{`, `!`) no longer hide the command after them from the check.

## 2.4.0 (2026-12-03)

- **See whether Gatekeeper is on.** `vault.py statusline install` adds an indicator to Claude Code's status line: `🔒 Gatekeeper ON · 4 secrets`, `🔓 Gatekeeper OFF`, `not set up here`, `plugin disabled`, or a warning when the vault or settings are damaged. An existing status line keeps showing first; `statusline remove` restores it. It reads only settings and the count of stored names, never values. User-only, like other settings changes.
- **`/gatekeeper:status`** shows ON/OFF, mode, secret count and protected categories anywhere Claude Code runs, including VS Code and the desktop app.

## 2.3.0 (2026-12-03)

Security and usability release from a second audit (61 tests, 38 findings). All are fixed; the suite ships as `tests/test_audit_v2.py`, alongside new `tests/test_v23.py`. 269 tests in total.

**Fails closed.** Every hook now catches any error and blocks the message or denies the tool call with the reason. A corrupt `vault.json` used to crash the prompt hook, which Claude Code treats as "carry on", so the message with the real value was sent.

**User-only commands need the user.** `mode`, `allow`, `protect`, `remove`, `reveal`, `last`, `rules`, `showreal`, `autoreveal`, `harden` and `disable` now refuse to run without an interactive terminal, so a quoted (`vault.py 'mode' off`), substituted (`$(echo …)`) or copied (`cp vault.py x.py`) call fails as well. The hook also parses commands into real shell tokens and recognises the helper only by position.

**Tool guard**
- Checks every tool (matcher `.*`): MCP tools can't receive a secret file's path, and no tool argument may carry a stored value.
- Segments that merely mention `vault.py` are checked like any other (`cat .env vault.py list`, `cat .env # vault.py list`).
- Strings run by `bash -c`, `sh -c`, `eval`, `su -c` and `vault.py run` are checked recursively; wrappers (`sudo`, `timeout`, `env`, `nice`…) are looked through.
- Recursive readers over folders with secret files are denied unless they exclude them: `grep -r`, `rg --hidden`, `find -exec`, `find | xargs`, `tar`, `zip`, `rsync -a`, `cp -r`, `git add -A` when a secret isn't git-ignored.
- Symlinks to secret files are followed.
- The plugin's own code, `~/.claude/plugins/`, and Claude Code's settings files can't be written (`disableAllHooks`, `enabledPlugins`).
- `render` refuses a secret file as its template; `mask` refuses `.env` and rendered files.
- `export -p`, `declare -x` and bare `set` count as environment dumps.
- Commands and files mentioning `GATEKEEPER_TESTING` or `.gatekeeper/` are denied.

**`run`** exports only the secrets a command names, and masks reversed values plus any base64 or hex word that decodes to text containing a value.

**Usability (fewer false alarms)**
- Ordinary words in the vault (`admin`, `grazy`, `app`) are no longer enforced in messages and code; they're still masked in `run` output, and `set`/`import` say which values count as ordinary. Distinctive values are matched as whole words.
- "the token is base64-encoded", "the secret is process.env.JWT_SECRET", "the password is bcrypt-hashed", `event.target.id`, `order.customer.id`, `Array.prototype.at` and `test@test.com` pass.
- File content may contain documentation addresses (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`, `2001:db8::`), public DNS resolvers and connection-string templates (`<user>:<password>`). Example hosts (`cluster0.example.mongodb.net`, `*.test`) pass everywhere.
- `grep -r … --exclude='.env*'` and `git add -A` with a proper `.gitignore` are allowed.

**Robustness**
- `config.json` is written atomically; a damaged one is copied aside and read as the safe default (guard on). Rendered files are tracked in `.gatekeeper/rendered.txt`, so a damaged config can't expose them.
- Allow list: region- and service-wide cloud suffixes (`eu-west-1.rds.amazonaws.com`, `compute-1.amazonaws.com`) and country suffixes (`com.ng`) are refused; IPv6 ranges work.

**New**
- `vault.py harden [--sandbox] [--local] [--dry-run]` writes Claude Code's permission deny rules (and optionally the Bash sandbox with `.env` and `.gatekeeper/` unreadable) for the files Gatekeeper protects: an OS-level backstop for scripts Claude writes and runs.
- S3 buckets (`s3://…`, `arn:aws:s3:::…`) are caught as `{{S3_BUCKET}}`.
- `doctor` reports a corrupt vault or config, ordinary-word vault values, rendered files and whether the project is hardened.
- README: overview image, "Why it matters", hardening, updated rules and limits.

## 2.2.0 (2026-12-03)

Security release from a 168-test audit. All 37 findings are fixed, and the audit suite now ships as `tests/test_audit.py`.

**Claude can no longer weaken or bypass the guard**
- `vault.py mode`, `allow`, `unallow`, `protect`, `showreal`, `autoreveal` and `disable` are user-only, like `set`, `reveal`, `last`, `remove` and `rules`. `disable` is allowed only in the turn right after the user's own `/gatekeeper:disable`.
- Nothing inside `.gatekeeper/` can be written by Claude (config, allow list, watch list, rules).
- Chained commands are checked part by part. A `vault.py list`/`run`/`doctor` in the chain no longer skips the other checks (`cat .env; vault.py list` is denied).
- Globs are expanded before checking (`cat .en?`, `cat .gatekeeper/*.md`), and string literals in inline code are checked (`python3 -c "open('.env')"`).
- Files written by `render` are remembered and blocked from Claude.
- Real values typed by Claude into Bash commands or Write/Edit content are denied: vault values, IPs, tokens, credential URLs, database hosts, org-rule matches and AWS account IDs.
- `#guard-off` and other tags only count when followed by a space or the end of the message (`#guard-offline …` is checked normally).
- Too-broad allow entries (`com`, `amazonaws.com`, `azure.com`, ranges wider than /8) are refused, and ignored if added to the file by hand. End an entry with `!` to force it.

**Protected files**
- Case-insensitive (`.ENV` on macOS), `*.env` (`prod.env`), `app.env.local`, credential files (`credentials.json`, `service-account.json`, `.npmrc`, `.netrc`, `.pgpass`, keystores), and relative paths into `.gatekeeper/`.

**Detection**
- New: `X-Api-Key: …` (hyphenated keys), `Authorization: Bearer …`, "my password is …", company email domains (`jane@acmecorp.in`, also for org `domain:` rules), uncommon country domains on 3+ label hosts (`api.mycompany.ng`), defanged IPs (`78[.]23[.]42[.]3`), 3-character vault values as whole words.
- Fewer false alarms: `KEY={{PLACEHOLDER}} more words`, `${VAR}`, `process.env.DB_HOST` and `config.db.host` are not secrets; `versions: 1.2.3.4` and `999.999.999.999` are not IPs; `echo guard-rules.txt` and `grep vault.json docs/` are no longer denied (paths are judged by what a command opens, not by text).

**Vault safety**
- A corrupt `vault.json` is never overwritten: saving stops and a `vault.json.corrupt-<time>` copy is kept. Keys not in UPPER_SNAKE_CASE are kept on save.
- `import` vaults short numeric passwords (`DB_PASSWORD=12345`); plain settings are decided by the variable name.
- `run` also masks base64, URL-encoded and JSON-escaped forms of each value, and 3-character values.

**Other**
- `vault.py scan DIR` scans a whole folder (kinds only) to find secrets hard-coded in ordinary files, which hooks can't hide from Claude.
- `vault.py version` now reports the real release.
- `GATEKEEPER_TEST_CHOICE` only works together with `GATEKEEPER_TESTING=1`, so a stray environment variable can't skip the pop-up.
- README rewritten: what Claude can and can't do, limits, command reference, tests.

## 2.1.0 (2026-12-03)

- **Organisation rules file.** One plain-text file (`gatekeeper.rules`, `.gatekeeper/guard-rules.txt`, `~/.gatekeeper/rules.txt` or `$GATEKEEPER_RULES`) lists what your organisation treats as secret: `rds`, `redis`, `alb`, `host`, `endpoint`, `ip` (address or CIDR), `aws_account`, `domain` (with subdomains), `name`, `text` and `regex` rules. New commands: `vault.py rules init [--user]`, `rules add KIND PATTERN`, `rules check`, `rules test "TEXT"`, `rules`. Claude can't read, edit or list the rules files.
- **AWS account IDs** in ARNs, ECR registries and after "account id" are now gatekept by default (category `aws_ids`; `vault.py protect aws_ids off` to disable).

## 2.0.3 (2026-12-03)

Found by testing with fake credentials in a live session.

- **Fixed a leak.** A host you labelled as a database or server, such as `my db is x.y.eu-west-1.amazon.com`, slipped through when it sat under a well-known public domain (`amazon.com`, `azure.com`, ...). Now only the bare public site and its front doors (`www.`, `docs.`, `console.`) are exempt; any other subdomain you label as a db/server/host is caught. Hosts with a cloud region label (`eu-west-1`, `us-east-2`) count as endpoints anywhere.
- **`vault.py envset KEY VALUE [.env]`.** Claude can now change one value in `.env` with placeholders (`envset MONGODB_URI 'mongodb://{{DB_HOST}}:27017/app'`) instead of being blocked. Nothing real is printed, and only `.env*` files in the project root are written.
- **Fewer false alarms:** `localhost:3000` is no longer read as a key/value secret, `admin@gmail.com` and other public mail providers pass, `docs.aws.amazon.com` passes, and `version 1.2.3.4` isn't an IP.
- **IPv6 addresses** (`2401:4900:1c2a::5`) are now caught.

## 2.0.2 (2026-12-03)

- **Asking for a value no longer exposes it.** When you ask Claude to show, tell or print a real value (a host, IP, password, `{{NAME}}`), Claude is told not to look it up in the vault and to answer with the placeholder only. For that one reply the on-screen swap is held off, so replies show placeholders; see real values with `#guard-reveal` or `vault.py list` in your terminal. Normal replies still show real values on screen as before (`showreal`).

## 2.0.1 (2026-12-03)

- README: a full **Uninstall** section. It covers saving your secrets first, removing the plugin and marketplace, cleaning `.gatekeeper/`, revealed files and `.gitignore` in each project, team settings, and macOS permissions.

## 2.0.0 (2026-12-03)

- **Model routing removed.** Gatekeeper is now only the secrets guard. Removed: the `researcher`, `builder` and `quick` helpers, the `model-routing` skill, the `vault.py models` command, and the model questions in `/gatekeeper`. The session-start note no longer carries routing rules, so each session uses fewer tokens. A `models` entry already in `.gatekeeper/config.json` is simply ignored.
- `/gatekeeper` now just sets up the guard in the project and confirms it.

## 1.5.3 (2026-12-02)

- **No more `.gatekeeper/` in every project.** Opening a project no longer creates the folder or touches `.gitignore`. It's created only when you run `/gatekeeper` in that project or when the guard first catches a credential there.

## 1.5.2 (2026-12-02)

- **Silent when disabled.** After `/gatekeeper:disable` confirms once, Gatekeeper stays out of the way: there are no more "guard is off" reminders, and Claude is told once per session (invisibly) to ignore Gatekeeper, its skills, placeholders and the vault until you run `/gatekeeper:enable`. After you enable it, Claude is told once to follow the rules again.
- **Quiet when enabled.** No `Models: …` line at the start of a session, no `/gatekeeper` tip, and Claude doesn't mention Gatekeeper, the guard or the routing unless credentials come up or you ask. Blocking, placeholders and on-screen real values work as before.

## 1.5.1 (2026-12-02)

- **Uses fewer tokens, with the same features.** Estimated per typical 20-turn debugging session: about 5,700 → 2,700 extra tokens.
  - The secrets-guard instructions are rewritten more concisely: ~2,300 → ~800 tokens.
  - The model-routing instructions are shorter (~1,300 → ~500 tokens). They no longer load when routing is off or not set up; with routing on, the session note already carries the rules.
  - The note added when a message uses placeholders: ~150 → ~45 tokens. The session-start note: ~340 → ~220 tokens (with 0 stored credentials).
  - Block messages for denied tool calls: ~90 → ~50 tokens.

## 1.5.0 (2026-12-02)

- **Real values right in the chat.** A new `MessageDisplay` hook shows you Claude's replies with every vault placeholder replaced by its real value, so commands can be copied straight from the chat. This is display-only: the transcript and Claude's context keep the placeholders, so Claude never sees the values. It needs Claude Code 2.1.152 or later. Switch it with `vault.py showreal on|off`.
- **The clipboard auto-copy is now off by default**, so step-by-step answers no longer overwrite your clipboard after every reply. Turn it on with `vault.py autoreveal on`. `#guard-reveal` still copies on demand.

## 1.4.2 (2026-12-02)

- **Fix:** server and database hosts under a well-known public domain were let through, for example `db-prod-01.internal.example.net`. A subdomain now counts as public only if it doesn't look like infrastructure, and `example.com/.org/.net` count as public only by themselves, not their subdomains.

## 1.4.1 (2026-12-02)

- **Auto-send now works in the Claude desktop app.** It clears the message box with Cmd+A and Delete (Ctrl+U only works in terminals), then pastes and presses Enter. It also waits a little longer for the pop-up to close.
- When auto-send doesn't work, the next blocked message says why. For a missing macOS permission, it names the app to allow (for example **Claude**) and where in System Settings.

## 1.4.0 (2026-12-02)

- **Copy Claude's commands with real values.** A new `Stop` hook runs after each reply. If the reply has commands that use vault placeholders (for example `curl https://{{ENDPOINT}}/v1/health`), it copies them to your clipboard with the real values, ready for your terminal or debugging console. Claude still sees only placeholders.
- **`#guard-reveal`** shows Claude's last reply with real values right in Claude Code, without sending anything to Claude. `vault.py last` does the same in your terminal. Both use `.gatekeeper/last-reply.revealed.md`, which is git-ignored and blocked from Claude.
- `vault.py autoreveal on|off` switches the automatic clipboard copy.
- Claude is told to put runnable commands in code blocks with placeholders, so they can be copied.

## 1.3.0 (2026-12-02)

- **Gatekeeps more:** private IPs, every URL endpoint host (the path stays visible), SSH targets and any domain name, as well as public IPs, RDS and other database endpoints, and secrets. Well-known public sites (github.com, npmjs.com, google.com…), localhost, file names and code like `req.body` are left alone.
- **Protect categories per project:** `ips`, `private_ips`, `rds`, `endpoints`, `domains`, `secrets`, `public_domains`. Switch them with `#guard-protect CATEGORY on|off` or `vault.py protect`.
- **Un-gatekeep:** `#guard-allow VALUE` / `vault.py allow VALUE`. A domain covers its subdomains; `*.domain`, URLs, IPs and CIDR ranges (`10.0.0.0/8`) work too. `#guard-unallow` reverses it. Every block message prints the exact `#guard-allow …` line to use.
- **`/gatekeeper:disable` and `/gatekeeper:enable`** (also `#guard-disable` / `#guard-enable` and `vault.py disable|enable|status`). Enable restores the mode you had before.

## 1.2.0 (2026-12-02)

- **`/gatekeeper` command**: run it after installing. It sets up the project and immediately asks the four model-routing questions (research, build, quick, mode), then confirms the guard and the models in a few lines. Run it again to change the models.
- Claude no longer asks the routing questions on its own. Until `/gatekeeper` has run, routing is off and Claude suggests running it once per session.
- The credentials guard still runs automatically from install.

## 1.1.0 (2026-12-02)

- **Works with no commands.** Install the plugin and that's it: the session-start hook sets up `.gatekeeper/` in each project automatically (never in your home folder), the guard blocks credentials, and Claude asks the model-routing questions at the start of its first reply in a new project.
- Removed the `/gatekeeper:ask` and `/gatekeeper:research` commands. The routing helpers (`researcher`, `builder`, `quick`) still do that work automatically.
- The `secrets-guard` and `model-routing` skills no longer appear in the slash-command menu; Claude uses them on its own.

## 1.0.0 (2026-12-02)

- First release. The secrets guard and model routing are extracted from PRD Writer 1.6.0 into a standalone plugin that works in any project.
- **Secrets guard**: same vault, pop-up modes, auto-send, tags and `doctor` as PRD Writer 1.6.0. Files now live in `.gatekeeper/` (was `.prd/`). Environment switches are renamed to `GATEKEEPER_NO_DIALOG` and `GATEKEEPER_NO_AUTOSEND`.
- **Model routing**: generic helpers `gatekeeper:researcher` (Opus), `gatekeeper:builder` (Sonnet) and `gatekeeper:quick` (Haiku), plus `/gatekeeper:ask` and `/gatekeeper:research`. A new `off` mode.
- **New `SessionStart` hook**: tells Claude the guard status, the stored placeholder names (never values) and the saved model routing at the start of every session. It also keeps `.gatekeeper/vault.py` in step with the installed plugin version. This replaces PRD Writer's "Step 0", which only ran inside a PRD session.
- **New `vault.py models`** command to show, set or reset the routing choice.
- Tests in `tests/`.
