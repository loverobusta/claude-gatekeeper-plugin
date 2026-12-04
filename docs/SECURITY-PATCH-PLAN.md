# Security patch plan: Gatekeeper can read the vault, Claude can't

Branch: `security-patch`. Base: `main` at 2.5.1. Target release: **2.6.0**.

This file hands the work over from a claude.ai chat to a Claude Code session. Read it fully before changing code. The plan was agreed with the repository owner; build it in the order below, testing as you go.

## Goal

`vault.json` (the real values) must be usable by **Gatekeeper** and unreachable by **Claude**: Claude's tools, commands Claude runs, and any script Claude writes and runs.

| Who | vault | Real values |
|---|---|---|
| Gatekeeper's hooks (started by Claude Code, not by Claude) | can read | unlocks one value per approved command |
| Claude, its tools, scripts it writes | denied by hook and OS sandbox | never; only `{{NAME}}` |
| The user | own terminal | `#guard-reveal`, `vault.py list` / `reveal` |

## Why the current design falls short

1. Claude's tools are already denied the vault by the `PreToolUse` hook (`scripts/vault.py`, `hook_tool` / `check_command`). That part works and is covered by `tests/test_audit.py` and `tests/test_audit_v2.py`.
2. But `vault.py run`, `envset` and `render` are commands **Claude** starts. Whatever they can read, a script Claude writes can read too. The hook only sees `python3 script.py`, not what the script opens.
3. `vault.py harden --sandbox` (2.3.0) adds `./.gatekeeper` to `sandbox.filesystem.denyRead`. Because `run`/`envset`/`render` run inside the same Bash sandbox, this very likely **breaks them** (they can't read `.gatekeeper/vault.py` or `vault.json`). Verify this first in a real session (step 0), since it hasn't been tested in Claude Code yet.

## Design

### A. Vault storage: encrypted values + keyed hashes

- New file `vault.enc.json` (replaces `vault.json` after migration):
  ```json
  {"version": 2,
   "names": {"DB_PASSWORD": {"h": "<keyed hash>", "len": 14, "c": "<ciphertext>"}}}
  ```
  - `h`: keyed hash of the value, for **checking** (is this text a stored secret?). Use `hashlib.blake2b(value, key=HASH_KEY, digest_size=32)`; standard library, fast. A secret key is required, otherwise short values (PINs) could be brute-forced from the hash.
  - `len`: value length, used to limit which substrings get hashed during checking.
  - `c`: ciphertext, for **using** the value.
- Encryption with no third-party packages: shell out to `openssl enc -aes-256-cbc -pbkdf2 -salt` (present on macOS and most Linux), passing the key through a file descriptor or stdin, never argv. If `openssl` is missing, keep plaintext and warn in `doctor`.
- Keys (`ENC_KEY`, `HASH_KEY`) are derived from one per-user master key with HMAC and the project's root path:
  - macOS: Keychain, `security add-generic-password -s gatekeeper -a master -w <key>` / `find-generic-password -w`.
  - Linux: `secret-tool` if present.
  - Otherwise: `~/.gatekeeper/master.key`, mode 600, outside every project, with a `doctor` warning.
  - Tests: `GATEKEEPER_KEY_FILE` (only honoured with `GATEKEEPER_TESTING=1`).
- **Checking without decrypting.** Replace the vault-value part of `detect()` (prompt and tool checks) with hash matching: for each stored length L, hash every substring `text[i:i+L]` that starts at a token boundary and compare against the stored hashes. Keep the existing rules: weak values (`is_weak_value`) are not enforced in messages and code; values of 3+ characters match as whole words. Watch performance on large Write content (target < 150 ms per hook call; consider a length cap or a cheap prefilter).
- **Migration.** On first run of the new version, convert `vault.json` to `vault.enc.json`, keep a `vault.json.migrated-<time>` backup inside `.gatekeeper/` for one release, then delete it. Lowercase keys written by hand are kept (see `save_vault`).

### B. One-time tickets: how `run` / `envset` / `render` get values

1. Claude runs `python3 .gatekeeper/vault.py run -- "curl https://{{ENDPOINT}}/health"`.
2. The `PreToolUse` hook (outside Claude's control) parses the command with the existing `check_command`. If it's allowed and is a helper call that needs values (`run`, `envset`, `render`):
   - decrypt only the names the command references (`{{NAME}}`, `$NAME`; for `render`, the placeholders in the template file);
   - write a ticket `.gatekeeper/tickets/<random id>.json` containing just those values, encrypted with a fresh one-time key, plus the exact command hash and an expiry (60 s);
   - return `hookSpecificOutput.updatedInput` with the command rewritten as `GK_TICKET=<id>:<one-time key> python3 .gatekeeper/vault.py run -- "..."`. (`updatedInput` is a documented PreToolUse decision-control field. Check the hooks docs for the exact shape before coding.)
3. `vault.py run` (inside the sandbox) reads only the ticket, checks the command hash and expiry, decrypts with the one-time key, **deletes the ticket**, runs the command and masks output as today (`mask`, `mask_decoded`).
4. Without a valid ticket, `run`/`envset`/`render` refuse with a clear message. A script Claude writes has no ticket and no keys.
5. The sandbox: `denyRead` covers `vault.enc.json`, legacy `vault.json`, backups, rules and revealed files, but **not** `.gatekeeper/tickets/` and `.gatekeeper/vault.py`, so the helper keeps working inside the sandbox. Update `harden_rules()` accordingly.
6. Deny Claude any command that reads tickets directly or touches the Keychain item (`security find-generic-password ... gatekeeper`, `security dump-keychain`, `secret-tool lookup ... gatekeeper`), and any command mentioning `GK_TICKET` (only the hook adds it).

Find out whether Claude sees the rewritten command (with the ticket) in its context. Either way the ticket is single-use and expires, but note the answer in the README.

### C. One-click lock pop-up

- At `/gatekeeper` setup, or at session start when the project isn't hardened, show a macOS dialog (existing `osascript` helpers): "Lock Gatekeeper's files at the system level? [Lock] [Not now]". `Lock` runs the same code as `harden --sandbox`. Remember "Not now" per project, so it asks once.
- The user clicks it; Claude can't trigger it. No dialog when `GATEKEEPER_NO_DIALOG=1` (tests).

### D. Alarm on blocked attempts

- When the hook denies access to the vault, keys or tickets: a macOS notification (`osascript -e 'display notification ...'`), a counter in `config.json` (`blocked_today`), and a `guard.log` line (time, tool, command name, never values).
- Status line (`STATUSLINE_SCRIPT`): `🔒 Gatekeeper ON · 4 secrets · 1 blocked`.

## Build and test order

Work in small steps. After each step run `python3 -m unittest discover -s tests` and keep all 272 existing tests passing.

0. **Check the sandbox conflict in a real session.** In a scratch project: `vault.py harden --sandbox`, restart Claude Code, then have Claude run `python3 .gatekeeper/vault.py run -- "echo {{X}}"`. Record whether it fails. This confirms the reason for the patch.
1. Key storage (Keychain / secret-tool / key file) + `doctor` reporting. Tests with `GATEKEEPER_KEY_FILE`.
2. `vault.enc.json` read/write, encryption via `openssl`, migration from `vault.json`. Tests: round trip, migration keeps names and hand-written keys, corrupt file still fails closed.
3. Hash-based checking in `detect()`. Tests: every existing vault-value test still passes (v1/v2 audits include short values, whole-word matching, weak values); a timing test on a 200 KB Write.
4. Tickets: hook issues them via `updatedInput`; `run`/`envset`/`render` consume them; refusal without a ticket; expiry; single use; command-hash mismatch. Tests simulate the hook payload, then run the rewritten command.
5. `harden_rules()` update (tickets readable in the sandbox, vault not), and new denials (Keychain commands, `GK_TICKET`, ticket files).
6. Lock pop-up and alarm, with tests using `GATEKEEPER_NO_DIALOG` / a fake `osascript` on PATH.
7. Live test in Claude Code (VS Code): paste a dummy credential, `run`, `envset`, `render`, `scan`, `mask`, `/gatekeeper:status`; try to read the vault with a script; confirm the alarm and that `run` works with the sandbox on.
8. Version: keep `2.6.0-dev` while testing; set `2.6.0` only when releasing.
9. Docs: README (new "How the vault is protected" section, update "What Claude can and can't do", "Harden", "Limits"), CHANGELOG 2.6.0, bump `version` in `.claude-plugin/plugin.json` and `RELEASE` in `scripts/vault.py` (a test checks they match).

## Testing the branch locally without touching the installed plugin

The owner already has the released plugin installed globally (`gatekeeper@loverobusta-gatekeeper`, 2.5.x). The branch build must be tested **only in this folder** and must not change or break that install.

**1. Switch the installed plugin off for this folder only.** Create `.claude/settings.local.json` in the repo (git-ignored, applies to this folder only):

```json
{ "enabledPlugins": { "gatekeeper@loverobusta-gatekeeper": false } }
```

Every other project keeps the installed version. Without this, both copies would run their hooks and both would register `/gatekeeper:*` commands.

**2. Start Claude Code with the branch version loaded from this folder:**

```bash
cd claude-gatekeeper-plugin
git checkout security-patch
claude --plugin-dir .
```

`--plugin-dir` loads the plugin straight from the folder for that session only; nothing is installed or registered, and closing the session unloads it. Run it in VS Code's integrated terminal; the VS Code chat panel starts Claude Code without this flag, so it would load neither version here (the installed one is off for this folder).

**3. Check which version is active** with `/gatekeeper:status` and `python3 scripts/vault.py version` (should print the branch version, e.g. 2.6.0-dev). Set `version` in `.claude-plugin/plugin.json` and `RELEASE` to `2.6.0-dev` on the branch while testing, so it's obvious which copy is running.

**4. Keep shared state separate.** Most state is per project (`.gatekeeper/` in the folder you test in), but a few things are shared per user. The branch must not overwrite them:

| Shared item | Rule for the branch |
|---|---|
| Keychain / key store item for the new master key | Use service name `gatekeeper-dev` when `version` ends in `-dev` (or `GATEKEEPER_KEY_SERVICE` is set), `gatekeeper` only in releases |
| `~/.gatekeeper/rules.txt` | read-only for the branch; don't rewrite it |
| `~/.claude/gatekeeper-statusline.py` and `statusLine` in `~/.claude/settings.json` | don't run `statusline install` from the branch; if needed, write `~/.claude/gatekeeper-statusline-dev.py` instead |
| `~/.claude/settings.json` | never written by tests; tests use a temp `HOME` |

**5. Test in a scratch project, not in grazy-admin.** Create a throwaway folder with a fake `.env` and dummy values, and give it the same `.claude/settings.local.json` as step 1 if it's opened in another session. Vault migration (`vault.json` → `vault.enc.json`) must only happen in projects the branch actually runs in; the installed 2.5.x can't read `vault.enc.json`, so don't point the branch at real projects until it's released.

**6. When done:** delete `.claude/settings.local.json` (or set the entry back to `true`), merge `security-patch` into `main`, release 2.6.0, then update the installed plugin with `claude plugin marketplace update loverobusta-gatekeeper` and `claude plugin update gatekeeper@loverobusta-gatekeeper`.

## Working in this repo with Gatekeeper installed

- With the setup above, the **branch** version guards the session (not the installed one). It may be half-built: if it blocks normal development work, start a session without `--plugin-dir` (no Gatekeeper in this folder) for coding, and use `--plugin-dir .` sessions for testing.
- Gatekeeper itself is probably active in your session. It will deny writing files that contain realistic IPs, hosts or tokens. Build test values from pieces at runtime, as the audit suites do: `ip(78, 23, 42, 3)`, `"hunter" + "22x"`.
- Tests set `GATEKEEPER_TESTING=1` to stand in for the user's terminal. Claude's own commands must never set it (the hook denies that).
- Python standard library only. No new dependencies.
- Don't weaken any existing protection to make a new feature work; if a conflict appears, stop and ask the owner.

## Context from the chat

- Owner: loverobusta. Repo: `loverobusta/claude-gatekeeper-plugin` (renamed from `gatekeeper-plugin`; install name stays `gatekeeper@loverobusta-gatekeeper`).
- Checkpoint release: `v2.3.0` tag on GitHub. Current main: 2.5.1 (scan/mask skills, status line, `/gatekeeper:status`).
- Audits: v1 (37 findings) and v2 (38 findings) all fixed; suites ship as `tests/test_audit.py` and `tests/test_audit_v2.py`.
- The owner tests in VS Code with the Claude Code extension. The custom status line doesn't show in the VS Code panel; `/gatekeeper:status` does.

## Progress log

### Step 0: sandbox conflict confirmed (2026-12-04, Claude Code 2.1.334, macOS)

Scratch project with `vault.json` = `{"X": <dummy>}` and the settings `harden --sandbox --local` writes
(`sandbox.enabled: true`, `denyRead: ["./.gatekeeper"]`; written from `harden_rules()` because `harden`
rightly refuses to run from Claude). A headless session (`claude -p`, `sandbox_enabled: true` in its init
event) ran `python3 .gatekeeper/vault.py run -- "echo {{X}}"`:

```
Exit code 2
python3: can't open file '.../.gatekeeper/vault.py': [Errno 1] Operation not permitted
```

Outside the sandbox the same command prints `{{X}}` (masked) and exits 0. So `harden --sandbox` breaks
`run`/`envset`/`render` today, which confirms the reason for the patch.

Also seen: the sandboxed Claude offered to retry with the sandbox disabled. Claude Code lets a Bash
call ask to run unsandboxed (`dangerouslyDisableSandbox`) unless `sandbox.allowUnsandboxedCommands` is
`false`. `harden --sandbox` doesn't set it yet; step 5 should.

### Step 0b: what the sandbox allows (same setup, `denyRead: ["./.gatekeeper/vault.json"]`, `allowUnsandboxedCommands: false`)

| Probe from a sandboxed Bash call | Result |
|---|---|
| `security find-generic-password -s <probe item> -w` | **value returned**: the Keychain is reachable inside the sandbox |
| `cat .gatekeeper/vault.json` | Operation not permitted |
| `cat .gatekeeper/tickets/t.json` (not in denyRead) | **Operation not permitted** |
| `python3 .gatekeeper/vault.py version` (not in denyRead) | **Operation not permitted** |
| write `.gatekeeper/probe-w` | Operation not permitted |
| write `~/.gk-probe-w` | Operation not permitted |
| `openssl enc -aes-256-cbc -pbkdf2` | works |

Consequences for the design:
- A master key in the Keychain does not stop a script Claude writes, even with the sandbox on.
- Claude Code also turns the permission rules `Read(/.gatekeeper/**)` / `Edit(/.gatekeeper/**)` that
  `harden` writes into sandbox rules, so narrowing `denyRead` alone doesn't let the helper or tickets through.
- The sandboxed helper can't write in `.gatekeeper/` (or `$HOME`): it can't delete a ticket or add to the vault.

### Decisions after step 0 (agreed with the owner, 2026-12-04)

1. **Master key in a file, not the Keychain**: `~/.gatekeeper/keys/<service>.key` (mode 600, folder 700;
   service `gatekeeper-dev` in -dev builds). `harden --sandbox` adds it to `denyRead`. Per-vault keys are
   derived with HMAC from the master key and a random salt stored in `vault.enc.json` (not the project
   path, so moving the folder doesn't lose the vault).
2. **The helper runs outside `.gatekeeper/` in the sandbox.** The hook rewrites approved helper calls to
   run the plugin's own copy of `vault.py`, and tickets live in a private per-user temp folder outside
   the project. All existing deny rules (`Read/Edit(/.gatekeeper/**)`, `denyRead ./.gatekeeper`) stay.
3. **`mask` / `import` write a deposit.** The sandboxed helper writes new values to an encrypted one-time
   deposit beside its ticket; a new PostToolUse hook files them into the vault after the command ran,
   reusing the existing name when the value is already stored.

### Step 4 probe: `updatedInput` in a real session (Claude Code 2.1.334)

A probe PreToolUse hook rewrote `echo A` to `GK_TICKET=t1 <command>`:

- **Hooks run outside the Bash sandbox** (the hook could write to `$HOME`, which sandboxed commands can't).
- **Claude sees only its original command**: the `tool_use` block keeps `echo A`; Claude gets the
  rewritten command's output. So the one-time key never reaches Claude's context unless output prints it.
- **Permission rules are checked against the rewritten command.** With no `permissionDecision`, the
  allow rule `Bash(echo A)` no longer matched, so the call needed approval (denied in `-p`). With
  `"allow"` it ran with no prompt.
- **PostToolUse gets the rewritten `tool_input`** (with `GK_TICKET`) and the same `tool_use_id`, so it can
  find the ticket and its deposit afterwards.

### Step 7: live test (2026-12-04, Claude Code 2.1.334 headless `claude -p --plugin-dir .`, macOS)

Scratch project, installed plugin off, plaintext `vault.json` with dummy values, then `cmd_harden(--sandbox
--local)` (the Lock button's code): `sandbox_enabled: true`, `denyRead: ./.env, ./.gatekeeper,
~/.gatekeeper/keys`, `allowUnsandboxedCommands: false`. Claude ran, sandboxed:

| Command | Result |
|---|---|
| `run -- 'echo token={{API_TOKEN}} host={{DB_HOST}}'` | `token={{API_TOKEN}} host={{DB_HOST}}` (ran with real values, masked) |
| `envset API_URL 'https://{{DB_HOST}}/v1'` | `.env` updated with the real host |
| `render app.tpl app.conf` | written with the real value; recorded as rendered (deposit) |
| `scan src/config.js` / `mask src/config.js` | found; masked; new value and backup filed by the PostToolUse deposit |
| `status`, `/gatekeeper:status` | worked through tickets |
| `python3 probe.py` (a script reading the vault, key, tickets, Keychain) | vault and key: `PermissionError` (OS); Keychain: no item; ticket folder: file names only (encrypted, key not available) |
| `cat .gatekeeper/vault.enc.json` | denied by the hook; alarm counted and logged (`cmd: cat`) |
| message with a dummy password | blocked, stored as `{{PASSWORD}}` |

Afterwards: `vault.json` migrated (backup kept, hand-written lowercase key kept), no tickets or deposits left.

Also found and fixed live:
- `run_in_background`: PostToolUse fires when the command starts and deleted the ticket first. Now it
  leaves background tickets alone (they expire); only `run` may run in the background.
- `ps` is blocked inside the sandbox, so a parallel script can't read the helper's `GK_TICKET` env.
- Claude saw only placeholders in every tool result; real values appear only in the display text
  (MessageDisplay hook, the user's screen).

Not covered headless: the VS Code panel itself, and permission prompts (headless denies "ask"; the
scratch project allowed `Bash(python3 .gatekeeper/vault.py:*)`). `--allowedTools` given on the command
line isn't visible to the hook, so it isn't mirrored: those calls get "ask".

### Steps 8–9 (2026-12-04)

Version stays `2.6.0-dev` (step 8). README, CHANGELOG (2.6.0, unreleased) and the helper's usage text
are updated. Left for the owner: test in VS Code with `claude --plugin-dir .`, then set `2.6.0` in
`plugin.json` and `RELEASE`, date the CHANGELOG entry, merge and release.

### End-to-end test (real `claude -p` sessions, scratch projects, dummy values)

- Locked project (sandbox on): 28 of 28 cases pass. These include run, envset, render, import, scan, mask, status, list, doctor, init and version through tickets; the denials; and the probes. The vault, key and .env are blocked by the OS, pty is blocked, and forged or missing tickets are refused.
- Unlocked project: all cases pass. A script there can still read the vault and key, and the pty trick works; both are listed under Limits in the README.
- Permission mirroring, natural-language prompts and slash commands: 14 of 14 pass, with no real value in any transcript.
- Fixed during the E2E run:
  - list, doctor, init, version and help now go through tickets (in the sandbox they could not read the vault).
  - The init deposit set the wrong key.
  - The skills no longer check whether `.gatekeeper/vault.py` exists (that check is always false in the sandbox).
  - Unit tests use a temporary ticket dir.
  - `enable` now takes effect right away, so a `status` in the same command reports ON.
- Unit suite: 320 tests OK.
